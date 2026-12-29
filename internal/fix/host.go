// Package fix corrects a closed list of findings on a server, after one "yes"
// of its administrator. The platform sends names of corrections only: what is
// read, written and run is decided here. Every change is recorded with its way
// back before it is made, checked after, and undone when the check fails.
package fix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"agent/internal/probe"
	"agent/internal/runner"
)

// maxFile is the largest settings file read or changed.
const maxFile = 4 << 20

// Host is the server being corrected; tests give it a private root.
type Host struct {
	Root string
	Run  runner.Runner
	Now  func() time.Time
	// Sleep waits between two looks at a slow change.
	Sleep func(time.Duration)
	// Dial opens a local connection (is SSH still answering?).
	Dial func(ctx context.Context, address string) (net.Conn, error)
	// AdminIP is the address the administrator is connected from, if known.
	AdminIP string
	// Free gives the free bytes of the disk that holds a path.
	Free func(path string) (uint64, bool)

	// Web and Plain open the sites of this server, with and without TLS.
	Web, Plain probe.Prober
	// Resolve gives the addresses of a name, Own those of this server.
	Resolve func(ctx context.Context, name string) ([]netip.Addr, error)
	Own     func() []netip.Addr
	// AsAccount reads or writes a file of a site with the rights of its owner.
	AsAccount func(ctx context.Context, uid, gid int, op, path string, in []byte) (out []byte, code int, err error)

	sites   []site // the sites of Plesk, until something changes
	updated bool   // the lists of packages were refreshed in this run
}

// NewHost is the real server. The commands allowed are those of Commands.
func NewHost(adminIP string) *Host {
	var d net.Dialer
	return &Host{Root: "/", Run: runner.New(Commands()), Now: time.Now, Sleep: time.Sleep, AdminIP: adminIP, Free: freeBytes,
		Web: probe.NewLocal(), Plain: probe.PlainHTTP(probe.NewLocal()), Own: ownAddresses, AsAccount: asAccount,
		Resolve: func(ctx context.Context, n string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", n)
		},
		Dial: func(ctx context.Context, a string) (net.Conn, error) { return d.DialContext(ctx, "tcp", a) }}
}

func freeBytes(path string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil || st.Bsize <= 0 {
		return 0, false
	}
	return st.Bavail * uint64(st.Bsize), true // #nosec G115 -- checked positive above
}

func (h *Host) abs(path string) string { return filepath.Join(h.Root, path) }

// Exists tells whether something is at this path.
func (h *Host) Exists(path string) bool {
	_, err := os.Stat(h.abs(path))
	return err == nil
}

// Read returns a settings file, or nil when it is not there.
func (h *Host) Read(path string) ([]byte, error) {
	b, _, err := readRegular(h.abs(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// readRegular reads a regular file; a pipe or a device never blocks the agent.
func readRegular(path string) ([]byte, os.FileInfo, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxFile {
		return nil, nil, fmt.Errorf("%s is too large", path)
	}
	return b, info, nil
}

func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- paths written in this package
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// glob lists the visible files of a folder with this ending; none when the
// folder is not there.
func (h *Host) glob(dir, ending string) ([]string, error) {
	es, err := os.ReadDir(h.abs(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") && strings.HasSuffix(e.Name(), ending) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out, nil
}

// Out runs an allowed command and returns what it printed; a command that
// fails is an error.
func (h *Host) Out(ctx context.Context, id string, args ...string) (string, error) {
	res, err := h.Run.Run(ctx, id, args...)
	switch {
	case err != nil:
		return "", fmt.Errorf("%s: %w", id, err)
	case res.Truncated:
		return "", fmt.Errorf("%s: answer too long", id)
	case res.ExitCode != 0:
		return string(res.Stdout), fmt.Errorf("%s: exit code %d", id, res.ExitCode)
	}
	return string(res.Stdout), nil
}

// OK tells whether an allowed command ends well.
func (h *Host) OK(ctx context.Context, id string, args ...string) bool {
	_, err := h.Out(ctx, id, args...)
	return err == nil
}

// Plesk tells whether Plesk manages this server.
func (h *Host) Plesk() bool { return h.Exists("/usr/local/psa/version") }

// Debian tells the family of the system: Debian and Ubuntu, else Red Hat.
func (h *Host) Debian() bool { return h.family("debian") }

// RedHat is AlmaLinux, Rocky, CloudLinux, CentOS and Red Hat.
func (h *Host) RedHat() bool { return h.family("rhel") }

func (h *Host) family(name string) bool {
	b, _ := h.Read("/etc/os-release")
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, "=")
		if k == "ID" || k == "ID_LIKE" {
			for _, w := range strings.Fields(strings.Trim(v, `"'`)) {
				if w == name || name == "debian" && w == "ubuntu" || name == "rhel" && (w == "centos" || w == "fedora") {
					return true
				}
			}
		}
	}
	return false
}

// System is the name of the system, for the screen.
func (h *Host) System() string {
	b, _ := h.Read("/etc/os-release")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return printable(strings.Trim(v, `"'`), 60)
		}
	}
	return "Linux"
}

func printable(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r > 0x7e {
			return -1
		}
		return r
	}, s)
	if len(s) > limit {
		s = s[:limit]
	}
	return s
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

const selinux = "security.selinux"

func label(path string) string {
	buf := make([]byte, 512)
	n, err := syscall.Getxattr(path, selinux, buf)
	if err != nil || n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// attrs are kept when a file is replaced.
type attrs struct {
	Mode  uint32 `json:"mode"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	MTime int64  `json:"mtime,omitempty"`
	Label string `json:"label,omitempty"`
}

func attrsOf(path string, info os.FileInfo) attrs {
	a := attrs{Mode: uint32(info.Mode().Perm()), MTime: info.ModTime().Unix(), Label: label(path)}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		a.UID, a.GID = int(st.Uid), int(st.Gid)
	}
	return a
}

// put replaces a file in one step: the old content or the new one is there,
// never a part of it.
func put(path string, data []byte, a attrs) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".hostaudit-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Chown(a.UID, a.GID)
	}
	if err == nil {
		err = f.Chmod(os.FileMode(a.Mode).Perm())
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if a.Label != "" {
		if err := syscall.Setxattr(tmp, selinux, []byte(a.Label), 0); err != nil {
			return fmt.Errorf("cannot keep the SELinux label of %s: %w", path, err)
		}
	}
	if a.MTime > 0 {
		t := time.Unix(a.MTime, 0)
		if err := os.Chtimes(tmp, t, t); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- folder of a file written by this package
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// safeDir refuses a folder that another account could change under the agent.
func safeDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is not reserved to the administrator", dir)
	}
	return nil
}
