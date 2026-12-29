package fix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agent/internal/collectors"
	"agent/internal/safefs"
)

// The files of a site belong to an account that anyone may have taken over: a
// link put there would have root read or write somewhere else. They are read
// and written by a second process that first gives up every right but those of
// that account.

const (
	codeAbsent  = 3
	codeChanged = 4
)

// siteWrite is what the second process receives.
type siteWrite struct {
	Before string `json:"before"` // sum of the present content, "" when the file is not there
	Data   []byte `json:"data"`
	Mode   uint32 `json:"mode"`
	Remove bool   `json:"remove"`
}

func asAccount(ctx context.Context, uid, gid int, op, path string, in []byte) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, "/proc/self/exe", "site-file", strconv.Itoa(uid), strconv.Itoa(gid), op, path) // #nosec G204 -- this very program
	c.Env, c.Dir, c.Stdin = []string{"PATH=/usr/bin:/bin"}, "/", bytes.NewReader(in)
	var out bytes.Buffer
	c.Stdout = &out
	err := c.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return nil, exit.ExitCode(), nil
	}
	return out.Bytes(), 0, err
}

// SiteFile is the second process: <uid> <gid> read|write <path>.
func SiteFile(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 4 || !filepath.IsAbs(args[3]) {
		return 2
	}
	uid, err1 := strconv.Atoi(args[0])
	gid, err2 := strconv.Atoi(args[1])
	if err1 != nil || err2 != nil || uid < 0 || gid < 0 || !become(uid, gid) {
		return 2
	}
	path := args[3]
	cur, a, err := readOwned(path)
	absent := errors.Is(err, fs.ErrNotExist)
	switch {
	case absent && args[2] == "read":
		return codeAbsent
	case err != nil && !absent:
		return 1
	case args[2] == "read":
		if _, err := out.Write(cur); err != nil {
			return 1
		}
		return 0
	case args[2] != "write":
		return 2
	}
	var w siteWrite
	if json.NewDecoder(io.LimitReader(in, 2*maxFile)).Decode(&w) != nil {
		return 2
	}
	if absent != (w.Before == "") || !absent && sum(cur) != w.Before {
		return codeChanged
	}
	if w.Remove {
		err = os.Remove(path)
	} else {
		err = put(path, w.Data, attrs{Mode: w.Mode, UID: uid, GID: gid, Label: a.Label})
	}
	if err != nil {
		return 1
	}
	return 0
}

// become gives up root for good.
func become(uid, gid int) bool {
	if os.Geteuid() != 0 {
		return os.Geteuid() == uid
	}
	if syscall.Setgroups([]int{gid}) != nil || syscall.Setresgid(gid, gid, gid) != nil || syscall.Setresuid(uid, uid, uid) != nil {
		return false
	}
	return os.Getuid() == uid && os.Geteuid() == uid && (uid == 0 || syscall.Setuid(0) != nil)
}

// readOwned reads a regular file of this account, never through a link.
func readOwned(path string) ([]byte, attrs, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) // #nosec G304 -- opened with the rights of the account
	if err != nil {
		return nil, attrs{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, attrs{}, err
	}
	a := attrsOf(path, info)
	if !info.Mode().IsRegular() || a.UID != os.Geteuid() || info.Size() > maxFile {
		return nil, attrs{}, errors.New("not a file of this account")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = errors.New("too large")
	}
	return b, a, err
}

// owned finds the real place of a file of a site and its account. The folder of
// the site and the file must have the same owner.
func (h *Host) owned(dir, path string) (real string, a attrs, err error) {
	unsafe := reasonError("site_file_unsafe")
	if real, err = filepath.EvalSymlinks(h.abs(path)); err != nil {
		return "", a, unsafe
	}
	if !safefs.IsRealDir(h.files(), dir) {
		return "", a, unsafe // the folder itself was replaced by a link
	}
	home, herr := filepath.EvalSymlinks(h.abs(dir))
	releases, rerr := filepath.EvalSymlinks(h.abs(collectors.ReleasesFolder(h.files(), dir)))
	rel, lerr := filepath.Rel(h.abs(dir), h.abs(path))
	if herr != nil || rerr != nil || lerr != nil {
		return "", a, unsafe
	}
	// Links lead only to the folder shared by the releases of the application.
	straight := real == filepath.Join(home, rel)
	if !straight && !strings.HasPrefix(real, releases+"/") {
		return "", a, unsafe
	}
	info, err := os.Lstat(real)
	folder, derr := os.Stat(h.abs(dir))
	if err != nil || derr != nil || !info.Mode().IsRegular() {
		return "", a, unsafe
	}
	a = attrsOf(real, info)
	owner := attrsOf(h.abs(dir), folder)
	if a.UID != owner.UID || a.UID != 0 && a.GID == 0 {
		return "", a, unsafe
	}
	if a.UID == 0 { // a site kept by root: no link at all, and no other account may change its folders
		if !straight {
			return "", a, unsafe
		}
		for d := filepath.Dir(real); ; d = filepath.Dir(d) {
			if safeDir(d) != nil {
				return "", a, unsafe
			}
			if d == "/" || d == filepath.Clean(h.Root) {
				break
			}
		}
	}
	return real, a, nil
}

func (h *Host) account(ctx context.Context, a attrs, op, path string, w *siteWrite) ([]byte, error) {
	var in []byte
	if w != nil {
		in, _ = json.Marshal(w) // plain fields only
	}
	out, code, err := h.AsAccount(ctx, a.UID, a.GID, op, path, in)
	switch {
	case err != nil:
		return nil, err
	case code == codeAbsent:
		return nil, fs.ErrNotExist
	case code == codeChanged:
		return nil, fmt.Errorf("%s: %w", path, errModified)
	case code != 0:
		return nil, reasonError("site_file_unsafe")
	}
	return out, nil
}

// errRemove is given by the change of a file of a site to remove it.
var errRemove = errors.New("remove this file")

// SiteChange rewrites a file of a site. mode 0 keeps its rights.
func (t *Tx) SiteChange(ctx context.Context, dir, path string, mode uint32, change func(old []byte) ([]byte, error)) error {
	real, a, err := t.owned(dir, path)
	if err != nil {
		return err
	}
	old, err := t.account(ctx, a, "read", real, nil)
	if err != nil {
		return err
	}
	data, err := change(old)
	remove := errors.Is(err, errRemove)
	if err != nil && !remove {
		return err
	}
	w := &siteWrite{Before: sum(old), Data: data, Mode: a.Mode, Remove: remove}
	if mode != 0 {
		w.Mode = mode
	}
	after := ""
	if !w.Remove {
		after = sum(data)
	}
	name := fmt.Sprintf("%s.%d.%s", t.rec.ID, len(t.rec.Steps)+1, strings.TrimPrefix(filepath.Base(real), "."))
	if err := put(filepath.Join(t.j.dir, name), old, attrs{Mode: 0o600, UID: os.Geteuid(), GID: os.Getegid()}); err != nil {
		return err
	}
	if err := t.note(&Step{Op: opSite, Path: real, Copy: name, Before: sum(old), After: after, Attrs: &a}); err != nil {
		return err
	}
	_, err = t.account(ctx, a, "write", real, w)
	return err
}

// restoreSite puts the copy of a file of a site back.
func (h *Host) restoreSite(ctx context.Context, dir string, s *Step) error {
	if s.Attrs == nil || s.Copy != filepath.Base(s.Copy) || !filepath.IsAbs(s.Path) {
		return errors.New("invalid copy in the journal")
	}
	old, _, err := readRegular(filepath.Join(dir, s.Copy))
	if err != nil {
		return err
	}
	if sum(old) != s.Before {
		return fmt.Errorf("the copy of %s is damaged", s.Path)
	}
	cur, err := h.account(ctx, *s.Attrs, "read", s.Path, nil)
	now := ""
	if err == nil {
		now = sum(cur)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if now == s.Before && s.After != s.Before {
		return nil // the change was never made
	}
	if now != s.After {
		return fmt.Errorf("%s: %w", s.Path, errModified)
	}
	_, err = h.account(ctx, *s.Attrs, "write", s.Path, &siteWrite{Before: now, Data: old, Mode: s.Attrs.Mode})
	return err
}

func ownAddresses() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}
