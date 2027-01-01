package collectors

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"agent/internal/safefs"
)

// The settings of PostgreSQL, read from its files as the account that runs it: no
// connection, no query. Names of databases and accounts are never kept.

const (
	maxPgFile  = 1 << 20
	maxPgFiles = 200  // with the files included, for one server
	maxPgDepth = 10   // like PostgreSQL itself
	maxPgRules = 5000 // these two for all the servers together
	maxPgBytes = 32 << 20
)

type pgFiles struct {
	ctx   context.Context
	fsys  fs.FS
	who   account
	left  int    // files
	bytes *int64 // and what they hold
	rules *int   // still to keep
}

// read follows the links an administrator made, never further than the account may read.
func (p *pgFiles) read(name string) ([]byte, error) {
	if err := p.ctx.Err(); err != nil {
		return nil, err
	}
	if p.left--; p.left < 0 || *p.bytes <= 0 {
		return nil, safefs.ErrLimit
	}
	real, err := safefs.Resolve(p.fsys, name)
	if err != nil {
		return nil, err
	}
	if !p.who.reads(p.fsys, real) {
		return nil, fs.ErrPermission
	}
	b, err := safefs.ReadFile(p.fsys, real, maxPgFile)
	*p.bytes -= int64(len(b))
	return b, err
}

// list gives the files of a folder that end with suffix, those PostgreSQL reads for "include_dir".
func (p *pgFiles) list(dir, suffix string) ([]string, error) {
	real, err := safefs.Resolve(p.fsys, dir)
	if err != nil {
		return nil, err
	}
	if !p.who.reads(p.fsys, real) {
		return nil, fs.ErrPermission
	}
	entries, err := safefs.ReadDir(p.fsys, real, maxPgFiles)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), suffix) && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, path.Join(real, e.Name()))
		}
	}
	return out, nil
}

// beside gives the path of a file named in another one.
func beside(file, name string) string {
	if strings.HasPrefix(name, "/") {
		return strings.TrimPrefix(path.Clean(name), "/")
	}
	return path.Join(path.Dir(file), name)
}

// pgWanted are the only settings kept: the others may hold a password.
var pgWanted = map[string]bool{"hba_file": true, "shared_buffers": true, "unix_socket_permissions": true}

var pgSetting = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_.]*)(?:\s*=\s*|\s+)('(?:[^'\\]|''|\\.)*'|[^\s#']+)\s*(?:#.*)?$`)

// settings reads a postgresql.conf and the files it includes; the last value wins
// (https://www.postgresql.org/docs/current/config-setting.html).
func (p *pgFiles) settings(name string, depth int, out map[string]string) error {
	b, err := p.read(name)
	if err != nil {
		return err
	}
	if depth > maxPgDepth {
		return safefs.ErrLimit
	}
	for _, l := range strings.Split(string(b), "\n") {
		m := pgSetting.FindStringSubmatch(strings.TrimRight(l, "\r"))
		if m == nil {
			continue
		}
		key, value := strings.ToLower(m[1]), pgUnquote(m[2])
		switch key {
		case "include", "include_if_exists":
			if err := p.settings(beside(name, value), depth+1, out); err != nil && (key == "include" || !errors.Is(err, fs.ErrNotExist)) {
				return err
			}
		case "include_dir":
			files, err := p.list(beside(name, value), ".conf")
			if err != nil {
				return err
			}
			for _, f := range files {
				if err := p.settings(f, depth+1, out); err != nil {
					return err
				}
			}
		default:
			if pgWanted[key] {
				out[key] = value
			}
		}
	}
	return nil
}

func pgUnquote(s string) string {
	if len(s) < 2 || s[0] != '\'' {
		return s
	}
	return strings.NewReplacer("''", "'", `\'`, "'", `\\`, `\`).Replace(s[1 : len(s)-1])
}

var pgSize = regexp.MustCompile(`^(\d{1,15})\s*(B|kB|MB|GB|TB)?$`)

// pgMegabytes reads a size; without a unit it counts blocks of 8 kB.
func pgMegabytes(s string) (int, bool) {
	m := pgSize.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	unit := map[string]int64{"": 8 << 10, "B": 1, "kB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40}[m[2]]
	if err != nil || n > (1<<62)/unit {
		return 0, false
	}
	return int(n * unit >> 20), true
}

// hbaToken is one word; a quoted one loses its special meaning.
type hbaToken struct {
	text   string
	quoted bool
}

func (t hbaToken) is(word string) bool { return !t.quoted && t.text == word }

// hbaFields cuts a line of pg_hba.conf in fields, each a list separated by commas.
func hbaFields(l string) [][]hbaToken {
	var fields [][]hbaToken
	var word strings.Builder
	started, quoted, inside, comma := false, false, false, false
	end := func() {
		if !started {
			return
		}
		t := hbaToken{word.String(), quoted}
		if comma && len(fields) > 0 {
			fields[len(fields)-1] = append(fields[len(fields)-1], t)
		} else {
			fields = append(fields, []hbaToken{t})
		}
		word.Reset()
		started, quoted, comma = false, false, false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case inside && c == '"' && i+1 < len(l) && l[i+1] == '"':
			word.WriteByte('"')
			i++
		case c == '"':
			inside, started, quoted = !inside, true, true
		case inside:
			word.WriteByte(c)
		case c == '#':
			end()
			return fields
		case c == ',':
			end()
			comma = true
		case c == ' ' || c == '\t' || c == '\r':
			end()
		default:
			started = true
			word.WriteByte(c)
		}
	}
	end()
	return fields
}

// hbaRule is one line: who may come in, and how.
type hbaRule struct {
	kind        string // "local", "host", "hostssl"...
	everyone    bool   // every database and every account
	replication bool
	all, here   bool // every address; the addresses of the server itself
	near        bool // those of its networks, the server itself included
	named       bool // the name of a machine: which one is not known
	known       bool // the address is a network
	net         netip.Prefix
	method      string
	certificate bool // asks for a certificate besides the method
}

var hbaKinds = []string{"local", "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc"}

// access reads a pg_hba.conf and the files it includes, in order
// (https://www.postgresql.org/docs/current/auth-pg-hba-conf.html). PostgreSQL refuses a
// file with a line it cannot read, and keeps the rules it had: they are then not known.
func (p *pgFiles) access(name string, depth int) ([]hbaRule, error) {
	b, err := p.read(name)
	if err != nil {
		return nil, err
	}
	if depth > maxPgDepth {
		return nil, safefs.ErrLimit
	}
	var out []hbaRule
	for _, l := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\\\n", ""), "\n") {
		f := hbaFields(l)
		if len(f) == 0 {
			continue
		}
		kind := f[0][0]
		if len(f) == 2 && (kind.is("include") || kind.is("include_if_exists") || kind.is("include_dir")) {
			files := []string{beside(name, f[1][0].text)}
			if kind.text == "include_dir" {
				if files, err = p.list(files[0], ".conf"); err != nil {
					return nil, err
				}
			}
			for _, file := range files {
				more, err := p.access(file, depth+1)
				if err != nil && (kind.text != "include_if_exists" || !errors.Is(err, fs.ErrNotExist)) {
					return nil, err
				}
				out = append(out, more...)
			}
			continue
		}
		r, ok := hbaLine(f)
		if *p.rules--; !ok || *p.rules < 0 {
			return nil, errHba
		}
		out = append(out, r)
	}
	return out, nil
}

var errHba = errors.New("pg_hba.conf could not be read")

func hbaLine(f [][]hbaToken) (hbaRule, bool) {
	r := hbaRule{kind: f[0][0].text}
	if !slices.Contains(hbaKinds, r.kind) || len(f) < 4 {
		return r, false
	}
	any := func(list []hbaToken) bool {
		return slices.ContainsFunc(list, func(t hbaToken) bool { return t.is("all") })
	}
	r.everyone = any(f[1]) && any(f[2])
	r.replication = slices.ContainsFunc(f[1], func(t hbaToken) bool { return t.is("replication") })
	rest := f[3:]
	if r.kind != "local" {
		at := rest[0][0]
		rest = rest[1:]
		switch {
		case at.is("all"):
			r.all = true
		case at.is("samehost") || at.text == "localhost":
			r.here = true
		case at.is("samenet"):
			r.near = true
		default:
			if prefix, err := netip.ParsePrefix(at.text); err == nil {
				r.net, r.known = prefix.Masked(), true
			} else if addr, err := netip.ParseAddr(at.text); err == nil {
				if len(rest) == 0 { // the mask is the next field
					return r, false
				}
				bits, ok := maskBits(rest[0][0].text)
				prefix, err := addr.Prefix(bits)
				if !ok || err != nil {
					return r, false
				}
				r.net, r.known, rest = prefix, true, rest[1:]
			} else {
				r.named = true
			}
			if r.known {
				r.all = r.net.Bits() == 0
				r.here = r.net.Bits() >= 8 && r.net.Addr().Is4() && r.net.Addr().IsLoopback() || r.net.Addr() == netip.IPv6Loopback() && r.net.Bits() == 128
			}
		}
	}
	if len(rest) == 0 {
		return r, false
	}
	r.method = rest[0][0].text
	for _, option := range rest[1:] {
		for _, t := range option {
			r.certificate = r.certificate || t.text == "clientcert=verify-ca" || t.text == "clientcert=verify-full" || t.text == "clientcert=1"
		}
	}
	return r, true
}

func maskBits(s string) (int, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return 0, false
	}
	bits := 0
	ended := false
	for _, b := range a.AsSlice() {
		for i := 7; i >= 0; i-- {
			one := b>>i&1 == 1
			if one && ended {
				return 0, false
			}
			if ended = !one; one {
				bits++
			}
		}
	}
	return bits, true
}

// hides tells whether r takes every connection that other could have taken: only the
// first line that fits a connection counts.
func (r hbaRule) hides(other hbaRule) bool {
	if !r.everyone || other.replication || (r.kind != other.kind && (r.kind != "host" || other.kind == "local")) {
		return false
	}
	switch {
	case r.kind == "local":
		return true
	case r.known && other.known:
		return r.net.Bits() <= other.net.Bits() && r.net.Contains(other.net.Addr())
	case r.known: // "0.0.0.0/0" leaves the addresses of IPv6
		return false
	}
	return r.all
}

// hbaVerdict is what a whole file allows.
type hbaVerdict struct {
	local   bool // a program of the server comes in without a password
	doubt   bool // perhaps: by the name of a machine, which may be this one
	outside bool // another machine does
	anyone  bool // every address may try
}

// judge looks at the lines that count. socket: the local socket is open to every
// account; tcp: the server listens on a port.
func judge(rules []hbaRule, socket, tcp bool, inner []netip.Prefix) hbaVerdict {
	var v hbaVerdict
	for i, r := range rules {
		if r.method == "reject" || (r.kind != "local" && !tcp) || slices.ContainsFunc(rules[:i], func(before hbaRule) bool { return before.hides(r) }) {
			continue
		}
		free := r.method == "trust" && !r.certificate
		if r.kind == "local" {
			v.local = v.local || (free && socket)
			continue
		}
		v.anyone = v.anyone || (r.all && r.method != "cert" && !r.certificate)
		if !free {
			continue
		}
		boxes := r.known && slices.ContainsFunc(inner, func(p netip.Prefix) bool {
			return p.Bits() <= r.net.Bits() && p.Contains(r.net.Addr())
		})
		v.local = v.local || r.all || r.here || r.near || boxes
		v.doubt = v.doubt || r.named
		v.outside = v.outside || (!r.here && !boxes)
	}
	return v
}

var pgNumber = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+|\d+)$`)

var pgMajor = regexp.MustCompile(`^(\d{2}|9\.\d)$`)

// postgres fills the facts of one server of PostgreSQL. p.cwd is its data folder: it
// works from there, whatever the way it was started.
func (r *storeReader) postgres(p *runProc, f map[string]any) {
	outside, seen := f["outside"].(bool)
	f["open_local"], f["any_address"], f["open"], f["shared_buffers_mb"] = nil, nil, nil, nil
	if seen && !outside {
		f["any_address"], f["open"] = false, false
	}
	files := &pgFiles{ctx: r.ctx, fsys: r.d.FS, who: p.who, left: maxPgFiles, bytes: &r.left, rules: &r.rules}
	if p.cwd == "" {
		return
	}
	if b, err := files.read(p.cwd + "/PG_VERSION"); err == nil && pgMajor.MatchString(strings.TrimSpace(string(b))) {
		major := strings.TrimSpace(string(b))
		_, own, found := r.packages.pkg(func(i installed) bool {
			return i.name == "postgresql-"+major || i.name == "postgresql-server" || i.name == "postgresql"+major+"-server"
		})
		from(f, major, own && found && systemTools.MatchString(p.exe))
	}
	given := p.given()
	conf := p.cwd + "/postgresql.conf"
	if c, ok := given["config_file"]; ok {
		conf = beside(p.cwd+"/x", c)
	}
	set := map[string]string{}
	err := files.settings(conf, 0, set)
	if err == nil {
		if err = files.settings(p.cwd+"/postgresql.auto.conf", 0, set); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	}
	if err != nil {
		return
	}
	for k, v := range given {
		if pgWanted[k] {
			set[k] = v
		}
	}
	f["shared_buffers_mb"] = 128 // the value when nothing is written
	if v, ok := set["shared_buffers"]; ok {
		f["shared_buffers_mb"] = nil
		if mb, ok := pgMegabytes(v); ok {
			f["shared_buffers_mb"] = mb
		}
	}
	if !seen {
		return
	}
	hba := p.cwd + "/pg_hba.conf"
	if v := set["hba_file"]; v != "" {
		hba = beside(p.cwd+"/x", v)
	}
	rules, err := files.access(hba, 0)
	if err != nil {
		return
	}
	socket := true
	if v, ok := set["unix_socket_permissions"]; ok {
		n, err := strconv.ParseUint(v, 0, 32) // like PostgreSQL: 0770 is octal, 770 is not
		if err != nil || !pgNumber.MatchString(v) {
			return
		}
		socket = n&2 != 0 // to connect, the right to write (unix(7))
	}
	v := judge(rules, socket, len(p.ports) > 0, r.inner)
	f["open"], f["any_address"] = outside && v.outside, outside && v.anyone
	if v.local || !v.doubt {
		f["open_local"] = v.local
	}
}

// given reads the settings on the command line of PostgreSQL: "-c name=value", "--name=value", "-B value", "-D folder".
func (p *runProc) given() map[string]string {
	out := map[string]string{}
	for i := 1; i < len(p.args); i++ {
		a := p.args[i]
		switch {
		case strings.HasPrefix(a, "--"):
			a = a[2:]
		case a == "-c" && i+1 < len(p.args):
			i++
			a = p.args[i]
		case strings.HasPrefix(a, "-c"):
			a = a[2:]
		case a == "-B" && i+1 < len(p.args):
			i++
			a = "shared_buffers=" + p.args[i]
		default:
			continue
		}
		if k, v, ok := strings.Cut(a, "="); ok {
			k = strings.ToLower(strings.ReplaceAll(k, "-", "_"))
			if pgWanted[k] || k == "config_file" {
				out[k] = v
			}
		}
	}
	return out
}
