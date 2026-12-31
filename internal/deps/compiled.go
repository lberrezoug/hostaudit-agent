package deps

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"

	"agent/internal/privacy"
	"agent/internal/safefs"
)

// Programs compiled from Go or Rust say what they were made of. Any account can
// run a program with a header made to harm its reader: only the few fields needed
// are read here, each within a bound, and debug/elf, which is not made for that, is not used.

const (
	maxSections  = 4096
	maxNameTable = 1 << 20
	maxBuildInfo = 4 << 20
	maxDepList   = 8 << 20
	maxFuncNames = 128 << 20 // read by pieces, never held
	maxRustText  = 8 << 20   // read by pieces, never held
	// ProgramBudget is what may be looked through for all the programs of a server.
	ProgramBudget = 2 << 30
	scanPiece     = 1 << 20
	maxLinked     = 500
)

var (
	goRelease   = regexp.MustCompile(`^go(\d{1,2}\.\d{1,3})(\.\d{1,3})?((?:rc|beta)\d{1,2})?(?:[-+ ].*)?$`)
	goName      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/-]*$`)
	goPart      = regexp.MustCompile(`^(golang\.org/x/)?[a-z0-9]+(/[a-z0-9]+)*$`)
	crateName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	rustComment = regexp.MustCompile(`rustc version (\d{1,2}\.\d{1,3}\.\d{1,3})`)
	rustPath    = regexp.MustCompile(`/rustc/[0-9a-f]{40}/`)
	// First folder of the packages of Go itself.
	goOwn = map[string]bool{"archive": true, "bufio": true, "bytes": true, "cmp": true, "compress": true, "container": true, "context": true, "crypto": true, "database": true,
		"debug": true, "embed": true, "encoding": true, "errors": true, "expvar": true, "flag": true, "fmt": true, "go": true, "hash": true, "html": true, "image": true, "index": true,
		"io": true, "iter": true, "log": true, "maps": true, "math": true, "mime": true, "net": true, "os": true, "path": true, "plugin": true, "reflect": true, "regexp": true, "runtime": true,
		"slices": true, "sort": true, "strconv": true, "structs": true, "strings": true, "sync": true, "syscall": true, "testing": true, "text": true, "time": true, "unicode": true, "unique": true, "weak": true}
)

// Compiled is what a program compiled from Go or Rust tells about itself.
type Compiled struct {
	Language string // "go", "rust", or "" when it is neither
	Version  string // of the compiler, "" when not told
	Deps     Result
	// Linked are the packages of Go itself and of golang.org/x present in the
	// program: a flaw often concerns one of them only. nil when not known.
	Linked []string
}

// Replaced tells of a program whose file was changed since it was started: what
// runs is known by the new file, but not what it is made of.
func (c Compiled) Replaced() Compiled {
	return Compiled{Language: c.Language, Deps: failed(c.Deps.Ecosystem, StatusUnreadable)}
}

// ReadCompiled reads a program for a 64-bit little-endian machine; nothing is run.
// left is what may still be looked through; at 0, a program may have been missed.
func ReadCompiled(ctx context.Context, fsys fs.FS, name string, left *int64) Compiled {
	real, err := safefs.Resolve(fsys, name)
	if err != nil {
		return Compiled{}
	}
	file, err := safefs.Open(fsys, real)
	if err != nil {
		return Compiled{}
	}
	defer file.Close() // #nosec G104 -- read only
	in, ok := file.(io.ReaderAt)
	if !ok {
		return Compiled{}
	}
	at := &limited{ctx, in, left}
	parts := elfSections(at)
	if s, found := parts[".go.buildinfo"]; found {
		return goProgram(at, parts, s)
	}
	return rustProgram(at, parts)
}

// limited stops the reading with the time or the budget.
type limited struct {
	ctx  context.Context
	r    io.ReaderAt
	left *int64
}

func (l *limited) ReadAt(p []byte, off int64) (int, error) {
	if err := l.ctx.Err(); err != nil {
		*l.left = 0
		return 0, err
	}
	if *l.left -= int64(len(p)); *l.left <= 0 {
		*l.left = 0
		return 0, errTooMany
	}
	return l.r.ReadAt(p, off)
}

type section struct{ off, size int64 }

func (s section) read(at io.ReaderAt, max int64) ([]byte, error) {
	if s.size > max {
		return nil, errTooMany
	}
	b := make([]byte, s.size)
	if n, err := at.ReadAt(b, s.off); int64(n) != s.size {
		return nil, err
	}
	return b, nil
}

// elfSections lists the parts of a 64-bit little-endian program that hold bytes
// (elf(5)); nil for anything else.
func elfSections(at io.ReaderAt) map[string]section {
	head := make([]byte, 64)
	if n, _ := at.ReadAt(head, 0); n != 64 || string(head[:6]) != "\x7fELF\x02\x01" {
		return nil
	}
	le := binary.LittleEndian
	table, entry, count, names := le.Uint64(head[40:]), int64(le.Uint16(head[58:])), int64(le.Uint16(head[60:])), int64(le.Uint16(head[62:]))
	const top = 1 << 40
	if entry != 64 || count == 0 || count > maxSections || names >= count || table > top {
		return nil
	}
	all, err := section{int64(table), count * entry}.read(at, maxSections*64) // #nosec G115 -- bounded above
	if err != nil {
		return nil
	}
	one := func(i int64) (name uint32, kind uint32, s section, ok bool) {
		h := all[i*64:]
		off, size := le.Uint64(h[24:]), le.Uint64(h[32:])
		if off > top || size > top {
			return 0, 0, section{}, false
		}
		return le.Uint32(h), le.Uint32(h[4:]), section{int64(off), int64(size)}, true // #nosec G115 -- bounded above
	}
	_, _, where, ok := one(names)
	if !ok {
		return nil
	}
	text, err := where.read(at, maxNameTable)
	if err != nil {
		return nil
	}
	out := map[string]section{}
	for i := range count {
		name, kind, s, ok := one(i)
		if !ok || kind == 0 || kind == 8 || int64(name) >= int64(len(text)) { // SHT_NULL, SHT_NOBITS
			continue
		}
		label, _, _ := bytes.Cut(text[name:min(len(text), int(name)+64)], []byte{0})
		if _, twice := out[string(label)]; !twice {
			out[string(label)] = s
		}
	}
	return out
}

// goProgram reads the list Go leaves in each program (debug/buildinfo, format of Go 1.18 and later).
func goProgram(at io.ReaderAt, parts map[string]section, s section) Compiled {
	out := Compiled{Language: "go", Deps: failed("Go", StatusInvalid)}
	b, err := s.read(at, maxBuildInfo)
	if err != nil || len(b) < 32 || string(b[:14]) != "\xff Go buildinf:" || b[15]&2 == 0 {
		return out // before Go 1.18
	}
	version, rest, ok := goString(b[32:])
	if !ok {
		return out
	}
	text, _, ok := goString(rest)
	if !ok {
		return out
	}
	m := goRelease.FindStringSubmatch(version)
	if m != nil {
		out.Version = m[1] + firstOf(m[2], ".0")
		if m[3] != "" {
			out.Version += "-" + m[3]
		}
	}
	if len(text) < 33 || text[len(text)-17] != '\n' {
		return out // built without the list
	}
	info, err := debug.ParseBuildInfo(text[16 : len(text)-16])
	if err != nil {
		return out
	}
	c := newCollector("Go")
	c.hashAll = true
	if len(info.Deps) > MaxPackages {
		out.Deps = failed("Go", StatusTooLarge)
		return out
	}
	if out.Version == "" {
		c.r.Invalid++
	} else {
		c.add(goName, "stdlib", out.Version, false)
	}
	own := []string{info.Main.Path}
	if v := info.Main.Version; strings.HasPrefix(v, "v") && !strings.Contains(v, "+dirty") {
		c.add(goName, info.Main.Path, v, false) // a public program, such as a proxy: it has flaws of its own
	}
	for _, d := range info.Deps {
		own = append(own, d.Path)
		if d.Replace != nil {
			d = d.Replace
		}
		if d.Version == "" {
			c.r.Private++ // from a folder
			continue
		}
		c.add(goName, d.Path, d.Version, false)
	}
	out.Deps = c.result()
	for _, name := range []string{".gopclntab", ".data.rel.ro.gopclntab"} {
		if s, found := parts[name]; found {
			out.Linked = goLinked(at, s, own)
		}
	}
	return out
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func goString(b []byte) (s string, rest []byte, ok bool) {
	n, used := binary.Uvarint(b)
	if used <= 0 || n > uint64(len(b)-used) { // #nosec G115 -- used is at most len(b)
		return "", nil, false
	}
	end := used + int(n) // #nosec G115 -- bounded by len(b)
	return string(b[used:end]), b[end:], true
}

// scan hands the content over by pieces that overlap, so that nothing is cut in two.
func scan(at io.ReaderAt, s section, max, overlap int64, fn func([]byte) (more bool)) bool {
	if s.size > max {
		return false
	}
	buf := make([]byte, min(scanPiece, s.size))
	for done := int64(0); done < s.size; done += scanPiece - overlap {
		n, err := at.ReadAt(buf[:min(int64(len(buf)), s.size-done)], s.off+done)
		if err != nil && !errors.Is(err, io.EOF) {
			return false
		}
		if int64(n) != min(int64(len(buf)), s.size-done) {
			return false // the file is shorter than it says
		}
		if !fn(buf[:n]) {
			break
		}
	}
	return true
}

// goLinked lists the packages of Go itself and of golang.org/x among the names of
// the functions. own: the modules of the program, never named here.
func goLinked(at io.ReaderAt, s section, own []string) []string {
	const longest = 1024
	found := map[string]bool{}
	whole := scan(at, s, maxFuncNames, longest, func(b []byte) bool {
		for len(b) > 0 {
			var name []byte
			name, b, _ = bytes.Cut(b, []byte{0})
			if len(name) < 4 || len(name) > longest || name[0] < 'a' || name[0] > 'z' {
				continue
			}
			if bytes.HasSuffix(name, []byte(".go")) || bytes.HasSuffix(name, []byte(".s")) {
				continue // a file of the source, listed beside the functions
			}
			if i := bytes.IndexAny(name, "[("); i >= 0 {
				name = name[:i]
			}
			slash := bytes.LastIndexByte(name, '/') + 1
			dot := bytes.IndexByte(name[slash:], '.')
			if dot <= 0 || found[string(name[:slash+dot])] {
				continue
			}
			p := string(name[:slash+dot])
			first, _, _ := strings.Cut(p, "/")
			if !goPart.MatchString(p) || (first != "golang.org" && !goOwn[first]) {
				continue
			}
			if first != "golang.org" && slices.ContainsFunc(own, func(m string) bool { return p == m || strings.HasPrefix(p, m+"/") }) {
				continue // a private module may start like a package of Go
			}
			if privacy.Leaks("", p) {
				continue
			}
			found[p] = true
		}
		return len(found) <= maxLinked
	})
	if !whole || len(found) == 0 || len(found) > maxLinked {
		return nil
	}
	out := make([]string, 0, len(found))
	for p := range found {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// rustProgram recognises Rust. Its packages are only told by programs made with
// cargo-auditable (https://github.com/rust-secure-code/cargo-auditable).
func rustProgram(at io.ReaderAt, parts map[string]section) Compiled {
	out := Compiled{Deps: failed("crates.io", StatusMissing)}
	if s, found := parts[".comment"]; found {
		if b, err := s.read(at, 64<<10); err == nil {
			if m := rustComment.FindSubmatch(b); m != nil {
				out.Language, out.Version = "rust", string(m[1])
			}
		}
	}
	if s, found := parts[".dep-v0"]; found {
		out.Language = "rust"
		out.Deps = auditable(at, s)
	}
	if s, found := parts[".rodata"]; found && out.Language == "" {
		s.size = min(s.size, maxRustText) // the path is repeated all along
		scan(at, s, maxRustText, 64, func(b []byte) bool {
			if rustPath.Match(b) {
				out.Language = "rust"
			}
			return out.Language == ""
		})
	}
	if out.Language == "" {
		return Compiled{}
	}
	return out
}

func auditable(at io.ReaderAt, s section) Result {
	const eco = "crates.io"
	packed, err := s.read(at, maxDepList)
	if err != nil {
		return failed(eco, StatusTooLarge)
	}
	z, err := zlib.NewReader(bytes.NewReader(packed))
	if err != nil {
		return failed(eco, StatusInvalid)
	}
	b, err := io.ReadAll(io.LimitReader(z, maxDepList+1))
	if err != nil {
		return failed(eco, StatusInvalid)
	}
	if len(b) > maxDepList {
		return failed(eco, StatusTooLarge)
	}
	c := newCollector(eco)
	c.hashAll = true
	seen := false
	err = topLevel(b, map[string]func(*json.Decoder) error{"packages": func(dec *json.Decoder) error {
		seen = true
		return eachItem(dec, '[', func(string) error {
			if c.count++; c.count > MaxPackages {
				return errTooMany
			}
			var p struct{ Name, Version, Source, Kind string }
			if err := dec.Decode(&p); err != nil {
				return err
			}
			switch {
			case p.Kind == "build": // served to build the program and is not in it
			case p.Source != "crates.io":
				c.r.Private++
			default:
				c.add(crateName, p.Name, p.Version, false)
			}
			return nil
		})
	}})
	switch {
	case errors.Is(err, errTooMany):
		return failed(eco, StatusTooLarge)
	case err != nil || !seen:
		return failed(eco, StatusInvalid)
	}
	return c.result()
}
