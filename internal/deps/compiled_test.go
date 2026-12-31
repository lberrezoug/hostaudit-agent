package deps

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

type part struct {
	name string
	body []byte
}

// program writes a 64-bit program holding these parts.
func program(parts ...part) []byte {
	names := []byte{0}
	body := make([]byte, 64)
	heads := make([]byte, 64) // the first one is empty
	add := func(name string, b []byte) {
		h := make([]byte, 64)
		binary.LittleEndian.PutUint32(h, uint32(len(names)))
		binary.LittleEndian.PutUint32(h[4:], 1)
		binary.LittleEndian.PutUint64(h[24:], uint64(len(body)))
		binary.LittleEndian.PutUint64(h[32:], uint64(len(b)))
		names = append(append(names, name...), 0)
		body = append(body, b...)
		heads = append(heads, h...)
	}
	for _, p := range parts {
		add(p.name, p.body)
	}
	add(".shstrtab", append(slices.Clone(names), ".shstrtab\x00"...))
	copy(body, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint64(body[40:], uint64(len(body)))
	binary.LittleEndian.PutUint16(body[58:], 64)
	binary.LittleEndian.PutUint16(body[60:], uint16(len(heads)/64))
	binary.LittleEndian.PutUint16(body[62:], uint16(len(heads)/64-1))
	return append(body, heads...)
}

func buildInfo(version, list string) []byte {
	b := make([]byte, 32)
	copy(b, "\xff Go buildinf:")
	b[14], b[15] = 8, 2
	for _, s := range []string{version, strings.Repeat("x", 16) + list + strings.Repeat("y", 16)} {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	return b
}

func packed(s string) []byte {
	var b bytes.Buffer
	z := zlib.NewWriter(&b)
	_, _ = z.Write([]byte(s))
	_ = z.Close()
	return b.Bytes()
}

func readProgram(b []byte) Compiled {
	left := int64(ProgramBudget)
	return ReadCompiled(context.Background(), fstest.MapFS{"opt/app": {Data: b, Mode: 0o755}}, "opt/app", &left)
}

func has(r Result, name, version string) bool {
	return slices.ContainsFunc(r.Packages, func(p Package) bool { return p.Name == HashName(name) && p.Version == version })
}

const goList = "path\tacme/shop\nmod\tacme/shop\t(devel)\t\ndep\tgithub.com/gin-gonic/gin\tv1.7.0\th1:x=\ndep\tgit.acme.dz/secret\tv0.1.0\n=>\t./secret\t\t\n" +
	"dep\texample.org/old\tv1.0.0\n=>\texample.org/new\tv1.2.0\th1:y=\n"

func TestGoProgramTellsItsPackages(t *testing.T) {
	names := "net/http.(*Server).Serve\x00net/http/server.go\x00html/template.go\x00golang.org/x/crypto/bcrypt.Hash\x00slices.Sort[go.shape.[]golang.org/x/net/html.Node]\x00" +
		"net/acme/bank.Pay\x00acme/shop.main\x00git.acme.dz/secret.Key\x00crypto/tls.init\x00"
	c := readProgram(program(part{".go.buildinfo", buildInfo("go1.23.4", goList+"dep\tnet/acme\tv1.0.0\th1:z=\n")}, part{".gopclntab", []byte(names)}))
	if c.Language != "go" || c.Version != "1.23.4" || c.Deps.Status != StatusOK || c.Deps.Private != 1 || c.Deps.Invalid != 0 {
		t.Fatalf("%+v", c)
	}
	if !has(c.Deps, "stdlib", "1.23.4") || !has(c.Deps, "github.com/gin-gonic/gin", "v1.7.0") || !has(c.Deps, "example.org/new", "v1.2.0") || len(c.Deps.Packages) != 4 {
		t.Errorf("packages: %+v", c.Deps.Packages)
	}
	if want := []string{"crypto/tls", "golang.org/x/crypto/bcrypt", "net/http", "slices"}; !slices.Equal(c.Linked, want) {
		t.Errorf("linked %v, want %v", c.Linked, want)
	}
}

func TestGoReleases(t *testing.T) {
	for version, want := range map[string]string{"go1.22": "1.22.0", "go1.22.3": "1.22.3", "go1.24rc1": "1.24.0-rc1", "go1.25.1 X:jsonv2": "1.25.1", "go1.23.4-acme": "1.23.4", "devel go1.25-abc": ""} {
		c := readProgram(program(part{".go.buildinfo", buildInfo(version, goList)}))
		if c.Version != want || (c.Deps.Invalid == 1) != (want == "") {
			t.Errorf("%s: %q, invalid %d", version, c.Version, c.Deps.Invalid)
		}
	}
}

func TestPublicGoProgramIsComparedToo(t *testing.T) {
	c := readProgram(program(part{".go.buildinfo", buildInfo("go1.24.1", "path\tgithub.com/traefik/traefik/v3/cmd\nmod\tgithub.com/traefik/traefik/v3\tv3.1.0\th1:x=\n")}))
	if !has(c.Deps, "github.com/traefik/traefik/v3", "v3.1.0") {
		t.Errorf("%+v", c.Deps)
	}
}

func TestRealGoProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Skip(err)
	}
	c := readProgram(b)
	if c.Language != "go" || c.Version == "" {
		t.Fatalf("%q %q", c.Language, c.Version)
	}
	if !slices.Contains(c.Linked, "archive/zip") || slices.Contains(c.Linked, "net/smtp") {
		t.Errorf("linked %v", c.Linked)
	}
}

func TestRustProgram(t *testing.T) {
	list := `{"packages":[{"name":"time","version":"0.1.43","source":"crates.io"},{"name":"cc","version":"1.0.0","source":"crates.io","kind":"build"},
		{"name":"acme-secret","version":"0.1.0","source":"local","root":true},{"name":"fork","version":"0.1.0","source":"git"}]}`
	c := readProgram(program(part{".dep-v0", packed(list)}, part{".comment", []byte("GCC: 12\x00rustc version 1.80.1 (abc)\x00")}))
	if c.Language != "rust" || c.Version != "1.80.1" || len(c.Deps.Packages) != 1 || !has(c.Deps, "time", "0.1.43") || c.Deps.Private != 2 {
		t.Errorf("%+v", c)
	}
	path := "x/rustc/" + strings.Repeat("a1", 20) + "/library/core"
	far := append(bytes.Repeat([]byte{'z'}, scanPiece-20), path...) // across two pieces
	if c := readProgram(program(part{".rodata", far})); c.Language != "rust" || c.Deps.Status != StatusMissing {
		t.Errorf("%+v", c)
	}
	large := append([]byte(path), make([]byte, maxRustText+10)...) // the start is enough
	if c := readProgram(program(part{".rodata", large})); c.Language != "rust" {
		t.Error("a large program is not recognised")
	}
	if c := readProgram(program(part{".rodata", []byte("plain C")})); c.Language != "" {
		t.Errorf("%+v", c)
	}
}

func TestHostilePrograms(t *testing.T) {
	huge := program(part{".dep-v0", packed(strings.Repeat(" ", maxDepList+10))})
	if c := readProgram(huge); c.Deps.Status != StatusTooLarge {
		t.Errorf("bomb: %+v", c.Deps)
	}
	good := program(part{".go.buildinfo", buildInfo("go1.23.4", goList)})
	for _, at := range []int{40, 47, 58, 60, 62} { // table, its size, the place of the names
		b := slices.Clone(good)
		for i := at; i < at+2; i++ {
			b[i] = 0xff
		}
		readProgram(b)
	}
	cut := buildInfo("go1.23.4", goList)
	cut[32] = 0xff
	if c := readProgram(program(part{".go.buildinfo", cut})); c.Language != "go" || c.Deps.Status != StatusInvalid {
		t.Errorf("%+v", c)
	}
}

func FuzzReadCompiled(f *testing.F) {
	f.Add(program(part{".go.buildinfo", buildInfo("go1.23.4", goList)}, part{".gopclntab", []byte("net/http.Get\x00")}))
	f.Add(program(part{".dep-v0", packed(`{"packages":[]}`)}))
	f.Fuzz(func(_ *testing.T, b []byte) { readProgram(b) })
}

func FuzzReadJars(f *testing.F) {
	f.Add(jar(map[string]string{"META-INF/maven/a/b/pom.properties": "groupId=a\nartifactId=b\nversion=1\n"}))
	f.Fuzz(func(_ *testing.T, b []byte) {
		left := int64(JarBudget)
		ReadJars(context.Background(), fstest.MapFS{"a.jar": {Data: b}}, []string{"a.jar"}, &left)
	})
}
