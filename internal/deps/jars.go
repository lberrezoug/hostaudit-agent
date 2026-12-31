package deps

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"agent/internal/safefs"
)

const (
	maxNestedJar = 64 << 20 // a compressed archive inside another one is held in memory
	maxPom       = 64 << 10
	maxJars      = 5000
	maxJarIndex  = 16 << 20 // each entry of the index of an archive costs several times its size in memory
	// JarBudget is what may be read of the archives of one application.
	JarBudget = 512 << 20
)

var (
	pomFile   = regexp.MustCompile(`^META-INF/maven/[^/]+/[^/]+/pom\.properties$`)
	pomLine   = regexp.MustCompile(`(?m)^(groupId|artifactId|version)=([^\r\n]*?)\s*$`)
	innerJar  = regexp.MustCompile(`^(BOOT-INF/lib|WEB-INF/lib|WEB-INF/lib-provided)/[^/]+\.jar$`)
	jarName   = regexp.MustCompile(`^(.+?)-(\d[A-Za-z0-9.+_-]*)\.jar$`)
	mavenName = regexp.MustCompile(`^(\*|[A-Za-z0-9_.-]+):[A-Za-z0-9_.-]+$`)
)

// Libraries built without the file where Maven writes their name: recognised by
// the start of the name of their archive, and by the folder of their code.
var jarGroups = []struct{ start, group, folder string }{
	{"spring-boot", "org.springframework.boot", "org/springframework/boot/"},
	{"spring-security-", "org.springframework.security", "org/springframework/security/"},
	{"spring-data-", "org.springframework.data", "org/springframework/data/"},
	{"spring-", "org.springframework", "org/springframework/"},
	{"tomcat-embed-", "org.apache.tomcat.embed", "org/apache/"},
	{"reactor-netty-", "io.projectreactor.netty", "reactor/netty/"},
	{"kotlin-stdlib", "org.jetbrains.kotlin", "kotlin/"},
	{"okhttp", "com.squareup.okhttp3", "okhttp3/"},
	{"okio", "com.squareup.okio", "okio/"},
	{"micrometer-", "io.micrometer", "io/micrometer/"},
	{"grpc-", "io.grpc", "io/grpc/"},
	{"kafka-clients", "org.apache.kafka", "org/apache/kafka/"},
	{"bcprov-", "org.bouncycastle", "org/bouncycastle/"},
	{"bcpkix-", "org.bouncycastle", "org/bouncycastle/"},
	{"bctls-", "org.bouncycastle", "org/bouncycastle/"},
	{"bcpg-", "org.bouncycastle", "org/bouncycastle/"},
	{"bcutil-", "org.bouncycastle", "org/bouncycastle/"},
	{"mysql-connector-java", "mysql", "com/mysql/"},
	{"mysql-connector-j", "com.mysql", "com/mysql/"},
}

// springCore are the archives of the Spring Framework itself: many other projects start with "spring-".
var springCore = regexp.MustCompile(`^spring-(aop|aspects|beans|context|context-support|core|expression|jcl|jdbc|jms|messaging|orm|oxm|r2dbc|test|tx|web|webflux|webmvc|websocket)$`)

type jarReader struct {
	ctx  context.Context
	c    *collector
	left *int64
	jars int
}

// ReadJars lists the libraries of these Java archives, and of the archives inside
// them. An archive that does not tell its group is sent as "*:<name>": the platform
// then only tells whether no library of that name has a known flaw.
func ReadJars(ctx context.Context, fsys fs.FS, files []string, left *int64) Result {
	const eco = "Maven"
	if len(files) == 0 {
		return failed(eco, StatusMissing)
	}
	r := &jarReader{ctx: ctx, c: newCollector(eco), left: left}
	r.c.hashAll = true
	for _, name := range files {
		if r.full() {
			return failed(eco, StatusTooLarge)
		}
		if err := r.file(fsys, name); err != nil {
			r.c.r.Invalid++
		}
	}
	if r.full() {
		return failed(eco, StatusTooLarge)
	}
	return r.c.result()
}

func (r *jarReader) full() bool {
	return r.ctx.Err() != nil || *r.left <= 0 || r.jars > maxJars || r.c.count > MaxPackages
}

func (r *jarReader) file(fsys fs.FS, name string) error {
	real, err := safefs.Resolve(fsys, name)
	if err != nil {
		return err
	}
	file, err := safefs.Open(fsys, real)
	if err != nil {
		return err
	}
	defer file.Close() // #nosec G104 -- read only
	info, err := file.Stat()
	if err != nil {
		return err
	}
	at, ok := file.(io.ReaderAt)
	if !ok {
		return errors.New("archive: cannot be read")
	}
	return r.jar(at, info.Size(), path.Base(name), false)
}

// metered counts all that is read, for all the archives together, and how much of it is the index of this one.
type metered struct {
	r     io.ReaderAt
	left  *int64
	index int64 // room left for the index; negative once it is read
}

func (m *metered) ReadAt(p []byte, off int64) (int, error) {
	if *m.left -= int64(len(p)); *m.left < 0 {
		return 0, errors.New("archive: too much to read")
	}
	if m.index >= 0 {
		if m.index -= int64(len(p)); m.index < 0 {
			m.index = 0
			return 0, errors.New("archive: index too large")
		}
	}
	return m.r.ReadAt(p, off)
}

func openZip(at io.ReaderAt, size int64, left *int64) (*zip.Reader, error) {
	m := &metered{r: at, left: left, index: maxJarIndex}
	z, err := zip.NewReader(m, size)
	m.index = -1
	return z, err
}

func (r *jarReader) jar(at io.ReaderAt, size int64, name string, inside bool) error {
	r.jars++
	z, err := openZip(at, size, r.left)
	if err != nil {
		return err
	}
	base := strings.TrimSuffix(name, ".jar")
	told, holds := false, false
	for _, f := range z.File {
		if r.full() {
			return nil // said by the caller
		}
		switch {
		case pomFile.MatchString(f.Name):
			b, err := r.unpack(f, maxPom)
			if err != nil {
				r.c.r.Invalid++
				continue
			}
			v := map[string]string{}
			for _, l := range pomLine.FindAllSubmatch(b, 10) {
				v[string(l[1])] = string(l[2])
			}
			r.c.count++
			r.c.add(mavenName, v["groupId"]+":"+v["artifactId"], v["version"], false)
			told = told || base == v["artifactId"] || strings.HasPrefix(base, v["artifactId"]+"-")
			holds = true
		case !inside && innerJar.MatchString(f.Name):
			holds = true
			if err := r.nested(at, size, f); err != nil {
				r.c.r.Invalid++
			}
		case !inside && f.Name == "META-INF/MANIFEST.MF":
			if b, err := r.unpack(f, 1<<20); err == nil && len(classPath(b)) > 0 {
				holds = true // its libraries are beside it, and read with it
			}
		}
	}
	if told {
		return nil
	}
	if id := jarName.FindStringSubmatch(name); id != nil {
		r.c.count++
		r.c.add(mavenName, groupOf(z, id[1])+":"+id[1], id[2], false)
		return nil
	}
	if !holds {
		return errors.New("archive: not identified")
	}
	return nil
}

func groupOf(z *zip.Reader, artifact string) string {
	for _, g := range jarGroups {
		if !strings.HasPrefix(artifact, g.start) || (g.start == "spring-" && !springCore.MatchString(artifact)) {
			continue
		}
		for _, f := range z.File {
			if strings.HasPrefix(f.Name, g.folder) {
				return g.group
			}
		}
	}
	return "*"
}

func (r *jarReader) unpack(f *zip.File, max int64) ([]byte, error) {
	in, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer in.Close() // #nosec G104 -- read only
	b, err := io.ReadAll(io.LimitReader(in, max+1))
	*r.left -= int64(len(b))
	if err == nil && int64(len(b)) > max {
		err = errors.New("archive: entry too large")
	}
	return b, err
}

// nested reads an archive inside another: in place when it is stored as it is, as Spring Boot does.
func (r *jarReader) nested(at io.ReaderAt, size int64, f *zip.File) error {
	name := path.Base(f.Name)
	if f.Method == zip.Store {
		off, err := f.DataOffset()
		if err != nil {
			return err
		}
		if n := int64(f.UncompressedSize64); n >= 0 && n <= size-off { // #nosec G115 -- a negative result is refused
			return r.jar(io.NewSectionReader(at, off, n), n, name, true)
		}
		return errors.New("archive: wrong size")
	}
	b, err := r.unpack(f, maxNestedJar)
	if err != nil {
		return err
	}
	return r.jar(bytes.NewReader(b), int64(len(b)), name, true)
}

// classPath lists the archives named by a manifest, relative to its own (JAR File Specification).
func classPath(manifest []byte) []string {
	text := strings.NewReplacer("\r\n ", "", "\n ", "").Replace(string(manifest))
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSuffix(l, "\r")
		if l == "" {
			break // what follows is about single files
		}
		if name, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(name, "Class-Path") {
			return strings.Fields(v)
		}
	}
	return nil
}

// ClassPath is that list for an archive of the disk; nil when it has none.
func ClassPath(fsys fs.FS, name string, left *int64) []string {
	real, err := safefs.Resolve(fsys, name)
	if err != nil {
		return nil
	}
	file, err := safefs.Open(fsys, real)
	if err != nil {
		return nil
	}
	defer file.Close() // #nosec G104 -- read only
	info, err := file.Stat()
	at, ok := file.(io.ReaderAt)
	if err != nil || !ok {
		return nil
	}
	z, err := openZip(at, info.Size(), left)
	if err != nil {
		return nil
	}
	r := &jarReader{left: left}
	for _, f := range z.File {
		if f.Name == "META-INF/MANIFEST.MF" {
			if b, err := r.unpack(f, 1<<20); err == nil {
				return classPath(b)
			}
		}
	}
	return nil
}
