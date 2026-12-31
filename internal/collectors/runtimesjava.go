package collectors

import (
	"archive/zip"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"agent/internal/safefs"
)

// Java: Tomcat and Spring Boot. Their libraries are read in runtimeslibs.go.

const maxJarRead = 16 << 20 // bytes read of one archive: its index and one small file

var (
	javaRelease   = regexp.MustCompile(`(?m)^JAVA_VERSION="?(\d[0-9._]{0,20})`)
	javaInPath    = regexp.MustCompile(`/java-(\d{1,2})-`)
	tomcatNumber  = regexp.MustCompile(`(?m)^server\.number=(\d{1,3}\.\d{1,3}\.\d{1,3})`)
	springVersion = regexp.MustCompile(`(?m)^Spring-Boot-Version:\s*(\d{1,3}\.\d{1,3}\.\d{1,3})`)
	// One entry of the index Spring Boot gives at /actuator.
	endpointRe = regexp.MustCompile(`"([a-z][a-z0-9-]{0,40})":\{"href":"`)
	// What shows settings or memory, or changes the application. "health" and "info" are made to be read.
	endpoints = map[string]bool{"env": true, "heapdump": true, "threaddump": true, "configprops": true, "beans": true, "mappings": true, "loggers": true,
		"logfile": true, "shutdown": true, "httpexchanges": true, "auditevents": true, "sessions": true, "jolokia": true, "gateway": true, "restart": true}
)

func (r *runtimeReader) java(a *runApp, f map[string]any) {
	defer func() {
		if _, told := f["deps"]; !told {
			r.budget.put(f, a.dir, r.javaLibraries(a))
		}
	}()
	for _, p := range a.procs {
		if v := r.javaVersion(p.exe); v != "" {
			f["version"] = v
			break
		}
	}
	for _, p := range a.procs {
		if !p.readsOwn(r.d.FS) {
			continue
		}
		home := firstNonEmpty(p.property("catalina.home"), p.property("catalina.base"))
		if home != "" {
			f["framework"] = "tomcat"
			if v := jarText(r.d.FS, home+"/lib/catalina.jar", "org/apache/catalina/util/ServerInfo.properties", tomcatNumber); v != "" {
				f["framework_version"] = v
				_, own, _ := r.pkg(func(i installed) bool { return strings.HasPrefix(i.name, "tomcat") && strings.HasPrefix(i.version, v) })
				place := strings.HasPrefix(home, "usr/share/")
				if !r.unlisted || !place {
					f["framework_from"] = map[bool]string{true: "system", false: "other"}[own && place]
				}
			}
			r.budget.put(f, a.dir, r.tomcatLibraries(p.who, home, firstNonEmpty(p.property("catalina.base"), home), f))
			f["open_pages"] = r.tomcatManager(a)
			return
		}
		if script := p.script(r.d.FS); strings.HasSuffix(script, ".jar") {
			if v := jarText(r.d.FS, script, "META-INF/MANIFEST.MF", springVersion); v != "" {
				f["framework"], f["framework_version"] = "spring", v
				f["open_pages"] = r.actuator(a)
				return
			}
		}
	}
}

// readsOwn tells whether the account may read the archives its program was started with.
func (p *runProc) readsOwn(fsys fs.FS) bool {
	var names []string
	if script := p.script(fsys); strings.HasSuffix(script, ".jar") { // another file is only an argument
		names = append(names, script)
	}
	if home := firstNonEmpty(p.property("catalina.home"), p.property("catalina.base")); home != "" {
		names = append(names, home+"/lib/catalina.jar")
	}
	for _, name := range names {
		if real, err := safefs.Resolve(fsys, name); err == nil && !p.who.reads(fsys, real) {
			return false
		}
	}
	return true
}

func (r *runtimeReader) javaVersion(exe string) string {
	if exe == "" {
		return ""
	}
	home := path.Dir(path.Dir(exe))
	for _, dir := range []string{home, path.Dir(home)} { // Java 8 keeps its program in jre/bin
		real, err := safefs.Resolve(r.d.FS, dir+"/release")
		if err != nil {
			continue
		}
		if b, err := safefs.ReadFile(r.d.FS, real, 64<<10); err == nil {
			if m := javaRelease.FindSubmatch(b); m != nil {
				return string(m[1])
			}
		}
	}
	if m := javaInPath.FindStringSubmatch(exe); m != nil {
		return m[1]
	}
	return ""
}

// bounded refuses to read more than its room: the index of an archive says itself how large it is.
type bounded struct {
	r    io.ReaderAt
	left int64
}

func (b *bounded) ReadAt(p []byte, off int64) (int, error) {
	if b.left -= int64(len(p)); b.left < 0 {
		return 0, errors.New("archive: too much to read")
	}
	return b.r.ReadAt(p, off)
}

// jarText finds a value in one small file of an archive; nothing is run or unpacked.
func jarText(fsys fs.FS, name, inside string, re *regexp.Regexp) string {
	real, err := safefs.Resolve(fsys, name)
	if err != nil {
		return ""
	}
	file, err := safefs.Open(fsys, real)
	if err != nil {
		return ""
	}
	defer file.Close() // #nosec G104 -- read only
	info, err := file.Stat()
	at, ok := file.(io.ReaderAt)
	if err != nil || !ok {
		return ""
	}
	z, err := zip.NewReader(&bounded{at, maxJarRead}, info.Size())
	if err != nil {
		return ""
	}
	i := slices.IndexFunc(z.File, func(f *zip.File) bool { return f.Name == inside })
	if i < 0 {
		return ""
	}
	in, err := z.File[i].Open()
	if err != nil {
		return ""
	}
	defer in.Close() // #nosec G104 -- read only
	b, err := io.ReadAll(io.LimitReader(in, 256<<10))
	if err != nil {
		return ""
	}
	if m := re.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// outside are the addresses other machines can reach. Asked from an address of
// this server that is not 127.0.0.1, Tomcat takes the agent for another machine.
func (a *runApp) outside() []string {
	ip := ownIP()
	var out []string
	for _, p := range a.procs {
		for _, l := range p.ports {
			if scope(l.host) != "public" {
				continue
			}
			host := l.host
			if host == "*" {
				host = ip
			}
			if addr, err := netip.ParseAddr(host); err == nil {
				out = append(out, netip.AddrPortFrom(addr, uint16(l.port)).String()) // #nosec G115 -- read from 16 bits
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// visible asks for one page as another machine would: on the open ports, then through the sites.
// known is false when nothing answered.
func (r *runtimeReader) visible(a *runApp, page string, shows func(code int, body []byte) []string) (found []string, known bool) {
	at := a.outside()
	if len(at) == 0 && len(a.sites) == 0 {
		return nil, r.allSites || r.shownInside(a, page, shows) == no // reached by nobody else, or nothing to reach
	}
	for _, address := range at[:min(len(at), maxAsked)] {
		if res, ok := r.ask(address, page); ok {
			known = true
			found = append(found, shows(res.Code, res.Body)...)
		}
	}
	for _, s := range a.sites[:min(len(a.sites), maxAsked)] {
		if r.d.Probe == nil {
			break
		}
		if res, err := siteProber(r.d.Probe, s.site.ssl).Get(r.ctx, s.site.ip, s.domain, page); err == nil && res.Code < 500 {
			known = true
			found = append(found, shows(res.Code, res.Body)...)
		}
	}
	if len(found) == 0 && known && !r.allSites && r.shownInside(a, page, shows) == yes {
		return nil, false // hidden on the ways that are known, and there may be others
	}
	slices.Sort(found)
	return slices.Compact(found), known
}

type answer int

const (
	unsaid answer = iota
	no
	yes
)

// shownInside asks an application that only this server can reach, when the settings
// of a program in front of it are not read: what it shows here, others may see too.
func (r *runtimeReader) shownInside(a *runApp, page string, shows func(code int, body []byte) []string) answer {
	out := unsaid
	at := a.addresses()
	for _, address := range at[:min(len(at), maxAsked)] {
		if res, ok := r.ask(address, page); ok {
			if len(shows(res.Code, res.Body)) > 0 {
				return yes
			}
			out = no
		}
	}
	return out
}

func pagesFact(found []string, known bool) any {
	if len(found) == 0 && !known {
		return nil
	}
	return toAny(found)
}

// tomcatManager tells whether the page that installs applications answers to anyone,
// be it to ask for a password. No password is tried.
func (r *runtimeReader) tomcatManager(a *runApp) any {
	return pagesFact(r.visible(a, "/manager/html", func(code int, body []byte) []string {
		if (code == 401 && strings.Contains(string(body), "tomcat-users")) || (code == 200 && strings.Contains(string(body), "Tomcat Web Application Manager")) {
			return []string{"manager"}
		}
		return nil
	}))
}

// actuator lists the pages Spring Boot shows to anyone, from their index alone:
// none of them is opened.
func (r *runtimeReader) actuator(a *runApp) any {
	return pagesFact(r.visible(a, "/actuator", func(code int, body []byte) []string {
		var out []string
		if code == 200 && strings.Contains(string(body), `"_links"`) {
			for _, m := range endpointRe.FindAllSubmatch(body, -1) {
				if endpoints[string(m[1])] {
					out = append(out, string(m[1]))
				}
			}
		}
		return out
	}))
}
