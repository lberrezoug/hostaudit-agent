package collectors

import (
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"agent/internal/deps"
	"agent/internal/safefs"
)

// The libraries of the applications in Java, Ruby, Go and Rust.

const maxLibraries = 5000 // archives of one application

var (
	contextBase = regexp.MustCompile(`<Context\b[^>]*\bdocBase\s*=\s*["']([^"'$]{1,1000})["']`)
	hostBase    = regexp.MustCompile(`<Host\b[^>]*\bappBase\s*=\s*["']([^"'$]{1,1000})["']`)
	railsGem    = regexp.MustCompile(`(?m)^    rails \((\d{1,3}(?:\.\d{1,5}){1,3})\)\r?$`)
	// The packages of the system: it corrects them itself, and they are compared with its own list.
	systemJars = regexp.MustCompile(`^usr/(share|lib|lib64)/`)
)

// jarsIn lists the archives of a folder.
func (r *runtimeReader) jarsIn(dir string) []string {
	real, err := safefs.Resolve(r.d.FS, dir)
	if err != nil {
		return nil
	}
	entries, _ := safefs.ReadDir(r.d.FS, real, maxLibraries)
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".jar") {
			out = append(out, real+"/"+e.Name())
		}
	}
	return out
}

// libraries reads them, without those of the system.
func (r *runtimeReader) libraries(files []string) deps.Result {
	var own []string
	for _, name := range files {
		real, err := safefs.Resolve(r.d.FS, name)
		if err != nil {
			real = name // counted as unreadable
		}
		if !systemJars.MatchString(real) {
			own = append(own, real)
		}
	}
	slices.Sort(own)
	own = slices.Compact(own)
	if len(own) == 0 && len(files) > 0 {
		return deps.Result{Status: deps.StatusOK, Ecosystem: "Maven"}
	}
	return deps.ReadJars(r.ctx, r.d.FS, own, &r.jars)
}

// tomcatLibraries lists those of the applications Tomcat serves, those added to
// Tomcat, and Tomcat itself when the system does not correct it.
func (r *runtimeReader) tomcatLibraries(home, base string, f map[string]any) deps.Result {
	var files []string
	unread := 0
	folder := func(dir string) {
		files = append(files, r.jarsIn(dir+"/WEB-INF/lib")...)
	}
	apps := []string{base + "/webapps"}
	from := func(to string) string {
		if strings.HasPrefix(to, "/") {
			return strings.TrimPrefix(path.Clean(to), "/")
		}
		return strings.TrimPrefix(path.Clean("/"+base+"/"+to), "/")
	}
	var settings [][]byte
	if b, err := safefs.ReadFile(r.d.FS, base+"/conf/server.xml", maxManifest); err == nil {
		settings = append(settings, b)
	} else if real, err2 := safefs.Resolve(r.d.FS, base+"/conf/server.xml"); err2 == nil {
		if b, err := safefs.ReadFile(r.d.FS, real, maxManifest); err == nil {
			settings = append(settings, b)
		} else {
			unread++
		}
	} else {
		unread++
	}
	for _, b := range settings {
		for _, m := range hostBase.FindAllSubmatch(b, 100) {
			apps = append(apps, from(string(m[1])))
		}
	}
	if conf, err := safefs.Resolve(r.d.FS, base+"/conf/Catalina"); err == nil {
		hosts, _ := safefs.ReadDir(r.d.FS, conf, 100)
		for _, h := range hosts {
			entries, _ := safefs.ReadDir(r.d.FS, conf+"/"+h.Name(), 1000)
			for _, e := range entries {
				if !strings.HasSuffix(e.Name(), ".xml") {
					continue
				}
				if b, err := safefs.ReadFile(r.d.FS, conf+"/"+h.Name()+"/"+e.Name(), maxManifest); err == nil {
					settings = append(settings, b)
				} else {
					unread++
				}
			}
		}
	}
	slices.Sort(apps)
	for _, dir := range slices.Compact(apps) {
		real, err := safefs.Resolve(r.d.FS, dir)
		if err != nil {
			continue
		}
		entries, err := safefs.ReadDir(r.d.FS, real, 1000)
		if err != nil {
			unread++
		}
		for _, e := range entries {
			name := real + "/" + e.Name()
			if war, ok := strings.CutSuffix(name, ".war"); ok {
				if !safefs.IsRealDir(r.d.FS, war) { // served without being unpacked
					files = append(files, name)
				}
				continue
			}
			folder(name)
		}
	}
	for _, b := range settings {
		for _, m := range contextBase.FindAllSubmatch(b, 100) {
			to := from(string(m[1]))
			if !strings.HasPrefix(string(m[1]), "/") {
				to = base + "/webapps/" + path.Clean("/" + string(m[1]))[1:]
			}
			if strings.HasSuffix(to, ".war") {
				files = append(files, to)
			} else {
				folder(to)
			}
		}
	}
	for _, dir := range []string{home + "/lib", base + "/lib"} {
		for _, name := range r.jarsIn(dir) {
			if libraryVersion.MatchString(path.Base(name)) { // those of Tomcat have no version in their name
				files = append(files, name)
			}
		}
	}
	out := deps.Result{Status: deps.StatusOK, Ecosystem: "Maven"}
	if len(files) > 0 {
		out = r.libraries(files)
	}
	if out.Status != deps.StatusOK {
		return out
	}
	out.Invalid += unread
	if v, ok := f["framework_version"].(string); !ok || f["framework_from"] == nil {
		out.Invalid++
	} else if f["framework_from"] == "other" {
		out.Packages = append(out.Packages, deps.Package{Name: deps.HashName("org.apache.tomcat:tomcat"), Version: v})
	}
	return out
}

var libraryVersion = regexp.MustCompile(`-\d[A-Za-z0-9.+_-]*\.jar$`)

// javaLibraries follows what Java was started with.
func (r *runtimeReader) javaLibraries(a *runApp) deps.Result {
	var files []string
	unread := false
	for _, p := range a.procs {
		found, all := r.classPath(p)
		files = append(files, found...)
		unread = unread || !all
	}
	if a.dir != "" {
		for _, dir := range []string{"BOOT-INF/lib", "WEB-INF/lib"} { // unpacked beforehand
			files = append(files, r.jarsIn(a.dir+"/"+dir)...)
		}
	}
	for _, name := range slices.Clone(files) { // libraries named by an archive, beside it
		if len(files) > maxLibraries {
			break
		}
		for _, to := range deps.ClassPath(r.d.FS, name, &r.jars) {
			u, err := url.Parse(to)
			if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasSuffix(u.Path, ".jar") || len(files) > maxLibraries {
				continue
			}
			next := path.Join(path.Dir(name), u.Path)
			if strings.HasPrefix(u.Path, "/") {
				next = strings.TrimPrefix(path.Clean(u.Path), "/")
			}
			if _, err := safefs.Resolve(r.d.FS, next); err == nil { // Java ignores those that are not there
				files = append(files, next)
			}
		}
	}
	if len(files) > maxLibraries {
		return deps.Result{Status: deps.StatusTooLarge, Ecosystem: "Maven"}
	}
	if len(files) == 0 {
		return deps.Result{Status: deps.StatusMissing, Ecosystem: "Maven"}
	}
	out := r.libraries(files)
	if unread {
		out.Invalid++
	}
	return out
}

// classPath lists the archives given to Java; all is false when they are told in a
// way that is not read, such as a file of options.
func (r *runtimeReader) classPath(p *runProc) (files []string, all bool) {
	place := func(name string) string {
		if !strings.HasPrefix(name, "/") {
			name = path.Join("/"+p.cwd, name)
		}
		return strings.TrimPrefix(path.Clean(name), "/")
	}
	given := false
	for i := 1; i < len(p.args); i++ {
		arg := p.args[i]
		name, value, joined := strings.Cut(arg, "=")
		switch name {
		case "-jar":
			if i+1 < len(p.args) {
				return append(files[:0:0], place(p.args[i+1])), true // Java then ignores the class path
			}
			return nil, false
		case "-cp", "-classpath", "--class-path", "-p", "--module-path":
			if !joined {
				if i++; i >= len(p.args) {
					return nil, false
				}
				value = p.args[i]
			}
			given = true
			for _, part := range strings.Split(value, ":") {
				if dir, ok := strings.CutSuffix(part, "*"); ok {
					files = append(files, r.jarsIn(place(dir))...)
				} else if strings.HasSuffix(part, ".jar") {
					files = append(files, place(part))
				}
				if len(files) > maxLibraries {
					return files, false
				}
			}
			continue
		case "-m", "--module", "--add-modules", "--add-opens", "--add-exports", "--add-reads", "--upgrade-module-path", "--enable-native-access":
			if !joined && name != "-m" && name != "--module" {
				i++
			}
			if name == "-m" || name == "--module" {
				return files, given
			}
			continue
		}
		if strings.HasPrefix(arg, "@") {
			return files, false
		}
		if !strings.HasPrefix(arg, "-") {
			break // the class to run: what follows is for the application
		}
	}
	return files, given
}

// ruby lists the gems, and tells those that are not installed.
func (r *runtimeReader) ruby(a *runApp, f map[string]any) {
	if a.dir == "" {
		f["deps"] = deps.Result{Status: deps.StatusMissing, Ecosystem: "RubyGems"}.Facts()
		return
	}
	roots := []string{a.dir + "/vendor/bundle/ruby", "var/lib/gems", "usr/share/rubygems-integration", "usr/local/share/gems", "usr/share/gems", "usr/lib/ruby/gems"}
	if len(a.procs) > 0 && a.procs[0].exe != "" {
		roots = append(roots, path.Dir(path.Dir(a.procs[0].exe))+"/lib/ruby/gems")
	}
	if shared := path.Dir(path.Dir(a.dir)) + "/shared/vendor/bundle/ruby"; path.Base(path.Dir(a.dir)) == "releases" { // Capistrano
		roots = append(roots, shared)
	}
	var folders []string
	for _, root := range roots {
		real, err := safefs.Resolve(r.d.FS, root)
		if err != nil {
			continue
		}
		entries, _ := safefs.ReadDir(r.d.FS, real, 100)
		for _, dir := range append([]string{real}, under(real, entries)...) {
			for _, sub := range []string{"gems", "specifications", "specifications/default"} {
				if safefs.IsRealDir(r.d.FS, dir+"/"+sub) {
					folders = append(folders, dir+"/"+sub)
				}
			}
		}
	}
	r.budget.put(f, a.dir, deps.ReadGems(r.d.FS, a.dir, folders))
	if b, err := safefs.ReadFile(r.d.FS, a.dir+"/Gemfile.lock", deps.MaxLockBytes); err == nil {
		if m := railsGem.FindSubmatch(b); m != nil {
			f["framework"] = "rails"
			if v := siteVersion(string(m[1])); v != "" {
				f["framework_version"] = v
			}
		}
	}
}

// compiled tells what a program in Go or Rust was made of.
func (r *runtimeReader) compiled(a *runApp, f map[string]any) {
	made := a.procs[0].made
	if made.Version != "" {
		f["version"] = made.Version
	}
	r.budget.put(f, a.dir+"/"+a.folderName(), made.Deps)
	if d, ok := f["deps"].(map[string]any); ok && d["status"] == deps.StatusOK && made.Linked != nil {
		d["linked"] = toAny(made.Linked)
	}
}

// under lists the folders of a folder.
func under(dir string, entries []fs.DirEntry) []string {
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, dir+"/"+e.Name())
		}
	}
	return out
}
