package collectors

import (
	"errors"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"agent/internal/deps"
	"agent/internal/safefs"
)

// The libraries of the applications in Java, Ruby, Go and Rust.

const (
	maxLibraries = 5000    // archives of one application
	maxSettings  = 8 << 20 // settings of one Tomcat
	maxTries     = 50000   // names looked for, for one application
	maxNamed     = 2000    // archives named by another one
)

var (
	contextBase = regexp.MustCompile(`<Context\b[^>]*\bdocBase\s*=\s*["']([^"']{1,1000})["']`)
	hostBase    = regexp.MustCompile(`<Host\b[^>]*\bappBase\s*=\s*["']([^"']{1,1000})["']`)
	anyBase     = regexp.MustCompile(`\b(docBase|appBase)\s*=`)
	railsGem    = regexp.MustCompile(`(?m)^    rails \((\d{1,3}(?:\.\d{1,5}){1,3})\)\r?$`)
	// Where distributions put the libraries they correct themselves, compared with their
	// own list. An editor puts its own elsewhere, such as /usr/share/elasticsearch/lib.
	systemJars = regexp.MustCompile(`^usr/(share|lib|lib64)/(java|jvm|maven-repo|tomcat[0-9]*)/.*\.jar$`)
)

// shelf gathers the archives of one application, as the account that runs it may read them.
type shelf struct {
	r      *runtimeReader
	who    account
	files  []string
	seen   map[string]bool // files and folders already met
	left   int64           // bytes that may still be read of the archives
	start  int64           // the same, at first
	room   int             // bytes that may still be read of the settings
	tries  int             // names looked for
	missed int             // what is there and could not be read
	full   bool
}

func (r *runtimeReader) shelf() *shelf {
	room := min(deps.JarBudget, max(r.jars, 0))
	return &shelf{r: r, seen: map[string]bool{}, left: room, start: room, room: maxSettings}
}

func (s *shelf) stop() bool {
	s.full = s.full || len(s.files) > maxLibraries || len(s.seen) > 2*maxLibraries || s.tries > maxTries || s.room <= 0 || s.r.ctx.Err() != nil
	return s.full
}

// resolve finds the real place of a file or folder the account may read.
func (s *shelf) resolve(name string) (real string, info fs.FileInfo) {
	s.tries++
	real, err := safefs.Resolve(s.r.d.FS, name)
	if err == nil {
		info, err = fs.Lstat(s.r.d.FS, real)
	}
	if err == nil && !s.who.reads(s.r.d.FS, real) {
		err = fs.ErrPermission
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			s.missed++
		}
		return "", nil
	}
	return real, info
}

// list reads a folder, once.
func (s *shelf) list(name string, max int) (real string, entries []fs.DirEntry) {
	if s.stop() {
		return "", nil
	}
	real, info := s.resolve(name)
	if info == nil || !info.IsDir() || s.seen[real] {
		return "", nil
	}
	s.seen[real] = true
	entries, err := safefs.ReadDir(s.r.d.FS, real, max)
	if err != nil {
		s.missed++
	}
	return real, entries
}

// add keeps an archive; needed: the application does not start without it.
func (s *shelf) add(name string, needed bool) {
	if s.stop() {
		return
	}
	before := s.missed
	real, info := s.resolve(name)
	if info == nil {
		if needed && s.missed == before {
			s.missed++
		}
		return
	}
	if !s.seen[real] {
		s.seen[real] = true
		s.files = append(s.files, real)
	}
}

// folder keeps the archives of a folder.
func (s *shelf) folder(name string, only *regexp.Regexp) {
	real, entries := s.list(name, maxLibraries)
	for _, e := range entries {
		if isJar(e.Name()) && (only == nil || only.MatchString(e.Name())) {
			s.add(real+"/"+e.Name(), true)
		}
	}
}

// settings reads a file of settings; nil when it is not there.
func (s *shelf) settings(name string) []byte {
	if s.stop() {
		return nil
	}
	real, info := s.resolve(name)
	if info == nil {
		return nil
	}
	b, err := safefs.ReadFile(s.r.d.FS, real, maxManifest)
	if s.room -= len(b); err != nil {
		s.missed++
		return nil
	}
	return b
}

func isJar(name string) bool { return strings.EqualFold(path.Ext(name), ".jar") }

// read lists the libraries, without those of the system.
func (s *shelf) read() deps.Result {
	out := deps.Result{Status: deps.StatusOK, Ecosystem: "Maven"}
	files := slices.DeleteFunc(slices.Clone(s.files), systemJars.MatchString)
	slices.Sort(files)
	if len(files) > 0 && !s.stop() {
		out = deps.ReadJars(s.r.ctx, s.r.d.FS, files, &s.left)
	}
	s.r.jars -= s.start - s.left // with what was read to find them
	if s.stop() {
		return deps.Result{Status: deps.StatusTooLarge, Ecosystem: "Maven"}
	}
	out.Invalid += s.missed
	return out
}

// tomcatLibraries lists those of the applications Tomcat serves, those added to
// Tomcat, and Tomcat itself when the system does not correct it.
func (r *runtimeReader) tomcatLibraries(who account, home, base string, f map[string]any) deps.Result {
	s := r.shelf()
	s.who = who
	place := func(to, beside string) string {
		to = strings.NewReplacer("${catalina.base}", "/"+base, "${catalina.home}", "/"+home).Replace(to)
		if strings.Contains(to, "${") {
			s.missed++ // named by a setting that is not read
		}
		if !strings.HasPrefix(to, "/") {
			to = "/" + beside + "/" + to
		}
		return strings.TrimPrefix(path.Clean(to), "/")
	}
	serves := func(dir string) { // a folder of applications
		real, entries := s.list(dir, 1000)
		for _, e := range entries {
			name := real + "/" + e.Name()
			if war, ok := strings.CutSuffix(name, ".war"); !ok {
				s.folder(name+"/WEB-INF/lib", nil)
			} else if !safefs.IsRealDir(r.d.FS, war) { // served without being unpacked
				s.add(name, true)
			}
		}
	}
	follow := func(b []byte) {
		hosts, contexts := hostBase.FindAllSubmatch(b, 100), contextBase.FindAllSubmatch(b, 100)
		if len(anyBase.FindAllIndex(b, 300)) > len(hosts)+len(contexts) {
			s.missed++ // written in a way that is not recognised, or too many
		}
		for _, m := range hosts {
			serves(place(string(m[1]), base))
		}
		for _, m := range contexts {
			if to := place(string(m[1]), base+"/webapps"); strings.HasSuffix(to, ".war") {
				s.add(to, true)
			} else {
				s.folder(to+"/WEB-INF/lib", nil)
			}
		}
	}
	serves(base + "/webapps")
	if b := s.settings(base + "/conf/server.xml"); b != nil {
		follow(b)
	} else {
		s.missed++
	}
	conf, hosts := s.list(base+"/conf/Catalina", 100)
	for _, h := range hosts {
		dir, entries := s.list(conf+"/"+h.Name(), 1000)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".xml") && !s.stop() {
				follow(s.settings(dir + "/" + e.Name()))
			}
		}
	}
	s.folder(home+"/lib", libraryVersion) // those of Tomcat have no version in their name
	s.folder(base+"/lib", libraryVersion)

	out := s.read()
	if out.Status != deps.StatusOK {
		return out
	}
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
	s := r.shelf()
	for _, p := range a.procs {
		s.who = p.who
		from := len(s.files)
		s.classPath(p)
		if a.dir != "" {
			for _, dir := range []string{"BOOT-INF/lib", "WEB-INF/lib"} { // unpacked beforehand
				s.folder(a.dir+"/"+dir, nil)
			}
		}
		for i := from; i < len(s.files) && !s.stop(); i++ { // libraries named by an archive, which may name others
			named := deps.ClassPath(r.d.FS, s.files[i], &s.left)
			if len(named) > maxNamed {
				named = named[:maxNamed]
				s.missed++
			}
			for _, to := range named {
				u, err := url.Parse(to)
				if err != nil || u.Scheme != "" || u.Host != "" || !isJar(u.Path) {
					continue
				}
				if !strings.HasPrefix(u.Path, "/") {
					u.Path = "/" + path.Dir(s.files[i]) + "/" + u.Path
				}
				s.add(strings.TrimPrefix(path.Clean(u.Path), "/"), false) // Java ignores those that are not there
			}
		}
	}
	if len(s.files) == 0 && !s.full {
		return deps.Result{Status: deps.StatusMissing, Ecosystem: "Maven"}
	}
	return s.read()
}

// classPath keeps the archives given to Java. What is told in a way that is not read,
// such as a file of options, is counted.
func (s *shelf) classPath(p *runProc) {
	place := func(name string) string {
		if !strings.HasPrefix(name, "/") {
			name = path.Join("/"+p.cwd, name)
		}
		return strings.TrimPrefix(path.Clean(name), "/")
	}
	classes, modules, given := "", "", false
	keep := func() {
		if !given {
			s.missed++ // told by CLASSPATH, in the environment, or not at all
		}
		for i, list := range []string{classes, modules} { // given twice, the last one counts
			for _, part := range strings.Split(list, ":") {
				if s.stop() {
					return
				}
				switch dir, wild := strings.CutSuffix(part, "*"); {
				case wild && (dir == "" || strings.HasSuffix(dir, "/")):
					s.folder(place(dir), nil)
				case isJar(part):
					s.add(place(part), true)
				case i == 1 && part != "":
					s.folder(place(part), nil)
				}
			}
		}
	}
	for i := 1; i < len(p.args); i++ {
		arg := p.args[i]
		name, value, joined := strings.Cut(arg, "=")
		switch name {
		case "-jar":
			if i+1 < len(p.args) {
				s.add(place(p.args[i+1]), true) // Java then ignores the class path
			}
			return
		case "-cp", "-classpath", "--class-path", "-p", "--module-path":
			if !joined {
				if i++; i >= len(p.args) {
					return
				}
				value = p.args[i]
			}
			given = true
			if name == "-p" || name == "--module-path" {
				modules = value
			} else {
				classes = value
			}
			continue
		case "-m", "--module":
			keep()
			return
		case "--add-modules", "--add-opens", "--add-exports", "--add-reads", "--enable-native-access", "--limit-modules", "--source":
			if !joined {
				i++
			}
			continue
		case "--enable-preview", "--show-version", "--show-module-resolution":
			continue
		}
		if strings.HasPrefix(arg, "-javaagent:") {
			agent, _, _ := strings.Cut(strings.TrimPrefix(arg, "-javaagent:"), "=")
			s.add(place(agent), true)
			continue
		}
		if strings.HasPrefix(arg, "-Xbootclasspath/a:") {
			s.missed++
			continue
		}
		if strings.HasPrefix(arg, "@") || (strings.HasPrefix(arg, "--") && !joined) {
			s.missed++ // a file of options, or an option that is not known and may take the next word
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			break // the class to run: what follows is for the application
		}
	}
	keep()
}

// mayRead tells whether the account of the application may read these files of its
// folder; those that are not there do not count.
func (a *runApp) mayRead(fsys fs.FS, names ...string) bool {
	if a.dir == "" {
		return true
	}
	for _, name := range names {
		real, err := safefs.Resolve(fsys, path.Join(a.dir, name))
		if err == nil && !slices.ContainsFunc(a.procs, func(p *runProc) bool { return p.who.reads(fsys, real) }) {
			return false
		}
	}
	return true
}

// ruby lists the gems, and tells those that are not installed.
func (r *runtimeReader) ruby(a *runApp, f map[string]any) {
	if !a.mayRead(r.d.FS, "Gemfile.lock") {
		f["deps"] = deps.Result{Status: deps.StatusUnreadable, Ecosystem: "RubyGems"}.Facts()
		return
	}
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
