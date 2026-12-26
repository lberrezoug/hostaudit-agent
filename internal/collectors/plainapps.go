package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"agent/internal/collect"
	"agent/internal/deps"
	"agent/internal/exposure"
	"agent/internal/safefs"
)

// The PHP applications of a server without a control panel: found from the
// folders its sites are served from, in the project above and in the folders below.

type foundApp struct {
	dir     string
	kind    string // "laravel", "symfony", "composer" or "wordpress"
	domains []served
}

// served is how one site reaches an application.
type served struct {
	domain string
	sub    string // web path of the folder of the application, when it lies below what is served
	public bool   // only the public folder of the project is served
}

const (
	maxAppFolders = 2000   // folders served, all sites together
	maxAppEntries = 100000 // entries listed under one folder
	appDepth      = 3
	maxAppSites   = 100   // names written for one application
	maxApps       = 500   // applications reported
	maxTaskLines  = 10000 // lines of all the crontabs together
)

var appSearchTime = 3 * time.Minute // for all the folders together

// notSearched holds code that is not an application of its own, or many files.
var notSearched = map[string]bool{"vendor": true, "node_modules": true, "storage": true, "var": true, "cache": true, "uploads": true, "wp-content": true, "wp-includes": true, "wp-admin": true, "bootstrap": true, "tests": true}

// findApps lists the applications; complete is false when a site or a folder could not be gone through.
func findApps(ctx context.Context, fsys fs.FS) (apps []*foundApp, complete bool) {
	ctx, done := context.WithTimeout(ctx, appSearchTime)
	defer done()
	w := &webConf{fsys: fsys, left: maxWebTotal}
	w.all()
	complete = !w.partial
	folders := map[string][]string{} // real folder => names of the sites
	for _, f := range w.folders {
		dir, err := safefs.Resolve(fsys, f.Dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue // an old setting
		}
		if err != nil || neverSites.MatchString(dir) {
			complete = false
			continue
		}
		if !safefs.IsRealDir(fsys, dir) {
			continue // "alias" of a single file
		}
		if !slices.Contains(folders[dir], f.Domain) {
			folders[dir] = append(folders[dir], f.Domain)
		}
	}
	dirs := make([]string, 0, len(folders))
	for dir := range folders {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	if len(dirs) > maxAppFolders {
		dirs, complete = dirs[:maxAppFolders], false
	}
	byDir := map[string]*foundApp{}
	add := func(dir, kind string, s served) {
		a := byDir[dir]
		if a == nil {
			if len(apps) >= maxApps {
				complete = false
				return
			}
			a = &foundApp{dir: dir, kind: kind}
			byDir[dir] = a
			apps = append(apps, a)
		}
		for _, had := range a.domains {
			if had == s {
				return
			}
		}
		a.domains = append(a.domains, s)
	}
	for _, dir := range dirs {
		for _, dom := range folders[dir] {
			if kind := appKind(fsys, dir); kind != "" {
				add(dir, kind, served{domain: dom})
			}
			if up := path.Dir(dir); up != "." {
				if kind := appKind(fsys, up); kind != "" && kind != "wordpress" {
					add(up, kind, served{domain: dom, public: true})
				}
			}
		}
		found := 0
		walked, err := safefs.Walk(ctx, fsys, dir, maxAppEntries, func(p string, e fs.DirEntry) error {
			if !e.IsDir() {
				return nil
			}
			rel := strings.TrimPrefix(p, dir+"/")
			if notSearched[e.Name()] || strings.HasPrefix(e.Name(), ".") || strings.Count(rel, "/") >= appDepth {
				return fs.SkipDir
			}
			if kind := appKind(fsys, p); kind != "" {
				if found++; found > maxSiteApps {
					complete = false
					return fs.SkipAll
				}
				for _, dom := range folders[dir] {
					add(p, kind, served{domain: dom, sub: "/" + rel})
				}
			}
			return nil
		})
		if err != nil || walked.Unreadable > 0 {
			complete = false
		}
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].dir < apps[j].dir })
	return apps, complete
}

// appKind recognises the application whose code is in dir.
func appKind(fsys fs.FS, dir string) string {
	has := func(name string) bool {
		info, err := fs.Lstat(fsys, dir+"/"+name)
		return err == nil && info.Mode().IsRegular()
	}
	if has("wp-includes/version.php") {
		return "wordpress"
	}
	if !has("composer.json") && !has("composer.lock") {
		return ""
	}
	b, _ := safefs.ReadFile(fsys, dir+"/composer.json", 1<<20)
	switch {
	case has("artisan") && strings.Contains(string(b), "laravel/framework"):
		return "laravel"
	case strings.Contains(string(b), "symfony/framework-bundle"):
		return "symfony"
	}
	return "composer"
}

// plainApps is the "apps" section of a server without a control panel. Node.js
// is not looked for: its list is left out, and "panel" says why.
func plainApps(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{"panel": "none"}
	apps, complete := findApps(ctx, d.FS)
	sites, _ := plainHosted(d.FS)
	var probes appProbes
	packages := packageBudget{used: map[string]int{}}
	laravel, php := []any{}, []any{}
	work := readWork(d.FS, apps)
	for _, a := range apps {
		if a.kind == "wordpress" {
			continue
		}
		if ctx.Err() != nil {
			complete = false
			break
		}
		l := map[string]any{"path": siteText("path", a.dir)}
		lock, _ := safefs.ReadFile(d.FS, a.dir+"/composer.lock", deps.MaxLockBytes)
		packages.put(l, a.dir, deps.ReadComposer(d.FS, a.dir))
		var checks []exposure.Check
		switch a.kind {
		case "laravel":
			if v := lockVersion(lock, "laravel/framework"); v != "" {
				l["version"] = v
			}
			laravelFacts(d.FS, a.dir, l)
			work.laravel(d.FS, a.dir, lockHas(lock, "laravel/horizon"), l)
			checks = append(checks, exposure.Laravel...)
			for _, tool := range []string{"horizon", "telescope"} {
				if lockHas(lock, "laravel/"+tool) {
					checks = append(checks, exposure.LaravelTools[tool])
				}
			}
			laravel = append(laravel, l)
		case "symfony":
			l["kind"] = a.kind
			if v := lockVersion(lock, "symfony/framework-bundle"); v != "" {
				l["version"] = v
			}
			symfonyFacts(d.FS, a.dir, l)
			checks = exposure.Symfony
			php = append(php, l)
		default:
			l["kind"] = a.kind
			checks = exposure.Composer
			php = append(php, l)
		}
		probeApp(&probes, sites, a, l, checks)
	}
	if !complete { // some may be missing: said by an entry that holds nothing
		laravel = append(laravel, map[string]any{"not_searched": true, "deps": map[string]any{"status": deps.StatusUnreadable, "ecosystem": "Packagist"}})
	}
	f["laravel"], f["php"] = laravel, php
	var notes []string
	if !complete {
		notes = append(notes, "some sites could not be searched to the end for applications")
	}
	if !probes.run(ctx, d) {
		notes = append(notes, "some applications were not looked at from the outside: not enough time")
	}
	return f, collect.Partial(notes...)
}

// probeApp looks at an application through each site that serves it.
func probeApp(probes *appProbes, sites map[string]hostedSite, a *foundApp, l map[string]any, checks []exposure.Check) {
	for i, s := range a.domains {
		if i == 0 {
			l["domain"], l["public_root_ok"] = siteText("domain", s.domain), s.public
		}
		facts := map[string]any{"domain": siteText("domain", s.domain), "public_root_ok": s.public}
		cs := checks
		if s.sub != "" {
			facts["web_path"] = siteText("path", s.sub)
			l["web_path"] = facts["web_path"]
			cs = exposure.Under(s.sub, checks)
		}
		site, ok := sites[s.domain]
		if !ok {
			site = hostedSite{} // the main site of the server, without a name: cannot be asked for
		}
		site.root = a.dir
		probes.add(l, site, s.domain, cs, facts)
	}
	// "domain" is the site that shows the most; the others are named beside it.
	var names []any
	for _, s := range a.domains {
		if name := siteText("domain", s.domain); s.domain != "" && !slices.Contains(names, any(name)) && len(names) < maxAppSites {
			names = append(names, name)
		}
	}
	if len(names) > 1 {
		l["sites"] = names
	}
}

// lockHas tells whether a composer.lock installs a package, outside those for development.
func lockHas(lock []byte, name string) bool {
	var l struct {
		Packages []struct{ Name string } `json:"packages"`
	}
	if json.Unmarshal(lock, &l) != nil {
		return false
	}
	return slices.ContainsFunc(l.Packages, func(p struct{ Name string }) bool { return p.Name == name })
}

// deployRoot is the folder that holds all the releases of an application:
// its own, or the one above "releases" when it also holds "current" or "shared"
// (Deployer, Envoyer, Capistrano). An account named "releases" makes neither.
func deployRoot(fsys fs.FS, app string) string {
	if up := path.Dir(app); path.Base(up) == "releases" && strings.Count(up, "/") >= 1 {
		root := path.Dir(up)
		if info, err := fs.Lstat(fsys, root+"/current"); (err == nil && info.Mode()&fs.ModeSymlink != 0) || safefs.IsRealDir(fsys, root+"/shared") {
			return root
		}
	}
	return app
}

// owners are the accounts whose word is taken on what runs for an application:
// root, and those that hold its files or those it writes.
func owners(fsys fs.FS, app string) map[uint32]bool {
	out := map[uint32]bool{0: true}
	for _, name := range []string{"", "/artisan", "/storage", "/bootstrap/cache"} {
		if info, err := fs.Lstat(fsys, app+name); err == nil && info.Mode()&fs.ModeSymlink == 0 {
			out[writtenBy(info)] = true
		}
	}
	return out
}

func writtenBy(info fs.FileInfo) uint32 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return 0
}

// appFile reads a settings file of an application, which may be a link to the
// folder shared by its releases, never to anything outside them.
func appFile(fsys fs.FS, app, name string) ([]byte, error) {
	const limit = 256 << 10
	file := app + "/" + name
	b, err := safefs.ReadFile(fsys, file, limit)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return b, err
	}
	to, lerr := fs.ReadLink(fsys, file)
	if lerr != nil {
		return nil, err
	}
	if !strings.HasPrefix(to, "/") {
		to = path.Join("/"+path.Dir(file), to)
	}
	to = strings.TrimPrefix(path.Clean(to), "/")
	if !strings.HasPrefix(to, deployRoot(fsys, app)+"/") {
		return nil, safefs.ErrUnsafe
	}
	return safefs.ReadFile(fsys, to, limit)
}

var (
	// The settings kept in one file by "artisan config:cache", which are then the only ones read.
	cachedApp   = regexp.MustCompile(`(?s)\n  'app' => \n  array \(\n(.*?)\n  \),`)
	cachedDebug = regexp.MustCompile(`(?m)^    'debug' => (true|false),`)
	envKeys     = map[string]bool{"APP_ENV": true, "APP_DEBUG": true, "QUEUE_CONNECTION": true, "QUEUE_DRIVER": true, "DB_CONNECTION": true, "DB_HOST": true, "DB_SOCKET": true, "DATABASE_URL": true}
	envLine     = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?([A-Z_]+)[ \t]*=[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([^\s#]*))`)
	localHost   = regexp.MustCompile(`^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)(:.*)?$`)
	urlParts    = regexp.MustCompile(`^([a-z0-9+]+):(?://(?:.*@)?(\[[^\]]*\]|[^/:?@]*))?`)
)

// envValues reads the few settings above; the others, passwords included, are never kept.
func envValues(b []byte) map[string]string {
	out := map[string]string{}
	for _, m := range envLine.FindAllSubmatch(b, -1) {
		if envKeys[string(m[1])] {
			out[string(m[1])] = string(m[2]) + string(m[3]) + string(m[4])
		}
	}
	return out
}

func isOn(v string) bool {
	switch strings.ToLower(strings.Trim(v, "()")) {
	case "true", "1", "on", "yes":
		return true
	}
	return false
}

var databases = map[string]string{"mysql": "mysql", "mariadb": "mysql", "mysql2": "mysql", "pdo-mysql": "mysql", "pgsql": "pgsql", "postgres": "pgsql", "postgresql": "pgsql", "pdo-pgsql": "pgsql", "sqlite": "sqlite", "sqlite3": "sqlite", "pdo-sqlite": "sqlite", "sqlsrv": "sqlsrv"}

// database says the kind of database an application names, and whether it is on
// this server; its address and its password are never written.
func database(l map[string]any, kind, host string) {
	k, ok := databases[strings.ToLower(kind)]
	if !ok {
		return
	}
	l["database"] = k
	if k != "sqlite" && host != "" {
		l["database_local"] = localHost.MatchString(host) || strings.HasPrefix(host, "/")
	}
}

func laravelFacts(fsys fs.FS, app string, l map[string]any) {
	b, err := appFile(fsys, app, ".env")
	env := envValues(b)
	if t := envToken(env["APP_ENV"]); t != "" {
		l["app_env"] = t
	}
	database(l, env["DB_CONNECTION"], firstNonEmpty(env["DB_SOCKET"], env["DB_HOST"]))
	cached, cerr := safefs.ReadFile(fsys, app+"/bootstrap/cache/config.php", 4<<20)
	switch {
	case cerr == nil:
		if m := cachedApp.FindSubmatch(cached); m != nil {
			if on := cachedDebug.FindSubmatch(m[1]); on != nil {
				l["app_debug"] = string(on[1]) == "true"
			}
		}
	case errors.Is(cerr, fs.ErrNotExist) && err == nil:
		l["app_debug"] = isOn(env["APP_DEBUG"])
	}
}

var compiledEnv = regexp.MustCompile(`(?m)^\s*'(APP_ENV|APP_DEBUG|DATABASE_URL)'\s*=>\s*'([^'\n]*)'`)

// symfonyFacts reads the environment as Symfony does: the compiled file alone
// when there is one, or .env, .env.local, .env.<env>, .env.<env>.local. The web
// server can set another one: "development" is left for the visit of the site to
// confirm, and only "production" is written as such.
func symfonyFacts(fsys fs.FS, app string, l map[string]any) {
	env := map[string]string{}
	b, err := appFile(fsys, app, ".env.local.php")
	compiled := err == nil
	if compiled {
		for _, m := range compiledEnv.FindAllSubmatch(b, -1) {
			env[string(m[1])] = string(m[2])
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return
	} else {
		merge := func(name string) bool {
			b, err := appFile(fsys, app, name)
			if err != nil {
				return errors.Is(err, fs.ErrNotExist)
			}
			for k, v := range envValues(b) {
				env[k] = v
			}
			return true
		}
		if !merge(".env") || !merge(".env.local") {
			return
		}
		if t := envToken(env["APP_ENV"]); t != "" && (!merge(".env."+t) || !merge(".env."+t+".local")) {
			return
		}
	}
	if m := urlParts.FindStringSubmatch(env["DATABASE_URL"]); m != nil {
		database(l, m[1], m[2])
	}
	t := envToken(env["APP_ENV"])
	if t == "" {
		return
	}
	if t == "prod" || compiled {
		l["app_env"] = t
	}
	if on, set := env["APP_DEBUG"]; (set && on != "" && !isOn(on)) || ((!set || on == "") && t == "prod") {
		l["app_debug"] = false
	}
}

// work is what runs beside the visits: scheduled tasks and processes.
type work struct {
	jobs     []job
	jobsSure bool
	procs    []artisanProc
	procSure bool
}

// job is one line of a crontab, or one unit of systemd.
type job struct {
	text string
	uid  uint32 // who wrote it
	unit bool
	runs bool            // a unit that a timer of systemd starts
	app  bool            // names the folder of one of the applications found
	does map[string]bool // nil when it starts no command of Laravel
}

type artisanProc struct {
	cmd, cwd string
	uid      uint32
	app      bool // as for job
	does     map[string]bool
}

var artisanRe = regexp.MustCompile(`\bartisan\b`)

// folderIn finds a folder in a command.
func folderIn(dir string) func(string) bool {
	re := regexp.MustCompile(`(^|[^\w./-])/` + regexp.QuoteMeta(dir) + `(/|[^\w.-]|$)`)
	return func(text string) bool { return strings.Contains(text, dir) && re.MatchString(text) }
}

// does tells which work of Laravel a command starts.
func does(text string) map[string]bool {
	if !artisanRe.MatchString(text) {
		return nil
	}
	return map[string]bool{"schedule_runs": scheduleRun.MatchString(text), "queue_runs": queueRun.MatchString(text)}
}

func readWork(fsys fs.FS, apps []*foundApp) work {
	w := work{jobsSure: true, procSure: true}
	var roots []func(string) bool
	for _, a := range apps {
		if a.kind == "laravel" {
			roots = append(roots, folderIn(deployRoot(fsys, a.dir)))
		}
	}
	// Asked once for each line, not once more for each application: one account can write thousands of lines.
	names := func(text string) bool {
		return slices.ContainsFunc(roots, func(in func(string) bool) bool { return in(text) })
	}
	read := func(name string, whole bool) {
		real, err := safefs.Resolve(fsys, name)
		var b []byte
		if err == nil {
			b, err = safefs.ReadFile(fsys, real, maxCronFile)
		}
		if err != nil {
			w.jobsSure = w.jobsSure && errors.Is(err, fs.ErrNotExist)
			return
		}
		var kept []string
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && l[0] != '#' && l[0] != ';' {
				kept = append(kept, l)
			}
		}
		var uid uint32
		if info, err := fs.Lstat(fsys, real); err == nil {
			uid = writtenBy(info)
		}
		if whole {
			timer := strings.TrimSuffix(path.Base(name), ".service") + ".timer"
			_, err := fs.Lstat(fsys, "etc/systemd/system/timers.target.wants/"+timer)
			w.jobs = append(w.jobs, job{text: strings.Join(kept, " "), uid: uid, unit: true, runs: err == nil, app: names(strings.Join(kept, " ")), does: does(strings.Join(kept, " "))})
			return
		}
		for _, l := range kept {
			if !artisanRe.MatchString(l) && !strings.Contains(l, "/") {
				continue
			}
			if len(w.jobs) >= maxTaskLines {
				w.jobsSure = false
				return
			}
			w.jobs = append(w.jobs, job{text: l, uid: uid, app: names(l), does: does(l)})
		}
	}
	read("etc/crontab", false)
	list := func(dir, suffix string, whole bool) {
		entries, err := safefs.ReadDir(fsys, dir, maxJobs)
		if err != nil {
			w.jobsSure = w.jobsSure && errors.Is(err, fs.ErrNotExist)
			return
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), suffix) {
				read(dir+"/"+e.Name(), whole)
			}
		}
	}
	for _, dir := range slices.Concat(cronDirs, userCronDirs) {
		list(dir, "", false)
	}
	list("etc/systemd/system", ".service", true)

	pids := firstEntries(fsys, "proc", 2*maxPortProcs)
	w.procSure = len(pids) > 0 && len(pids) < 2*maxPortProcs
	for _, e := range pids {
		if n := e.Name(); n == "" || n[0] < '1' || n[0] > '9' {
			continue
		}
		dir := "proc/" + e.Name()
		b, err := readUpTo(fsys, dir+"/cmdline", 64<<10)
		if err != nil || !artisanRe.Match(b) {
			continue
		}
		if _, inside := unitOf(fsys, dir+"/cgroup"); inside {
			// Its folders are those of a container: it may work for any application.
			w.procSure = false
			continue
		}
		cwd, _ := fs.ReadLink(fsys, dir+"/cwd")
		cmd := strings.ReplaceAll(string(b), "\x00", " ")
		var uid uint32
		if info, err := fs.Lstat(fsys, dir); err == nil {
			uid = writtenBy(info)
		}
		w.procs = append(w.procs, artisanProc{cmd, strings.TrimPrefix(cwd, "/"), uid, names(cwd) || names(cmd), does(cmd)})
	}
	return w
}

var (
	scheduleRun  = regexp.MustCompile(`\bschedule:(run|work)\b`)
	queueRun     = regexp.MustCompile(`\b(queue:(work|listen)|horizon)\b`)
	scheduleUse  = regexp.MustCompile(`\bSchedule::[a-z]\w*\(|\$schedule\s*->\s*[a-z]\w*\(`)
	schedulePlan = []string{"routes/console.php", "app/Console/Kernel.php", "bootstrap/app.php"}
	withoutQueue = map[string]bool{"sync": true, "null": true, "deferred": true, "background": true}
)

// runs tells whether a task or a process does this for the application; sure is
// false when one of them could be doing it without saying so. A unit of systemd
// proves nothing by itself: it may be stopped, its process tells.
func (w work) runs(fsys fs.FS, app, what string) (yes, sure bool) {
	root := deployRoot(fsys, app)
	mine, trusted := folderIn(root), owners(fsys, app)
	sure = w.jobsSure && w.procSure
	for _, p := range w.procs {
		if !p.does[what] {
			continue
		}
		at := p.cwd == root || strings.HasPrefix(p.cwd, root+"/") || mine(p.cmd)
		if at && trusted[p.uid] {
			return true, true
		}
		// Of another application found here, or it could be this one, by another path.
		sure = sure && !at && p.app
	}
	for _, j := range w.jobs {
		at, does := mine(j.text), j.does[what]
		switch {
		case at && does && trusted[j.uid] && (!j.unit || j.runs):
			return true, true
		case at && (does || j.does == nil): // a script of the application, or a word that is not trusted
			sure = false
		case !at && does && !j.app: // "cd ~/site", a link to the folder, or a task that does not say where
			sure = false
		}
	}
	return false, sure
}

// laravel says whether the scheduled tasks and the queue of an application run,
// when its code shows that it has some.
func (w work) laravel(fsys fs.FS, app string, horizon bool, l map[string]any) {
	say := func(key string) {
		l[key] = nil // null: the application uses it, and whether it runs is not known
		if yes, sure := w.runs(fsys, app, key); yes || sure {
			l[key] = yes
		}
	}
	for _, name := range schedulePlan {
		if b, err := safefs.ReadFile(fsys, app+"/"+name, 1<<20); err == nil && scheduleUse.Match(withoutComments(b)) {
			say("schedule_runs")
			break
		}
	}
	env, err := appFile(fsys, app, ".env")
	if err != nil {
		return
	}
	v := envValues(env)
	queue := firstNonEmpty(v["QUEUE_CONNECTION"], v["QUEUE_DRIVER"])
	if queue == "" || withoutQueue[strings.ToLower(queue)] {
		return
	}
	jobs := false
	if safefs.IsRealDir(fsys, app+"/app/Jobs") {
		entries, _ := safefs.ReadDir(fsys, app+"/app/Jobs", 1000)
		for _, e := range entries {
			jobs = jobs || e.IsDir() || strings.HasSuffix(e.Name(), ".php")
		}
	}
	if jobs || horizon {
		say("queue_runs")
	}
}

// withoutComments blanks the comments of a PHP file and leaves its strings.
func withoutComments(b []byte) []byte {
	out := slices.Clone(b)
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '\'' || c == '"':
			for i++; i < len(out) && out[i] != c; i++ {
				if out[i] == '\\' {
					i++
				}
			}
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			stop := len(out)
			if end >= 0 {
				stop = i + 2 + end + 2
			}
			for ; i < stop; i++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
			}
			i--
		case c == '#' && (i+1 >= len(out) || out[i+1] != '['), c == '/' && i+1 < len(out) && out[i+1] == '/':
			// Such a comment also ends at "?>": what follows it is run.
			for ; i < len(out) && out[i] != '\n' && out[i] != '\r' && !bytes.HasPrefix(b[i:], []byte("?>")); i++ {
				out[i] = ' '
			}
		}
	}
	return out
}
