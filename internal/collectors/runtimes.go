package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/deps"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/safefs"
)

// Runtimes lists the applications that run by themselves on a server without a
// control panel: Node.js, Python, Java, Ruby, .NET, Go and Rust. They are found from the
// running programs, with or without a website in front of them. Their environment
// is never read: it can hold passwords. Their command lines only serve to recognise
// the folder, the framework and a development mode, and are never reported.
type Runtimes struct{}

func (Runtimes) Name() string               { return "runtimes" }
func (Runtimes) Applies(e collect.Env) bool { return !e.HasPlesk && !e.OtherPanel }

const (
	maxRuntimeApps  = 200
	maxRuntimeProcs = 4000
	maxCommand      = 64 << 10
	maxCommands     = 32 << 20 // memory for the command lines of all of them
	maxUnixTable    = 16 << 20
	maxManifest     = 1 << 20
	appClimb        = 4  // folders above the one where a program runs
	maxScriptArgs   = 16 // arguments looked for on the disk: any account chooses those of its programs
)

var runtimesTime = 3 * time.Minute // for all the applications together

// languages recognises the program itself, never its command line.
var languages = []struct {
	name string
	re   *regexp.Regexp
}{
	{"node", regexp.MustCompile(`^node(js)?$`)},
	{"python", regexp.MustCompile(`^((platform-)?python(\d(\.\d+)?)?t?|uwsgi(-core)?|uwsgi_python\d*)$`)},
	{"java", regexp.MustCompile(`^java$`)},
	{"ruby", regexp.MustCompile(`^ruby(\d\.\d)?$`)},
	{"dotnet", regexp.MustCompile(`^dotnet$`)},
}

// manifests show that a folder holds an application, by language.
var manifests = map[string][]string{
	"node":   {"package.json"},
	"python": {"manage.py", "requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "wsgi.py", "asgi.py", "app.py", "main.py"},
	"ruby":   {"Gemfile"},
}

// systemFolder is where the system keeps its own programs.
var systemFolder = regexp.MustCompile(`^(|\.|(bin|sbin|lib|lib64|etc|proc|sys|dev|run|boot|usr/(bin|sbin|lib|lib64|libexec|share))(/.*)?|usr|var|home|opt|srv|root|tmp|var/www)$`)

// runProc is one running program.
type runProc struct {
	pid, parent, uid int
	lang, exe        string // exe: path without its first "/", "" when it was replaced since
	args             []string
	cwd, unit        string
	ports            []listener
	sockets          []string
	made             *deps.Compiled // Go and Rust only
	who              account
	apart            bool // its ports cannot be seen from here: another network of its own (datastores only)
}

// runApp is one application: the programs of one language that run in one folder.
type runApp struct {
	lang, dir string
	procs     []*runProc
	sites     []servedBy
}

// servedBy is a website that hands its visits to the application.
type servedBy struct {
	domain string
	site   hostedSite
}

func (Runtimes) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	ctx, done := context.WithTimeout(ctx, runtimesTime)
	defer done()
	procs, boxed, fronted, complete := runningPrograms(ctx, d.FS)
	if procs == nil && !complete {
		return nil, errors.New("running programs could not be listed")
	}
	apps, all := groupPrograms(ctx, d.FS, procs)
	complete = complete && all
	if len(apps) > maxRuntimeApps {
		apps, complete = apps[:maxRuntimeApps], false
	}
	allSites := linkSites(d.FS, apps)
	r := &runtimeReader{allSites: allSites && !fronted, ctx: ctx, d: d, accounts: accountNames(d.FS), budget: packageBudget{used: map[string]int{}}, jars: 4 * deps.JarBudget}
	list := []any{}
	for _, a := range apps {
		if ctx.Err() != nil {
			complete = false
			break
		}
		list = append(list, r.facts(a))
	}
	f := map[string]any{"panel": "none", "complete": complete, "in_containers": boxed, "list": list}
	if !complete {
		return f, collect.Partial("some running applications could not be read")
	}
	return f, nil
}

// runningPrograms reads /proc. Those of a container are counted only: their
// folders are not those of the server. fronted: a program whose settings are not
// read may hand visits to an application.
func runningPrograms(ctx context.Context, fsys fs.FS) (procs []*runProc, boxed int, fronted, complete bool) {
	tcp, ok := listenersAt(fsys)
	if !ok {
		return nil, 0, false, false
	}
	sockets := unixListeners(fsys)
	entries, err := fs.ReadDir(fsys, "proc")
	if err != nil || len(entries) > maxPortProcs {
		return nil, 0, false, false
	}
	complete = true
	room := maxCommands
	compiled := &programs{ctx: ctx, fsys: fsys, known: map[string]*deps.Compiled{}, left: deps.ProgramBudget}
	for _, e := range entries {
		if ctx.Err() != nil {
			complete = false
			break
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := "proc/" + e.Name()
		to, err := fs.ReadLink(fsys, dir+"/exe")
		if err != nil {
			// Not found: a thread of the kernel, or ended since. Refused: not known, and said.
			complete = complete && errors.Is(err, fs.ErrNotExist)
			continue
		}
		exe, replaced := strings.CutSuffix(to, " (deleted)")
		fronted = fronted || frontProgram.MatchString(path.Base(exe))
		lang := languageOf(path.Base(exe))
		if lang == "" && ownDotnet(fsys, strings.TrimPrefix(exe, "/")) {
			lang = "dotnet"
		}
		unit, inside := unitOf(fsys, dir+"/cgroup")
		var made *deps.Compiled
		if lang == "" && !inside && pid != ownPID {
			var looked bool
			made, looked = compiled.look(strings.TrimPrefix(exe, "/"), accountOf(fsys, dir+"/status"))
			complete = complete && looked
			if made != nil {
				lang = made.Language
				if replaced {
					old := made.Replaced()
					made = &old
				}
			}
		}
		if lang == "" {
			continue
		}
		if inside {
			boxed++
			continue
		}
		if len(procs) >= maxRuntimeProcs {
			complete = false
			break
		}
		cmd, err := readUpTo(fsys, dir+"/cmdline", maxCommand)
		if err != nil {
			complete = complete && errors.Is(err, fs.ErrNotExist)
			continue
		}
		if room -= len(cmd) + 16*bytes.Count(cmd, []byte{0}); room < 0 { // the text, and what Go keeps for each argument
			complete = false
			break
		}
		p := &runProc{pid: pid, lang: lang, unit: unit, made: made, who: accountOf(fsys, dir+"/status"), uid: uidOf(fsys, dir+"/status"), parent: parentOf(fsys, dir+"/status"),
			args: strings.Split(strings.TrimRight(string(cmd), "\x00"), "\x00")}
		if !replaced || made != nil {
			p.exe = strings.TrimPrefix(exe, "/")
		}
		if cwd, err := fs.ReadLink(fsys, dir+"/cwd"); err == nil && !strings.HasSuffix(cwd, " (deleted)") {
			p.cwd = strings.TrimPrefix(path.Clean(cwd), "/")
		}
		for _, fd := range firstEntries(fsys, dir+"/fd", maxProcFiles) {
			to, err := fs.ReadLink(fsys, dir+"/fd/"+fd.Name())
			if err != nil {
				continue
			}
			if m := socketRe.FindStringSubmatch(to); m != nil {
				if l, found := tcp[m[1]]; found && l.proto == "tcp" && !slices.Contains(p.ports, l) {
					p.ports = append(p.ports, l)
				}
				if s, found := sockets[m[1]]; found && !slices.Contains(p.sockets, s) {
					p.sockets = append(p.sockets, s)
				}
			}
		}
		procs = append(procs, p)
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].pid < procs[j].pid })
	return procs, boxed, fronted, complete
}

// frontProgram receives visits for other programs, by settings that are not read here.
var frontProgram = regexp.MustCompile(`^(haproxy|traefik|envoy|varnishd|squid|lighttpd|litespeed|openlitespeed|lshttpd|pound|h2o|cloudflared|frpc|ngrok)$`)

// ownDotnet recognises a .NET application started by its own program: the tools
// of .NET leave one of these files beside it.
func ownDotnet(fsys fs.FS, exe string) bool {
	if exe == "" || systemTools.MatchString(exe) {
		return false
	}
	for _, name := range []string{exe + ".runtimeconfig.json", exe + ".deps.json", path.Dir(exe) + "/appsettings.json"} {
		if info, err := fs.Lstat(fsys, name); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// ownPID is the agent itself, which is written in Go.
var ownPID = os.Getpid()

const maxPrograms = 500 // different programs looked into

// programs recognises those made from Go or Rust that do not come with the system.
type programs struct {
	ctx   context.Context
	fsys  fs.FS
	known map[string]*deps.Compiled
	left  int64
}

// look reads a program once; looked is false when it could not be, and may be one of them.
func (c *programs) look(exe string, who account) (made *deps.Compiled, looked bool) {
	if exe == "" || systemTools.MatchString(exe) {
		return nil, true
	}
	if made, seen := c.known[exe]; seen {
		return made, true
	}
	if len(c.known) >= maxPrograms || c.left <= 0 {
		return nil, false
	}
	if _, err := fs.Lstat(c.fsys, exe); err != nil {
		return nil, true // gone, or not a file of the server
	}
	if !who.reads(c.fsys, exe) {
		return nil, false
	}
	if p := deps.ReadCompiled(c.ctx, c.fsys, exe, &c.left); p.Language != "" {
		made = &p
	} else if c.left <= 0 {
		return nil, false
	}
	c.known[exe] = made
	return made, true
}

func languageOf(program string) string {
	for _, l := range languages {
		if l.re.MatchString(program) {
			return l.name
		}
	}
	return ""
}

// unixListeners maps the inode of each listening socket of /proc/net/unix to its path.
func unixListeners(fsys fs.FS) map[string]string {
	out := map[string]string{}
	b, err := readUpTo(fsys, "proc/net/unix", maxUnixTable)
	if err != nil {
		return out
	}
	const accepts = 1 << 16 // __SO_ACCEPTCON: the socket waits for connections
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) != 8 || !strings.HasPrefix(f[7], "/") {
			continue
		}
		if flags, err := strconv.ParseUint(f[3], 16, 32); err == nil && flags&accepts != 0 {
			out[f[6]] = f[7]
		}
	}
	return out
}

func parentOf(fsys fs.FS, name string) int {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PPid:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

func accountNames(fsys fs.FS) map[int]string {
	out := map[int]string{}
	for name, uid := range passwdUIDs(fsys) {
		if old, found := out[uid]; !found || name < old {
			out[uid] = name
		}
	}
	return out
}

// script is the file the program was asked to run, "" when it is not told.
func (p *runProc) script(fsys fs.FS) string {
	left := maxScriptArgs
	for _, a := range p.args[1:] {
		if a == "" || a[0] == '-' || len(a) > 4096 || strings.Contains(a, "\n") {
			continue
		}
		if left--; left < 0 {
			break
		}
		if !strings.HasPrefix(a, "/") {
			a = path.Join("/"+p.cwd, a)
		}
		real, err := safefs.Resolve(fsys, strings.TrimPrefix(path.Clean(a), "/"))
		if err != nil {
			continue
		}
		if info, err := fs.Lstat(fsys, real); err == nil && info.Mode().IsRegular() {
			return real
		}
	}
	return ""
}

// property is the value of "-Dname=value" given to Java.
func (p *runProc) property(name string) string {
	for _, a := range p.args {
		if v, ok := strings.CutPrefix(a, "-D"+name+"="); ok && strings.HasPrefix(v, "/") {
			return strings.TrimPrefix(path.Clean(v), "/")
		}
	}
	return ""
}

func (p *runProc) command() string { return strings.Join(p.args, " ") }

// pm2 is the manager of Node.js programs, not an application.
var pm2 = regexp.MustCompile(`^(PM2 v[^ ]+: God Daemon|\S*node(js)? /\S*/node_modules/pm2/(lib|bin)/)`)

// systemTools is where the packages of the system put their own programs.
var systemTools = regexp.MustCompile(`^(bin|sbin|lib|lib64|usr/(bin|sbin|lib|lib64|libexec|share))(/|$)`)

// groupPrograms makes applications of the programs, and leaves out the tools of the system.
// all is false when the time ran out before the end.
func groupPrograms(ctx context.Context, fsys fs.FS, procs []*runProc) (apps []*runApp, all bool) {
	byKey := map[string]*runApp{}
	all = true
	var managers []*runProc
	for _, p := range procs {
		if ctx.Err() != nil {
			all = false
			break
		}
		if p.lang == "node" && pm2.MatchString(p.command()) {
			managers = append(managers, p)
			continue
		}
		script := p.script(fsys)
		if p.made != nil {
			script = "" // its arguments are not its code
		}
		dir, sure := appFolder(fsys, p, script)
		serves := len(p.ports)+len(p.sockets) > 0
		if !sure && (!serves || (script != "" && p.lang != "java" && systemTools.MatchString(script))) {
			continue // a tool of the system, or a task that serves nothing
		}
		key := p.lang + "|" + dir
		if p.made != nil {
			key += "|" + p.exe // several programs often share one folder
		}
		if dir == "" {
			key += "|" + p.unit
			if p.unit == "" {
				key += strconv.Itoa(p.pid)
			}
		}
		a := byKey[key]
		if a == nil {
			a = &runApp{lang: p.lang, dir: dir}
			byKey[key] = a
			apps = append(apps, a)
		}
		a.procs = append(a.procs, p)
	}
	for _, m := range managers {
		if len(m.ports) > 0 && !slices.ContainsFunc(procs, func(c *runProc) bool { return c.parent == m.pid }) {
			apps = append(apps, &runApp{lang: m.lang, procs: []*runProc{m}}) // it manages nothing: any program can take this title
			continue
		}
		m.handPorts(apps)
	}
	// Those that answer first: they are the ones kept when there are too many.
	sort.SliceStable(apps, func(i, j int) bool { return apps[i].serves() && !apps[j].serves() })
	return apps, all
}

// handPorts gives the ports PM2 holds for its workers (its "cluster" mode) to
// their application, when only one can be meant.
func (p *runProc) handPorts(apps []*runApp) {
	var without []*runApp
	for _, a := range apps {
		if !a.serves() && slices.ContainsFunc(a.procs, func(c *runProc) bool { return c.parent == p.pid }) {
			without = append(without, a)
		}
	}
	if len(without) == 1 {
		without[0].procs[0].ports = p.ports // its sockets are for its own commands
	}
}

func (a *runApp) serves() bool {
	return slices.ContainsFunc(a.procs, func(p *runProc) bool { return len(p.ports)+len(p.sockets) > 0 })
}

// appFolder finds the folder of the application; sure is false when nothing in it says so.
func appFolder(fsys fs.FS, p *runProc, script string) (dir string, sure bool) {
	if p.lang == "java" {
		for _, dir := range []string{p.property("catalina.base"), path.Dir(script)} {
			if dir != "" && dir != "." && safefs.IsRealDir(fsys, dir) && !systemFolder.MatchString(dir) {
				return dir, true
			}
		}
	}
	if p.made != nil {
		dir := path.Dir(p.exe)
		if dir == "." {
			dir = ""
		}
		return dir, p.unit != "" && !managed.MatchString(p.unit)
	}
	starts := []string{p.cwd}
	if script != "" {
		starts = append(starts, path.Dir(script))
	}
	for _, start := range starts {
		dir := start
		for i := 0; i < appClimb && !systemFolder.MatchString(dir); i++ {
			for _, name := range manifests[p.lang] {
				if info, err := fs.Lstat(fsys, dir+"/"+name); err == nil && info.Mode().IsRegular() && path.Base(dir) != "node_modules" && !strings.Contains("/"+dir+"/", "/node_modules/") {
					return dir, true
				}
			}
			dir = path.Dir(dir)
		}
	}
	for _, start := range starts {
		if !systemFolder.MatchString(start) && safefs.IsRealDir(fsys, start) {
			return start, false
		}
	}
	return "", false
}

// linkSites finds the websites that hand their visits to each application; it
// tells whether every setting of the web servers was read.
func linkSites(fsys fs.FS, apps []*runApp) bool {
	w := &webConf{fsys: fsys, left: maxWebTotal}
	ip := ownIP()
	for _, m := range mergeSites(w.all()) {
		if m.domain == "" || (len(m.ports) == 0 && len(m.sockets) == 0) {
			continue
		}
		for _, a := range apps {
			if len(a.sites) < maxAppSites && a.answers(m.ports, m.sockets) {
				a.sites = append(a.sites, servedBy{m.domain, hostedSite{hosting: "physical", ssl: m.ssl, ip: firstNonEmpty(m.addr, ip)}})
			}
		}
	}
	return !w.partial
}

func (a *runApp) answers(ports []int, sockets []string) bool {
	return slices.ContainsFunc(a.procs, func(p *runProc) bool {
		return slices.ContainsFunc(p.ports, func(l listener) bool { return slices.Contains(ports, l.port) }) ||
			slices.ContainsFunc(p.sockets, func(s string) bool {
				return slices.ContainsFunc(sockets, func(to string) bool { return sameSocket(s, to) })
			})
	})
}

// sameSocket compares two paths: /var/run is a link to /run.
func sameSocket(a, b string) bool {
	return strings.TrimPrefix(path.Clean(a), "/var") == strings.TrimPrefix(path.Clean(b), "/var")
}

type runtimeReader struct {
	ctx      context.Context
	d        collect.Deps
	accounts map[int]string
	budget   packageBudget
	packages []installed
	listed   bool
	unlisted bool  // the packages of the system could not be read
	allSites bool  // every way from a website to an application is known
	jars     int64 // bytes that may still be read of the archives of Java, for the server
}

func (r *runtimeReader) facts(a *runApp) map[string]any {
	f := map[string]any{"language": a.lang, "ports": a.ports(), "root": a.root()}
	if !a.root() && slices.ContainsFunc(a.procs, func(p *runProc) bool { return p.uid < 0 }) {
		f["root"] = nil // the account of one of its programs could not be read
	}
	name, unit := a.name()
	f["name"] = name
	if unit != "" {
		f["service"] = unit
	}
	if a.dir != "" {
		f["path"] = siteText("path", a.dir)
	}
	if who := a.account(r.accounts); who != "" {
		f["account"] = who
	}
	if len(a.sites) > 0 {
		names := []any{}
		for _, s := range a.sites {
			names = append(names, siteText("domain", s.domain))
		}
		f["domain"], f["sites"] = names[0], names
	}
	switch a.lang {
	case "node":
		r.node(a, f)
	case "python":
		r.python(a, f)
	case "java":
		r.java(a, f)
	case "ruby":
		r.ruby(a, f)
	case "go", "rust":
		r.compiled(a, f)
	}
	return f
}

// root tells whether a program of the application works as root. One that starts
// as root and hands the work to its own workers under another account does not count.
func (a *runApp) root() bool {
	return slices.ContainsFunc(a.procs, func(p *runProc) bool {
		return p.uid == 0 && !slices.ContainsFunc(a.procs, func(c *runProc) bool { return c.parent == p.pid && c.uid != 0 })
	})
}

func (a *runApp) account(names map[int]string) string {
	if a.root() {
		return "root"
	}
	for _, p := range a.procs {
		if p.uid > 0 {
			return accountName(names[p.uid])
		}
	}
	return ""
}

// managed are services that start other programs: they do not name an application.
var managed = regexp.MustCompile(`^(pm2([-@].*)?|supervisor(d)?|cron|crond|ssh|sshd|containerd|docker)$`)

func (a *runApp) name() (name, unit string) {
	for _, p := range a.procs {
		if p.unit != "" && !managed.MatchString(p.unit) {
			return p.unit, p.unit // unitOf already refused what identifies a customer
		}
	}
	if base := a.folderName(); a.dir != "" && containerName.MatchString(base) && !privacy.Leaks("name", base) {
		return base, ""
	}
	return a.lang, ""
}

// folderName is the last part of the folder, or the program itself when it is compiled.
func (a *runApp) folderName() string {
	if len(a.procs) > 0 && a.procs[0].made != nil {
		return path.Base(a.procs[0].exe)
	}
	return path.Base(a.dir)
}

func (a *runApp) ports() []any {
	type port struct {
		n     int
		scope string
	}
	seen := map[port]bool{}
	var all []port
	for _, p := range a.procs {
		for _, l := range p.ports {
			if k := (port{l.port, scope(l.host)}); !seen[k] {
				seen[k] = true
				all = append(all, k)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].n < all[j].n || (all[i].n == all[j].n && all[i].scope < all[j].scope)
	})
	out := []any{}
	for _, p := range all[:min(len(all), maxContainerPorts)] {
		out = append(out, map[string]any{"port": p.n, "scope": p.scope})
	}
	return out
}

// commandIs tells whether one of the programs was started this way.
func (a *runApp) commandIs(re *regexp.Regexp) bool {
	return slices.ContainsFunc(a.procs, func(p *runProc) bool { return re.MatchString(p.command()) })
}

// pkg is the version of a system package, and whether the system itself provides it.
func (r *runtimeReader) pkg(match func(installed) bool) (version string, own, found bool) {
	if !r.listed {
		r.listed = true
		if _, err := fs.Stat(r.d.FS, dpkgStatus); err == nil {
			r.packages, err = readDpkg(r.d.FS)
			r.unlisted = err != nil
		} else if out, err := run(r.ctx, r.d, "rpm-packages"); err == nil {
			r.packages = parseRPM(string(out))
		} else {
			r.unlisted = true
		}
	}
	for _, p := range r.packages {
		if match(p) {
			return p.version, !p.foreign, true
		}
	}
	return "", false, false
}

var (
	upstreamVersion = regexp.MustCompile(`^(?:\d+:)?v?(\d{1,5}(?:\.\d{1,5}){1,2})`)
	nodeInPath      = regexp.MustCompile(`/v?(\d{1,3}\.\d{1,3}\.\d{1,3})/bin/node$`)
	nodeHeader      = regexp.MustCompile(`(?m)^#define NODE_(MAJOR|MINOR|PATCH)_VERSION (\d{1,3})\s*$`)
	pythonInName    = regexp.MustCompile(`python(\d\.\d{1,3})t?$`)
	venvVersion     = regexp.MustCompile(`(?m)^version(?:_info)?\s*=\s*(\d\.\d{1,3})`)
	venvSystem      = regexp.MustCompile(`(?m)^home\s*=\s*/usr/bin/?\s*$`)
)

// from says who provides a version: the system corrects its own packages itself.
func from(f map[string]any, version string, own bool) {
	f["version"], f["version_from"] = version, map[bool]string{true: "system", false: "other"}[own]
}

func (r *runtimeReader) nodeVersion(a *runApp, f map[string]any) {
	for _, p := range a.procs {
		if p.exe == "" {
			continue
		}
		if p.exe == "usr/bin/node" || p.exe == "usr/bin/nodejs" {
			if v, own, ok := r.pkg(func(i installed) bool { return i.name == "nodejs" }); ok {
				if m := upstreamVersion.FindStringSubmatch(v); m != nil {
					from(f, m[1], own)
					return
				}
			}
		}
		if m := nodeInPath.FindStringSubmatch(p.exe); m != nil {
			from(f, m[1], false)
			return
		}
		// Installed next to every official build.
		b, err := safefs.ReadFile(r.d.FS, path.Join(path.Dir(path.Dir(p.exe)), "include/node/node_version.h"), maxManifest)
		if err != nil {
			continue
		}
		part := map[string]string{}
		for _, m := range nodeHeader.FindAllSubmatch(b, -1) {
			part[string(m[1])] = string(m[2])
		}
		if len(part) == 3 {
			from(f, part["MAJOR"]+"."+part["MINOR"]+"."+part["PATCH"], false)
			return
		}
	}
}

// nodeFrameworks in the order they win: Next.js is often there beside Express.
var nodeFrameworks = [][2]string{{"next", "next"}, {"nuxt", "nuxt"}, {"@nestjs/core", "nest"}, {"express", "express"}, {"fastify", "fastify"}, {"koa", "koa"}}

var nodeDev = regexp.MustCompile(`(^|[ /])(next|nuxt|nuxi|astro|remix|vinxi)(\.m?js)? (\S+ )?dev( |$)|` +
	`(^|[ /])(nodemon|ts-node-dev|webpack-dev-server|vue-cli-service serve|react-scripts(\.js)? start|ng(\.js)? serve|webpack(\.js)? serve)(\.js)?( |$)|` +
	`(^|[ /])vite(\.js)?( (dev|serve|-\S+.*))?$|(^|[ /])nest(\.js)? start .*--(watch|debug)`)

func (r *runtimeReader) node(a *runApp, f map[string]any) {
	r.nodeVersion(a, f)
	dev := a.commandIs(nodeDev) || slices.ContainsFunc(a.procs, (*runProc).inspected)
	f["dev_server"] = dev
	framework := ""
	used := []string{"package.json", "node_modules"}
	for _, lock := range []string{"node_modules/.package-lock.json", "package-lock.json", "npm-shrinkwrap.json", "node_modules/.pnpm", "yarn.lock"} { // the first one is read
		if _, err := fs.Lstat(r.d.FS, path.Join(a.dir, lock)); a.dir != "" && err == nil {
			used = append(used, lock)
			break
		}
	}
	if !a.mayRead(r.d.FS, used...) {
		f["deps"] = deps.Result{Status: deps.StatusUnreadable, Ecosystem: "npm"}.Facts()
	} else if a.dir != "" {
		var pack struct{ Dependencies map[string]json.RawMessage }
		if b, err := safefs.ReadFile(r.d.FS, a.dir+"/package.json", maxManifest); err == nil && json.Unmarshal(b, &pack) == nil {
			for _, known := range nodeFrameworks {
				if _, uses := pack.Dependencies[known[0]]; uses {
					framework = known[1]
					var own struct{ Version string }
					// pnpm makes a link of it, inside node_modules.
					if real, err := safefs.Resolve(r.d.FS, a.dir+"/node_modules/"+known[0]); err == nil {
						if b, err := safefs.ReadFile(r.d.FS, real+"/package.json", maxManifest); err == nil && json.Unmarshal(b, &own) == nil {
							if v := siteVersion(own.Version); v != "" {
								f["framework_version"] = v
							}
						}
					}
					break
				}
			}
		}
		r.budget.put(f, a.dir, deps.ReadNode(r.d.FS, a.dir))
	} else {
		f["deps"] = deps.Result{Status: deps.StatusMissing, Ecosystem: "npm"}.Facts()
	}
	if framework != "" {
		f["framework"] = framework
	}
	switch {
	case dev:
		f["mode"] = "development"
	case framework == "next" || framework == "nuxt": // started any other way, both run what was built for production
		f["mode"] = "production"
	default:
		for _, p := range a.procs {
			if t := unitMode(r.d.FS, p.unit); t != "" {
				f["mode"] = t
				break
			}
		}
	}
}

// inspected tells whether Node.js was started with its debugger, or to restart at each change.
func (p *runProc) inspected() bool {
	value := false
	for _, a := range p.args[1:] {
		if value { // of the option before it
			value = false
			continue
		}
		if a == "" || a[0] != '-' {
			return false
		}
		switch a {
		case "-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions":
			value = true
		}
		if name, _, _ := strings.Cut(a, "="); name == "--inspect" || name == "--inspect-brk" || name == "--watch" {
			return true
		}
	}
	return false
}

var (
	unitNodeEnv = regexp.MustCompile(`(?m)^\s*(?:Environment|ExecStart)\s*=(?:.*?[\s"'])?NODE_ENV=([A-Za-z0-9_-]{1,32})`)
	unitEnvFile = regexp.MustCompile(`(?m)^\s*EnvironmentFile\s*=\s*-?(/\S+)\s*$`)
	fileNodeEnv = regexp.MustCompile(`(?m)^\s*(?:export\s+)?NODE_ENV\s*=\s*["']?([A-Za-z0-9_-]{1,32})["']?\s*$`)
)

// unitMode reads NODE_ENV in the settings of a systemd service, and nothing else of them.
func unitMode(fsys fs.FS, unit string) string {
	if unit == "" {
		return ""
	}
	names := []string{unit}
	if i := strings.Index(unit, "@"); i > 0 {
		names = append(names, unit[:i+1])
	}
	read := func(name string) []byte {
		real, err := safefs.Resolve(fsys, name)
		if err != nil {
			return nil
		}
		b, err := safefs.ReadFile(fsys, real, 256<<10)
		if err != nil {
			return nil
		}
		return b
	}
	mode := ""
	look := func(b []byte) {
		for _, m := range unitEnvFile.FindAllSubmatch(b, 10) {
			for _, v := range fileNodeEnv.FindAllSubmatch(read(strings.TrimPrefix(path.Clean(string(m[1])), "/")), -1) {
				mode = string(v[1])
			}
		}
		for _, m := range unitNodeEnv.FindAllSubmatch(b, -1) {
			mode = string(m[1])
		}
	}
	for _, n := range names {
		for _, dir := range []string{"usr/lib/systemd/system/", "etc/systemd/system/"} {
			look(read(dir + n + ".service"))
			entries, _ := safefs.ReadDir(fsys, dir+n+".service.d", 100)
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".conf") {
					look(read(dir + n + ".service.d/" + e.Name()))
				}
			}
		}
	}
	switch envToken(mode) {
	case "production", "development":
		return mode
	}
	return ""
}

var (
	pythonDev = regexp.MustCompile(`(^|[ /])(manage\.py|django-admin)( \S+)* runserver( |$)|(^|[ /])flask( \S+)* run( |$)|-m flask( \S+)* run( |$)|` +
		`(^|[ /])(uvicorn|gunicorn|hypercorn)( .*)? --reload( |$)|(^|[ /])fastapi dev( |$)|-m http\.server( |$)`)
	pythonServers = regexp.MustCompile(`(?:^|[ /])(gunicorn|uvicorn|hypercorn|daphne|waitress-serve|uwsgi|granian)[: ]`)
	// The pages Django only shows with DEBUG = True (django/views/debug.py).
	djangoPages = regexp.MustCompile(`<title>(Page not found at |DisallowedHost\s+at )|<code>DEBUG = True</code>`)
	// The error page of nginx and Apache themselves: the application was not asked.
	webServerPage = regexp.MustCompile(`<title>40[04] (Not Found|Bad Request)</title>`)
	// The servers these frameworks keep for development.
	devServers = regexp.MustCompile(`^(Werkzeug|WSGIServer)/`)
)

func (r *runtimeReader) pythonVersion(a *runApp, venvs []string, f map[string]any) string {
	for _, p := range a.procs {
		m := pythonInName.FindStringSubmatch(p.exe)
		if m == nil {
			continue
		}
		r.pythonFrom(f, m[1], strings.HasPrefix(p.exe, "usr/bin/") || strings.HasPrefix(p.exe, "usr/libexec/"))
		return m[1]
	}
	for _, dir := range venvs {
		if b, err := safefs.ReadFile(r.d.FS, dir+"/pyvenv.cfg", 64<<10); err == nil {
			if m := venvVersion.FindSubmatch(b); m != nil {
				if venvSystem.Match(b) { // made with the Python of the system, which uWSGI loads too
					r.pythonFrom(f, string(m[1]), true)
				} else {
					f["version"] = string(m[1]) // who provides it is not known
				}
				return string(m[1])
			}
		}
	}
	return ""
}

// pythonFrom writes the version, and who provides it; place: it is where the system puts its own.
func (r *runtimeReader) pythonFrom(f map[string]any, v string, place bool) {
	_, own, found := r.pkg(func(i installed) bool {
		return i.name == "python"+v || i.name == "python"+v+"-minimal" || i.name == "platform-python" ||
			(i.name == "python3" && strings.HasPrefix(i.version[strings.Index(i.version, ":")+1:], v+"."))
	})
	if r.unlisted && place {
		f["version"] = v // who provides it is not known
		return
	}
	from(f, v, found && own && place)
}

// venvs are the private folders of packages the application runs with.
func (r *runtimeReader) venvs(a *runApp) []string {
	var out []string
	add := func(dir string) {
		real, err := safefs.Resolve(r.d.FS, dir)
		if err != nil || slices.Contains(out, real) {
			return
		}
		if info, err := fs.Lstat(r.d.FS, real+"/pyvenv.cfg"); err == nil && info.Mode().IsRegular() {
			out = append(out, real)
		}
	}
	for _, p := range a.procs {
		for _, arg := range p.args[:min(2, len(p.args))] { // ".../venv/bin/python" and ".../venv/bin/gunicorn"
			if !strings.HasPrefix(arg, "/") {
				arg = path.Join("/"+p.cwd, arg)
			}
			if bin := path.Dir(path.Clean(arg)); path.Base(bin) == "bin" {
				add(strings.TrimPrefix(path.Dir(bin), "/"))
			}
		}
	}
	if len(out) > 0 || a.dir == "" {
		return out // the one it runs with, not another one beside it
	}
	for _, dir := range []string{a.dir, path.Dir(a.dir)} {
		if systemFolder.MatchString(dir) {
			continue
		}
		entries, _ := safefs.ReadDir(r.d.FS, dir, 1000)
		for _, e := range entries {
			if e.IsDir() {
				add(dir + "/" + e.Name())
			}
		}
	}
	if len(out) > 1 {
		return nil // which one is used is not known
	}
	return out
}

func (r *runtimeReader) python(a *runApp, f map[string]any) {
	venvs := r.venvs(a)
	version := r.pythonVersion(a, venvs, f)
	var folders []string
	for _, dir := range venvs {
		for _, lib := range []string{"lib", "lib64"} {
			entries, _ := safefs.ReadDir(r.d.FS, dir+"/"+lib, 100)
			for _, e := range entries {
				if packs := dir + "/" + lib + "/" + e.Name() + "/site-packages"; safefs.IsRealDir(r.d.FS, packs) && slices.ContainsFunc(a.procs, func(p *runProc) bool { return p.who.reads(r.d.FS, packs) }) {
					folders = append(folders, packs)
				}
			}
		}
	}
	if len(folders) == 0 && version != "" && a.dir != "" { // installed for the whole server, outside the packages of the system
		for _, dir := range []string{"usr/local/lib/python" + version + "/dist-packages", "usr/local/lib/python" + version + "/site-packages"} {
			if safefs.IsRealDir(r.d.FS, dir) {
				folders = append(folders, dir)
			}
		}
	}
	r.budget.put(f, a.dir, deps.ReadPyPI(r.d.FS, folders))

	has := func(name string) string {
		for _, dir := range folders {
			entries, _ := safefs.ReadDir(r.d.FS, dir, 20000)
			for _, e := range entries {
				if v, ok := strings.CutPrefix(strings.ToLower(e.Name()), name+"-"); ok && strings.HasSuffix(v, ".dist-info") {
					return strings.TrimSuffix(v, ".dist-info")
				}
			}
		}
		return ""
	}
	framework := ""
	if _, err := fs.Lstat(r.d.FS, a.dir+"/manage.py"); a.dir != "" && err == nil {
		framework = "django"
	}
	for _, name := range []string{"fastapi", "django", "flask"} {
		if v := has(name); v != "" && (framework == "" || framework == name) {
			framework = name
			if v = siteVersion(v); v != "" {
				f["framework_version"] = v
			}
		}
	}
	server := ""
	for _, p := range a.procs {
		if m := pythonServers.FindStringSubmatch(p.command() + " "); m != nil {
			server = m[1]
			break
		}
		if strings.HasPrefix(path.Base(p.exe), "uwsgi") {
			server = "uwsgi"
		}
	}
	if server != "" {
		f["server"] = server
	}
	dev := a.commandIs(pythonDev)
	if framework == "" {
		f["dev_server"] = dev
		return
	}
	f["framework"] = framework
	if framework == "django" || framework == "flask" {
		debug, seen := r.pythonDebug(a, framework)
		dev = dev || seen
		f["debug"] = nil // null: the application was asked, and its answer does not tell
		if debug != nil {
			f["debug"] = *debug
		}
	}
	f["dev_server"] = dev
	switch {
	case dev:
		f["mode"] = "development"
	case server != "":
		f["mode"] = "production"
	}
}

// addresses are where the application answers on this server.
func (a *runApp) addresses() []string {
	var out []string
	for _, p := range a.procs {
		for _, l := range p.ports {
			host := l.host
			if host == "*" {
				host = "127.0.0.1"
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				out = append(out, netip.AddrPortFrom(ip, uint16(l.port)).String()) // #nosec G115 -- read from 16 bits
			}
		}
		out = append(out, p.sockets...)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

const maxAsked = 4 // addresses of one application

func (r *runtimeReader) ask(address, page string) (probe.Response, bool) {
	p, ok := r.d.Probe.(probe.Apps)
	if !ok {
		return probe.Response{}, false
	}
	res, err := p.App(r.ctx, address, page)
	return res, err == nil && res.Code < 500
}

// pythonDebug asks the application for one page and recognises what only the
// debug mode answers; dev tells that a server kept for development answered.
func (r *runtimeReader) pythonDebug(a *runApp, framework string) (debug *bool, dev bool) {
	yes, no := true, false
	page := "/" + fmt.Sprintf("no-such-page-%d", time.Now().UnixNano())
	if framework == "flask" {
		page = "/?__debugger__=yes&cmd=resource&f=style.css" // the style sheet of the debugger of Werkzeug
	}
	at := a.addresses()
	for _, address := range at[:min(len(at), maxAsked)] {
		res, ok := r.ask(address, page)
		if !ok {
			continue
		}
		dev = dev || devServers.MatchString(res.Header.Get("Server"))
		switch {
		case framework == "flask":
			if res.Code == 200 && strings.HasPrefix(res.Header.Get("Content-Type"), "text/css") && strings.Contains(string(res.Body), "debugger") {
				return &yes, dev
			}
			debug = &no
		case (res.Code == 404 || res.Code == 400) && djangoPages.Match(res.Body):
			return &yes, dev
		case res.Code == 404 || res.Code == 400:
			debug = &no
		}
	}
	if debug != nil || framework == "flask" || r.d.Probe == nil {
		return debug, dev
	}
	// Sent to HTTPS by the application itself: asked again through its site.
	for _, s := range a.sites[:min(len(a.sites), maxAsked)] {
		res, err := siteProber(r.d.Probe, s.site.ssl).Get(r.ctx, s.site.ip, s.domain, page)
		if err == nil && (res.Code == 404 || res.Code == 400) && !webServerPage.Match(res.Body) {
			on := djangoPages.Match(res.Body)
			return &on, dev
		}
	}
	return nil, dev
}
