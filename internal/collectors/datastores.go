package collectors

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/probe"
)

// Datastores lists the databases and the caches that run on a server without a control
// panel, and tells whether they answer without a password. Never what they hold, nor the
// names of their databases and accounts.
type Datastores struct{}

func (Datastores) Name() string               { return "datastores" }
func (Datastores) Applies(e collect.Env) bool { return !e.HasPlesk && !e.OtherPanel }

const maxStores = 50

var storesTime = time.Minute

// engines recognises the program itself. On Debian, redis-server is a link to redis-check-rdb.
var engines = []struct {
	name     string
	re       *regexp.Regexp
	packages *regexp.Regexp
}{
	{"postgresql", regexp.MustCompile(`^(postgres|postmaster)$`), nil},
	{"mariadb", regexp.MustCompile(`^mariadbd$`), regexp.MustCompile(`^(mariadb-server(-core)?(-\d+\.\d+)?|MariaDB-server)$`)},
	{"mysql", regexp.MustCompile(`^mysqld$`), regexp.MustCompile(`^mysql(-community)?-server(-core)?(-\d+\.\d+)?$`)},
	{"redis", regexp.MustCompile(`^redis-(server|check-rdb)$`), regexp.MustCompile(`^(redis-server|redis)$`)},
	{"valkey", regexp.MustCompile(`^valkey-(server|check-rdb)$`), regexp.MustCompile(`^(valkey-server|valkey)$`)},
	{"mongodb", regexp.MustCompile(`^mongod$`), regexp.MustCompile(`^mongodb-org-server$`)},
	{"memcached", regexp.MustCompile(`^memcached$`), regexp.MustCompile(`^memcached$`)},
}

type storeReader struct {
	ctx      context.Context
	d        collect.Deps
	packages *runtimeReader // the list of the packages
	ask      probe.Stores
	outside  []netip.Addr
	inner    []netip.Prefix
	names    map[int]string
	rules    int   // lines of access rules still to keep
	left     int64 // bytes of settings files still to read, for all the servers together
}

func (Datastores) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	ctx, done := context.WithTimeout(ctx, storesTime)
	defer done()
	procs, boxed, complete := runningStores(ctx, d.FS)
	if procs == nil && !complete {
		return nil, errors.New("running programs could not be listed")
	}
	r := &storeReader{ctx: ctx, d: d, packages: &runtimeReader{ctx: ctx, d: d}, names: accountNames(d.FS), left: maxPgBytes, rules: maxPgRules}
	ask, ok := d.Probe.(probe.Stores)
	if ok {
		r.ask = ask
		var err error
		if r.outside, r.inner, err = ask.Networks(); err != nil {
			return nil, errors.New("network interfaces could not be listed")
		}
	}
	// Any account may run programs with these names: those of the system come first, so
	// that the others cannot use up the time and the places of the real ones.
	sort.SliceStable(procs, func(i, j int) bool { return procs[i].system() && !procs[j].system() })
	if len(procs) > maxStores {
		procs, complete = procs[:maxStores], false
	}
	list := []any{}
	for _, p := range procs {
		if ctx.Err() != nil {
			complete = false
			break
		}
		list = append(list, r.facts(p))
	}
	f := map[string]any{"panel": "none", "complete": complete, "in_containers": boxed, "list": list}
	if !complete {
		return f, collect.Partial("some running databases could not be read")
	}
	return f, nil
}

func (p *runProc) system() bool { return p.uid >= 0 && p.uid < 1000 }

func engineOf(program string) string {
	for _, e := range engines {
		if e.re.MatchString(program) {
			return e.name
		}
	}
	return ""
}

// runningStores reads /proc: one entry for each server, not for the programs it starts itself.
func runningStores(ctx context.Context, fsys fs.FS) (procs []*runProc, boxed int, complete bool) {
	at, ok := listenersAt(fsys)
	if !ok {
		return nil, 0, false
	}
	entries, err := fs.ReadDir(fsys, "proc")
	if err != nil || len(entries) > maxPortProcs {
		return nil, 0, false
	}
	complete = true
	here, _ := fs.ReadLink(fsys, "proc/self/ns/net")
	found := map[int]*runProc{}
	box := map[int]bool{}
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
			complete = complete && errors.Is(err, fs.ErrNotExist)
			continue
		}
		exe, replaced := strings.CutSuffix(to, " (deleted)")
		engine := engineOf(path.Base(exe))
		if engine == "" {
			continue
		}
		p := &runProc{pid: pid, lang: engine, parent: parentOf(fsys, dir+"/status"), who: accountOf(fsys, dir+"/status"), uid: uidOf(fsys, dir+"/status")}
		found[pid] = p
		if p.unit, box[pid] = unitOf(fsys, dir+"/cgroup"); box[pid] {
			continue
		}
		if !replaced {
			p.exe = strings.TrimPrefix(exe, "/")
		}
		cmd, err := readUpTo(fsys, dir+"/cmdline", maxCommand)
		if err != nil {
			complete = complete && errors.Is(err, fs.ErrNotExist)
			delete(found, pid)
			continue
		}
		p.args = strings.Split(string(bytes.TrimRight(cmd, " \x00")), "\x00")
		if cwd, err := fs.ReadLink(fsys, dir+"/cwd"); err == nil && !strings.HasSuffix(cwd, " (deleted)") {
			p.cwd = strings.TrimPrefix(path.Clean(cwd), "/")
		}
		files := firstEntries(fsys, dir+"/fd", maxProcFiles)
		network, err := fs.ReadLink(fsys, dir+"/ns/net")
		p.apart = len(files) == 0 || len(files) >= maxProcFiles || err != nil || network != here
		for _, fd := range files {
			to, err := fs.ReadLink(fsys, dir+"/fd/"+fd.Name())
			if err != nil {
				continue
			}
			if m := socketRe.FindStringSubmatch(to); m != nil {
				if l, listens := at[m[1]]; listens && (l.proto == "tcp" || engine == "memcached") && !slices.Contains(p.ports, l) {
					p.ports = append(p.ports, l)
				}
			}
		}
		// Started again as another program meanwhile: what was read belongs to both.
		if again, err := fs.ReadLink(fsys, dir+"/exe"); err != nil || again != to {
			complete = complete && errors.Is(err, fs.ErrNotExist)
			delete(found, pid)
			continue
		}
	}
	for pid, p := range found {
		if parent := found[p.parent]; parent != nil && parent.lang == p.lang {
			continue // started by the server itself
		}
		if box[pid] {
			boxed++
			continue
		}
		if strings.Contains(strings.Join(p.args, " "), "[sentinel]") || (strings.HasSuffix(p.exe, "-check-rdb") && len(p.ports) == 0 && p.unit == "") {
			continue // watches other servers and holds no data; or the tool that checks a file
		}
		procs = append(procs, p)
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].pid < procs[j].pid })
	return procs, boxed, complete
}

func (r *storeReader) facts(p *runProc) map[string]any {
	f := map[string]any{"engine": p.lang, "name": p.lang, "root": nil, "version": nil, "ports": (&runApp{procs: []*runProc{p}}).ports()}
	if p.unit != "" && !managed.MatchString(p.unit) {
		f["name"], f["service"] = p.unit, p.unit
	}
	if p.uid >= 0 {
		f["root"] = p.uid == 0
		if who := accountName(r.names[p.uid]); who != "" {
			f["account"] = who
		}
	}
	f["outside"] = slices.ContainsFunc(p.ports, r.reached)
	if p.apart {
		f["outside"] = nil
	}
	if p.lang == "postgresql" {
		r.postgres(p, f)
		return f
	}
	for _, e := range engines {
		if e.name == p.lang {
			if v, own, ok := r.packages.pkg(func(i installed) bool { return e.packages.MatchString(i.name) }); ok && systemTools.MatchString(p.exe) {
				if m := upstreamVersion.FindStringSubmatch(v); m != nil {
					from(f, m[1], own)
				}
			}
		}
	}
	switch p.lang {
	case "redis", "valkey":
		r.question(p, f, "redis")
	case "memcached", "mongodb":
		r.question(p, f, p.lang)
	}
	return f
}

// reached tells whether another machine can reach this port, a firewall left aside.
func (r *storeReader) reached(l listener) bool {
	if l.host == "*" {
		return len(r.outside) > 0
	}
	a, err := netip.ParseAddr(l.host)
	if err != nil || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	return !slices.ContainsFunc(r.inner, func(p netip.Prefix) bool { return p.Contains(a) })
}

// question asks the store itself, once from inside the server and once through its
// outside address: Redis does not answer both in the same way.
func (r *storeReader) question(p *runProc, f map[string]any, engine string) {
	open, udp, clear, here := false, false, true, false
	var told probe.Store
	told.MaxMemory = -1
	keep := func(s probe.Store) {
		if told.Version == "" {
			told.Version = s.Version
		}
		if s.MaxMemory >= 0 && s.Access == probe.Open {
			told.MaxMemory = s.MaxMemory
		}
	}
	heard := false // one answer at least that tells, from inside
	for _, l := range p.ports {
		if engine == "redis" && slices.ContainsFunc(p.ports, func(o listener) bool { return o.port+10000 == l.port }) {
			continue // the port servers of a cluster use between themselves
		}
		if l.proto == "udp" {
			udp = udp || (engine == "memcached" && r.reached(l)) // it has no password there
			open = open || udp
			continue
		}
		if r.ask == nil {
			clear = false
			continue
		}
		if s, err := r.ask.Store(r.ctx, r.inside(l), engine); err == nil {
			keep(s)
			heard = heard || s.Access != probe.Unclear
			here = here || s.Access == probe.Open
		}
		if r.reached(l) {
			s, ok := r.fromOutside(l, engine)
			keep(s)
			open = open || s.Access == probe.Open
			clear = clear && ok && s.Access != probe.Unclear
		}
	}
	f["open"] = nil
	if engine == "memcached" {
		f["open_udp"] = nil
		if !p.apart {
			f["open_udp"] = udp
		}
	}
	if (open || clear) && !p.apart {
		f["open"] = open
	}
	if engine == "mongodb" {
		f["open_local"] = nil
		if heard {
			f["open_local"] = here
		}
	}
	if told.Version != "" {
		if f["version_from"] == nil {
			f["version_from"] = "other"
		}
		f["version"] = told.Version
	}
	if engine == "redis" && told.MaxMemory >= 0 {
		f["max_memory_mb"] = int(told.MaxMemory >> 20)
		if told.MaxMemory&(1<<20-1) != 0 {
			f["max_memory_mb"] = int(told.MaxMemory>>20) + 1 // a small limit is not "none"
		}
	}
}

func (r *storeReader) inside(l listener) string {
	host := l.host
	if host == "*" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(l.port))
}

// fromOutside goes through an address other machines use; false when none answered.
func (r *storeReader) fromOutside(l listener, engine string) (probe.Store, bool) {
	hosts := []string{l.host}
	if l.host == "*" {
		hosts = nil
		for _, v4 := range []bool{true, false} {
			for _, a := range r.outside {
				if a.Is4() == v4 {
					hosts = append(hosts, a.String())
					break
				}
			}
		}
	}
	for _, h := range hosts {
		if s, err := r.ask.Store(r.ctx, net.JoinHostPort(h, strconv.Itoa(l.port)), engine); err == nil {
			return s, true
		}
	}
	return probe.Store{MaxMemory: -1}, false
}
