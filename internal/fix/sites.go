package fix

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"agent/internal/collectors"
	"agent/internal/probe"
	"agent/internal/runner"
	"agent/internal/safefs"
)

// site is one site to correct: it is opened before and after the change.
type site struct {
	domain, addr string
	paths        []string // pages opened, "/" when empty
	late         bool     // not looked at: no time left
	left         string   // why it is left to a person
	dir          string   // folder of the application
	id           string   // number of the WordPress in WP Toolkit
	info         collectors.SiteInfo
}

func (s site) name() string {
	if len(s.paths) > 0 && s.paths[0] != "/" {
		return s.domain + strings.TrimSuffix(s.paths[0], "/")
	}
	return s.domain
}

// siteError is the result of a correction made site by site.
type siteError struct {
	state  State
	reason string
}

func (e siteError) Error() string { return "sites: " + e.reason }

// siteFix describes a correction made site by site.
type siteFix struct {
	id    string
	group Group
	// find lists the sites to correct; the reason is given when they cannot be read.
	find   func(ctx context.Context, h *Host) ([]site, string)
	change func(ctx context.Context, t *Tx, s site) error
	// good tells whether the change is in place.
	good func(ctx context.Context, h *Host, s site) bool
	// rest gives the reason of a part left to a person on a corrected site, "" for none.
	rest func(ctx context.Context, h *Host, s site) string
}

func (f siteFix) action() Action {
	return Action{ID: f.id, Group: f.group, Look: f.look, Apply: f.apply, Check: func(context.Context, *Host) error { return nil }}
}

const maxNames = 6

func (f siteFix) look(ctx context.Context, h *Host) Plan {
	list, why := f.find(ctx, h)
	if why != "" {
		return blocked(why)
	}
	var names []string
	first := ""
	for _, s := range list {
		if s.left == "" {
			names = append(names, printable(s.name(), 80))
		} else if first == "" {
			first = s.left
		}
	}
	switch n := len(names); {
	case n == 0 && first != "":
		return blocked(first)
	case n == 0:
		return already()
	case n > maxNames:
		return Plan{State: Ready, N: n, Detail: strings.Join(names[:maxNames], ", ") + " (+" + strconv.Itoa(n-maxNames) + ")"}
	default:
		return Plan{State: Ready, N: n, Detail: strings.Join(names, ", ")}
	}
}

// apply corrects each site apart: one that answers worse is put back, the others stay corrected.
func (f siteFix) apply(ctx context.Context, t *Tx) error {
	t.sites = nil // the administrator may have changed something before answering
	started := t.Now()
	forget := t.remember()
	list, why := f.find(ctx, t.Host)
	forget()
	if why != "" {
		return reasonError(why)
	}
	if len(list) == 0 {
		return errNothing
	}
	t.rec.Left = nil
	done, tried, stuck, failed := 0, false, "", ""
	leave := func(s site, reason string) { t.rec.Left = append(t.rec.Left, Left{s.name(), reason}) }
	for _, s := range list {
		if s.left != "" {
			leave(s, s.left)
			continue
		}
		if t.stop() {
			leave(s, "stopped")
			continue
		}
		if t.Now().Sub(started) > allSites {
			leave(s, "too_long") // the sites already done keep their correction
			continue
		}
		before := t.visit(ctx, s)
		if len(before) == 0 {
			leave(s, "site_silent")
			continue
		}
		tried = true
		mark := len(t.rec.Steps)
		err := f.change(ctx, t, s)
		if err == nil {
			err = f.settle(ctx, t.Host, s, before)
		}
		if err == nil {
			done++
			if f.rest != nil {
				if reason := f.rest(ctx, t.Host, s); reason != "" {
					leave(s, reason)
				}
			}
			continue
		}
		t.j.log("%s: %s: %v", f.id, s.name(), err)
		reason := reasonOf(err)
		back := t.revertSteps(ctx, t.j, t.rec.Steps[mark:])
		if back != nil {
			t.j.log("%s: %s: way back: %v", f.id, s.name(), back)
		}
		// A command refused both ways changed nothing, unless the correction is seen in place.
		if back != nil && (!onlyCommands(back) || f.good(ctx, t.Host, s)) || t.stillWorse(ctx, s, before) {
			stuck = reason
		}
		if failed == "" {
			failed = reason
		}
		leave(s, reason)
	}
	if failed == "" && len(t.rec.Left) > 0 {
		failed = t.rec.Left[0].Reason
	}
	switch {
	case stuck != "":
		return siteError{Failed, stuck}
	case len(t.rec.Left) == 0:
		return nil
	case done > 0:
		return siteError{Partial, failed}
	case !tried:
		return siteError{Blocked, failed}
	}
	return siteError{Reverted, failed}
}

const tries = 5

// allSites is the time after which no other site is started for a correction.
const allSites = time.Hour

// settle waits for the services to have read the change again.
func (f siteFix) settle(ctx context.Context, h *Host, s site, before map[string]answer) error {
	seen := 0
	for try := 1; ; try++ {
		h.Sleep(3 * time.Second)
		bad := worse(before, h.visit(ctx, s))
		// Twice in a row: the first answer may still come from before the change.
		if !bad && f.good(ctx, h, s) {
			if seen++; seen == 2 {
				return nil
			}
			try--
			continue
		}
		seen = 0
		if try == tries {
			if bad {
				return reasonError("site_worse")
			}
			return reasonError("check_failed")
		}
	}
}

func (h *Host) stillWorse(ctx context.Context, s site, before map[string]answer) bool {
	for try := 1; try <= tries; try++ {
		if !worse(before, h.visit(ctx, s)) {
			return false
		}
		h.Sleep(3 * time.Second)
	}
	return true
}

// answer is what a page gives: a status and whether it is empty.
type answer struct {
	code  int
	empty bool
}

func (a answer) rank() int {
	switch {
	case a.code < 400:
		return 0
	case a.code < 500:
		return 1
	}
	return 2
}

// visit opens the pages of a site from the server itself; those that do not answer are missing.
func (h *Host) visit(ctx context.Context, s site) map[string]answer {
	out := map[string]answer{}
	paths := s.paths
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	for scheme, p := range map[string]probe.Prober{"https": h.Web, "http": h.Plain} {
		for _, path := range paths {
			if r, err := p.Get(ctx, s.addr, s.domain, path); err == nil {
				out[scheme+path] = answer{r.Code, len(bytes.TrimSpace(r.Body)) == 0}
			}
		}
	}
	return out
}

func worse(before, after map[string]answer) bool {
	for page, b := range before {
		a, ok := after[page]
		if !ok || a.rank() > b.rank() || b.code == http.StatusOK && a.code == http.StatusOK && a.empty && !b.empty {
			return true
		}
	}
	return false
}

func siteActions() []Action {
	var out []Action
	for _, f := range []siteFix{
		certificateFix("sites.cert_expired", func(c probe.Cert, now time.Time) bool { return days(c, now) < 0 }),
		certificateFix("sites.cert_self_signed", func(c probe.Cert, now time.Time) bool { return c.SelfSigned }),
		certificateFix("sites.cert_expiring", func(c probe.Cert, now time.Time) bool { d := days(c, now); return d >= 0 && d < 14 && !c.SelfSigned }),
		{id: "sites.https_redirect", find: findRedirect, change: changeRedirect, good: goodRedirect},
		// In this order: hiding the version keeps the other directives of the site as they are then.
		{id: "php.not_optimized", find: findSlowPHP, change: changeSlowPHP, good: goodSlowPHP},
		{id: "php.expose", find: findExposed, change: changeExposed, good: func(ctx context.Context, h *Host, s site) bool { return !h.exposed(ctx, s) }},
		{id: "web.security_headers", find: findHeaders, change: changeHeaders, good: func(ctx context.Context, h *Host, s site) bool {
			m, ok := h.missingHeaders(ctx, s)
			return ok && len(m) == 0
		}},
		{id: "apps.laravel_debug", find: findDebug, change: changeDebug, good: func(_ context.Context, h *Host, s site) bool { return !h.laravelBad(s.dir) }},
	} {
		out = append(out, f.action())
	}
	return append(out, wordpressSettings()...)
}

// hosted lists the sites of Plesk that serve pages.
func (h *Host) hosted(ctx context.Context) ([]site, string) {
	if !h.Plesk() {
		return nil, "needs_plesk"
	}
	if h.sites != nil {
		return slices.Clone(h.sites), ""
	}
	out, err := h.Out(ctx, "site-list")
	if err != nil {
		return nil, "plesk_unreadable"
	}
	var list []site
	for _, d := range strings.Fields(out) {
		if !runner.DomainPattern.MatchString(d) {
			continue
		}
		info, err := h.Out(ctx, "site-info", d)
		if err != nil {
			return nil, "plesk_unreadable"
		}
		if i := collectors.ReadSiteInfo([]byte(info)); i.Hosted {
			list = append(list, site{domain: d, addr: i.IP, info: i})
		}
	}
	h.warm(ctx, list)
	h.sites = list
	return slices.Clone(list), ""
}

// each keeps the sites of Plesk for which want is true; want may say why one is left.
func each(want func(ctx context.Context, h *Host, s *site) bool) func(context.Context, *Host) ([]site, string) {
	return func(ctx context.Context, h *Host) ([]site, string) {
		all, why := h.hosted(ctx)
		var list []site
		for _, s := range all {
			if s.late {
				s.left = "too_long"
				list = append(list, s)
			} else if want(ctx, h, &s) {
				list = append(list, s)
			}
		}
		return list, why
	}
}

func (h *Host) root(ctx context.Context, s site) (probe.Response, bool) {
	r, err := h.Web.Get(ctx, s.addr, s.domain, "/")
	if err != nil {
		r, err = h.Plain.Get(ctx, s.addr, s.domain, "/")
	}
	return r, err == nil
}

// asPlesk hides what Plesk answered behind a reason of the closed list.
func asPlesk(err error) error {
	if err != nil {
		return reasonError("plesk_refused")
	}
	return nil
}

// Certificates.

func days(c probe.Cert, now time.Time) int {
	left := c.NotAfter.Sub(now)
	if left < 0 {
		return -1
	}
	return int(left.Hours() / 24)
}

func certificateFix(id string, bad func(probe.Cert, time.Time) bool) siteFix {
	return siteFix{id: id,
		find: func(ctx context.Context, h *Host) ([]site, string) {
			list, why := each(func(ctx context.Context, h *Host, s *site) bool {
				if !s.info.SSL {
					return false
				}
				c, err := h.Web.Cert(ctx, s.addr, s.domain)
				if err != nil || !bad(c, h.Now()) {
					return false
				}
				switch {
				case days(c, h.Now()) >= 0 && !c.SelfSigned && !strings.Contains(c.Issuer, "Let's Encrypt"):
					s.left = "cert_paid"
				case !c.SelfSigned && slices.ContainsFunc(c.Names, func(n string) bool { return n != s.domain && n != "www."+s.domain }):
					s.left = "cert_names"
				case !h.leadsHere(ctx, s.domain):
					s.left = "dns_elsewhere"
				}
				return true
			})(ctx, h)
			if why == "" && len(list) > 0 && !h.Exists("/usr/local/psa/admin/plib/modules/sslit") {
				why = "sslit_missing"
			}
			return list, why
		},
		change: func(ctx context.Context, t *Tx, s site) error {
			if n := s.info.Certificate; siteText.MatchString(n) && !strings.HasPrefix(n, "-") {
				if err := t.OnUndo("cert-set", s.domain, n); err != nil {
					return err
				}
			}
			id := "cert-issue"
			if t.leadsHere(ctx, "www."+s.domain) {
				id = "cert-issue-www"
			}
			// Asked once: Let's Encrypt limits the failures of a name.
			if t.Do(ctx, id, s.domain) != nil {
				return reasonError("cert_refused")
			}
			return nil
		},
		good: func(ctx context.Context, h *Host, s site) bool {
			c, err := h.Web.Cert(ctx, s.addr, s.domain)
			return err == nil && !c.SelfSigned && days(c, h.Now()) >= 14
		}}
}

// leadsHere tells whether a name leads to this server, as Let's Encrypt will see it.
func (h *Host) leadsHere(ctx context.Context, name string) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	found, err := h.Resolve(ctx, name)
	if err != nil || len(found) == 0 {
		return false
	}
	own := h.Own()
	// Behind an address translation, the public address is not known here.
	hidden := !slices.ContainsFunc(own, public)
	for _, a := range found {
		if a = a.Unmap(); slices.Contains(own, a) || hidden && public(a) {
			return true
		}
	}
	return false
}

func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func (h *Host) trusted(ctx context.Context, s site) bool {
	c, err := h.Web.Cert(ctx, s.addr, s.domain)
	return err == nil && !c.SelfSigned && days(c, h.Now()) >= 0
}

// From HTTP to HTTPS.

var findRedirect = each(func(ctx context.Context, h *Host, s *site) bool {
	if !s.info.SSL || s.info.Redirect {
		return false
	}
	r, err := h.Web.Get(ctx, s.addr, s.domain, "/")
	switch {
	case !h.trusted(ctx, *s):
		s.left = "cert_first"
	case err != nil:
		s.left = "site_silent"
	case r.Code >= 300 && r.Code < 400 && strings.HasPrefix(strings.ToLower(r.Header.Get("Location")), "http://"):
		s.left = "https_loops"
	}
	return true
})

func changeRedirect(ctx context.Context, t *Tx, s site) error {
	if err := t.OnUndo("redirect-off", s.domain); err != nil {
		return err
	}
	return asPlesk(t.Do(ctx, "redirect-on", s.domain))
}

func goodRedirect(ctx context.Context, h *Host, s site) bool {
	r, err := h.Plain.Get(ctx, s.addr, s.domain, "/")
	return err == nil && (r.Code == http.StatusMovedPermanently || r.Code == http.StatusPermanentRedirect) && strings.HasPrefix(strings.ToLower(r.Header.Get("Location")), "https://")
}

// PHP settings of Performance Booster.

func (h *Host) optimized(ctx context.Context) map[string]bool {
	out, err := h.Out(ctx, "perf-info")
	if err != nil {
		return nil
	}
	return collectors.PHPOptimized([]byte(out))
}

func findSlowPHP(ctx context.Context, h *Host) ([]site, string) {
	all, why := h.hosted(ctx)
	state := h.optimized(ctx)
	if why == "" && state == nil {
		why = "plesk_unreadable"
	}
	var list []site
	for _, s := range all {
		if done, known := state[s.domain]; known && !done {
			list = append(list, s)
		}
	}
	return list, why
}

func changeSlowPHP(ctx context.Context, t *Tx, s site) error {
	if err := t.OnUndo("perf-off", s.domain); err != nil {
		return err
	}
	return asPlesk(t.Do(ctx, "perf-on", s.domain))
}

func goodSlowPHP(ctx context.Context, h *Host, s site) bool { return h.optimized(ctx)[s.domain] }

// Version of PHP.

func (h *Host) exposed(ctx context.Context, s site) bool {
	r, ok := h.root(ctx, s)
	return ok && slices.ContainsFunc(r.Header.Values("X-Powered-By"), func(v string) bool { return strings.Contains(v, "PHP/") })
}

var findExposed = each(func(ctx context.Context, h *Host, s *site) bool { return h.exposed(ctx, *s) })

var exposeLine = regexp.MustCompile(`(?mi)^[ \t]*expose_php[ \t]*=.*\n?`)

const extraPHP = "Additional directives:"

func changeExposed(ctx context.Context, t *Tx, s site) error {
	out, err := t.Out(ctx, "php-show", s.domain)
	_, old, ok := strings.Cut(out, extraPHP)
	if err != nil || !ok {
		return reasonError("plesk_unreadable")
	}
	if old = strings.TrimSpace(old); old != "" {
		old += "\n"
	}
	// Plesk replaces the whole list with the content of a file.
	files := make([]string, 2)
	for i, text := range []string{old, exposeLine.ReplaceAllString(old, "") + "expose_php = off\n"} {
		files[i] = filepath.Join(t.j.dir, "php."+strconv.Itoa(len(t.rec.Steps))+"."+strconv.Itoa(i)+".ini")
		if err := put(files[i], []byte(text), attrs{Mode: 0o600, UID: os.Geteuid(), GID: os.Getegid()}); err != nil {
			return err
		}
	}
	if err := t.OnUndo("php-set", s.domain, files[0]); err != nil {
		return err
	}
	return asPlesk(t.Do(ctx, "php-set", s.domain, files[1]))
}

// Protection headers.

func (h *Host) missingHeaders(ctx context.Context, s site) ([]string, bool) {
	r, err := h.Web.Get(ctx, s.addr, s.domain, "/")
	if err != nil {
		return nil, false
	}
	var out []string
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Content-Type-Options")), "nosniff") {
		out = append(out, "header-nosniff")
	}
	frame := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Frame-Options")))
	if frame != "DENY" && frame != "SAMEORIGIN" && !strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Content-Security-Policy"), ";")), "frame-ancestors") {
		out = append(out, "header-frame")
	}
	if !strings.Contains(strings.ToLower(r.Header.Get("Strict-Transport-Security")), "max-age=") {
		out = append(out, "header-hsts")
	}
	return out, true
}

var findHeaders = each(func(ctx context.Context, h *Host, s *site) bool {
	if !s.info.SSL {
		return false
	}
	missing, ok := h.missingHeaders(ctx, *s)
	if r, err := h.Web.Get(ctx, s.addr, s.domain, "/"); err == nil && r.Code >= 400 {
		s.left = "site_error" // nginx adds no header to an error: nothing could be checked
	} else if ok && len(missing) > 0 && !h.trusted(ctx, *s) {
		s.left = "cert_first" // browsers remember HSTS: never with a certificate they refuse
	}
	return ok && len(missing) > 0
})

var headerList = regexp.MustCompile(`(?s)\[web-server-headers\]\n(.*?)\n\[`)

func changeHeaders(ctx context.Context, t *Tx, s site) error {
	missing, ok := t.missingHeaders(ctx, s)
	if !ok {
		return reasonError("site_silent")
	}
	out, err := t.Out(ctx, "headers-show", s.domain)
	m := headerList.FindStringSubmatch(out)
	if err != nil || m == nil {
		return reasonError("plesk_unreadable")
	}
	if old := strings.TrimSpace(m[1]); old == "" {
		err = t.OnUndo("headers-none", s.domain)
	} else if !siteText.MatchString(old) || strings.HasPrefix(old, "-") {
		return reasonError("plesk_unreadable")
	} else {
		err = t.OnUndo("headers-set", s.domain, old)
	}
	if err != nil {
		return err
	}
	for _, id := range missing {
		if t.Do(ctx, id, s.domain) != nil {
			return reasonError("plesk_refused")
		}
	}
	return nil
}

// Debug mode of Laravel.

var debugLine = regexp.MustCompile(`(?mi)^([ \t]*(?:export[ \t]+)?APP_DEBUG[ \t]*=[ \t]*)(?:"[^"\n]*"|'[^'\n]*'|[^\s#]*)`)

func (h *Host) files() safefs.Root { return safefs.NewRoot(h.Root) }

// laravelBad is true for a debug mode that is on, or that cannot be read.
func (h *Host) laravelBad(dir string) bool {
	on, known := collectors.LaravelDebug(h.files(), dir)
	return on || !known
}

func findDebug(ctx context.Context, h *Host) ([]site, string) {
	var list []site
	if h.Plesk() {
		all, why := h.hosted(ctx)
		if why != "" {
			return nil, why
		}
		dirs, _ := collectors.LaravelFolders(ctx, h.files())
		for _, dir := range dirs {
			if h.laravelBad(dir) {
				list = append(list, serving(all, dir, dir+"/public"))
			}
		}
	} else {
		list = h.apps(ctx, "laravel", h.laravelBad)
	}
	for i := range list {
		if _, known := collectors.LaravelDebug(h.files(), list[i].dir); !known {
			list[i].left = "site_file_unsafe"
		}
		for _, name := range []string{"/.env", "/bootstrap/cache/config.php"} {
			if _, err := os.Lstat(h.abs(list[i].dir + name)); err != nil || list[i].left != "" {
				continue
			}
			if _, _, err := h.owned(list[i].dir, list[i].dir+name); err != nil {
				list[i].left = reasonOf(err)
			}
		}
	}
	return list, ""
}

// serving finds the site of Plesk that serves one of these folders, or a folder above.
func serving(all []site, dirs ...string) site {
	for _, dir := range dirs {
		best, sub := site{}, ""
		for _, s := range all {
			if r := s.info.Root; r != "" && len(r) > len(best.info.Root) && (dir == r || strings.HasPrefix(dir, r+"/")) {
				best, sub = s, strings.TrimPrefix(dir, r)
			}
		}
		if best.domain != "" {
			best.dir = dirs[0]
			best.paths = []string{webPath(sub)}
			return best
		}
	}
	return site{domain: filepath.Base(dirs[0]), dir: dirs[0], left: "site_unknown"}
}

var plainPath = regexp.MustCompile(`^[A-Za-z0-9/._~-]*$`)

func webPath(sub string) string {
	if sub == "" || !plainPath.MatchString(sub) {
		return "/"
	}
	return "/" + strings.Trim(sub, "/") + "/"
}

// apps lists the applications of a server without a panel for which bad is true.
func (h *Host) apps(ctx context.Context, kind string, bad func(dir string) bool) []site {
	var list []site
	found, _ := collectors.PHPApps(ctx, h.files())
	for _, a := range found {
		if a.Kind != kind || !bad(a.Dir) {
			continue
		}
		s := site{domain: a.Dir, dir: a.Dir, left: "site_unknown"}
		for _, d := range a.Sites {
			if runner.DomainPattern.MatchString(d.Domain) {
				s = site{domain: d.Domain, addr: "127.0.0.1", dir: a.Dir, paths: []string{webPath(d.Sub)}}
				break
			}
		}
		list = append(list, s)
	}
	return list
}

func changeDebug(ctx context.Context, t *Tx, s site) error {
	// The settings kept by "artisan config:cache" are the only ones read when they
	// are there: corrected in place, since .env may not hold all of them.
	cached := s.dir + "/bootstrap/cache/config.php"
	if _, err := os.Lstat(t.abs(cached)); err == nil {
		err := t.SiteChange(ctx, s.dir, cached, 0, func(old []byte) ([]byte, error) {
			next, ok := collectors.LaravelCacheDebugOff(old)
			if !ok {
				return nil, reasonError("site_file_unclear")
			}
			return next, nil
		})
		if err != nil {
			return err
		}
	}
	if _, err := os.Lstat(t.abs(s.dir + "/.env")); err != nil {
		return nil
	}
	return t.SiteChange(ctx, s.dir, s.dir+"/.env", 0, func(old []byte) ([]byte, error) {
		return debugLine.ReplaceAll(old, []byte("${1}false")), nil
	})
}

func decode(out string, v any) bool {
	// PHP may print a notice before the answer.
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "[") && json.Unmarshal([]byte(l), v) == nil {
			return true
		}
	}
	return false
}
