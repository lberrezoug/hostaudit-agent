package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agent/internal/probe"
)

// web is a pretend web server: what each site answers now.
type web struct {
	probe.Prober
	page func(host, path string) (probe.Response, error)
	cert func(host string) (probe.Cert, error)
}

func (w web) Get(_ context.Context, _, host, path string) (probe.Response, error) {
	return w.page(host, path)
}
func (w web) Cert(_ context.Context, _, host string) (probe.Cert, error) { return w.cert(host) }

func page(code int, headers ...string) (probe.Response, error) {
	h := http.Header{}
	for i := 0; i < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	return probe.Response{Code: code, Header: h, Body: []byte("x")}, nil
}

// hosting is a server with Plesk and sites, whose settings change what they answer.
type hosting struct {
	*server
	php, headers map[string]string
	redirect     map[string]bool
	fast         map[string]bool
	certs        map[string]probe.Cert
	broken       map[string]bool // answers 500 once changed
	touched      map[string]bool
	loops        map[string]bool
}

const good = "good.example.com"
const bad = "bad.example.com"

func newHosting(t *testing.T, domains ...string) *hosting {
	s := newServer(t, map[string]string{"usr/local/psa/version": "18", "usr/local/psa/admin/plib/modules/sslit/x": ""})
	p := &hosting{server: s, php: map[string]string{}, headers: map[string]string{}, redirect: map[string]bool{}, fast: map[string]bool{},
		certs: map[string]probe.Cert{}, broken: map[string]bool{}, touched: map[string]bool{}, loops: map[string]bool{}}
	for _, d := range domains {
		p.certs[d] = probe.Cert{NotAfter: time.Now().Add(80 * 24 * time.Hour), Issuer: "Let's Encrypt", Names: []string{d}}
	}
	s.AsAccount = func(_ context.Context, uid, gid int, op, path string, in []byte) ([]byte, int, error) {
		var out bytes.Buffer
		code := SiteFile([]string{fmt.Sprint(uid), fmt.Sprint(gid), op, path}, bytes.NewReader(in), &out)
		return out.Bytes(), code, nil
	}
	s.Own = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.5")} }
	s.Resolve = func(_ context.Context, n string) ([]netip.Addr, error) {
		if strings.HasPrefix(n, "www.") {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
	}
	answer := func(d string, https bool) (probe.Response, error) {
		if p.broken[d] && p.touched[d] {
			return page(500)
		}
		if !https && p.redirect[d] {
			return page(301, "Location", "https://"+d+"/")
		}
		if https && p.loops[d] {
			return page(301, "Location", "http://"+d+"/")
		}
		h := []string{}
		if !strings.Contains(p.php[d], "expose_php = off") {
			h = append(h, "X-Powered-By", "PHP/8.3.1")
		}
		for _, l := range strings.Split(p.headers[d], "\n") {
			if k, v, ok := strings.Cut(l, ": "); ok {
				h = append(h, k, v)
			}
		}
		return page(200, h...)
	}
	cert := func(d string) (probe.Cert, error) { return p.certs[d], nil }
	s.Web = web{page: func(d, _ string) (probe.Response, error) { return answer(d, true) }, cert: cert}
	s.Plain = web{page: func(d, _ string) (probe.Response, error) { return answer(d, false) }}
	change := func(f func(a []string)) func([]string) (string, int) {
		return func(a []string) (string, int) { p.touched[a[0]] = !p.touched[a[0]]; f(a); return "", 0 }
	}
	add := func(line string) func([]string) (string, int) {
		return func(a []string) (string, int) {
			p.touched[a[0]] = true
			p.headers[a[0]] = strings.TrimPrefix(p.headers[a[0]]+"\n"+line, "\n")
			return "", 0
		}
	}
	for id, f := range map[string]func([]string) (string, int){
		"site-list": says(strings.Join(domains, "\n"), 0),
		"site-info": func(a []string) (string, int) {
			on := "Off"
			if p.redirect[a[0]] {
				on = "On"
			}
			return "Hosting type: Physical hosting\nIP Address: 203.0.113.5\nCertificate: old one\nSSL/TLS support: On\nPermanent SEO-safe 301 redirect from HTTP to HTTPS:" + on +
				"\n--WWW-Root--: /var/www/vhosts/" + a[0] + "/httpdocs\n", 0
		},
		"redirect-on":  change(func(a []string) { p.redirect[a[0]] = true }),
		"redirect-off": change(func(a []string) { p.redirect[a[0]] = false }),
		"php-show":     func(a []string) (string, int) { return "x = 1\nAdditional directives:\n" + p.php[a[0]], 0 },
		"php-set": change(func(a []string) {
			b, err := os.ReadFile(a[1])
			if err != nil {
				t.Error(err)
			}
			p.php[a[0]] = string(b)
		}),
		"perf-info": func([]string) (string, int) {
			out := "Domain statuses:\n"
			for _, d := range domains {
				st := "NOT_OPTIMIZED"
				if p.fast[d] {
					st = "OPTIMIZED"
				}
				out += "  Domain name: " + d + "\n    Stage: Optimize PHP settings\n      Status: " + st + "\n"
			}
			return out, 0
		},
		"perf-on":  change(func(a []string) { p.fast[a[0]] = true }),
		"perf-off": change(func(a []string) { p.fast[a[0]] = false }),
		"headers-show": func(a []string) (string, int) {
			return "[web-server-expires]\n\n[web-server-headers]\n" + p.headers[a[0]] + "\n\n[apache-x]\ntrue\n", 0
		},
		"header-nosniff": add("X-Content-Type-Options: nosniff"),
		"header-frame":   add("X-Frame-Options: SAMEORIGIN"),
		"header-hsts":    add("Strict-Transport-Security: max-age=86400"),
		"headers-none":   func(a []string) (string, int) { p.touched[a[0]] = false; p.headers[a[0]] = ""; return "", 0 },
		"headers-set":    func(a []string) (string, int) { p.touched[a[0]] = false; p.headers[a[0]] = a[1]; return "", 0 },
		"cert-issue": func(a []string) (string, int) {
			p.certs[a[0]] = probe.Cert{NotAfter: time.Now().Add(89 * 24 * time.Hour), Issuer: "Let's Encrypt", Names: a}
			return "", 0
		},
		"cert-set": says("", 0),
	} {
		s.on[id] = f
	}
	return p
}

func TestASiteThatAnswersWorseIsPutBackAndTheOthersStay(t *testing.T) {
	for _, id := range []string{"sites.https_redirect", "php.not_optimized", "php.expose", "web.security_headers"} {
		t.Run(id, func(t *testing.T) {
			p := newHosting(t, good, bad)
			p.php[good], p.headers[good] = "max_input_vars = 2000\n", "X-Own: 1"
			p.broken[bad] = true
			got, j := p.correct(id)
			if got[id].State != Partial || got[id].Reason != "site_worse" {
				t.Fatalf("%+v\n%v", got, p.calls)
			}
			if l := j.Records[0].Left; len(l) != 1 || l[0].Site != bad {
				t.Fatalf("left: %v", l)
			}
			state := func(d string) string {
				return fmt.Sprint(p.redirect[d], p.fast[d], strings.TrimSpace(p.php[d]), "|", p.headers[d])
			}
			if state(bad) != fmt.Sprint(false, false, "", "|", "") {
				t.Fatalf("the broken site was not put back: %q", state(bad))
			}
			if n := p.undo(j); n != 0 || state(good) != fmt.Sprint(false, false, "max_input_vars = 2000", "|", "X-Own: 1") {
				t.Fatalf("not put back: %d %q", n, state(good))
			}
		})
	}
}

func TestSiteCorrectionsReachTheirGoal(t *testing.T) {
	p := newHosting(t, good, bad)
	got, _ := p.correct("sites.https_redirect", "php.not_optimized", "php.expose", "web.security_headers")
	for id, r := range got {
		if r.State != Done {
			t.Errorf("%s: %+v", id, r)
		}
	}
	again, _ := p.correct("sites.https_redirect", "php.not_optimized", "php.expose", "web.security_headers")
	for id, r := range again {
		if r.State != Already {
			t.Errorf("%s, second time: %+v", id, r)
		}
	}
}

func TestARedirectThatWouldLoopIsLeft(t *testing.T) {
	p := newHosting(t, good)
	p.loops[good] = true
	got, _ := p.correct("sites.https_redirect")
	p.want(got["sites.https_redirect"], Blocked, "https_loops")
	p.loops[good] = false
	p.certs[good] = probe.Cert{NotAfter: time.Now().Add(-time.Hour)}
	got, _ = p.correct("sites.https_redirect")
	p.want(got["sites.https_redirect"], Blocked, "cert_first")
	got, _ = p.correct("web.security_headers")
	p.want(got["web.security_headers"], Blocked, "cert_first")
}

func TestCertificates(t *testing.T) {
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		id     string
		cert   probe.Cert
		here   bool
		state  State
		reason string
	}{
		"expired":        {"sites.cert_expired", probe.Cert{NotAfter: time.Now().Add(-day), Issuer: "Let's Encrypt", Names: []string{good}}, true, Done, ""},
		"expired today":  {"sites.cert_expired", probe.Cert{NotAfter: time.Now().Add(-time.Minute), Issuer: "Paid", Names: []string{good}}, true, Done, ""},
		"self-signed":    {"sites.cert_self_signed", probe.Cert{NotAfter: time.Now().Add(300 * day), SelfSigned: true, Names: []string{"Plesk"}}, true, Done, ""},
		"expiring":       {"sites.cert_expiring", probe.Cert{NotAfter: time.Now().Add(5 * day), Issuer: "Let's Encrypt", Names: []string{good, "www." + good}}, true, Done, ""},
		"expiring, paid": {"sites.cert_expiring", probe.Cert{NotAfter: time.Now().Add(5 * day), Issuer: "Paid", Names: []string{good}}, true, Blocked, "cert_paid"},
		"shared":         {"sites.cert_expired", probe.Cert{NotAfter: time.Now().Add(-day), Issuer: "Let's Encrypt", Names: []string{good, "mail." + good}}, true, Blocked, "cert_names"},
		"elsewhere":      {"sites.cert_expired", probe.Cert{NotAfter: time.Now().Add(-day), Names: []string{good}}, false, Blocked, "dns_elsewhere"},
		"fine":           {"sites.cert_expired", probe.Cert{NotAfter: time.Now().Add(60 * day), Issuer: "Let's Encrypt"}, true, Already, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p := newHosting(t, good)
			p.certs[good] = c.cert
			if !c.here {
				p.Own = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("198.51.100.7")} }
			}
			got, _ := p.correct(c.id)
			p.want(got[c.id], c.state, c.reason)
			if n := strings.Count(strings.Join(p.calls, "\n"), "cert-issue "); (c.state == Done) != (n == 1) {
				t.Fatalf("asked %d times", n)
			}
		})
	}
}

func TestACertificateRefusedChangesNothing(t *testing.T) {
	p := newHosting(t, good)
	p.certs[good] = probe.Cert{NotAfter: time.Now().Add(-time.Hour)}
	p.on["cert-issue"] = says("no", 1)
	got, _ := p.correct("sites.cert_expired")
	p.want(got["sites.cert_expired"], Reverted, "cert_refused")
	if got := strings.Count(strings.Join(p.calls, "\n"), "cert-issue"); got != 1 {
		t.Fatalf("asked %d times", got)
	}
}

func laravel(p *hosting, env string) {
	p.put("var/www/vhosts/"+good+"/httpdocs/artisan", "")
	p.put("var/www/vhosts/"+good+"/httpdocs/composer.json", `{"require":{"laravel/framework":"^13"}}`)
	p.put("var/www/vhosts/"+good+"/httpdocs/.env", env)
	p.put("var/www/vhosts/"+good+"/httpdocs/bootstrap/cache/config.php", cachedOn)
}

const cachedOn = "<?php return array (\n  'app' => \n  array (\n    'name' => 'x',\n    'debug' => true,\n  ),\n  'other' => \n  array (\n    'debug' => true,\n  ),\n);"

func TestLaravelDebugOffAndBack(t *testing.T) {
	p := newHosting(t, good)
	const env = "APP_KEY=secret\nAPP_DEBUG=\"true\" # why\nDB=1\n"
	laravel(p, env)
	name, cached := "var/www/vhosts/"+good+"/httpdocs/.env", "var/www/vhosts/"+good+"/httpdocs/bootstrap/cache/config.php"
	if err := os.Chmod(filepath.Join(p.root, name), 0o640); err != nil {
		t.Fatal(err)
	}
	got, j := p.correct("apps.laravel_debug")
	p.want(got["apps.laravel_debug"], Done, "")
	if f := p.file(name); f != "APP_KEY=secret\nAPP_DEBUG=false # why\nDB=1\n" || p.file(cached) != strings.Replace(cachedOn, "true", "false", 1) {
		t.Fatalf("%q", f)
	}
	if n := p.undo(j); n != 0 || p.file(name) != env || p.file(cached) != cachedOn {
		t.Fatalf("not put back: %d %q", n, p.file(name))
	}
	if info, err := os.Stat(filepath.Join(p.root, name)); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("rights: %v %v", info.Mode(), err)
	}
}

func TestAFileChangedByTheSiteMeanwhileIsKept(t *testing.T) {
	p := newHosting(t, good)
	laravel(p, "APP_DEBUG=true\n")
	_, j := p.correct("apps.laravel_debug")
	p.put("var/www/vhosts/"+good+"/httpdocs/.env", "APP_DEBUG=false\nNEW=1\n")
	if n := p.undo(j); n != 1 || !strings.Contains(p.file("var/www/vhosts/"+good+"/httpdocs/.env"), "NEW=1") {
		t.Fatal("the newer file was lost")
	}
}

func TestALaravelThatCannotBeReadIsLeft(t *testing.T) {
	p := newHosting(t, good)
	laravel(p, "")
	name := filepath.Join(p.root, "var/www/vhosts", good, "httpdocs/.env")
	p.put("etc/shadow", "APP_DEBUG=true\n")
	if err := errors.Join(os.Remove(name), os.Symlink("/etc/shadow", name)); err != nil {
		t.Fatal(err)
	}
	got, _ := p.correct("apps.laravel_debug")
	p.want(got["apps.laravel_debug"], Blocked, "site_file_unsafe")
}

func TestALinkOutOfTheApplicationIsLeft(t *testing.T) {
	p := newHosting(t, good)
	laravel(p, "APP_DEBUG=true\n")
	p.put("etc/important.conf", cachedOn) // same owner here, as with a site kept by root
	name := filepath.Join(p.root, "var/www/vhosts", good, "httpdocs/bootstrap/cache/config.php")
	if err := errors.Join(os.Remove(name), os.Symlink(filepath.Join(p.root, "etc/important.conf"), name)); err != nil {
		t.Fatal(err)
	}
	got, _ := p.correct("apps.laravel_debug")
	p.want(got["apps.laravel_debug"], Blocked, "site_file_unsafe")
	if p.file("etc/important.conf") != cachedOn {
		t.Fatal("a file out of the site was changed")
	}
}

func TestAWayBackThatIsRefusedIsAFailure(t *testing.T) {
	p := newHosting(t, good)
	p.broken[good] = true
	back := p.on["redirect-off"]
	p.on["redirect-off"] = says("no", 1)
	got, j := p.correct("sites.https_redirect")
	p.want(got["sites.https_redirect"], Failed, "site_worse")
	p.on["redirect-off"] = back
	if n := p.undo(j); n != 0 || p.redirect[good] {
		t.Fatal("it can no longer be undone")
	}
}

func TestCtrlCStopsBeforeTheNextSite(t *testing.T) {
	p := newHosting(t, bad, good)
	j := p.journal()
	items, _ := Select(context.Background(), p.Host, []string{"sites.https_redirect"})
	stop := func() bool { return p.redirect[bad] }
	res := Run(context.Background(), p.Host, j, items, stop, &bytes.Buffer{}, TextsFor("fr"))
	p.want(res[0], Partial, "stopped")
	if !p.redirect[bad] || p.redirect[good] {
		t.Fatal(p.redirect)
	}
}

func TestPagesAreOpenedOnceWhileReading(t *testing.T) {
	p := newHosting(t, good, bad)
	var mu sync.Mutex
	n := map[string]int{}
	inner := p.Web.(web)
	ask := inner.page
	inner.page = func(d, path string) (probe.Response, error) {
		mu.Lock()
		n[d+path]++
		mu.Unlock()
		return ask(d, path)
	}
	p.Web = inner
	Select(context.Background(), p.Host, []string{"sites.https_redirect", "php.expose", "web.security_headers"})
	if n[good+"/"] != 1 || n[bad+"/"] != 1 {
		t.Fatal(n)
	}
	if _, ok := p.Web.(*memory); ok {
		t.Fatal("still remembered while changing")
	}
}

func TestASiteNotLookedAtIsNeverSaidInPlace(t *testing.T) {
	p := newHosting(t, good, bad)
	p.certs[bad] = probe.Cert{NotAfter: time.Now().Add(-time.Hour)}
	forget := p.remember()
	defer forget()
	over, cancel := context.WithCancel(context.Background())
	cancel()
	p.Web.(*memory).until = over
	fix := certificateFix("sites.cert_expired", func(c probe.Cert, now time.Time) bool { return days(c, now) < 0 })
	if plan := fix.look(context.Background(), p.Host); plan.State != Blocked || plan.Reason != "too_long" {
		t.Fatalf("%+v", plan)
	}
}

// stuckOn answers for every site but one, which never does.
type stuckOn struct {
	probe.Prober
	domain string
}

func (s stuckOn) Get(ctx context.Context, addr, host, path string) (probe.Response, error) {
	if host == s.domain {
		<-ctx.Done()
		return probe.Response{}, ctx.Err()
	}
	return s.Prober.Get(ctx, addr, host, path)
}

func TestASiteTooSlowIsNeverSaidInPlace(t *testing.T) {
	p := newHosting(t, good, bad)
	p.Web = stuckOn{p.Web, bad}
	forget := p.remember()
	defer forget()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	list := []site{{domain: good}, {domain: bad}}
	p.warm(ctx, list)
	if list[0].late || !list[1].late {
		t.Fatalf("late: %v %v", list[0].late, list[1].late)
	}
}

func TestADatabaseTooLargeForTheDiskIsLeft(t *testing.T) {
	p, _ := newUpdates(t)
	p.on["wp-db-size"] = says("30000000000\n", 0)
	got, _ := p.correct("wordpress.outdated")
	p.want(got["wordpress.outdated"], Reverted, "site_large")
}

func TestASiteTooLargeForTheDiskIsLeft(t *testing.T) {
	p, v := newUpdates(t)
	p.Free = func(string) (uint64, bool) { return backupRoom - 1, true }
	got, _ := p.correct("wordpress.outdated")
	p.want(got["wordpress.outdated"], Reverted, "disk_low")
	if v["core"] != "7.1" {
		t.Fatal(v)
	}
}

func TestALinkOfASiteIsNeverFollowed(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".env")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	uid := fmt.Sprint(os.Geteuid())
	if code := SiteFile([]string{uid, "0", "read", link}, nil, &out); code != 1 || out.Len() > 0 {
		t.Fatalf("code %d, %q", code, out.String())
	}
	in := `{"before":"` + sum([]byte("other")) + `","data":"eA=="}`
	if code := SiteFile([]string{uid, "0", "write", secret}, strings.NewReader(in), &out); code != codeChanged {
		t.Fatalf("a file that changed was written: %d", code)
	}
	if os.Geteuid() != 0 && SiteFile([]string{"0", "0", "read", secret}, nil, &out) == 0 {
		t.Fatal("another account was accepted")
	}
}

// Without a panel.

func newPlainWP(t *testing.T, config string) (*hosting, string) {
	p := newHosting(t)
	if err := os.RemoveAll(filepath.Join(p.root, "usr/local/psa")); err != nil {
		t.Fatal(err)
	}
	p.put("etc/nginx/nginx.conf", "events {}\nhttp {\n include /etc/nginx/conf.d/*.conf;\n}\n")
	p.put("etc/nginx/conf.d/a.conf", "server {\n listen 80;\n server_name "+good+";\n root /srv/wp;\n}\n")
	p.put("srv/wp/wp-includes/version.php", "<?php $wp_version = '7.2';")
	p.put("srv/wp/wp-settings.php", "<?php")
	p.put("srv/wp/wp-load.php", "<?php")
	p.put("srv/wp/wp-config.php", config)
	return p, "srv/wp/wp-config.php"
}

const wpEnd = "/* That's all */\nrequire_once ABSPATH . 'wp-settings.php';\n"

func TestWordPressSettings(t *testing.T) {
	for id, c := range map[string][2]string{
		"wordpress.debug":        {"<?php\n// define('WP_DEBUG', false);\ndefine( 'WP_DEBUG', true );\n" + wpEnd, "<?php\n// define('WP_DEBUG', false);\ndefine( 'WP_DEBUG', false );\n" + wpEnd},
		"wordpress.file_edit":    {"<?php\n" + wpEnd, "<?php\n/* That's all */\ndefine( 'DISALLOW_FILE_EDIT', true );\nrequire_once ABSPATH . 'wp-settings.php';\n"},
		"wordpress.auto_updates": {"<?php\ndefine('AUTOMATIC_UPDATER_DISABLED', false);\ndefine('WP_AUTO_UPDATE_CORE', false);\n" + wpEnd, "<?php\ndefine('AUTOMATIC_UPDATER_DISABLED', false);\ndefine('WP_AUTO_UPDATE_CORE', 'minor');\n" + wpEnd},
	} {
		t.Run(id, func(t *testing.T) {
			p, name := newPlainWP(t, c[0])
			got, j := p.correct(id)
			p.want(got[id], Done, "")
			if f := p.file(name); f != c[1] {
				t.Fatalf("got %q", f)
			}
			if n := p.undo(j); n != 0 || p.file(name) != c[0] {
				t.Fatalf("not put back: %q", p.file(name))
			}
		})
	}
}

func TestWordPressSettingWrittenTwiceIsLeft(t *testing.T) {
	config := "<?php\ndefine('AUTOMATIC_UPDATER_DISABLED', true);\nif (X) { define('WP_AUTO_UPDATE_CORE', false); }\ndefine('WP_AUTO_UPDATE_CORE', false);\n" + wpEnd
	p, name := newPlainWP(t, config)
	got, _ := p.correct("wordpress.auto_updates")
	p.want(got["wordpress.auto_updates"], Reverted, "site_file_unclear")
	if p.file(name) != config {
		t.Fatal("changed")
	}
}

func TestWordPressConfigRightsAndLog(t *testing.T) {
	p, name := newPlainWP(t, "<?php\n"+wpEnd)
	for d := filepath.Join(p.root, "srv/wp"); d != "/"; d = filepath.Dir(d) {
		_ = os.Chmod(d, 0o755) // the folder of the test is private otherwise
	}
	got, j := p.correct("wordpress.config_rights")
	p.want(got["wordpress.config_rights"], Done, "")
	mode := func() os.FileMode {
		info, err := os.Stat(filepath.Join(p.root, name))
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	if mode() != 0o640 {
		t.Fatal(mode())
	}
	if n := p.undo(j); n != 0 || mode() != 0o644 {
		t.Fatal("rights not put back", mode())
	}
	const line = "[29-Dec-2026 10:00:00 UTC] PHP Warning: x\n"
	p.put("srv/wp/wp-content/debug.log", line)
	old := p.Plain
	p.Plain = web{page: func(d, path string) (probe.Response, error) {
		if path == "/wp-content/debug.log" && p.file("srv/wp/wp-content/debug.log") != "absent" {
			return probe.Response{Code: 200, Header: http.Header{}, Body: []byte(line)}, nil
		}
		return old.Get(context.Background(), "", d, path)
	}}
	got, j = p.correct("wordpress.debug")
	p.want(got["wordpress.debug"], Done, "")
	if p.file("srv/wp/wp-content/debug.log") != "absent" {
		t.Fatal("the log is still there")
	}
	if n := p.undo(j); n != 0 || p.file("srv/wp/wp-content/debug.log") != line {
		t.Fatal("the log was not put back")
	}
}

// Updates of WordPress.

func newUpdates(t *testing.T) (*hosting, map[string]string) {
	p := newHosting(t, good)
	p.put("var/www/vhosts/"+good+"/httpdocs/index.php", "<?php")
	v := map[string]string{"core": "7.1", "forms": "5.3", "builder": "3.5"}
	latest := map[string]string{"core": "7.2", "forms": "6.2", "builder": "4.4"}
	p.on["wp-list"] = func([]string) (string, int) {
		return fmt.Sprintf(`[{"id":4,"fullPath":"\/var\/www\/vhosts\/%s\/httpdocs","outdatedWp":%v}]`, good, v["core"] != latest["core"]), 0
	}
	p.on["wp-version"] = func([]string) (string, int) { return "PHP Notice: x\n" + v["core"] + "\n", 0 }
	p.on["wp-backup"] = says("{}", 0)
	p.on["wp-db-size"] = says("4096\n", 0)
	p.on["wp-refresh"] = says("", 0)
	p.on["wp-db-update"] = says("", 0)
	p.on["wp-core-update"] = func([]string) (string, int) { v["core"] = latest["core"]; p.touched[good] = true; return "", 0 }
	p.on["wp-core-back"] = func(a []string) (string, int) { v["core"] = a[1]; p.touched[good] = false; return "", 0 }
	p.on["wp-themes"] = says("[]", 0)
	p.on["wp-plugins"] = func([]string) (string, int) {
		out := []string{`{"name":"paid","version":"1.0","update_version":"2.0","update_package":"https:\/\/shop.example\/p.zip"}`, `{"name":"same","version":"1","update_version":"","update_package":null}`}
		for _, n := range []string{"forms", "builder"} {
			if v[n] != latest[n] {
				out = append(out, fmt.Sprintf(`{"name":"%s","version":"%s","update_version":"%s","update_package":"https:\/\/downloads.wordpress.org\/plugin\/%s.zip"}`, n, v[n], latest[n], n))
			}
		}
		return "Deprecated: [x]\n[" + strings.Join(out, ",") + "]", 0
	}
	p.on["wp-plugin-update"] = func(a []string) (string, int) {
		if a[1] == "builder" {
			return "needs a newer PHP", 1
		}
		v[a[1]] = latest[a[1]]
		p.touched[good] = true
		return "", 0
	}
	p.on["wp-plugin-back"] = func(a []string) (string, int) {
		v[a[1]] = a[2]
		p.touched[good] = p.touched[good] && a[1] != "forms"
		return "", 0
	}
	return p, v
}

func TestWordPressUpdate(t *testing.T) {
	p, v := newUpdates(t)
	got, j := p.correct("wordpress.outdated")
	p.want(got["wordpress.outdated"], Done, "")
	calls := strings.Join(p.calls, "\n")
	if v["core"] != "7.2" || strings.Index(calls, "wp-backup") > strings.Index(calls, "wp-core-update") {
		t.Fatal(calls)
	}
	if n := p.undo(j); n != 0 || v["core"] != "7.1" {
		t.Fatal("not put back", v)
	}
	p.broken[good] = true
	got, _ = p.correct("wordpress.outdated")
	p.want(got["wordpress.outdated"], Reverted, "site_worse")
	if v["core"] != "7.1" {
		t.Fatal("the former version is not back", v)
	}
	p.on["wp-backup"] = says("", 1)
	got, _ = p.correct("wordpress.outdated")
	p.want(got["wordpress.outdated"], Reverted, "backup_failed")
}

func TestExtensionsOfWordPressOrgOnly(t *testing.T) {
	p, v := newUpdates(t)
	got, j := p.correct("wordpress.vulnerable_extensions")
	p.want(got["wordpress.vulnerable_extensions"], Partial, "extension_left")
	if v["forms"] != "6.2" || v["builder"] != "3.5" || strings.Contains(strings.Join(p.calls, "\n"), "update 4 paid") {
		t.Fatal(v, p.calls)
	}
	if n := p.undo(j); n != 0 || v["forms"] != "5.3" {
		t.Fatal("not put back", v)
	}
	p.broken[good] = true
	got, _ = p.correct("wordpress.vulnerable_extensions")
	p.want(got["wordpress.vulnerable_extensions"], Reverted, "site_worse")
	if v["forms"] != "5.3" {
		t.Fatal(v)
	}
}

func TestAnInfectedWordPressIsNotUpdated(t *testing.T) {
	p, _ := newUpdates(t)
	p.on["wp-list"] = says(`[{"id":4,"fullPath":"/var/www/vhosts/`+good+`/httpdocs","outdatedWp":true,"infected":true}]`, 0)
	got, _ := p.correct("wordpress.outdated")
	p.want(got["wordpress.outdated"], Blocked, "site_infected")
}
