package fix

import (
	"bytes"
	"context"
	"regexp"
	"strconv"
)

const nginxConf = "/etc/nginx/nginx.conf"

func webActions() []Action {
	return []Action{
		{ID: "resources.nginx_workers", Look: lookWorkers, Apply: applyWorkers},
		{ID: "web.version_disclosure", Look: lookVersions, Apply: applyVersions},
	}
}

var (
	workers      = regexp.MustCompile(`(?m)^([ \t]*worker_processes[ \t]+)([^;\s]+)([ \t]*;)`)
	serverTokens = regexp.MustCompile(`(?m)^([ \t]*server_tokens[ \t]+)([^;\s]+)([ \t]*;)`)
	httpBlock    = regexp.MustCompile(`(?m)^[ \t]*http[ \t]*\{[ \t]*$`)
	apacheTokens = regexp.MustCompile(`(?mi)^[ \t]*ServerTokens[ \t]+(\S+)`)
)

// nginx changes the main file, has it read by nginx itself, then applies it
// without a cut.
func (t *Tx) nginx(ctx context.Context, data []byte) error {
	if !t.OK(ctx, "nginx-test") {
		return reasonError("nginx_already_broken")
	}
	if err := t.OnUndo("reload", "nginx.service"); err != nil {
		return err
	}
	if err := t.Write(nginxConf, data); err != nil {
		return err
	}
	if !t.OK(ctx, "nginx-test") {
		return reasonError("config_refused")
	}
	return t.Do(ctx, "reload", "nginx.service")
}

func lookWorkers(_ context.Context, h *Host) Plan {
	b, err := h.Read(nginxConf)
	if err != nil || b == nil {
		return blocked("no_nginx")
	}
	m := workers.FindSubmatch(b)
	if m == nil {
		return blocked("nginx_other_place")
	}
	n, err := strconv.Atoi(string(m[2]))
	if err != nil || n >= cpus() {
		return already() // "auto", or enough for the processors
	}
	return ready(0)
}

func applyWorkers(ctx context.Context, t *Tx) error {
	b, err := t.Read(nginxConf)
	if err != nil {
		return err
	}
	return t.nginx(ctx, workers.ReplaceAll(b, []byte("${1}auto${3}")))
}

// tokens tells where nginx shows its version: "on" in the main file, or
// nowhere set (the version is then shown).
func (h *Host) tokens() (present, shown, elsewhere bool) {
	b, err := h.Read(nginxConf)
	if err != nil || b == nil {
		return false, false, false
	}
	if m := serverTokens.FindSubmatch(b); m != nil {
		return true, string(m[2]) != "off", false
	}
	for _, dir := range []string{"/etc/nginx/conf.d", "/etc/nginx/sites-enabled"} {
		names, err := h.glob(dir, "")
		if err != nil {
			return true, false, true
		}
		for _, n := range names {
			if b, err := h.Read(n); err != nil || serverTokens.Match(b) {
				return true, false, true // writing it twice would stop nginx
			}
		}
	}
	return true, true, false
}

// apache gives the unit, the test and the folder of Apache on this server.
func (h *Host) apache() (unit, test, file string, ok bool) {
	switch {
	case h.Exists("/etc/apache2/conf-enabled"):
		return "apache2.service", "apache2-test", "/etc/apache2/conf-enabled/zz-hostaudit.conf", true
	case h.Exists("/etc/httpd/conf.d"):
		return "httpd.service", "httpd-test", "/etc/httpd/conf.d/zz-hostaudit.conf", true
	}
	return "", "", "", false
}

func (h *Host) apacheShown(ctx context.Context) bool {
	unit, _, file, ok := h.apache()
	if !ok || !h.OK(ctx, "unit-active", unit) {
		return false
	}
	b, _ := h.Read(file)
	m := apacheTokens.FindSubmatch(b)
	if m == nil {
		for _, name := range []string{"/etc/apache2/conf-enabled/security.conf", "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/security.conf"} {
			if b, err := h.Read(name); err == nil {
				if n := apacheTokens.FindSubmatch(b); n != nil {
					m = n
				}
			}
		}
	}
	return m == nil || !bytes.EqualFold(m[1], []byte("Prod")) && !bytes.EqualFold(m[1], []byte("ProductOnly"))
}

func lookVersions(ctx context.Context, h *Host) Plan {
	_, shown, elsewhere := h.tokens()
	switch {
	case elsewhere:
		return blocked("nginx_other_place")
	case shown || h.apacheShown(ctx):
		return ready(0)
	}
	return already()
}

func applyVersions(ctx context.Context, t *Tx) error {
	if _, shown, _ := t.tokens(); shown {
		b, err := t.Read(nginxConf)
		if err != nil {
			return err
		}
		if serverTokens.Match(b) {
			b = serverTokens.ReplaceAll(b, []byte("${1}off${3}"))
		} else {
			at := httpBlock.FindIndex(b)
			if at == nil {
				return reasonError("nginx_other_place")
			}
			b = append(append(append([]byte{}, b[:at[1]]...), []byte("\n    server_tokens off;")...), b[at[1]:]...)
		}
		if err := t.nginx(ctx, b); err != nil {
			return err
		}
	}
	if !t.apacheShown(ctx) {
		return nil
	}
	unit, test, file, _ := t.apache()
	if err := t.OnUndo("reload", unit); err != nil {
		return err
	}
	if err := t.Write(file, []byte("# HostAudit "+t.j.Reference+"\nServerTokens Prod\n")); err != nil {
		return err
	}
	if !t.OK(ctx, test) {
		return reasonError("config_refused")
	}
	return t.Do(ctx, "reload", unit)
}
