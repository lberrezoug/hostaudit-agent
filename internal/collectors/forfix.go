package collectors

import (
	"bytes"
	"context"
	"io/fs"
	"regexp"
	"strings"

	"agent/internal/safefs"
)

// What the corrections read the same way as the audit.

// PHPApp is a PHP application of a server without a control panel.
type PHPApp struct {
	Dir   string // from the root, without the first slash
	Kind  string
	Sites []AppSite
}

// AppSite is a site that serves an application, below Sub.
type AppSite struct{ Domain, Sub string }

// PHPApps lists the PHP applications of a server without a control panel.
func PHPApps(ctx context.Context, fsys fs.FS) (apps []PHPApp, complete bool) {
	found, complete := findApps(ctx, fsys)
	for _, f := range found {
		a := PHPApp{Dir: f.dir, Kind: f.kind}
		for _, s := range f.domains {
			a.Sites = append(a.Sites, AppSite{s.domain, s.sub})
		}
		apps = append(apps, a)
	}
	return apps, complete
}

// LaravelFolders lists the Laravel projects of the sites of Plesk.
func LaravelFolders(ctx context.Context, fsys fs.FS) ([]string, bool) {
	apps, cut, ok := findLaravel(ctx, fsys)
	return apps, ok && len(cut) == 0
}

// SiteInfo is what Plesk says of one site.
type SiteInfo struct {
	IP, Root, Certificate string
	Hosted, SSL, Redirect bool
}

// ReadSiteInfo reads "plesk bin site --info".
func ReadSiteInfo(out []byte) SiteInfo {
	kv := colonPairs(out)
	s := SiteInfo{IP: firstIP(kv["IP Address"]), Certificate: kv["Certificate"], Hosted: hostingKind(out) == "physical",
		SSL: kv["SSL/TLS support"] == "On", Redirect: kv["Permanent SEO-safe 301 redirect from HTTP to HTTPS"] == "On"}
	if m := wwwRootRe.FindSubmatch(out); m != nil {
		s.Root = strings.Trim(string(m[1]), "/")
	}
	return s
}

// PHPOptimized reads "performance-booster info": domain => PHP settings optimized.
func PHPOptimized(out []byte) map[string]bool {
	m := map[string]bool{}
	for _, r := range parsePerfInfo(out) {
		if r := r.(map[string]any); r["stage"] == "Optimize PHP settings" {
			m[r["domain"].(string)] = r["status"] == "OPTIMIZED"
		}
	}
	return m
}

// WordPressSettings reads the settings of a WordPress in its wp-config.php.
func WordPressSettings(fsys fs.FS, dir string) map[string]any {
	w := map[string]any{}
	wpSettings(fsys, dir, w)
	return w
}

// WordPressConfig is the file WordPressSettings reads, "" when there is none.
func WordPressConfig(fsys fs.FS, dir string) string {
	if _, err := fs.Lstat(fsys, dir+"/wp-config.php"); err == nil {
		return dir + "/wp-config.php"
	}
	up := dir[:max(strings.LastIndex(dir, "/"), 0)]
	if _, err := fs.Lstat(fsys, up+"/wp-config.php"); up == "" || err != nil || safefs.IsRealDir(fsys, up+"/wp-includes") {
		return ""
	}
	return up + "/wp-config.php"
}

var wpLoad = regexp.MustCompile(`(?mi)^[ \t]*(?:require|include)(?:_once)?\b[^;\n]*wp-settings\.php[^;\n]*;`)

// SetWordPressConstant writes a constant of wp-config.php: its value when it is
// defined once, else a new line before WordPress is loaded. ok is false when the
// file leaves a doubt.
func SetWordPressConstant(code []byte, name, value string) (out []byte, ok bool) {
	clean := withoutComments(code)
	var at []int
	for _, m := range wpDefineRe.FindAllSubmatchIndex(clean, -1) {
		if string(clean[m[2]:m[3]]) != name {
			continue
		}
		if at != nil {
			return nil, false
		}
		at = m[4:6]
	}
	if at == nil {
		load := wpLoad.FindAllIndex(clean, -1)
		if len(load) != 1 || bytes.Contains(clean, []byte(name)) {
			return nil, false
		}
		at, value = []int{load[0][0], load[0][0]}, "define( '"+name+"', "+value+" );\n"
	}
	return append(append(append([]byte{}, code[:at[0]]...), value...), code[at[1]:]...), true
}

// PHPCode is a PHP file with its comments blanked, at the same places.
func PHPCode(b []byte) []byte { return withoutComments(b) }

// LaravelDebug tells whether a Laravel project runs in debug mode, by its .env
// or by the settings kept by "artisan config:cache"; known is false when neither can be read.
func LaravelDebug(fsys fs.FS, dir string) (on, known bool) {
	env, err := appFile(fsys, dir, ".env")
	if err == nil {
		on, known = isOn(envValues(env)["APP_DEBUG"]), true
	}
	if cached, cerr := safefs.ReadFile(fsys, dir+"/bootstrap/cache/config.php", 4<<20); cerr == nil {
		if m := cachedApp.FindSubmatch(cached); m != nil {
			if d := cachedDebug.FindSubmatch(m[1]); d != nil {
				on, known = on || string(d[1]) == "true", true
			}
		}
	}
	return on, known
}
