package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/exposure"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/report"
	"agent/internal/runner"
)

const laravelLock = `{"packages":[{"name":"laravel/framework","version":"v12.4.0","notification-url":"https://packagist.org/downloads/"},{"name":"laravel/telescope","version":"dev-main"}],"packages-dev":[]}`

func nginxSite(name, root string) string {
	return "server { listen 80; server_name " + name + "; root " + root + "; }\n"
}

func appServer(sites string, files map[string]string) fstest.MapFS {
	m := fstest.MapFS{"etc/nginx/nginx.conf": text("events {} http { " + sites + " }"), "proc/1/cmdline": text("init")}
	for name, body := range files {
		m[name] = text(body)
	}
	return m
}

func html(body string) probe.Response {
	return probe.Response{Code: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(body)}
}

func collected(t *testing.T, c collect.Collector, m fstest.MapFS, p probe.Fake) map[string]any {
	t.Helper()
	f, err := c.Collect(context.Background(), collect.Deps{FS: m, Run: runner.NewFake(nil), Probe: p})
	if f == nil {
		t.Fatal(err)
	}
	if bad := privacy.Check(report.Document{Sections: map[string]report.Section{c.Name(): {Facts: f}}}); len(bad) != 0 {
		t.Fatalf("refused by the privacy filter: %v", bad)
	}
	if s := asJSON(t, f); strings.Contains(s, "hunter2") {
		t.Fatalf("a password left the server: %s", s)
	}
	return f
}

func first(t *testing.T, f map[string]any, list string) map[string]any {
	t.Helper()
	l, _ := f[list].([]any)
	if len(l) != 1 {
		t.Fatalf("%s: %s", list, asJSON(t, f[list]))
	}
	return l[0].(map[string]any)
}

func TestPlainLaravel(t *testing.T) {
	m := appServer(nginxSite("shop.example.test", "/var/www/shop/current/public"), map[string]string{
		"var/www/shop/releases/7/artisan":            "<?php",
		"var/www/shop/releases/7/composer.json":      `{"require":{"laravel/framework":"^12.0"}}`,
		"var/www/shop/releases/7/composer.lock":      laravelLock,
		"var/www/shop/releases/7/public/index.php":   "<?php",
		"var/www/shop/releases/7/app/Jobs/Send.php":  "<?php",
		"var/www/shop/releases/7/routes/console.php": "<?php // Schedule::command('no')\nSchedule::command('mail')->daily();",
		"var/www/shop/shared/.env":                   "APP_ENV=production\nAPP_DEBUG=\"true\"\nDB_CONNECTION=pgsql\nDB_HOST=127.0.0.1\nDB_PASSWORD=hunter2\nQUEUE_CONNECTION=database # x\n",
		"var/spool/cron/crontabs/deploy":             "* * * * * cd /var/www/shop/current && php artisan schedule:run\n",
		"proc/50/cmdline":                            "php\x00artisan\x00queue:work",
		"proc/50/cgroup":                             "0::/system.slice/supervisor.service",
	})
	m["var/www/shop/current"] = linkTo("releases/7")
	m["var/www/shop/releases/7/.env"] = linkTo("../../shared/.env")
	m["proc/50/cwd"] = linkTo("/var/www/shop/releases/6")
	p := probe.Fake{Responses: map[string]probe.Response{"shop.example.test/telescope": html("<html><head><title>Telescope - Shop</title>")}}
	l := first(t, collected(t, Apps{}, m, p), "laravel")
	delete(l, "deps")
	want := `{"app_debug":true,"app_env":"production","database":"pgsql","database_local":true,"domain":"shop.example.test","exposed_files":[],"open_pages":["telescope"],"path":"var/www/shop/releases/7","public_root_ok":true,"queue_runs":true,"schedule_runs":true,"version":"12.4.0"}`
	if got := asJSON(t, l); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	// The settings kept by "config:cache" are the only ones Laravel reads.
	m["var/www/shop/releases/7/bootstrap/cache/config.php"] = text("<?php return array (\n  'x' => \n  array (\n    'debug' => true,\n  ),\n  'app' => \n  array (\n    'name' => 'x',\n    'debug' => false,\n  ),\n);")
	delete(m, "var/spool/cron/crontabs/deploy")
	delete(m, "proc/50/cmdline")
	l = first(t, collected(t, Apps{}, m, probe.Fake{}), "laravel")
	if got := asJSON(t, []any{l["app_debug"], l["schedule_runs"], l["queue_runs"], l["open_pages"]}); got != "[false,false,false,[]]" {
		t.Error(got)
	}
	// A script of the application may do it.
	m["etc/cron.d/shop"] = text("* * * * * deploy /var/www/shop/current/cron.sh\n")
	if l = first(t, collected(t, Apps{}, m, probe.Fake{}), "laravel"); asJSON(t, l["schedule_runs"]) != "null" || !hasKey(l, "schedule_runs") {
		t.Error("certain, while a script may start the tasks")
	}
	// So may a worker in a container, whose folders are its own.
	m["proc/77/cmdline"] = text("php\x00artisan\x00queue:work\x00")
	m["proc/77/cgroup"] = text("0::/system.slice/docker-" + strings.Repeat("a", 64) + ".scope\n")
	if l = first(t, collected(t, Apps{}, m, probe.Fake{}), "laravel"); l["queue_runs"] != nil || !hasKey(l, "queue_runs") {
		t.Error("certain, while a worker runs in a container")
	}
	// A link that leaves the application is not followed.
	m["var/www/shop/releases/7/.env"] = linkTo("/etc/shadow")
	delete(m, "var/www/shop/releases/7/bootstrap/cache/config.php")
	if l = first(t, collected(t, Apps{}, m, probe.Fake{}), "laravel"); l["app_debug"] != nil {
		t.Error("debug mode told from a file outside the application")
	}
}

func TestPlainLaravelServedFromItsOwnFolder(t *testing.T) {
	m := appServer(nginxSite("a.example.test", "/srv/a")+nginxSite("b.example.test", "/srv/b"), map[string]string{
		"srv/a/artisan": "<?php", "srv/a/composer.json": `{"require":{"laravel/framework":"^12.0"}}`,
		"srv/b/tools/crm/artisan": "<?php", "srv/b/tools/crm/composer.json": `{"require":{"laravel/framework":"^12.0"}}`,
		"srv/b/vendor/x/composer.json": "{}",
	})
	env := probe.Response{Code: 200, Header: http.Header{}, Body: []byte("DB_PASSWORD=hunter2\n")}
	f := collected(t, Apps{}, m, probe.Fake{Responses: map[string]probe.Response{"b.example.test/tools/crm/.env": env}, Fail: map[string]bool{"a.example.test*": true}})
	got := []any{}
	for _, l := range f["laravel"].([]any) {
		l := l.(map[string]any)
		got = append(got, []any{l["domain"], l["public_root_ok"], l["web_path"], l["exposed_files"]})
	}
	if s := asJSON(t, got); s != `[["a.example.test",false,null,null],["b.example.test",false,"/tools/crm",["/tools/crm/.env"]]]` {
		t.Error(s)
	}
	if s := asJSON(t, f["php"]); s != "[]" {
		t.Error(s)
	}
}

func TestPlainSymfony(t *testing.T) {
	files := map[string]string{
		"srv/crm/composer.json": `{"require":{"symfony/framework-bundle":"7.4.*"}}`, "srv/crm/public/index.php": "<?php",
		"srv/crm/composer.lock": `{"packages":[{"name":"symfony/framework-bundle","version":"v7.4.3"}]}`,
		"srv/crm/.env":          "APP_ENV=dev\nDATABASE_URL=\"mysql://app:hunter2@db.example.test:3306/app\"\n",
	}
	conf := nginxSite("crm.example.test", "/srv/crm/public")
	facts := func(p probe.Fake) string {
		a := first(t, collected(t, Apps{}, appServer(conf, files), p), "php")
		return asJSON(t, []any{a["kind"], a["version"], a["app_env"], a["app_debug"], a["database"], a["database_local"], a["open_pages"]})
	}
	if got := facts(probe.Fake{}); got != `["symfony","7.4.3",null,null,"mysql",false,[]]` {
		t.Error("the web server may set another environment:", got)
	}
	if got := facts(probe.Fake{Responses: map[string]probe.Response{"crm.example.test/_profiler/empty/search/results": html("<title>Symfony Profiler</title>")}}); !strings.HasSuffix(got, `["_profiler"]]`) {
		t.Error(got)
	}
	files["srv/crm/.env.local"] = "APP_ENV=prod\n"
	if got := facts(probe.Fake{}); !strings.Contains(got, `"prod",false`) {
		t.Error(got)
	}
	files["srv/crm/.env.prod.local"] = "APP_DEBUG=1\n"
	if got := facts(probe.Fake{}); !strings.Contains(got, `"prod",null`) {
		t.Error(got)
	}
	files["srv/crm/.env.local.php"] = "<?php\nreturn array (\n  'APP_ENV' => 'prod',\n  'APP_SECRET' => 'hunter2',\n);"
	if got := facts(probe.Fake{}); !strings.Contains(got, `"prod",false`) {
		t.Error(got)
	}
}

func TestPlainWordPress(t *testing.T) {
	const head = "<?php\ndefine( 'DB_PASSWORD', 'hunter2' );\ndefine('DB_HOST', 'localhost');\n"
	const tail = "\nrequire_once ABSPATH . 'wp-settings.php';\n"
	facts := func(config string, change func(fstest.MapFS)) map[string]any {
		m := appServer(nginxSite("blog.example.test", "/var/www/blog"), map[string]string{
			"var/www/blog/wp-includes/version.php":              "<?php\n/** $wp_version = '1.0'; */\n$wp_version = '6.8.1';\n",
			"var/www/blog/wp-config.php":                        config,
			"var/www/blog/wp-content/uploads/index.php":         "<?php\n// Silence is golden.\n",
			"var/www/blog/wp-content/uploads/2026/12/photo.jpg": "x",
		})
		m["var/www/blog/wp-config.php"].Mode = 0o640
		if change != nil {
			change(m)
		}
		return first(t, collected(t, WordPress{}, m, probe.Fake{}), "instances")
	}
	got := asJSON(t, facts(head+"define('WP_DEBUG', false);\ndefine('DISALLOW_FILE_EDIT', true);"+tail, nil))
	if got != `{"auto_updates":true,"config_readable":false,"database":"mysql","database_local":true,"debug":false,"domain":"blog.example.test","exposed_files":[],"file_edit":false,"php_in_uploads":0,"plugins":[],"themes":[],"version":"6.8.1"}` {
		t.Error(got)
	}
	for config, want := range map[string]string{
		head + "// define('WP_DEBUG', true);" + tail:                                                                 `[false,null,true,true]`, // a comment
		head + "define( \"WP_DEBUG\", TRUE );\ndefine('AUTOMATIC_UPDATER_DISABLED', true);" + tail:                   `[true,true,true,false]`,
		head + "define('WP_DEBUG', true); define('WP_DEBUG_DISPLAY', false); define('DISALLOW_FILE_MODS',1);" + tail: `[true,false,false,false]`,
		head + "define('WP_DEBUG', 'false');define('WP_AUTO_UPDATE_CORE', false );" + tail:                           `[true,true,true,false]`, // a text is true for PHP
		head + "define('WP_DEBUG', getenv('X'));" + tail:                                                             `[null,null,true,true]`,
		head + "if ($x) { define('WP_DEBUG', true); } else { define('WP_DEBUG', false); }" + tail:                    `[null,null,true,true]`,
		"<?php require_once dirname(__DIR__) . '/config/application.php';" + tail:                                    `[null,null,null,null]`, // kept elsewhere
		head + "if ( ! defined( 'WP_DEBUG' ) ) {\n\tdefine( 'WP_DEBUG', true );\n}" + tail:                           `[true,true,true,true]`,
		head + "defined('WP_DEBUG') || define('WP_DEBUG', true);" + tail:                                             `[true,true,true,true]`,
		head + "define('AUTH_KEY', '{\\'{'); define('WP_DEBUG', true);" + tail:                                       `[true,true,true,true]`,
		head + "if ($_SERVER['X']) { define('WP_DEBUG', true); }" + tail:                                             `[null,null,true,true]`,
		head + "if ($x) define('WP_DEBUG', true);" + tail:                                                            `[null,null,true,true]`,
		head + "include 'local.php'; define('WP_DEBUG', false);" + tail:                                              `[null,null,null,null]`,
		head + "define('WP_DEBUG', false); include 'local.php';" + tail:                                              `[false,null,null,null]`,
		"<?php /* never closed define('WP_DEBUG', true);":                                                            `[false,null,true,true]`,
	} {
		w := facts(config, nil)
		if got := asJSON(t, []any{w["debug"], w["debug_shown"], w["file_edit"], w["auto_updates"]}); got != want {
			t.Errorf("%s: %s, want %s", config, got, want)
		}
	}
	w := facts(head+tail, func(m fstest.MapFS) {
		m["var/www/wp-config.php"] = text(head + "define('WP_DEBUG', true);" + tail)
		m["var/www/wp-config.php"].Mode = 0o644
		delete(m, "var/www/blog/wp-config.php")
		m["var/www/blog/wp-content/uploads/2026/12/index.php"] = text("<?php eval($_POST['x']);")
		for _, dir := range []string{"var", "var/www"} {
			m[dir] = &fstest.MapFile{Mode: fs.ModeDir | 0o755}
		}
	})
	if got := asJSON(t, []any{w["debug"], w["config_readable"], w["php_in_uploads"]}); got != "[true,true,1]" {
		t.Error(got)
	}
}

func TestAFolderThatCannotBeReadIsToldNotHidden(t *testing.T) {
	m := appServer(nginxSite("a.example.test", "/srv/$host"), nil)
	f := collected(t, Apps{}, m, probe.Fake{})
	if first(t, f, "laravel")["not_searched"] != true || f["node"] != nil {
		t.Error(asJSON(t, f))
	}
	if first(t, collected(t, WordPress{}, m, probe.Fake{}), "instances")["not_searched"] != true {
		t.Error("WordPress: nothing said")
	}
}

func FuzzPHPSettings(f *testing.F) {
	for _, s := range []string{"<?php define('WP_DEBUG', true);", "'\\", "/*", "//", "#[A]", "\"a\\\"/*\""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(withoutComments([]byte(s))) != len(s) {
			t.Fatal("length changed")
		}
		envValues([]byte(s))
	})
}

func hasKey(m map[string]any, key string) bool {
	_, ok := m[key]
	return ok
}

func TestPlainAppOnSeveralSites(t *testing.T) {
	m := appServer(nginxSite("a.example.test", "/srv/app/public")+nginxSite("b.example.test", "/srv/app"), map[string]string{
		"srv/app/artisan":          "<?php",
		"srv/app/composer.json":    `{"require":{"laravel/framework":"^12.0"}}`,
		"srv/app/public/index.php": "<?php",
	})
	l := first(t, collected(t, Apps{}, m, probe.Fake{}), "laravel")
	if got := asJSON(t, []any{l["domain"], l["public_root_ok"], l["sites"]}); got != `["b.example.test",false,["a.example.test","b.example.test"]]` && got != `["b.example.test",false,["b.example.test","a.example.test"]]` {
		t.Error(got)
	}
}

// A web shell must not pass for the empty index.php that WordPress puts in a folder.
func TestHarmlessIndex(t *testing.T) {
	for body, want := range map[string]bool{
		"<?php // Silence is golden.\n":                     true,
		"<?php\n/* nothing */\n?>\n":                        true,
		"":                                                  true,
		"<?php // x ?><?php system($_GET[0]);":              false,
		"<?php # x ?><?= `$_GET[0]`;":                       false,
		"<?php // x\rsystem($_GET[0]);":                     false,
		"<?php /* x */ system($_GET[0]);":                   false,
		"<?php ?>/*<?php system($_GET[0]); /* */":           false,
		"<?php // x\n" + strings.Repeat(" ", 2000) + "a();": false,
	} {
		if got := harmless(fstest.MapFS{"u/index.php": text(body)}, "u/index.php"); got != want {
			t.Errorf("%q: %v", body, got)
		}
	}
}

func TestWhoRunsTheTasksOfAnApplication(t *testing.T) {
	const line = "* * * * * cd /srv/app && php artisan schedule:run\n"
	own := func(body string, uid uint32) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(body), Mode: 0o600, Sys: &syscall.Stat_t{Uid: uid}}
	}
	for name, c := range map[string]struct {
		files map[string]*fstest.MapFile
		want  string // schedule, queue
	}{
		"nothing":                 {nil, "[false,false]"},
		"its own account":         {map[string]*fstest.MapFile{"var/spool/cron/crontabs/app": own(line, 1000)}, "[true,false]"},
		"the account of PHP":      {map[string]*fstest.MapFile{"var/spool/cron/crontabs/www-data": own(line, 33)}, "[true,false]"},
		"root":                    {map[string]*fstest.MapFile{"etc/cron.d/app": own("* * * * * app php /srv/app/artisan schedule:run", 0)}, "[true,false]"},
		"another customer":        {map[string]*fstest.MapFile{"var/spool/cron/crontabs/evil": own("* * * * * echo php /srv/app/artisan schedule:run\n", 1001)}, "[null,false]"},
		"a folder said otherwise": {map[string]*fstest.MapFile{"var/spool/cron/crontabs/app": own("* * * * * cd ~/app && php artisan schedule:run >/dev/null 2>&1\n", 1000)}, "[null,false]"},
		"another application":     {map[string]*fstest.MapFile{"var/spool/cron/crontabs/app": own("* * * * * cd /srv/other && php artisan schedule:run\n", 1000)}, "[false,false]"},
		"a unit, stopped or not":  {map[string]*fstest.MapFile{"etc/systemd/system/q.service": own("[Service]\nWorkingDirectory=/srv/app\nExecStart=php artisan queue:work\n", 0)}, "[false,null]"},
		"a timer": {map[string]*fstest.MapFile{"etc/systemd/system/s.service": own("[Service]\nWorkingDirectory=/srv/app\nExecStart=php artisan schedule:run\n", 0),
			"etc/systemd/system/timers.target.wants/s.timer": linkTo("/etc/systemd/system/s.timer")}, "[true,false]"},
		"a worker of another customer": {map[string]*fstest.MapFile{"proc/9": {Mode: fs.ModeDir | 0o555, Sys: &syscall.Stat_t{Uid: 1001}}, "proc/9/cmdline": own("sleep\x001e9\x00artisan\x00queue:work\x00/srv/app", 1001), "proc/9/cwd": linkTo("/tmp")}, "[false,null]"},
	} {
		m := appServer(nginxSite("a.example.test", "/srv/app/public")+nginxSite("b.example.test", "/srv/other/public"), map[string]string{
			"srv/app/composer.json": `{"require":{"laravel/framework":"^12.0"}}`, "srv/app/public/index.php": "<?php", "srv/app/app/Jobs/A.php": "<?php",
			"srv/app/routes/console.php": "<?php Schedule::command('x')->daily();", "srv/app/.env": "QUEUE_CONNECTION=redis\n",
			"srv/other/composer.json": `{"require":{"laravel/framework":"^12.0"}}`, "srv/other/artisan": "<?php", "srv/other/public/index.php": "<?php",
		})
		m["srv/app/artisan"] = own("<?php", 1000)
		m["srv/app/storage"] = &fstest.MapFile{Mode: fs.ModeDir | 0o755, Sys: &syscall.Stat_t{Uid: 33}}
		for f, body := range c.files {
			m[f] = body
		}
		l := collected(t, Apps{}, m, probe.Fake{})["laravel"].([]any)[0].(map[string]any)
		if got := asJSON(t, []any{l["schedule_runs"], l["queue_runs"]}); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// The settings of another account are not read through a link, whatever the folders are called.
func TestAnAccountNamedReleases(t *testing.T) {
	m := fstest.MapFS{"home/releases/site/.env": linkTo("/home/victim/.env"), "home/victim/.env": text("APP_ENV=production\n")}
	if b, err := appFile(m, "home/releases/site", ".env"); err == nil {
		t.Errorf("read: %s", b)
	}
}

func TestMovedUploadsAreUnknown(t *testing.T) {
	m := appServer(nginxSite("a.example.test", "/srv/web"), map[string]string{"srv/web/wp/wp-includes/version.php": "<?php $wp_version = '6.8.1';", "srv/web/app/uploads/x.php": "<?php a();"})
	if w := first(t, collected(t, WordPress{}, m, probe.Fake{}), "instances"); hasKey(w, "php_in_uploads") {
		t.Error("said clean, while the files sent are elsewhere")
	}
}

func TestEveryOpenPageIsKept(t *testing.T) {
	app := map[string]any{}
	p := appProbe{app: app, facts: map[string]any{"public_root_ok": true}, checks: []exposure.Check{exposure.LaravelTools["horizon"]}}
	for _, pages := range [][]any{{}, {"horizon"}, nil, {"telescope"}, {"horizon"}} {
		p.keep([]any{}, pages)
	}
	if got := asJSON(t, app["open_pages"]); got != `["horizon","telescope"]` {
		t.Error(got)
	}
}

func TestAHugeCrontabDoesNotSlowTheAudit(t *testing.T) {
	sites := ""
	files := map[string]string{"var/spool/cron/crontabs/evil": strings.Repeat("* * * * * php artisan schedule:run\n", 7000), "var/spool/cron/crontabs/evil2": strings.Repeat("* * * * * php artisan schedule:run\n", 7000)}
	for i := range 200 {
		dir := fmt.Sprintf("srv/app%d", i)
		sites += nginxSite(fmt.Sprintf("a%d.example.test", i), "/"+dir+"/public")
		files[dir+"/composer.json"], files[dir+"/artisan"], files[dir+"/public/index.php"] = `{"require":{"laravel/framework":"^12.0"}}`, "<?php", "<?php"
		files[dir+"/routes/console.php"] = "<?php Schedule::command('x')->daily();"
	}
	start := time.Now()
	l := collected(t, Apps{}, appServer(sites, files), probe.Fake{})["laravel"].([]any)
	if took := time.Since(start); len(l) != 200 || took > 30*time.Second {
		t.Errorf("%d applications in %s", len(l), took)
	}
	if a := l[0].(map[string]any); a["schedule_runs"] != nil {
		t.Error("certain, with a crontab not read to the end")
	}
}
