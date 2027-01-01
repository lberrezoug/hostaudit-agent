package collectors

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/report"
	"agent/internal/runner"
)

// machine is a server made of programs, for the tests.
type machine struct {
	fs        fstest.MapFS
	tcp, unix []string
	inode     int
}

func newMachine() *machine {
	return &machine{fs: fstest.MapFS{"etc/passwd": {Data: []byte("root:x:0:0::/root:/bin/sh\napp:x:1000:1000::/h:/bin/sh\n")}}, inode: 100}
}

func (m *machine) file(name, content string) { m.fs[name] = &fstest.MapFile{Data: []byte(content)} }

func (m *machine) run(pid, parent, uid int, unit, exe, cwd string, args []string, at ...string) {
	dir := fmt.Sprintf("proc/%d/", pid)
	link := func(name, to string) {
		m.fs[dir+name] = &fstest.MapFile{Mode: fs.ModeSymlink | 0o777, Data: []byte(to)}
	}
	link("exe", exe)
	link("cwd", cwd)
	link("ns/net", "net:[1]")
	m.fs["proc/self/ns/net"] = m.fs[dir+"ns/net"]
	m.file(dir+"cmdline", strings.Join(args, "\x00")+"\x00")
	m.file(dir+"status", fmt.Sprintf("Name:\tx\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", parent, uid, uid, uid, uid))
	m.file(dir+"cgroup", "0::/system.slice/"+unit+"\n")
	for i, a := range at { // "0100007F:0BB8" (address of /proc/net/tcp) or "/run/app.sock"
		m.inode++
		link(fmt.Sprintf("fd/%d", i+3), fmt.Sprintf("socket:[%d]", m.inode))
		if strings.HasPrefix(a, "/") {
			m.unix = append(m.unix, fmt.Sprintf("0000000000000000: 00000002 00000000 00010000 0001 01 %d %s", m.inode, a))
		} else {
			m.tcp = append(m.tcp, fmt.Sprintf("   0: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1", a, m.inode))
		}
	}
}

func (m *machine) collect(t *testing.T, answers map[string]probe.Response) (map[string]any, map[string]map[string]any, error) {
	t.Helper()
	m.file("proc/net/tcp", "head\n"+strings.Join(m.tcp, "\n"))
	m.file("proc/net/unix", "Num RefCount Protocol Flags Type St Inode Path\n"+strings.Join(m.unix, "\n"))
	f, err := Runtimes{}.Collect(context.Background(), collect.Deps{FS: m.fs, Run: runner.NewFake(nil), Probe: probe.Fake{Responses: answers}})
	apps := map[string]map[string]any{}
	if f != nil {
		for _, a := range f["list"].([]any) {
			apps[a.(map[string]any)["name"].(string)] = a.(map[string]any)
		}
	}
	return f, apps, err
}

func TestRuntimesFindsWhatRuns(t *testing.T) {
	m := newMachine()
	m.file("srv/shop/package.json", `{"dependencies":{"express":"^4.0.0"}}`)
	m.file("srv/shop/node_modules/express/package.json", `{"version":"4.17.1"}`)
	m.file("srv/shop/server.js", "")
	m.file("etc/systemd/system/shop.service", "[Service]\nEnvironment=\"PORT=3000\" \"NODE_ENV=production\" \"DB_PASSWORD=hunter2\"\nExecStart=/usr/bin/node server.js\n")
	m.file("opt/node/include/node/node_version.h", "#define NODE_MAJOR_VERSION 18\n#define NODE_MINOR_VERSION 20\n#define NODE_PATCH_VERSION 4\n")
	m.run(10, 1, 0, "shop.service", "/opt/node/bin/node", "/srv/shop", []string{"node", "server.js", "--db-password=hunter2"}, "0100007F:0BB8")
	// Gunicorn starts as root and works under another account, on a socket.
	const packs = "srv/crm/venv/lib/python3.13/site-packages/"
	m.file("srv/crm/manage.py", "")
	m.file("srv/crm/venv/pyvenv.cfg", "version = 3.13.5\n")
	m.file(packs+"Django-4.2.1.dist-info/METADATA", "")
	for pid, uid := range map[int]int{20: 0, 21: 1000} {
		at := []string{}
		if pid == 20 {
			at = append(at, "/run/crm.sock")
		}
		m.run(pid, map[int]int{20: 1, 21: 20}[pid], uid, "crm.service", "/usr/bin/python3.13", "/srv/crm", []string{"/srv/crm/venv/bin/python3", "/srv/crm/venv/bin/gunicorn", "-b", "unix:/run/crm.sock", "crm.wsgi"}, at...)
	}
	m.file("etc/nginx/nginx.conf", "http { server { listen 80; server_name crm.example.test; location / { proxy_pass http://unix:/var/run/crm.sock; } }\nserver { listen 80; server_name shop.example.test; location / { proxy_pass http://127.0.0.1:3000; } } }")
	// Not applications: a tool of the system, the manager of Node.js programs, a task that serves nothing.
	m.file("usr/bin/fail2ban-server", "")
	m.run(30, 1, 0, "fail2ban.service", "/usr/bin/python3.13", "/", []string{"/usr/bin/python3", "/usr/bin/fail2ban-server", "-xf"}, "/run/fail2ban/fail2ban.sock")
	m.run(31, 1, 0, "pm2-root.service", "/opt/node/bin/node", "/", []string{"PM2 v7.1.4: God Daemon (/root/.pm2)"})
	m.run(32, 1, 0, "cron.service", "/usr/bin/python3.13", "/tmp", []string{"python3", "-c", "x"})
	// In a container: counted only.
	m.run(33, 1, 0, "docker-"+strings.Repeat("a", 64)+".scope", "/usr/local/bin/node", "/app", []string{"node", "a.js"}, "00000000:0FA0")

	f, apps, err := m.collect(t, map[string]probe.Response{"/run/crm.sock*": {Code: 404, Body: []byte("<html><title>Page not found at /x</title>")}})
	if err != nil || len(apps) != 2 || f["in_containers"] != 1 || f["complete"] != true {
		t.Fatalf("%v %v", f, err)
	}
	shop, crm := apps["shop"], apps["crm"]
	for k, want := range map[string]any{"root": true, "account": "root", "version": "18.20.4", "version_from": "other", "framework": "express", "framework_version": "4.17.1", "mode": "production", "dev_server": false, "domain": "shop.example.test"} {
		if shop[k] != want {
			t.Errorf("shop %s: %v, want %v", k, shop[k], want)
		}
	}
	if asJSON(t, shop["ports"]) != `[{"port":3000,"scope":"local"}]` {
		t.Errorf("ports %v", shop["ports"])
	}
	for k, want := range map[string]any{"root": false, "account": "app", "version": "3.13", "framework": "django", "framework_version": "4.2.1", "server": "gunicorn", "debug": true, "mode": "production", "domain": "crm.example.test"} {
		if crm[k] != want {
			t.Errorf("crm %s: %v, want %v", k, crm[k], want)
		}
	}
	if text := asJSON(t, f); strings.Contains(text, "hunter2") || strings.Contains(text, "fail2ban") {
		t.Errorf("a command line or a setting was reported: %s", text)
	}
	if bad := privacy.Check(report.Document{Sections: map[string]report.Section{"runtimes": {Facts: f}}}); len(bad) > 0 {
		t.Errorf("refused by the privacy filter: %v", bad)
	}
}

// refusing answers "permission denied" for one link, as /proc does without the rights.
type refusing struct {
	fstest.MapFS
	name string
}

func (r refusing) ReadLink(name string) (string, error) {
	if name == r.name {
		return "", fs.ErrPermission
	}
	return r.MapFS.ReadLink(name)
}

func TestRuntimesSaysWhatItCouldNotRead(t *testing.T) {
	m := newMachine()
	m.run(10, 1, 1000, "x.service", "/usr/bin/node", "/srv/x", []string{"node"})
	m.run(11, 1, 1000, "y.service", "/usr/bin/node", "/srv/y", []string{"node"})
	m.file("proc/net/tcp", "head\n")
	f, err := Runtimes{}.Collect(context.Background(), collect.Deps{FS: refusing{m.fs, "proc/10/exe"}, Run: runner.NewFake(nil)})
	if err == nil || f["complete"] != false {
		t.Errorf("%v %v", f, err)
	}
}

func TestDjangoDebugIsProvedByItsAnswer(t *testing.T) {
	const at = "127.0.0.1:8000*"
	for name, c := range map[string]struct {
		answer probe.Response
		want   any
	}{
		"debug page":             {probe.Response{Code: 404, Body: []byte("<title>Page not found at /x</title>")}, true},
		"refused name, debug":    {probe.Response{Code: 400, Body: []byte("<title>DisallowedHost\n          at /x</title>")}, true},
		"plain page":             {probe.Response{Code: 404, Body: []byte("<title>Not Found</title>")}, false},
		"refused name":           {probe.Response{Code: 400, Body: []byte("<h1>Bad Request (400)</h1>")}, false},
		"answers everything":     {probe.Response{Code: 200, Body: []byte("<title>App</title>")}, nil},
		"sent to HTTPS":          {probe.Response{Code: 301}, nil},
		"the application failed": {probe.Response{Code: 500}, nil},
	} {
		m := newMachine()
		m.file("srv/a/manage.py", "")
		m.run(10, 1, 1000, "a.service", "/usr/bin/python3.13", "/srv/a", []string{"python3", "x.py"}, "00000000:1F40")
		_, apps, _ := m.collect(t, map[string]probe.Response{at: c.answer})
		if got, told := apps["a"]["debug"]; !told || got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestFlaskDebuggerAndServer(t *testing.T) {
	m := newMachine()
	m.file("srv/a/app.py", "")
	m.file("srv/a/.venv/pyvenv.cfg", "")
	m.file("srv/a/.venv/lib/python3.13/site-packages/flask-3.0.0.dist-info/METADATA", "")
	m.run(10, 1, 1000, "a.service", "/usr/bin/python3.13", "/srv/a", []string{".venv/bin/python", "app.py"}, "00000000:1F40")
	page := probe.Response{Code: 200, Header: http.Header{"Content-Type": {"text/css; charset=utf-8"}, "Server": {"Werkzeug/3.0.1 Python/3.13"}}, Body: []byte("div.debugger { }")}
	_, apps, _ := m.collect(t, map[string]probe.Response{"127.0.0.1:8000*": page})
	if a := apps["a"]; a["debug"] != true || a["dev_server"] != true || a["mode"] != "development" || a["framework"] != "flask" {
		t.Errorf("%v", a)
	}
	page.Header = http.Header{"Content-Type": {"text/html"}, "Server": {"gunicorn"}}
	_, apps, _ = m.collect(t, map[string]probe.Response{"127.0.0.1:8000*": page})
	if a := apps["a"]; a["debug"] != false || a["dev_server"] != false {
		t.Errorf("%v", a)
	}
}

func TestDevelopmentCommands(t *testing.T) {
	for cmd, want := range map[string]bool{
		"node node_modules/.bin/next dev -p 3000": true, "node /a/node_modules/next/dist/bin/next start": false, "node /a/node_modules/.bin/nodemon server.js": true,
		"node /a/node_modules/.bin/vite": true, "node /a/node_modules/.bin/vite --host": true, "node /a/node_modules/.bin/vite preview": false, "node /srv/invite": false,
		"node /a/node_modules/.bin/nest start --watch": true, "node dist/main.js": false, "node server.js dev": false,
	} {
		if got := nodeDev.MatchString(cmd); got != want {
			t.Errorf("%s: %v", cmd, got)
		}
	}
	for cmd, want := range map[string]bool{
		"python manage.py runserver 0.0.0.0:8000": true, "python -m flask --app x run": true, "/v/bin/python /v/bin/flask run": true, "/v/bin/python /v/bin/uvicorn main:app --reload": true,
		"/v/bin/python /v/bin/uvicorn main:app": false, "python3 -m http.server 80": true, "python manage.py process_tasks": false, "/v/bin/python /v/bin/gunicorn app:run": false,
	} {
		if got := pythonDev.MatchString(cmd); got != want {
			t.Errorf("%s: %v", cmd, got)
		}
	}
	p := &runProc{args: []string{"node", "--inspect=0.0.0.0:9229", "a.js"}}
	q := &runProc{args: []string{"node", "a.js", "--watch"}}
	if !p.inspected() || q.inspected() {
		t.Error("options of Node.js and of the application are confused")
	}
}

func TestUnitModeReadsOneSettingOnly(t *testing.T) {
	m := newMachine()
	m.file("etc/systemd/system/web@.service", "[Service]\nEnvironmentFile=-/etc/web.env\n")
	m.file("etc/web.env", "SECRET=x\nexport NODE_ENV='production'\n")
	m.file("etc/systemd/system/api.service", "Environment=NODE_ENV=production\n# Environment=NODE_ENV=development\n")
	m.file("etc/systemd/system/api.service.d/local.conf", "Environment=NODE_ENV=development\n")
	m.file("etc/systemd/system/odd.service", "Environment=NODE_ENV=staging\n")
	for unit, want := range map[string]string{"web@1": "production", "api": "development", "odd": "", "none": "", "": ""} {
		if got := unitMode(m.fs, unit); got != want {
			t.Errorf("%s: %q, want %q", unit, got, want)
		}
	}
}

func jar(t *testing.T, files map[string]string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, content := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestTomcatAndSpring(t *testing.T) {
	m := newMachine()
	m.file("opt/tomcat/lib/catalina.jar", jar(t, map[string]string{"org/apache/catalina/util/ServerInfo.properties": "server.info=Apache Tomcat/9.0.50\nserver.number=9.0.50.0\n"}))
	m.file("usr/lib/jvm/java-17-openjdk-amd64/release", "JAVA_VERSION=\"17.0.9\"\n")
	m.run(10, 1, 0, "tomcat.service", "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", "/", []string{"java", "-Dcatalina.base=/opt/tomcat", "-Dcatalina.home=/opt/tomcat", "org.apache.catalina.startup.Bootstrap"}, "0100007F:1F90")
	m.file("srv/api/api.jar", jar(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nSpring-Boot-Version: 3.2.1\r\n"}))
	m.run(11, 1, 1000, "api.service", "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", "/", []string{"java", "-Xmx1g", "-jar", "/srv/api/api.jar", "--spring.datasource.password=hunter2"}, "0100007F:1F9A")
	m.file("etc/nginx/nginx.conf", "http { server { listen 80; server_name java.example.test; location / { proxy_pass http://127.0.0.1:8080; } }\nserver { listen 80; server_name api.example.test; location / { proxy_pass http://127.0.0.1:8090; } } }")
	index := `{"_links":{"self":{"href":"http://x/actuator"},"health":{"href":"http://x/actuator/health"},"env":{"href":"http://x/actuator/env"},"env-toMatch":{"href":"x"}}}`
	f, apps, _ := m.collect(t, map[string]probe.Response{
		"java.example.test/manager/html": {Code: 401, Body: []byte("conf/tomcat-users.xml")}, "api.example.test/actuator": {Code: 200, Body: []byte(index)},
	})
	tomcat, api := apps["tomcat"], apps["api"]
	if tomcat["framework_version"] != "9.0.50" || tomcat["framework_from"] != "other" || tomcat["version"] != "17.0.9" || tomcat["root"] != true || asJSON(t, tomcat["open_pages"]) != `["manager"]` {
		t.Errorf("%v", tomcat)
	}
	if api["framework"] != "spring" || api["framework_version"] != "3.2.1" || asJSON(t, api["open_pages"]) != `["env"]` {
		t.Errorf("%v", api)
	}
	if strings.Contains(asJSON(t, f), "hunter2") {
		t.Error("a command line was reported")
	}
	delete(m.fs, "etc/nginx/nginx.conf") // reached by nobody else: nothing is open, and that is known
	_, apps, _ = m.collect(t, nil)
	if asJSON(t, apps["api"]["open_pages"]) != "[]" {
		t.Errorf("%v", apps["api"])
	}
	m.fs["srv/api/api.jar"] = &fstest.MapFile{Data: []byte("PK\x05\x06 not an archive")}
	if _, apps, _ = m.collect(t, nil); apps["api"]["framework"] != nil {
		t.Errorf("%v", apps["api"])
	}
}

func TestPM2HoldsThePortsOfItsWorkers(t *testing.T) {
	m := newMachine()
	m.file("srv/a/package.json", `{}`)
	m.run(10, 1, 1000, "pm2-app.service", "/opt/node/bin/node", "/", []string{"PM2 v7: God Daemon (/h/.pm2)"}, "00000000:0FA3")
	m.run(11, 10, 1000, "pm2-app.service", "/opt/node/bin/node", "/srv/a", []string{"node", "/srv/a/x.js"})
	_, apps, _ := m.collect(t, nil)
	if asJSON(t, apps["a"]["ports"]) != `[{"port":4003,"scope":"public"}]` || apps["a"]["service"] != nil {
		t.Errorf("%v", apps)
	}
	m.file("srv/b/package.json", `{}`)
	m.run(12, 10, 1000, "pm2-app.service", "/opt/node/bin/node", "/srv/b", []string{"node", "/srv/b/x.js"})
	if _, apps, _ = m.collect(t, nil); asJSON(t, apps["a"]["ports"]) != "[]" {
		t.Errorf("a port was given without proof: %v", apps)
	}
}

func TestRuntimesLeavesAPanelAlone(t *testing.T) {
	if (Runtimes{}).Applies(collect.Env{HasPlesk: true}) || (Runtimes{}).Applies(collect.Env{OtherPanel: true}) || !(Runtimes{}).Applies(collect.Env{}) {
		t.Error("only without a control panel")
	}
}

// Any account chooses the arguments of its programs: they must not make the agent search the disk for hours.
func TestScriptIsLookedForInFewArguments(t *testing.T) {
	m := newMachine()
	m.file("srv/a/app.py", "")
	p := &runProc{cwd: "srv/a", args: append([]string{"python3", "-u"}, "app.py")}
	if got := p.script(m.fs); got != "srv/a/app.py" {
		t.Errorf("script: %q", got)
	}
	many := append([]string{"python3"}, slices.Repeat([]string{"x"}, 30000)...)
	p.args = append(many, "app.py")
	if got := p.script(m.fs); got != "" {
		t.Errorf("searched too far: %q", got)
	}
}

func TestSitesBehindUwsgi(t *testing.T) {
	for _, to := range []string{"unix:/run/crm.sock", "unix:///run/crm.sock", "back"} {
		m := newMachine()
		m.file("etc/nginx/nginx.conf", "http { upstream back { server unix:/run/crm.sock; }\nserver { listen 80; server_name crm.example.test; location / { include uwsgi_params; uwsgi_pass "+to+"; } } }")
		m.file("srv/crm/manage.py", "")
		m.run(10, 1, 1000, "crm.service", "/usr/bin/uwsgi-core", "/srv/crm", []string{"uwsgi", "--ini", "crm.ini"}, "/run/crm.sock")
		_, apps, _ := m.collect(t, nil)
		if apps["crm"] == nil || apps["crm"]["domain"] != "crm.example.test" {
			t.Errorf("%s: %v", to, apps)
		}
	}
}

func TestCommandLinesHaveOneBudget(t *testing.T) {
	m := newMachine()
	long := append([]string{"python3"}, slices.Repeat([]string{"x"}, 32000)...)
	for i := range 80 {
		m.run(10+i, 1, 1000, "a.service", "/usr/bin/python3", "/srv/a", long)
	}
	m.file("proc/net/tcp", "head\n")
	procs, _, _, complete := runningPrograms(context.Background(), m.fs)
	if complete || len(procs) >= 80 || len(procs) < 20 {
		t.Errorf("%d programs, complete %v", len(procs), complete)
	}
}

func TestRuntimesStopsWithItsTime(t *testing.T) {
	m := newMachine()
	m.file("srv/a/app.py", "")
	m.run(10, 1, 1000, "a.service", "/usr/bin/python3.13", "/srv/a", []string{"python3", "app.py"})
	m.file("proc/net/tcp", "head\n")
	procs, _, _, _ := runningPrograms(context.Background(), m.fs)
	over, stop := context.WithCancel(context.Background())
	stop()
	if _, _, _, complete := runningPrograms(over, m.fs); complete {
		t.Error("programs: said to be complete")
	}
	if _, all := groupPrograms(over, m.fs, procs); all || len(procs) != 1 {
		t.Error("applications: said to be complete")
	}
}

func TestRuntimesNeverHidesAProgramThatAnswers(t *testing.T) {
	m := newMachine()
	m.run(10, 1, 1000, "", "/usr/bin/node", "/", []string{"node", "/dev/shm/x.js"}, "00000000:0FA3")
	m.file("dev/shm/x.js", "")
	m.run(11, 1, 1000, "b.service", "/usr/bin/node", "/", []string{"PM2 mine"}, "00000000:0FA4")
	m.file("proc/11/status", "Name:\tx\n")
	f, apps, _ := m.collect(t, nil)
	if len(f["list"].([]any)) != 2 || apps["b"] == nil || apps["b"]["root"] != nil {
		t.Errorf("%v", f)
	}
}

func TestNodeOptionsWithAValue(t *testing.T) {
	for line, want := range map[string]bool{"node -r ./x --inspect app.js": true, "node --require ./x app.js --inspect": false, "node --watch app.js": true, "node app.js": false} {
		if got := (&runProc{args: strings.Fields(line)}).inspected(); got != want {
			t.Errorf("%s: %v", line, got)
		}
	}
}

func TestAnswerOfTheWebServerProvesNothing(t *testing.T) {
	m := newMachine()
	m.file("srv/crm/manage.py", "")
	m.run(10, 1, 1000, "crm.service", "/usr/bin/python3.13", "/srv/crm", []string{"python3", "x"}, "0100007F:1F41")
	m.file("etc/nginx/nginx.conf", "http { server { listen 80; server_name crm.example.test; location / { proxy_pass http://127.0.0.1:8001; } } }")
	m.collect(t, nil) // writes the tables of /proc/net
	for body, want := range map[string]any{"<html><head><title>404 Not Found</title></head><center>nginx</center>": nil, "<title>Not Found</title>": false} {
		p := probe.Fake{Defaults: map[string]probe.Response{"crm.example.test": {Code: 404, Body: []byte(body)}}}
		f, _ := Runtimes{}.Collect(context.Background(), collect.Deps{FS: m.fs, Run: runner.NewFake(nil), Probe: p})
		if got := f["list"].([]any)[0].(map[string]any)["debug"]; got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

// HAProxy, Traefik and the like may publish an application that listens on this server only.
func TestJavaBehindAProxyThatIsNotRead(t *testing.T) {
	open := map[string]probe.Response{"127.0.0.1:8090/actuator": {Code: 200, Body: []byte(`{"_links":{"env":{"href":"x"}}}`)}}
	closed := map[string]probe.Response{"127.0.0.1:8090/actuator": {Code: 404}}
	for name, c := range map[string]struct {
		proxy   string
		answers map[string]probe.Response
		want    string
	}{
		"no proxy": {"/usr/bin/bash", open, "[]"}, "shown behind HAProxy": {"/usr/sbin/haproxy", open, "null"},
		"shown behind Traefik": {"/usr/local/bin/traefik", open, "null"}, "not shown": {"/usr/sbin/haproxy", closed, "[]"}, "no answer": {"/usr/sbin/haproxy", nil, "null"},
	} {
		m := newMachine()
		m.file("srv/api/api.jar", jar(t, map[string]string{"META-INF/MANIFEST.MF": "Spring-Boot-Version: 3.2.1\n"}))
		m.run(10, 1, 1000, "api.service", "/usr/bin/java", "/", []string{"java", "-jar", "/srv/api/api.jar"}, "0100007F:1F9A")
		m.run(11, 1, 0, "front.service", c.proxy, "/", []string{"x"}, "00000000:0050")
		if _, apps, _ := m.collect(t, c.answers); asJSON(t, apps["api"]["open_pages"]) != c.want {
			t.Errorf("%s: %v", name, apps["api"])
		}
	}
}

func TestDotnetStartedByItsOwnProgram(t *testing.T) {
	for _, beside := range []string{"srv/shop/Shop.runtimeconfig.json", "srv/shop/appsettings.json", ""} {
		m := newMachine()
		if beside != "" {
			m.file(beside, "{}")
		}
		m.file("srv/shop/Shop", "")
		m.run(10, 1, 1000, "shop.service", "/srv/shop/Shop", "/srv/shop", []string{"/srv/shop/Shop"}, "0100007F:1389")
		_, apps, _ := m.collect(t, nil)
		if (apps["shop"] != nil) != (beside != "") || (beside != "" && apps["shop"]["language"] != "dotnet") {
			t.Errorf("%q: %v", beside, apps)
		}
	}
}

func TestAnArgumentDoesNotHideAnApplication(t *testing.T) {
	m := newMachine()
	m.file("srv/a/package.json", "{}")
	m.run(10, 1, 1000, "", "/usr/bin/node", "/srv/a", []string{"node", "server.js", "--x=/node_modules/pm2/lib/"}, "00000000:0FA3")
	if _, apps, _ := m.collect(t, nil); apps["a"] == nil {
		t.Errorf("hidden: %v", apps)
	}
	m = newMachine()
	m.run(10, 1, 1000, "", "/usr/bin/node", "/", []string{"PM2 v1: God Daemon"}, "00000000:0FA3")
	if f, _, _ := m.collect(t, nil); len(f["list"].([]any)) != 1 {
		t.Errorf("hidden by its title: %v", f)
	}
	for line, want := range map[string]bool{"/opt/node/bin/node /opt/node/lib/node_modules/pm2/lib/Daemon.js": true, "PM2 v7.0.1: God Daemon (/root/.pm2)": true, "node a.js /x/node_modules/pm2/bin/pm2": false} {
		if pm2.MatchString(line) != want {
			t.Errorf("%s", line)
		}
	}
}

func TestRootIsNotSaidOfAWorkerThatCouldNotBeRead(t *testing.T) {
	m := newMachine()
	m.file("srv/a/app.py", "")
	m.run(10, 1, 0, "a.service", "/usr/bin/python3.13", "/srv/a", []string{"python3", "app.py"}, "0100007F:1F41")
	m.run(11, 10, 1000, "a.service", "/usr/bin/python3.13", "/srv/a", []string{"python3", "app.py"})
	m.file("proc/11/status", "PPid:\t10\n")
	if _, apps, _ := m.collect(t, nil); apps["a"]["root"] != nil {
		t.Errorf("%v", apps["a"])
	}
}

// The site hides the page; HAProxy, whose settings are not read, may not.
func TestJavaHiddenByItsSiteOnly(t *testing.T) {
	for proxy, want := range map[string]string{"/usr/bin/bash": "[]", "/usr/sbin/haproxy": "null"} {
		m := newMachine()
		m.file("srv/api/api.jar", jar(t, map[string]string{"META-INF/MANIFEST.MF": "Spring-Boot-Version: 3.2.1\n"}))
		m.run(10, 1, 1000, "api.service", "/usr/bin/java", "/", []string{"java", "-jar", "/srv/api/api.jar"}, "0100007F:1F9A")
		m.run(11, 1, 0, "front.service", proxy, "/", []string{"x"}, "00000000:0050")
		m.file("etc/nginx/nginx.conf", "http { server { listen 80; server_name api.example.test; location / { proxy_pass http://127.0.0.1:8090; } } }")
		answers := map[string]probe.Response{"api.example.test/actuator": {Code: 403}, "127.0.0.1:8090/actuator": {Code: 200, Body: []byte(`{"_links":{"env":{"href":"x"}}}`)}}
		if _, apps, _ := m.collect(t, answers); asJSON(t, apps["api"]["open_pages"]) != want {
			t.Errorf("%s: %v", proxy, apps["api"])
		}
	}
}
