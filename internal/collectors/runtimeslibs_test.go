package collectors

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/deps"
)

func library(group, artifact, version string) string {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("META-INF/maven/" + group + "/" + artifact + "/pom.properties")
	_, _ = w.Write([]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n"))
	_ = z.Close()
	return b.String()
}

// listed gives the packages of an application as "name version", for the names asked.
func listed(t *testing.T, app map[string]any, names ...string) []string {
	t.Helper()
	d, _ := app["deps"].(map[string]any)
	if d["status"] != "ok" {
		t.Fatalf("deps: %v", app["deps"])
	}
	var out []string
	for _, p := range d["packages"].([]any) {
		p := p.(map[string]any)
		label := "?"
		for _, n := range names {
			if deps.HashName(n) == p["name"] {
				label = n
			}
		}
		out = append(out, label+" "+p["version"].(string))
	}
	slices.Sort(out)
	return out
}

func TestLibrariesOfTomcat(t *testing.T) {
	m := newMachine()
	var info bytes.Buffer
	z := zip.NewWriter(&info)
	w, _ := z.Create("org/apache/catalina/util/ServerInfo.properties")
	_, _ = w.Write([]byte("server.number=9.0.50.0\n"))
	_ = z.Close()
	m.file("opt/tomcat/lib/catalina.jar", info.String())
	m.file("opt/tomcat/lib/driver-1.0.jar", library("dz.acme", "driver", "1.0"))
	m.file("opt/tomcat/webapps/shop/WEB-INF/lib/a-1.jar", library("a", "a", "1"))
	m.file("opt/tomcat/webapps/old.war", library("w", "w", "1"))
	m.file("opt/tomcat/webapps/shop.war", "unpacked beside it: not read")
	m.file("opt/tomcat/conf/server.xml", `<Server><Host appBase="more"/></Server>`)
	m.file("opt/tomcat/more/x/WEB-INF/lib/m-1.jar", library("m", "m", "1"))
	m.file("opt/tomcat/conf/Catalina/localhost/ext.xml", `<Context docBase="/srv/ext" reloadable="true"/>`)
	m.file("srv/ext/WEB-INF/lib/e-1.jar", library("e", "e", "1"))
	m.run(10, 1, 1000, "tomcat.service", "/opt/java/bin/java", "/", []string{"java", "-Dcatalina.home=/opt/tomcat", "-Dcatalina.base=/opt/tomcat", "org.apache.catalina.startup.Bootstrap", "start"}, "0100007F:1F90")
	_, apps, err := m.collect(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := listed(t, apps["tomcat"], "org.apache.tomcat:tomcat", "dz.acme:driver", "a:a", "w:w", "m:m", "e:e")
	if want := []string{"a:a 1", "dz.acme:driver 1.0", "e:e 1", "m:m 1", "org.apache.tomcat:tomcat 9.0.50", "w:w 1"}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

func TestLibrariesOfJava(t *testing.T) {
	m := newMachine()
	m.file("srv/a/app.jar", library("dz", "app", "1"))
	m.file("srv/a/lib/x-1.jar", library("x", "x", "1"))
	m.file("srv/a/lib/y-1.jar", library("y", "y", "1"))
	m.file("usr/share/java/sys-1.jar", library("sys", "sys", "1"))
	// The libraries of an editor, which the system does not correct; each names the next one.
	named := func(group, to string) string {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for name, body := range map[string]string{"META-INF/MANIFEST.MF": "class-path: " + to + "\n", "META-INF/maven/" + group + "/" + group + "/pom.properties": "groupId=" + group + "\nartifactId=" + group + "\nversion=1\n"} {
			w, _ := z.Create(name)
			_, _ = w.Write([]byte(body))
		}
		_ = z.Close()
		return b.String()
	}
	m.file("usr/share/vendor/lib/v-1.jar", named("v", "w-1.jar gone.jar"))
	m.file("usr/share/vendor/lib/w-1.jar", named("w", "../z-1.jar v-1.jar"))
	m.file("usr/share/vendor/z-1.jar", library("z", "z", "1"))
	names := []string{"dz:app", "x:x", "y:y", "sys:sys", "v:v", "w:w", "z:z"}
	for i, c := range []struct {
		args    string
		want    []string
		invalid int
	}{
		{"java -cp app.jar:lib/*:/usr/share/java/sys-1.jar dz.Main", []string{"dz:app 1", "x:x 1", "y:y 1"}, 0},
		{"java -Xmx1g --class-path=/srv/a/lib/x-1.jar dz.Main -jar no.jar", []string{"x:x 1"}, 0},
		{"java -cp ignored.jar -jar app.jar --cp other.jar", []string{"dz:app 1"}, 0},
		{"java -p lib --add-modules ALL -cp app.jar @more dz.Main", []string{"dz:app 1", "x:x 1", "y:y 1"}, 1},
		{"java -cp lib/x-1.jar -cp lib/y-1.jar dz.Main", []string{"y:y 1"}, 0},
		{"java --unknown -jar app.jar", []string{"dz:app 1"}, 1},
		{"java -jar /usr/share/vendor/lib/v-1.jar", []string{"v:v 1", "w:w 1", "z:z 1"}, 0},
		{"java -cp app.jar:gone.jar dz.Main", []string{"dz:app 1"}, 1},
	} {
		m := &machine{fs: m.fs, inode: 100 * (i + 1)}
		m.run(10, 1, 1000, "a.service", "/opt/java/bin/java", "/srv/a", strings.Split(c.args, " "), "0100007F:1F90")
		_, apps, err := m.collect(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := listed(t, apps["a"], names...); !slices.Equal(got, c.want) || apps["a"]["deps"].(map[string]any)["invalid"] != c.invalid {
			t.Errorf("%s: %v %v", c.args, got, apps["a"]["deps"])
		}
	}
	m.run(11, 1, 1000, "b.service", "/opt/java/bin/java", "/srv/a", []string{"java", "dz.Main"}, "0100007F:1F91")
	_, apps, _ := m.collect(t, nil)
	if d := apps["b"]["deps"].(map[string]any); d["status"] != "missing" {
		t.Errorf("CLASSPATH is in the environment, which is not read: %v", d)
	}
}

func TestRubyApplication(t *testing.T) {
	m := newMachine()
	m.file("srv/crm/Gemfile", "")
	m.file("srv/crm/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.1)\n    puma (5.5.0)\n    yard (0.9.19)\n")
	m.fs["srv/crm/vendor/bundle/ruby/3.1.0/gems/rails-7.0.1"] = &fstest.MapFile{Mode: fs.ModeDir}
	m.fs["srv/crm/vendor/bundle/ruby/3.1.0/gems/puma-5.5.0"] = &fstest.MapFile{Mode: fs.ModeDir}
	m.run(10, 1, 1000, "crm.service", "/usr/bin/ruby3.1", "/srv/crm", []string{"puma 5.5.0 (tcp://0.0.0.0:3000) [crm]"}, "00000000:0BB8")
	_, apps, err := m.collect(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	crm := apps["crm"]
	if crm["framework"] != "rails" || crm["framework_version"] != "7.0.1" || crm["deps"].(map[string]any)["dev_installed"] != false {
		t.Errorf("%v", crm)
	}
	if got := listed(t, crm, "rails", "puma", "yard"); len(got) != 3 {
		t.Errorf("%v", got)
	}
}

func TestCompiledPrograms(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		t.Skip(err)
	}
	m := newMachine()
	for _, name := range []string{"usr/local/bin/one", "usr/local/bin/two", "usr/bin/dockerd", "opt/idle", "opt/me"} {
		m.file(name, string(program))
	}
	m.file("opt/plain", "\x7fELF")
	m.run(10, 1, 1000, "one.service", "/usr/local/bin/one", "/", []string{"one"}, "00000000:0BB8")
	m.run(11, 1, 0, "cron.service", "/usr/local/bin/two", "/", []string{"two", "/etc/passwd"}, "0100007F:0BB9")
	m.run(12, 1, 0, "docker.service", "/usr/bin/dockerd", "/", []string{"dockerd"}, "00000000:0BBA") // of the system
	m.run(13, 1, 1000, "", "/opt/idle", "/", []string{"idle"})                                       // a command being typed
	m.run(14, 1, 1000, "", "/opt/plain", "/", []string{"plain"}, "00000000:0BBB")
	m.run(15, 1, 1000, "", "/opt/me", "/", []string{"me"}, "00000000:0BBC")
	m.run(16, 1, 0, "docker-"+strings.Repeat("a", 64)+".scope", "/usr/local/bin/one", "/", []string{"one"}, "00000000:0BBD") // the file of the server is not its own
	defer func(old int) { ownPID = old }(ownPID)
	ownPID = 15
	_, apps, err := m.collect(t, nil)
	if err != nil || len(apps) != 2 {
		t.Fatalf("%v %v", apps, err)
	}
	one := apps["one"]
	d := one["deps"].(map[string]any)
	if one["language"] != "go" || one["version"] == nil || one["path"] != "usr/local/bin" || d["ecosystem"] != "Go" {
		t.Errorf("%v", one)
	}
	if apps["two"]["account"] != "root" {
		t.Errorf("%v", apps["two"])
	}
}

// owned gives a file or folder of the tests an owner and rights.
func owned(f *fstest.MapFile, uid, gid uint32, mode fs.FileMode) *fstest.MapFile {
	f.Sys, f.Mode = &syscall.Stat_t{Uid: uid, Gid: gid}, f.Mode.Type()|mode
	return f
}

func TestOnlyWhatTheAccountMayRead(t *testing.T) {
	m := newMachine()
	secret := library("b", "secret", "1")
	m.file("srv/a/app.jar", library("dz", "app", "1"))
	m.fs["srv/b"] = owned(&fstest.MapFile{Mode: fs.ModeDir}, 1001, 1001, 0o750)
	m.fs["srv/b/open-1.jar"] = owned(&fstest.MapFile{Data: []byte(secret)}, 1001, 1001, 0o644)
	m.fs["srv/c-1.jar"] = owned(&fstest.MapFile{Data: []byte(secret)}, 1001, 1001, 0o600)
	m.run(10, 1, 1000, "a.service", "/opt/java/bin/java", "/srv/a", []string{"java", "-cp", "app.jar:/srv/b/open-1.jar:/srv/b/*:/srv/c-1.jar", "dz.Main"}, "0100007F:1F90")
	m.file("srv/a/x/conf/server.xml", `<Host appBase="/srv/b"/>`)
	m.run(11, 1, 1000, "t.service", "/opt/java/bin/java", "/", []string{"java", "-Dcatalina.home=/srv/a/x", "-Dcatalina.base=/srv/a/x"}, "0100007F:1F91")
	_, apps, err := m.collect(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := listed(t, apps["a"], "dz:app"); !slices.Equal(got, []string{"dz:app 1"}) || apps["a"]["deps"].(map[string]any)["invalid"] != 3 {
		t.Errorf("%v", apps["a"]["deps"])
	}
	if d := apps["t"]["deps"].(map[string]any); len(d["packages"].([]any)) != 0 || d["invalid"] == 0 {
		t.Errorf("%v", d)
	}

	m = newMachine()
	m.fs["srv/n/package.json"] = owned(&fstest.MapFile{Data: []byte(`{"dependencies":{"express":"4"}}`)}, 1001, 1001, 0o600)
	m.fs["srv/s.jar"] = owned(&fstest.MapFile{Data: []byte(secret)}, 1001, 1001, 0o600)
	m.run(10, 1, 1000, "n.service", "/usr/bin/node", "/srv/n", []string{"node", "a.js"}, "0100007F:1F90")
	m.run(11, 1, 1000, "s.service", "/opt/java/bin/java", "/srv", []string{"java", "-jar", "/srv/s.jar"}, "0100007F:1F91")
	_, apps, err = m.collect(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := apps["n"]; n["framework"] != nil || n["deps"].(map[string]any)["status"] != "unreadable" {
		t.Errorf("%v", n)
	}
	if s := apps["s"]; s["framework"] != nil || s["deps"].(map[string]any)["status"] != "missing" {
		t.Errorf("%v", s)
	}

	// A file that serves nothing here does not make the rest unknown.
	m = newMachine()
	m.file("srv/n/package.json", `{"dependencies":{"express":"4"}}`)
	m.file("srv/n/node_modules/.package-lock.json", `{"lockfileVersion":3,"packages":{}}`)
	m.fs["srv/n/yarn.lock"] = owned(&fstest.MapFile{}, 0, 0, 0o600)
	m.fs["etc/app.conf"] = owned(&fstest.MapFile{}, 0, 0, 0o600)
	m.file("srv/j/lib/x-1.jar", library("x", "x", "1"))
	m.run(10, 1, 1000, "n.service", "/usr/bin/node", "/srv/n", []string{"node", "a.js"}, "0100007F:1F90")
	m.run(11, 1, 1000, "j.service", "/opt/java/bin/java", "/srv/j", []string{"java", "-cp", "lib/*", "dz.Main", "/etc/app.conf"}, "0100007F:1F91")
	_, apps, err = m.collect(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := apps["n"]; n["framework"] != "express" || n["deps"].(map[string]any)["status"] != "ok" {
		t.Errorf("%v", n)
	}
	if got := listed(t, apps["j"], "x:x"); !slices.Equal(got, []string{"x:x 1"}) || apps["j"]["deps"].(map[string]any)["invalid"] != 0 {
		t.Errorf("%v", apps["j"])
	}

	for _, c := range []struct {
		who  account
		file *fstest.MapFile
		want bool
	}{
		{account{uid: 1000}, owned(&fstest.MapFile{}, 1000, 5, 0o400), true},
		{account{uid: 1000}, owned(&fstest.MapFile{}, 1000, 5, 0o044), false}, // its owner is refused, whatever the others may
		{account{uid: 1000, groups: []int{7, 5}}, owned(&fstest.MapFile{}, 1, 5, 0o040), true},
		{account{uid: 1000}, owned(&fstest.MapFile{}, 1, 5, 0o040), false},
		{account{uid: -1}, owned(&fstest.MapFile{}, 1, 5, 0o770), false},
		{account{uid: 0}, owned(&fstest.MapFile{}, 1, 5, 0), true},
	} {
		if got := c.who.reads(fstest.MapFS{"x": c.file}, "x"); got != c.want {
			t.Errorf("%+v %v: %v", c.who, c.file.Mode, got)
		}
	}
}

func TestTooMuchForTomcatIsSaid(t *testing.T) {
	m := newMachine()
	big := "<!--" + strings.Repeat("x", maxManifest-20) + "-->"
	for i := range 20 {
		m.file(fmt.Sprintf("opt/t/conf/Catalina/h/%d.xml", i), big)
	}
	for i := range maxLibraries + 1 {
		m.fs[fmt.Sprintf("opt/t/webapps/a/WEB-INF/lib/%d-1.jar", i)] = &fstest.MapFile{}
	}
	m.file("opt/t/conf/server.xml", `<Host appBase="${apps}"/><Host appBase=apps/>`)
	m.run(10, 1, 1000, "t.service", "/opt/java/bin/java", "/", []string{"java", "-Dcatalina.home=/opt/t", "-Dcatalina.base=/opt/t"}, "0100007F:1F91")
	_, apps, _ := m.collect(t, nil)
	d := apps["t"]["deps"].(map[string]any)
	if d["status"] != "too_large" {
		t.Errorf("%v", d)
	}

	m = newMachine()
	for i := range maxLibraries + 1 {
		m.fs[fmt.Sprintf("opt/t/webapps/a/WEB-INF/lib/%d-1.jar", i)] = &fstest.MapFile{}
	}
	m.file("opt/t/webapps/README", "a file among the applications")
	m.file("opt/t/conf/server.xml", `<Host appBase="${apps}"/><Host appBase=apps/>`)
	m.run(10, 1, 1000, "t.service", "/opt/java/bin/java", "/", []string{"java", "-Dcatalina.home=/opt/t", "-Dcatalina.base=/opt/t"}, "0100007F:1F91")
	_, apps, _ = m.collect(t, nil)
	// The folder that is too full, the two settings, the version of Tomcat.
	if d := apps["t"]["deps"].(map[string]any); d["status"] != "ok" || d["invalid"] != 4 {
		t.Errorf("%v", d)
	}
}

func TestProgramsPastTheLimitAreSaid(t *testing.T) {
	m := newMachine()
	for i := range maxPrograms + 1 {
		m.file(fmt.Sprintf("tmp/x/%d", i), "\x7fELF")
		m.run(1000+i, 1, 1000, "", fmt.Sprintf("/tmp/x/%d", i), "/", []string{"x"})
	}
	m.run(9, 1, 1000, "a.service", "/usr/bin/ruby3.1", "/srv/a", []string{"ruby"}, "00000000:0BB8")
	f, _, err := m.collect(t, nil)
	if err == nil || f["complete"] != false {
		t.Errorf("%v %v", f["complete"], err)
	}
}

func TestReplacedProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		t.Skip(err)
	}
	m := newMachine()
	m.file("opt/shop/shop", string(program))
	m.run(10, 1, 1000, "shop.service", "/opt/shop/shop (deleted)", "/", []string{"shop"}, "00000000:0BB8")
	_, apps, err := m.collect(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	shop := apps["shop"]
	if shop["language"] != "go" || shop["version"] != nil || shop["deps"].(map[string]any)["status"] != "unreadable" {
		t.Errorf("%v", shop)
	}
}

func TestTheSameFolderIsReadOnce(t *testing.T) {
	m := newMachine()
	for i := range 3000 {
		m.file(fmt.Sprintf("srv/a/lib/%d-1.jar", i), "x")
	}
	m.run(10, 1, 1000, "a.service", "/opt/java/bin/java", "/srv/a", []string{"java", "-javaagent:/srv/a/lib/1-1.jar=x", "-cp", strings.Repeat("lib/*:", 8000), "dz.Main"}, "0100007F:1F90")
	start := time.Now()
	_, apps, _ := m.collect(t, nil)
	if d := apps["a"]["deps"].(map[string]any); d["status"] != "ok" || d["invalid"] != 3000 || time.Since(start) > 20*time.Second {
		t.Errorf("%v after %s", d, time.Since(start))
	}
}
