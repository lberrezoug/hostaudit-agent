package collectors

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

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
	names := []string{"dz:app", "x:x", "y:y", "sys:sys"}
	for i, c := range []struct {
		args    string
		want    []string
		invalid int
	}{
		{"java -cp app.jar:lib/*:/usr/share/java/sys-1.jar dz.Main", []string{"dz:app 1", "x:x 1", "y:y 1"}, 0},
		{"java -Xmx1g --class-path=/srv/a/lib/x-1.jar dz.Main -jar no.jar", []string{"x:x 1"}, 0},
		{"java -cp ignored.jar -jar app.jar --cp other.jar", []string{"dz:app 1"}, 0},
		{"java -p lib --add-modules ALL -cp app.jar @more dz.Main", []string{"dz:app 1"}, 1},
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
