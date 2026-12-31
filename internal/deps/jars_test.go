package deps

import (
	"archive/zip"
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func jar(files map[string]string) []byte { return jarWith(zip.Store, files) }

func jarWith(method uint16, files map[string]string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, body := range files {
		w, _ := z.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		_, _ = w.Write([]byte(body))
	}
	_ = z.Close()
	return b.Bytes()
}

func pom(group, artifact, version string) map[string]string {
	return map[string]string{"META-INF/maven/" + group + "/" + artifact + "/pom.properties": "#Generated\r\ngroupId=" + group + "\r\nartifactId=" + artifact + "\r\nversion=" + version + "\r\n"}
}

func readJars(files fstest.MapFS, names ...string) Result {
	left := int64(JarBudget)
	return ReadJars(context.Background(), files, names, &left)
}

func TestJarsInsideAnApplication(t *testing.T) {
	log4j := string(jarWith(zip.Deflate, pom("org.apache.logging.log4j", "log4j-core", "2.14.1")))
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		app := jarWith(method, map[string]string{
			"BOOT-INF/lib/log4j-core-2.14.1.jar":                 log4j,
			"BOOT-INF/lib/spring-core-5.3.13.jar":                string(jar(map[string]string{"org/springframework/core/A.class": "x"})),
			"BOOT-INF/lib/spring-acme-1.0.jar":                   string(jar(map[string]string{"org/springframework/acme/A.class": "x"})),
			"BOOT-INF/lib/spring-web-5.3.13.jar":                 string(jar(map[string]string{"dz/acme/A.class": "x"})),
			"META-INF/maven/dz.acme/shop/pom.properties":         "groupId=dz.acme\nartifactId=shop\nversion=1.0\n",
			"BOOT-INF/classes/META-INF/maven/x/y/pom.properties": "groupId=x\nartifactId=y\nversion=1\n",
		})
		r := readJars(fstest.MapFS{"srv/shop.jar": {Data: app}}, "srv/shop.jar")
		if r.Status != StatusOK || r.Invalid != 0 || len(r.Packages) != 5 {
			t.Fatalf("%+v", r)
		}
		for _, want := range [][2]string{{"org.apache.logging.log4j:log4j-core", "2.14.1"}, {"org.springframework:spring-core", "5.3.13"}, {"*:spring-acme", "1.0"}, {"*:spring-web", "5.3.13"}, {"dz.acme:shop", "1.0"}} {
			if !has(r, want[0], want[1]) {
				t.Errorf("%s is missing", want[0])
			}
		}
	}
}

func TestJarNames(t *testing.T) {
	r := readJars(fstest.MapFS{
		"l/log4j-1.2-api-2.17.1.jar": {Data: jar(pom("org.apache.logging.log4j", "log4j-1.2-api", "2.17.1"))},
		"l/guava-31.1-jre.jar":       {Data: jar(map[string]string{"a": "b"})},
		"l/shaded-1.0.jar":           {Data: jar(pom("com.google.gson", "gson", "2.8.0"))},
		"l/acme.jar":                 {Data: jar(map[string]string{"a": "b"})},
		"l/broken-1.0.jar":           {Data: []byte("not an archive")},
	}, "l/log4j-1.2-api-2.17.1.jar", "l/guava-31.1-jre.jar", "l/shaded-1.0.jar", "l/acme.jar", "l/broken-1.0.jar")
	if r.Invalid != 2 || len(r.Packages) != 4 || !has(r, "*:guava", "31.1-jre") || !has(r, "*:shaded", "1.0") || !has(r, "com.google.gson:gson", "2.8.0") {
		t.Errorf("%+v", r)
	}
}

func TestLibrariesKnownByTheirCode(t *testing.T) {
	files, names := fstest.MapFS{}, []string{}
	for name, code := range map[string]string{"mysql-connector-java-8.0.27": "com/mysql/cj/A.class", "mysql-connector-j-8.0.33": "com/mysql/cj/A.class", "bcprov-jdk18on-1.77": "org/bouncycastle/A.class", "micrometer-core-1.8.0": "io/micrometer/A.class"} {
		files[name+".jar"] = &fstest.MapFile{Data: jar(map[string]string{code: "x"})}
		names = append(names, name+".jar")
	}
	r := readJars(files, names...)
	for _, want := range [][2]string{{"mysql:mysql-connector-java", "8.0.27"}, {"com.mysql:mysql-connector-j", "8.0.33"}, {"org.bouncycastle:bcprov-jdk18on", "1.77"}, {"io.micrometer:micrometer-core", "1.8.0"}} {
		if !has(r, want[0], want[1]) {
			t.Errorf("%s is missing", want[0])
		}
	}
}

func TestJarBudget(t *testing.T) {
	left := int64(100)
	r := ReadJars(context.Background(), fstest.MapFS{"a-1.jar": {Data: jar(pom("a", "a", "1"))}}, []string{"a-1.jar"}, &left)
	if r.Status != StatusTooLarge {
		t.Errorf("%+v", r)
	}
	if r := readJars(fstest.MapFS{}); r.Status != StatusMissing {
		t.Errorf("%+v", r)
	}
}

func TestClassPathOfAManifest(t *testing.T) {
	long := "Manifest-Version: 1.0\r\nClass-Path: lib/a-1.jar lib/very-long\r\n -name-2.jar\r\nMain-Class: x\r\n"
	left := int64(JarBudget)
	got := ClassPath(fstest.MapFS{"q/run.jar": {Data: jar(map[string]string{"META-INF/MANIFEST.MF": long})}}, "q/run.jar", &left)
	if !slices.Equal(got, []string{"lib/a-1.jar", "lib/very-long-name-2.jar"}) {
		t.Errorf("%q", got)
	}
}

func TestGems(t *testing.T) {
	lock := "GIT\n  remote: https://git.acme.dz/x\n  specs:\n    secret (0.1)\n\nPATH\n  remote: .\n  specs:\n    engine (1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n" +
		"    nokogiri (1.13.0-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.6.0)\n    puma (5.5.0)\n    yard (0.9.19)\n\nGEM\n  remote: https://gems.acme.dz/\n  specs:\n    hidden (2.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n    puma (5.5.0)\n"
	fsys := fstest.MapFS{"app/Gemfile.lock": {Data: []byte(lock)}, "g/gems/nokogiri-1.13.0-x86_64-linux/x": {}, "g/gems/puma-5.5.0/x": {}, "g/specifications/default/racc-1.6.0.gemspec": {}}
	r := ReadGems(fsys, "app", []string{"g/gems", "g/specifications/default"})
	if r.Private != 3 || len(r.Packages) != 4 || r.DevInstalled == nil || *r.DevInstalled || !has(r, "nokogiri", "1.13.0") {
		t.Fatalf("%+v", r)
	}
	for _, p := range r.Packages {
		if p.Dev != (p.Name == HashName("yard")) {
			t.Errorf("%+v", p)
		}
	}
	for _, p := range ReadGems(fsys, "app", nil).Packages { // the folders were not found: all count
		if p.Dev {
			t.Errorf("%+v", p)
		}
	}
	if s := ReadGems(fstest.MapFS{"app/Gemfile.lock": {Data: []byte(strings.Repeat("x\n", 9))}}, "app", nil).Status; s != StatusInvalid {
		t.Error(s)
	}
	if s := ReadGems(fsys, "none", nil).Status; s != StatusMissing {
		t.Error(s)
	}
}

func TestIndexOfAnArchiveIsBounded(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for range maxJarIndex/46 + 1 {
		_, _ = z.CreateHeader(&zip.FileHeader{Name: "a"})
	}
	_ = z.Close()
	left := int64(JarBudget)
	r := ReadJars(context.Background(), fstest.MapFS{"a-1.jar": {Data: b.Bytes()}}, []string{"a-1.jar"}, &left)
	if r.Invalid != 1 || len(r.Packages) != 0 || JarBudget-left > maxJarIndex+1<<20 {
		t.Errorf("%+v, read %d", r, JarBudget-left)
	}
}
