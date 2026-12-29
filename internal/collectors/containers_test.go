package collectors

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/runner"
)

var (
	idWeb = strings.Repeat("a", 64)
	idDB  = strings.Repeat("b", 64)
	imgA  = "sha256:" + strings.Repeat("1", 64)
	imgB  = "sha256:" + strings.Repeat("2", 64)
)

func inspectLine(id, name, ref, img, user, status string, pid int, memory int64, more string) string {
	return fmt.Sprintf(`["%s","/%s","%s","%s","%s","%s","%s",%d,2,"unless-stopped",%d,%s]`, id, name, ref, img, user, status,
		time.Now().Add(-50*time.Hour).UTC().Format(time.RFC3339Nano), pid, memory, more)
}

func dockerDeps(lines ...string) collect.Deps {
	return collect.Deps{
		FS: fstest.MapFS{"usr/bin/dockerd": {}, "etc/group": {Data: []byte("root:x:0:\ndocker:x:998:root,deploy,ali\n")}, "etc/passwd": {Data: []byte("root:x:0:0::/root:/bin/sh\ndeploy:x:1000:1000::/h:/bin/sh\nci:x:1001:998::/h:/bin/sh\n")},
			"proc/42/status": {Data: []byte("Name:\tpostgres\nUid:\t999\t999\t999\t999\n")}, "proc/43/status": {Data: []byte("Uid:\t0\t0\t0\t0\n")}},
		Run: runner.NewFake(map[string]runner.Result{
			"docker-info":                          {Stdout: []byte(`["29.1.0-ce",["name=seccomp,profile=builtin"]]`)},
			"docker-ids":                           {Stdout: []byte(idWeb + "\n" + idDB + "\n")},
			"docker-unhealthy":                     {Stdout: []byte(idDB + "\n")},
			"docker-inspect " + idWeb + " " + idDB: {Stdout: []byte(strings.Join(lines, "\n") + "\n")},
			"docker-images " + imgB + " " + imgA:   {Stdout: []byte(`["` + imgA + `","1970-01-01T00:00:01Z"]` + "\n" + `["` + imgB + `","` + time.Now().Add(-240*time.Hour).UTC().Format(time.RFC3339) + `"]` + "\n")},
		}),
	}
}

func TestContainersOfDocker(t *testing.T) {
	d := dockerDeps(
		inspectLine(idWeb, "web", "registry.example.test:5000/team/traefik:v3.1", imgA, "", "running", 43, 0, `true,"host","host",{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"},{"HostIp":"::","HostPort":"80"}],"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}],"443/tcp":null},"shop","web","1","1"`),
		inspectLine(idDB, "db", "postgres", imgB, "", "running", 42, 256<<20, `false,"shop_default","",{},"shop","db","",""`))
	f, err := Containers{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if f["engine_version"] != "29.1.0" || f["total"] != 2 || f["docker_group_accounts"] != 3 || f["root_isolated"] != false {
		t.Fatalf("%+v", f)
	}
	list := f["list"].([]any)
	db, web := list[0].(map[string]any), list[1].(map[string]any)
	wantDB := map[string]any{"name": "db", "running": true, "restarting": false, "restarts": int64(2), "privileged": false, "docker_socket": false, "host_network": false, "host_processes": false,
		"runs_as_root": false, "restart_policy": "unless-stopped", "ports": []any{}, "project": "shop", "service": "db", "image": "postgres", "tag": "latest", "memory_mb": int64(256), "started_days": 2, "unhealthy": true, "image_age_days": 10}
	if !reflect.DeepEqual(db, wantDB) {
		t.Errorf("db\n got %+v\nwant %+v", db, wantDB)
	}
	ports := []any{map[string]any{"port": 80, "inside": 80, "proto": "tcp", "scope": "public"}, map[string]any{"port": 8080, "inside": 8080, "proto": "tcp", "scope": "local"}}
	for k, v := range map[string]any{"image": "traefik", "tag": "v3.1", "insecure_api": true, "privileged": true, "docker_socket": true, "host_network": true, "runs_as_root": true, "memory_mb": int64(0), "ports": ports, "unhealthy": false} {
		if !reflect.DeepEqual(web[k], v) {
			t.Errorf("web %s: got %v, want %v", k, web[k], v)
		}
	}
	if _, found := web["image_age_days"]; found {
		t.Error("the date of a reproducible image is not its age")
	}
	if strings.Contains(fmt.Sprint(f), "registry.example.test") {
		t.Error("the address of the registry was kept")
	}
}

func TestContainersSayWhatWasNotRead(t *testing.T) {
	d := dockerDeps("not json", inspectLine(idDB, "db", "postgres:17", imgB, "999", "running", 0, 0, `false,"x","",{},"","","",""`))
	f, err := Containers{}.Collect(context.Background(), d)
	var partial *collect.PartialError
	if !errors.As(err, &partial) || len(f["list"].([]any)) != 1 || f["total"] != 2 {
		t.Fatalf("%v %+v", err, f)
	}
	d.Run = runner.NewFake(nil)
	if f, err = (Containers{}).Collect(context.Background(), d); !errors.As(err, &partial) || f["list"] != nil || f["total"] != nil {
		t.Fatalf("Docker did not answer: %v %+v", err, f)
	}
}

func TestContainersWithoutDocker(t *testing.T) {
	for engine, fsys := range map[string]fstest.MapFS{"none": {}, "podman": {"usr/bin/podman": {}}} {
		f, err := Containers{}.Collect(context.Background(), collect.Deps{FS: fsys, Run: runner.NewFake(nil)})
		if err != nil || f["engine"] != engine {
			t.Errorf("%s: %v %+v", engine, err, f)
		}
	}
}

func TestTheNameOfAContainerIsNotTrusted(t *testing.T) {
	for _, s := range []string{"a b", "<b>", strings.Repeat("x", 200), "ali@example.test"} {
		if got := label(s); got != privacy.Hidden {
			t.Errorf("%q: %q", s, got)
		}
	}
	for ref, want := range map[string][2]string{"nginx": {"nginx", "latest"}, "a/b:1.2": {"b", "1.2"}, "a/b@" + imgA: {"b", ""}, imgA: {"", ""}, "h:5000/x": {"x", "latest"}} {
		if n, tag := imageName(ref); n != want[0] || tag != want[1] {
			t.Errorf("%s: %q %q", ref, n, tag)
		}
	}
	for user, want := range map[string]bool{"": true, "0": true, "00:5": true, "root:root": true, "app": false, "1000": false} {
		if rootUser(user) != want {
			t.Errorf("%q", user)
		}
	}
}

func TestProxiesOfTheServer(t *testing.T) {
	caddy := "# x\n{\n\temail a@example.test\n\tadmin 0.0.0.0:2019\n\tservers {\n\t\tadmin off\n\t}\n}\n(common) {\n\theader x y.example.test\n}\nimport sites/*\nshop.example.test, https://www.example.test:8443 {\n\troot * /srv/other.example.test\n\thandle /a {\n\t\trespond ok\n\t}\n}\n*.dev.example.test,\nhttp://api.example.test {\n\treverse_proxy 127.0.0.1:9000\n}\n"
	got := proxies(fstest.MapFS{"etc/caddy/Caddyfile": {Data: []byte(caddy)}, "etc/traefik/traefik.yml": {Data: []byte("log:\n  insecure: true\napi:\n  dashboard: true\n  insecure: true # x\n")}})
	want := []any{map[string]any{"name": "traefik", "insecure_api": true},
		map[string]any{"name": "caddy", "admin": "public", "sites": []any{"shop.example.test", "www.example.test", "*.dev.example.test", "api.example.test"}, "sites_partial": true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("\n got %+v\nwant %+v", got, want)
	}
	if traefikYAML("log:\n  insecure: true\napi:\n  dashboard: true\n") || !traefikYAML("api: {dashboard: true, insecure: true}") || traefikTOML("[api]\ninsecure = false\n[x]\ninsecure = true") || !traefikTOML("[api]\n  insecure = true") {
		t.Error("traefik")
	}
	if admin, sites, _ := caddyfile("one.example.test\nreverse_proxy two.example.test\n"); admin != "local" || !reflect.DeepEqual(sites, []string{"one.example.test"}) {
		t.Errorf("%s %v", admin, sites)
	}
	for s, want := range map[string]string{"off": "off", "unix//run/caddy.sock": "local", "localhost:2019": "local", "127.0.0.1:2019": "local", ":2019": "public", "[::]:2019": "public", "{$ADMIN}": "unknown", "host.example.test:1": "unknown"} {
		if got := caddyAdmin(s); got != want {
			t.Errorf("%s: %s", s, got)
		}
	}
}
