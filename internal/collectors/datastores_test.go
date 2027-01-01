package collectors

import (
	"context"
	"encoding/json"
	"io/fs"
	"math"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/report"
	"agent/internal/runner"
)

func (m *machine) stores(t *testing.T, fake probe.Fake) (map[string]any, map[string]map[string]any) {
	t.Helper()
	m.file("proc/net/tcp", "head\n"+strings.Join(m.tcp, "\n"))
	f, err := Datastores{}.Collect(context.Background(), collect.Deps{FS: m.fs, Run: runner.NewFake(nil), Probe: fake})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, s := range f["list"].([]any) {
		out[s.(map[string]any)["name"].(string)] = s.(map[string]any)
	}
	doc := report.Document{Sections: map[string]report.Section{"datastores": {Facts: f}}}
	if bad := privacy.Check(doc); len(bad) > 0 {
		t.Errorf("must not leave the server: %v", bad)
	}
	return f, out
}

var outside = []netip.Addr{netip.MustParseAddr("203.0.113.5")}

const anyAddr = "00000000:"

// postgres adds a server of Debian with this pg_hba.conf.
func (m *machine) postgres(conf, hba string, at ...string) {
	m.file("etc/passwd", "root:x:0:0::/root:/bin/sh\npostgres:x:100:100::/h:/bin/sh\n")
	m.file("var/lib/postgresql/17/main/PG_VERSION", "17\n")
	m.file("etc/postgresql/17/main/postgresql.conf", "data_directory = '/var/lib/postgresql/17/main'\nhba_file = '/etc/postgresql/17/main/pg_hba.conf'\n"+conf)
	m.file("etc/postgresql/17/main/pg_hba.conf", hba)
	exe, cwd := "/usr/lib/postgresql/17/bin/postgres", "/var/lib/postgresql/17/main"
	m.run(10, 1, 100, "postgresql@17-main.service", exe, cwd, []string{exe, "-D", cwd, "-c", "config_file=/etc/postgresql/17/main/postgresql.conf"}, at...)
	m.run(11, 10, 100, "postgresql@17-main.service", exe, cwd, []string{"postgres: 17/main: checkpointer "}, at...)
}

func TestPostgresAccess(t *testing.T) {
	const debian = "local all postgres peer\nlocal all all peer\nhost all all 127.0.0.1/32 scram-sha-256\nhost all all ::1/128 scram-sha-256\n"
	for name, c := range map[string]struct {
		hba, conf, at           string
		open, local, anyAddress any
	}{
		"debian":                     {debian, "", "0100007F:1538", false, false, false},
		"everyone with a password":   {debian + "host all all 0.0.0.0/0 scram-sha-256\n", "", anyAddr + "1538", false, false, true},
		"the same, behind localhost": {debian + "host all all all scram-sha-256\n", "", "0100007F:1538", false, false, false},
		"free from outside":          {"host all all 198.51.100.0/24 trust\n", "", anyAddr + "1538", true, false, false},
		"free, written with a mask":  {"host all all 0.0.0.0 0.0.0.0 trust\n", "", anyAddr + "1538", true, true, true},
		"free but not listening":     {"host all all all trust\n", "", "0100007F:1538", false, true, false},
		"free on the socket":         {"local all all trust\n", "", "0100007F:1538", false, true, false},
		"a socket for its group":     {"local all all trust\n", "unix_socket_permissions = 0770\n", "0100007F:1538", false, false, false},
		"hidden by a line above":     {"host all all 0.0.0.0/0 reject\nhost all all 10.0.0.0/8 trust\n", "", anyAddr + "1538", false, false, false},
		"not hidden for copies":      {"host all all 0.0.0.0/0 reject\nhost replication all 10.0.0.0/8 trust\n", "", anyAddr + "1538", true, false, false},
		"not hidden by one account":  {"host all bob 0.0.0.0/0 reject\nhost all all 10.0.0.0/8 trust\n", "", anyAddr + "1538", true, false, false},
		"a certificate is asked":     {"hostssl all all all trust clientcert=verify-full\n", "", anyAddr + "1538", false, false, false},
		"for the containers":         {"host all all 172.17.0.0/16 trust\n", "", anyAddr + "1538", false, true, false},
		"a name between quotes":      {"host \"all\" \"all\" 0.0.0.0/0 reject\nhost all all 10.0.0.0/8 trust # x\n", "", anyAddr + "1538", true, false, false},
		"include not found":          {"include missing.conf\n", "", anyAddr + "1538", nil, nil, nil},
		"the address of a name":      {"host all all .example.test trust\n", "", anyAddr + "1538", true, nil, false},
		"its own networks":           {"host all all samenet trust\n", "", anyAddr + "1538", true, true, false},
		"rights not in octal":        {"local all all trust\n", "unix_socket_permissions = 770\n", "0100007F:1538", false, true, false},
		"rights written for Go":      {"local all all trust\n", "unix_socket_permissions = 0o770\n", "0100007F:1538", false, nil, false},
		"rights not understood":      {"local all all trust\n", "unix_socket_permissions = all\n", "0100007F:1538", false, nil, false},
		"a line not understood":      {"local all all peer\nhost all all trust\n", "", anyAddr + "1538", nil, nil, nil},
		"on two lines":               {"host all all \\\n0.0.0.0/0 trust\n", "", anyAddr + "1538", true, true, true},
		"IPv6":                       {"host all all ::/0 reject\nhost all all 2001:db8::/32 trust\n", "", anyAddr + "1538", false, false, false},
		"includes itself":            {"include pg_hba.conf\nhost all all all trust\n", "", anyAddr + "1538", nil, nil, nil},
		"too many lines":             {strings.Repeat("local a b peer\n", maxPgRules+1), "", anyAddr + "1538", nil, nil, nil},
	} {
		m := newMachine()
		m.postgres(c.conf, c.hba, c.at)
		_, list := m.stores(t, probe.Fake{Outside: outside, Inner: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}})
		s := list["postgresql@17-main"]
		if len(list) != 1 || s["open"] != c.open || s["open_local"] != c.local || s["any_address"] != c.anyAddress {
			t.Errorf("%s: open %v local %v any %v, want %v %v %v", name, s["open"], s["open_local"], s["any_address"], c.open, c.local, c.anyAddress)
		}
		if s["version"] != "17" || s["version_from"] != "other" || s["root"] != false || s["account"] != "postgres" || s["shared_buffers_mb"] != 128 {
			t.Errorf("%s: %v", name, s)
		}
	}
}

func TestPostgresSettingsAndTheirFiles(t *testing.T) {
	m := newMachine()
	m.file("var/lib/dpkg/status", "Package: postgresql-17\nStatus: install ok installed\nVersion: 17.7-0+deb13u1\nMaintainer: Debian PostgreSQL Maintainers <x@lists.alioth.debian.org>\n\n")
	m.file("etc/postgresql/17/main/conf.d/10.conf", "shared_buffers = 1GB # more\nssl_passphrase_command = 'echo hunter2'\n")
	m.file("etc/postgresql/17/main/more.conf", "host all all 10.0.0.0/8 trust\n")
	m.file("var/lib/postgresql/17/main/postgresql.auto.conf", "shared_buffers = '262144'\n")
	m.postgres("shared_buffers = 128MB\ninclude_dir 'conf.d'\n", "include more.conf\nhost all all 0.0.0.0/0 ldap ldapbindpasswd=hunter2\n", anyAddr+"1538")
	f, list := m.stores(t, probe.Fake{Outside: outside})
	s := list["postgresql@17-main"]
	if s["shared_buffers_mb"] != 2048 || s["open"] != true || s["version_from"] != "system" {
		t.Fatalf("%v", s)
	}
	if b, _ := json.Marshal(f); strings.Contains(string(b), "hunter2") {
		t.Fatal("a password left the server")
	}
}

func TestStoresThatAreAsked(t *testing.T) {
	m := newMachine()
	m.run(20, 1, 1000, "redis-server.service", "/usr/bin/redis-check-rdb", "/", []string{"redis-server *:6379"}, anyAddr+"18EB", anyAddr+"3FFB") // with the port of its cluster
	m.run(21, 20, 1000, "redis-server.service", "/usr/bin/redis-check-rdb", "/", []string{"redis-rdb-bgsave *:6379"})
	m.run(22, 1, 0, "", "/opt/redis/redis-server", "/", []string{"redis-sentinel *:26379 [sentinel]"}, anyAddr+"670B")
	m.run(23, 1, 0, "mongod.service", "/opt/mongo/mongod", "/", []string{"mongod"}, "0100007F:6989")
	m.run(24, 1, 1000, "memcached.service", "/usr/bin/memcached", "/", []string{"memcached"}, anyAddr+"2BCB")
	m.run(25, 1, 999, "docker-"+strings.Repeat("a", 64)+".scope", "/usr/local/bin/redis-server", "/data", []string{"redis-server *:6379"})
	m.run(26, 1, 1000, "valkey.service", "/usr/bin/valkey-server", "/", []string{"valkey-server 172.17.0.1:6380"}, "010011AC:18EC")
	f, list := m.stores(t, probe.Fake{Outside: outside, Inner: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}, Stores: map[string]probe.Store{
		"127.0.0.1:6379": {Access: probe.Open, Version: "8.0.2", MaxMemory: 0}, "203.0.113.5:6379": {Access: probe.Closed, MaxMemory: -1}, // protected mode
		"127.0.0.1:27017": {Access: probe.Open, Version: "6.0.1", MaxMemory: -1},
		"127.0.0.1:11211": {Access: probe.Open, Version: "1.6.38", MaxMemory: -1}, "203.0.113.5:11211": {Access: probe.Open, MaxMemory: -1},
		"172.17.0.1:6380": {Access: probe.Open, MaxMemory: 1000},
	}})
	if f["in_containers"] != 1 || f["complete"] != true || len(list) != 4 {
		t.Fatalf("%v", f)
	}
	for name, want := range map[string]map[string]any{
		"redis-server": {"engine": "redis", "open": false, "outside": true, "max_memory_mb": 0, "version": "8.0.2", "root": false},
		"mongod":       {"engine": "mongodb", "open": false, "open_local": true, "outside": false, "version": "6.0.1", "version_from": "other", "root": true},
		"memcached":    {"engine": "memcached", "open": true, "outside": true},
		"valkey":       {"engine": "valkey", "open": false, "outside": false, "max_memory_mb": 1},
	} {
		for k, v := range want {
			if list[name][k] != v {
				t.Errorf("%s %s: %v, want %v", name, k, list[name][k], v)
			}
		}
	}
}

// A program with its own network has ports this one does not see.
func TestStoreInAnotherNetworkIsNotKnown(t *testing.T) {
	m := newMachine()
	m.postgres("", "host all all all trust\n", anyAddr+"1538")
	m.run(20, 1, 100, "redis.service", "/usr/bin/redis-server", "/", []string{"redis-server *:6379"}, anyAddr+"18EB")
	m.run(21, 1, 100, "memcached.service", "/usr/bin/memcached", "/", []string{"memcached"}, anyAddr+"2BCB")
	for _, pid := range []string{"10", "11", "20"} {
		m.fs["proc/"+pid+"/ns/net"] = &fstest.MapFile{Mode: fs.ModeSymlink | 0o777, Data: []byte("net:[2]")}
	}
	delete(m.fs, "proc/21/ns/net") // not readable
	_, list := m.stores(t, probe.Fake{Outside: outside})
	for _, n := range []string{"redis", "postgresql@17-main", "memcached"} {
		if s := list[n]; len(list) != 3 || s["open"] != nil || s["open_udp"] != nil || s["outside"] != nil || s["any_address"] != nil || s["open_local"] != nil {
			t.Errorf("%s: %v", n, s)
		}
	}
}

func TestProgramsOfAccountsDoNotHideTheReal(t *testing.T) {
	m := newMachine()
	for pid := 100; pid < 100+maxStores; pid++ {
		m.run(pid, 1, 1001, "", "/home/x/redis-server", "/", []string{"redis-server"}, anyAddr+"18EB")
	}
	m.run(900, 1, 110, "redis.service", "/usr/bin/redis-server", "/", []string{"redis-server"}, anyAddr+"18EC")
	m.file("proc/net/tcp", "head\n"+strings.Join(m.tcp, "\n"))
	f, _ := Datastores{}.Collect(context.Background(), collect.Deps{FS: m.fs, Run: runner.NewFake(nil), Probe: probe.Fake{Outside: outside}})
	if list := f["list"].([]any); f["complete"] != false || list[0].(map[string]any)["name"] != "redis" {
		t.Fatalf("%v", f)
	}
}

func TestHugeMemoryLimit(t *testing.T) {
	m := newMachine()
	m.run(20, 1, 110, "redis.service", "/usr/bin/redis-server", "/", []string{"redis-server"}, "0100007F:18EB")
	_, list := m.stores(t, probe.Fake{Stores: map[string]probe.Store{"127.0.0.1:6379": {Access: probe.Open, MaxMemory: math.MaxInt64}}})
	if n, _ := list["redis"]["max_memory_mb"].(int); n <= 0 {
		t.Errorf("%v", list["redis"])
	}
}

func TestStoreThatDoesNotAnswerIsNotKnown(t *testing.T) {
	m := newMachine()
	m.run(20, 1, 1000, "redis.service", "/usr/bin/redis-server", "/", []string{"redis-server *:6379"}, anyAddr+"18EB")
	m.run(23, 1, 1000, "mongod.service", "/usr/bin/mongod", "/", []string{"mongod"}, anyAddr+"6989")
	_, list := m.stores(t, probe.Fake{Outside: outside})
	for _, n := range []string{"redis", "mongod"} {
		if v, said := list[n]["open"]; v != nil || !said {
			t.Errorf("%s: %v", n, list[n])
		}
	}
	if _, said := list["redis"]["max_memory_mb"]; said {
		t.Error("a limit was made up")
	}
}

func FuzzHba(f *testing.F) {
	f.Add("host all all 0.0.0.0 0.0.0.0 trust\n\"a,\" , b\n")
	f.Fuzz(func(_ *testing.T, l string) {
		if x := hbaFields(l); len(x) > 0 {
			if r, ok := hbaLine(x); ok {
				judge([]hbaRule{r, r}, true, true, nil)
			}
		}
	})
}
