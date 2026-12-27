package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agent/internal/fix"
	"agent/internal/runner"
	"agent/internal/upload"
)

// terminal is a pretend screen and keyboard.
type terminal struct {
	io.Reader
	bytes.Buffer
}

func (t *terminal) Read(b []byte) (int, error) { return t.Reader.Read(b) }
func (t *terminal) Close() error               { return nil }

type fakeCommands map[string]int // exit code of each command; others are not there

func (f fakeCommands) Run(_ context.Context, id string, _ ...string) (runner.Result, error) {
	code, ok := f[id]
	if !ok {
		return runner.Result{}, runner.ErrNotFound
	}
	return runner.Result{ExitCode: code}, nil
}

type fixWorld struct {
	env     fixEnv
	dir     string
	url     string
	tty     *terminal
	reports []fixReport
	audits  int
	enrolls int
}

func (w *fixWorld) setting() string {
	b, _ := os.ReadFile(filepath.Join(w.dir, "root/proc/sys/kernel/kptr_restrict"))
	return strings.TrimSpace(string(b))
}

func (w *fixWorld) run(t *testing.T, want int) {
	t.Helper()
	var errb bytes.Buffer
	if code := fixCommand([]string{"--platform", w.url}, &errb, w.env); code != want {
		t.Fatalf("exit %d, want %d: %s\n%s", code, want, errb.String(), w.tty.String())
	}
}

func fixSetup(t *testing.T, enroll, answer string, commands fakeCommands) *fixWorld {
	t.Helper()
	w := &fixWorld{dir: t.TempDir(), tty: &terminal{Reader: strings.NewReader(answer)}}
	for _, d := range []string{"root/proc/sys/kernel", "root/etc/sysctl.d", "root/run", "home", "lib", "units"} {
		if err := os.MkdirAll(filepath.Join(w.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{"root/proc/sys/kernel/kptr_restrict": "0\n", "home/agent": "bin"} {
		if err := os.WriteFile(filepath.Join(w.dir, name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/enroll":
			w.enrolls++
			_, _ = rw.Write([]byte(enroll))
		case "/api/agent/fixes":
			var rep fixReport
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				t.Error(err)
			}
			w.reports = append(w.reports, rep)
			_, _ = rw.Write([]byte(`{"ok":true}`))
		case "/api/agent/audits":
			w.audits++
			_, _ = rw.Write([]byte(`{"run":9}`))
		}
	}))
	t.Cleanup(srv.Close)
	w.url = srv.URL
	commands["failed-units"] = 0
	w.env = fixEnv{
		Self: filepath.Join(w.dir, "home/agent"), Parent: filepath.Join(w.dir, "home"), Resume: filepath.Join(w.dir, "lib/resume"), Units: filepath.Join(w.dir, "units"),
		Host: &fix.Host{Root: filepath.Join(w.dir, "root"), Run: commands, Now: time.Now, Sleep: func(time.Duration) {}, Free: func(string) (uint64, bool) { return 9 << 30, true },
			Dial: func(context.Context, string) (net.Conn, error) { return nil, errors.New("closed") }},
		Audit: func(args []string, _, _ io.Writer) int {
			return map[bool]int{true: 0, false: 1}[os.WriteFile(args[1], []byte(`{"x":1}`), 0o600) == nil]
		},
		Client: func(p string) (*upload.Client, error) {
			c, err := upload.New(p)
			if c != nil {
				c.HTTP = srv.Client()
			}
			return c, err
		},
		Getenv:   func(k string) string { return map[string]string{"FIX_CODE": goodCode}[k] },
		IsRoot:   func() bool { return true },
		Terminal: func() (io.ReadWriteCloser, error) { return w.tty, nil },
		LockPath: filepath.Join(w.dir, "lock"), Now: time.Now, Sleep: func(time.Duration) {}, Name: "web-1",
	}
	return w
}

const enrollFix = `{"key_id":"srv-1-aa","server":"web-1","client":"ACME","mode":"fix","reference":"REP-2026-014","lang":"fr","fixes":["kernel.memory","system.reboot"]}`

func TestFixChangesOnlyAfterTheYes(t *testing.T) {
	for _, answer := range []string{"\n", "", "o\n", "non\n", "oui merci\n"} {
		w := fixSetup(t, enrollFix, answer, fakeCommands{})
		w.run(t, 0)
		if w.setting() != "0" || len(w.reports) != 1 || w.reports[0].State != "cancelled" || w.audits != 0 {
			t.Fatalf("%q: %s %+v", answer, w.setting(), w.reports)
		}
		if left, _ := os.ReadDir(w.env.Parent); len(left) != 0 {
			t.Fatalf("%q left %v", answer, left)
		}
	}
}

func TestFixWithoutATerminalSpendsNothing(t *testing.T) {
	w := fixSetup(t, enrollFix, "oui\n", fakeCommands{})
	w.env.Terminal = func() (io.ReadWriteCloser, error) { return nil, errors.New("no tty") }
	w.run(t, 2)
	w.env.Terminal, w.env.IsRoot = func() (io.ReadWriteCloser, error) { return w.tty, nil }, func() bool { return false }
	w.run(t, 2)
	if w.enrolls != 0 || w.setting() != "0" {
		t.Fatal("the code must not be spent")
	}
}

func TestFixThenAuditThenUndo(t *testing.T) {
	w := fixSetup(t, enrollFix, "OUI\n", fakeCommands{})
	w.run(t, 0)
	if w.setting() != "1" || w.audits != 1 || len(w.reports) != 1 {
		t.Fatalf("%s %d %+v\n%s", w.setting(), w.audits, w.reports, w.tty.String())
	}
	r := w.reports[0]
	if r.State != "finished" || r.Reference != "REP-2026-014" || r.Folder != "hostaudit-REP-2026-014" || len(r.Fixes) != 2 || r.Fixes[0].State != fix.Done || r.Fixes[1].State != fix.Already {
		t.Fatalf("%+v", r)
	}
	folder := filepath.Join(w.env.Parent, r.Folder)
	w.env.Self = filepath.Join(folder, keptName)
	if _, err := os.Stat(w.env.Self); err != nil {
		t.Fatal("the program that undoes must be kept with the copies")
	}
	var errb bytes.Buffer
	w.tty.Reader = strings.NewReader("\n")
	if code := undoCommand(nil, &errb, w.env); code != 0 || w.setting() != "1" {
		t.Fatal("the way back also waits for a yes")
	}
	w.tty.Reader = strings.NewReader("oui\n")
	if code := undoCommand(nil, &errb, w.env); code != 0 || w.setting() != "0" {
		t.Fatalf("exit %d %s", code, errb.String())
	}
}

func TestFixRefusesAnythingThatIsNotAListOfNames(t *testing.T) {
	for _, enroll := range []string{
		`{"key_id":"a","server":"s","client":"c"}`,
		`{"key_id":"a","mode":"permanent","reference":"REP-2026-014","fixes":["kernel.memory"]}`,
		`{"key_id":"a","mode":"fix","reference":"../../etc","fixes":["kernel.memory"]}`,
		`{"key_id":"a","mode":"fix","reference":"REP-2026-014","fixes":[]}`,
		`{"key_id":"a","mode":"fix","reference":"REP-2026-014","fixes":["kernel.memory","x; reboot"]}`,
	} {
		w := fixSetup(t, enroll, "oui\n", fakeCommands{})
		w.run(t, 5)
		if w.setting() != "0" {
			t.Fatalf("changed with %s", enroll)
		}
	}
}

func TestAnAuditNeverCorrects(t *testing.T) {
	w := fixSetup(t, enrollFix, "oui\n", fakeCommands{})
	var out, errb bytes.Buffer
	code := remote([]string{"--platform", w.url, "--code", goodCode}, &out, &errb, remoteEnv{Client: w.env.Client, Getenv: w.env.Getenv, TempDir: w.dir})
	if code != 5 || w.setting() != "0" {
		t.Fatalf("exit %d", code)
	}
}

func TestTheAuditFollowsTheRestartOnce(t *testing.T) {
	w := fixSetup(t, enrollFix, "oui\n", fakeCommands{"reboot": 0, "daemon-reload": 0, "resume-on": 0, "resume-off": 0})
	if err := os.WriteFile(filepath.Join(w.dir, "root/run/reboot-required"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.run(t, 0)
	if w.audits != 0 || len(w.reports) != 1 || w.reports[0].State != "rebooting" || w.reports[0].Fixes[1].State != fix.Pending {
		t.Fatalf("%+v\n%s", w.reports, w.tty.String())
	}
	info, err := os.Stat(filepath.Join(w.env.Resume, "state.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("the key must be private")
	}
	var errb bytes.Buffer
	audit := w.env.Audit
	w.env.Audit = func(args []string, out, log io.Writer) int {
		// systemd forgets the time limit of a unit whose file is gone.
		if _, err := os.Stat(filepath.Join(w.env.Units, fix.ResumeUnit)); err != nil {
			t.Error("the unit must stay until the end of the audit")
		}
		if _, err := os.Stat(w.env.Resume); !os.IsNotExist(err) {
			t.Error("the key must be gone before the audit")
		}
		return audit(args, out, log)
	}
	if code := resumeCommand(&errb, w.env); code != 0 {
		t.Fatalf("exit %d %s", code, errb.String())
	}
	if w.audits != 1 || len(w.reports) != 2 || w.reports[1].State != "finished" || w.reports[1].Fixes[1].State != fix.Done || w.reports[1].Fixes[0].State != fix.Done {
		t.Fatalf("%+v", w.reports)
	}
	if units, _ := os.ReadDir(w.env.Units); len(units) != 0 {
		t.Fatal("the unit must be gone")
	}
	if _, err := os.Stat(w.env.Resume); !os.IsNotExist(err) {
		t.Fatal("the key must be gone")
	}
	if code := resumeCommand(&errb, w.env); code != 2 || w.audits != 1 {
		t.Fatal("it runs once")
	}
}

func TestARestartThatCannotBePlannedLeavesNothing(t *testing.T) {
	w := fixSetup(t, enrollFix, "oui\n", fakeCommands{"daemon-reload": 0, "resume-on": 0, "resume-off": 0, "reboot": 1})
	if err := os.WriteFile(filepath.Join(w.dir, "root/run/reboot-required"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.run(t, 0)
	last := w.reports[len(w.reports)-1]
	if last.State != "finished" || last.Fixes[1].Reason != "reboot_refused" || w.audits != 1 {
		t.Fatalf("%+v", w.reports)
	}
	if _, err := os.Stat(w.env.Resume); !os.IsNotExist(err) {
		t.Fatal("the key must be gone")
	}
}

func TestARestartThatCameTooLateRunsNoAudit(t *testing.T) {
	w := fixSetup(t, enrollFix, "oui\n", fakeCommands{"reboot": 0, "daemon-reload": 0, "resume-on": 0, "resume-off": 0})
	if err := os.WriteFile(filepath.Join(w.dir, "root/run/reboot-required"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.run(t, 0)
	w.env.Now = func() time.Time { return time.Now().Add(7 * time.Hour) }
	if code := resumeCommand(io.Discard, w.env); code != 1 || w.audits != 0 {
		t.Fatal(code, w.audits)
	}
	if _, err := os.Stat(w.env.Resume); !os.IsNotExist(err) {
		t.Fatal("the key must be gone")
	}
}

func TestNothingIsCorrectedWhenTheProgramCannotBeKept(t *testing.T) {
	w := fixSetup(t, enrollFix, "oui\n", fakeCommands{})
	w.env.Self = filepath.Join(w.dir, "absent")
	w.run(t, 0)
	if w.setting() != "0" || len(w.reports) != 1 || w.reports[0].State != "cancelled" {
		t.Fatalf("%s %+v", w.setting(), w.reports)
	}
}
