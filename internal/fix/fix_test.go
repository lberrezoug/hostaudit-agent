package fix

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agent/internal/runner"
)

// server is a pretend server: files below a private root, commands answered
// by functions that keep a state.
type server struct {
	t     *testing.T
	root  string
	calls []string
	on    map[string]func(args []string) (string, int)
	*Host
}

func (s *server) run(_ context.Context, id string, args ...string) (runner.Result, error) {
	known := false
	for _, c := range Commands() {
		if c.ID != id {
			continue
		}
		known = true
		for _, a := range args {
			if c.ExtraPattern == nil || !c.ExtraPattern.MatchString(a) || strings.HasPrefix(a, "-") {
				s.t.Errorf("%s: argument %q would be refused", id, a)
			}
		}
	}
	if !known {
		s.t.Errorf("command %q is not in the closed list", id)
	}
	s.calls = append(s.calls, strings.Join(append([]string{id}, args...), " "))
	f, ok := s.on[id]
	if !ok {
		return runner.Result{}, runner.ErrNotFound
	}
	out, code := f(args)
	return runner.Result{Stdout: []byte(out), ExitCode: code}, nil
}

type runFunc func(context.Context, string, ...string) (runner.Result, error)

func (f runFunc) Run(ctx context.Context, id string, args ...string) (runner.Result, error) {
	return f(ctx, id, args...)
}

func says(out string, code int) func([]string) (string, int) {
	return func([]string) (string, int) { return out, code }
}

func newServer(t *testing.T, files map[string]string) *server {
	t.Helper()
	s := &server{t: t, root: t.TempDir(), on: map[string]func([]string) (string, int){"failed-units": says("", 0)}}
	for name, text := range files {
		s.put(name, text)
	}
	s.Host = &Host{Root: s.root, Run: runFunc(s.run), Now: time.Now, Sleep: func(time.Duration) {}, Free: func(string) (uint64, bool) { return 50 << 30, true },
		Dial: func(context.Context, string) (net.Conn, error) { return nil, errors.New("closed") }}
	return s
}

func (s *server) put(name, text string) {
	p := filepath.Join(s.root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *server) file(name string) string {
	b, err := os.ReadFile(filepath.Join(s.root, name))
	if err != nil {
		return "absent"
	}
	return string(b)
}

func (s *server) journal() *Journal {
	j, err := NewJournal(s.t.TempDir(), "REP-2026-014", "test", "fr", time.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return j
}

// correct runs one correction and returns its result and the journal.
func (s *server) correct(ids ...string) (map[string]Result, *Journal) {
	s.t.Helper()
	j := s.journal()
	items, unknown := Select(context.Background(), s.Host, ids)
	if len(unknown) > 0 {
		s.t.Fatalf("unknown: %v", unknown)
	}
	out := map[string]Result{}
	for _, r := range Run(context.Background(), s.Host, j, items, func() bool { return false }, &bytes.Buffer{}, TextsFor("fr")) {
		out[r.ID] = r
	}
	return out, j
}

func (s *server) undo(j *Journal, ids ...string) int {
	again, err := OpenJournal(j.Dir()) // as the undo command does
	if err != nil {
		s.t.Fatal(err)
	}
	return Undo(context.Background(), s.Host, again, ids, &bytes.Buffer{}, TextsFor("fr"))
}

func (s *server) want(got Result, state State, reason string) {
	s.t.Helper()
	if got.State != state || got.Reason != reason {
		s.t.Fatalf("got %+v, want %s %q\ncalls: %v", got, state, reason, s.calls)
	}
}

const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEE admin\n"

func fingerprint() string {
	raw, err := base64.StdEncoding.DecodeString(strings.Fields(key)[1])
	if err != nil {
		panic(err)
	}
	s := sha256.Sum256(raw)
	return base64.RawStdEncoding.EncodeToString(s[:])
}

const debian = "ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04\"\n"
const alma = "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n"

// sshServer has an SSH server that reads its own file: first value wins.
func sshServer(t *testing.T, config string) *server {
	s := newServer(t, map[string]string{
		"etc/os-release": debian, "etc/ssh/sshd_config": config, "usr/lib/systemd/system/ssh.service": "",
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\nweb:x:1000:1000::/home/web:/bin/bash\n", "etc/group": "sudo:x:27:\n",
		"root/.ssh/authorized_keys": key,
	})
	s.on["sshd-config"] = func([]string) (string, int) {
		kv := map[string]string{"port": "22", "permitrootlogin": "yes", "passwordauthentication": "yes", "kbdinteractiveauthentication": "yes", "pubkeyauthentication": "yes",
			"authenticationmethods": "any", "authorizedkeysfile": ".ssh/authorized_keys", "ciphers": "aes256-gcm@openssh.com,aes128-cbc", "macs": "hmac-md5-etm@openssh.com,hmac-sha2-256", "kexalgorithms": "curve25519-sha256"}
		seen := map[string]bool{}
		for _, l := range strings.Split(s.file("etc/ssh/sshd_config"), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
			k = strings.ToLower(k)
			if !ok || kv[k] == "" || seen[k] {
				continue
			}
			seen[k] = true
			if off, minus := strings.CutPrefix(v, "-"); minus {
				var left []string
				for _, a := range strings.Split(kv[k], ",") {
					if !strings.Contains(","+off+",", ","+a+",") {
						left = append(left, a)
					}
				}
				v = strings.Join(left, ",")
			}
			kv[k] = v
		}
		out := ""
		for k, v := range kv {
			out += k + " " + v + "\n"
		}
		return out, 0
	}
	s.on["ssh-key-logins"] = says("1766829123.123456 host sshd[12]: Accepted publickey for root from 192.0.2.7 port 51000 ssh2: ED25519 SHA256:"+fingerprint()+"\n", 0)
	s.on["sshd-test"] = says("", 0)
	s.on["reload"] = says("", 0)
	return s
}

func TestSSHPasswordsAreRefusedThenPutBack(t *testing.T) {
	before := "Port 22\nPasswordAuthentication yes\n"
	s := sshServer(t, before)
	res, j := s.correct("ssh.password_login", "ssh.root_login", "ssh.weak_algorithms")
	for id, r := range res {
		if r.State != Done {
			t.Fatalf("%s: %+v", id, r)
		}
	}
	text := s.file("etc/ssh/sshd_config")
	for _, l := range []string{"PasswordAuthentication no\n", "KbdInteractiveAuthentication no\n", "PermitRootLogin prohibit-password\n", "Ciphers -aes128-cbc\n", "MACs -hmac-md5-etm@openssh.com\n"} {
		if !strings.Contains(text, l) {
			t.Fatalf("%q is missing in:\n%s", l, text)
		}
	}
	if !strings.HasSuffix(text, before) {
		t.Fatal("the former settings must follow")
	}
	// One of them alone: the file was changed by the next ones, it is left alone.
	if left := s.undo(j, "ssh.password_login"); left != 1 || s.file("etc/ssh/sshd_config") != text {
		t.Fatal("a file changed since must be left alone")
	}
	if left := s.undo(j); left != 0 || s.file("etc/ssh/sshd_config") != before {
		t.Fatalf("not put back:\n%s", s.file("etc/ssh/sshd_config"))
	}
	if s.calls[len(s.calls)-1] != "reload ssh.service" {
		t.Fatal("SSH must read its former settings again")
	}
}

func TestSSHNeverClosesTheLastDoor(t *testing.T) {
	cases := map[string]struct {
		change func(*server)
		reason string
	}{
		"no key login seen": {func(s *server) { s.on["ssh-key-logins"] = says("", 1) }, "no_key_login"},
		"a login of another user": {func(s *server) {
			s.on["ssh-key-logins"] = says("1766829123.1 h sshd[1]: Accepted publickey for web from 192.0.2.7 port 5 ssh2: ED25519 SHA256:"+fingerprint()+"\n", 0)
		}, "no_key_login"},
		"the key was removed": {func(s *server) { s.put("root/.ssh/authorized_keys", "# nothing\n") }, "no_key_login"},
		"a forged line": {func(s *server) {
			s.on["ssh-key-logins"] = says("1766829123.1 h sshd[1]: Invalid user x: Accepted publickey for root from 192.0.2.7 port 5 ssh2: ED25519 SHA256:"+fingerprint()+"\n", 0)
		}, "no_key_login"},
		"a line in the text logs, that any account can write": {func(s *server) {
			s.on["ssh-key-logins"] = says("", 1)
			s.put("var/log/auth.log", "Dec 27 09:12:01 host sshd[12]: Accepted publickey for root from 192.0.2.7 port 51000 ssh2: ED25519 SHA256:"+fingerprint()+"\n")
		}, "no_key_login"},
		"a login with another key": {func(s *server) {
			s.on["ssh-key-logins"] = says("1766829123.1 h sshd[1]: Accepted publickey for root from 192.0.2.7 port 5 ssh2: ED25519 SHA256:"+strings.Repeat("A", 43)+"\n", 0)
		}, "no_key_login"},
		"rules of its own": {func(s *server) {
			s.put("etc/ssh/sshd_config.d/a.conf", "Match User backup\n PasswordAuthentication yes\n")
		}, "ssh_own_rules"},
		"sshd does not answer": {func(s *server) { s.on["sshd-config"] = says("", 255) }, "ssh_unreadable"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := sshServer(t, "Port 22\n")
			c.change(s)
			res, _ := s.correct("ssh.password_login")
			s.want(res["ssh.password_login"], Blocked, c.reason)
			if s.file("etc/ssh/sshd_config") != "Port 22\n" {
				t.Fatal("nothing must change")
			}
		})
	}
}

func TestOnlyAUsableKeyIsAProof(t *testing.T) {
	for text, want := range map[string]bool{
		key: true, "no-agent-forwarding,no-x11-forwarding " + key: true, `from="192.0.2.0/24" ` + key: false, `command="x" ` + key + key: false, "  " + key: true,
		`command="/usr/bin/rsync --server" ` + key: false, "restrict " + key: false, "no-pty " + key: false, "# " + key: false,
		`expiry-time="20200101" ` + key: false, `from="a",command="x" ` + key: false, `command="ssh-ed25519 AAAA" ` + key: false,
	} {
		s := sshServer(t, "Port 22\n")
		s.put("root/.ssh/authorized_keys", text)
		if _, _, ok := s.KeyLogin(context.Background()); ok != want {
			t.Errorf("%q: %v", text, ok)
		}
	}
	if _, who, _ := sshServer(t, "Port 22\n").KeyLogin(context.Background()); who != "root, 192.0.2.7" {
		t.Error(who)
	}
	// Keys in another place, set by the administrator.
	s := sshServer(t, "Port 22\nAuthorizedKeysFile /etc/ssh/keys/%u\n")
	if _, _, ok := s.KeyLogin(context.Background()); ok {
		t.Error("the file of another place has no key")
	}
	s.put("etc/ssh/keys/root", key)
	if _, _, ok := s.KeyLogin(context.Background()); !ok {
		t.Error("the key is there")
	}
}

func TestAListOfAlgorithmsChosenHereIsOnlyShortened(t *testing.T) {
	s := sshServer(t, "Port 22\nCiphers aes256-ctr,aes128-cbc\n")
	res, _ := s.correct("ssh.weak_algorithms")
	s.want(res["ssh.weak_algorithms"], Done, "")
	if got := s.file("etc/ssh/sshd_config"); !strings.Contains(got, "\nCiphers aes256-ctr\nMACs -hmac-md5-etm@openssh.com\n") {
		t.Fatal(got)
	}
}

func TestAFailedSessionOfAnAccountIsNotAService(t *testing.T) {
	s := newServer(t, nil)
	s.on["failed-units"] = says("user@1000.service loaded failed failed x\nsession-3.scope loaded failed failed x\n", 0)
	if n, ok := s.FailedUnits(context.Background()); !ok || n != 0 {
		t.Fatal(n, ok)
	}
}

func TestStopLeavesTheNextCorrections(t *testing.T) {
	s := sshServer(t, "Port 22\n")
	items, _ := Select(context.Background(), s.Host, []string{"ssh.password_login", "ssh.root_login"})
	n := 0
	res := Run(context.Background(), s.Host, s.journal(), items, func() bool { n++; return n > 1 }, &bytes.Buffer{}, TextsFor("fr"))
	s.want(res[0], Done, "")
	s.want(res[1], Blocked, "stopped")
}

func TestAFolderMadeByOthersIsNotTouched(t *testing.T) {
	s := newServer(t, nil)
	s.put("var/log/journal/x", "1")
	j := s.journal()
	rec := j.record("logs.persistent")
	if err := (&Tx{Host: s.Host, j: j, rec: rec}).Mkdir("/var/log/journal", 0o755); err == nil || len(rec.Steps) != 0 {
		t.Fatal("must be refused before anything is recorded")
	}
}

func TestARefusedSettingIsUndone(t *testing.T) {
	s := sshServer(t, "Port 22\n")
	s.on["sshd-test"] = says("", 255)
	res, _ := s.correct("ssh.password_login")
	s.want(res["ssh.password_login"], Reverted, "config_refused")
	if s.file("etc/ssh/sshd_config") != "Port 22\n" {
		t.Fatal("the former file must be back")
	}
}

func TestASettingWithoutEffectIsUndone(t *testing.T) {
	s := sshServer(t, "Port 22\n")
	s.on["sshd-config"] = says("port 22\npermitrootlogin yes\npasswordauthentication yes\nkbdinteractiveauthentication no\npubkeyauthentication yes\n", 0)
	res, _ := s.correct("ssh.password_login")
	s.want(res["ssh.password_login"], Reverted, "check_failed")
}

func TestSSHSilentAfterTheChangeIsUndone(t *testing.T) {
	s := sshServer(t, "Port 22\n")
	s.Dial = func(context.Context, string) (net.Conn, error) {
		if s.file("etc/ssh/sshd_config") != "Port 22\n" {
			return nil, errors.New("closed")
		}
		a, b := net.Pipe()
		go func() { _, _ = b.Write([]byte("SSH-2.0-x\r\n")); _ = b.Close() }()
		return a, nil
	}
	res, _ := s.correct("ssh.password_login")
	s.want(res["ssh.password_login"], Reverted, "ssh_silent")
}

func TestAServiceThatFallsPutsTheFormerStateBack(t *testing.T) {
	s := sshServer(t, "Port 22\n")
	s.on["failed-units"] = func([]string) (string, int) {
		if s.file("etc/ssh/sshd_config") != "Port 22\n" {
			return "old.service loaded failed failed Old\nmail.service loaded failed failed Mail\n", 0
		}
		return "old.service loaded failed failed Old\n", 0
	}
	res, _ := s.correct("ssh.password_login")
	s.want(res["ssh.password_login"], Reverted, "service_failed")
}

func TestRedHatChangesThePolicyForSSHOnly(t *testing.T) {
	s := sshServer(t, "Port 22\n")
	s.put("etc/os-release", alma)
	if err := os.Remove(filepath.Join(s.root, "usr/lib/systemd/system/ssh.service")); err != nil {
		t.Fatal(err)
	}
	s.put("etc/crypto-policies/policies/modules/OTHER.pmod", "")
	policy := "DEFAULT:SHA1"
	real := s.on["sshd-config"]
	s.on["sshd-config"] = func(a []string) (string, int) {
		out, code := real(a)
		if strings.Contains(policy, "SSH-AUDIT") {
			out = strings.ReplaceAll(strings.ReplaceAll(out, ",aes128-cbc", ""), "hmac-md5-etm@openssh.com,", "")
		}
		return out, code
	}
	s.on["crypto-policy"] = func([]string) (string, int) { return policy + "\n", 0 }
	s.on["crypto-policy-set"] = func(a []string) (string, int) { policy = a[0]; return "", 0 }
	s.on["restart"] = says("", 0)
	res, j := s.correct("ssh.weak_algorithms")
	s.want(res["ssh.weak_algorithms"], Done, "")
	if policy != "DEFAULT:SHA1:SSH-AUDIT" {
		t.Fatal(policy)
	}
	if s.undo(j) != 0 || policy != "DEFAULT:SHA1" || s.file(sshModuleFile) != "absent" || s.calls[len(s.calls)-1] != "restart sshd.service" {
		t.Fatalf("not put back: %s %v", policy, s.calls)
	}
	policy = "FIPS"
	res, _ = s.correct("ssh.weak_algorithms")
	s.want(res["ssh.weak_algorithms"], Blocked, "crypto_policy_fips")
}

func TestAStricterNetworkSettingIsKept(t *testing.T) {
	s := newServer(t, map[string]string{"etc/sysctl.d/10-other.conf": ""})
	for _, k := range networkSettings {
		s.put(sysctlPath(k.key), "1\n")
	}
	res, _ := s.correct("kernel.network")
	s.want(res["kernel.network"], Done, "")
	if s.file("proc/sys/net/ipv4/conf/all/accept_redirects") != "0\n" || s.file("proc/sys/net/ipv4/conf/all/rp_filter") != "1\n" ||
		!strings.Contains(s.file("etc/sysctl.d/99-zz-hostaudit-network.conf"), "rp_filter = 1\n") {
		t.Fatal("wrong values")
	}
}

func TestKernelSettingsAreWrittenAndPutBack(t *testing.T) {
	s := newServer(t, map[string]string{"etc/sysctl.d/10-other.conf": ""})
	for _, k := range memorySettings {
		s.put(sysctlPath(k.key), "0\n")
	}
	res, j := s.correct("kernel.memory")
	s.want(res["kernel.memory"], Done, "")
	if !strings.Contains(s.file("etc/sysctl.d/99-zz-hostaudit-memory.conf"), "kernel.randomize_va_space = 2\n") || s.file("proc/sys/kernel/kptr_restrict") != "1\n" {
		t.Fatal("not applied")
	}
	if s.undo(j) != 0 || s.file("proc/sys/kernel/kptr_restrict") != "0\n" || s.file("etc/sysctl.d/99-zz-hostaudit-memory.conf") != "absent" {
		t.Fatal("not put back")
	}
	if s.undo(j) != 0 {
		t.Fatal("a second undo has nothing to do")
	}
}

func TestAFolderOpenToOthersIsRefused(t *testing.T) {
	s := newServer(t, map[string]string{"etc/sysctl.d/10-other.conf": "", "proc/sys/kernel/kptr_restrict": "0\n"})
	if err := os.Chmod(filepath.Join(s.root, "etc/sysctl.d"), 0o777); err != nil {
		t.Fatal(err)
	}
	res, _ := s.correct("kernel.memory")
	s.want(res["kernel.memory"], Reverted, "change_failed")
	if s.file("proc/sys/kernel/kptr_restrict") != "0\n" {
		t.Fatal("nothing must change")
	}
}

func TestOrphanTasksAreKeptAside(t *testing.T) {
	s := newServer(t, map[string]string{"var/spool/cron/crontabs/gone": "* * * * * /x\n", "var/spool/cron/crontabs/web": "* * * * * /y\n"})
	s.on["account"] = func(a []string) (string, int) {
		if a[0] == "gone" {
			return "", 2
		}
		return a[0] + ":x:\n", 0
	}
	res, j := s.correct("security.cron_orphans")
	s.want(res["security.cron_orphans"], Done, "")
	if s.file("var/spool/cron/crontabs/gone") != "absent" || s.file("var/spool/cron/crontabs/web") == "absent" {
		t.Fatal("only the orphan goes")
	}
	if s.undo(j) != 0 || s.file("var/spool/cron/crontabs/gone") != "* * * * * /x\n" {
		t.Fatal("not put back")
	}
	s.on["account"] = says("", 1) // the directory of accounts does not answer
	res, _ = s.correct("security.cron_orphans")
	s.want(res["security.cron_orphans"], Blocked, "accounts_unknown")
}

func TestNginx(t *testing.T) {
	was := cpus
	cpus = func() int { return 4 }
	defer func() { cpus = was }()
	conf := "user nginx;\nworker_processes  1;\n\nhttp {\n    server_tokens on;\n}\n"
	s := newServer(t, map[string]string{"etc/nginx/nginx.conf": conf})
	s.on["nginx-test"], s.on["reload"] = says("", 0), says("", 0)
	res, j := s.correct("resources.nginx_workers", "web.version_disclosure")
	s.want(res["resources.nginx_workers"], Done, "")
	s.want(res["web.version_disclosure"], Done, "")
	if got := s.file("etc/nginx/nginx.conf"); got != "user nginx;\nworker_processes  auto;\n\nhttp {\n    server_tokens off;\n}\n" {
		t.Fatal(got)
	}
	if s.undo(j) != 0 || s.file("etc/nginx/nginx.conf") != conf {
		t.Fatal("not put back")
	}
	s.put("etc/nginx/nginx.conf", "http {\n}\n")
	s.put("etc/nginx/conf.d/a.conf", "server_tokens off;\n")
	res, _ = s.correct("web.version_disclosure")
	s.want(res["web.version_disclosure"], Blocked, "nginx_other_place")
	s.on["nginx-test"] = says("", 1)
	s.put("etc/nginx/nginx.conf", conf)
	res, _ = s.correct("resources.nginx_workers")
	s.want(res["resources.nginx_workers"], Reverted, "nginx_already_broken")
}

func pleskServer(t *testing.T) *server {
	return newServer(t, map[string]string{"usr/local/psa/version": "18.0", "etc/os-release": debian})
}

func TestMailMethodsLeftInPostfixOnly(t *testing.T) {
	s := pleskServer(t)
	s.on["doveconf-mechanisms"] = says("auth_mechanisms = plain login\n", 0)
	s.on["mechanisms-set"] = func(a []string) (string, int) {
		s.put("etc/postfix/sasl/smtpd.conf", "mech_list: "+a[0]+"\n")
		return "", 0
	}
	s.put("etc/postfix/sasl/smtpd.conf", "sql_passwd: secret\nmech_list: PLAIN LOGIN DIGEST-MD5\n")
	res, j := s.correct("mail.hashed_auth_conflict")
	s.want(res["mail.hashed_auth_conflict"], Done, "")
	if got := s.file("etc/postfix/sasl/smtpd.conf"); got != "mech_list: PLAIN LOGIN\n" {
		t.Fatal(got)
	}
	if s.undo(j) != 0 || s.file("etc/postfix/sasl/smtpd.conf") != "mech_list: PLAIN LOGIN DIGEST-MD5\n" {
		t.Fatal("not put back")
	}
	for _, text := range []string{"pwcheck_method: auxprop\n", ""} { // not said: every method may be offered
		s.put("etc/postfix/sasl/smtpd.conf", text)
		if p := lookMechanisms(context.Background(), s.Host); p.State != Blocked {
			t.Errorf("%q %+v", text, p)
		}
	}
}

func TestMailEncryptionLooksAtBothPrograms(t *testing.T) {
	for _, c := range []struct {
		dovecot, postfix string
		on, known        bool
	}{{"# 2.4\n", "yes\n", true, true}, {"# 2.4\n", "no\n", false, true}, {"auth_allow_cleartext = yes\n", "yes\n", false, true}, {"# 2.4\n", "", false, false}, {"", "yes\n", false, false}} {
		s := pleskServer(t)
		s.on["doveconf"], s.on["postfix-tls-only"] = says(c.dovecot, 0), says(c.postfix, 0)
		if on, known := cleartextRefused(context.Background(), s.Host); on != c.on || known != c.known {
			t.Errorf("%+v: %v %v", c, on, known)
		}
	}
}

func TestPleskMail(t *testing.T) {
	s := pleskServer(t)
	state := map[string]string{"dkim": "off", "limits": "off", "mailbox": "50", "spf": "off", "mode": `Reject mail when SPF resolves to "fail" (deny)`, "mech": "plain login digest-md5 cram-md5 apop"}
	s.on["mail-options"] = func([]string) (string, int) {
		out := "DKIM Sign Outgoing Mail: " + state["dkim"] + "\nLimits on outgoing email messages: " + state["limits"] + "\n"
		if state["limits"] == "on" {
			out += mailboxLimitName + ": " + state["mailbox"] + "\n"
		}
		return out, 0
	}
	s.on["mail-spf"] = func([]string) (string, int) {
		return "SPF spam protection: " + state["spf"] + "\nSPF checking mode: " + state["mode"] + "\n", 0
	}
	s.on["doveconf-mechanisms"] = func([]string) (string, int) { return "auth_mechanisms = " + state["mech"] + "\n", 0 }
	s.put("etc/postfix/sasl/smtpd.conf", "mech_list: PLAIN LOGIN DIGEST-MD5 CRAM-MD5\n")
	set := func(k, v string) func([]string) (string, int) {
		return func(a []string) (string, int) {
			if len(a) == 1 {
				v = a[0]
			}
			state[k] = v
			return "", 0
		}
	}
	s.on["dkim-on"], s.on["dkim-off"] = set("dkim", "on"), set("dkim", "off")
	s.on["limits-on"], s.on["limits-off"], s.on["limits-mailbox"] = set("limits", "on"), set("limits", "off"), set("mailbox", "")
	s.on["spf-on"], s.on["spf-off"], s.on["spf-behavior"] = set("spf", "on"), set("spf", "off"), set("mode", "")
	s.on["mechanisms-set"] = func(a []string) (string, int) { // Plesk sets both programs
		state["mech"] = a[0]
		s.put("etc/postfix/sasl/smtpd.conf", "mech_list: "+a[0]+"\n")
		return "", 0
	}
	res, j := s.correct("mail.dkim", "mail.outgoing_limits", "mail.spf", "mail.weak_auth_mechanisms")
	for id, r := range res {
		if r.State != Done {
			t.Fatalf("%s %+v", id, r)
		}
	}
	if state["mailbox"] != "20" || state["mode"] != "1" || state["mech"] != "PLAIN LOGIN" {
		t.Fatalf("%v", state)
	}
	if s.undo(j) != 0 || state["mailbox"] != "50" || state["mode"] != "3" || state["mech"] != "PLAIN LOGIN DIGEST-MD5 CRAM-MD5 APOP" || state["dkim"] != "off" || state["limits"] != "off" || state["spf"] != "off" {
		t.Fatalf("not put back: %v", state)
	}
	s.on["dkim-on"] = says("", 1)
	res, _ = s.correct("mail.dkim")
	s.want(res["mail.dkim"], Reverted, "plesk_refused")
	s.on["dkim-off"] = says("", 1) // refused both ways: nothing had changed
	res, _ = s.correct("mail.dkim")
	s.want(res["mail.dkim"], Reverted, "plesk_refused")
	s.on["dkim-on"] = func([]string) (string, int) { state["dkim"] = "on"; return "", 1 } // changed, and stuck
	res, _ = s.correct("mail.dkim")
	s.want(res["mail.dkim"], Failed, "plesk_refused")
	state["dkim"] = "off"
	plain := newServer(t, nil)
	res, _ = plain.correct("mail.dkim", "security.fail2ban", "mail.log_coverage")
	for id, r := range res {
		if r.Reason != "needs_plesk" {
			t.Fatalf("%s %+v", id, r)
		}
	}
}

func TestFail2banTrustsTheAdministratorFirst(t *testing.T) {
	s := pleskServer(t)
	s.AdminIP = "192.0.2.10"
	on, ssh := "inactive", "inactive"
	s.on["ip-ban"] = func([]string) (string, int) {
		return "Status                         " + on + "\nIP address ban period          600 seconds\n", 0
	}
	s.on["ip-ban-jails"] = func([]string) (string, int) {
		return "Jails:\nssh   " + ssh + "\nrecidive active\nplesk-apache inactive\n", 0
	}
	s.on["ip-ban-trusted"] = says("Trusted IP addresses:\n127.0.0.1/8\n", 0)
	s.on["ip-ban-trust"], s.on["ip-ban-untrust"], s.on["ip-ban-period"] = says("", 0), says("", 0), says("", 0)
	s.on["ip-ban-on"] = func([]string) (string, int) { on = "active"; return "", 0 }
	s.on["ip-ban-off"] = func([]string) (string, int) { on = "inactive"; return "", 0 }
	s.on["ip-ban-jails-on"] = func([]string) (string, int) { ssh = "active"; return "", 0 }
	s.on["ip-ban-jails-off"] = func([]string) (string, int) { ssh = "inactive"; return "", 0 }
	res, j := s.correct("security.fail2ban")
	s.want(res["security.fail2ban"], Done, "")
	all := strings.Join(s.calls, "\n")
	if strings.Index(all, "ip-ban-trust 192.0.2.10") > strings.Index(all, "ip-ban-on") || !strings.Contains(all, "ip-ban-jails-on ssh\n") {
		t.Fatal(all)
	}
	s.calls = nil
	if s.undo(j) != 0 || strings.Join(s.calls, ",") != "ip-ban-jails-off ssh,ip-ban-period 600,ip-ban-untrust 192.0.2.10,ip-ban-off" {
		t.Fatal(s.calls)
	}
}

func TestMailLogRotation(t *testing.T) {
	conf := "/var/log/plesk/xferlog.processed {\n\trotate 3\n\tsize    10M\n}\n\n/var/log/maillog.processed {\n\tmissingok\n\trotate 3\n\tsize    10M\n\tcompress\n}\n"
	s := pleskServer(t)
	s.put(mailRotation, conf)
	s.on["logrotate-test"] = says("", 0)
	res, j := s.correct("mail.log_coverage")
	s.want(res["mail.log_coverage"], Done, "")
	if got := s.file(mailRotation); got != strings.Replace(conf, "missingok\n\trotate 3\n\tsize    10M", "missingok\n\trotate 10\n\tsize    50M", 1) {
		t.Fatal(got)
	}
	if s.undo(j) != 0 || s.file(mailRotation) != conf {
		t.Fatal("not put back")
	}
}

func databaseServer(t *testing.T) (*server, map[string]string) {
	s := newServer(t, map[string]string{"etc/mysql/my.cnf": "[mysqld]\nport = 3306\n", "usr/bin/mariadb": "", "proc/meminfo": "MemTotal:  8000000 kB\n"})
	vars := map[string]string{"slow_query_log": "OFF", "long_query_time": "10.000000", "innodb_flush_log_at_trx_commit": "0", "tmp_table_size": "16777216", "max_heap_table_size": "16777216"}
	s.on["mariadb-vars"] = func([]string) (string, int) {
		out := ""
		for k, v := range vars {
			out += k + "\t" + v + "\n"
		}
		return out, 0
	}
	for _, v := range databaseSets {
		s.on["mariadb-set-"+v] = func(a []string) (string, int) {
			vars[v] = a[0]
			if v == "slow_query_log" {
				vars[v] = map[string]string{"0": "OFF", "1": "ON"}[a[0]]
			}
			return "", 0
		}
	}
	s.on["db-defaults"] = func([]string) (string, int) {
		out := ""
		for _, l := range strings.Split(s.file("etc/mysql/my.cnf"), "\n") {
			if k, v, ok := strings.Cut(l, " = "); ok {
				out += "--" + strings.ReplaceAll(k, "_", "-") + "=" + v + "\n"
			}
		}
		return out, 0
	}
	return s, vars
}

func TestDatabaseIsCorrectedWithoutARestart(t *testing.T) {
	s, vars := databaseServer(t)
	res, j := s.correct("db.slow_log", "db.flush_log_durability", "resources.db_tmp_disk")
	for id, r := range res {
		if r.State != Done {
			t.Fatalf("%s %+v", id, r)
		}
	}
	if vars["slow_query_log"] != "ON" || vars["long_query_time"] != "2" || vars["innodb_flush_log_at_trx_commit"] != "2" || vars["tmp_table_size"] != tempSize {
		t.Fatal(vars)
	}
	if s.undo(j) != 0 || s.file("etc/mysql/my.cnf") != "[mysqld]\nport = 3306\n" || vars["slow_query_log"] != "OFF" || vars["tmp_table_size"] != "16777216" {
		t.Fatalf("not put back: %v\n%s", vars, s.file("etc/mysql/my.cnf"))
	}
}

func TestAFileTheDatabaseDoesNotReadIsPutBack(t *testing.T) {
	s, vars := databaseServer(t)
	s.on["db-defaults"] = says("--port=3306\n", 0)
	res, _ := s.correct("db.slow_log")
	s.want(res["db.slow_log"], Reverted, "database_file_unread")
	if vars["slow_query_log"] != "OFF" || s.file("etc/mysql/my.cnf") != "[mysqld]\nport = 3306\n" {
		t.Fatal("something changed")
	}
	vars["tmp_table_size"], vars["max_heap_table_size"] = "134217728", "134217728"
	res, _ = s.correct("resources.db_tmp_disk")
	s.want(res["resources.db_tmp_disk"], Blocked, "tmp_already_large")
}

const aptList = `Inst openssl [3.0.2-0ubuntu1.18] (3.0.2-0ubuntu1.20 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst vim [2:8.2] (2:8.3 Ubuntu:22.04/jammy-updates [amd64])
Inst mariadb-server [1:10.6.1] (1:10.6.2 Ubuntu:22.04/jammy-security [amd64])
Inst linux-image-new (6.8 Ubuntu:22.04/jammy-security [amd64])
`

func TestUpdatesLeavePleskAndItsDatabaseAlone(t *testing.T) {
	s := pleskServer(t)
	list := aptList
	s.on["apt-simulate"] = func([]string) (string, int) { return list, 0 }
	s.on["apt-update"], s.on["dpkg-audit"] = says("", 0), says("", 0)
	s.on["apt-upgrade"] = func(a []string) (string, int) {
		list = "Inst mariadb-server [1] (2 Ubuntu/jammy-security [amd64])\n"
		return "", 0
	}
	res, j := s.correct("system.security_updates", "packages.exploited", "system.reboot")
	s.want(res["system.security_updates"], Done, "")
	s.want(res["packages.exploited"], Done, "")
	s.want(res["system.reboot"], Ready, "") // made by the caller, last
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, "apt-upgrade") {
			n++
			if c != "apt-upgrade openssl" {
				t.Fatal(c)
			}
		}
	}
	if n != 1 || len(j.Undoable(nil)) != 0 {
		t.Fatalf("%d installations, undoable %v", n, j.Undoable(nil))
	}
	res, _ = s.correct("system.security_updates", "system.reboot")
	s.want(res["system.security_updates"], Already, "")
	s.want(res["system.reboot"], Already, "")
}

func TestUpdatesLeftOrRefusedAreSaid(t *testing.T) {
	s := pleskServer(t)
	s.on["apt-simulate"], s.on["apt-update"], s.on["dpkg-audit"], s.on["apt-upgrade"] = says(aptList, 0), says("", 0), says("", 0), says("", 0)
	res, _ := s.correct("system.security_updates")
	s.want(res["system.security_updates"], Failed, "updates_left")
	s.on["dpkg-audit"] = says("half installed\n", 0)
	res, _ = s.correct("packages.exploited")
	s.want(res["packages.exploited"], Failed, "packages_broken")
	s.Free = func(string) (uint64, bool) { return 1 << 20, true }
	res, _ = s.correct("system.security_updates")
	s.want(res["system.security_updates"], Blocked, "disk_low")
}

func TestAJournalCannotAskForAnythingElse(t *testing.T) {
	s := newServer(t, map[string]string{"etc/x": "now"})
	j := s.journal()
	for _, st := range []*Step{
		{Op: opRun, ID: "reboot"}, {Op: opRun, ID: "apt-upgrade", Args: []string{"x"}}, {Op: "shell", ID: "x"},
		{Op: opSysctl, Path: "../../etc/x", Value: "1"}, {Op: opRestore, Path: s.root + "/etc/x", Copy: "../../x", Attrs: &attrs{}},
	} {
		if err := s.undoStep(context.Background(), j, st); err == nil {
			t.Fatalf("%+v was accepted", st)
		}
	}
	if s.file("etc/x") != "now" || len(s.calls) != 0 {
		t.Fatal("something changed")
	}
	if err := os.Chmod(j.Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenJournal(j.Dir()); err == nil {
		t.Fatal("a folder open to others must be refused")
	}
}

func TestEveryCorrectionAndReasonHasItsTexts(t *testing.T) {
	for _, a := range Actions() {
		for _, l := range titles[a.ID] {
			if l == "" {
				t.Errorf("%s has no title", a.ID)
			}
		}
		if strings.Contains(TextsFor("fr").Short(a.ID)+TextsFor("en").Short(a.ID), "%") {
			t.Errorf("%s needs a title without a number", a.ID)
		}
		if len(a.ID) == 0 || a.Look == nil || a.Apply == nil && a.ID != Reboot {
			t.Errorf("%s is not complete", a.ID)
		}
	}
	src, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range src {
		b, _ := os.ReadFile(f)
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, call := range []string{`blocked("`, `reasonError("`} {
			for _, part := range strings.Split(string(b), call)[1:] {
				code, _, _ := strings.Cut(part, `"`)
				if _, ok := reasons[code]; !ok {
					t.Errorf("%s: reason %q has no text", f, code)
				}
			}
		}
	}
}

func TestUnknownNamesAreNotGuessed(t *testing.T) {
	s := newServer(t, nil)
	items, unknown := Select(context.Background(), s.Host, []string{"kernel.network", "rm.everything", "kernel.network"})
	if len(items) != 1 || len(unknown) != 1 || unknown[0] != "rm.everything" {
		t.Fatalf("%v %v", items, unknown)
	}
}
