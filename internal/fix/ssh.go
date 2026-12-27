package fix

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agent/internal/sshpolicy"
)

const sshdConfig = "/etc/ssh/sshd_config"

func sshActions() []Action {
	return []Action{
		{ID: "ssh.password_login", Look: lookPassword, Apply: sshTop("PasswordAuthentication no", "KbdInteractiveAuthentication no")},
		{ID: "ssh.root_login", Look: lookRootLogin, Apply: sshTop("PermitRootLogin prohibit-password")},
		{ID: "ssh.weak_algorithms", Look: lookAlgorithms, Apply: applyAlgorithms},
	}
}

// sshd reads the settings in force, as the SSH server itself understands them.
func (h *Host) sshd(ctx context.Context) (map[string]string, error) {
	out, err := h.Out(ctx, "sshd-config")
	if err != nil {
		return nil, err
	}
	kv := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			if _, seen := kv[k]; !seen {
				kv[k] = v
			}
		}
	}
	if kv["port"] == "" || kv["permitrootlogin"] == "" {
		return nil, errors.New("unexpected answer of sshd")
	}
	policy, _ := h.Read("/" + sshpolicy.PolicyFile)
	service, _ := h.Read("/" + sshpolicy.ServiceFile)
	sshpolicy.Apply(kv, policy, service)
	return kv, nil
}

func lookPassword(ctx context.Context, h *Host) Plan {
	kv, err := h.sshd(ctx)
	switch {
	case err != nil:
		return blocked("ssh_unreadable")
	case kv["passwordauthentication"] == "no" && kv["kbdinteractiveauthentication"] == "no":
		return already()
	}
	return h.sshPlan(ctx, kv)
}

func lookRootLogin(ctx context.Context, h *Host) Plan {
	kv, err := h.sshd(ctx)
	if err != nil {
		return blocked("ssh_unreadable")
	}
	if kv["permitrootlogin"] != "yes" {
		return already()
	}
	return h.sshPlan(ctx, kv)
}

// sshPlan refuses to close a door before another one was seen open.
func (h *Host) sshPlan(ctx context.Context, kv map[string]string) Plan {
	if m := kv["authenticationmethods"]; m != "" && m != "any" || h.sshMatch() {
		return blocked("ssh_own_rules")
	}
	if _, ok := h.KeyLogin(ctx); !ok {
		return blocked("no_key_login")
	}
	return ready(0)
}

var matchBlock = regexp.MustCompile(`(?mi)^\s*Match\s`)

func (h *Host) sshMatch() bool {
	main, err := h.Read(sshdConfig)
	if err != nil || main == nil || matchBlock.Match(main) {
		return true
	}
	names, err := h.glob("/etc/ssh/sshd_config.d", ".conf")
	if err != nil {
		return true
	}
	for _, n := range names {
		if b, err := h.Read(n); err != nil || matchBlock.Match(b) {
			return true
		}
	}
	return false
}

var (
	journalLogin = regexp.MustCompile(`^([0-9]{9,11})(?:\.[0-9]+)? \S+ sshd(?:-session)?\[[0-9]+\]: Accepted publickey for (\S+) from \S+ port [0-9]+`)
	fileLogin    = regexp.MustCompile(`^(?:[A-Z][a-z]{2} +[0-9]+ [0-9:]{8}|[0-9]{4}-[0-9]{2}-\S+) \S+ sshd(?:-session)?\[[0-9]+\]: Accepted publickey for (\S+) from \S+ port [0-9]+`)
)

// KeyLogin finds the last SSH connection with a key, in the last 30 days, of
// an administrator who still has a key. The date is zero when it is not known.
func (h *Host) KeyLogin(ctx context.Context) (time.Time, bool) {
	kv, err := h.sshd(ctx)
	if err != nil || kv["pubkeyauthentication"] == "no" {
		return time.Time{}, false
	}
	admins := h.administrators()
	if kv["permitrootlogin"] == "no" {
		delete(admins, "root")
	}
	keyed := map[string]bool{}
	for name, home := range admins {
		keyed[name] = h.hasKey(home, kv["authorizedkeysfile"])
	}
	var last time.Time
	found := false
	if out, err := h.Out(ctx, "ssh-key-logins"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if m := journalLogin.FindStringSubmatch(l); m != nil && keyed[m[2]] {
				if s, err := strconv.ParseInt(m[1], 10, 64); err == nil && s > last.Unix() {
					last, found = time.Unix(s, 0), true
				}
			}
		}
	}
	if found {
		return last, true
	}
	// Without a journal kept on the disk: the text logs, turned every week.
	for _, name := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/auth.log.1"} {
		if h.keyLoginIn(name, keyed) {
			return time.Time{}, true
		}
	}
	return time.Time{}, false
}

func (h *Host) keyLoginIn(name string, keyed map[string]bool) bool {
	f, err := openRegular(h.abs(name))
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || h.Now().Sub(info.ModTime()) > 30*24*time.Hour {
		return false
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if m := fileLogin.FindStringSubmatch(sc.Text()); m != nil && keyed[m[1]] {
			return true
		}
	}
	return false
}

// administrators are root and the members of the groups allowed to use sudo,
// with their home folders.
func (h *Host) administrators() map[string]string {
	members := map[string]bool{"root": true}
	b, _ := h.Read("/etc/group")
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) == 4 && (f[0] == "sudo" || f[0] == "wheel" || f[0] == "admin") {
			for _, u := range strings.Split(strings.TrimSpace(f[3]), ",") {
				members[u] = true
			}
		}
	}
	out := map[string]string{}
	b, _ = h.Read("/etc/passwd")
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) == 7 && members[f[0]] && strings.HasPrefix(f[5], "/") && !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "false") {
			out[f[0]] = f[5]
		}
	}
	return out
}

var keyLine = regexp.MustCompile(`(?m)^[^#\n]*(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-(ssh|ecdsa)-\S+) [A-Za-z0-9+/=]{40,}`)

func (h *Host) hasKey(home, files string) bool {
	if files == "" {
		files = ".ssh/authorized_keys"
	}
	for _, f := range strings.Fields(files) {
		if strings.Contains(f, "%") {
			return true // another place, set by the administrator: the connection seen is enough
		}
		if !strings.HasPrefix(f, "/") {
			f = path.Join(home, f)
		}
		if b, err := h.Read(f); err == nil && keyLine.Match(b) {
			return true
		}
	}
	return false
}

func (h *Host) sshUnit() string {
	for _, p := range []string{"/usr/lib/systemd/system/ssh.service", "/lib/systemd/system/ssh.service"} {
		if h.Exists(p) {
			return "ssh.service"
		}
	}
	return "sshd.service"
}

// answers tells whether SSH opens a connection on this server.
func (h *Host) answers(ctx context.Context, port string) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := h.Dial(ctx, net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4)
	n, _ := c.Read(buf)
	return string(buf[:n]) == "SSH-"
}

// sshTop writes settings at the top of the file: SSH keeps the first value it
// reads, so nothing further down can cancel them.
func sshTop(lines ...string) func(context.Context, *Tx) error {
	return func(ctx context.Context, t *Tx) error {
		unit := t.sshUnit()
		if err := t.OnUndo("reload", unit); err != nil {
			return err
		}
		old, err := t.Read(sshdConfig)
		if err != nil || old == nil {
			return reasonError("ssh_unreadable")
		}
		head := "# HostAudit " + t.j.Reference + "\n" + strings.Join(lines, "\n") + "\n"
		return t.sshApply(ctx, "reload", unit, func() error { return t.Write(sshdConfig, append([]byte(head), old...)) })
	}
}

// sshApply changes SSH, has the new settings read by sshd itself, applies
// them, and looks whether SSH still answers. Open connections stay open.
func (t *Tx) sshApply(ctx context.Context, how, unit string, change func() error) error {
	kv, err := t.sshd(ctx)
	if err != nil {
		return reasonError("ssh_unreadable")
	}
	answered := t.answers(ctx, first(kv["port"]))
	if err := change(); err != nil {
		return err
	}
	if !t.OK(ctx, "sshd-test") {
		return reasonError("config_refused")
	}
	if err := t.Do(ctx, how, unit); err != nil {
		return err
	}
	if !answered {
		return nil // SSH does not listen on this address: nothing to compare with
	}
	for i := 0; i < 5; i++ {
		if t.answers(ctx, first(kv["port"])) {
			return nil
		}
		t.Sleep(time.Second)
	}
	return reasonError("ssh_silent")
}

func first(s string) string {
	f, _, _ := strings.Cut(s, " ")
	return f
}

// weakAlgorithm: the same names as the audit (CBC, RC4, 3DES, Blowfish and
// CAST ciphers, MD5 and RIPEMD MACs, SHA-1 key exchanges).
var weakAlgorithm = regexp.MustCompile(`^(.*-cbc|arcfour.*|3des.*|blowfish.*|cast128.*|hmac-md5.*|hmac-ripemd160.*|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)$`)

var algorithmName = regexp.MustCompile(`^[a-z0-9.+@-]{1,80}$`)

func weakIn(list string) []string {
	var out []string
	for _, a := range strings.Split(list, ",") {
		a = strings.TrimSpace(a)
		short, _, _ := strings.Cut(a, "@")
		if algorithmName.MatchString(a) && weakAlgorithm.MatchString(short) {
			out = append(out, a)
		}
	}
	return out
}

func lookAlgorithms(ctx context.Context, h *Host) Plan {
	kv, err := h.sshd(ctx)
	if err != nil {
		return blocked("ssh_unreadable")
	}
	n := len(weakIn(kv["ciphers"])) + len(weakIn(kv["macs"])) + len(weakIn(kv["kexalgorithms"]))
	if n == 0 {
		return already()
	}
	if h.RedHat() {
		policy, err := h.cryptoPolicy(ctx)
		if err != nil {
			return blocked("crypto_policy_unknown")
		}
		if strings.HasPrefix(policy, "FIPS") {
			return blocked("crypto_policy_fips")
		}
	}
	return ready(n)
}

const (
	sshModule     = "SSH-AUDIT"
	sshModuleFile = "/etc/crypto-policies/policies/modules/SSH-AUDIT.pmod"
)

func (h *Host) cryptoPolicy(ctx context.Context) (string, error) {
	out, err := h.Out(ctx, "crypto-policy")
	p := strings.TrimSpace(out)
	if err == nil && !policyName.MatchString(p) {
		err = errors.New("unexpected policy")
	}
	return p, err
}

func applyAlgorithms(ctx context.Context, t *Tx) error {
	unit := t.sshUnit()
	if !t.RedHat() {
		kv, err := t.sshd(ctx)
		if err != nil {
			return reasonError("ssh_unreadable")
		}
		var lines []string
		for _, f := range [][2]string{{"Ciphers", "ciphers"}, {"MACs", "macs"}, {"KexAlgorithms", "kexalgorithms"}} {
			if weak := weakIn(kv[f[1]]); len(weak) > 0 {
				lines = append(lines, f[0]+" -"+strings.Join(weak, ","))
			}
		}
		return sshTop(lines...)(ctx, t)
	}
	// Red Hat: SSH follows the policy of the system. A module changes SSH alone (man crypto-policies).
	old, err := t.cryptoPolicy(ctx)
	if err != nil {
		return reasonError("crypto_policy_unknown")
	}
	if err := t.OnUndo("restart", unit); err != nil {
		return err
	}
	return t.sshApply(ctx, "restart", unit, func() error {
		// Undone last first: the former policy comes back, then the module is removed.
		if err := t.Write(sshModuleFile, []byte("cipher@SSH = -*-CBC\nhash@SSH = -SHA1\n")); err != nil {
			return err
		}
		if err := t.OnUndo("crypto-policy-set", old); err != nil {
			return err
		}
		if strings.Contains(old+":", ":"+sshModule+":") {
			return t.Do(ctx, "crypto-policy-set", old)
		}
		return t.Do(ctx, "crypto-policy-set", old+":"+sshModule)
	})
}
