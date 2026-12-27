package fix

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"path"
	"regexp"
	"slices"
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
	if _, _, ok := h.KeyLogin(ctx); !ok {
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

var journalLogin = regexp.MustCompile(`^([0-9]{9,11})(?:\.[0-9]+)? \S+ sshd(?:-session)?\[[0-9]+\]: Accepted publickey for (\S+) from (\S+) port [0-9]+ ssh2: \S+ SHA256:([A-Za-z0-9+/]{43})$`)

// KeyLogin finds the last SSH connection, in the last 30 days, of an
// administrator with a key that is still there and opens a normal session,
// and says who it was: only a person knows whether this key is theirs.
// Only the journal is believed: it says which program wrote each line, when
// any account can write the words of sshd in the text logs.
func (h *Host) KeyLogin(ctx context.Context) (at time.Time, who string, ok bool) {
	kv, err := h.sshd(ctx)
	if err != nil || kv["pubkeyauthentication"] == "no" {
		return at, "", false
	}
	admins := h.administrators()
	if r := kv["permitrootlogin"]; r == "no" || r == "forced-commands-only" {
		delete(admins, "root")
	}
	keys := map[string]map[string]bool{}
	for name, home := range admins {
		keys[name] = h.sessionKeys(name, home, kv["authorizedkeysfile"])
	}
	out, err := h.Out(ctx, "ssh-key-logins")
	if err != nil {
		return at, "", false
	}
	var last int64
	for _, l := range strings.Split(out, "\n") {
		if m := journalLogin.FindStringSubmatch(strings.TrimSpace(l)); m != nil && keys[m[2]][m[4]] {
			if s, err := strconv.ParseInt(m[1], 10, 64); err == nil && s > last {
				last, who = s, m[2]+", "+m[3]
			}
		}
	}
	return time.Unix(last, 0), who, last > 0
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

// keyLine cuts a line of authorized_keys: options, type, key.
var keyLine = regexp.MustCompile(`^(.*?)\s*\b((?:sk-)?(?:ssh|ecdsa)-[a-z0-9@.-]+)\s+([A-Za-z0-9+/]{40,}={0,2})(?:\s|$)`)

// plainOptions still give a normal session, with the options without a value
// or with one that restricts nothing but the forwardings.
var plainOptions = regexp.MustCompile(`^(?:(?:no-)?(?:agent-forwarding|port-forwarding|x11-forwarding|user-rc)|pty|environment="[^"]*")(?:,(?:(?:no-)?(?:agent-forwarding|port-forwarding|x11-forwarding|user-rc)|pty|environment="[^"]*"))*$`)

// sessionKeys are the fingerprints of the keys that open a normal session for
// an account: a key kept for one command (backups) opens no door.
func (h *Host) sessionKeys(name, home, files string) map[string]bool {
	if files == "" {
		files = ".ssh/authorized_keys"
	}
	out, refused := map[string]bool{}, map[string]bool{}
	for _, f := range strings.Fields(files) {
		f = strings.NewReplacer("%%", "%", "%h", home, "%u", name).Replace(f)
		if !strings.HasPrefix(f, "/") {
			f = path.Join(home, f)
		}
		b, err := h.Read(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			m := keyLine.FindStringSubmatch(l)
			if m == nil || strings.HasPrefix(l, "#") {
				continue
			}
			if raw, err := base64.StdEncoding.DecodeString(m[3]); err == nil {
				s := sha256.Sum256(raw)
				id := base64.RawStdEncoding.EncodeToString(s[:])
				out[id] = true
				refused[id] = refused[id] || m[1] != "" && !plainOptions.MatchString(strings.ToLower(m[1]))
			}
		}
	}
	for id := range refused { // sshd obeys the first line of a key: one refused line is enough
		if refused[id] {
			delete(out, id)
		}
	}
	return out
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

func without(list string, drop []string) string {
	var out []string
	for _, a := range strings.Split(list, ",") {
		if a = strings.TrimSpace(a); a != "" && !slices.Contains(drop, a) {
			out = append(out, a)
		}
	}
	return strings.Join(out, ",")
}

// sshChose tells whether the files of sshd already set this list.
func (h *Host) sshChose(setting string) bool {
	line := regexp.MustCompile(`(?mi)^\s*` + setting + `[\s=]`)
	names, _ := h.glob("/etc/ssh/sshd_config.d", ".conf")
	for _, n := range append(names, sshdConfig) {
		if b, err := h.Read(n); err == nil && line.Match(b) {
			return true
		}
	}
	return false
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
			weak := weakIn(kv[f[1]])
			switch {
			case len(weak) == 0:
			case t.sshChose(f[0]):
				// "-" starts from the list of the program: a list chosen here is only shortened.
				keep := without(kv[f[1]], weak)
				if keep == "" {
					return reasonError("ssh_own_rules")
				}
				lines = append(lines, f[0]+" "+keep)
			default:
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
