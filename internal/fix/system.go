package fix

import (
	"context"
	"net"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func systemActions() []Action {
	return []Action{
		{ID: "kernel.network", Look: lookSysctl(networkSettings), Apply: applySysctl("/etc/sysctl.d/99-zz-hostaudit-network.conf", networkSettings)},
		{ID: "kernel.memory", Look: lookSysctl(memorySettings), Apply: applySysctl("/etc/sysctl.d/99-zz-hostaudit-memory.conf", memorySettings)},
		{ID: "logs.auditd", Look: lookAuditd, Apply: applyAuditd},
		{ID: "logs.persistent", Look: lookJournal, Apply: applyJournal},
		{ID: "system.time_sync", Look: lookTime, Apply: applyTime, Check: checkTime},
		{ID: "security.fail2ban", Look: lookFail2ban, Apply: applyFail2ban},
		{ID: "security.cron_orphans", Look: lookOrphans, Apply: applyOrphans},
	}
}

// setting is a kernel setting and the values accepted; the first one is written.
type setting struct {
	key    string
	values []string
}

var networkSettings = []setting{
	{"net.ipv4.conf.all.accept_redirects", []string{"0"}},
	{"net.ipv4.conf.default.accept_redirects", []string{"0"}},
	{"net.ipv4.conf.all.send_redirects", []string{"0"}},
	{"net.ipv4.conf.default.send_redirects", []string{"0"}},
	{"net.ipv4.conf.all.accept_source_route", []string{"0"}},
	{"net.ipv4.conf.default.accept_source_route", []string{"0"}},
	{"net.ipv4.conf.all.rp_filter", []string{"2", "1"}}, // 1 is stricter: kept
	{"net.ipv4.tcp_syncookies", []string{"1", "2"}},
	{"net.ipv4.icmp_echo_ignore_broadcasts", []string{"1"}},
	{"net.ipv6.conf.all.accept_redirects", []string{"0"}},
	{"net.ipv6.conf.default.accept_redirects", []string{"0"}},
	{"net.ipv6.conf.all.accept_source_route", []string{"0", "-1"}},
	{"net.ipv6.conf.default.accept_source_route", []string{"0", "-1"}},
}

var memorySettings = []setting{
	{"kernel.randomize_va_space", []string{"2"}},
	{"kernel.dmesg_restrict", []string{"1"}},
	{"kernel.kptr_restrict", []string{"1", "2"}},
	{"fs.protected_symlinks", []string{"1"}},
	{"fs.protected_hardlinks", []string{"1"}},
}

// toChange lists the settings of this server that are not right; those the
// kernel does not have (no IPv6) are left out.
func (h *Host) toChange(list []setting) (change, right []setting) {
	for _, s := range list {
		v, err := h.sysctl(s.key)
		if err != nil {
			continue
		}
		good := false
		for _, ok := range s.values {
			good = good || v == ok
		}
		if good {
			right = append(right, setting{s.key, []string{v}})
		} else {
			change = append(change, s)
		}
	}
	return change, right
}

func lookSysctl(list []setting) func(context.Context, *Host) Plan {
	return func(_ context.Context, h *Host) Plan {
		change, right := h.toChange(list)
		switch {
		case len(change) > 0:
			return ready(len(change))
		case len(right) > 0:
			return already()
		}
		return blocked("kernel_unreadable")
	}
}

// applySysctl writes every setting of the list in a file of its own, read last
// at the next start, and changes the running values that are not right.
func applySysctl(file string, list []setting) func(context.Context, *Tx) error {
	return func(_ context.Context, t *Tx) error {
		change, right := t.toChange(list)
		wanted := map[string]string{}
		for _, s := range append(append([]setting{}, change...), right...) {
			wanted[s.key] = s.values[0]
		}
		text := "# HostAudit " + t.j.Reference + "\n"
		for _, s := range list {
			if v, ok := wanted[s.key]; ok {
				text += s.key + " = " + v + "\n"
			}
		}
		if err := t.Write(file, []byte(text)); err != nil {
			return err
		}
		for _, s := range change {
			if err := t.Sysctl(s.key, s.values[0]); err != nil {
				return err
			}
		}
		return nil
	}
}

func lookAuditd(ctx context.Context, h *Host) Plan {
	switch {
	case h.OK(ctx, "auditd-active"):
		return already()
	case h.OK(ctx, "container"):
		return blocked("container")
	case !h.Debian() && !h.RedHat():
		return blocked("system_unknown")
	}
	return ready(0)
}

func applyAuditd(ctx context.Context, t *Tx) error {
	// The program stays installed after the way back; it no longer runs.
	if err := t.OnUndo("auditd-stop"); err != nil {
		return err
	}
	if err := t.OnUndo("auditd-off"); err != nil {
		return err
	}
	if !t.Exists("/usr/sbin/auditd") {
		id := "dnf-audit"
		if t.Debian() {
			id = "apt-auditd"
			if err := t.refresh(ctx); err != nil {
				return err
			}
		}
		if err := t.Do(ctx, id); err != nil {
			return reasonError("install_failed")
		}
	}
	err := t.Do(ctx, "auditd-on")
	if err != nil {
		// systemd tries again by itself for a while: wait for its last word, or it
		// would fail again in the middle of the next correction.
		for i := 0; i < 20; i++ {
			if out, _ := t.Out(ctx, "auditd-active"); strings.TrimSpace(out) != "activating" {
				break
			}
			t.Sleep(2 * time.Second)
		}
		_ = t.Do(ctx, "auditd-reset")
	}
	return err
}

// refresh downloads the lists of packages, once in a run.
func (h *Host) refresh(ctx context.Context) error {
	if h.updated {
		return nil
	}
	if _, err := h.Out(ctx, "apt-update"); err != nil {
		return reasonError("lists_unreachable")
	}
	h.updated = true
	return nil
}

var journalStorage = regexp.MustCompile(`(?m)^\s*Storage\s*=\s*(\S+)`)

func lookJournal(_ context.Context, h *Host) Plan {
	storage := "auto"
	b, err := h.Read("/etc/systemd/journald.conf")
	if err != nil {
		return blocked("journal_unreadable")
	}
	if m := journalStorage.FindSubmatch(b); m != nil {
		storage = string(m[1])
	}
	switch {
	case storage == "persistent" || h.Exists("/var/log/journal"):
		return already()
	case storage != "auto":
		return blocked("journal_choice") // somebody chose not to keep it
	}
	return ready(0)
}

func applyJournal(ctx context.Context, t *Tx) error {
	if err := t.OnUndo("journald-restart"); err != nil {
		return err
	}
	if err := t.Mkdir("/var/log/journal", 0o755); err != nil {
		return err
	}
	// Owner and rights as systemd wants them (man systemd-journald).
	_ = t.Do(ctx, "journald-tmpfiles")
	if err := t.Do(ctx, "journald-restart"); err != nil {
		return err
	}
	return t.Do(ctx, "journald-flush")
}

func (h *Host) clock(ctx context.Context) map[string]string {
	out, _ := h.Out(ctx, "time-state")
	kv := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			kv[k] = v
		}
	}
	return kv
}

func lookTime(ctx context.Context, h *Host) Plan {
	kv := h.clock(ctx)
	switch {
	case kv["NTPSynchronized"] == "yes":
		return already()
	case kv["CanNTP"] != "yes":
		return blocked("ntp_missing")
	case kv["NTP"] == "yes":
		return blocked("ntp_silent")
	}
	return ready(0)
}

func applyTime(ctx context.Context, t *Tx) error {
	if err := t.OnUndo("ntp-off"); err != nil {
		return err
	}
	return t.Do(ctx, "ntp-on")
}

func checkTime(ctx context.Context, h *Host) error {
	for i := 0; i < 45; i++ {
		if h.clock(ctx)["NTPSynchronized"] == "yes" {
			return nil
		}
		h.Sleep(2 * time.Second)
	}
	return reasonError("ntp_silent")
}

// jails are the protections worth having on every Plesk server.
var jails = []string{"ssh", "plesk-postfix", "plesk-dovecot", "plesk-panel", "recidive"}

var firstNumber = regexp.MustCompile(`[0-9]+`)

// banning reads the state of the protection: running, its ban time, its jails.
func (h *Host) banning(ctx context.Context) (on bool, period string, active map[string]bool, err error) {
	info, err := h.Out(ctx, "ip-ban")
	if err != nil {
		return false, "", nil, err
	}
	for _, l := range strings.Split(info, "\n") {
		if v, ok := strings.CutPrefix(l, "Status"); ok {
			on = strings.TrimSpace(v) == "active"
		}
		if v, ok := strings.CutPrefix(l, "IP address ban period"); ok {
			period = firstNumber.FindString(v)
		}
	}
	list, err := h.Out(ctx, "ip-ban-jails")
	if err != nil {
		return false, "", nil, err
	}
	active = map[string]bool{}
	for _, l := range strings.Split(list, "\n") {
		if f := strings.Fields(l); len(f) == 2 && (f[1] == "active" || f[1] == "inactive") {
			active[f[0]] = f[1] == "active"
		}
	}
	return on, period, active, nil
}

func lookFail2ban(ctx context.Context, h *Host) Plan {
	if !h.Plesk() {
		return blocked("needs_plesk")
	}
	on, period, active, err := h.banning(ctx)
	switch {
	case err != nil || period == "":
		return blocked("fail2ban_missing")
	case on && active["ssh"]:
		return already()
	}
	return ready(0)
}

func applyFail2ban(ctx context.Context, t *Tx) error {
	on, period, active, err := t.banning(ctx)
	if err != nil {
		return err
	}
	if !on {
		if err := t.OnUndo("ip-ban-off"); err != nil {
			return err
		}
	}
	// The administrator connected now is never locked out.
	if ip := net.ParseIP(t.AdminIP); ip != nil {
		trusted, err := t.Out(ctx, "ip-ban-trusted")
		if err != nil {
			return err
		}
		known := false
		for _, l := range strings.Fields(trusted) {
			known = known || l == ip.String()
		}
		if !known {
			if err := t.OnUndo("ip-ban-untrust", ip.String()); err != nil {
				return err
			}
			if err := t.Do(ctx, "ip-ban-trust", ip.String()); err != nil {
				return err
			}
		}
	}
	if !on {
		if err := t.Do(ctx, "ip-ban-on"); err != nil {
			return err
		}
	}
	if n, err := strconv.Atoi(period); err == nil && n < 3600 {
		if err := t.OnUndo("ip-ban-period", period); err != nil {
			return err
		}
		if err := t.Do(ctx, "ip-ban-period", "3600"); err != nil {
			return err
		}
	}
	var missing []string
	for _, j := range jails {
		if on, known := active[j]; known && !on {
			missing = append(missing, j)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if err := t.OnUndo("ip-ban-jails-off", strings.Join(missing, ";")); err != nil {
		return err
	}
	return t.Do(ctx, "ip-ban-jails-on", strings.Join(missing, ";"))
}

// orphans are the scheduled tasks of accounts that no longer exist. The
// accounts are asked to the system, which also knows those of a directory.
func (h *Host) orphans(ctx context.Context) (files []string, sure bool) {
	if res, err := h.Run.Run(ctx, "account", "root"); err != nil || res.ExitCode != 0 {
		return nil, false
	}
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		names, err := h.glob(dir, "")
		if err != nil {
			return nil, false
		}
		for _, n := range names {
			user := n[strings.LastIndex(n, "/")+1:]
			res, err := h.Run.Run(ctx, "account", user)
			if err != nil {
				return nil, false
			}
			if res.ExitCode == 2 { // man getent: the name was not found
				files = append(files, n)
			}
		}
	}
	return files, true
}

func lookOrphans(ctx context.Context, h *Host) Plan {
	files, sure := h.orphans(ctx)
	switch {
	case !sure:
		return blocked("accounts_unknown")
	case len(files) == 0:
		return already()
	}
	return ready(len(files))
}

func applyOrphans(ctx context.Context, t *Tx) error {
	files, _ := t.orphans(ctx)
	for _, f := range files {
		if err := t.Delete(f); err != nil {
			return err
		}
	}
	return nil
}

// cpus is replaced in the tests.
var cpus = runtime.NumCPU
