package fix

import (
	"context"
	"regexp"
	"strings"
)

func updateActions() []Action {
	return []Action{
		{ID: "system.security_updates", Group: Outage, NoUndo: true, Look: lookUpdates, Apply: applyUpdates, Check: checkUpdates},
		{ID: "packages.exploited", Group: Outage, NoUndo: true, Look: lookUpdates, Apply: applyUpdates, Check: checkUpdates},
		{ID: Reboot, Group: Last, NoUndo: true, Look: func(context.Context, *Host) Plan { return ready(0) }},
	}
}

// The packages of Plesk and its database follow the updates of Plesk.
var pleskPackage = regexp.MustCompile(`(?i)^(psa|plesk|sw-|mariadb|mysql|libmariadb)`)

var aptUpgrade = regexp.MustCompile(`^Inst (\S+) \[[^\]]*\] \(\S+ ([^)]*)\)`)

// aptSecurity lists the installed packages with a security update waiting.
func (h *Host) aptSecurity(ctx context.Context) ([]string, error) {
	out, err := h.Out(ctx, "apt-simulate")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, l := range strings.Split(out, "\n") {
		m := aptUpgrade.FindStringSubmatch(l)
		if m == nil || !strings.Contains(m[2], "-security") && !strings.Contains(m[2], "-Security") || !debPackage.MatchString(m[1]) {
			continue
		}
		if !h.Plesk() || !pleskPackage.MatchString(m[1]) {
			names = append(names, m[1])
		}
	}
	return names, nil
}

var dnfUpdate = regexp.MustCompile(`^\S+\s+\S*Sec\.?\s+(\S+)$`)

func (h *Host) dnfSecurity(ctx context.Context) (int, error) {
	out, err := h.Out(ctx, "dnf-security")
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		m := dnfUpdate.FindStringSubmatch(strings.TrimSpace(l))
		if m != nil && (!h.Plesk() || !pleskPackage.MatchString(m[1])) {
			seen[m[1]] = true
		}
	}
	return len(seen), nil
}

func (h *Host) securityUpdates(ctx context.Context) (int, error) {
	if h.Debian() {
		names, err := h.aptSecurity(ctx)
		return len(names), err
	}
	return h.dnfSecurity(ctx)
}

func lookUpdates(ctx context.Context, h *Host) Plan {
	if !h.Debian() && !h.RedHat() {
		return blocked("system_unknown")
	}
	n, err := h.securityUpdates(ctx)
	if err != nil {
		return blocked("packages_unreadable")
	}
	for path, need := range map[string]uint64{"/var": 1 << 30, "/usr": 1 << 30, "/boot": 150 << 20} {
		if free, ok := h.Free(h.abs(path)); ok && free < need {
			return blocked("disk_low")
		}
	}
	if n == 0 {
		return already()
	}
	return ready(n)
}

func applyUpdates(ctx context.Context, t *Tx) error {
	if t.Debian() {
		if t.OK(ctx, "dpkg-audit") {
			if out, _ := t.Out(ctx, "dpkg-audit"); strings.TrimSpace(out) != "" {
				return reasonError("packages_broken")
			}
		}
		if err := t.refresh(ctx); err != nil {
			return err
		}
		names, err := t.aptSecurity(ctx)
		if err != nil {
			return reasonError("packages_unreadable")
		}
		if len(names) == 0 {
			return errNothing
		}
		if err := t.Do(ctx, "apt-upgrade", names...); err != nil {
			return reasonError("install_failed")
		}
		return nil
	}
	id := "dnf-upgrade"
	if t.Plesk() {
		id = "dnf-upgrade-plesk"
	}
	if err := t.Do(ctx, id); err != nil {
		return reasonError("install_failed")
	}
	return nil
}

func checkUpdates(ctx context.Context, h *Host) error {
	if n, err := h.securityUpdates(ctx); err != nil || n > 0 {
		return reasonError("updates_left")
	}
	return nil
}

// NeedsReboot tells whether the system asks for a restart.
func (h *Host) NeedsReboot(ctx context.Context) bool {
	if h.Exists("/run/reboot-required") || h.Exists("/var/run/reboot-required") {
		return true
	}
	if !h.RedHat() {
		return false
	}
	res, err := h.Run.Run(ctx, "needs-restarting")
	return err == nil && res.ExitCode == 1
}

// FailedUnits counts the services down, for the first look.
func (h *Host) FailedUnits(ctx context.Context) (int, bool) {
	m := h.failedUnits(ctx)
	return len(m), m != nil
}
