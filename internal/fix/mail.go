package fix

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const mailRotation = "/usr/local/psa/etc/logrotate.conf"

func mailActions() []Action {
	return []Action{
		pleskSwitch("panel.autoupdates", "autoupdates-on", "autoupdates-off", "", readPref("autoupdates", "true", "false")),
		pleskSwitch("mail.greylisting", "greylisting-on", "greylisting-off", "", greylisting),
		{ID: "mail.spf", Look: lookSwitch("", spf), Apply: applySPF},
		pleskSwitch("mail.dkim", "dkim-on", "dkim-off", "", mailOption("DKIM Sign Outgoing Mail")),
		pleskSwitch("mail.dmarc", "dmarc-on", "dmarc-off", "", mailOption("DMARC Policy")),
		pleskSwitch("mail.spamassassin", "spamassassin-on", "spamassassin-off", "spamassassin_missing", spamassassin),
		{ID: "mail.outgoing_limits", Look: lookSwitch("", mailOption("Limits on outgoing email messages")), Apply: applyLimits},
		pleskSwitch("mail.cleartext_auth", "cleartext-off", "cleartext-on", "", cleartextRefused),
		{ID: "mail.weak_auth_mechanisms", Look: lookMechanisms, Apply: applyMechanisms},
		{ID: "mail.hashed_auth_conflict", Look: lookMechanisms, Apply: applyMechanisms}, // the same change, asked for another reason
		{ID: "mail.log_coverage", Look: lookRotation, Apply: applyRotation},
	}
}

// reader reads a switch of Plesk; known is false when the answer is not one.
type reader func(ctx context.Context, h *Host) (on, known bool)

// pleskSwitch turns a setting of Plesk on, with its opposite as the way back.
func pleskSwitch(id, on, off, missing string, read reader) Action {
	return Action{ID: id, Look: lookSwitch(missing, read), Apply: func(ctx context.Context, t *Tx) error {
		if err := t.OnUndo(off); err != nil {
			return err
		}
		if err := t.Do(ctx, on); err != nil {
			return reasonError("plesk_refused")
		}
		return nil
	}}
}

func lookSwitch(missing string, read reader) func(context.Context, *Host) Plan {
	if missing == "" {
		missing = "plesk_unreadable"
	}
	return func(ctx context.Context, h *Host) Plan {
		if !h.Plesk() {
			return blocked("needs_plesk")
		}
		on, known := read(ctx, h)
		switch {
		case !known:
			return blocked(missing)
		case on:
			return already()
		}
		return ready(0)
	}
}

func (h *Host) pairs(ctx context.Context, id string) map[string]string {
	out, err := h.Out(ctx, id)
	if err != nil {
		return nil
	}
	kv := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			if _, seen := kv[strings.TrimSpace(k)]; !seen {
				kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return kv
}

func between(v, on, off string) (bool, bool) { return v == on, v == on || v == off }

func readPref(key, on, off string) reader {
	return func(ctx context.Context, h *Host) (bool, bool) {
		return between(h.pairs(ctx, "server-pref")[key], on, off)
	}
}

func mailOption(key string) reader {
	return func(ctx context.Context, h *Host) (bool, bool) {
		return between(h.pairs(ctx, "mail-options")[key], "on", "off")
	}
}

func spf(ctx context.Context, h *Host) (bool, bool) {
	return between(h.pairs(ctx, "mail-spf")["SPF spam protection"], "on", "off")
}

func stateIn(id string, re *regexp.Regexp, on, off string) reader {
	return func(ctx context.Context, h *Host) (bool, bool) {
		out, err := h.Out(ctx, id)
		m := re.FindStringSubmatch(out)
		if err != nil || m == nil {
			return false, false
		}
		return between(m[1], on, off)
	}
}

var (
	greylisting  = stateIn("greylisting", regexp.MustCompile(`Grey listing checking\s+(\S+)`), "enabled", "disabled")
	spamassassin = stateIn("spamassassin", regexp.MustCompile(`(?m)^Status\s+(\S+)`), "true", "false")
)

// cleartextRefused: "on" means that passwords in clear are refused.
func cleartextRefused(ctx context.Context, h *Host) (bool, bool) {
	out, err := h.Out(ctx, "doveconf")
	if err != nil || out == "" {
		return false, false
	}
	smtp, err := h.Out(ctx, "postfix-tls-only")
	if smtp = strings.TrimSpace(smtp); err != nil || (smtp != "yes" && smtp != "no") {
		return false, false
	}
	return smtp == "yes" && !strings.Contains(out, "auth_allow_cleartext = yes") && !strings.Contains(out, "disable_plaintext_auth = no"), true
}

// spfBehaviors are the numbers of the modes of Plesk, by the start of their name.
var spfBehaviors = []struct{ text, number string }{
	{"Only create Received-SPF headers", "1"}, {"Use temporary error notices", "2"}, {`Reject mail when SPF resolves to "fail"`, "3"},
	{`Reject mail when SPF resolves to "softfail"`, "4"}, {`Reject mail when SPF resolves to "neutral"`, "5"}, {`Reject mail when SPF does not resolve to "pass"`, "6"},
}

// applySPF turns the check on without refusing any mail.
func applySPF(ctx context.Context, t *Tx) error {
	mode := t.pairs(ctx, "mail-spf")["SPF checking mode"]
	if err := t.OnUndo("spf-off"); err != nil {
		return err
	}
	for _, b := range spfBehaviors {
		if strings.HasPrefix(mode, b.text) && b.number != "1" {
			if err := t.OnUndo("spf-behavior", b.number); err != nil {
				return err
			}
		}
	}
	if err := t.Do(ctx, "spf-behavior", "1"); err != nil {
		return reasonError("plesk_refused")
	}
	if err := t.Do(ctx, "spf-on"); err != nil {
		return reasonError("plesk_refused")
	}
	return nil
}

const (
	mailboxLimit     = "20"
	mailboxLimitName = "The number of outgoing messages from a mailbox (per hour)."
)

func applyLimits(ctx context.Context, t *Tx) error {
	if err := t.OnUndo("limits-off"); err != nil {
		return err
	}
	if err := t.Do(ctx, "limits-on"); err != nil {
		return reasonError("plesk_refused")
	}
	// Plesk shows the limits only once they are on.
	old := t.pairs(ctx, "mail-options")[mailboxLimitName]
	if _, err := strconv.Atoi(old); err != nil {
		return nil // the limit of Plesk is kept
	}
	if old == mailboxLimit {
		return nil
	}
	if err := t.OnUndo("limits-mailbox", old); err != nil {
		return err
	}
	return t.Do(ctx, "limits-mailbox", mailboxLimit)
}

// authMechanisms reads the ways to log in to the mailboxes, in the order kept by
// Plesk: those of Dovecot, then those that only Postfix still offers.
func (h *Host) authMechanisms(ctx context.Context) (list string, weak int, ok bool) {
	out, err := h.Out(ctx, "doveconf-mechanisms")
	_, v, found := strings.Cut(out, "=")
	list = strings.ToUpper(strings.Join(strings.Fields(v), " "))
	if err != nil || !found || !mechanisms.MatchString(list) {
		return "", 0, false
	}
	smtp, ok := h.saslMechanisms()
	if !ok {
		return "", 0, false
	}
	for _, m := range smtp {
		if !slices.Contains(strings.Fields(list), m) {
			list += " " + m
		}
	}
	if !mechanisms.MatchString(list) {
		return "", 0, false
	}
	for _, m := range strings.Fields(list) {
		if m != "PLAIN" && m != "LOGIN" {
			weak++
		}
	}
	return list, weak, true
}

var mechList = regexp.MustCompile(`(?im)^[ \t]*mech_list[ \t]*:[ \t]*(\S.*?)[ \t]*\r?$`)

// saslMechanisms reads what Postfix offers: this line only, as the file can hold a password.
func (h *Host) saslMechanisms() ([]string, bool) {
	name := "/etc/sasl2/smtpd.conf"
	if h.Debian() {
		name = "/etc/postfix/sasl/smtpd.conf"
	}
	b, err := h.Read(name)
	if err != nil {
		return nil, false
	}
	m := mechList.FindSubmatch(b)
	if m == nil {
		return nil, false
	}
	return strings.Fields(strings.ToUpper(string(m[1]))), true
}

func lookMechanisms(ctx context.Context, h *Host) Plan {
	if !h.Plesk() {
		return blocked("needs_plesk")
	}
	_, weak, ok := h.authMechanisms(ctx)
	switch {
	case !ok:
		return blocked("plesk_unreadable")
	case weak == 0:
		return already()
	}
	return ready(weak)
}

func applyMechanisms(ctx context.Context, t *Tx) error {
	old, _, ok := t.authMechanisms(ctx)
	if !ok {
		return reasonError("plesk_unreadable")
	}
	if err := t.OnUndo("mechanisms-set", old); err != nil {
		return err
	}
	if err := t.Do(ctx, "mechanisms-set", "PLAIN LOGIN"); err != nil {
		return reasonError("plesk_refused")
	}
	return nil
}

// The mail log of Plesk: files kept, and their size in MB.
const (
	keepFiles = 10
	keepSize  = 50
)

var (
	mailBlock  = regexp.MustCompile(`(?m)^/var/log/maillog\.processed[ \t]*\{[^}]*\}`)
	rotateLine = regexp.MustCompile(`(?m)^([ \t]*rotate[ \t]+)([0-9]+)[ \t]*$`)
	sizeLine   = regexp.MustCompile(`(?m)^([ \t]*size[ \t]+)([0-9]+)M[ \t]*$`)
)

func (h *Host) rotation() (file []byte, at []int, rotate, size int, ok bool) {
	file, err := h.Read(mailRotation)
	if err != nil || file == nil {
		return nil, nil, 0, 0, false
	}
	at = mailBlock.FindIndex(file)
	if at == nil {
		return nil, nil, 0, 0, false
	}
	r, s := rotateLine.FindSubmatch(file[at[0]:at[1]]), sizeLine.FindSubmatch(file[at[0]:at[1]])
	if r == nil || s == nil {
		return nil, nil, 0, 0, false
	}
	rotate, _ = strconv.Atoi(string(r[2]))
	size, _ = strconv.Atoi(string(s[2]))
	return file, at, rotate, size, true
}

func lookRotation(_ context.Context, h *Host) Plan {
	if !h.Plesk() {
		return blocked("needs_plesk")
	}
	_, _, rotate, size, ok := h.rotation()
	switch {
	case !ok:
		return blocked("rotation_own_rules")
	case rotate >= keepFiles && size >= keepSize:
		return already()
	}
	if free, known := h.Free(h.abs("/var/log")); !known || free < 2<<30 {
		return blocked("disk_low")
	}
	return ready(0)
}

func applyRotation(ctx context.Context, t *Tx) error {
	file, at, rotate, size, ok := t.rotation()
	if !ok {
		return reasonError("rotation_own_rules")
	}
	block := rotateLine.ReplaceAll(file[at[0]:at[1]], []byte("${1}"+strconv.Itoa(max(rotate, keepFiles))))
	block = sizeLine.ReplaceAll(block, []byte("${1}"+strconv.Itoa(max(size, keepSize))+"M"))
	out := append(append(append([]byte{}, file[:at[0]]...), block...), file[at[1]:]...)
	if err := t.Write(mailRotation, out); err != nil {
		return err
	}
	if !t.OK(ctx, "logrotate-test") {
		return reasonError("config_refused")
	}
	return nil
}
