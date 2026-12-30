package collectors

import (
	"context"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"agent/internal/collect"
	"agent/internal/safefs"
)

// How people log in to their mailboxes. DIGEST-MD5, CRAM-MD5 and APOP need a
// password the server can read again: they always fail for a hashed one, even
// when it is right. An answer that is not understood is left out: unknown.

var (
	mechanismName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	mechList      = regexp.MustCompile(`(?im)^[ \t]*mech_list[ \t]*:[ \t]*(\S.*?)[ \t]*\r?$`)
)

// weakMechanisms lists the challenge-response mechanisms among those offered;
// ok is false when the list is empty or is not one.
func weakMechanisms(list string) (weak []string, ok bool) {
	on := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == ',' }) {
		if !mechanismName.MatchString(w) {
			return nil, false
		}
		on[w] = true
	}
	weak = []string{}
	for _, w := range []string{"digest-md5", "cram-md5", "apop"} {
		if on[w] {
			weak = append(weak, w)
		}
	}
	return weak, len(on) > 0
}

// mailLogins reads what Dovecot and Postfix offer, and whether they accept a
// password without encryption.
func mailLogins(ctx context.Context, d collect.Deps, f map[string]any) {
	var dovecot []string
	dovecotRead := false
	if out, err := run(ctx, d, "doveconf-auth"); err == nil {
		if _, v, found := strings.Cut(string(out), "="); found {
			dovecot, dovecotRead = weakMechanisms(v)
		}
	}
	if dovecotRead {
		f["auth_mechanisms_weak"] = dovecot
	}
	if clear, ok := dovecotCleartext(ctx, d); ok {
		f["imap_cleartext_auth"] = clear
	}
	out, err := run(ctx, d, "postfix-tls")
	if err != nil {
		return
	}
	main := keyValues(out)
	if v, ok := main["smtpd_tls_protocols"]; ok {
		f["tls_protocols"] = v
	}
	only, onlyRead := yesNo(main["smtpd_tls_auth_only"])
	if onlyRead {
		f["smtp_auth_tls_only"] = only
	}
	logins, logsRead := yesNo(main["smtpd_sasl_auth_enable"])
	over, err := run(ctx, d, "postfix-services")
	if err != nil || !onlyRead || !logsRead {
		return
	}
	used, clear := smtpLogins(main, logins, string(over))
	f["smtp_cleartext_auth"] = clear
	switch {
	case !used:
		f["smtp_auth_mechanisms_weak"] = []string{} // no login at all
	case main["smtpd_sasl_type"] == "dovecot":
		if dovecotRead { // Dovecot answers for Postfix
			f["smtp_auth_mechanisms_weak"] = dovecot
		}
	case main["smtpd_sasl_type"] == "cyrus":
		if weak, ok := saslMechanisms(d.FS); ok {
			f["smtp_auth_mechanisms_weak"] = weak
		}
	}
}

// dovecotCleartext reads the setting of Dovecot 2.4, else that of 2.3, which says
// the opposite. The one a version does not know can come back empty, without an error.
func dovecotCleartext(ctx context.Context, d collect.Deps) (clear, ok bool) {
	if out, err := run(ctx, d, "dovecot-allow-cleartext"); err == nil {
		if v, ok := yesNo(string(out)); ok {
			return v, true
		}
	}
	if out, err := run(ctx, d, "dovecot-disable-plaintext"); err == nil {
		if v, ok := yesNo(string(out)); ok {
			return !v, true
		}
	}
	return false, false
}

func yesNo(s string) (v, ok bool) {
	switch strings.TrimSpace(s) {
	case "yes":
		return true, true
	case "no":
		return false, true
	}
	return false, false
}

// smtpLogins says whether a service of Postfix takes logins, and whether one
// takes them without encryption. A service follows main.cf unless master.cf says
// otherwise ("submission/inet/smtpd_sasl_auth_enable = yes").
func smtpLogins(main map[string]string, logins bool, overrides string) (used, clear bool) {
	services := map[string]map[string]string{"smtp/inet": {}}
	for k, v := range keyValues([]byte(overrides)) {
		i := strings.LastIndex(k, "/")
		if i < 0 {
			continue
		}
		if services[k[:i]] == nil {
			services[k[:i]] = map[string]string{}
		}
		services[k[:i]][k[i+1:]] = v
	}
	for _, own := range services {
		get := func(k string) string {
			if v, ok := own[k]; ok {
				return v
			}
			return main[k]
		}
		on := logins
		if v, ok := own["smtpd_sasl_auth_enable"]; ok {
			on = v != "no"
		}
		if !on {
			continue
		}
		used = true
		if get("smtpd_tls_auth_only") != "yes" && get("smtpd_tls_security_level") != "encrypt" && own["smtpd_tls_wrappermode"] != "yes" {
			clear = true
		}
	}
	return used, clear
}

// saslMechanisms reads the line "mech_list" of the Cyrus SASL settings of
// Postfix, and nothing else: the file can hold the password of a database.
// Without this line, every method installed is offered: unknown.
func saslMechanisms(fsys fs.FS) ([]string, bool) {
	files := []string{"etc/sasl2/smtpd.conf", "etc/postfix/sasl/smtpd.conf"}
	if _, err := fs.Stat(fsys, "etc/debian_version"); err == nil {
		files[0], files[1] = files[1], files[0]
	}
	for _, name := range files {
		b, err := safefs.ReadFile(fsys, name, 1<<16)
		if err != nil {
			continue
		}
		m := mechList.FindSubmatch(b)
		if m == nil {
			return nil, false
		}
		return weakMechanisms(string(m[1]))
	}
	return nil, false
}

// mailboxStorage counts the mailboxes by the way Plesk keeps their password.
// The passwords themselves are never asked for.
func mailboxStorage(out []byte) (map[string]any, bool) {
	w := strings.Fields(string(out))
	if len(w) != 4 {
		return nil, false
	}
	var n [4]int
	for i := range w {
		v, err := strconv.Atoi(w[i])
		if err != nil || v < 0 {
			return nil, false
		}
		n[i] = v
	}
	other := n[0] - n[1] - n[2] - n[3]
	if other < 0 {
		return nil, false
	}
	return map[string]any{"total": n[0], "hashed": n[1], "readable": n[2] + n[3], "other": other}, true
}
