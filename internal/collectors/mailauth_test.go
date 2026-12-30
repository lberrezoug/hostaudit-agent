package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"agent/internal/collect"
	"agent/internal/runner"
)

func TestWeakMechanisms(t *testing.T) {
	for in, want := range map[string]string{
		"plain login digest-md5 cram-md5 apop": "[digest-md5 cram-md5 apop] true",
		"PLAIN LOGIN DIGEST-MD5 CRAM-MD5":      "[digest-md5 cram-md5] true",
		"plain login apop":                     "[apop] true",
		"PLAIN LOGIN":                          "[] true",
		"plain, scram-sha-256":                 "[] true",
		"":                                     "[] false",
		"{ plain = yes }":                      "[] false",
	} {
		got, ok := weakMechanisms(in)
		if s := fmt.Sprint(got, ok); s != want {
			t.Errorf("%q: %s, want %s", in, s, want)
		}
	}
}

// logins runs mailLogins on the answers of a server; one left out is a command that fails.
func logins(t *testing.T, answers map[string]string, files map[string]string) map[string]any {
	t.Helper()
	res := map[string]runner.Result{}
	for k, v := range answers {
		res[k] = runner.Result{Stdout: []byte(v)}
	}
	fsys := fstest.MapFS{}
	for k, v := range files {
		fsys[k] = &fstest.MapFile{Data: []byte(v)}
	}
	f := map[string]any{}
	mailLogins(context.Background(), collect.Deps{FS: fsys, Run: runner.NewFake(res)}, f)
	return f
}

const cyrusMain = "smtpd_tls_protocols = TLSv1.2\nsmtpd_tls_auth_only = no\nsmtpd_tls_security_level = may\nsmtpd_sasl_auth_enable = yes\nsmtpd_sasl_type = cyrus\n"

func TestMailLogins(t *testing.T) {
	const redhat, debian = "etc/sasl2/smtpd.conf", "etc/postfix/sasl/smtpd.conf"
	for name, c := range map[string]struct {
		answers, files map[string]string
		want           string
	}{
		"Plesk on AlmaLinux, Dovecot 2.4, all offered": {
			map[string]string{"doveconf-auth": "auth_mechanisms = plain login digest-md5 cram-md5 apop\n", "dovecot-allow-cleartext": "yes\n", "postfix-tls": cyrusMain, "postfix-services": "smtps/inet/smtpd_tls_wrappermode = yes\n"},
			map[string]string{redhat: "sql_passwd: secret\nmech_list: PLAIN LOGIN DIGEST-MD5 CRAM-MD5\n"},
			"dovecot=[digest-md5 cram-md5 apop] postfix=[digest-md5 cram-md5] imap=true smtp=true"},
		"Dovecot 2.3 says the opposite": {
			map[string]string{"doveconf-auth": "auth_mechanisms = plain login\n", "dovecot-allow-cleartext": "\n", "dovecot-disable-plaintext": "yes\n", "postfix-tls": strings.Replace(cyrusMain, "only = no", "only = yes", 1), "postfix-services": ""},
			map[string]string{redhat: "mech_list: PLAIN LOGIN\n"},
			"dovecot=[] postfix=[] imap=false smtp=false"},
		"only Postfix still offers them, Debian first": {
			map[string]string{"doveconf-auth": "auth_mechanisms = plain login\n", "dovecot-disable-plaintext": "no\n", "postfix-tls": cyrusMain, "postfix-services": ""},
			map[string]string{redhat: "mech_list: PLAIN\n", debian: "MECH_LIST: plain digest-md5\r\n", "etc/debian_version": "13"},
			"dovecot=[] postfix=[digest-md5] imap=true smtp=true"},
		"empty answers are not good answers": {
			map[string]string{"doveconf-auth": "", "dovecot-allow-cleartext": "", "dovecot-disable-plaintext": "\n", "postfix-tls": "", "postfix-services": ""},
			map[string]string{redhat: "mech_list: PLAIN\n"},
			"dovecot=<nil> postfix=<nil> imap=<nil> smtp=<nil>"},
		"commands that fail": {nil, nil, "dovecot=<nil> postfix=<nil> imap=<nil> smtp=<nil>"},
		"no mech_list: every method installed": {
			map[string]string{"doveconf-auth": "auth_mechanisms = plain\n", "postfix-tls": cyrusMain, "postfix-services": ""},
			map[string]string{redhat: "pwcheck_method: auxprop\n#mech_list: PLAIN\n"},
			"dovecot=[] postfix=<nil> imap=<nil> smtp=true"},
		"Dovecot answers for Postfix, encrypted submission": {
			map[string]string{"doveconf-auth": "auth_mechanisms = plain cram-md5\n", "postfix-tls": "smtpd_tls_auth_only = no\nsmtpd_tls_security_level = may\nsmtpd_sasl_auth_enable = no\nsmtpd_sasl_type = dovecot\n", "postfix-services": "submission/inet/smtpd_sasl_auth_enable = yes\nsubmission/inet/smtpd_tls_security_level = encrypt\n"},
			nil, "dovecot=[cram-md5] postfix=[cram-md5] imap=<nil> smtp=false"},
		"Postfix takes no login": {
			map[string]string{"postfix-tls": "smtpd_tls_auth_only = no\nsmtpd_sasl_auth_enable = no\nsmtpd_sasl_type = cyrus\n", "postfix-services": ""},
			nil, "dovecot=<nil> postfix=[] imap=<nil> smtp=false"},
	} {
		f := logins(t, c.answers, c.files)
		if got := fmt.Sprintf("dovecot=%v postfix=%v imap=%v smtp=%v", f["auth_mechanisms_weak"], f["smtp_auth_mechanisms_weak"], f["imap_cleartext_auth"], f["smtp_cleartext_auth"]); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", name, got, c.want)
		}
		if b, _ := json.Marshal(f); strings.Contains(string(b), "secret") {
			t.Errorf("%s: a password left the file: %s", name, b)
		}
	}
}

func TestMailboxStorage(t *testing.T) {
	if n, ok := mailboxStorage([]byte("131\t10\t120\t1\n")); !ok || fmt.Sprint(n) != "map[hashed:10 other:0 readable:121 total:131]" {
		t.Errorf("%v %v", n, ok)
	}
	if n, ok := mailboxStorage([]byte("5\t1\t2\t1\n")); !ok || n["other"] != 1 {
		t.Errorf("%v", n)
	}
	for _, bad := range []string{"", "\n", "crypt\t10\nsym\t121", "1\t2\t0\t0", "NULL\tNULL\tNULL\tNULL", "-1 0 0 0", "1 2 3"} {
		if n, ok := mailboxStorage([]byte(bad)); ok {
			t.Errorf("%q: %v", bad, n)
		}
	}
	for _, c := range runner.Allowlist() {
		if s := strings.ToLower(strings.Join(c.Args, " ")); strings.Contains(s, "accounts") && strings.Contains(s, "password") {
			t.Errorf("%s asks for passwords", c.ID)
		}
	}
}
