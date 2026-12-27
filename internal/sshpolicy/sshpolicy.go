// Package sshpolicy reads the algorithms that the Red Hat family 8 gives to
// SSH on its command line. "sshd -T" does not know them there: it answers with
// the defaults of OpenSSH, not with what the running server offers.
package sshpolicy

import (
	"regexp"
	"strings"
)

// Files read: the policy of the system, and the settings of the service, which
// may cancel it with an empty CRYPTO_POLICY= line.
const (
	PolicyFile  = "etc/crypto-policies/back-ends/opensshserver.config"
	ServiceFile = "etc/sysconfig/sshd"
)

var (
	assigned = regexp.MustCompile(`(?m)^\s*CRYPTO_POLICY=['"]?([^'"\n]*)`)
	options  = regexp.MustCompile(`(?:^|\s)-o(Ciphers|MACs|KexAlgorithms)=(\S+)`)
)

// Apply replaces the algorithms of kv, read from "sshd -T", by those of the
// command line of the service. On other systems the policy file is included by
// sshd_config (no CRYPTO_POLICY= line) and kv is left as it is.
func Apply(kv map[string]string, policy, service []byte) {
	line := ""
	// Read in this order by the service: the last value wins.
	for _, b := range [][]byte{policy, service} {
		if all := assigned.FindAllSubmatch(b, -1); len(all) > 0 {
			line = string(all[len(all)-1][1])
		}
	}
	for _, m := range options.FindAllStringSubmatch(line, -1) {
		kv[strings.ToLower(m[1])] = m[2]
	}
}
