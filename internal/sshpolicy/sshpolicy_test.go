package sshpolicy

import "testing"

func TestTheCommandLineOfTheServiceWins(t *testing.T) {
	policy := []byte("CRYPTO_POLICY='-oCiphers=aes256-ctr,aes128-cbc -oMACs=hmac-sha2-256 -oGSSAPIKexAlgorithms=gss-x -oKexAlgorithms=curve25519-sha256'")
	kv := map[string]string{"ciphers": "default", "macs": "default", "kexalgorithms": "default", "port": "22"}
	Apply(kv, policy, []byte("# CRYPTO_POLICY=\nSSH_USE_STRONG_RNG=0\n"))
	if kv["ciphers"] != "aes256-ctr,aes128-cbc" || kv["macs"] != "hmac-sha2-256" || kv["kexalgorithms"] != "curve25519-sha256" || kv["port"] != "22" {
		t.Fatal(kv)
	}
	// Cancelled by the administrator, or included by sshd_config (Red Hat 9): sshd -T is right.
	for _, c := range [][2]string{{string(policy), "CRYPTO_POLICY=\n"}, {"Ciphers aes256-ctr\n", ""}, {"", ""}} {
		kv = map[string]string{"ciphers": "default"}
		Apply(kv, []byte(c[0]), []byte(c[1]))
		if kv["ciphers"] != "default" {
			t.Fatal(c)
		}
	}
}
