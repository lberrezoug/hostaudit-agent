package fix

import (
	"regexp"
	"strings"
	"time"

	"agent/internal/runner"
)

const plesk = "/usr/sbin/plesk"

var (
	unitName     = regexp.MustCompile(`^(ssh|sshd|nginx|apache2|httpd)\.service$`)
	numberArg    = regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,6})?$`)
	policyName   = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{1,40}(:[A-Z0-9_-]{1,40}){0,8}$`)
	accountName  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`)
	jailList     = regexp.MustCompile(`^[a-z0-9-]{1,40}(;[a-z0-9-]{1,40}){0,20}$`)
	addressArg   = regexp.MustCompile(`^[0-9a-fA-F.:]{2,45}$`)
	mechanisms   = regexp.MustCompile(`^(PLAIN|LOGIN|DIGEST-MD5|CRAM-MD5|APOP)( (PLAIN|LOGIN|DIGEST-MD5|CRAM-MD5|APOP)){0,4}$`)
	debPackage   = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,80}(:[a-z0-9]{2,10})?$`)
	noninteract  = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}
	pleskExclude = []string{"--exclude=psa*", "--exclude=plesk*", "--exclude=sw-*", "--exclude=MariaDB*", "--exclude=mariadb*"}
)

// packageTime is long on purpose: stopping an installation half-way is worse
// than waiting for it.
const packageTime = 2 * time.Hour

func cmd(id, path string, args ...string) runner.Spec {
	return runner.Spec{ID: id, Path: path, Args: args, Timeout: 2 * time.Minute}
}

func arg(p *regexp.Regexp, s runner.Spec) runner.Spec {
	s.ExtraPattern = p
	return s
}

func long(s runner.Spec) runner.Spec {
	s.Timeout, s.Env = packageTime, noninteract
	return s
}

// ResumeUnit goes on with the audit after the restart of the server, once.
const ResumeUnit = "hostaudit-resume.service"

const databaseVars = "show global variables where Variable_name in ('slow_query_log','long_query_time','innodb_flush_log_at_trx_commit','tmp_table_size','max_heap_table_size')"

// databaseSets are the running settings of the database that may change.
var databaseSets = []string{"slow_query_log", "long_query_time", "innodb_flush_log_at_trx_commit", "tmp_table_size", "max_heap_table_size"}

func databaseCommands() []runner.Spec {
	var out []runner.Spec
	add := func(client, path string, base ...string) {
		out = append(out, cmd(client+"-vars", path, append(append([]string{}, base...), databaseVars)...))
		for _, v := range databaseSets {
			out = append(out, arg(numberArg, cmd(client+"-set-"+v, path, append(append([]string{}, base...), "set global "+v+" = {}")...)))
		}
	}
	add("plesk", plesk, "db", "-Ne")
	for _, c := range []string{"mariadb", "mysql"} {
		add(c, "/usr/bin/"+c, "--protocol=socket", "--host=localhost", "--connect-timeout=10", "-Ne")
	}
	return out
}

// Commands is every command the corrections may run, the only place where
// this agent can change something through a program. None goes through a shell.
func Commands() []runner.Spec {
	systemctl := "/usr/bin/systemctl"
	return append(databaseCommands(), []runner.Spec{
		// Only read.
		cmd("failed-units", systemctl, "--failed", "--no-legend", "--plain"),
		arg(unitName, cmd("unit-active", systemctl, "is-active", "{}")),
		cmd("auditd-active", systemctl, "is-active", "auditd.service"),
		cmd("container", "/usr/bin/systemd-detect-virt", "--container"),
		cmd("sshd-config", "/usr/sbin/sshd", "-T"),
		cmd("sshd-test", "/usr/sbin/sshd", "-t"),
		// _COMM and _UID are set by the journal itself: another account cannot write them.
		cmd("ssh-key-logins", "/usr/bin/journalctl", "--since", "-30d", "--no-pager", "-q", "-o", "short-unix", "-n", "20000", "-g", "^Accepted publickey for ", "_UID=0", "_COMM=sshd", "_COMM=sshd-session"),
		cmd("crypto-policy", "/usr/bin/update-crypto-policies", "--show"),
		arg(accountName, cmd("account", "/usr/bin/getent", "passwd", "{}")),
		cmd("time-state", "/usr/bin/timedatectl", "show", "-p", "CanNTP", "-p", "NTP", "-p", "NTPSynchronized"),
		cmd("nginx-test", "/usr/sbin/nginx", "-t"),
		cmd("apache2-test", "/usr/sbin/apache2ctl", "-t"),
		cmd("httpd-test", "/usr/sbin/httpd", "-t"),
		cmd("db-defaults", "/usr/bin/my_print_defaults", "mysqld", "server", "mariadb", "mariadbd"),
		cmd("needs-restarting", "/usr/bin/needs-restarting", "-r"),
		cmd("apt-simulate", "/usr/bin/apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"),
		cmd("dpkg-audit", "/usr/bin/dpkg", "--audit"),
		cmd("dnf-security", "/usr/bin/dnf", "-q", "updateinfo", "list", "--security"),
		cmd("ip-ban", plesk, "bin", "ip_ban", "--info"),
		cmd("ip-ban-jails", plesk, "bin", "ip_ban", "--jails"),
		cmd("ip-ban-trusted", plesk, "bin", "ip_ban", "--trusted"),
		cmd("mail-options", plesk, "bin", "mailserver", "--info", "options"),
		cmd("mail-spf", plesk, "bin", "mailserver", "--info", "spf"),
		cmd("greylisting", plesk, "bin", "grey_listing", "--info-server"),
		cmd("spamassassin", plesk, "bin", "spamassassin", "--info-server"),
		cmd("server-pref", plesk, "bin", "server_pref", "--show"),
		cmd("doveconf-mechanisms", "/usr/bin/doveconf", "auth_mechanisms"),
		cmd("doveconf", "/usr/bin/doveconf", "-n"),
		cmd("logrotate-test", "/usr/local/psa/logrotate/sbin/logrotate", "-d", "/usr/local/psa/etc/logrotate.conf"),

		// Change something.
		cmd("daemon-reload", systemctl, "daemon-reload"),
		cmd("resume-on", systemctl, "enable", ResumeUnit),
		cmd("resume-off", systemctl, "disable", ResumeUnit),
		cmd("reboot", "/usr/sbin/shutdown", "-r", "+1"),
		arg(unitName, cmd("reload", systemctl, "try-reload-or-restart", "{}")),
		arg(unitName, cmd("restart", systemctl, "try-restart", "{}")),
		arg(policyName, cmd("crypto-policy-set", "/usr/bin/update-crypto-policies", "--set", "{}")),
		cmd("auditd-on", systemctl, "enable", "--now", "auditd.service"),
		cmd("auditd-off", systemctl, "disable", "auditd.service"),
		cmd("auditd-reset", systemctl, "reset-failed", "auditd.service"),
		cmd("auditd-stop", "/usr/sbin/service", "auditd", "stop"), // systemctl refuses to stop it (man auditd)
		cmd("journald-restart", systemctl, "restart", "systemd-journald.service"),
		cmd("journald-tmpfiles", "/usr/bin/systemd-tmpfiles", "--create", "--prefix", "/var/log/journal"),
		cmd("journald-flush", "/usr/bin/journalctl", "--flush"),
		cmd("ntp-on", "/usr/bin/timedatectl", "set-ntp", "true"),
		cmd("ntp-off", "/usr/bin/timedatectl", "set-ntp", "false"),
		long(cmd("apt-update", "/usr/bin/apt-get", "-q", "-o", "DPkg::Lock::Timeout=300", "update")),
		long(cmd("apt-auditd", "/usr/bin/apt-get", "-q", "-y", "-o", "DPkg::Lock::Timeout=300", "--no-remove", "install", "auditd")),
		// Settings files changed by hand are kept (confold); nothing is ever removed.
		long(arg(debPackage, cmd("apt-upgrade", "/usr/bin/apt-get", "-q", "-y", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "--no-remove", "--only-upgrade", "install"))),
		long(cmd("dnf-audit", "/usr/bin/dnf", "-y", "-q", "install", "audit")),
		long(cmd("dnf-upgrade", "/usr/bin/dnf", "-y", "-q", "upgrade", "--security")),
		long(cmd("dnf-upgrade-plesk", "/usr/bin/dnf", append([]string{"-y", "-q", "upgrade", "--security"}, pleskExclude...)...)),
		cmd("ip-ban-on", plesk, "bin", "ip_ban", "--enable"),
		cmd("ip-ban-off", plesk, "bin", "ip_ban", "--disable"),
		arg(numberArg, cmd("ip-ban-period", plesk, "bin", "ip_ban", "--update", "-ban_period", "{}")),
		arg(jailList, cmd("ip-ban-jails-on", plesk, "bin", "ip_ban", "--enable-jails", "{}")),
		arg(jailList, cmd("ip-ban-jails-off", plesk, "bin", "ip_ban", "--disable-jails", "{}")),
		arg(addressArg, cmd("ip-ban-trust", plesk, "bin", "ip_ban", "--add-trusted", "{}")),
		arg(addressArg, cmd("ip-ban-untrust", plesk, "bin", "ip_ban", "--remove-trusted", "{}")),
		cmd("autoupdates-on", plesk, "bin", "server_pref", "--update", "-autoupdates", "true"),
		cmd("autoupdates-off", plesk, "bin", "server_pref", "--update", "-autoupdates", "false"),
		cmd("greylisting-on", plesk, "bin", "grey_listing", "--update-server", "-status", "on"),
		cmd("greylisting-off", plesk, "bin", "grey_listing", "--update-server", "-status", "off"),
		cmd("spf-on", plesk, "bin", "mailserver", "--update-spf", "-spf-status", "true"),
		cmd("spf-off", plesk, "bin", "mailserver", "--update-spf", "-spf-status", "false"),
		arg(numberArg, cmd("spf-behavior", plesk, "bin", "mailserver", "--update-spf", "-spf-behavior", "{}")),
		cmd("dkim-on", plesk, "bin", "mailserver", "--sign-outgoing-mail", "true"),
		cmd("dkim-off", plesk, "bin", "mailserver", "--sign-outgoing-mail", "false"),
		cmd("dmarc-on", plesk, "bin", "mailserver", "--enable-dmarc"),
		cmd("dmarc-off", plesk, "bin", "mailserver", "--disable-dmarc"),
		cmd("spamassassin-on", plesk, "bin", "spamassassin", "--update-server", "-status", "true"),
		cmd("spamassassin-off", plesk, "bin", "spamassassin", "--update-server", "-status", "false"),
		cmd("limits-on", plesk, "bin", "mailserver", "--enable-outgoing-antispam"),
		cmd("limits-off", plesk, "bin", "mailserver", "--disable-outgoing-antispam"),
		arg(numberArg, cmd("limits-mailbox", plesk, "bin", "mailserver", "--set-outgoing-messages-mbox-limit", "{}")),
		cmd("cleartext-off", plesk, "bin", "mailserver", "--allow-plaintext-auth", "false"),
		cmd("cleartext-on", plesk, "bin", "mailserver", "--allow-plaintext-auth", "true"),
		arg(mechanisms, cmd("mechanisms-set", plesk, "bin", "mailserver", "--set-auth-mechanisms", "{}")),
	}...)
}

// undoCommands are the only commands a journal may ask for.
var undoCommands = func() map[string]bool {
	m := map[string]bool{}
	for _, id := range []string{"reload", "restart", "crypto-policy-set", "auditd-off", "auditd-stop", "journald-restart", "ntp-off",
		"ip-ban-off", "ip-ban-period", "ip-ban-jails-off", "ip-ban-untrust", "autoupdates-off", "greylisting-off", "spf-off", "spf-behavior",
		"dkim-off", "dmarc-off", "spamassassin-off", "limits-off", "limits-mailbox", "cleartext-on", "mechanisms-set"} {
		m[id] = true
	}
	for _, s := range databaseCommands() {
		if strings.Contains(s.ID, "-set-") {
			m[s.ID] = true
		}
	}
	return m
}()
