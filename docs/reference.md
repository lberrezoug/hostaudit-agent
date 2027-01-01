# Reference

What the agent reads, its options, the files of the permanent agent and the output.
For an overview, see the [README](../README.md).

## What it checks

The agent first takes a short **inventory** of the server: physical or virtual machine, system family
(Debian/Ubuntu or Red Hat), software that manages part of the server (Plesk, Docker, Imunify, Fail2ban,
cloud-init...), main services and local firewall tools. It then runs the **audit modules** that apply:

| Module | Sections | Runs when |
|---|---|---|
| `system` | `system`, `security`, `hardening`, `integrity` | always |
| `software` | `software`, `containers`, `runtimes`, `datastores` | always; `runtimes` and `datastores` only without a control panel |
| `plesk` | `plesk` | Plesk is installed |
| `backups` | `backups` | always (*) |
| `mail` | `mail` | Postfix is installed (*) |
| `database` | `database` | MariaDB or MySQL is installed (*) |
| `services` | `dns`, `ha`, `logs` | Always |
| `sites` | `wordpress`, `apps`, `exposure`, `web` | Plesk, nginx, Apache or Caddy is installed (*) |

(*) Not when a control panel other than Plesk manages the server (cPanel, DirectAdmin, ISPConfig, HestiaCP,
Zimbra): it writes these settings its own way, and the agent leaves them alone.

| Area | Examples |
|---|---|
| System | OS version, pending security updates, reboot required, disks, memory, time sync, failed services |
| Security | SSH settings and weak algorithms, firewall, Fail2ban, extra root accounts, recent SSH keys, suspicious scheduled tasks, ImunifyAV or Imunify360: date and size of the last full scan, schedule, detections (signature, site, log or not; never the path); refused SSH and panel logins and addresses banned by Fail2ban in the last 24 hours (counters only) |
| Software | names and versions of the installed system packages and which ones come from another repository, so that the platform can compare them with the public lists of vulnerabilities; versions of the main services |
| Containers | Docker: version, accounts that may control it; for each container: name, Compose project, image and tag, age of the image, state, restarts, memory limit, published ports, and whether it runs as `root`, is privileged or can control Docker. Podman is only recognised. Traefik and Caddy: whether their administration is open, and the names of the sites of Caddy. See below |
| Programs in Node.js, Python, Java, Ruby, .NET, Go and Rust | Without a control panel: name, folder, account, ports, version, framework, development mode, debug mode, public package versions. See below |
| Hardening | accounts without password, sudo without password, kernel network and memory settings, SELinux or AppArmor, `/tmp` options, `/etc/ld.so.preload`, programs run or set-user-ID files in temporary folders, persistent logs, auditd (counts and flags only) |
| Integrity (`--deep`) | altered system packages, web shells, PHP hidden in images or placed in upload, image and style folders of websites |
| Plesk | version, license, automatic updates, two-factor authentication of administrators, restriction of the panel to some networks (policy and number of networks, never the addresses), ModSecurity, Advisor |
| Websites | PHP versions and settings, certificates, HTTPS redirect, exposed files, security headers |
| Applications | WordPress (through WP Toolkit), Laravel and Node.js: versions, debug mode, public package versions. Without a control panel: see below |
| Mail | Login methods offered by Dovecot and Postfix, logins accepted without encryption, number of mailboxes with a hashed or a readable password (never the passwords), SPF, DKIM, DMARC, antispam and mail antivirus running (fixed program names: ClamAV, Dr.Web, Kaspersky, SpamAssassin, Rspamd, Amavis), sending limits, open relay, queue, signs of a stolen mailbox, refused logins of the last 24 hours, mail sent by the sites (counters only) |
| Database | MariaDB version, memory settings, accounts without a password, slow query log. Without a control panel: number of accounts open to every address, and of accounts other than the administrator with every right |
| Databases and caches that run | Without a control panel: PostgreSQL, MariaDB, MySQL, Redis, Valkey, MongoDB and Memcached: service, account, ports, version, whether they answer without a password. See below |
| DNS | Zones held by BIND (name, primary or secondary), who may use the server as a resolver, zones that anyone may copy, number of secondary servers (never their addresses or keys) |
| High availability | Plesk high availability and Pacemaker: number of nodes, nodes online, quorum, fencing (never the names of the nodes) |
| Error logs | Web server, PHP and database errors of the last 7 days, counted by kind and by site; no line, address or page is copied |
| Backups | schedules, date and result of the last backup, remote copy |

### Without a control panel

The websites are read from the settings of nginx, Apache and Caddy (name, HTTPS, redirect, certificate; with
`--deep`, the files of their folders), the mail server from `postconf`, and the database on its local
socket as `root`, with the same read-only queries. Of nginx and Apache, the agent also keeps: whether a site
lists the files of a folder, serves a whole branch of the system (`/`, `/etc`, `/home`) or shows its status page
to anyone, whether the version is announced, a few limits, and how many of their settings an account other than
`root` can change. Of PHP: the versions in use, `display_errors`, `expose_php`, OPcache, the size limits, and
for each PHP-FPM pool its name, account and limits. Each HTTPS site is asked once whether it still accepts
TLS 1.0 or 1.1. For certificates, the agent looks for the task that renews them (Certbot, acme.sh).

For each open port, the agent reports the name of the program, its system account and its systemd service, read
from `/proc`. It never reads their environment, which can hold passwords. It looks at command lines for three
things only, and reports none of them: the title PHP-FPM gives its own processes, to measure their memory,
the `artisan` commands of Laravel, to know whether the scheduled tasks and the queue of a site run, and the way
a program in Node.js, Python, Java, Ruby, .NET, Go or Rust was started, to recognise its folder, its framework and a
development tool.

Docker is asked for each field by its name. Its variables, command lines and labels can hold passwords: they are
never read, except the two labels Compose writes for the project and the service. Of the arguments of a container, Docker
only answers whether `--api.insecure` is one of them. The content of a container is not read.

Laravel, Symfony, WordPress and the other Composer projects are looked for in the folders that nginx, Apache and Caddy
serve. For each of them, the agent reports:

- the sites that serve it, its version, the versions of its public packages, and whether files such as `.env` can be downloaded;
- the kind of database (MySQL, PostgreSQL, SQLite) and whether it is on this server; never its address, its name
  or its password;
- Laravel: environment, debug mode, whether Horizon or Telescope answer to anyone when they are installed, whether
  the scheduled tasks and the queue run when the application has some (read from the scheduled tasks, the systemd
  units and the running programs);
- Symfony: environment, debug mode, whether the profiler answers to anyone;
- WordPress: debug mode, automatic updates, editing of the code from the administration, whether every account of
  the server can read `wp-config.php`, whether `wp-content/debug.log` can be downloaded, number of PHP files among the
  uploads.

For each WordPress, with or without a control panel, the agent also lists its plugins and themes: the name of their
folder and their version, read in their header as WordPress does; the files of `mu-plugins`, which always run, are
listed too. Whether a plugin is switched on is kept in the database, which is not read. When a part of them may be kept
elsewhere, or could not be read, the list is marked as incomplete.

The applications in Node.js, Python, Java, Ruby, .NET, Go and Rust are found from the running programs, with or without a
website in front of them. A program in Go or Rust is recognised by what its compiler leaves in its file, which is read, never run. Programs of the system itself and those of containers are left out. For each application,
the agent reports:

- its name, its folder, its systemd service, its account and whether it is `root`, its ports, and the sites of nginx,
  Apache or Caddy that lead to it;
- the version of the language and of the framework (Next.js, Nuxt, NestJS, Express, Fastify, Koa, Django, Flask,
  FastAPI, Tomcat, Spring Boot, Ruby on Rails), and whether they come from a package of the system;
- whether a development tool runs it (`next dev`, `nodemon`, `runserver`, `flask run`, `--reload`...). `NODE_ENV` is read
  only in the systemd unit of the application and the file of variables it names, and nothing else of them; started any other way, it is reported as unknown;
- Django and Flask: whether the debug mode answers to visitors;
- Tomcat: whether the Manager answers to an address other than the server's own. Spring Boot: the internal pages that Actuator
  lists to anyone, by their name; none of them is opened. When such a page answers on the server only and a program whose
  settings are not read (HAProxy, Traefik...) may publish it, this is reported as unknown;
- the versions of the installed packages, except for .NET. Every name is sent as a SHA-256 digest, except the unscoped
  names of a `package-lock.json`, because nothing tells a private package from a public one: the platform recognises
  the public ones, and the others stay a digest. They are read from:
  - Node.js: the files of npm, pnpm and Yarn. Python: the folders of the installed packages;
  - Java: the archives given on the command line, those inside a Spring Boot or `.war` archive, and those of the
    applications of Tomcat. A library that does not tell its group is sent with its own name only. Libraries named by the
    variable `CLASSPATH` or a file of options are not found, and it is reported;
  - Ruby: `Gemfile.lock`; the gems that are not installed are marked as such;
  - Go: the list each program holds since Go 1.18, with the version of Go itself, and which packages of Go and of
    `golang.org/x` are in the program, because a flaw often concerns one of them only;
  - Rust: only the programs built with [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable).

What cannot be told is reported as unknown.

The databases and the caches are found from the running programs as well; those of containers are counted only. What they
hold is never read, nor the names of their databases and accounts. For each of them, the agent reports its service, its
account, its ports, its version, whether the system provides it, and whether another machine can reach it, a firewall left
aside. It learns whether they answer without a password in two ways:

- PostgreSQL: from its settings files (`postgresql.conf`, `pg_hba.conf` and the files they include). Only three settings are
  kept: the place of `pg_hba.conf`, `shared_buffers` and the rights of its local socket. Lines hidden by an earlier one are
  not counted. A file changed since PostgreSQL last read it is judged as it is written. A line that cannot be read makes
  the whole file unknown. The rights of accounts inside the database are not read;
- Redis, Valkey, MongoDB and Memcached: by asking them, from this server only, without any password: `PING`, then `CONFIG GET
  maxmemory` and `INFO server` (Redis, Valkey); `version` (Memcached); `getLog` with `*`, which gives the names of the logs,
  and `buildInfo` (MongoDB). The question goes through the address other machines use too, because the protected mode of Redis
  only refuses those. A server that only accepts TLS is reported as unknown, and the memory limit of Redis is not known when it
  asks for a password.

A server that runs in a network of its own is listed, but whether it can be reached is unknown.

Podman, Docker and virtual machine networks of the server itself do not count as another machine.

For backups, the agent looks for known tools, scheduled tasks and the age of the latest archive in the usual folders; it opens none of them. What only a control
panel knows (mailboxes, subscriptions) is left out, and the inside of Docker containers
is not checked.

## Usage

### Sent to a HostAudit platform

The platform shows a one-line command, with a one-time install code (valid 24 hours):

```bash
curl -fsSL https://<platform>/install | AUDIT_CODE=XXXX-XXXX-XXXX-XXXX sh
```

The script of the platform downloads the published release from GitHub, checks it, then runs
`AUDIT_CODE=<code> /root/hostaudit-agent run --platform https://<platform>`. The code is given in the
environment, never in an address or an argument.

`run` goes on in the background (a new session, out of the terminal): closing the SSH session, by
mistake or after a network cut, stops nothing. The command shows the enrollment, then returns;
`tail -f /root/hostaudit.log` follows the progress (time of each step, sites read during the
deep scan, start and end time, duration). One audit runs at a time. `--foreground` keeps it attached
to the terminal. A deep audit reads every file of every website, however long it takes.

1. The checksum check stops a modified binary before it runs. The platform takes the checksum from the
   release's `SHA256SUMS`, after checking its signature (see [releases.md](releases.md)).
2. The agent makes an Ed25519 key in memory and enrolls it with the code; the code is then spent.
3. It runs the audit, then sends the document gzip-compressed and signed with that key (HTTP message
   signatures, RFC 9421, over the method, the URL and the `Content-Digest` of the body).
4. It removes its temporary directory and its binary. If the platform cannot be reached, the audit is
   kept in `/root/hostaudit.json` (mode 0600) for an import by hand.

The server needs outbound HTTPS to github.com and to the platform; no port is opened.

### Permanent agent

When the code was made for permanent monitoring, the platform says so at enrollment and `run`
installs the agent instead of removing it (root and systemd are needed):

| Path | Content |
|---|---|
| `/usr/local/lib/hostaudit/hostaudit-agent` | the binary (link: `/usr/local/sbin/hostaudit-agent`) |
| `/etc/hostaudit/agent.key` (0600) | the private key of the server, made on the server, never sent |
| `/etc/hostaudit/agent.json` (0600) | address of the platform, key identifier, rhythm |
| `/var/lib/hostaudit/` (0700) | state, lock and `outbox/`, the audits waiting to be sent |
| `/etc/systemd/system/hostaudit-agent.{service,timer}` | the timer |

The timer starts `hostaudit-agent tick` every 5 minutes, at low priority with a ceiling on memory,
processor and duration. Each pass:

1. sends a heartbeat when due (every 5, 15, 30 or 60 minutes): the agent version, the number of
   audits waiting, the times of the last and next audits; nothing about the server. The answer
   carries the rhythm and the orders. The platform can only ask for an audit (with or without the deep
   checks) or for the removal: it cannot make the agent run anything else.
2. runs the full audit when its time has come (daily, every 2 or 3 days, weekly or monthly, at a time
   drawn once in the window chosen on the platform, in server time), and the deep checks weekly,
   monthly or on request. The audit is written in the outbox first.
3. sends what waits in the outbox, oldest first, signed like a one-shot audit; a file is removed only
   once the platform acknowledges it. During a network cut audits wait 48 hours at most (20 files,
   100 MB). An audit the platform refuses, or too large to be sent, is removed.

4. installs a newer release when the platform names one: the agent builds the GitHub addresses
   itself, checks the signature of the release's `SHA256SUMS` with the release key built into the
   binary (as in [releases.md](releases.md)), then the checksum of the binary, and replaces itself. It never
   goes back to an older version; a failed update is tried again after 1 hour, 6 hours, then daily.

If the platform answers that the key is revoked (with a valid signature check on its side), the agent
removes itself. A plain refusal (clock, network, server error) changes nothing.

```bash
hostaudit-agent uninstall
```

stops the timer and removes the binary, the key, the settings, the outbox and the units. It works
without network; the platform is told when it answers.

### Written to a file

Build the binary (see [Development](../README.md#development)), copy it to the server, then:

```bash
install -d -m 700 /root/audit
cp agent-linux-amd64 /root/audit/agent
/root/audit/agent audit --out /root/audit/audit.json --deep
```

| Option | Meaning |
|---|---|
| `--out FILE` | File to write. It must not exist yet; it is created with mode 0600. |
| `--deep` | Adds the slower integrity checks (`dpkg -V`, scan of website files). |
| `--only a,b` | Runs only these collectors: `system`, `security`, `hardening`, `integrity`, `plesk`, `web`, `mail`, `database`, `backups`, `apps`, `exposure`, `wordpress`, `dns`, `ha`, `logs`, `software`, `containers`, `runtimes`, `datastores`. |

`agent version` prints the version. `agent run` takes `--platform`, the code in `AUDIT_CODE` (or `--code`, visible to
other local users in `ps`) and, for tests, `--keep` (the binary is not removed). The binary is removed
even when the enrollment fails: download it again with a new code.

| Exit code | Meaning |
|---|---|
| 0 | File written |
| 1 | File error |
| 2 | Usage error |
| 3 | Refused: personal data or a secret was found (paths printed, never values) |
| 4 | Stopped: the audit exceeded its time limit (no file is left) |
| 5 | `run`: enrollment refused or the platform could not be reached (nothing was audited) |
| 6 | `run`: the audit could not be sent (kept in `/root/hostaudit.json`) |

`agent tick` is the pass started by the timer of a permanent agent, `agent uninstall` removes it. `agent fix`,
`agent resume` and `agent undo` belong to the corrections: see [corrections.md](corrections.md).

Run the audit while the websites have visitors: PHP workers are measured every 5 seconds during the
whole audit, and a site that never runs PHP during that time cannot be measured.

### Removing it

Copy `audit.json` away, then:

```bash
rm -r /root/audit
```

Nothing else of the agent remains on the server.

## Network

To check certificates, exposed files and response headers, the agent connects to each hosted website
on the address it is served from, on the server itself: about twenty GET requests per site, 2 KB read
at most, no redirect followed. A file counts as exposed only when its content is recognised, and that
content is never written. Fail2ban ignores the server's own addresses by default, so these requests
ban no one.

Without a control panel, the agent also sends each application in Python or Java a few GET requests on its own port or
socket, or through its site: a page that does not exist, a file of the Flask debugger, the address of the Tomcat Manager, the index of
Actuator. It reads 16 KB at most, for 5 seconds at most, sends no password and copies nothing of the answers.

## Output

One JSON document, versioned by `schema_version`, with the inventory, the modules that ran, and one
section per collector. Each section has a status (`ok`, `unknown`, `not_applicable`) and its facts.
The inventory only holds fixed names chosen by the agent, plus the system name and version. Examples:

- mail logs are reduced to counters per hosted domain;
- for the applications, only the names and versions of public packages are listed; private packages are
  counted, never named, or sent as a digest when they cannot be told apart;
- known vulnerabilities are not looked up by the agent: the platform compares the versions with its
  own copy of the public databases.
