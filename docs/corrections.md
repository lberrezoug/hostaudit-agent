# Corrections

The agent can apply some corrections of an audit. This is a separate command, started by a person as `root` in a
terminal. An audit and the permanent agent never correct anything.

## How it goes

1. The platform prepares a command for one server. Its code works once, for one hour.
2. The agent receives **names** of corrections. It knows them from a closed list; an unknown name is left out.
   Everything it runs or writes is in this repository, in [`internal/fix`](../internal/fix).
3. It reads the server, checks the free space and the services already down, then lists what it will change and
   what it leaves to be done by hand, with the reason.
4. It waits for `yes` (or `oui`). Any other answer, or no terminal, changes nothing.
5. For each correction: copy, change, check. When the check fails, or when a service stops working, the previous
   state is put back and the next correction goes on.
6. It sends the result, then a new audit. Only this audit says that a correction is verified.

When a restart of the server was chosen, it comes last, one minute after the message on the screen
(`shutdown -c` stops it). `Ctrl-C` stops after the correction being made;
a closed connection stops nothing. The audit then starts by itself, once, through a systemd unit that removes itself.

## What it can correct

| Area | Corrections |
|---|---|
| SSH | Refuse passwords, `root` with a key only, remove weak algorithms |
| System | Kernel settings (network and memory), auditd, logs kept on the disk, time synchronisation, tasks of deleted accounts put aside |
| Web server | Hide the version, nginx on every processor |
| Database | Slow query log, safe writing to the disk, larger temporary tables, without a restart |
| Updates | Security updates, then the restart when the system asks for it |
| Plesk | Fail2Ban, automatic updates, greylisting, SPF, DKIM, DMARC, SpamAssassin, outgoing limits, encrypted logins, old login methods of Dovecot and Postfix, mail log retention |
| Sites, with Plesk | Let's Encrypt certificate in place of an expired, expiring or self-signed one, HTTP sent to HTTPS, PHP settings of Performance Booster, version of PHP hidden, protection headers |
| WordPress, with Plesk | Update of WordPress, update of its plugins and themes, through WP Toolkit |
| WordPress, without a panel | `wp-config.php`: errors hidden, code editor blocked, security updates on, rights of the file. A public `debug.log` is put aside |
| Laravel | Debug mode off |

Passwords are refused in SSH only when the system journal shows, in the last 30 days, an administrator who logged in
with a key that is still there and opens a normal session. A key kept for one command, such as a backup, or for one address does not count.
On Red Hat systems, SHA-1 is removed from SSH as a whole, `hmac-sha1` included: very old SSH programs can no longer connect.

### Sites

Each site is opened before and after its change, from the server itself. One that answers worse is put back at once;
the others keep the correction, which is then reported as done in part.

- **Files of a site** (`.env`, `wp-config.php`) are read and written by a second process that has given up `root` for the
  account of the site. A link placed by a hacked site leads nowhere.
- **Certificates** are asked for once. A paid certificate, one shared with other addresses, or a name that does not lead
  to this server is left to be done by hand.
- **HSTS** starts with one day, as browsers remember it. It is never added with a certificate they refuse.
- **WordPress updates** start with a backup by WP Toolkit. Every plugin and theme that has an update on WordPress.org gets
  it; paid ones are left. Going back installs the former versions again and touches no content.
- **Laravel**: the debug mode is turned off in `.env` and in the file kept by `artisan config:cache`.
- `Ctrl-C` stops before the next site. After one hour on a correction, the sites left are reported.

## Going back

Copies and a journal are in `/root/hostaudit-<request>/`, readable by `root` only. The agent stays there:

```bash
/root/hostaudit-<request>/hostaudit-agent undo                 # everything
/root/hostaudit-<request>/hostaudit-agent undo ssh.root_login  # one correction
```

It shows what it will put back and waits for `yes`. A file changed by someone else since is left as it is, and
said so.

**System updates are not undone.** Take a snapshot of the server at the hosting company before installing them.
A package added by a correction (auditd) is stopped, not removed.

Delete the folder when the copies are no longer needed: a copy of `.env` or `wp-config.php` holds passwords.
