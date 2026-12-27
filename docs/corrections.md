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
| Plesk | Fail2Ban, automatic updates, greylisting, SPF, DKIM, DMARC, SpamAssassin, outgoing limits, encrypted logins, mail log retention |

Passwords are refused in SSH only when the system journal shows, in the last 30 days, an administrator who logged in
with a key that is still there and opens a normal session. A key kept for one command, such as a backup, or for one address does not count.
On Red Hat systems, SHA-1 is removed from SSH as a whole, `hmac-sha1` included: very old SSH programs can no longer connect.

## Going back

Copies and a journal are in `/root/hostaudit-<request>/`, readable by `root` only. The agent stays there:

```bash
/root/hostaudit-<request>/hostaudit-agent undo                 # everything
/root/hostaudit-<request>/hostaudit-agent undo ssh.root_login  # one correction
```

It shows what it will put back and waits for `yes`. A file changed by someone else since is left as it is, and
said so.

**Updates are not undone.** Take a snapshot of the server at the hosting company before installing them.
A package added by a correction (auditd) is stopped, not removed.

Delete the folder when the copies are no longer needed.
