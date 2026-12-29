package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/collectors"
	"agent/internal/fix"
	"agent/internal/probe"
	"agent/internal/runner"
	"agent/internal/safefs"
	"agent/internal/upload"
)

// fixEnv carries what the corrections need, so tests can replace it.
type fixEnv struct {
	Self   string
	Parent string // the folder of each request is made there (/root)
	Resume string // private folder of the audit that follows a restart
	Units  string // folder of the systemd units
	Host   *fix.Host
	Audit  func(args []string, stdout, stderr io.Writer) int
	Client func(platform string) (*upload.Client, error)
	Getenv func(string) string
	IsRoot func() bool
	// Terminal opens the screen and keyboard of the administrator.
	Terminal func() (io.ReadWriteCloser, error)
	LockPath string
	Now      func() time.Time
	Sleep    func(time.Duration)
	Name     string // name of this server
}

func hostFix(self string) fixEnv {
	name, _ := os.Hostname()
	// Reserved to root everywhere; on Red Hat, SELinux lets systemd start a program from libexec.
	resume := "/usr/lib/hostaudit-resume"
	if info, err := os.Lstat("/usr/libexec"); err == nil && info.IsDir() {
		resume = "/usr/libexec/hostaudit-resume"
	}
	ip, _, _ := strings.Cut(os.Getenv("SSH_CONNECTION"), " ")
	return fixEnv{
		Self: self, Parent: "/root", Resume: resume, Units: "/etc/systemd/system",
		Host: fix.NewHost(ip), Client: upload.New, Getenv: os.Getenv,
		Audit: func(a []string, o, e io.Writer) int {
			return audit(a, o, e, auditEnv{Run: runner.New(runner.Allowlist()), FS: safefs.NewRoot("/"), Modules: collectors.Modules(), Probe: probe.NewLocal()})
		},
		IsRoot:   func() bool { return os.Geteuid() == 0 },
		Terminal: func() (io.ReadWriteCloser, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) },
		LockPath: "/root/.hostaudit.lock", Now: time.Now, Sleep: time.Sleep, Name: name,
	}
}

// maxFixes is more than the closed list will ever hold.
const maxFixes = 100

var fixName = regexp.MustCompile(`^[a-z0-9_]{1,30}\.[a-z0-9_]{1,40}$`)

// fixReport is what the platform is told: names and states, nothing read on the server.
type fixReport struct {
	Reference string       `json:"reference"`
	State     string       `json:"state"` // cancelled, rebooting or finished
	Folder    string       `json:"folder"`
	Fixes     []fix.Result `json:"fixes"`
}

// fixCommand makes the corrections chosen on the platform. Everything it does
// is shown first and waits for one "yes" typed on the terminal: without a
// terminal, nothing changes.
func fixCommand(args []string, stderr io.Writer, env fixEnv) int {
	fl := flag.NewFlagSet("fix", flag.ContinueOnError)
	fl.SetOutput(stderr)
	platform := fl.String("platform", "", "https:// address of the platform")
	code := strings.ToUpper(strings.TrimSpace(env.Getenv("FIX_CODE")))
	if fl.Parse(args) != nil || *platform == "" || fl.NArg() > 0 || !codePattern.MatchString(code) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if !env.IsRoot() {
		fmt.Fprintln(stderr, "run it as root")
		return 2
	}
	// All of this is checked before the code is spent.
	tty, err := env.Terminal()
	if err != nil {
		fmt.Fprintln(stderr, "no terminal: corrections need an answer typed by a person, nothing was changed")
		return 2
	}
	defer tty.Close()
	release, ok := lockRun(env.LockPath)
	if !ok {
		fmt.Fprintln(stderr, "another audit or correction is running on this server: wait for its end")
		return 7
	}
	defer release()
	client, err := env.Client(*platform)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	pub, priv, err := client.NewKey()
	if err != nil {
		fmt.Fprintf(stderr, "cannot make the key of this server: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	enr, err := client.Enroll(ctx, code, pub, buildinfo.Version)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "enrollment failed: %v\n", err)
		return 5
	}
	if enr.Mode != "fix" || !fix.ValidReference(enr.Reference) || len(enr.Fixes) == 0 || len(enr.Fixes) > maxFixes {
		fmt.Fprintln(stderr, "this code is not for corrections: copy the whole command again from the platform")
		return 5
	}
	for _, id := range enr.Fixes {
		if !fixName.MatchString(id) {
			fmt.Fprintln(stderr, "the platform sent an invalid list: nothing was changed")
			return 5
		}
	}
	j, err := fix.NewJournal(env.Parent, enr.Reference, buildinfo.Version, enr.Lang, env.Now())
	if err != nil {
		fmt.Fprintf(stderr, "cannot create the folder of the copies: %v\n", err)
		return 1
	}
	s := &fixSession{env: env, tx: fix.TextsFor(enr.Lang), j: j, resumeState: resumeState{
		Platform: strings.TrimRight(*platform, "/"), KeyID: enr.KeyID, Key: priv, Dir: j.Dir(), Lang: enr.Lang, Deep: enr.Deep,
		Report: fixReport{Reference: enr.Reference, Folder: filepath.Base(j.Dir()), Fixes: []fix.Result{}}}}
	return s.run(tty, enr)
}

// resumeState is kept on the disk only while the server restarts, mode 0600.
type resumeState struct {
	Platform string             `json:"platform"`
	KeyID    string             `json:"key_id"`
	Key      ed25519.PrivateKey `json:"key"`
	Dir      string             `json:"dir"`
	Lang     string             `json:"lang"`
	Deep     bool               `json:"deep"`
	Down     int                `json:"down"` // services down before the restart
	At       time.Time          `json:"at"`
	Report   fixReport          `json:"report"`
}

type fixSession struct {
	resumeState
	env fixEnv
	tx  fix.Texts
	j   *fix.Journal
}

func (s *fixSession) run(tty io.ReadWriter, enr upload.Enrollment) int {
	ctx := context.Background()
	h, say := s.env.Host, s.tx.Say
	fmt.Fprintf(tty, "\nHostAudit %s, %s %s\n%s : %s (%s, %s)\n", buildinfo.Version, say("corrections de la demande", "corrections of request"), enr.Reference,
		say("Serveur", "Server"), s.env.Name, enr.Client, h.System())
	fmt.Fprintln(tty, say("Lecture du serveur, sans rien changer ...", "Reading the server, nothing is changed ..."))
	s.checks(ctx, tty)
	items, unknown := fix.Select(ctx, h, enr.Fixes)
	text, count := s.tx.Show(items, unknown)
	fmt.Fprint(tty, text)
	if count > 0 {
		fmt.Fprintf(tty, "\n%s %s\n", say("Copies gardées dans", "Copies kept in"), s.j.Dir())
		fmt.Fprintf(tty, say("Tapez « oui » pour lancer %d correction(s), ou Entrée pour tout annuler : ", "Type \"yes\" to make %d correction(s), or Enter to cancel everything: "), count)
		if !readYes(tty) || !s.keepBinary(tty) {
			fmt.Fprintln(tty, say("\nAnnulé : rien n'a changé sur ce serveur.", "\nCancelled: nothing was changed on this server."))
			s.Report.State = "cancelled"
			s.send(tty)
			_ = os.RemoveAll(s.j.Dir()) // made by this run, holds an empty journal only
			removeSelf(s.env.Self, tty)
			return 0
		}
	} else {
		fmt.Fprintln(tty, say("\nRien à changer.", "\nNothing to change."))
		s.keepBinary(tty)
	}
	// A closed connection stops nothing; Ctrl-C stops after the correction being made.
	stop := make(chan os.Signal, 8)
	signal.Notify(stop, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGTSTP)
	defer signal.Stop(stop)
	screen := &patient{to: tty, log: s.logFile()}
	defer screen.close()
	fmt.Fprintln(screen)
	stopped := false
	asked := func() bool {
		for {
			select {
			case sig := <-stop:
				if !stopped && (sig == syscall.SIGINT || sig == syscall.SIGTERM) {
					stopped = true
					fmt.Fprintln(screen, say("Arrêt demandé : les corrections suivantes ne sont pas faites.", "Stop asked: the next corrections are not made."))
				}
			default:
				return stopped
			}
		}
	}
	results := fix.Run(ctx, h, s.j, items, asked, screen, s.tx)
	for _, id := range unknown {
		results = append(results, fix.Result{ID: id, State: fix.Blocked, Reason: "unknown_fix"})
	}
	s.Report.Fixes = results
	s.summary(screen, results)
	if at := rebootAt(items); at >= 0 {
		if asked() {
			s.Report.Fixes[at].State, s.Report.Fixes[at].Reason = fix.Blocked, "stopped"
		} else if s.reboot(ctx, screen, at) {
			return 0
		}
	}
	return s.finish(screen)
}

// checks shows what matters before the answer; nothing here blocks.
func (s *fixSession) checks(ctx context.Context, tty io.Writer) {
	h, say := s.env.Host, s.tx.Say
	line := func(ok bool, text string) {
		mark := "ok "
		if !ok {
			mark = " ! "
		}
		fmt.Fprintf(tty, "  %s %s\n", mark, text)
	}
	if at, who, ok := h.KeyLogin(ctx); !ok {
		line(false, say("aucune connexion SSH par clé vue en 30 jours", "no SSH connection with a key seen in 30 days"))
	} else {
		line(true, say("connexion SSH par clé vue le ", "SSH connection with a key seen on ")+at.Format("2006-01-02 15:04")+" ("+who+")")
	}
	if free, ok := h.Free(s.env.Parent); ok {
		line(free > 1<<30, fmt.Sprintf(say("place libre : %d Go", "free room: %d GB"), free>>30))
	}
	if n, ok := h.FailedUnits(ctx); ok {
		line(n == 0, fmt.Sprintf(say("services en panne avant de commencer : %d", "services down before starting: %d"), n))
	}
}

const answerTime = 15 * time.Minute

func flushInput(f *os.File) {
	c, err := f.SyscallConn()
	if err != nil {
		return
	}
	const tcflsh, tciflush = 0x540B, 0
	_ = c.Control(func(fd uintptr) { _, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, tcflsh, tciflush) })
}

// readYes reads one line: only the whole word starts the corrections.
func readYes(tty io.Reader) bool {
	if f, ok := tty.(*os.File); ok {
		flushInput(f)                                     // what was typed or pasted before the question is no answer
		_ = f.SetReadDeadline(time.Now().Add(answerTime)) // the other audits of this server wait meanwhile
	}
	line, err := bufio.NewReader(io.LimitReader(tty, 200)).ReadString('\n')
	if err != nil {
		return false
	}
	word := strings.ToLower(strings.Trim(strings.TrimSpace(line), "«»\"  "))
	return word == "oui" || word == "yes"
}

// patient writes on the screen and in the log; a closed screen stops nothing.
type patient struct {
	to  io.Writer
	log *os.File
}

func (p *patient) Write(b []byte) (int, error) {
	_, _ = p.to.Write(b)
	if p.log != nil {
		_, _ = p.log.Write(b)
	}
	return len(b), nil
}

func (p *patient) close() {
	if p.log != nil {
		_ = p.log.Close()
	}
}

func (s *fixSession) logFile() *os.File {
	f, err := os.OpenFile(filepath.Join(s.Dir, "hostaudit.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil
	}
	return f
}

const keptName = "hostaudit-agent"

// keepBinary moves this program beside the copies: it is the one that undoes.
// Without it, nothing is corrected.
func (s *fixSession) keepBinary(screen io.Writer) bool {
	kept := filepath.Join(s.Dir, keptName)
	err := os.Rename(s.env.Self, kept)
	if err != nil { // on another disk
		if err = copyFile(s.env.Self, kept, 0o700); err == nil {
			_ = os.Remove(s.env.Self)
		}
	}
	if err != nil {
		fmt.Fprintf(screen, "%s: %v\n", s.tx.Say("programme non gardé avec les copies", "program not kept with the copies"), err)
	}
	return err == nil
}

func (s *fixSession) summary(screen io.Writer, results []fix.Result) {
	n := map[fix.State]int{}
	for _, r := range results {
		n[r.State]++
	}
	fmt.Fprintf(screen, s.tx.Say("\n%d faite(s), %d annulée(s), %d en échec, %d déjà en place, %d à la main.\n", "\n%d done, %d undone, %d failed, %d already in place, %d by hand.\n"),
		n[fix.Done], n[fix.Reverted], n[fix.Failed], n[fix.Already], n[fix.Blocked])
	if len(s.j.Undoable(nil)) > 0 {
		fmt.Fprintf(screen, "%s\n  %s undo\n", s.tx.Say("Pour tout remettre comme avant, sauf les mises à jour du système :", "To put everything back, except the system updates:"), filepath.Join(s.Dir, keptName))
	}
}

// rebootAt finds the restart among the corrections asked for, or -1.
func rebootAt(items []fix.Item) int {
	for i, it := range items {
		if it.ID == fix.Reboot && it.Plan.State == fix.Ready {
			return i
		}
	}
	return -1
}

// resumeTime is shorter than the life of the key on the platform.
const resumeTime = 6 * time.Hour

const resumeUnit = `[Unit]
Description=HostAudit audit after the restart
After=network-online.target multi-user.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=%s resume
Nice=10
TimeoutStartSec=6h
ExecStopPost=/bin/rm -f %s

[Install]
WantedBy=multi-user.target
`

// reboot plans the restart of the server in one minute. The audit then starts
// by itself, once. It returns false when the server is not restarted.
func (s *fixSession) reboot(ctx context.Context, screen io.Writer, at int) bool {
	res, say := &s.Report.Fixes[at], s.tx.Say
	if !s.env.Host.NeedsReboot(ctx) {
		res.State, res.Reason = fix.Already, "reboot_not_needed"
		fmt.Fprintln(screen, say("Aucun redémarrage n'est demandé par le système.", "The system asks for no restart."))
		return false
	}
	for _, r := range s.Report.Fixes {
		if r.State == fix.Failed && (r.ID == "system.security_updates" || r.ID == "packages.exploited") {
			res.State, res.Reason = fix.Blocked, "reboot_stopped"
			fmt.Fprintln(screen, s.tx.Reason(res.Reason))
			return false
		}
	}
	res.State, res.Reason = fix.Pending, ""
	s.Report.State = "rebooting"
	s.Down, _ = s.env.Host.FailedUnits(ctx)
	if err := s.prepareResume(ctx); err != nil {
		fmt.Fprintln(screen, err)
		s.dropResume(ctx)
		res.State, res.Reason = fix.Blocked, "reboot_refused"
		return false
	}
	s.send(screen)
	if !s.env.Host.OK(ctx, "reboot") {
		s.dropResume(ctx)
		res.State, res.Reason = fix.Blocked, "reboot_refused"
		fmt.Fprintln(screen, s.tx.Reason(res.Reason))
		return false
	}
	fmt.Fprintln(screen, say("Le serveur redémarre dans 1 minute. L'audit se lancera tout seul ensuite.\nPour l'empêcher : shutdown -c",
		"The server restarts in 1 minute. The audit then starts by itself.\nTo prevent it: shutdown -c"))
	return true
}

func (s *fixSession) prepareResume(ctx context.Context) error {
	if err := os.Mkdir(s.env.Resume, 0o700); err != nil {
		return err
	}
	s.At = s.env.Now()
	b, err := json.Marshal(s.resumeState)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(s.env.Resume, "state.json"), b, 0o600); err != nil {
		return err
	}
	bin := filepath.Join(s.env.Resume, keptName)
	if err := copyFile(filepath.Join(s.Dir, keptName), bin, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(s.env.Units, fix.ResumeUnit), []byte(fmt.Sprintf(resumeUnit, bin, filepath.Join(s.env.Resume, "state.json"))), 0o644); err != nil { // #nosec G306 -- a systemd unit, readable like the others
		return err
	}
	if !s.env.Host.OK(ctx, "daemon-reload") || !s.env.Host.OK(ctx, "resume-on") {
		return errors.New(s.tx.Say("la reprise après redémarrage n'a pas pu être préparée", "the audit after the restart could not be prepared"))
	}
	return nil
}

// dropState removes the key and the program: without them nothing can resume.
func (s *fixSession) dropState() {
	for _, name := range []string{"state.json", keptName} {
		_ = os.Remove(filepath.Join(s.env.Resume, name))
	}
	_ = os.Remove(s.env.Resume)
}

// dropResume leaves nothing of the audit after the restart: unit, key, program.
func (s *fixSession) dropResume(ctx context.Context) {
	s.dropState()
	s.env.Host.OK(ctx, "resume-off")
	_ = os.Remove(filepath.Join(s.env.Units, fix.ResumeUnit))
	s.env.Host.OK(ctx, "daemon-reload")
}

func copyFile(from, to string, mode os.FileMode) error {
	in, err := os.Open(from) // #nosec G304 -- this very program
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- private folder made by this run
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// finish tells the result, then sends a new audit: only this audit can say
// that a correction is verified.
func (s *fixSession) finish(screen io.Writer) int {
	say := s.tx.Say
	s.Report.State = "finished"
	s.send(screen)
	fmt.Fprintln(screen, say("\nNouvel audit en cours (lecture seule), quelques minutes. Vous pouvez fermer cette connexion.", "\nNew audit running (read-only), a few minutes. You can close this connection."))
	log := io.Writer(io.Discard)
	if f := s.logFile(); f != nil {
		defer f.Close()
		log = f
	}
	out := filepath.Join(s.Dir, "audit.json")
	args := []string{"--out", out}
	if s.Deep {
		args = append(args, "--deep")
	}
	if code := s.env.Audit(args, log, log); code != 0 {
		fmt.Fprintln(screen, say("L'audit a échoué, voir hostaudit.log : lancez-en un depuis la plateforme.", "The audit failed, see hostaudit.log: start one from the platform."))
		return code
	}
	doc, err := os.ReadFile(out) // #nosec G304 -- file made by this process in its private folder
	if err != nil {
		fmt.Fprintln(screen, err)
		return 1
	}
	err = s.retry(func(ctx context.Context, c *upload.Client) error {
		_, err := c.Send(ctx, doc, s.KeyID, s.Key)
		return err
	})
	if err != nil {
		fmt.Fprintf(screen, "%s %s : %v\n", say("Audit non envoyé, gardé dans", "Audit not sent, kept in"), out, err)
		return 6
	}
	_ = os.Remove(out)
	fmt.Fprintln(screen, say("Audit envoyé. Le résultat est sur la plateforme.", "Audit sent. The result is on the platform."))
	return 0
}

// send tells the platform what was done; a failure is only shown: the audit
// that follows says the same thing in the end.
func (s *fixSession) send(screen io.Writer) {
	if err := s.retry(func(ctx context.Context, c *upload.Client) error { return c.Fixes(ctx, s.Report, s.KeyID, s.Key) }); err != nil {
		fmt.Fprintf(screen, "%s : %v\n", s.tx.Say("Résultat non envoyé à la plateforme", "Result not sent to the platform"), err)
	}
}

func (s *fixSession) retry(call func(context.Context, *upload.Client) error) error {
	client, err := s.env.Client(s.Platform)
	if err != nil {
		return err
	}
	for try := 1; ; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		err = call(ctx, client)
		cancel()
		if err == nil || errors.Is(err, upload.ErrRefused) || upload.Definitive(err) || try == 4 {
			return err
		}
		s.env.Sleep(time.Duration(try) * 15 * time.Second)
	}
}

// resumeCommand is started once by systemd after the restart.
func resumeCommand(stderr io.Writer, env fixEnv) int {
	s := &fixSession{env: env}
	b, err := os.ReadFile(filepath.Join(env.Resume, "state.json")) // #nosec G304 -- fixed private folder
	if err != nil {
		s.dropResume(context.Background()) // a unit left by a resume that was cut
		fmt.Fprintln(stderr, "nothing to resume")
		return 2
	}
	if err := json.Unmarshal(b, &s.resumeState); err != nil || len(s.Key) != ed25519.PrivateKeySize {
		fmt.Fprintln(stderr, "the state of the corrections is not readable")
		s.dropResume(context.Background())
		return 1
	}
	s.tx = fix.TextsFor(s.Lang)
	ctx := context.Background()
	// First of all: whatever happens next, it never runs a second time. The unit
	// goes only at the end: once unloaded, systemd forgets its time limit and
	// stops the audit after 90 seconds.
	s.dropState()
	defer s.dropResume(ctx)
	if release, ok := lockRun(env.LockPath); ok {
		defer release()
	}
	// The restart was cancelled, then came for another reason: this audit is no longer expected.
	if age := env.Now().Sub(s.At); age < 0 || age > resumeTime {
		fmt.Fprintln(stderr, "too late after the corrections: no audit")
		return 1
	}
	screen := &patient{to: stderr, log: s.logFile()}
	defer screen.close()
	env.Sleep(60 * time.Second) // the services of the server finish starting
	for i := range s.Report.Fixes {
		if r := &s.Report.Fixes[i]; r.ID == fix.Reboot {
			r.State = fix.Done
			if n, ok := env.Host.FailedUnits(ctx); ok && n > s.Down {
				r.State, r.Reason = fix.Failed, "service_failed"
			}
		}
	}
	return s.finish(screen)
}

// undoCommand puts the former state back, from the folder of a request.
func undoCommand(ids []string, stderr io.Writer, env fixEnv) int {
	if !env.IsRoot() {
		fmt.Fprintln(stderr, "run it as root")
		return 2
	}
	j, err := fix.OpenJournal(filepath.Dir(env.Self))
	if err != nil {
		fmt.Fprintf(stderr, "no corrections to undo here (%v): run the hostaudit-agent of the folder of the request\n", err)
		return 2
	}
	tty, err := env.Terminal()
	if err != nil {
		fmt.Fprintln(stderr, "no terminal: nothing was changed")
		return 2
	}
	defer tty.Close()
	release, ok := lockRun(env.LockPath)
	if !ok {
		fmt.Fprintln(stderr, "another audit or correction is running on this server: wait for its end")
		return 7
	}
	defer release()
	tx := fix.TextsFor(j.Lang)
	list := j.Undoable(ids)
	if len(list) == 0 {
		fmt.Fprintln(tty, tx.Say("Rien à remettre.", "Nothing to put back."))
		return 0
	}
	fmt.Fprintf(tty, "HostAudit %s, %s %s\n%s\n", buildinfo.Version, tx.Say("retour en arrière de la demande", "way back of request"), j.Reference, tx.Say("Sera remis comme avant :", "Will be put back:"))
	for _, r := range list {
		fmt.Fprintf(tty, "   -  %s   [%s]\n", tx.Short(r.ID), r.ID)
	}
	fmt.Fprint(tty, tx.Say("Les mises à jour du système ne sont pas annulées.\nTapez « oui » pour continuer, ou Entrée pour arrêter : ", "System updates are not undone.\nType \"yes\" to go on, or Enter to stop: "))
	if !readYes(tty) {
		fmt.Fprintln(tty, tx.Say("Rien n'a changé.", "Nothing was changed."))
		return 0
	}
	stop := make(chan os.Signal, 8)
	signal.Notify(stop, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGTSTP)
	defer signal.Stop(stop)
	if left := fix.Undo(context.Background(), env.Host, j, ids, &patient{to: tty}, tx); left > 0 {
		return 1
	}
	fmt.Fprintln(tty, tx.Say("Terminé.", "Done."))
	return 0
}
