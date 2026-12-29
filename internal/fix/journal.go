package fix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The ways back. The list is closed: a journal holding anything else is refused.
const (
	opRestore = "restore" // put the copy back
	opRemove  = "remove"  // delete a file this agent created
	opAside   = "aside"   // rename a folder this agent created
	opSysctl  = "sysctl"  // write the former value of a kernel setting
	opRun     = "run"     // run a command of Commands
	opSite    = "site"    // put the copy of a file of a site back, with the rights of its owner
)

// Step is one way back, recorded before the change it undoes.
type Step struct {
	Op   string `json:"op"`
	Path string `json:"path,omitempty"`
	Copy string `json:"copy,omitempty"`
	// Before and After are the SHA-256 of the file around the change: a file
	// modified since by somebody else is left alone.
	Before string   `json:"before,omitempty"`
	After  string   `json:"after,omitempty"`
	Attrs  *attrs   `json:"attrs,omitempty"`
	Value  string   `json:"value,omitempty"`
	ID     string   `json:"id,omitempty"`
	Args   []string `json:"args,omitempty"`
	Undone bool     `json:"undone,omitempty"`
}

// Record is what happened to one correction.
type Record struct {
	ID     string  `json:"id"`
	State  State   `json:"state"`
	Reason string  `json:"reason,omitempty"`
	Steps  []*Step `json:"steps,omitempty"`
	// Left are the sites not corrected; never sent.
	Left []Left `json:"left,omitempty"`
}

// Left is a site that was not corrected, and why.
type Left struct {
	Site   string `json:"site"`
	Reason string `json:"reason"`
}

// Journal is the memory of one run, kept beside the copies.
type Journal struct {
	Reference string    `json:"reference"`
	Version   string    `json:"version"`
	Lang      string    `json:"lang"`
	Started   time.Time `json:"started"`
	Records   []*Record `json:"records"`

	dir string
}

const journalName = "journal.json"

var referencePattern = regexp.MustCompile(`^REP-[0-9]{4}-[0-9]{3,6}$`)

// ValidReference checks the number of a request, used in the name of a folder.
func ValidReference(s string) bool { return referencePattern.MatchString(s) }

// NewJournal makes the private folder of this run below parent.
func NewJournal(parent, reference, version, lang string, now time.Time) (*Journal, error) {
	if !ValidReference(reference) {
		return nil, errors.New("invalid reference")
	}
	for n := 1; n < 100; n++ {
		dir := filepath.Join(parent, "hostaudit-"+reference)
		if n > 1 {
			dir += "-" + strconv.Itoa(n)
		}
		err := os.Mkdir(dir, 0o700)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		j := &Journal{Reference: reference, Version: version, Lang: lang, Started: now, dir: dir}
		return j, j.save()
	}
	return nil, errors.New("too many folders for this request")
}

// OpenJournal reads the journal of a folder reserved to the administrator.
func OpenJournal(dir string) (*Journal, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is not a private folder", dir)
	}
	if err := safeDir(dir); err != nil {
		return nil, err
	}
	b, _, err := readRegular(filepath.Join(dir, journalName))
	if err != nil {
		return nil, err
	}
	j := &Journal{}
	if err := json.Unmarshal(b, j); err != nil {
		return nil, err
	}
	j.dir = dir
	return j, nil
}

// Dir is the folder of the copies.
func (j *Journal) Dir() string { return j.dir }

func (j *Journal) save() error {
	b, err := json.MarshalIndent(j, "", " ")
	if err != nil {
		return err
	}
	return put(filepath.Join(j.dir, journalName), b, attrs{Mode: 0o600, UID: os.Geteuid(), GID: os.Getegid()})
}

func (j *Journal) record(id string) *Record {
	for _, r := range j.Records {
		if r.ID == id {
			return r
		}
	}
	r := &Record{ID: id}
	j.Records = append(j.Records, r)
	return r
}

// Tx is the only way for a correction to change something.
type Tx struct {
	*Host
	j   *Journal
	rec *Record
	// stop answers true once the administrator asked to stop.
	stop func() bool
}

// note records a way back, on the disk, before the change.
func (t *Tx) note(s *Step) error {
	t.rec.Steps = append(t.rec.Steps, s)
	return t.j.save()
}

// OnUndo adds a command to the way back. The steps are undone last first:
// "reload the service" is recorded before "change its file".
func (t *Tx) OnUndo(id string, args ...string) error {
	return t.note(&Step{Op: opRun, ID: id, Args: args})
}

// Do runs a command that changes something.
func (t *Tx) Do(ctx context.Context, id string, args ...string) error {
	t.sites = nil
	_, err := t.Out(ctx, id, args...)
	return err
}

// Write creates or replaces a settings file, its former content kept.
func (t *Tx) Write(path string, data []byte) error {
	real, err := resolve(t.abs(path))
	if err != nil {
		return err
	}
	if err := safeDir(filepath.Dir(real)); err != nil {
		return err
	}
	old, info, err := readRegular(real)
	if errors.Is(err, fs.ErrNotExist) {
		if err := t.note(&Step{Op: opRemove, Path: real, After: sum(data)}); err != nil {
			return err
		}
		return put(real, data, attrs{Mode: 0o644, UID: os.Geteuid(), GID: os.Getegid()})
	}
	if err != nil {
		return err
	}
	a := attrsOf(real, info)
	if err := t.keep(real, old, a, sum(data)); err != nil {
		return err
	}
	a.MTime = 0
	return put(real, data, a)
}

// Delete moves a file to the folder of the copies.
func (t *Tx) Delete(path string) error {
	real := t.abs(path)
	info, err := os.Lstat(real)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	old, info, err := readRegular(real)
	if err != nil {
		return err
	}
	if err := t.keep(real, old, attrsOf(real, info), ""); err != nil {
		return err
	}
	return os.Remove(real)
}

// keep copies a file to the folder of the run and records how to put it back.
func (t *Tx) keep(real string, old []byte, a attrs, after string) error {
	name := fmt.Sprintf("%s.%d.%s", t.rec.ID, len(t.rec.Steps)+1, filepath.Base(real))
	if err := put(filepath.Join(t.j.dir, name), old, attrs{Mode: 0o600, UID: os.Geteuid(), GID: os.Getegid(), MTime: a.MTime}); err != nil {
		return err
	}
	return t.note(&Step{Op: opRestore, Path: real, Copy: name, Before: sum(old), After: after, Attrs: &a})
}

// Mkdir creates a folder; going back renames it, its content is kept.
func (t *Tx) Mkdir(path string, mode os.FileMode) error {
	real := t.abs(path)
	if err := safeDir(filepath.Dir(real)); err != nil {
		// /var/log is writable by the group of the logs on Ubuntu.
		if info, serr := os.Stat(filepath.Dir(real)); serr != nil || info.Mode().Perm()&0o002 != 0 {
			return err
		}
	}
	// Going back would put aside a folder that was not made here.
	if _, err := os.Lstat(real); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s is already there", real)
	}
	if err := t.note(&Step{Op: opAside, Path: real}); err != nil {
		return err
	}
	if err := os.Mkdir(real, mode); err != nil {
		return err
	}
	// Never by its name: the group of the logs could put a link there meanwhile.
	d, err := os.OpenFile(real, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- folder just made
	if err != nil {
		return err
	}
	defer d.Close()
	info, err := d.Stat()
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s was replaced", real)
	}
	return d.Chmod(mode)
}

var sysctlKey = regexp.MustCompile(`^(net|kernel|fs)(\.[a-z0-9_]+){1,4}$`)

// Sysctl changes a running kernel setting.
func (t *Tx) Sysctl(key, value string) error {
	old, err := t.sysctl(key)
	if err != nil {
		return err
	}
	if err := t.note(&Step{Op: opSysctl, Path: key, Value: old}); err != nil {
		return err
	}
	return t.setSysctl(key, value)
}

func sysctlPath(key string) string { return "/proc/sys/" + strings.ReplaceAll(key, ".", "/") }

func (h *Host) sysctl(key string) (string, error) {
	b, err := os.ReadFile(h.abs(sysctlPath(key))) // #nosec G304 -- keys written in this package
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if _, err := strconv.Atoi(v); err != nil {
		return "", fmt.Errorf("%s: unexpected value", key)
	}
	return v, nil
}

func (h *Host) setSysctl(key, value string) error {
	f, err := os.OpenFile(h.abs(sysctlPath(key)), os.O_WRONLY|os.O_TRUNC, 0) // #nosec G304 -- key checked by the callers
	if err != nil {
		return err
	}
	_, err = f.WriteString(value + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// resolve follows the links of a path (my.cnf is one on Debian), also when
// the file itself is not there yet.
func resolve(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return real, err
	}
	if _, lerr := os.Lstat(path); lerr == nil {
		return "", fmt.Errorf("%s is a broken link", path)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(path)), nil
}

// errModified means that somebody changed the file after the correction.
var errModified = errors.New("modified since the correction")

// commandError is a command of the way back that failed. When the change itself
// had been refused, there is nothing to put back and it fails the same way.
type commandError struct {
	error
	id string
}

func onlyCommands(err error) bool {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return false
	}
	for _, e := range joined.Unwrap() {
		// A service that did not read its former settings again may still run with the new ones.
		if c, ok := e.(commandError); !ok || c.id == "reload" || c.id == "restart" {
			return false
		}
	}
	return true
}

// revert undoes a correction, last step first. It goes on after a failure and
// returns what could not be undone.
func (h *Host) revert(ctx context.Context, j *Journal, r *Record) error {
	return h.revertSteps(ctx, j, r.Steps)
}

func (h *Host) revertSteps(ctx context.Context, j *Journal, steps []*Step) error {
	var errs []error
	for i := len(steps) - 1; i >= 0; i-- {
		s := steps[i]
		if s.Undone {
			continue
		}
		if err := h.undoStep(ctx, j, s); err != nil {
			errs = append(errs, err)
			continue
		}
		s.Undone = true
		if err := j.save(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (h *Host) undoStep(ctx context.Context, j *Journal, s *Step) error {
	switch s.Op {
	case opRestore:
		return restore(j.dir, s)
	case opSite:
		return h.restoreSite(ctx, j.dir, s)
	case opRemove:
		cur, _, err := readRegular(s.Path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if sum(cur) != s.After {
			return fmt.Errorf("%s: %w", s.Path, errModified)
		}
		return os.Remove(s.Path)
	case opAside:
		if _, err := os.Lstat(s.Path); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return os.Rename(s.Path, s.Path+".before-"+strconv.FormatInt(h.Now().Unix(), 10))
	case opSysctl:
		if _, err := strconv.Atoi(s.Value); err != nil || !sysctlKey.MatchString(s.Path) {
			return errors.New("invalid kernel setting in the journal")
		}
		if cur, err := h.sysctl(s.Path); err == nil && cur == s.Value {
			return nil // the change was never made
		}
		return h.setSysctl(s.Path, s.Value)
	case opRun:
		h.sites = nil
		if !undoCommands[s.ID] {
			return fmt.Errorf("%q is not a way back", s.ID)
		}
		if _, err := h.Out(ctx, s.ID, s.Args...); err != nil {
			return commandError{err, s.ID}
		}
		return nil
	default:
		return fmt.Errorf("unknown step %q in the journal", s.Op)
	}
}

func restore(dir string, s *Step) error {
	if s.Attrs == nil || s.Copy != filepath.Base(s.Copy) || !filepath.IsAbs(s.Path) {
		return errors.New("invalid copy in the journal")
	}
	old, _, err := readRegular(filepath.Join(dir, s.Copy))
	if err != nil {
		return err
	}
	if sum(old) != s.Before {
		return fmt.Errorf("the copy of %s is damaged", s.Path)
	}
	cur, _, err := readRegular(s.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if s.After != "" {
			return fmt.Errorf("%s: %w", s.Path, errModified)
		}
	case err != nil:
		return err
	case sum(cur) == s.Before:
		return nil // the change was never made
	case sum(cur) != s.After:
		return fmt.Errorf("%s: %w", s.Path, errModified)
	}
	return put(s.Path, old, *s.Attrs)
}

// log adds a line to the technical log of the run, for a person.
func (j *Journal) log(format string, args ...any) {
	f, err := os.OpenFile(filepath.Join(j.dir, "hostaudit.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- private folder of the run
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s "+format+"\n", append([]any{time.Now().Format(time.RFC3339)}, args...)...)
}
