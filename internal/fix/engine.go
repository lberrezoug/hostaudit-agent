package fix

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// State is what the agent says of one correction.
type State string

const (
	Ready    State = "ready"    // can be corrected
	Already  State = "already"  // nothing to change
	Blocked  State = "blocked"  // left to a person, with a reason
	Running  State = "running"  // started (kept in the journal if the run is cut)
	Done     State = "done"     // changed and checked
	Reverted State = "reverted" // the check failed, the former state is back
	Failed   State = "failed"   // the check failed and the former state could not be put back
	Partial  State = "partial"  // some sites corrected, others left as they were
	Pending  State = "pending"  // the restart of the server, coming
)

// Group orders the corrections: what cuts nothing comes first.
type Group int

const (
	Quiet Group = iota
	Outage
	Last
)

// Plan is what a correction would do on this server.
type Plan struct {
	State  State
	Reason string
	// N is the number shown in the text of the correction (settings, packages).
	N int
	// Detail names the sites, for the screen only.
	Detail string
}

func ready(n int) Plan           { return Plan{State: Ready, N: n} }
func already() Plan              { return Plan{State: Already} }
func blocked(reason string) Plan { return Plan{State: Blocked, Reason: reason} }

// Action is one correction. Look only reads.
type Action struct {
	ID    string
	Group Group
	// NoUndo: the change cannot be undone by the agent.
	NoUndo bool
	Look   func(ctx context.Context, h *Host) Plan
	Apply  func(ctx context.Context, t *Tx) error
	// Check is the control after the change; without it, Look must find
	// nothing left to change.
	Check func(ctx context.Context, h *Host) error
}

// reasonError carries a reason of the closed list to the screen and the platform.
type reasonError string

func (e reasonError) Error() string { return string(e) }

// errNothing: nothing was left to change once the correction started.
var errNothing = errors.New("nothing to change")

func reasonOf(err error) string {
	var r reasonError
	if errors.As(err, &r) {
		return string(r)
	}
	return "change_failed"
}

// Item is a correction asked for, with what was found on the server.
type Item struct {
	Action
	Plan Plan
	// With names the correction whose work also does this one.
	With string
}

// Reboot is the correction that restarts the server: the caller does it, last.
const Reboot = "system.reboot"

// Actions is the closed list of corrections, in the order they are made.
func Actions() []Action {
	var out []Action
	for _, group := range [][]Action{sshActions(), systemActions(), webActions(), mailActions(), siteActions(), databaseActions(), wordpressUpdates(), updateActions()} {
		out = append(out, group...)
	}
	return out
}

// Select looks at the server for each correction asked for. A name the agent
// does not know, or repeated, is returned apart: it is never guessed.
func Select(ctx context.Context, h *Host, ids []string) (items []Item, unknown []string) {
	defer h.remember()()
	asked := map[string]bool{}
	for _, id := range ids {
		asked[id] = true
	}
	updates := ""
	for _, a := range Actions() {
		if !asked[a.ID] {
			continue
		}
		delete(asked, a.ID)
		it := Item{Action: a}
		if a.ID == "packages.exploited" && updates != "" {
			it.With = updates // the same packages, installed once
			it.Plan = items[len(items)-1].Plan
		} else {
			it.Plan = a.Look(ctx, h)
		}
		if a.ID == "system.security_updates" {
			updates = a.ID
		}
		items = append(items, it)
	}
	// A restart is worth it when the system asks for one, or when updates come before it.
	if n := len(items) - 1; n >= 0 && items[n].ID == Reboot && !h.NeedsReboot(ctx) {
		coming := false
		for _, it := range items[:n] {
			coming = coming || it.Group == Outage && it.Plan.State == Ready
		}
		if !coming {
			items[n].Plan = already()
		}
	}
	for _, id := range ids {
		if asked[id] {
			unknown = append(unknown, id)
			delete(asked, id)
		}
	}
	return items, unknown
}

// Result is what is told to the platform: names of the closed lists only.
type Result struct {
	ID     string `json:"id"`
	State  State  `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// Run makes the corrections that are ready, one after the other. A failure
// puts the former state back and the next one goes on.
// Once stop answers true, those left are not started.
func Run(ctx context.Context, h *Host, j *Journal, items []Item, stop func() bool, screen io.Writer, tx Texts) []Result {
	var results []Result
	done := map[string]Result{}
	n := 0
	for _, it := range items {
		res := Result{ID: it.ID, State: it.Plan.State, Reason: it.Plan.Reason}
		switch {
		case it.Plan.State != Ready:
		case stop():
			res.State, res.Reason = Blocked, "stopped"
		case it.ID == Reboot:
		case it.With != "":
			n++
			res.State, res.Reason = done[it.With].State, done[it.With].Reason
			fmt.Fprintln(screen, tx.line(n, it.ID, res))
		default:
			n++
			res = one(ctx, h, j, it.Action, it.Plan, stop)
			fmt.Fprintln(screen, tx.line(n, it.ID, res))
			for _, l := range j.record(it.ID).Left {
				fmt.Fprintf(screen, "        %s : %s\n", printable(l.Site, 80), tx.Reason(l.Reason))
			}
		}
		done[it.ID] = res
		results = append(results, res)
	}
	return results
}

// one makes a correction: change, check, and the way back when it fails.
func one(ctx context.Context, h *Host, j *Journal, a Action, plan Plan, stop func() bool) Result {
	rec := j.record(a.ID)
	rec.State = Running
	if err := j.save(); err != nil {
		return Result{ID: a.ID, State: Blocked, Reason: "no_journal"}
	}
	before := h.failedUnits(ctx)
	err := a.Apply(ctx, &Tx{Host: h, j: j, rec: rec, stop: stop})
	if err == nil {
		err = check(ctx, h, a)
	}
	var sites siteError
	perSite := errors.As(err, &sites)
	if (err == nil || perSite && sites.state == Partial) && h.newFailure(ctx, before) {
		err, perSite = reasonError("service_failed"), false
	}
	switch {
	case perSite: // the sites that failed were put back one by one
		rec.State, rec.Reason = sites.state, sites.reason
	case err == nil:
		rec.State = Done
	case errors.Is(err, errNothing):
		rec.State = Already
	default:
		rec.Reason = reasonOf(err)
		j.log("%s: %v", a.ID, err)
		rec.State = Reverted
		if a.NoUndo {
			rec.State = Failed
		} else if rerr := h.revert(ctx, j, rec); rerr != nil {
			j.log("%s: way back: %v", a.ID, rerr)
			// A command refused both ways: as before when the server says the same as at the start.
			if now := a.Look(ctx, h); !onlyCommands(rerr) || now.State != plan.State || now.Reason != plan.Reason || now.N != plan.N {
				rec.State = Failed
			}
		}
	}
	if err := j.save(); err != nil {
		j.log("%s: journal: %v", a.ID, err)
	}
	return Result{ID: a.ID, State: rec.State, Reason: rec.Reason}
}

func check(ctx context.Context, h *Host, a Action) error {
	if a.Check != nil {
		return a.Check(ctx, h)
	}
	if p := a.Look(ctx, h); p.State != Already {
		return reasonError("check_failed")
	}
	return nil
}

var accountUnit = regexp.MustCompile(`^(user@|user-runtime-dir@)|\.(scope|slice)$`)

// failedUnits are the services down, as systemd sees them.
func (h *Host) failedUnits(ctx context.Context) map[string]bool {
	out, err := h.Out(ctx, "failed-units")
	if err != nil {
		return nil
	}
	m := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		// The sessions of the accounts are not services of the server: any account can make its own fail.
		if f := strings.Fields(l); len(f) > 0 && !accountUnit.MatchString(f[0]) {
			m[f[0]] = true
		}
	}
	return m
}

// newFailure tells whether a service fell since the list was taken. A service
// that systemd starts again by itself is given a few seconds.
func (h *Host) newFailure(ctx context.Context, before map[string]bool) bool {
	if before == nil {
		return false
	}
	h.Sleep(2 * time.Second)
	for try := 0; ; try++ {
		fell := false
		for u := range h.failedUnits(ctx) {
			fell = fell || !before[u]
		}
		if !fell || try == 2 {
			return fell
		}
		h.Sleep(5 * time.Second)
	}
}

// Undo puts the former state back for the corrections done, the last one
// first; ids limits it to some of them.
func Undo(ctx context.Context, h *Host, j *Journal, ids []string, screen io.Writer, tx Texts) (left int) {
	for _, r := range j.Undoable(ids) {
		err := h.revert(ctx, j, r)
		if err != nil {
			left++
			j.log("%s: way back: %v", r.ID, err)
			fmt.Fprintln(screen, tx.undoFailed(r.ID, errors.Is(err, errModified)))
			continue
		}
		r.State = Reverted
		if err := j.save(); err != nil {
			j.log("journal: %v", err)
		}
		fmt.Fprintln(screen, tx.undone(r.ID))
	}
	return left
}

// Undoable lists the corrections that can be undone, the last one first.
func (j *Journal) Undoable(ids []string) []*Record {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []*Record
	for i := len(j.Records) - 1; i >= 0; i-- {
		r := j.Records[i]
		if len(r.Steps) == 0 || r.State == Reverted || r.State == Already || r.State == Blocked || len(want) > 0 && !want[r.ID] {
			continue
		}
		out = append(out, r)
	}
	return out
}
