package fix

import (
	"context"
	"encoding/json"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"agent/internal/collectors"
	"agent/internal/probe"
	"agent/internal/safefs"
)

// Settings of wp-config.php, on a server without a panel.

func wordpressSettings() []Action {
	is := func(key string, bad bool) func(ctx context.Context, h *Host, s site) bool {
		return func(_ context.Context, h *Host, s site) bool { return h.wpSetting(s.dir, key) == bad }
	}
	return []Action{
		wpFile("wordpress.debug", func(ctx context.Context, h *Host, s site) bool { return h.wpErrorsShown(s) || h.wpLogServed(ctx, s) }, changeWPDebug),
		wpFile("wordpress.file_edit", is("file_edit", true), func(ctx context.Context, t *Tx, s site) error {
			return t.wpConstants(ctx, s, true, [2]string{"DISALLOW_FILE_EDIT", "true"})
		}),
		wpFile("wordpress.auto_updates", is("auto_updates", false), func(ctx context.Context, t *Tx, s site) error {
			return t.wpConstants(ctx, s, false, [2]string{"AUTOMATIC_UPDATER_DISABLED", "false"}, [2]string{"WP_AUTO_UPDATE_CORE", "'minor'"})
		}),
		wpFile("wordpress.config_rights", is("config_readable", true), func(ctx context.Context, t *Tx, s site) error {
			name := collectors.WordPressConfig(t.files(), s.dir)
			_, a, err := t.owned(s.dir, name)
			if err != nil {
				return err
			}
			return t.SiteChange(ctx, s.dir, name, a.Mode&^0o007, func(old []byte) ([]byte, error) { return old, nil })
		}),
	}
}

func wpFile(id string, bad func(ctx context.Context, h *Host, s site) bool, change func(context.Context, *Tx, site) error) Action {
	return siteFix{id: id, change: change,
		find: func(ctx context.Context, h *Host) ([]site, string) {
			if h.Plesk() {
				return nil, "needs_plain"
			}
			var list []site
			for _, s := range h.apps(ctx, "wordpress", func(string) bool { return true }) {
				if !bad(ctx, h, s) {
					continue
				}
				if name := collectors.WordPressConfig(h.files(), s.dir); name == "" {
					s.left = "site_file_unsafe"
				} else if _, _, err := h.owned(s.dir, name); err != nil && s.left == "" {
					s.left = reasonOf(err)
				}
				list = append(list, s)
			}
			return list, ""
		},
		good: func(ctx context.Context, h *Host, s site) bool { return !bad(ctx, h, s) },
	}.action()
}

func (h *Host) wpSetting(dir, key string) any {
	return collectors.WordPressSettings(h.files(), dir)[key]
}

func (h *Host) wpErrorsShown(s site) bool {
	w := collectors.WordPressSettings(h.files(), s.dir)
	return w["debug"] == true && w["debug_shown"] == true
}

var (
	wpLogPath = "wp-content/debug.log"
	wpLogLine = regexp.MustCompile(`(?m)^\[\d{2}-[A-Z][a-z]{2}-\d{4} [\d:]+ [^\]]+\] `)
)

// wpLogServed tells whether anyone can read the errors kept by this WordPress.
func (h *Host) wpLogServed(ctx context.Context, s site) bool {
	if s.left != "" || !h.Exists(s.dir+"/"+wpLogPath) {
		return false
	}
	for _, p := range []probe.Prober{h.Web, h.Plain} {
		if r, err := p.Get(ctx, s.addr, s.domain, s.paths[0]+wpLogPath); err == nil && r.Code == 200 && wpLogLine.Match(r.Body) {
			return true
		}
	}
	return false
}

func changeWPDebug(ctx context.Context, t *Tx, s site) error {
	served := t.wpLogServed(ctx, s)
	if t.wpErrorsShown(s) || served && t.wpSetting(s.dir, "debug") != false {
		if err := t.wpConstants(ctx, s, true, [2]string{"WP_DEBUG", "false"}); err != nil {
			return err
		}
	}
	if !served {
		return nil
	}
	return t.SiteChange(ctx, s.dir, s.dir+"/"+wpLogPath, 0, func([]byte) ([]byte, error) { return nil, errRemove })
}

// wpConstants writes constants of wp-config.php; add is false to change only those already there.
func (t *Tx) wpConstants(ctx context.Context, s site, add bool, set ...[2]string) error {
	return t.SiteChange(ctx, s.dir, collectors.WordPressConfig(t.files(), s.dir), 0, func(code []byte) ([]byte, error) {
		for _, c := range set {
			// Only what turns the updates off: a site that takes them all keeps its choice.
			if v, set := collectors.WordPressConstant(code, c[0]); !add && (!set || (v == "false") != (c[0] == "WP_AUTO_UPDATE_CORE")) {
				continue
			}
			next, ok := collectors.SetWordPressConstant(code, c[0], c[1])
			if !ok {
				return nil, reasonError("site_file_unclear")
			}
			code = next
		}
		return code, nil
	})
}

// Updates, through WP Toolkit: the site is saved first, the former version is the way back.

func wordpressUpdates() []Action {
	return []Action{
		siteFix{id: "wordpress.outdated", group: Outage, change: updateWordPress,
			find: findWordPress(func(_ context.Context, _ *Host, w wpInstance, _ *site) bool { return w.Outdated }),
			good: func(ctx context.Context, h *Host, s site) bool {
				list, ok := h.wordpresses(ctx)
				for _, w := range list {
					if strconv.Itoa(w.ID) == s.id {
						return ok && !w.Outdated
					}
				}
				return false
			}}.action(),
		siteFix{id: "wordpress.vulnerable_extensions", group: Outage, change: updateExtensions,
			find: findWordPress(func(ctx context.Context, h *Host, _ wpInstance, s *site) bool {
				free, other, ok := h.extensions(ctx, s.id)
				if !ok {
					s.left = "wordpress_unreadable"
				} else if len(free) == 0 {
					s.left = "extension_left"
				}
				return !ok || other || len(free) > 0
			}),
			good: func(context.Context, *Host, site) bool { return true }, // WP-CLI fails when an update does
			rest: func(ctx context.Context, h *Host, s site) string {
				if free, other, ok := h.extensions(ctx, s.id); !ok || other || len(free) > 0 {
					return "extension_left"
				}
				return ""
			}}.action(),
	}
}

type wpInstance struct {
	ID       int    `json:"id"`
	Path     string `json:"fullPath"`
	Outdated bool   `json:"outdatedWp"`
	Infected bool   `json:"infected"`
	Broken   bool   `json:"broken"`
}

func (h *Host) wordpresses(ctx context.Context) (list []wpInstance, ok bool) {
	out, err := h.Out(ctx, "wp-list")
	return list, err == nil && decode(out, &list)
}

func findWordPress(want func(context.Context, *Host, wpInstance, *site) bool) func(context.Context, *Host) ([]site, string) {
	return func(ctx context.Context, h *Host) ([]site, string) {
		all, why := h.hosted(ctx)
		if why != "" {
			return nil, why
		}
		found, ok := h.wordpresses(ctx)
		if !ok {
			return nil, "wordpress_unreadable"
		}
		var list []site
		for _, w := range found {
			s := serving(all, strings.Trim(w.Path, "/"))
			s.id = strconv.Itoa(w.ID)
			if len(s.paths) > 0 {
				s.paths = []string{s.paths[0], s.paths[0] + "wp-login.php"}
			}
			if w.Infected {
				s.left = "site_infected"
			} else if w.Broken {
				s.left = "wordpress_unreadable"
			}
			// Nothing is asked to a site that will not be touched.
			if s.left != "" && (w.Outdated || w.Infected || w.Broken) || s.left == "" && want(ctx, h, w, &s) {
				list = append(list, s)
			}
		}
		return list, ""
	}
}

const (
	backupRoom = 2 << 30  // left free whatever the size of the site
	backupMax  = 20 << 30 // a larger site takes too long
	backupList = 500_000  // files looked at
)

// saveSite makes the backup of a site, when the disk can hold it: its owner chooses its size.
func (t *Tx) saveSite(ctx context.Context, s site) error {
	var size uint64
	w, err := safefs.Walk(ctx, t.files(), s.dir, backupList, func(_ string, e fs.DirEntry) error {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			size += uint64(max(info.Size(), 0)) // #nosec G115 -- not negative
		}
		return nil
	})
	out, dberr := t.Out(ctx, "wp-db-size", s.id)
	database, perr := strconv.ParseUint(strings.TrimSpace(wpNumber.FindString(out)), 10, 40)
	if dberr != nil || perr != nil {
		return reasonError("wordpress_unreadable")
	}
	size += database
	if err != nil || w.Unreadable > 0 || size > backupMax {
		return reasonError("site_large")
	}
	if free, ok := t.Free(t.abs("/var/www/vhosts")); !ok || free < backupRoom+2*size {
		return reasonError("disk_low")
	}
	if t.Do(ctx, "wp-backup", s.id) != nil {
		return reasonError("backup_failed")
	}
	return nil
}

var wpNumber = regexp.MustCompile(`(?m)^[0-9]{1,12}\s*$`)

var wpVersion = regexp.MustCompile(`(?m)^[0-9]+\.[0-9]+[0-9A-Za-z.-]{0,30}\s*$`)

func updateWordPress(ctx context.Context, t *Tx, s site) error {
	out, err := t.Out(ctx, "wp-version", s.id)
	version := strings.TrimSpace(wpVersion.FindString(out))
	if err != nil || version == "" {
		return reasonError("wordpress_unreadable")
	}
	if err := t.saveSite(ctx, s); err != nil {
		return err
	}
	// Last first: the former version, then its database.
	if err := t.OnUndo("wp-db-update", s.id); err != nil {
		return err
	}
	if err := t.OnUndo("wp-core-back", s.id, version); err != nil {
		return err
	}
	for _, id := range []string{"wp-core-update", "wp-db-update", "wp-refresh"} {
		if err := t.Do(ctx, id, s.id); err != nil {
			return err
		}
	}
	return nil
}

// text is a string of WP-CLI, which writes null or false when there is none.
type text string

func (x *text) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*x = text(s)
	}
	return nil
}

type extension struct {
	kind    string
	Name    text `json:"name"`
	Version text `json:"version"`
	New     text `json:"update_version"`
	Package text `json:"update_package"`
}

// extensions lists the updates of WordPress.org; other is true when one comes
// from elsewhere: its former version could not be put back.
func (h *Host) extensions(ctx context.Context, id string) (free []extension, other, ok bool) {
	for _, kind := range []string{"plugin", "theme"} {
		var list []extension
		out, err := h.Out(ctx, "wp-"+kind+"s", id)
		if err != nil || !decode(out, &list) {
			return nil, false, false
		}
		for _, e := range list {
			if e.New == "" {
				continue
			}
			e.kind = kind
			if strings.HasPrefix(string(e.Package), "https://downloads.wordpress.org/") && wpArg.MatchString(string(e.Name)) && wpArg.MatchString(string(e.Version)) {
				free = append(free, e)
			} else {
				other = true
			}
		}
	}
	return free, other, true
}

func updateExtensions(ctx context.Context, t *Tx, s site) error {
	list, _, ok := t.extensions(ctx, s.id)
	if !ok {
		return reasonError("wordpress_unreadable")
	}
	if err := t.saveSite(ctx, s); err != nil {
		return err
	}
	done := 0
	for _, e := range list {
		mark := len(t.rec.Steps)
		if err := t.OnUndo("wp-"+e.kind+"-back", s.id, string(e.Name), string(e.Version)); err != nil {
			return err
		}
		if err := t.Do(ctx, "wp-"+e.kind+"-update", s.id, string(e.Name)); err != nil {
			// Often a PHP too old for it: this one stays as it was, the others go on.
			t.j.log("%s: %s: %v", s.name(), e.Name, err)
			if err := t.revertSteps(ctx, t.j, t.rec.Steps[mark:]); err != nil {
				return err
			}
			continue
		}
		done++
	}
	if done == 0 {
		return reasonError("extension_left")
	}
	return nil
}
