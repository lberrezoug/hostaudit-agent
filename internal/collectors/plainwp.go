package collectors

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"agent/internal/collect"
	"agent/internal/exposure"
	"agent/internal/safefs"
	"agent/internal/scan"
)

var (
	wpVersionRe = regexp.MustCompile(`(?m)^\s*\$wp_version\s*=\s*['"]([^'"\n]{1,40})['"]\s*;`)
	wpDefineRe  = regexp.MustCompile(`(?i)\bdefine\s*\(\s*['"]([A-Z_]+)['"]\s*,\s*('[^'\n]*'|"[^"\n]*"|[^,;\n]*?)\s*(?:,\s*(?:true|false)\s*)?\)\s*;`)
	wpIncludeRe = regexp.MustCompile(`(?i)\b(?:require|include)(?:_once)?\b([^;]*);`)
	// "if ( ! defined( 'X' ) ) {" or "defined( 'X' ) ||", just before a define.
	wpGuardRe = regexp.MustCompile(`(?i)(?:^|[^\w$])defined\s*\(\s*['"]([A-Z_]+)['"]\s*\)\s*(?:\)\s*\{?|\|\||or)$`)
	// The only constants looked at; DB_HOST is reduced to "on this server or not".
	wpConstants = map[string]bool{"WP_DEBUG": true, "WP_DEBUG_DISPLAY": true, "DISALLOW_FILE_EDIT": true, "DISALLOW_FILE_MODS": true, "AUTOMATIC_UPDATER_DISABLED": true, "WP_AUTO_UPDATE_CORE": true, "DB_HOST": true}
)

// plainWordPress is the "wordpress" section of a server without a control panel.
// The platform compares its plugins and themes with the known flaws.
func plainWordPress(ctx context.Context, d collect.Deps) (map[string]any, error) {
	apps, complete := findApps(ctx, d.FS)
	sites, _ := plainHosted(d.FS)
	insts, probes, unsearched := []any{}, appProbes{}, false
	left := newExtensionBudget()
	for _, a := range apps {
		if a.kind != "wordpress" {
			continue
		}
		w := map[string]any{}
		if b, err := safefs.ReadFile(d.FS, a.dir+"/wp-includes/version.php", 64<<10); err == nil {
			if m := wpVersionRe.FindSubmatch(withoutComments(b)); m != nil {
				if v := siteVersion(string(m[1])); v != "" {
					w["version"] = v
				}
			}
		}
		moved, content := wpSettings(d.FS, a.dir, w)
		wpExtensions(ctx, d.FS, a.dir, w, content, left)
		switch {
		case !uploadsMissing(d.FS, a.dir):
			n, unreadable, ok := phpInUploads(ctx, d.FS, a.dir)
			addUploads(w, n, unreadable, ok)
			unsearched = unsearched || !ok
		case safefs.IsRealDir(d.FS, a.dir+"/wp-content"):
			w["php_in_uploads"] = 0
		}
		if moved && w["php_in_uploads"] == 0 {
			delete(w, "php_in_uploads") // the files sent are kept in another folder
		}
		probeApp(&probes, sites, a, w, exposure.WordPress)
		insts = append(insts, w)
	}
	all := probes.run(ctx, d)
	for _, w := range insts {
		m := w.(map[string]any)
		delete(m, "public_root_ok") // says nothing for WordPress, served from its own folder
		if p, ok := m["web_path"]; ok {
			m["path"] = strings.TrimPrefix(p.(string), "/")
			delete(m, "web_path")
		}
	}
	var notes []string
	if !complete {
		insts = append(insts, map[string]any{"not_searched": true})
		notes = append(notes, "some sites could not be searched to the end for WordPress")
	}
	if unsearched {
		notes = append(notes, "the uploads folder of some WordPress sites could not be searched (a link, or too many files)")
	}
	if !all {
		notes = append(notes, "some WordPress sites were not looked at from the outside: not enough time")
	}
	return map[string]any{"panel": "none", "instances": insts}, collect.Partial(notes...)
}

// wpSettings reads wp-config.php, in the folder of WordPress or in the one above
// (WordPress reads that one when it does not belong to another WordPress). moved
// is true when the files sent may be kept in another folder than wp-content/uploads,
// content when the plugins and themes may be.
func wpSettings(fsys fs.FS, dir string, w map[string]any) (moved, content bool) {
	name := dir + "/wp-config.php"
	b, err := appFile(fsys, dir, "wp-config.php")
	if errors.Is(err, fs.ErrNotExist) {
		up := path.Dir(dir)
		if _, e := fs.Lstat(fsys, up+"/wp-settings.php"); !errors.Is(e, fs.ErrNotExist) {
			return true, true
		}
		name = up + "/wp-config.php"
		b, err = appFile(fsys, up, "wp-config.php")
	}
	if err != nil {
		return true, true
	}
	if readable, sure := readByAll(fsys, name); sure {
		w["config_readable"] = readable
	}
	code := withoutComments(b)
	// Settings kept in another file: what is not defined here may be defined there.
	elsewhere, include := false, len(code)
	for _, m := range wpIncludeRe.FindAllSubmatchIndex(code, -1) {
		if !bytes.Contains(code[m[2]:m[3]], []byte("wp-settings.php")) {
			elsewhere, include = true, min(include, m[0])
		}
	}
	values, twice := map[string]string{}, map[string]bool{}
	depth := braces(code)
	for _, at := range wpDefineRe.FindAllSubmatchIndex(code, -1) {
		k, v := string(code[at[2]:at[3]]), strings.TrimSpace(string(code[at[4]:at[5]]))
		if !wpConstants[k] {
			continue
		}
		// Not certain: two values, a condition (but "if it is not defined yet"), or
		// another file read before, whose value would be the one that counts.
		before := bytes.TrimRight(code[:at[0]], " \t\r\n@")
		if had, seen := values[k]; (seen && had != v) || at[0] > include {
			twice[k] = true
		} else if guard := wpGuardRe.FindSubmatch(before); guard != nil {
			twice[k] = twice[k] || string(guard[1]) != k || depth(at[0]) > 1
		} else if n := len(before); depth(at[0]) > 0 || (n > 0 && !bytes.ContainsRune([]byte(";}p"), rune(before[n-1]))) {
			twice[k] = true
		}
		values[k] = v
	}
	// flag is the value of a constant; known is false when it cannot be told.
	flag := func(k string, unset bool) (on, known bool) {
		v, set := values[k]
		if !set {
			return unset, !elsewhere && !bytes.Contains(code, []byte(k))
		}
		switch strings.ToLower(strings.Trim(v, `'"`)) {
		case "true", "1":
			return true, !twice[k]
		case "false", "0", "":
			// The text 'false' is not false for PHP.
			return strings.ContainsAny(v, `'"`) && strings.EqualFold(strings.Trim(v, `'"`), "false"), !twice[k]
		}
		return false, false
	}
	if on, known := flag("WP_DEBUG", false); known {
		w["debug"] = on
		if shown, sure := flag("WP_DEBUG_DISPLAY", true); on && sure {
			w["debug_shown"] = shown
		}
	}
	noMods, modsKnown := flag("DISALLOW_FILE_MODS", false)
	noEdit, editKnown := flag("DISALLOW_FILE_EDIT", false)
	switch {
	case (noMods && modsKnown) || (noEdit && editKnown):
		w["file_edit"] = false
	case modsKnown && editKnown:
		w["file_edit"] = true
	}
	off, offKnown := flag("AUTOMATIC_UPDATER_DISABLED", false)
	core, set := values["WP_AUTO_UPDATE_CORE"]
	word := strings.ToLower(strings.Trim(core, `'"`))
	coreKnown := !twice["WP_AUTO_UPDATE_CORE"] && ((set && (word == "true" || word == "false" || word == "minor" || word == "beta" || word == "rc")) || (!set && !elsewhere && !bytes.Contains(code, []byte("WP_AUTO_UPDATE_CORE"))))
	switch {
	case (off && offKnown) || (noMods && modsKnown) || (set && coreKnown && word == "false"):
		w["auto_updates"] = false
	case offKnown && modsKnown && coreKnown:
		w["auto_updates"] = true
	}
	if host := values["DB_HOST"]; len(host) > 2 && (host[0] == '\'' || host[0] == '"') && !twice["DB_HOST"] {
		database(w, "mysql", strings.Trim(host, `'"`))
	} else {
		w["database"] = "mysql"
	}
	content = elsewhere || bytes.Contains(code, []byte("WP_CONTENT_DIR"))
	return content || bytes.Contains(code, []byte("UPLOADS")), content || bytes.Contains(code, []byte("WP_PLUGIN_DIR")) || bytes.Contains(code, []byte("WPMU_PLUGIN_DIR"))
}

// braces returns how many blocks are open at a place of a PHP file, outside its strings.
func braces(code []byte) func(int) int {
	open := make([]int, len(code)+1)
	n := 0
	for i := 0; i < len(code); i++ {
		open[i] = n
		switch c := code[i]; c {
		case '\'', '"':
			for i++; i < len(code) && code[i] != c; i++ {
				open[i] = n
				if code[i] == '\\' && i+1 < len(code) {
					i++
					open[i] = n
				}
			}
			if i < len(code) {
				open[i] = n
			}
		case '{':
			n++
		case '}':
			n--
		}
	}
	return func(i int) int { return open[i] }
}

// readByAll tells whether every account of the server can read a file: its own
// right, and that to go through each folder above.
func readByAll(fsys fs.FS, name string) (yes, sure bool) {
	info, err := fs.Lstat(fsys, name)
	if err != nil || !info.Mode().IsRegular() {
		return false, false
	}
	if info.Mode().Perm()&0o004 == 0 {
		return false, true
	}
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		info, err := fs.Lstat(fsys, dir)
		if err != nil {
			return false, false
		}
		if info.Mode().Perm()&0o001 == 0 {
			return false, true
		}
	}
	return true, true
}

// harmless is true for the index.php without code that WordPress and its
// extensions put in a folder so that its list is not shown.
func harmless(fsys fs.FS, name string) bool {
	if path.Base(name) != "index.php" {
		return false
	}
	b, err := safefs.ReadFile(fsys, name, 64<<10)
	return err == nil && (len(b) == 0 || scan.Harmless(b))
}
