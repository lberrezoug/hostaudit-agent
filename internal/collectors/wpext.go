package collectors

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"agent/internal/privacy"
	"agent/internal/safefs"
)

const (
	maxSiteExtensions = 300  // plugins or themes of one site
	maxExtensionFiles = 60   // PHP files looked at in the folder of one plugin
	maxFolder         = 2000 // entries of one folder
	extensionHeader   = 8192 // WordPress reads the header in the first 8 KB
)

const headerStart = `^(?:[ \t]*<\?[Pp][Hh][Pp])?[ \t/*#@]*`

var (
	extensionNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	extensionVersionRe = regexp.MustCompile(`^\d{1,8}(\.\d{1,8}){0,4}([-.]?[A-Za-z][A-Za-z0-9]{0,15}([.-]?[A-Za-z0-9]{1,16}){0,3})?$`)
	// As get_file_data() of WordPress reads them. Without (?i), which takes a "long s"
	// for an s in Go but not in PHP: a false version could be read before the real one.
	pluginNameRe    = regexp.MustCompile(`(?m)` + headerStart + `[Pp][Ll][Uu][Gg][Ii][Nn] [Nn][Aa][Mm][Ee]:[ \t]*(\S.*)$`)
	headerVersionRe = regexp.MustCompile(`(?m)` + headerStart + `[Vv][Ee][Rr][Ss][Ii][Oo][Nn]:(.*)$`)
)

// extensionBudget bounds the work for all the sites of a server.
type extensionBudget struct{ entries, files int }

func newExtensionBudget() *extensionBudget { return &extensionBudget{entries: 4000, files: 20_000} }

// share is what one site may use: it does not take the part of the others.
func (b *extensionBudget) share() *extensionBudget {
	return &extensionBudget{entries: min(b.entries, 600), files: min(b.files, 4000)}
}

func (b *extensionBudget) spent() bool { return b.entries <= 0 || b.files <= 0 }

// wpExtensions adds the plugins and themes of a WordPress, with their versions.
// Whether one is switched on is kept in the database, which is not read. A list
// that is absent, or marked "extensions_partial", is not known to be complete.
func wpExtensions(ctx context.Context, fsys fs.FS, dir string, w map[string]any, moved bool, all *extensionBudget) {
	left := all.share()
	before := *left
	content := dir + "/wp-content/"
	plugins, whole := wpFolder(ctx, fsys, content+"plugins", left, pluginsIn)
	always, wholeAlways := wpFolder(ctx, fsys, content+"mu-plugins", left, mustUse)
	themes, wholeThemes := wpFolder(ctx, fsys, content+"themes", left, themesIn)
	all.entries -= before.entries - left.entries
	all.files -= before.files - left.files
	if plugins = append(plugins, always...); (whole && wholeAlways) || len(plugins) > 0 {
		w["plugins"] = plugins
	}
	if wholeThemes || len(themes) > 0 {
		w["themes"] = themes
	}
	if moved || !whole || !wholeAlways || !wholeThemes {
		w["extensions_partial"] = true
	}
}

// extension is one plugin or theme; an empty version was not read.
type extension struct{ name, version string }

// finder returns the extensions that one entry of a folder holds; whole is false when some may be missing.
type finder func(fsys fs.FS, dir string, e fs.DirEntry, left *extensionBudget) (found []extension, whole bool)

// wpFolder lists the extensions of one folder; whole is false when some may be missing.
func wpFolder(ctx context.Context, fsys fs.FS, dir string, left *extensionBudget, find finder) (list []any, whole bool) {
	list = []any{}
	entries, err := safefs.ReadDir(fsys, dir, maxFolder)
	if err != nil {
		return list, errors.Is(err, fs.ErrNotExist) && safefs.IsRealDir(fsys, path.Dir(dir))
	}
	whole = true
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || (!e.IsDir() && !e.Type().IsRegular() && e.Type()&fs.ModeSymlink == 0) {
			continue
		}
		if ctx.Err() != nil || len(list) >= maxSiteExtensions || left.spent() {
			return list, false
		}
		found, all := find(fsys, dir, e, left)
		whole = whole && all
		for _, x := range found {
			left.entries--
			w := map[string]any{"name": hiddenText}
			if extensionNameRe.MatchString(x.name) {
				w["name"] = siteText("name", x.name)
			}
			if x.version != "" {
				w["version"] = x.version
			}
			list = append(list, w)
		}
	}
	return list, whole
}

func isLink(e fs.DirEntry) bool { return e.Type()&fs.ModeSymlink != 0 }

func phpName(name string) (string, bool) { return strings.CutSuffix(name, ".php") }

// pluginsIn: a file with a header, or a folder that holds such files. WordPress takes
// each of these files for a plugin; the first one bears the name of the folder.
func pluginsIn(fsys fs.FS, dir string, e fs.DirEntry, left *extensionBudget) ([]extension, bool) {
	name := e.Name()
	base, php := phpName(name)
	switch {
	case isLink(e): // installed, but its files are elsewhere: the version is unknown
		return []extension{{name: base}}, true
	case !e.IsDir() && !php:
		return nil, true
	case !e.IsDir():
		head, err := extensionHead(fsys, dir+"/"+name, left)
		if err != nil {
			return []extension{{name: base}}, true
		}
		if !pluginNameRe.Match(head) {
			return nil, true
		}
		return []extension{{base, headerVersion(head)}}, true
	}
	entries, err := safefs.ReadDir(fsys, dir+"/"+name, maxFolder)
	left.files -= 1 + len(entries)/50
	if err != nil {
		return []extension{{name: name}}, false
	}
	// The file named like the folder first: it is the plugin itself, the others came with it.
	sort.SliceStable(entries, func(i, _ int) bool { return entries[i].Name() == name+".php" })
	var found []extension
	unread := false
	read := 0
	for _, f := range entries {
		file, php := phpName(f.Name())
		if !php || f.IsDir() || strings.HasPrefix(file, ".") {
			continue
		}
		if read++; read > maxExtensionFiles || left.files <= 0 {
			unread = true
			break
		}
		head, err := extensionHead(fsys, dir+"/"+name+"/"+f.Name(), left)
		if err != nil {
			unread = true // perhaps a plugin
		} else if pluginNameRe.Match(head) {
			found = append(found, extension{file, headerVersion(head)})
		}
	}
	switch {
	case len(found) == 0 && unread:
		found = []extension{{name: name}}
	case len(found) == 1 || (len(found) > 1 && found[0].name == name):
		found[0].name = name
	case len(found) > 1: // which one is the plugin of that name cannot be told
		found = append([]extension{{name: name}}, found...)
	}
	return found, !unread
}

// mustUse: every PHP file at the root of mu-plugins runs, with or without a header.
func mustUse(fsys fs.FS, dir string, e fs.DirEntry, left *extensionBudget) ([]extension, bool) {
	base, php := phpName(e.Name())
	if !php || e.IsDir() {
		return nil, true
	}
	head, err := extensionHead(fsys, dir+"/"+e.Name(), left)
	if err != nil {
		return []extension{{name: base}}, true
	}
	if harmless(fsys, dir+"/"+e.Name()) {
		return nil, true
	}
	return []extension{{base, headerVersion(head)}}, true
}

// themesIn: a folder with a style.css, or a folder of such folders.
func themesIn(fsys fs.FS, dir string, e fs.DirEntry, left *extensionBudget) ([]extension, bool) {
	if isLink(e) {
		return []extension{{name: e.Name()}}, true
	}
	if !e.IsDir() {
		return nil, true
	}
	theme := func(folder, name string) (extension, bool) {
		head, err := extensionHead(fsys, folder+"/style.css", left)
		return extension{name, headerVersion(head)}, !errors.Is(err, fs.ErrNotExist)
	}
	folder := dir + "/" + e.Name()
	if x, is := theme(folder, e.Name()); is {
		return []extension{x}, true
	}
	entries, err := safefs.ReadDir(fsys, folder, maxFolder)
	left.files -= 1 + len(entries)/50
	if err != nil {
		return nil, false
	}
	var found []extension
	for _, sub := range entries {
		if !sub.IsDir() {
			continue
		}
		if left.files <= 0 || len(found) >= maxSiteExtensions {
			return found, false
		}
		if x, is := theme(folder+"/"+sub.Name(), sub.Name()); is {
			found = append(found, x)
		}
	}
	return found, true
}

// extensionHead reads the part of a file where WordPress looks for the header.
func extensionHead(fsys fs.FS, name string, left *extensionBudget) ([]byte, error) {
	left.files--
	f, err := safefs.Open(fsys, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, extensionHeader))
	return bytes.ReplaceAll(b, []byte("\r"), []byte("\n")), err
}

// headerVersion returns the version of a header, or "" when it is not one.
func headerVersion(head []byte) string {
	m := headerVersionRe.FindSubmatch(head)
	if m == nil {
		return ""
	}
	v := string(m[1])
	for _, end := range []string{"*/", "?>"} {
		v, _, _ = strings.Cut(v, end)
	}
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if !extensionVersionRe.MatchString(v) || privacy.Leaks("version", v) {
		return ""
	}
	return v
}
