package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"agent/internal/runner"
)

func extensions(m fstest.MapFS, moved bool, left *extensionBudget) map[string]any {
	w := map[string]any{}
	wpExtensions(context.Background(), m, "srv/blog", w, moved, left)
	return w
}

func plugin(version string) *fstest.MapFile {
	return text("<?php\n/**\n * Plugin Name: Example\n * Version: " + version + "\n */\n$x = 'Version: 9.9';")
}

func TestWordPressExtensions(t *testing.T) {
	const c = "srv/blog/wp-content/"
	m := fstest.MapFS{
		c + "plugins/index.php":               text("<?php\n// Silence is golden.\n"),
		c + "plugins/hello.php":               plugin("1.7.2"),
		c + "plugins/contact-form/main.php":   plugin("5.9"),
		c + "plugins/contact-form/other.php":  text("<?php // nothing"),
		c + "plugins/shop/shop.php":           plugin("10.0.1-beta.2"),
		c + "plugins/shop/addon.php":          plugin("1.0"),
		c + "plugins/two/a.php":               plugin("1.0"),
		c + "plugins/two/b.php":               plugin("2.0"),
		c + "plugins/one-digit/one-digit.php": text("<?php /* Plugin Name: X\r * Version: 7 */"),
		c + "plugins/odd/odd.php":             plugin("see admin@example.test"),
		c + "plugins/left-over/readme.txt":    text("Version: 3"),
		c + "plugins/linked":                  {Data: []byte("/opt/linked"), Mode: fs.ModeSymlink},
		c + "plugins/for-10.0.0.9/main.php":   plugin("1.0"),
		c + "plugins/late/late.php":           text("<?php " + strings.Repeat(" ", extensionHeader) + "\n/* Plugin Name: Late */"),
		c + "themes/twenty/style.css":         text("/*\nTheme Name: Twenty\nVersion: 1.4\n*/"),
		c + "plugins/pair/pair.php":           plugin("3.0"),
		c + "plugins/pair/hidden.php":         plugin("0.9"),
		c + "plugins/long-s/long-s.php":       text("<?php\n/*\n * Plugin Name: X\n * Ver\u017fion: 99.0\n * Version: 1.0\n */"),
		c + "plugins/pipe.php":                {Mode: fs.ModeNamedPipe},
		c + "mu-plugins/index.php":            text("<?php\n// Silence is golden.\n"),
		c + "mu-plugins/loader.php":           text("<?php require 'x/y.php';"),
		c + "mu-plugins/x/y.php":              plugin("1.0"),
		c + "themes/no-header/style.css":      text("body{}"),
		c + "themes/group/inner/style.css":    text("/*\nTheme Name: Inner\nVersion: 2.0\n*/"),
		c + "themes/no-theme/readme.txt":      text("x"),
		c + "themes/index.php":                text("<?php\n"),
	}
	want := `{"plugins":[{"name":"contact-form","version":"5.9"},{"name":"` + hiddenText + `","version":"1.0"},{"name":"hello","version":"1.7.2"},{"name":"linked"},{"name":"long-s","version":"1.0"},{"name":"odd"},{"name":"one-digit","version":"7"},{"name":"pair","version":"3.0"},{"name":"hidden","version":"0.9"},{"name":"shop","version":"10.0.1-beta.2"},{"name":"addon","version":"1.0"},{"name":"two"},{"name":"a","version":"1.0"},{"name":"b","version":"2.0"},{"name":"loader"}],"themes":[{"name":"inner","version":"2.0"},{"name":"no-header"},{"name":"twenty","version":"1.4"}]}`
	if got := asJSON(t, extensions(m, false, newExtensionBudget())); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestExtensionsThatMayBeMissingAreTold(t *testing.T) {
	m := fstest.MapFS{"srv/blog/wp-content/plugins/a/a.php": plugin("1.0"), "srv/blog/wp-content/plugins/b/b.php": plugin("1.0")}
	if got := asJSON(t, extensions(m, false, newExtensionBudget())); got != `{"plugins":[{"name":"a","version":"1.0"},{"name":"b","version":"1.0"}],"themes":[]}` {
		t.Error(got)
	}
	if extensions(m, true, newExtensionBudget())["extensions_partial"] != true {
		t.Error("content kept in another folder: not told")
	}
	if got := asJSON(t, extensions(m, false, &extensionBudget{entries: 1, files: 100})); got != `{"extensions_partial":true,"plugins":[{"name":"a","version":"1.0"}],"themes":[]}` {
		t.Error(got)
	}
	if got := asJSON(t, extensions(fstest.MapFS{}, false, newExtensionBudget())); got != `{"extensions_partial":true}` {
		t.Error(got)
	}
	linked := fstest.MapFS{"srv/blog/wp-content": {Data: []byte("/opt/c"), Mode: fs.ModeSymlink}}
	if got := asJSON(t, extensions(linked, false, newExtensionBudget())); got != `{"extensions_partial":true}` {
		t.Error(got)
	}
	for i := range maxSiteExtensions + 1 {
		m[fmt.Sprintf("srv/blog/wp-content/plugins/p%d/p.php", i)] = plugin("1.0")
	}
	w := extensions(m, false, newExtensionBudget())
	if len(w["plugins"].([]any)) != maxSiteExtensions || w["extensions_partial"] != true {
		t.Error("the bound is not told")
	}
}

func TestOneSiteDoesNotUseTheShareOfTheOthers(t *testing.T) {
	m := fstest.MapFS{}
	for i := range 400 {
		for j := range 30 {
			m[fmt.Sprintf("srv/blog/wp-content/plugins/p%03d/f%d.php", i, j)] = text("<?php")
		}
	}
	left := newExtensionBudget()
	if w := extensions(m, false, left); w["extensions_partial"] != true {
		t.Error("the bound of a site is not told")
	}
	if left.files < 15_000 {
		t.Errorf("one site used the share of the others: %d left", left.files)
	}
}

func TestExtensionsWithPlesk(t *testing.T) {
	const c = "var/www/vhosts/a.test/httpdocs/"
	d := labDeps(t)
	d.Run = overrideRunner{base: d.Run, out: map[string]runner.Result{
		"wpt-list": {Stdout: []byte(`[{"id":1,"siteUrl":"https://a.test/","version":"6.8.3","fullPath":"/var/www/vhosts/a.test/httpdocs"},{"id":2,"siteUrl":"https://b.test/","version":"6.8.3","fullPath":""}]`)},
	}}
	d.FS = fstest.MapFS{"usr/sbin/plesk": text(""), c + "wp-config.php": text("<?php\nrequire_once ABSPATH . 'wp-settings.php';"), c + "wp-content/plugins/shop/shop.php": plugin("1.0")}
	f, err := WordPress{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	a, b := f["instances"].([]any)[0].(map[string]any), f["instances"].([]any)[1].(map[string]any)
	if got := asJSON(t, []any{a["plugins"], a["themes"], a["extensions_partial"]}); got != `[[{"name":"shop","version":"1.0"}],[],null]` {
		t.Error(got)
	}
	if hasKey(b, "plugins") || b["extensions_partial"] != true {
		t.Error(asJSON(t, b))
	}
}

func FuzzExtensionHeader(f *testing.F) {
	for _, s := range []string{"Version: 1.0", "<?php /* Version: v2.1-rc1 */", "Version: 10.0.0.1", "Version:"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if v := headerVersion(b); v != "" && (len(v) > 120 || strings.ContainsAny(v, " <>\"'&@/\\\n")) {
			t.Errorf("%q", v)
		}
	})
}
