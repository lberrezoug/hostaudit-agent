package deps

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

func names(r Result) map[string]string {
	out := map[string]string{}
	for _, p := range r.Packages {
		out[p.Name] = p.Version
	}
	return out
}

func TestReadPyPIHidesEveryName(t *testing.T) {
	const at = "srv/a/venv/lib/python3.13/site-packages/"
	fsys := fstest.MapFS{
		at + "Flask_Login-0.6.3.dist-info/METADATA":            {},
		at + "zope.interface-6.0-py3.13.egg-info":              {},
		at + "pip-25.0.dist-info/METADATA":                     {},
		at + "client_secret_app-1.0.dist-info/direct_url.json": {},
		at + "flask_login/__init__.py":                         {},
		at + "odd-1.0;rm.dist-info/METADATA":                   {},
	}
	r := ReadPyPI(fsys, []string{at[:len(at)-1]})
	got := names(r)
	if r.Status != StatusOK || len(got) != 2 || got[HashName("flask-login")] != "0.6.3" || got[HashName("zope-interface")] != "6.0" {
		t.Fatalf("%+v", r)
	}
	if r.Private != 1 || r.Invalid != 1 {
		t.Errorf("private %d, invalid %d", r.Private, r.Invalid)
	}
	if r := ReadPyPI(fsys, nil); r.Status != StatusMissing {
		t.Errorf("no folder: %+v", r)
	}
	if r := ReadPyPI(fsys, []string{"srv/none"}); r.Status != StatusMissing {
		t.Errorf("missing folder: %+v", r)
	}
}

func TestReadNodePrefersWhatIsInstalled(t *testing.T) {
	fsys := fstest.MapFS{
		"a/package-lock.json":               {Data: []byte(`{"lockfileVersion":3,"packages":{"node_modules/qs":{"version":"6.0.0","resolved":"https://registry.npmjs.org/qs/-/qs.tgz"}}}`)},
		"a/node_modules/.package-lock.json": {Data: []byte(`{"lockfileVersion":3,"packages":{"node_modules/qs":{"version":"6.13.0","resolved":"https://registry.npmjs.org/qs/-/qs.tgz"}}}`)},
		"link/node_modules":                 {Mode: fs.ModeSymlink, Data: []byte("/a/node_modules")},
	}
	if got := names(ReadNode(fsys, "a")); got["qs"] != "6.13.0" {
		t.Errorf("%v", got)
	}
	if r := ReadNode(fsys, "link"); r.Status == StatusOK {
		t.Errorf("a link was followed: %+v", r)
	}
	if r := ReadNode(fsys, "none"); r.Status != StatusMissing {
		t.Errorf("%+v", r)
	}
}

func TestReadNodeWithPnpm(t *testing.T) {
	const at = "a/node_modules/.pnpm/"
	fsys := fstest.MapFS{}
	for _, n := range []string{"lodash@4.17.21", "@babel+core@7.24.0_supports-color@8.1.1", "next@15.1.0(react@19.0.0)", "file+..+lib", "node_modules"} {
		fsys[at+n+"/x"] = &fstest.MapFile{}
	}
	r := ReadNode(fsys, "a")
	got := names(r)
	if len(got) != 3 || got[HashName("lodash")] != "4.17.21" || got[HashName("@babel/core")] != "7.24.0" || got[HashName("next")] != "15.1.0" || r.Private != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestReadNodeWithYarn(t *testing.T) {
	classic := `# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.24.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz#abc"

lodash@^4.17.15:
  version "4.17.15"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz#abc"

only-dev@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/only-dev/-/only-dev-1.0.0.tgz#abc"

ours@^1.0.0:
  version "1.0.0"
  resolved "https://npm.customer.test/ours-1.0.0.tgz#abc"
`
	berry := `__metadata:
  version: 8

"lodash@npm:^4.17.15":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
`
	fsys := fstest.MapFS{"c/yarn.lock": {Data: []byte(classic)}, "b/yarn.lock": {Data: []byte(berry)}, "b/node_modules/lodash/x": {}, "bad/yarn.lock": {Data: []byte("x")}}
	for _, n := range []string{"@babel/core", "lodash", "ours"} {
		fsys["c/node_modules/"+n+"/x"] = &fstest.MapFile{}
	}
	r := ReadNode(fsys, "c")
	if got := names(r); len(got) != 2 || got[HashName("lodash")] != "4.17.15" || got[HashName("@babel/core")] != "7.24.0" || r.Private != 1 {
		t.Errorf("classic: %+v", r)
	}
	if got := names(ReadNode(fsys, "b")); len(got) != 1 || got[HashName("lodash")] != "4.17.21" {
		t.Errorf("berry: %v", got)
	}
	if r := ReadNode(fsys, "bad"); r.Status != StatusInvalid {
		t.Errorf("not a lock file: %+v", r)
	}
}
