package deps

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"agent/internal/safefs"
)

// What is really installed next to an application that runs: for these managers,
// nothing tells a private package from a public one, so every name is sent as a digest (see HashName).

const (
	maxInstalled = 20000 // entries of one folder of packages
	yarnRegistry = "https://registry.yarnpkg.com/"
)

var (
	eggPython = regexp.MustCompile(`-py\d(\.\d+)?$`)
	pypiName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	pypiRuns  = regexp.MustCompile(`[-_.]+`)
	// "lodash@4.17.21", "@babel+core@7.24.0_supports-color@8.1.1", "next@15.1.0(react@19.0.0)"
	pnpmDir     = regexp.MustCompile(`^(@[^@+]+\+)?([^@+]+)@(\d[^_(]*)`)
	yarnEntry   = regexp.MustCompile(`^"?((?:@[^@/"]+/)?[^@/"]+)@`)
	yarnVersion = regexp.MustCompile(`^  version:? "?([^"\s]+)"?$`)
	yarnFrom    = regexp.MustCompile(`^  resolved "([^"]+)"$`)
	yarnBerry   = regexp.MustCompile(`^  resolution: "((?:@[^@/"]+/)?[^@/"]+)@npm:[^"]+"$`)
)

// installers put the packages in place and are not part of the application.
var installers = map[string]bool{"pip": true, "wheel": true}

// ReadPyPI lists the Python packages of these folders ("site-packages"), from
// the names of the folders that describe each of them.
func ReadPyPI(fsys fs.FS, dirs []string) Result {
	const eco = "PyPI"
	if len(dirs) == 0 {
		return failed(eco, StatusMissing)
	}
	c := newCollector(eco)
	for _, dir := range dirs {
		entries, err := safefs.ReadDir(fsys, dir, maxInstalled)
		if err != nil {
			if errors.Is(err, safefs.ErrLimit) {
				return failed(eco, StatusTooLarge)
			}
			return failed(eco, readStatus(err))
		}
		for _, e := range entries {
			name, version := distribution(e.Name())
			if name == "" || installers[name] {
				continue
			}
			if c.count++; c.count > MaxPackages {
				return failed(eco, StatusTooLarge)
			}
			// PEP 610: installed from a folder or an address, not from the public index.
			if _, err := fs.Lstat(fsys, path.Join(dir, e.Name(), "direct_url.json")); err == nil {
				c.r.Private++
				continue
			}
			c.add(pypiName, name, version, false)
		}
	}
	return c.result()
}

// distribution reads "Flask_Login-0.6.3.dist-info" or "Flask_Login-0.6.3-py3.13.egg-info".
func distribution(folder string) (name, version string) {
	base, ok := strings.CutSuffix(folder, ".dist-info")
	if !ok {
		if base, ok = strings.CutSuffix(folder, ".egg-info"); !ok {
			return "", ""
		}
		base = eggPython.ReplaceAllString(base, "")
	}
	i := strings.LastIndex(base, "-")
	if i <= 0 {
		return "", ""
	}
	return pypiRuns.ReplaceAllString(strings.ToLower(base[:i]), "-"), base[i+1:] // PEP 503
}

// ReadNode lists the packages of a Node.js application that runs: what npm wrote
// when it installed them, or its lock file, or what pnpm or Yarn installed.
func ReadNode(fsys fs.FS, dir string) Result {
	exists := func(p string) bool { return safefs.IsRealDir(fsys, path.Join(dir, p)) }
	for _, name := range []string{"node_modules/.package-lock.json", "package-lock.json", "npm-shrinkwrap.json"} {
		lock, err := safefs.ReadFile(fsys, path.Join(dir, name), MaxLockBytes)
		if err == nil {
			return NPM(lock, exists)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return failed("npm", readStatus(err))
		}
	}
	entries, err := safefs.ReadDir(fsys, path.Join(dir, "node_modules/.pnpm"), maxInstalled)
	if err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() && e.Name() != "node_modules" {
				names = append(names, e.Name())
			}
		}
		return pnpm(names)
	}
	if errors.Is(err, safefs.ErrLimit) {
		return failed("npm", StatusTooLarge)
	}
	lock, err := safefs.ReadFile(fsys, path.Join(dir, "yarn.lock"), MaxLockBytes)
	if err != nil {
		return failed("npm", readStatus(err))
	}
	return yarn(string(lock), exists)
}

// pnpm reads the names of the folders of node_modules/.pnpm.
func pnpm(names []string) Result {
	c := newCollector("npm")
	c.hashAll = true
	for _, n := range names {
		m := pnpmDir.FindStringSubmatch(n)
		if m == nil {
			c.r.Private++ // from an address or a folder
			continue
		}
		if c.count++; c.count > MaxPackages {
			return failed("npm", StatusTooLarge)
		}
		c.add(npmNameRe, strings.Replace(m[1], "+", "/", 1)+m[2], m[3], false)
	}
	return c.result()
}

// yarn reads a yarn.lock. It does not say which packages are for development:
// only those present in node_modules count.
func yarn(lock string, installed func(string) bool) Result {
	c := newCollector("npm")
	c.hashAll = true
	name, version, public := "", "", false
	flush := func() {
		if name == "" || version == "" || !installed("node_modules/"+name) {
			return
		}
		if !public {
			c.r.Private++
			return
		}
		c.count++
		c.add(npmNameRe, name, version, false)
	}
	for _, l := range strings.Split(lock, "\n") {
		if c.count > MaxPackages {
			return failed("npm", StatusTooLarge)
		}
		l = strings.TrimSuffix(l, "\r")
		switch {
		case l == "" || l[0] == '#':
		case l[0] != ' ':
			flush()
			name, version, public = "", "", false
			if m := yarnEntry.FindStringSubmatch(l); m != nil && !strings.Contains(m[1], "..") {
				name = m[1]
			}
		default:
			if m := yarnVersion.FindStringSubmatch(l); m != nil {
				version = m[1]
			} else if m := yarnFrom.FindStringSubmatch(l); m != nil {
				public = strings.HasPrefix(m[1], yarnRegistry) || strings.HasPrefix(m[1], npmRegistry)
			} else if m := yarnBerry.FindStringSubmatch(l); m != nil {
				name, public = m[1], !strings.Contains(m[1], "..")
			}
		}
	}
	flush()
	if len(c.r.Packages) == 0 && c.r.Private == 0 && c.r.Invalid == 0 {
		return failed("npm", StatusInvalid) // nothing recognised, or installed in another way (Plug'n'Play)
	}
	return c.result()
}
