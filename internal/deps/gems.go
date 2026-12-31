package deps

import (
	"io/fs"
	"path"
	"regexp"
	"strings"

	"agent/internal/safefs"
)

var (
	gemSpec = regexp.MustCompile(`^    ([A-Za-z0-9][A-Za-z0-9._-]*) \(([^()\s]+)\)$`)
	gemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// ReadGems lists the gems of Gemfile.lock. folders are where gems are installed
// ("gems" and "specifications/default" of each): the lock file does not say which
// ones serve development only, but those are then missing from there.
func ReadGems(fsys fs.FS, dir string, folders []string) Result {
	const eco = "RubyGems"
	lock, err := safefs.ReadFile(fsys, path.Join(dir, "Gemfile.lock"), MaxLockBytes)
	if err != nil {
		return failed(eco, readStatus(err))
	}
	present := map[string]bool{}
	for _, f := range folders {
		entries, _ := safefs.ReadDir(fsys, f, maxInstalled)
		for _, e := range entries {
			present[strings.TrimSuffix(e.Name(), ".gemspec")] = true
		}
	}
	type gem struct{ name, version, full string }
	var gems []gem
	c := newCollector(eco)
	c.hashAll = true
	part, public, valid := "", false, false
	for _, l := range strings.Split(string(lock), "\n") {
		l = strings.TrimSuffix(l, "\r")
		if l != "" && l[0] != ' ' {
			part, public = l, false
			valid = valid || l == "GEM"
			continue
		}
		if from, ok := strings.CutPrefix(l, "  remote: "); ok {
			public = part == "GEM" && strings.TrimSuffix(from, "/") == "https://rubygems.org"
			continue
		}
		m := gemSpec.FindStringSubmatch(l)
		if m == nil || (part != "GEM" && part != "GIT" && part != "PATH") {
			continue
		}
		if c.count++; c.count > MaxPackages {
			return failed(eco, StatusTooLarge)
		}
		if !public {
			c.r.Private++
			continue
		}
		version, _, _ := strings.Cut(m[2], "-") // "1.15.4-x86_64-linux": what follows is the machine
		gems = append(gems, gem{m[1], version, m[1] + "-" + m[2]})
	}
	if c.count == 0 && !valid {
		return failed(eco, StatusInvalid)
	}
	missing := func(g gem) bool { return !present[g.full] && !present[g.name+"-"+g.version] }
	absent := 0
	for _, g := range gems {
		if missing(g) {
			absent++
		}
	}
	known := absent*2 < len(gems) // the right folders were found
	for _, g := range gems {
		c.add(gemName, g.name, g.version, known && missing(g))
	}
	if known && absent > 0 {
		no := false
		c.r.DevInstalled = &no
	}
	return c.result()
}
