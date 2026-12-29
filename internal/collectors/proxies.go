package collectors

import (
	"io/fs"
	"net/netip"
	"regexp"
	"strings"
)

// Traefik and Caddy installed on the server itself (not in a container): what
// their files say of their administration, and the names of the sites of Caddy.
// Only the usual files are read, and nothing else of them is kept.

const (
	maxProxyFile  = 1 << 20
	maxCaddySites = 500
)

var (
	traefikFiles = []string{"etc/traefik/traefik.yml", "etc/traefik/traefik.yaml", "etc/traefik/traefik.toml"}
	yamlTop      = regexp.MustCompile(`^([A-Za-z]+):`)
	yamlInsecure = regexp.MustCompile(`(?i)^\s+insecure:\s*["']?(true|yes|on)["']?\s*(#.*)?$`)
	yamlInline   = regexp.MustCompile(`(?i)^api:\s*\{[^}]*\binsecure:\s*["']?true\b`)
	tomlSection  = regexp.MustCompile(`^\s*\[+\s*([A-Za-z0-9_."-]+)\s*\]+`)
	tomlInsecure = regexp.MustCompile(`(?i)^\s*insecure\s*=\s*true\b`)
	caddySite    = regexp.MustCompile(`^(https?://)?(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)(:\d{1,5})?$`)
)

func proxies(fsys fs.FS) []any {
	out := []any{}
	for _, name := range traefikFiles { // Traefik takes the first one it finds
		b, err := readUpTo(fsys, name, maxProxyFile)
		if err != nil {
			continue
		}
		insecure := false
		if strings.HasSuffix(name, ".toml") {
			insecure = traefikTOML(string(b))
		} else {
			insecure = traefikYAML(string(b))
		}
		out = append(out, map[string]any{"name": "traefik", "insecure_api": insecure})
		break
	}
	if b, err := readUpTo(fsys, "etc/caddy/Caddyfile", maxProxyFile); err == nil {
		x := map[string]any{"name": "caddy"}
		admin, sites, imports := caddyfile(string(b))
		if admin != "unknown" {
			x["admin"] = admin
		}
		x["sites"] = toAny(sites)
		if imports { // the files it brings in are not read
			x["sites_partial"] = true
		}
		out = append(out, x)
	}
	return out
}

// traefikYAML looks for "insecure: true" in the block "api".
func traefikYAML(s string) bool {
	in := false
	for _, l := range strings.Split(s, "\n") {
		if yamlInline.MatchString(l) {
			return true
		}
		if m := yamlTop.FindStringSubmatch(l); m != nil {
			in = m[1] == "api"
		} else if in && yamlInsecure.MatchString(l) {
			return true
		}
	}
	return false
}

func traefikTOML(s string) bool {
	in := false
	for _, l := range strings.Split(s, "\n") {
		if m := tomlSection.FindStringSubmatch(l); m != nil {
			in = m[1] == "api"
		} else if in && tomlInsecure.MatchString(l) {
			return true
		}
	}
	return false
}

// caddyfile reads the option "admin" of the global block and the addresses of
// the sites (caddyserver.com/docs/caddyfile/concepts). admin is "local",
// "public", "off" or "unknown".
func caddyfile(s string) (admin string, sites []string, imports bool) {
	admin = "local" // localhost:2019 when nothing is said
	depth, global, bare := 0, false, false
	seen := map[string]bool{}
	var head []string
	for _, l := range strings.Split(s, "\n") {
		w := caddyWords(l)
		if len(w) == 0 {
			continue
		}
		last := w[len(w)-1]
		switch {
		case w[0] == "import" && depth == 0:
			imports = true
			continue
		case w[0] == "}" && depth > 0:
			depth--
			global = global && depth > 0
			continue
		case depth == 1 && global && w[0] == "admin" && len(w) > 1:
			admin = caddyAdmin(w[1])
		case depth == 0 && !bare:
			head = append(head, w...)
			if strings.HasSuffix(last, ",") { // the addresses go on
				continue
			}
			global = len(head) == 1 && last == "{"
			bare = last != "{" // one site without braces: the rest of the file is its settings
			for _, a := range head {
				m := caddySite.FindStringSubmatch(strings.ToLower(strings.Trim(a, ",")))
				if m == nil || seen[m[2]+m[3]] || len(sites) >= maxCaddySites {
					continue
				}
				seen[m[2]+m[3]] = true
				sites = append(sites, siteText("domain", m[2]+m[3]))
			}
			head = nil
		}
		if last == "{" {
			depth++
		}
	}
	return admin, sites, imports
}

// caddyWords cuts a line of a Caddyfile and leaves its comment out.
func caddyWords(l string) []string {
	var out []string
	for _, w := range strings.Fields(l) {
		if strings.HasPrefix(w, "#") {
			break
		}
		out = append(out, w)
	}
	return out
}

// caddyAdmin tells who can reach the administration of Caddy. A name or a
// variable says nothing of the address behind it.
func caddyAdmin(s string) string {
	switch {
	case s == "off":
		return "off"
	case strings.HasPrefix(s, "unix/"):
		return "local"
	}
	s = strings.TrimPrefix(s, "tcp/")
	if strings.HasPrefix(s, ":") {
		return "public"
	}
	if a, err := netip.ParseAddrPort(s); err == nil {
		if a.Addr().IsUnspecified() {
			return "public"
		}
		return scope(a.Addr().String())
	}
	if h, _, _ := strings.Cut(s, ":"); h == "localhost" {
		return "local"
	}
	return "unknown"
}
