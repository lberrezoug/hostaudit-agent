package collectors

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The Caddyfile (caddyserver.com/docs/caddyfile/concepts): the options of its
// global block and its sites. The files it imports are not read, and said so.

const caddyMain = "etc/caddy/Caddyfile"

type caddyBlock struct {
	addrs []string   // as written
	body  [][]string // its lines, cut in words, blocks inside included
}

type caddyConf struct {
	global  [][]string
	sites   []caddyBlock
	imports bool // at the top of the file: other sites may exist
}

var caddySite = regexp.MustCompile(`^(https?://)?(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)(:\d{1,5})?$`)

func caddyfile(s string) caddyConf {
	var c caddyConf
	depth, global, bare := 0, false, false
	var head []string
	add := func(w []string) {
		if global {
			c.global = append(c.global, w)
		} else if n := len(c.sites); n > 0 {
			c.sites[n-1].body = append(c.sites[n-1].body, w)
		}
	}
	closing := "" // of a text written on several lines: what it holds is not a setting
	for _, l := range strings.Split(s, "\n") {
		if closing != "" {
			if closesText(l, closing) {
				closing = ""
			}
			continue
		}
		w := caddyWords(l)
		if len(w) == 0 {
			continue
		}
		last := w[len(w)-1]
		closing = opensText(w)
		switch {
		case w[0] == "}" && depth > 0:
			depth--
			add(w)
			global = global && depth > 0
			continue
		case depth > 0 || bare:
			add(w)
		case w[0] == "import":
			c.imports = true
			continue
		default:
			head = append(head, w...)
			if strings.HasSuffix(last, ",") { // the addresses go on
				continue
			}
			global = len(head) == 1 && last == "{"
			bare = last != "{" // one site without braces: the rest of the file is its settings
			if !global {
				c.sites = append(c.sites, caddyBlock{addrs: caddyAddrs(head)})
			}
			head = nil
		}
		if last == "{" {
			depth++
		}
	}
	return c
}

// caddyAddrs keeps the words of the line that opens a site.
func caddyAddrs(head []string) []string {
	var out []string
	for _, h := range head {
		for _, a := range strings.Split(h, ",") {
			if a != "" && a != "{" {
				out = append(out, strings.ToLower(a))
			}
		}
	}
	return out
}

// opensText tells what ends a text that goes on over the next lines: the mark of
// a "<<MARK" block, a backquote or a quote; empty when the line is complete.
func opensText(w []string) string {
	if m, ok := strings.CutPrefix(w[len(w)-1], "<<"); ok && m != "" {
		return m
	}
	open := byte(0)
	l := strings.Join(w, " ")
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case open == 0 && (c == '"' || c == '`') && (i == 0 || l[i-1] == ' '):
			open = c
		case open == '"' && c == '\\':
			i++
		case c == open:
			open = 0
		}
	}
	if open == 0 {
		return ""
	}
	return string(open)
}

func closesText(l, mark string) bool {
	if mark == "`" || mark == `"` {
		return strings.Contains(strings.ReplaceAll(l, `\"`, ""), mark)
	}
	return strings.HasPrefix(strings.TrimSpace(l), mark)
}

// option gives the first argument of a global option, and whether it is set.
func (c caddyConf) option(name string) (string, bool) {
	depth := 0
	for _, w := range c.global {
		if w[0] == "}" {
			depth--
			continue
		}
		if depth == 0 && w[0] == name {
			if len(w) > 1 {
				return w[1], true
			}
			return "", true
		}
		if w[len(w)-1] == "{" {
			depth++
		}
	}
	return "", false
}

// names lists the domains of the sites.
func (c caddyConf) names() []string {
	var out []string
	seen := map[string]bool{}
	for _, b := range c.sites {
		for _, a := range b.addrs {
			m := caddySite.FindStringSubmatch(a)
			if m == nil || seen[m[2]+m[3]] || len(out) >= maxCaddySites {
				continue
			}
			seen[m[2]+m[3]] = true
			out = append(out, siteText("domain", m[2]+m[3]))
		}
	}
	return out
}

// caddySites turns the Caddyfile into sites, as nginxSites does. Caddy serves a
// name in HTTPS and sends HTTP to it unless told otherwise
// (caddyserver.com/docs/automatic-https).
func (w *webConf) caddySites() []webSite {
	c := caddyfile(w.read(caddyMain))
	auto, _ := c.option("auto_https")
	_, http := c.option("http_port")
	_, https := c.option("https_port")
	if c.imports || http || https {
		w.partial, w.unsureList, w.unsureWide = true, true, true
	}
	if http || https { // the usual ports are not those of its sites
		return nil
	}
	var out []webSite
	for _, b := range c.sites {
		s := webSite{server: "caddy", auto: auto != "off" && auto != "disable_certs"}
		tls, listing, roots := s.caddyBody(b.body)
		if len(roots) == 0 && slices.ContainsFunc(b.body, func(l []string) bool { return l[0] == "file_server" }) {
			w.partial, w.unsureWide = true, true // it serves the folder Caddy was started in
		}
		site := "other"
		for _, a := range b.addrs {
			m := caddySite.FindStringSubmatch(a)
			if m == nil || m[2] != "" {
				if strings.Contains(a, "{") { // a variable: the name of this site is not known
					w.partial, w.unsureList, w.unsureWide = true, true, true
				}
				continue
			}
			one, port := s, m[len(m)-1]
			switch {
			case port != "" && port != ":80" && port != ":443":
				w.partial = true // on another port: not looked at as a visitor would
				continue
			case port == ":80" || (m[1] == "http://" && port == ""):
				one.plain, one.on80, one.auto = true, true, false
			case auto == "off":
				one.ssl, one.unsure = tls, true
			default:
				one.ssl = true
			}
			one.domain = siteText("domain", m[3])
			if site == "other" {
				site = one.domain
			}
			out = append(out, one)
		}
		if listing {
			w.listing = append(w.listing, site)
		}
		if s.dim {
			w.partial, w.unsureList, w.unsureWide = true, true, true
		}
		for _, dir := range roots {
			if strings.Contains(dir, "{") || !strings.HasPrefix(dir, "/") {
				w.partial, w.unsureWide = true, true
				continue
			}
			if tooWide.MatchString(dir) {
				w.wide = append(w.wide, site)
			}
			w.folder(dir, site)
		}
	}
	return out
}

// caddyBody reads how the pages of a site are made.
func (s *webSite) caddyBody(body [][]string) (tls, listing bool, roots []string) {
	depth := 0
	for _, w := range body {
		if w[0] == "}" {
			depth--
			continue
		}
		opens := w[len(w)-1] == "{"
		args := w[1:]
		if opens {
			args = args[:max(0, len(args)-1)]
		}
		switch w[0] {
		case "import":
			s.dim, s.auto, s.unsure = true, false, true
		case "tls":
			tls = true
			if len(args) == 2 { // a certificate and its key, put there by hand
				s.cert, s.auto = args[0], false
			}
		case "load", "get_certificate":
			s.auto = false
		case "root":
			if len(args) > 0 {
				roots = append(roots, args[len(args)-1])
			}
		case "file_server":
			listing = listing || slices.Contains(args, "browse")
		case "browse":
			listing = true
		case "redir":
			if len(args) > 0 && strings.HasPrefix(args[0], "https://") && depth == 0 {
				s.redirect = true
			} else {
				s.unsure = true
			}
		case "php_fastcgi":
			if len(args) > 0 {
				s.fastcgi = strings.Replace(args[len(args)-1], "unix/", "unix:", 1)
			}
		case "reverse_proxy":
			s.proxied = true
			for _, a := range args {
				if p := localPort(a); p > 0 {
					s.ports = append(s.ports, p)
				}
				if strings.HasPrefix(a, "unix/") {
					s.addSocket("unix:" + strings.TrimPrefix(a, "unix/"))
				}
			}
		}
		if opens {
			depth++
		}
	}
	return tls, listing, roots
}

// localPort is the port of an address of this server, or 0.
func localPort(s string) int {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return 0
	}
	if h := u.Hostname(); h != "" && h != "localhost" && h != "127.0.0.1" && h != "::1" {
		return 0
	}
	p, _ := strconv.Atoi(u.Port())
	if p > 65535 {
		return 0
	}
	return p
}
