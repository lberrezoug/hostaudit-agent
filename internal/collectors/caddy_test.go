package collectors

import (
	"reflect"
	"testing"
	"testing/fstest"
)

func caddyOf(t *testing.T, conf string) (map[string]webSite, *webConf) {
	t.Helper()
	w := &webConf{fsys: fstest.MapFS{caddyMain: {Data: []byte(conf)}}, left: maxWebTotal}
	out := map[string]webSite{}
	for _, s := range mergeSites(w.all()) {
		out[s.domain] = s
	}
	return out, w
}

func TestCaddySites(t *testing.T) {
	got, w := caddyOf(t, `{
	email a@example.test
	servers {
		auto_https off
	}
}
:80 {
	root * /usr/share/caddy
}
shop.example.test, www.example.test {
	root * /srv/shop/public
	php_fastcgi unix//run/php/php8.4-fpm.sock
	file_server
}
api.example.test {
	reverse_proxy /v1/* localhost:3000 10.0.0.2:4000 http://127.0.0.1:3001 {
		lb_policy first
	}
}
files.example.test {
	tls /etc/ssl/a.pem /etc/ssl/a.key
	root /
	file_server {
		browse
	}
}
http://old.example.test {
	redir https://old.example.test{uri}
}
http://plain.example.test {
	respond ok
}
*.dev.example.test, other.example.test:8443 {
	respond ok
}
`)
	if len(got) != 6 {
		t.Fatalf("%+v", got)
	}
	shop := got["shop.example.test"]
	if !shop.ssl || !shop.redirect || !shop.auto || shop.fastcgi != "unix:/run/php/php8.4-fpm.sock" || shop.server != "caddy" || !got["www.example.test"].ssl {
		t.Errorf("shop %+v", shop)
	}
	if api := got["api.example.test"]; !api.proxied || !reflect.DeepEqual(api.ports, []int{3000, 3001}) {
		t.Errorf("api %+v", api)
	}
	if f := got["files.example.test"]; f.auto || f.cert != "/etc/ssl/a.pem" {
		t.Errorf("files %+v", f)
	}
	if o := got["old.example.test"]; o.ssl || !o.redirect || o.auto {
		t.Errorf("old %+v", o)
	}
	if p := got["plain.example.test"]; p.ssl || p.redirect || !p.on80 {
		t.Errorf("plain %+v", p)
	}
	if !reflect.DeepEqual(w.listing, []string{"files.example.test"}) || !reflect.DeepEqual(w.wide, []string{"files.example.test"}) || w.unread || !w.partial {
		t.Errorf("%v %v %v %v", w.listing, w.wide, w.unread, w.partial)
	}
}

func TestCaddySaysNothingItDidNotRead(t *testing.T) {
	got, w := caddyOf(t, "import sites/*\nshop.example.test {\n\timport common\n}\n")
	if s := got["shop.example.test"]; !s.dim || s.auto || !s.ssl || !w.unsureList || !w.unsureWide || !w.partial {
		t.Errorf("%+v", s)
	}
	if got, _ := caddyOf(t, "{\n\tauto_https off\n}\nshop.example.test {\n\trespond ok\n}\n"); got["shop.example.test"].ssl || !got["shop.example.test"].unsure || got["shop.example.test"].auto {
		t.Errorf("%+v", got)
	}
	if got, w := caddyOf(t, "{\n\thttps_port 8443\n}\nshop.example.test {\n\trespond ok\n}\n"); len(got) != 0 || !w.partial {
		t.Errorf("%+v", got)
	}
	if got, w := caddyOf(t, "shop.example.test\nroot * /srv/shop\nfile_server\n"); w.partial || w.unsureList || len(w.folders) != 1 || !got["shop.example.test"].auto {
		t.Errorf("%+v %+v", got, w)
	}
	if got, w := caddyOf(t, "{$DOMAIN} {\n\tfile_server\n}\n"); len(got) != 0 || !w.partial || !w.unsureList {
		t.Errorf("%+v", got)
	}
	// A page written in the settings: its braces and words are not settings.
	text := "one.example.test {\n\trespond <<HTML\n\t\t}\n\t\tfake.example.test {\n\t\tbrowse\n\tHTML 200\n\trespond `a\n}\n}` 200\n\trespond \"x \\\" y\nimport z\n\" 200\n\theader a \"b\"\n}\ntwo.example.test {\n\trespond ok\n}\n"
	if got, w := caddyOf(t, text); len(got) != 2 || !got["two.example.test"].auto || len(w.listing) != 0 || w.partial {
		t.Errorf("%+v %+v", got, w.listing)
	}
	for _, s := range []string{"", "}", "{", "a.example.test,", "a.example.test {", "{\n}\n}\n}", "tls {"} {
		caddyOf(t, s)
	}
}
