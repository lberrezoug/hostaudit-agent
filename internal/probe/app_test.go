package probe

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppStaysOnTheServer(t *testing.T) {
	l := NewLocal()
	for _, address := range []string{"192.0.2.1:80", "example.test:80", "", "127.0.0.1", "run/app.sock"} {
		if _, err := l.App(context.Background(), address, "/"); err != errBadInput && err != errNotLocal {
			t.Errorf("%q: %v", address, err)
		}
	}
	if _, err := l.App(context.Background(), "127.0.0.1:1", "//example.test/"); err != errBadInput {
		t.Errorf("path: %v", err)
	}
}

func TestAppAsksOnAPortAndOnASocket(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "https://example.test/", http.StatusFound)
			return
		}
		w.Header().Set("Server", "Werkzeug/3.0")
		w.Header().Set("Set-Cookie", "session=x")
		_, _ = w.Write(append([]byte(r.Host), bytes.Repeat([]byte("x"), MaxAppBody)...))
	})
	s := httptest.NewServer(h)
	defer s.Close()
	sock := filepath.Join(t.TempDir(), "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	u := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	u.Start()
	defer u.Close()
	link := filepath.Join(t.TempDir(), "link.sock")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(t.TempDir(), "d")
	if err := os.Symlink(filepath.Dir(sock), folder); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{link, filepath.Join(folder, "a.sock")} {
		if _, err := NewLocal().App(context.Background(), address, "/"); err != errBadInput {
			t.Errorf("link followed: %v", err)
		}
	}
	for _, address := range []string{strings.TrimPrefix(s.URL, "http://"), sock} {
		r, err := NewLocal().App(context.Background(), address, "/?a=b")
		if err != nil || r.Code != 200 || len(r.Body) != MaxAppBody || !strings.HasPrefix(string(r.Body), AppHost) {
			t.Errorf("%s: %d, %d bytes, %v", address, r.Code, len(r.Body), err)
		}
		if r.Header.Get("Server") != "Werkzeug/3.0" || r.Header.Get("Set-Cookie") != "" {
			t.Errorf("%s: headers %v", address, r.Header)
		}
		if r, err := NewLocal().App(context.Background(), address, "/away"); err != nil || r.Code != 302 {
			t.Errorf("%s: redirect followed: %d %v", address, r.Code, err)
		}
	}
}
