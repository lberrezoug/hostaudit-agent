package probe

import (
	"context"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MaxAppBody is the most App reads of an answer.
const MaxAppBody = 16 << 10

// appTimeout is short: the application answers on this server, without a network.
const appTimeout = 5 * time.Second

// AppHost is the name asked for when no site is known: the frameworks accept
// the names that end with ".localhost" like the server itself.
const AppHost = "app.localhost"

// Apps asks an application of this server directly, on its own port or socket.
type Apps interface {
	// App gets path from address: "ip:port" of this server, or the absolute path of a socket.
	App(ctx context.Context, address, path string) (Response, error)
}

// App speaks HTTP without TLS and follows no redirect. It never leaves the server.
func (l *Local) App(ctx context.Context, address, path string) (Response, error) {
	network := "unix"
	if !strings.HasPrefix(address, "/") {
		network = "tcp"
		at, err := netip.ParseAddrPort(address)
		if err != nil {
			return Response{}, errBadInput
		}
		if !ownAddress(at.Addr()) {
			return Response{}, errNotLocal
		}
	} else if !isSocket(address) {
		return Response{}, errBadInput // a link would lead the question to a service that is not the application
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return Response{}, errBadInput
	}
	client := &http.Client{
		Timeout: appTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: appTimeout}).DialContext(ctx, network, address)
			},
			Proxy:                  nil,
			DisableCompression:     true,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+AppHost+path, nil)
	if err != nil {
		return Response{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxAppBody))
	if err != nil {
		return Response{}, err
	}
	h := http.Header{}
	for _, k := range keptHeaders {
		for _, v := range resp.Header.Values(k) {
			h.Add(k, v)
		}
	}
	return Response{Code: resp.StatusCode, Header: h, Body: body}, nil
}

// isSocket refuses a path that goes through a link, but for /var/run, which the system makes.
func isSocket(address string) bool {
	info, err := os.Lstat(address)
	if err != nil || info.Mode().Type() != fs.ModeSocket {
		return false
	}
	if rest, ok := strings.CutPrefix(address, "/var/run/"); ok {
		address = "/run/" + rest
	}
	real, err := filepath.EvalSymlinks(address)
	return err == nil && real == address
}

// App answers from Responses, by address + path; a random page is found by address + "*".
func (f Fake) App(_ context.Context, address, path string) (Response, error) {
	for _, key := range []string{address + path, address + "*"} {
		if r, ok := f.Responses[key]; ok {
			return r, nil
		}
	}
	return Response{}, errNotLocal
}
