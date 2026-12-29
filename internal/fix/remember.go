package fix

import (
	"context"
	"sync"
	"time"

	"agent/internal/probe"
)

// While the server is only read, each page is opened once, several sites at a
// time: a site that does not answer must not hold the others.

const (
	pagesTime = 5 * time.Minute // for the pages of all the sites together
	lookSites = 8               // opened at the same time
)

type kept struct {
	r   probe.Response
	c   probe.Cert
	err error
}

type memory struct {
	probe.Prober
	until context.Context
	mu    sync.Mutex
	seen  map[string]kept
}

func (m *memory) once(ctx context.Context, key string, ask func(context.Context) kept) kept {
	m.mu.Lock()
	k, ok := m.seen[key]
	m.mu.Unlock()
	if ok {
		return k
	}
	if err := m.until.Err(); err != nil {
		return kept{err: err}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(m.until, cancel)()
	k = ask(ctx)
	m.mu.Lock()
	m.seen[key] = k
	m.mu.Unlock()
	return k
}

func (m *memory) Get(ctx context.Context, addr, host, path string) (probe.Response, error) {
	k := m.once(ctx, "get "+addr+" "+host+" "+path, func(ctx context.Context) (k kept) {
		k.r, k.err = m.Prober.Get(ctx, addr, host, path)
		return k
	})
	return k.r, k.err
}

func (m *memory) Cert(ctx context.Context, addr, host string) (probe.Cert, error) {
	k := m.once(ctx, "cert "+addr+" "+host, func(ctx context.Context) (k kept) {
		k.c, k.err = m.Prober.Cert(ctx, addr, host)
		return k
	})
	return k.c, k.err
}

// remember keeps the answers of the sites until the function it returns is called.
func (h *Host) remember() (forget func()) {
	until, cancel := context.WithTimeout(context.Background(), pagesTime)
	web, plain := h.Web, h.Plain
	h.Web = &memory{Prober: web, until: until, seen: map[string]kept{}}
	h.Plain = &memory{Prober: plain, until: until, seen: map[string]kept{}}
	return func() {
		cancel()
		h.Web, h.Plain, h.sites = web, plain, nil
	}
}

// warm opens the home pages of the sites together, when they are remembered.
func (h *Host) warm(ctx context.Context, list []site) {
	if _, ok := h.Web.(*memory); !ok {
		return
	}
	var wg sync.WaitGroup
	room := make(chan struct{}, lookSites)
	for _, s := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			room <- struct{}{}
			defer func() { <-room }()
			_, _ = h.Web.Cert(ctx, s.addr, s.domain)
			_, _ = h.Web.Get(ctx, s.addr, s.domain, "/")
			_, _ = h.Plain.Get(ctx, s.addr, s.domain, "/")
		}()
	}
	wg.Wait()
}
