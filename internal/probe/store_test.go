package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"strings"
	"testing"
)

// serve answers each connection with talk, on this computer only.
func serve(t *testing.T, talk func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); talk(c) }()
		}
	}()
	return l.Addr().String()
}

// says answers each line received by the next text.
func says(answers ...string) func(net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		for _, a := range answers {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = io.WriteString(c, a)
		}
		_, _ = io.Copy(io.Discard, r)
	}
}

func TestStoreAsksWithoutAPassword(t *testing.T) {
	info := "# Server\r\nredis_version:7.2.4\r\nserver_name:valkey\r\nvalkey_version:8.1.1\r\n"
	bulkInfo := "$" + itoa(len(info)) + "\r\n" + info + "\r\n"
	for name, c := range map[string]struct {
		engine string
		talk   func(net.Conn)
		want   Store
		fails  bool
	}{
		"redis open":             {"redis", says("+PONG\r\n", "*2\r\n$9\r\nmaxmemory\r\n$9\r\n268435456\r\n", bulkInfo), Store{Open, "8.1.1", 268435456}, false},
		"redis, settings closed": {"redis", says("+PONG\r\n", "-ERR unknown command\r\n", bulkInfo), Store{Open, "8.1.1", -1}, false},
		"redis, broken detail":   {"redis", says("+PONG\r\n", "*2\r\n$99999999\r\n"), Store{Open, "", -1}, false},
		"redis password":         {"redis", says("-NOAUTH Authentication required.\r\n"), Store{Closed, "", -1}, false},
		"redis protected":        {"redis", says("-DENIED Redis is running in protected mode\r\n"), Store{Closed, "", -1}, false},
		"redis limited account":  {"redis", says("-NOPERM no permissions\r\n"), Store{Unclear, "", -1}, false},
		"redis endless line":     {"redis", says(strings.Repeat("x", 100_000)), Store{}, true},
		"memcached open":         {"memcached", says("VERSION 1.6.38\r\n"), Store{Open, "1.6.38", -1}, false},
		"memcached password":     {"memcached", says("CLIENT_ERROR unauthenticated\r\n"), Store{Closed, "", -1}, false},
		"mongodb open":           {"mongodb", mongo(1, 0), Store{Open, "8.0.4", -1}, false},
		"mongodb password":       {"mongodb", mongo(0, 13), Store{Closed, "8.0.4", -1}, false},
		"mongodb other error":    {"mongodb", mongo(0, 59), Store{Unclear, "8.0.4", -1}, false},
		"mongodb not one":        {"mongodb", func(c net.Conn) { _, _ = io.WriteString(c, strings.Repeat("HTTP/1.1 400 Bad\r\n", 9)) }, Store{}, true},
	} {
		got, err := (&Local{}).Store(context.Background(), serve(t, c.talk), c.engine)
		if (err != nil) != c.fails || (!c.fails && got != c.want) {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, c.want)
		}
	}
	for _, bad := range [][2]string{{"192.0.2.1:6379", "redis"}, {"127.0.0.1", "redis"}, {"127.0.0.1:1", "other"}} {
		if _, err := (&Local{}).Store(context.Background(), bad[0], bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

// mongo answers any command like a server of MongoDB.
func mongo(ok float64, code uint32) func(net.Conn) {
	field := func(kind byte, name string, v []byte) []byte {
		return append(append([]byte{kind}, name+"\x00"...), v...)
	}
	return func(c net.Conn) {
		for {
			head := make([]byte, 4)
			if _, err := io.ReadFull(c, head); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, c, int64(binary.LittleEndian.Uint32(head))-4); err != nil {
				return
			}
			doc := field(4, "names", []byte{5, 0, 0, 0, 0})
			doc = append(doc, field(2, "version", append(binary.LittleEndian.AppendUint32(nil, 6), "8.0.4\x00"...))...)
			doc = append(doc, field(8, "flag", []byte{1})...)
			doc = append(doc, field(16, "code", binary.LittleEndian.AppendUint32(nil, code))...)
			doc = append(doc, field(1, "ok", binary.LittleEndian.AppendUint64(nil, math.Float64bits(ok)))...)
			n := uint32(len(doc) + 5)
			m := binary.LittleEndian.AppendUint32(nil, 16+4+1+n)
			for _, x := range []uint32{9, 1, 2013, 0} {
				m = binary.LittleEndian.AppendUint32(m, x)
			}
			m = binary.LittleEndian.AppendUint32(append(m, 0), n)
			_, _ = c.Write(append(append(m, doc...), 0))
		}
	}
}

func FuzzBSON(f *testing.F) {
	f.Add([]byte("\x10\x00\x00\x00\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0\x3f\x00"))
	f.Add([]byte("\x10\x00\x00\x00\x02version\x00\x01\x00\x00\x00\x00\x00"))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = readBSON(b) })
}
