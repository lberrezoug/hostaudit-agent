package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Stores asks a database or a cache of this server whether it answers without a
// password. Only its settings and its version are asked for, never what it holds.
type Stores interface {
	// Store asks the engine ("redis", "memcached" or "mongodb") at "ip:port" of this server.
	Store(ctx context.Context, address, engine string) (Store, error)
	// Networks gives the addresses of this server that other machines can reach, and
	// the networks that only its own containers and virtual machines use.
	Networks() (outside []netip.Addr, inner []netip.Prefix, err error)
}

// Access is how a store received a question asked without a password.
type Access int

const (
	Unclear Access = iota // an answer that does not tell
	Open                  // it obeys anyone who can reach it
	Closed                // it asks for a password, or refuses this address
)

// Store is what one store answered.
type Store struct {
	Access  Access
	Version string // "" when not told
	// MaxMemory is the limit set on Redis in bytes, 0 for none, -1 when not told.
	MaxMemory int64
}

const (
	storeTimeout = 3 * time.Second
	maxStoreText = 64 << 10
	maxBSON      = 1 << 20
)

var storeVersion = regexp.MustCompile(`^\d{1,4}(\.\d{1,5}){1,3}`)

// Store opens one connection, asks fixed questions and leaves.
func (l *Local) Store(ctx context.Context, address, engine string) (Store, error) {
	at, err := netip.ParseAddrPort(address)
	if err != nil {
		return Store{}, errBadInput
	}
	if !ownAddress(at.Addr()) {
		return Store{}, errNotLocal
	}
	ask := map[string]func(net.Conn) (Store, error){"redis": askRedis, "memcached": askMemcached, "mongodb": askMongo}[engine]
	if ask == nil {
		return Store{}, errBadInput
	}
	ctx, done := context.WithTimeout(ctx, storeTimeout)
	defer done()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return Store{}, err
	}
	defer conn.Close() // #nosec G104 -- nothing was written but questions
	end, _ := ctx.Deadline()
	if err := conn.SetDeadline(end); err != nil {
		return Store{}, err
	}
	return ask(conn)
}

func line(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// askRedis speaks the inline form of the protocol (https://redis.io/docs/latest/develop/reference/protocol-spec/).
func askRedis(conn net.Conn) (Store, error) {
	s := Store{MaxMemory: -1}
	r := bufio.NewReaderSize(io.LimitReader(conn, maxStoreText), 4096)
	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		return s, err
	}
	first, err := line(r)
	if err != nil {
		return s, err
	}
	switch {
	case first == "+PONG":
		s.Access = Open
	case strings.HasPrefix(first, "-NOAUTH"), strings.HasPrefix(first, "-DENIED"):
		s.Access = Closed
		return s, nil
	default:
		return s, nil
	}
	// What follows is a detail: the first answer stands without it.
	if _, err := io.WriteString(conn, "CONFIG GET maxmemory\r\nINFO server\r\n"); err != nil {
		return s, nil
	}
	head, err := line(r)
	if err != nil {
		return s, nil
	}
	if head == "*2" {
		name, err1 := bulk(r)
		value, err2 := bulk(r)
		if err1 != nil || err2 != nil {
			return s, nil
		}
		if n, err := strconv.ParseInt(value, 10, 64); err == nil && n >= 0 && name == "maxmemory" {
			s.MaxMemory = n
		}
	} else if !strings.HasPrefix(head, "-") { // refused: the next answer follows
		return s, nil
	}
	info, err := bulk(r)
	if err != nil {
		return s, nil
	}
	told := map[string]string{}
	for _, l := range strings.Split(info, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok {
			told[k] = storeVersion.FindString(v)
		}
	}
	if s.Version = told["valkey_version"]; s.Version == "" { // Valkey also gives the version of Redis it follows
		s.Version = told["redis_version"]
	}
	return s, nil
}

// bulk reads "$5\r\nhello\r\n".
func bulk(r *bufio.Reader) (string, error) {
	head, err := line(r)
	if err != nil {
		return "", err
	}
	n, err := strconv.Atoi(strings.TrimPrefix(head, "$"))
	if err != nil || head[0] != '$' || n < 0 || n > maxStoreText {
		return "", errBadInput
	}
	b := make([]byte, n+2)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b[:n]), nil
}

// askMemcached: https://docs.memcached.org/protocols/basic/
func askMemcached(conn net.Conn) (Store, error) {
	s := Store{MaxMemory: -1}
	if _, err := io.WriteString(conn, "version\r\n"); err != nil {
		return s, err
	}
	first, err := line(bufio.NewReaderSize(io.LimitReader(conn, 4096), 4096))
	if err != nil {
		return s, err
	}
	if v, ok := strings.CutPrefix(first, "VERSION "); ok {
		s.Access, s.Version = Open, storeVersion.FindString(v)
	} else if strings.HasPrefix(first, "CLIENT_ERROR unauth") {
		s.Access = Closed
	}
	return s, nil
}

// askMongo asks the names of the logs, which needs an account once access control is on,
// and the version, which does not
// (https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/#op_msg).
func askMongo(conn net.Conn) (Store, error) {
	s := Store{MaxMemory: -1}
	logs, err := mongoCommand(conn, "getLog", "*")
	if err != nil {
		return s, err
	}
	const unauthorized = 13
	switch {
	case logs.ok == 1:
		s.Access = Open
	case logs.code == unauthorized:
		s.Access = Closed
	}
	if build, err := mongoCommand(conn, "buildInfo", ""); err == nil {
		s.Version = storeVersion.FindString(build.version)
	}
	return s, nil
}

type mongoReply struct {
	ok      float64
	code    int32
	version string
}

func mongoCommand(conn net.Conn, name, value string) (mongoReply, error) {
	var doc bytes.Buffer
	text := func(k, v string) {
		doc.WriteByte(2)
		doc.WriteString(k + "\x00")
		doc.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(v)+1))) // #nosec G115 -- a few letters
		doc.WriteString(v + "\x00")
	}
	if value == "" {
		doc.WriteByte(16)
		doc.WriteString(name + "\x00\x01\x00\x00\x00")
	} else {
		text(name, value)
	}
	text("$db", "admin")
	size := uint32(doc.Len() + 5) // #nosec G115 -- a few letters
	const opMsg = 2013
	m := binary.LittleEndian.AppendUint32(nil, 16+4+1+size)
	for _, n := range []uint32{1, 0, opMsg, 0} { // number, answer to, kind, flags
		m = binary.LittleEndian.AppendUint32(m, n)
	}
	m = append(m, 0)
	m = binary.LittleEndian.AppendUint32(m, size)
	m = append(append(m, doc.Bytes()...), 0)
	if _, err := conn.Write(m); err != nil {
		return mongoReply{}, err
	}
	head := make([]byte, 21)
	if _, err := io.ReadFull(conn, head); err != nil {
		return mongoReply{}, err
	}
	n := binary.LittleEndian.Uint32(head)
	if binary.LittleEndian.Uint32(head[12:]) != opMsg || head[20] != 0 || n < 21+5 || n > maxBSON {
		return mongoReply{}, errors.New("not an answer of MongoDB")
	}
	b := make([]byte, n-21)
	if _, err := io.ReadFull(conn, b); err != nil {
		return mongoReply{}, err
	}
	return readBSON(b)
}

var errBSON = errors.New("answer cannot be read")

// readBSON keeps three fields of the first level and steps over the others (https://bsonspec.org/spec.html).
func readBSON(b []byte) (mongoReply, error) {
	var r mongoReply
	if len(b) < 5 {
		return r, errBSON
	}
	for b = b[4:]; len(b) > 0 && b[0] != 0; {
		kind := b[0]
		end := bytes.IndexByte(b[1:], 0)
		if end < 0 {
			return r, errBSON
		}
		name := string(b[1 : 1+end])
		b = b[end+2:]
		size := 0
		switch kind {
		case 1, 9, 17, 18: // double, date, timestamp, int64
			size = 8
		case 2, 3, 4, 5: // string, document, list, binary
			if len(b) < 4 {
				return r, errBSON
			}
			n := binary.LittleEndian.Uint32(b)
			if n > maxBSON {
				return r, errBSON
			}
			size = int(n) + map[byte]int{2: 4, 5: 5}[kind]
		case 7:
			size = 12
		case 8:
			size = 1
		case 10:
		case 16:
			size = 4
		case 19:
			size = 16
		default:
			return r, errBSON
		}
		if size > len(b) {
			return r, errBSON
		}
		v := b[:size]
		b = b[size:]
		switch {
		case name == "ok" && kind == 1:
			r.ok = math.Float64frombits(binary.LittleEndian.Uint64(v))
		case name == "ok" && kind == 16:
			r.ok = float64(binary.LittleEndian.Uint32(v))
		case name == "code" && kind == 16:
			r.code = int32(binary.LittleEndian.Uint32(v)) // #nosec G115 -- the same four bytes
		case name == "version" && kind == 2 && size > 5:
			r.version = string(v[4 : size-1])
		}
	}
	return r, nil
}

// innerInterface names the networks that containers and virtual machines of this server use.
var innerInterface = regexp.MustCompile(`^(docker\d|docker_gwbridge|br-[0-9a-f]{12}$|podman\d|cni\d|cni-podman|lxcbr\d|lxdbr\d|incusbr\d|virbr\d|veth|flannel|cali)`)

func (l *Local) Networks() (outside []netip.Addr, inner []netip.Prefix, err error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	for _, i := range all {
		addrs, err := i.Addrs()
		if err != nil {
			return nil, nil, err
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || i.Flags&net.FlagUp == 0 || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			if innerInterface.MatchString(i.Name) {
				inner = append(inner, p.Masked())
			} else {
				outside = append(outside, p.Addr().Unmap())
			}
		}
	}
	return outside, inner, nil
}
