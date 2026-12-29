package collectors

import (
	"context"
	"encoding/json"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/privacy"
)

// Containers lists the containers of Docker and what protects them. The
// commands name the fields they want one by one: the variables, the command
// line and the other labels of a container can hold passwords, and Docker is
// never asked for them. The content of the containers is not read.
type Containers struct{}

func (Containers) Name() string             { return "containers" }
func (Containers) Applies(collect.Env) bool { return true }

const (
	maxContainers     = 300
	maxContainerPorts = 50
	containerFields   = 19
)

var (
	containerID   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imageID       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	containerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	imageTag      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	engineVersion = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){1,2}`)
)

// Images built in a reproducible way carry a date chosen by their author, often 1970.
var firstImage = time.Date(2013, 3, 1, 0, 0, 0, 0, time.UTC)

type portBinding struct{ HostIp, HostPort string } // named as Docker writes them

// container is one line of "docker-inspect".
type container struct {
	id, name, ref, image, user, status, started, restart, network, pid, project, service string
	socket, insecureAPI                                                                  string
	process, restarts, memory                                                            int64
	privileged                                                                           bool
	ports                                                                                map[string][]portBinding
}

func (Containers) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f, err := dockerFacts(ctx, d)
	f["proxies"] = proxies(d.FS)
	return f, err
}

func dockerFacts(ctx context.Context, d collect.Deps) (map[string]any, error) {
	if _, err := fs.Stat(d.FS, "usr/bin/dockerd"); err != nil {
		if _, err := fs.Stat(d.FS, "usr/bin/podman"); err == nil {
			return map[string]any{"engine": "podman"}, nil // recognised, its settings are not read
		}
		return map[string]any{"engine": "none"}, nil
	}
	f := map[string]any{"engine": "docker"}
	if n, ok := dockerGroup(d.FS); ok {
		f["docker_group_accounts"] = n
	}
	var notes []string
	if out, err := run(ctx, d, "docker-info"); err == nil {
		var version string
		var options []string
		if json.Unmarshal(out, &[]any{&version, &options}) == nil && version != "" {
			if v := engineVersion.FindString(version); v != "" {
				f["engine_version"] = v
			}
			isolated := false
			for _, o := range options {
				isolated = isolated || o == "name=userns" || o == "name=rootless"
			}
			f["root_isolated"] = isolated // root of a container is not root of the server
		}
	}
	out, err := run(ctx, d, "docker-ids")
	if err != nil {
		return f, collect.Partial("Docker did not answer") // the list is left out: unknown, not empty
	}
	ids := idsOf(out)
	f["total"] = len(ids)
	if len(ids) > maxContainers {
		ids, notes = ids[:maxContainers], append(notes, "only the first containers were read")
	}
	list, missed := inspect(ctx, d, ids)
	if missed > 0 {
		notes = append(notes, "some containers could not be read")
	}
	var ill map[string]bool
	if out, err := run(ctx, d, "docker-unhealthy"); err == nil {
		ill = map[string]bool{}
		for _, id := range idsOf(out) {
			ill[id] = true
		}
	}
	made := imageDates(ctx, d, list)
	now := time.Now()
	facts := []any{}
	for _, c := range list {
		x := c.facts(now)
		x["runs_as_root"] = c.root(d.FS)
		if ill != nil {
			x["unhealthy"] = ill[c.id]
		}
		if t, ok := made[c.image]; ok {
			x["image_age_days"] = days(now, t)
		}
		facts = append(facts, x)
	}
	f["list"] = facts
	return f, collect.Partial(notes...)
}

func idsOf(out []byte) []string {
	var ids []string
	for _, l := range strings.Fields(string(out)) {
		if containerID.MatchString(l) {
			ids = append(ids, l)
		}
	}
	return ids
}

// inspect reads the containers together. Docker answers for the others when one
// was removed since the list was made.
func inspect(ctx context.Context, d collect.Deps, ids []string) (list []container, missed int) {
	if len(ids) == 0 {
		return nil, 0
	}
	out, _ := run(ctx, d, "docker-inspect", ids...)
	for _, l := range strings.Split(string(out), "\n") {
		if c, ok := parseContainer(l); ok {
			list = append(list, c)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].name < list[j].name })
	return list, len(ids) - len(list)
}

func parseContainer(line string) (container, bool) {
	var c container
	var raw []json.RawMessage
	if json.Unmarshal([]byte(line), &raw) != nil || len(raw) != containerFields {
		return c, false
	}
	for i, to := range []any{&c.id, &c.name, &c.ref, &c.image, &c.user, &c.status, &c.started, &c.process, &c.restarts, &c.restart, &c.memory,
		&c.privileged, &c.network, &c.pid, &c.ports, &c.project, &c.service, &c.socket, &c.insecureAPI} {
		if json.Unmarshal(raw[i], to) != nil {
			return c, false
		}
	}
	c.name = strings.TrimPrefix(c.name, "/")
	return c, containerID.MatchString(c.id)
}

func (c container) facts(now time.Time) map[string]any {
	x := map[string]any{"name": label(c.name), "running": c.status == "running", "restarting": c.status == "restarting", "restarts": c.restarts,
		"privileged": c.privileged, "docker_socket": c.socket != "", "host_network": c.network == "host", "host_processes": c.pid == "host",
		"restart_policy": policy(c.restart), "ports": published(c.ports)}
	for k, v := range map[string]string{"project": c.project, "service": c.service} {
		if v != "" {
			x[k] = label(v)
		}
	}
	name, tag := imageName(c.ref)
	if name != "" {
		x["image"] = name
	}
	if tag != "" {
		x["tag"] = tag
	}
	if c.memory >= 0 { // 0: no limit
		x["memory_mb"] = c.memory >> 20
	}
	if t, err := time.Parse(time.RFC3339Nano, c.started); err == nil && t.Year() > 1 {
		x["started_days"] = days(now, t)
	}
	if path.Base(name) == "traefik" {
		x["insecure_api"] = c.insecureAPI != "" // asked on its command line; its files are not read
	}
	return x
}

func days(now, t time.Time) int {
	return max(0, int(now.Sub(t).Hours()/24))
}

func label(s string) string {
	if !containerName.MatchString(s) || privacy.Leaks("name", s) {
		return hiddenText
	}
	return s
}

// rootUser reads the account of a container ("app", "1000:1000", empty for root).
func rootUser(s string) bool {
	name, _, _ := strings.Cut(s, ":")
	if n, err := strconv.Atoi(name); err == nil {
		return n == 0
	}
	return name == "" || name == "root"
}

// root tells whether the program of a container runs as root on the server. Many
// images start as root and then change account: the process says so.
func (c container) root(fsys fs.FS) bool {
	if c.process > 0 {
		if uid := uidOf(fsys, "proc/"+strconv.FormatInt(c.process, 10)+"/status"); uid >= 0 {
			return uid == 0
		}
	}
	return rootUser(c.user)
}

func policy(s string) string {
	switch s {
	case "always", "unless-stopped", "on-failure":
		return s
	}
	return "no"
}

// imageName keeps the last part of a reference and its tag: the registry in
// front may be a private address. An image named by its number has no name.
func imageName(ref string) (name, tag string) {
	ref, _, digest := strings.Cut(ref, "@")
	last := path.Base(ref)
	name, tag, _ = strings.Cut(last, ":")
	if !containerName.MatchString(name) || privacy.Leaks("name", name) || strings.HasPrefix(ref, "sha256:") {
		return "", ""
	}
	if tag == "" && !digest {
		tag = "latest" // what Docker takes when none is given
	}
	if tag != "" && (!imageTag.MatchString(tag) || privacy.Leaks("version", tag)) {
		tag = ""
	}
	return name, tag
}

// published lists the ports of the server that lead to the container, once each.
func published(ports map[string][]portBinding) []any {
	type port struct {
		proto, scope string
		n, inside    int
	}
	seen := map[port]bool{}
	for key, list := range ports {
		in, proto, _ := strings.Cut(key, "/")
		inside, err := strconv.ParseUint(in, 10, 16)
		if err != nil || (proto != "tcp" && proto != "udp" && proto != "sctp") {
			continue
		}
		for _, b := range list {
			n, err := strconv.ParseUint(b.HostPort, 10, 16)
			if err != nil || n == 0 {
				continue
			}
			ip := b.HostIp
			if ip == "0.0.0.0" || ip == "::" {
				ip = "*"
			}
			seen[port{proto, scope(ip), int(n), int(inside)}] = true
		}
	}
	all := make([]port, 0, len(seen))
	for p := range seen {
		all = append(all, p)
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.n != b.n {
			return a.n < b.n
		}
		return a.proto+a.scope < b.proto+b.scope
	})
	out := []any{}
	for _, p := range all[:min(len(all), maxContainerPorts)] {
		out = append(out, map[string]any{"port": p.n, "inside": p.inside, "proto": p.proto, "scope": p.scope})
	}
	return out
}

// imageDates tells when each image was built.
func imageDates(ctx context.Context, d collect.Deps, list []container) map[string]time.Time {
	var ids []string
	seen := map[string]bool{}
	for _, c := range list {
		if imageID.MatchString(c.image) && !seen[c.image] {
			seen[c.image] = true
			ids = append(ids, c.image)
		}
	}
	made := map[string]time.Time{}
	if len(ids) == 0 {
		return made
	}
	out, _ := run(ctx, d, "docker-images", ids...)
	for _, l := range strings.Split(string(out), "\n") {
		var x []string
		if json.Unmarshal([]byte(l), &x) != nil || len(x) != 2 || !seen[x[0]] {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, x[1]); err == nil && t.After(firstImage) {
			made[x[0]] = t
		}
	}
	return made
}

// dockerGroup counts the accounts of the group "docker", which can take the
// whole server. An account whose main group it is counts too.
func dockerGroup(fsys fs.FS) (int, bool) {
	b, err := fs.ReadFile(fsys, "etc/group")
	if err != nil {
		return 0, false
	}
	members, gid := map[string]bool{}, ""
	for _, l := range strings.Split(string(b), "\n") {
		if p := strings.Split(l, ":"); len(p) == 4 && p[0] == "docker" { // group(5)
			gid = p[2]
			for _, m := range strings.Split(p[3], ",") {
				if m = strings.TrimSpace(m); m != "" && m != "root" {
					members[m] = true
				}
			}
		}
	}
	if gid == "" {
		return 0, true
	}
	if b, err = fs.ReadFile(fsys, "etc/passwd"); err != nil {
		return 0, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if p := strings.Split(l, ":"); len(p) >= 4 && p[3] == gid && p[0] != "root" {
			members[p[0]] = true
		}
	}
	return len(members), true
}
