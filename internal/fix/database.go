package fix

import (
	"context"
	"strconv"
	"strings"
)

func databaseActions() []Action {
	return []Action{
		{ID: "db.slow_log", Look: lookDatabase(func(v map[string]string) Plan {
			if v["slow_query_log"] == "ON" || v["slow_query_log"] == "1" {
				return already()
			}
			return ready(0)
		}), Apply: applyDatabase(func(v map[string]string) []option {
			seconds := "2"
			if f, err := strconv.ParseFloat(v["long_query_time"], 64); err == nil && f > 0 && f < 2 {
				seconds = v["long_query_time"] // already more precise
			}
			return []option{{"long_query_time", seconds}, {"slow_query_log", "1"}}
		})},
		{ID: "db.flush_log_durability", Look: lookDatabase(func(v map[string]string) Plan {
			if v["innodb_flush_log_at_trx_commit"] != "0" {
				return already()
			}
			return ready(0)
		}), Apply: applyDatabase(func(map[string]string) []option {
			return []option{{"innodb_flush_log_at_trx_commit", "2"}} // the value of Plesk
		})},
		{ID: "resources.db_tmp_disk", Look: lookTemp, Apply: applyDatabase(func(map[string]string) []option {
			return []option{{"max_heap_table_size", tempSize}, {"tmp_table_size", tempSize}}
		})},
	}
}

const tempSize = "67108864" // 64 MB

type option struct{ name, value string }

// client is how the database is reached: through Plesk, else as root on the
// local socket, never a remote server.
func (h *Host) client() string {
	switch {
	case h.Plesk():
		return "plesk"
	case h.Exists("/usr/bin/mariadb"):
		return "mariadb"
	}
	return "mysql"
}

func (h *Host) databaseVars(ctx context.Context) (map[string]string, bool) {
	out, err := h.Out(ctx, h.client()+"-vars")
	if err != nil {
		return nil, false
	}
	kv := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "\t"); ok {
			kv[k] = v
		}
	}
	for _, name := range databaseSets {
		if kv[name] == "" {
			return nil, false
		}
	}
	return kv, true
}

// databaseFile is the settings file read last by the database: on Debian the
// one of /etc/mysql, on Red Hat /etc/my.cnf.
func (h *Host) databaseFile() string {
	for _, f := range []string{"/etc/mysql/my.cnf", "/etc/my.cnf"} {
		if h.Exists(f) {
			return f
		}
	}
	return ""
}

func lookDatabase(plan func(map[string]string) Plan) func(context.Context, *Host) Plan {
	return func(ctx context.Context, h *Host) Plan {
		v, ok := h.databaseVars(ctx)
		if !ok || h.databaseFile() == "" {
			return blocked("database_unreadable")
		}
		return plan(v)
	}
}

func lookTemp(ctx context.Context, h *Host) Plan {
	return lookDatabase(func(v map[string]string) Plan {
		want, _ := strconv.Atoi(tempSize)
		tmp, err1 := strconv.Atoi(v["tmp_table_size"])
		heap, err2 := strconv.Atoi(v["max_heap_table_size"])
		switch {
		case err1 != nil || err2 != nil:
			return blocked("database_unreadable")
		case min(tmp, heap) == want:
			return already()
		case min(tmp, heap) > want:
			return blocked("tmp_already_large") // the queries are to be looked at
		case h.memoryMB() < 2048:
			return blocked("memory_low")
		}
		return ready(0)
	})(ctx, h)
}

func (h *Host) memoryMB() int {
	b, _ := h.Read("/proc/meminfo")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "MemTotal:" {
			n, _ := strconv.Atoi(f[1])
			return n / 1024
		}
	}
	return 0
}

// applyDatabase writes the options at the end of the settings file, where the
// last value wins, and changes the running values: the database is not
// restarted, no site is cut.
func applyDatabase(options func(map[string]string) []option) func(context.Context, *Tx) error {
	return func(ctx context.Context, t *Tx) error {
		vars, ok := t.databaseVars(ctx)
		file := t.databaseFile()
		if !ok || file == "" {
			return reasonError("database_unreadable")
		}
		old, err := t.Read(file)
		if err != nil {
			return err
		}
		opts := options(vars)
		text := strings.TrimRight(string(old), "\n") + "\n\n# HostAudit " + t.j.Reference + "\n[mysqld]\n"
		for _, o := range opts {
			text += o.name + " = " + o.value + "\n"
		}
		if err := t.Write(file, []byte(text)); err != nil {
			return err
		}
		if err := t.defaultsRead(ctx, opts); err != nil {
			return err
		}
		for _, o := range opts {
			now := vars[o.name]
			switch now {
			case "ON":
				now = "1"
			case "OFF":
				now = "0"
			}
			if now == o.value {
				continue
			}
			id := t.client() + "-set-" + o.name
			if err := t.OnUndo(id, now); err != nil {
				return err
			}
			if err := t.Do(ctx, id, o.value); err != nil {
				return reasonError("database_refused")
			}
		}
		return nil
	}
}

// defaultsRead checks that the next start of the database reads these values.
func (h *Host) defaultsRead(ctx context.Context, opts []option) error {
	out, err := h.Out(ctx, "db-defaults")
	if err != nil {
		return reasonError("database_file_unread")
	}
	last := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(l), "--"), "="); ok {
			last[strings.ReplaceAll(k, "-", "_")] = v
		}
	}
	for _, o := range opts {
		if last[o.name] != o.value {
			return reasonError("database_file_unread")
		}
	}
	return nil
}
