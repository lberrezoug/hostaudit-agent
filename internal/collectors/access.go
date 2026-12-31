package collectors

import (
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// account is who runs a program. The agent runs as root, and any account chooses the
// folders, the arguments and the settings of its own programs: what they name is only
// read when that account could read it itself.
type account struct {
	uid    int
	groups []int
}

func accountOf(fsys fs.FS, status string) account {
	a := account{uid: -1}
	b, err := fs.ReadFile(fsys, status)
	if err != nil {
		return a
	}
	for _, l := range strings.Split(string(b), "\n") {
		name, value, _ := strings.Cut(l, ":")
		f := strings.Fields(value)
		switch {
		case name == "Uid" && len(f) == 4: // real, effective, saved, file system
			if n, err := strconv.Atoi(f[1]); err == nil {
				a.uid = n
			}
		case name == "Gid" && len(f) == 4:
			if n, err := strconv.Atoi(f[1]); err == nil {
				a.groups = append(a.groups, n)
			}
		case name == "Groups":
			for _, g := range f {
				if n, err := strconv.Atoi(g); err == nil {
					a.groups = append(a.groups, n)
				}
			}
		}
	}
	return a
}

// reads tells whether the account may read a file or a folder, by the ordinary rights of
// it and of the folders above. name has no link in it (safefs.Resolve).
func (a account) reads(fsys fs.FS, name string) bool {
	if a.uid == 0 {
		return true
	}
	for dir := name; ; dir = path.Dir(dir) {
		info, err := fs.Lstat(fsys, dir)
		if err != nil {
			return false
		}
		need := fs.FileMode(1) // to go through a folder
		if dir == name {
			need = 4
			if info.IsDir() {
				need = 5
			}
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if ok && !a.may(info.Mode().Perm(), int(st.Uid), int(st.Gid), need) {
			return false
		}
		if dir == "." {
			return true
		}
	}
}

func (a account) may(mode fs.FileMode, uid, gid int, need fs.FileMode) bool {
	switch {
	case a.uid < 0:
	case a.uid == uid:
		mode >>= 6
	case slices.Contains(a.groups, gid):
		mode >>= 3
	}
	return mode&need == need
}
