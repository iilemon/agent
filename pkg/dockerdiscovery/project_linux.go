package dockerdiscovery

import (
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var projectName = regexp.MustCompile("^[a-z0-9][a-z0-9_-]*$")

func (x *change) project(e engine) bool {
	const p = "com.docker.compose."
	labels := x.info.Config.Labels
	name, service := labels[p+"project"], labels[p+"service"]
	path, dir := labels[p+"project.config_files"], labels[p+"project.working_dir"]
	x.reason = "compose_labels"
	if !projectName.MatchString(name) || !namePattern.MatchString(service) || labels[p+"container-number"] != "1" ||
		!strings.EqualFold(labels[p+"oneoff"], "false") || !validID(labels[p+"config-hash"]) || path == "" || dir == "" {
		return false
	}
	// Compose joins paths with commas. A literal comma is ambiguous too.
	if strings.Contains(path, ",") {
		x.reason = "compose_multiple"
		return false
	}
	if dir != filepath.Dir(path) || !localProjectPath(path) {
		x.reason = "compose_path"
		return false
	}
	// Before touching disk, cross-check the unique service and immutable
	// local image. Never invoke Compose or resolve a tag over the network.
	x.reason = "compose_mismatch"
	var image struct {
		ID                    string
		RepoTags, RepoDigests []string
		Config                struct{ Cmd, Entrypoint []string }
	}
	if !strings.HasPrefix(x.info.Image, "sha256:") || !validID(strings.TrimPrefix(x.info.Image, "sha256:")) ||
		!e.call("GET", "/images/"+x.info.Image+"/json", nil, &image) || image.ID != x.info.Image {
		return false
	}
	var rows []struct {
		ID, ImageID string
		Names       []string
		Labels      map[string]string
	}
	if !e.call("GET", "/containers/json?all=1", nil, &rows) {
		return false
	}
	seen := false
	for _, r := range rows {
		if r.Labels[p+"project"] != name || r.Labels[p+"service"] != service {
			continue
		}
		if seen || r.ID != x.ID || r.ImageID != x.info.Image || len(r.Names) != 1 || r.Names[0] != "/"+x.Name ||
			r.Labels[p+"project.working_dir"] != dir || r.Labels[p+"project.config_files"] != path ||
			r.Labels[p+"config-hash"] != labels[p+"config-hash"] || r.Labels[p+"container-number"] != "1" ||
			r.Labels[p+"oneoff"] != labels[p+"oneoff"] {
			return false
		}
		seen = true
	}
	if !seen || !e.allowed() || e.ctx.Err() != nil {
		return false
	}
	file := openProject(path)
	if file == nil {
		x.reason = "compose_path"
		return false
	}
	if !x.editProject(file, service, append(image.RepoTags, image.RepoDigests...), image.Config.Cmd, image.Config.Entrypoint) {
		return false
	}
	x.file, x.reason = file, ""
	return true
}

func localProjectPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == "/" ||
		strings.ContainsAny(path, "\x00\r\n,") || strings.Contains(path, "\uFFFD") {
		return false
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
	default:
		return false
	}
	if root, set := os.LookupEnv("NDM_COMPOSE_ROOT"); set {
		return filepath.IsAbs(root) && root != "/" && filepath.Clean(root) == root && strings.HasPrefix(path, root+"/")
	}
	return true
}

// Walk from / without following links, even if an ancestor changes between
// checks. Only root-owned sticky ancestors may be shared (e.g. /tmp).
func projectDir(path string) *os.File {
	if !localProjectPath(path) {
		return nil
	}
	const flags = unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags|unix.O_PATH, 0)
	if err != nil {
		return nil
	}
	parts := strings.Split(filepath.Dir(path)[1:], "/")
	for i, part := range parts {
		leaf := i == len(parts)-1
		mode := unix.O_PATH
		if leaf {
			mode = unix.O_RDONLY
		}
		next, err := unix.Openat(fd, part, flags|mode, 0)
		unix.Close(fd)
		if err != nil {
			return nil
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || leaf && st.Mode&0700 != 0700 || int(st.Uid) != os.Geteuid() && (leaf || st.Uid != 0) ||
			st.Mode&0022 != 0 && (leaf || st.Uid != 0 || st.Mode&unix.S_ISVTX == 0) {
			unix.Close(fd)
			return nil
		}
	}
	// Network and pseudo-filesystems do not establish a local source.
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) == nil && fs.Flags&unix.ST_RDONLY == 0 {
		switch uint32(fs.Type) {
		case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC:
			return os.NewFile(uintptr(fd), filepath.Dir(path))
		}
	}
	unix.Close(fd)
	return nil
}

func sameProjectSource(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) &&
		a.Sys().(*syscall.Stat_t).Ctim == b.Sys().(*syscall.Stat_t).Ctim
}

// Atomic replacement cannot silently discard ACLs, security labels or
// other extended attributes. Unknown attribute support is not permission.
func plainFile(fd int) bool {
	n, err := unix.Flistxattr(fd, nil)
	return err == unix.ENOTSUP || err == nil && n == 0
}

func openProject(path string) *projectFile {
	f := &projectFile{path: path}
	f.before = f.read()
	if f.before == nil {
		return nil
	}
	return f
}

func (f *projectFile) read() []byte {
	dir := projectDir(f.path)
	if dir == nil {
		return nil
	}
	defer dir.Close()
	parent, err := dir.Stat()
	if err != nil || f.directory != nil && !os.SameFile(parent, f.directory) {
		return nil
	}
	base := filepath.Base(f.path)
	var st unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), base, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil
	}
	// A single-file bind mount cannot be replaced by renaming a sibling.
	// NO_XDEV detects it even when both mount points use the same device.
	fd, err := unix.Openat2(int(dir.Fd()), base, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil
	}
	in := os.NewFile(uintptr(fd), base)
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode()&^0044 != 0600 || info.Size() > 65536 ||
		f.source != nil && !sameProjectSource(f.source, info) {
		return nil
	}
	src := info.Sys().(*syscall.Stat_t)
	if src.Dev != st.Dev || src.Ino != st.Ino || int(src.Uid) != os.Geteuid() || src.Nlink != 1 || !plainFile(fd) {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(in, 65537))
	if err != nil || int64(len(data)) != info.Size() {
		return nil
	}
	current, err := os.Lstat(f.path)
	if err != nil || !sameProjectSource(info, current) {
		return nil
	}
	f.directory, f.source = parent, info
	return data
}

func (f *projectFile) matches(expected []byte) bool {
	data := f.read()
	return data != nil && bytes.Equal(data, expected)
}

func (f *projectFile) release() {
	if f.lock != nil {
		f.lock.Close()
		f.lock = nil
	}
}

// flock coordinates cooperating writers only. Re-check the original again
// just before committing, with both names relative to the locked directory.
func (f *projectFile) swap(undo bool) bool {
	old, next := f.before, f.after
	if undo {
		if f.lock == nil {
			return false
		}
		old, next = next, old
	} else {
		if f.lock != nil {
			return false
		}
		dir := projectDir(f.path)
		if dir == nil {
			return false
		}
		fi, err := dir.Stat()
		if err != nil || !os.SameFile(fi, f.directory) || unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			dir.Close()
			return false
		}
		f.lock = dir
	}
	if len(next) == 0 || len(next) > 65536 || !f.matches(old) {
		return false
	}
	dirfd, name := int(f.lock.Fd()), ".ndm-"+rand.Text()
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return false
	}
	tmp := os.NewFile(uintptr(fd), name)
	defer tmp.Close()
	defer unix.Unlinkat(dirfd, name, 0)
	src := f.source.Sys().(*syscall.Stat_t)
	if _, err := tmp.Write(next); err != nil || tmp.Chown(-1, int(src.Gid)) != nil || tmp.Chmod(f.source.Mode().Perm()) != nil ||
		!plainFile(fd) || tmp.Sync() != nil || !f.matches(old) || unix.Renameat(dirfd, name, dirfd, filepath.Base(f.path)) != nil {
		return false
	}
	// Rename updates ctime. Keep the descriptor identity even if the path
	// changes before the caller's mandatory post-commit verification.
	if info, err := tmp.Stat(); err == nil {
		f.source = info
	}
	return true
}
