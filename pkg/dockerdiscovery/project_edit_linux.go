package dockerdiscovery

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const compose = "com.docker.compose."

type projectOperation struct {
	socket, revision, resolved string
	beforeYAML                 []byte
	conflict                   bool
	file                       *projectFile
	docker, dir, name, service string
}

// Never pass a command, a path or environment from a dashboard request.
// Validate via stdin in the original working directory. Only up uses the
// installed file, preserving Compose's own config_files label.
func (p *projectOperation) run(ctx context.Context, input []byte, args ...string) ([]byte, bool) {
	file := p.file.path
	if input != nil {
		file = "-"
	}
	fixed := []string{"--host", "unix://" + p.socket, "compose", "--project-directory", p.dir, "-p", p.name, "-f", file}
	cmd := exec.CommandContext(ctx, p.docker, append(fixed, args...)...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/nonexistent", "DOCKER_CONFIG=/nonexistent", "COMPOSE_REMOVE_ORPHANS=0", "COMPOSE_MENU=0", "COMPOSE_PROFILES=", "COMPOSE_BAKE=false", "COMPOSE_EXPERIMENTAL_GIT_REMOTE=false", "COMPOSE_EXPERIMENTAL_OCI_REMOTE=false"}
	cmd.Dir = p.dir
	cmd.Stdin = bytes.NewReader(input)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	if input == nil {
		return nil, cmd.Run() == nil
	}
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(out, maxBody+1))
	out.Close()
	return data, cmd.Wait() == nil && err == nil && len(data) <= maxBody
}

func (p *projectOperation) hash(ctx context.Context, data []byte) string {
	out, ok := p.run(ctx, data, "config", "--hash", p.service)
	service, hash, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if !ok || service != p.service || !validID(hash) {
		return ""
	}
	return hash
}

// Compare the CLI's resolved project (including inactive profiles) excluding
// the selected service. Never install or return the rendered representation.
func (x *change) model(ctx context.Context, data []byte) map[string]any {
	out, ok := x.run(ctx, data, "--profile", "*", "config", "--no-env-resolution", "--format", "json")
	if !ok {
		return nil
	}
	return x.projectScope(out)
}

func (x *change) projectScope(out []byte) map[string]any {
	var model map[string]any
	decoder := json.NewDecoder(bytes.NewReader(out))
	decoder.UseNumber()
	if decoder.Decode(&model) != nil || model["name"] != x.name {
		return nil
	}
	services, _ := model["services"].(map[string]any)
	target, _ := services[x.service].(map[string]any)
	if target == nil || target["image"] != x.info.Config.Image || target["build"] != nil || target["provider"] != nil || target["scale"] != nil || target["network_mode"] == "host" {
		return nil
	}
	name := target["container_name"]
	if name == nil {
		name = x.name + "-" + x.service + "-1"
	}
	if name != x.Name {
		return nil
	}
	for _, k := range []string{"privileged", "use_api_socket", "devices", "cap_add", "pid", "post_start", "pre_stop"} {
		if target[k] != nil {
			return nil
		}
	}
	// Reject changes to mounts, host privileges, instance count and dependencies.
	pinned := map[string]any{}
	for _, k := range []string{"volumes", "volumes_from", "configs", "secrets", "security_opt", "device_cgroup_rules", "userns_mode", "ipc", "uts", "deploy", "depends_on", "links", "profiles", "network_mode", "runtime", "platform", "develop", "models", "gpus", "env_file"} {
		if v, ok := target[k]; ok {
			pinned[k] = v
		}
	}
	services[x.service] = pinned
	return model
}

// Require a unique Engine object with matching project identity. A second
// instance or a reused project name in another directory is ambiguous.
func (p *projectOperation) current(e engine) string {
	var rows []struct {
		ID     string
		Labels map[string]string
	}
	if !e.call("GET", "/containers/json?all=1", nil, &rows) {
		return ""
	}
	id := ""
	for _, r := range rows {
		l := r.Labels
		if l[compose+"project"] != p.name {
			continue
		}
		if l[compose+"project.config_files"] != p.file.path || l[compose+"project.working_dir"] != p.dir {
			return ""
		}
		if l[compose+"service"] == p.service {
			if id != "" || !validID(r.ID) || l[compose+"container-number"] != "1" || !strings.EqualFold(l[compose+"oneoff"], "false") {
				return ""
			}
			id = r.ID
		}
	}
	return id
}

func (x *change) project(e engine) bool {
	l := x.info.Config.Labels
	x.name, x.service = l[compose+"project"], l[compose+"service"]
	path := l[compose+"project.config_files"]
	x.dir = l[compose+"project.working_dir"]
	x.reason = "compose_labels"
	if !projectName.MatchString(x.name) || !namePattern.MatchString(x.service) || l[compose+"container-number"] != "1" ||
		!strings.EqualFold(l[compose+"oneoff"], "false") || !validID(l[compose+"config-hash"]) || path == "" || x.dir == "" {
		return false
	}
	if strings.Contains(path, ",") {
		x.reason = "compose_multiple"
		return false
	}
	x.reason = "compose_path"
	if x.dir != filepath.Dir(path) || !localProjectPath(path) {
		return false
	}
	x.file = &projectFile{path: path}
	x.reason = "compose_mismatch"
	if x.current(e) != x.ID || !e.allowed() {
		return false
	}
	x.reason = "compose_path"
	x.file = openProject(path)
	if x.file == nil || !utf8.Valid(x.file.before) {
		return false
	}
	f := x.file
	x.revision = f.revision()
	if x.Revision != "" && x.revision != x.Revision {
		x.conflict = true
		return false
	}
	x.reason = "compose_cli"
	for _, bin := range []string{"/usr/bin/docker", "/usr/local/bin/docker"} {
		if _, err := exec.LookPath(bin); err == nil {
			x.docker = bin
			break
		}
	}
	if x.docker == "" {
		return false
	}
	hash := x.hash(e.ctx, f.before)
	if hash == "" {
		return false
	}
	x.reason = "compose_mismatch"
	if hash != l[compose+"config-hash"] {
		return false
	}
	var image struct {
		ID                    string
		RepoTags, RepoDigests []string
	}
	if !strings.HasPrefix(x.info.Image, "sha256:") || !validID(strings.TrimPrefix(x.info.Image, "sha256:")) ||
		!e.call("GET", "/images/"+x.info.Image+"/json", nil, &image) || image.ID != x.info.Image ||
		!slices.Contains(append(image.RepoTags, image.RepoDigests...), x.info.Config.Image) {
		return false
	}
	before := x.model(e.ctx, f.before)
	if before == nil {
		return false
	}
	if x.YAML == "" {
		x.beforeYAML = f.before
		return f.matches(f.before)
	}
	x.reason = "compose_yaml"
	f.after = []byte(x.YAML)
	if bytes.Equal(f.after, f.before) {
		return false
	}
	if _, ok := x.run(e.ctx, f.after, "config", "-q"); !ok {
		return false
	}
	x.reason = "compose_unsafe"
	if !reflect.DeepEqual(before, x.model(e.ctx, f.after)) {
		return false
	}
	x.resolved = x.hash(e.ctx, f.after)
	x.after = "running"
	return x.resolved != "" && f.matches(f.before)
}

func (p *projectOperation) up(e engine) bool {
	if !e.allowed() {
		return false
	}
	_, ok := p.run(e.ctx, nil, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "--", p.service)
	return ok
}

func (x *change) observe(e engine, hash string) (string, verification) {
	id := x.current(e)
	r, _, ok := e.inspect(id)
	if !ok || r.Name != "/"+x.Name || r.Image != x.info.Image || r.Config.Labels[compose+"config-hash"] != hash {
		return "", pending
	}
	return id, e.verify(id, x.Name, true, nil)
}

func (x *change) deploy(e, recovery engine) string {
	f := x.file
	defer f.release()
	if x.current(e) != x.ID || !e.allowed() || !f.swap(false) {
		return "conflict"
	}
	if !f.matches(f.after) {
		return "uncertain"
	}
	ok := x.up(e)
	if e.ctx.Err() != nil || !f.matches(f.after) {
		return "uncertain"
	}
	old := x.info.Config.Labels[compose+"config-hash"]
	id, status := x.observe(e, x.resolved)
	if ok && status == verified && f.matches(f.after) {
		return "done"
	}
	// A lost reply or a still-starting replacement is not a failed deployment.
	// Restore only if the old instance survived intact or a known replacement
	// failed health checks. Never retry the submitted configuration.
	if !ok && id == "" {
		id, status = x.observe(recovery, old)
		if id == x.ID && status == verified && f.swap(true) && f.matches(f.before) {
			return "reverted"
		}
	}
	if status == failed && id != "" && id != x.ID && x.current(recovery) == id && recovery.allowed() &&
		f.swap(true) && f.matches(f.before) && x.up(recovery) {
		if _, status = x.observe(recovery, old); status == verified && f.matches(f.before) {
			return "reverted"
		}
	}
	return "uncertain"
}
