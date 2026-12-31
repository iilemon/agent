package dockerdiscovery

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func projectFixture(t *testing.T) *projectFile {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "demo")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("mkdir")
	}
	path := filepath.Join(dir, "compose.yaml")
	if os.WriteFile(path, []byte("old"), 0600) != nil {
		t.Fatal("create")
	}
	t.Setenv("NDM_COMPOSE_ROOT", "")
	if openProject(path) != nil {
		t.Fatal("empty root must disable editing")
	}
	t.Setenv("NDM_COMPOSE_ROOT", root)
	f := openProject(path)
	if f == nil {
		t.Fatal("fixture")
	}
	f.after = []byte("new")
	t.Cleanup(f.release)
	return f
}

func TestControlProjectGuards(t *testing.T) {
	for _, kind := range []string{"bytes", "permissions", "oversize", "replace", "hardlink", "symlink", "revoke"} {
		t.Run(kind, func(t *testing.T) {
			f := projectFixture(t)
			if !f.swap(false) {
				t.Fatal("first swap")
			}
			g := openProject(f.path)
			if g == nil {
				t.Fatal("cannot read current project")
			}
			g.after = []byte("competing write")
			if g.swap(false) {
				g.release()
				t.Fatal("concurrent swap")
			}
			var err error
			switch kind {
			case "bytes":
				err = os.WriteFile(f.path, []byte("user edits"), 0600)
			case "permissions":
				err = os.Chmod(f.path, 0644)
			case "oversize":
				err = os.WriteFile(f.path, make([]byte, 65537), 0600)
			case "replace", "symlink":
				if err = os.Rename(f.path, f.path+".old"); err != nil {
					t.Fatal(err)
				}
				if kind == "replace" {
					err = os.WriteFile(f.path, f.after, 0600)
				} else {
					err = os.Symlink(f.path+".old", f.path)
				}
			case "hardlink":
				err = os.Link(f.path, f.path+".old")
			case "revoke":
				t.Setenv("NDM_COMPOSE_ROOT", "")
			}
			if err != nil {
				t.Fatal(err)
			}
			if f.matches(f.after) || f.swap(true) {
				t.Fatal("overwrote drift")
			}
		})
	}
}

func TestControlAutomaticProject(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NDM_COMPOSE_ROOT", "")
	os.Unsetenv("NDM_COMPOSE_ROOT")
	root := filepath.Join(home, "deploy here")
	dir := filepath.Join(root, "nested", "custom app")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "app stack.yml")
	const spec = "services:\n  worker:\n    image: lab:local\n    command: [sleep, \"10\"]\n    network_mode: none\n    restart: \"no\" # keep\n  other:\n    image: ${IMAGE}\n"
	if err := os.WriteFile(path, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	const p = "com.docker.compose."
	for _, tc := range []struct {
		mode string
		want bool
	}{
		{"auto", true}, {"bind", false}, {"lifecycle", true}, {"missing", false}, {"explicit", true}, {"unclean-root", false}, {"wrong-root", false}, {"disabled", false},
		{"relative-root", false}, {"project-alias", false}, {"wrong-file", false}, {"forged", false},
		{"name", false}, {"duplicate", false}, {"command", false}, {"live-policy", false}, {"hash", false},
		{"image-id", false}, {"tag", false}, {"different-service", false}, {"bad-ancestor", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			op := DockerOperation{ID: strings.Repeat("a", 64), Name: "sample-worker-1", Action: "policy", Value: "always"}
			labels := map[string]string{p + "project": "sample", p + "service": "worker", p + "project.working_dir": dir, p + "project.config_files": path, p + "oneoff": "False", p + "container-number": "1", p + "config-hash": strings.Repeat("b", 64)}
			info := inspection{ID: op.ID, Name: "/" + op.Name, Image: "sha256:" + strings.Repeat("c", 64)}
			info.State.Status = "running"
			info.HostConfig.NetworkMode = "none"
			info.HostConfig.RestartPolicy.Name = "no"
			info.Config.Cmd = []string{"sleep", "10"}
			info.Config.Labels = labels
			image := map[string]any{"Id": info.Image, "RepoTags": []string{"lab:local"}}
			row := map[string]any{"Id": op.ID, "Names": []string{info.Name}, "ImageID": info.Image, "Labels": labels}
			rows := []map[string]any{row}
			switch tc.mode {
			case "bind":
				info.HostConfig.Binds = []string{"/private:/data:rw"}
			case "lifecycle":
				op.Action, op.Value = "stop", ""
			case "missing":
				op.Action, op.Value = "stop", ""
				delete(labels, p+"project.config_files")
			case "explicit":
				t.Setenv("NDM_COMPOSE_ROOT", root)
			case "unclean-root":
				t.Setenv("NDM_COMPOSE_ROOT", root+"/.")
			case "wrong-root":
				t.Setenv("NDM_COMPOSE_ROOT", root+"-other")
			case "disabled":
				t.Setenv("NDM_COMPOSE_ROOT", "")
			case "relative-root":
				t.Setenv("NDM_COMPOSE_ROOT", "projects")
			case "project-alias":
				labels[p+"project.working_dir"] = dir + "/."
			case "wrong-file":
				labels[p+"project.config_files"] = path + ",override.yaml"
			case "forged":
				row["ID"] = strings.Repeat("d", 64)
				delete(row, "Id")
			case "name":
				row["Names"] = []string{"/different"}
			case "duplicate":
				rows = append(rows, row)
			case "command":
				info.Config.Cmd[1] = "20"
			case "live-policy":
				info.HostConfig.RestartPolicy.Name = "unless-stopped"
			case "hash":
				labels[p+"config-hash"] = "unknown"
			case "image-id":
				image["Id"] = "sha256:" + strings.Repeat("e", 64)
			case "tag":
				image["RepoTags"] = []string{"lab:moved"}
			case "different-service":
				row["Labels"] = map[string]string{p + "project": "sample", p + "service": "neighbor"}
			case "bad-ancestor":
				t.Setenv("NDM_COMPOSE_ROOT", root)
				if err := os.Chmod(home, 0770); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(home, 0700)
			}
			h := scriptedEngine(func(r *http.Request) (int, any) {
				if r.Method != "GET" {
					t.Fatal("preview attempted mutation")
				}
				switch r.URL.RequestURI() {
				case "/containers/" + op.ID + "/json":
					return 200, info
				case "/images/" + info.Image + "/json":
					return 200, image
				case "/containers/json?all=1":
					return 200, rows
				default:
					t.Fatalf("unexpected request %s", r.URL)
					return 404, nil
				}
			})
			x := change{DockerOperation: op}
			if ok := x.prepare(engine{&http.Client{Transport: h}, t.Context(), func() bool { return true }}); ok != tc.want {
				t.Fatalf("preview=%v reason=%s", ok, x.reason)
			}
			if tc.want {
				want := ""
				if op.Action != "stop" {
					want = strings.Replace(spec, `"no"`, `"always"`, 1)
				}
				if x.file == nil || string(x.file.after) != want {
					t.Fatal("unexpected project edit")
				}
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != spec {
				t.Fatal("preview changed file")
			}
		})
	}
}

func TestControlProjectDeleteReconciliation(t *testing.T) {
	for _, tc := range []struct{ mode, result, file string }{
		{"removed", "done", "new"}, {"kept", "uncertain", "new"}, {"unknown", "uncertain", "new"}, {"rollback-failed", "uncertain", "new"}, {"rollback", "reverted", "old"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := projectFixture(t)
			old, next := strings.Repeat("a", 64), strings.Repeat("b", 64)
			x := change{DockerOperation: DockerOperation{ID: old, Name: "web", Action: "port"}, file: f, key: "80/tcp", before: "8080", after: "8081", raw: map[string]json.RawMessage{"Config": json.RawMessage("{}"), "HostConfig": json.RawMessage("{}")}}
			x.info.Image = "sha256:" + strings.Repeat("c", 64)
			x.info.State.Status = "running"
			x.info.HostConfig.NetworkMode = "bridge"
			x.info.HostConfig.PortBindings = map[string][]binding{x.key: {{"127.0.0.1", "8080"}}}
			oldName, oldState, nextState := "web", "running", "created"
			var deletes int
			h := scriptedEngine(func(r *http.Request) (int, any) {
				isOld := strings.Contains(r.URL.Path, old)
				action := filepath.Base(r.URL.Path)
				switch r.Method {
				case "POST":
					switch action {
					case "stop":
						if isOld {
							oldState = "exited"
						} else {
							nextState = "exited"
						}
					case "rename":
						oldName = r.URL.Query().Get("name")
					case "create":
						return 201, map[string]string{"Id": next}
					case "start":
						if isOld {
							oldState = "running"
						} else {
							nextState = "running"
							if strings.HasPrefix(tc.mode, "rollback") {
								return 500, nil
							}
						}
					default:
						t.Fatalf("unexpected %s", action)
					}
					return 204, nil
				case "DELETE":
					if r.URL.Query().Get("v") != "0" || r.URL.Query().Get("force") != "0" {
						t.Fatal("unsafe removal")
					}
					deletes++
					if !isOld && tc.mode == "rollback" {
						return 204, nil
					}
					return 0, nil
				}
				id, name, state, port := next, "web", nextState, "8081"
				if isOld {
					if deletes > 0 && tc.mode == "removed" {
						return 404, nil
					}
					if deletes > 0 && tc.mode == "unknown" {
						return 0, nil
					}
					id, name, state, port = old, oldName, oldState, "8080"
				}
				return 200, map[string]any{"Id": id, "Image": x.info.Image, "Name": "/" + name, "State": map[string]string{"Status": state}, "HostConfig": hostSettings{NetworkMode: "bridge", ReadonlyRootfs: true, PortBindings: map[string][]binding{x.key: {{"127.0.0.1", port}}}}}
			})
			result := x.apply(engine{&http.Client{Transport: h}, t.Context(), func() bool { return true }})
			b, err := os.ReadFile(f.path)
			if result != tc.result || err != nil || string(b) != tc.file || deletes != 1 {
				t.Fatal(result, string(b), err, deletes)
			}
		})
	}
}
