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
	t.Setenv("NDM_COMPOSE_ROOT", root)
	t.Setenv("NDM_COMPOSE_SINGLE_WRITER", "")
	if openProject(path) != nil {
		t.Fatal("missing exclusive writer consent")
	}
	t.Setenv("NDM_COMPOSE_SINGLE_WRITER", "1")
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
				t.Setenv("NDM_COMPOSE_SINGLE_WRITER", "0")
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
