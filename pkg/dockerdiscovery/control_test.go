package dockerdiscovery

import (
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestControlAdmission(t *testing.T) {
	id := strings.Repeat("a", 64)
	socket := filepath.Join(t.TempDir(), "lab.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	var drift atomic.Bool
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			writes.Add(1)
			w.WriteHeader(204)
			return
		}
		name := "/example"
		if drift.Load() {
			name = "/different"
		}
		json.NewEncoder(w).Encode(map[string]any{"Id": id, "Name": name, "State": map[string]string{"Status": "exited"}, "Config": map[string]any{"Env": []string{"PRIVATE"}}})
	})}
	go server.Serve(l)
	defer server.Close()
	var c Controller
	q := DockerRequest{DockerOperation: DockerOperation{ID: id, Name: "example", Action: "delete"}, Request: strings.Repeat("b", 32), Expires: time.Now().Unix() + 7}
	send := func(allow bool, want string) string {
		raw, _ := json.Marshal(q)
		got := c.Handle(t.Context(), socket, string(raw), func() bool { return allow })
		var reply DockerReply
		if json.Unmarshal([]byte(got), &reply) != nil || reply.Code != want || strings.Contains(got, "PRIVATE") {
			t.Fatal(got, want)
		}
		return reply.Token
	}
	send(false, "refused")
	q.Expires -= 10
	send(true, "refused")
	q.Expires += 10
	q.Token = send(true, "preview")
	drift.Store(true)
	send(true, "refused")
	drift.Store(false)
	send(true, "conflict")
	q.Token = ""
	q.Token = send(true, "preview")
	send(true, "done")
	send(true, "conflict")
	if writes.Load() != 1 {
		t.Fatal("replay")
	}
}
