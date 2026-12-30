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
	q.Confirm = q.Name
	drift.Store(true)
	send(true, "refused")
	drift.Store(false)
	send(true, "conflict")
	q.Token = ""
	q.Confirm = ""
	q.Token = send(true, "preview")
	send(true, "refused")
	q.Token = ""
	q.Token = send(true, "preview")
	q.Confirm = q.Name
	send(true, "done")
	send(true, "conflict")
	if writes.Load() != 1 {
		t.Fatal("replay")
	}
}

func TestControlResourceBounds(t *testing.T) {
	id := strings.Repeat("a", 64)
	socket := filepath.Join(t.TempDir(), "resources.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var memory, cpu atomic.Int64
	memory.Store(128 << 20)
	cpu.Store(1000000000)
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/info" {
			json.NewEncoder(w).Encode(map[string]bool{"MemoryLimit": true, "CpuCfsQuota": true, "CpuCfsPeriod": true})
			return
		}
		if r.Method == "POST" {
			var v map[string]int64
			json.NewDecoder(r.Body).Decode(&v)
			if n, ok := v["Memory"]; ok {
				memory.Store(n)
			}
			if n, ok := v["NanoCpus"]; ok {
				cpu.Store(n)
			}
			w.Write([]byte("{}"))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"Id": id, "Name": "/example", "State": map[string]string{"Status": "exited"}, "HostConfig": map[string]any{"Memory": memory.Load(), "NanoCpus": cpu.Load()}})
	})}
	go server.Serve(l)
	defer server.Close()
	var c Controller
	for _, tc := range []struct {
		action, value string
		ok            bool
	}{{"memory", "192", true}, {"cpu", "500", true}, {"memory", "1", false}, {"cpu", "-1", false}, {"exec", "1", false}} {
		q := DockerRequest{DockerOperation: DockerOperation{ID: id, Name: "example", Action: tc.action, Value: tc.value}, Request: strings.Repeat("b", 32), Expires: time.Now().Unix() + 7}
		call := func() DockerReply {
			raw, _ := json.Marshal(q)
			var reply DockerReply
			json.Unmarshal([]byte(c.Handle(t.Context(), socket, string(raw), func() bool { return true })), &reply)
			return reply
		}
		plan := call()
		if !tc.ok {
			if plan.Code != "refused" {
				t.Fatal(tc)
			}
			continue
		}
		q.Token = plan.Token
		if plan.Code != "preview" || call().Code != "done" {
			t.Fatal(tc)
		}
	}
	if cpu.Load() != 500000000 || memory.Load() != 192<<20 {
		t.Fatal("incorrect units")
	}
}
