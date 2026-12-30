package dockerdiscovery

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDockerProxy(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "engine")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	id := "sha256:" + strings.Repeat("a", 64)
	var calls atomic.Int32
	engine := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.Header.Get("Cookie") != "" {
			t.Error("request forwarding")
		}
		switch r.RequestURI {
		case "/containers/json?all=1":
			fmt.Fprintf(w, "[%s]", strings.Replace(row, "{", `{"ImageID":"`+id+`",`, 1))
		case eventPath:
			fmt.Fprintln(w, `{"Type":"image","Action":"start"}
{"Type":"container","Action":"exec_create: PRIVATE"}
{"Type":"container","Action":"health_status: PRIVATE","Actor":{"Attributes":{"secret":"PRIVATE"}}}`)
		default:
			t.Error("unexpected upstream")
		}
	})}
	go engine.Serve(ln)
	defer engine.Close()
	p := Proxy(socket)
	call := func(method, path string, status int) string {
		req := httptest.NewRequest(method, path, nil)
		req.Host = "docker"
		req.Header.Set("Cookie", "PRIVATE")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		data := w.Body.String()
		if w.Code != status || strings.Contains(data, "PRIVATE") {
			t.Fatal(w.Code, path, data)
		}
		return data
	}
	inspect := "/images/" + id + "/json"
	for _, path := range []string{inspect, "/containers/json", "/containers/json?all=1&x=1", "/containers/%6ason?all=1", "//containers/json?all=1", "/events", "/events?filters={}", "/version", "/images/json", "/containers/a/logs", "/containers/a/start", "/exec", "/build", "/volumes", "/images/../json", "/v1.44/containers/json?all=1"} {
		call("GET", path, 403)
	}
	for _, method := range []string{"POST", "HEAD", "PATCH", "DELETE", "PUT", "CONNECT", "OPTIONS"} {
		call(method, "/containers/json?all=1", 403)
	}
	if calls.Load() != 0 {
		t.Fatal("unexpected upstream calls")
	}
	data := call("GET", eventPath, 200)
	if strings.Count(data, "Action") != 1 || !strings.Contains(data, "health_status") {
		t.Fatal(data)
	}

	if strings.Contains(call("GET", "/containers/json?all=1", 200), id) {
		t.Fatal("identity exposed by default")
	}
	call("GET", inspect, 403)
	engine.Close()
	if _, err := List(t.Context(), socket); err != errSocket {
		t.Fatal("collector failure mislabeled as engine outage", err)
	}
	call("GET", "/containers/json?all=1", 503)
}
