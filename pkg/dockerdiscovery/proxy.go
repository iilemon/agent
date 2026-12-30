package dockerdiscovery

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The downstream request never reaches Docker. Construct each upstream GET
// from fixed paths and filters.
type proxy struct {
	socket string
	slots  chan struct{}
}

var eventPath = "/events?filters=" + url.QueryEscape(`{"type":["container"]}`)

func Proxy(socket string) http.Handler {
	return &proxy{socket: socket, slots: make(chan struct{}, 32)}
}
func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !filepath.IsAbs(p.socket) || r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.IsAbs() || r.Host != "docker" || r.Header.Get("Upgrade") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Registry-Auth") != "" {
		w.WriteHeader(403)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		w.WriteHeader(429)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.RequestURI {
	case "/containers/json?all=1":
		p.containers(w, r)
	case eventPath:
		p.events(w, r)
	default:
		id, ok := strings.CutPrefix(r.RequestURI, startPath)
		if !ok || !validID(id) {
			w.WriteHeader(403)
			return
		}
		stamp, _ := readStart(r.Context(), p.socket, id, false)
		if stamp == 0 {
			w.WriteHeader(502)
			return
		}
		json.NewEncoder(w).Encode(stamp)
	}
}

type summary struct {
	Compose    bool  `json:",omitempty"`
	Ports      Ports `json:",omitempty"`
	HostConfig struct {
		NetworkMode string `json:",omitempty"`
	}
	Created      int64 `json:",omitempty"`
	ID           string
	Names        [1]string
	Image, State string
	Status       string `json:",omitempty"`
}

func (p *proxy) containers(w http.ResponseWriter, r *http.Request) {
	rows, err := List(r.Context(), p.socket)
	if err != nil {
		if err == errSocket {
			w.Header().Set("X-Ndm-Engine", "offline")
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(502)
		return
	}
	out := make([]summary, len(rows))
	for i, row := range rows {
		v := summary{Compose: row.Compose, Created: row.Created, ID: row.ID, Names: [1]string{"/" + row.Name}, Image: row.Image, State: row.State}
		v.Ports = row.Ports
		v.HostConfig.NetworkMode = row.Mode
		switch row.Health {
		case "healthy", "unhealthy":
			v.Status = "(" + row.Health + ")"
		case "starting":
			v.Status = "(health: starting)"
		}
		out[i] = v
	}
	json.NewEncoder(w).Encode(out)
}
func (p *proxy) events(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), "GET", "http://docker"+eventPath, nil)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	resp, err := localClient(p.socket).Do(req)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		w.WriteHeader(502)
		return
	}
	rc := http.NewResponseController(w)
	if rc.Flush() != nil {
		return
	}
	scan := bufio.NewScanner(resp.Body)
	encoder := json.NewEncoder(w)
	for scan.Scan() {
		line := scan.Bytes()
		keep, err := relevant(line)
		if err != nil {
			return
		}
		if !keep {
			continue
		}
		var event signalEvent
		if json.Unmarshal(line, &event) != nil {
			return
		}
		event.Action, _, _ = strings.Cut(event.Action, ":")
		if attrs := event.Actor.Attributes; attrs != nil {
			code, err := strconv.ParseUint(attrs.Exit, 10, 8)
			if event.Action != "die" || err != nil {
				event.Actor.Attributes = nil
			} else {
				attrs.Exit = strconv.FormatUint(code, 10)
			}
		}
		if !validID(event.Actor.ID) || event.TimeNano <= 0 {
			event.Actor.ID = ""
			event.TimeNano = 0
		}
		_ = rc.SetWriteDeadline(time.Now().Add(4 * time.Second))
		if encoder.Encode(event) != nil || rc.Flush() != nil {
			return
		}
		_ = rc.SetWriteDeadline(time.Time{})
	}
}
