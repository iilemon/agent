// Command docker-proxy exposes a single explicitly configured read-only
// Docker projection on a private Unix socket. It never serves TCP.
package main

import (
	"flag"
	"fmt"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

type counters struct{ rx, tx atomic.Int64 }
type tracked struct {
	net.Conn
	c *counters
}

func (t tracked) Read(b []byte) (int, error) {
	n, e := t.Conn.Read(b)
	t.c.rx.Add(int64(n))
	return n, e
}
func (t tracked) Write(b []byte) (int, error) {
	n, e := t.Conn.Write(b)
	t.c.tx.Add(int64(n))
	return n, e
}

type listener struct {
	net.Listener
	c *counters
}

func (l listener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return tracked{c, l.c}, nil
}
func main() {
	upstream := flag.String("upstream", "", "absolute engine Unix socket")
	path := flag.String("listen", "", "new Unix socket in a trusted directory")
	group := flag.Bool("group", false, "permit access by the process group")
	meter := flag.Bool("meter", false, "print aggregate client byte counts on SIGUSR1")
	flag.Parse()
	if !filepath.IsAbs(*upstream) || !filepath.IsAbs(*path) || filepath.Clean(*upstream) == filepath.Clean(*path) || flag.NArg() != 0 {
		os.Exit(2)
	}
	st, e := os.Lstat(*upstream)
	if e != nil || st.Mode()&os.ModeSocket == 0 {
		os.Exit(2)
	}
	syscall.Umask(0077)
	sock, e := net.Listen("unix", *path)
	if e != nil {
		os.Exit(2)
	}
	defer sock.Close()
	if *group && os.Chmod(*path, 0660) != nil {
		return
	}
	if *meter {
		c := new(counters)
		sock = listener{sock, c}
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGUSR1)
		go func() {
			for range ch {
				fmt.Printf("%d %d\n", c.rx.Load(), c.tx.Load())
			}
		}()
	}
	server := http.Server{Handler: dockerdiscovery.Proxy(*upstream), ReadHeaderTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	server.SetKeepAlivesEnabled(false)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	go func() { <-stop; server.Close() }()
	if server.Serve(sock) != http.ErrServerClosed {
		os.Exit(1)
	}
}
