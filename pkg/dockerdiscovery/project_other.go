//go:build !linux

package dockerdiscovery

type projectOperation struct {
	socket, revision, resolved string
	beforeYAML                 []byte
	conflict                   bool
}

func (x *change) project(engine) bool          { return false }
func (x *change) deploy(engine, engine) string { return "refused" }
