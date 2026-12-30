//go:build !linux

package dockerdiscovery

func (x *change) project(e engine) bool    { return false }
func (f *projectFile) swap(undo bool) bool { return false }
func (f *projectFile) matches([]byte) bool { return false }
func (f *projectFile) release()            {}
