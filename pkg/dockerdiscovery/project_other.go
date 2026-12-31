//go:build !linux

package dockerdiscovery

import "os"

func sameProjectSource(a, b os.FileInfo) bool { return false }

func (x *change) project(e engine) bool    { return false }
func (f *projectFile) swap(undo bool) bool { return false }
func (f *projectFile) matches([]byte) bool { return false }
func (f *projectFile) release()            {}
