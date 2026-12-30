package main

import (
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"os"
	"path/filepath"
	"runtime"
)

const controlType = 0x444f4303

func controlEnabled(o dockerOffer) bool {
	_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
	values := o.header.Get("nezha-docker-control")
	return runtime.GOOS == "linux" && !proxy && filepath.IsAbs(o.socket) && os.Getenv("NDM_DOCKER_SOCKET") == o.socket && len(values) == 1 && values[0] == "1" && !loadRuntimeConfig().DisableCommandExecute
}
func (d *dockerSession) manage(tasks *requestTaskSession, o dockerOffer) {
	var controller dockerdiscovery.Controller
	ctx := tasks.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case raw := <-d.ops:
			result := controller.Handle(ctx, o.socket, raw, func() bool { return controlEnabled(o) })
			if tasks.Send(&pb.TaskResult{Type: controlType, Data: result, Successful: true}) != nil {
				return
			}
			select {
			case d.resync <- struct{}{}:
			default:
			}
		}
	}
}
