package main

import (
	"encoding/json"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"os"
	"runtime"
)

const controlType = 0x444f4303

func controlEnabled(o dockerOffer) bool {
	_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
	values := o.header.Get("nezha-docker-control")
	socket, _ := directSocket()
	return runtime.GOOS == "linux" && !proxy && o.socket == socket &&
		discoveryAccepted(o.header, o.socket) && dockerDeltaAccepted(o.header) &&
		len(values) == 1 && values[0] == "1" && !loadRuntimeConfig().DisableCommandExecute
}
func (d *dockerSession) manage(tasks *requestTaskSession, o dockerOffer, dirty chan<- struct{}) {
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
			// A preview does not change the inventory. Reconcile actual
			// attempts with the same coalesced hint as a Docker event.
			var reply dockerdiscovery.DockerReply
			if json.Unmarshal([]byte(result), &reply) == nil && (reply.Code == "preview" || reply.Code == "refused" || reply.Code == "conflict") {
				continue
			}
			select {
			case dirty <- struct{}{}:
			default:
			}
		}
	}
}
