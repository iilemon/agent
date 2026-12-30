package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// The handshake belongs to this connection only. Never wrap a disabled stream.
type dockerOffer struct {
	socket string
	header metadata.MD
}

func (o *dockerOffer) report(client pb.NezhaServiceClient, ctx context.Context, host *pb.Host) (*pb.Uint64Receipt, error) {
	if !filepath.IsAbs(o.socket) {
		return client.ReportSystemInfo2(ctx, host)
	}
	return client.ReportSystemInfo2(discoveryOffer(ctx, o.socket), host, grpc.Header(&o.header))
}

func (o dockerOffer) context(ctx context.Context) context.Context {
	if !discoveryAccepted(o.header, o.socket) {
		return ctx
	}
	if dockerDeltaAccepted(o.header) {
		return discoveryOffer(ctx, o.socket)
	}
	return metadata.AppendToOutgoingContext(ctx, dockerCapability, "1")
}

// Bind before starting either daemon. All results still pass through the
// original requestTaskSession send lock, cancellation and shutdown sequence.
func (o dockerOffer) bind(s *connectionSession, stream pb.NezhaService_RequestTaskClient) *requestTaskSession {
	if !discoveryAccepted(o.header, o.socket) {
		return s.bindRequestTask(stream)
	}
	if !dockerDeltaAccepted(o.header) {
		tasks := s.bindRequestTask(stream)
		s.startDaemon(func() { reportDocker(tasks, o.socket) })
		return tasks
	}
	alerts := o.header.Get("nezha-docker-alerts")
	network := o.header.Get("nezha-docker-network")
	d := &dockerSession{alerts: len(alerts) == 1 && alerts[0] == "1", network: len(network) == 1 && network[0] == "1", signals: signalsAccepted(o.header), compact: compactAccepted(o.header), resync: make(chan struct{}, 1)}
	tasks := s.bindRequestTask(&dockerStream{stream, d})
	s.startDaemon(func() { d.run(tasks, o.socket) })
	return tasks
}

type dockerStream struct {
	pb.NezhaService_RequestTaskClient
	state *dockerSession
}

func (s *dockerStream) Recv() (*pb.Task, error) {
	for {
		task, err := s.NezhaService_RequestTaskClient.Recv()
		if err != nil || task.GetType() != dockerReportV2 || task.GetId() != 0 || task.GetData() != "" {
			return task, err
		}
		select {
		case s.state.resync <- struct{}{}:
		default:
		}
	}
}

func (s *dockerStream) Send(r *pb.TaskResult) error {
	if r.GetType() == model.TaskTypeKeepalive && r.GetData() == "" {
		r.Data = s.state.heartbeat(time.Now())
	}
	return s.NezhaService_RequestTaskClient.Send(r)
}
