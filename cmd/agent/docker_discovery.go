package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
)

const dockerCapability = "nezha-docker-discovery"
const dockerReportV1 = 0x444f4301
const dockerDeltaCapability = "nezha-docker-delta"
const dockerReportV2 = 0x444f4302

const defaultDockerSocket = "/var/run/docker.sock"

func directSocket() (string, bool) {
	if socket, ok := os.LookupEnv("NDM_DOCKER_SOCKET"); ok {
		return socket, true
	}
	return defaultDockerSocket, false
}

// When selected, an absent or invalid proxy never falls back to a raw socket.
func discoverySocket() string {
	if socket, ok := os.LookupEnv("NDM_DOCKER_PROXY"); ok {
		return socket
	}
	local, explicit := directSocket()
	if explicit {
		return local
	}
	if runtime.GOOS == "linux" {
		if st, err := os.Stat(local); err == nil && st.Mode()&os.ModeSocket != 0 {
			return local
		}
	}
	return ""
}

func discoveryOffer(ctx context.Context, socket string) context.Context {
	if filepath.IsAbs(socket) {
		return metadata.AppendToOutgoingContext(ctx, dockerCapability, "1", dockerDeltaCapability, "2")
	}
	return ctx
}

func discoveryAccepted(header metadata.MD, socket string) bool {
	values := header.Get(dockerCapability)
	return filepath.IsAbs(socket) && len(values) == 1 && values[0] == "1"
}

// The first sample is immediate. Serialize samples and full refreshes so a
// missed report can heal without depending on a remote baseline.
func dockerPollInterval() time.Duration {
	interval, err := strconv.Atoi(os.Getenv("NDM_DOCKER_INTERVAL_SECONDS"))
	if err != nil || interval < 5 || interval > 30 {
		interval = 30
	}
	return time.Duration(interval) * time.Second
}

// Version 1 is retained only for dashboards without delta support.
func reportDocker(tasks *requestTaskSession, socket string) {
	ticker := time.NewTicker(dockerPollInterval())
	defer ticker.Stop()
	ctx := tasks.Context()
	for ctx.Err() == nil {
		result := &pb.TaskResult{Type: dockerReportV1}
		if rows, err := dockerdiscovery.List(ctx, socket); err == nil {
			stripNetwork(rows)
			if data, err := json.Marshal(rows); err == nil && len(data) <= 512<<10 {
				result.Data = string(data)
				result.Successful = true
			}
		}
		if ctx.Err() != nil || tasks.Send(result) != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func stripNetwork(rows []dockerdiscovery.Container) {
	for i := range rows {
		rows[i].Mode = ""
		rows[i].Ports = ""
	}
}
