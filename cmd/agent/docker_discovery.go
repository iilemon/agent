package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"google.golang.org/grpc/metadata"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
)

const dockerCapability = "nezha-docker-discovery"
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
	return filepath.IsAbs(socket) && len(values) == 1 && values[0] == "1" && dockerDeltaAccepted(header)
}

func stripNetwork(rows []dockerdiscovery.Container) {
	for i := range rows {
		rows[i].Mode = ""
		rows[i].Ports = ""
	}
}
