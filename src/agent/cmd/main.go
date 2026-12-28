package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/agent"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/cloud"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/config"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/utils"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

const (
	parentCheckInterval = time.Second * 2
	minPort             = 1024
)

var buildTag string

var logger = utils.GetLogger()
var parentPID = os.Getppid()

func monitorParentProcess(ctx context.Context, stop context.CancelFunc) {
	if parentPID <= 1 {
		return
	}

	timer := time.NewTimer(parentCheckInterval)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if !utils.IsProcessRunning(parentPID) {
				logger.Warn("Parent process exited, canceling context...")
				stop()
				return
			}
			timer.Reset(parentCheckInterval)
		}
	}
}

func initializeServices(ctx context.Context) <-chan struct{} {
	restDone := make(chan struct{})

	logger.Infof("RESTEnabled: %t", config.ConfigData.REST.RESTEnabled)
	if config.ConfigData.REST.RESTEnabled {
		go func() {
			defer close(restDone)
			if err := agent.ListenAndServeREST(ctx); err != nil {
				logger.Fatalf("REST agent failed: %v", err)
			}
		}()
	} else {
		close(restDone)
	}

	logger.Infof("PrometheusExporterListenPort: %d", config.ConfigData.REST.PrometheusExporterListenPort)
	if port := config.ConfigData.REST.PrometheusExporterListenPort; port > minPort {
		go func() {
			if err := agent.ListenPrometheus(port); err != nil {
				logger.Errorf("Prometheus exporter failed: %v", err)
			}
		}()
		logger.Infof("<Prometheus Exporter> listening at: %d", port)
	}

	return restDone
}

func createSignalContext() (context.Context, context.CancelFunc) {
	baseCtx, cancel := context.WithCancel(context.Background())

	signals := []os.Signal{
		os.Interrupt,
		syscall.SIGTERM,
	}

	if runtime.GOOS != "windows" {
		signals = append(signals,
			syscall.SIGQUIT,
			syscall.SIGHUP,
		)
	}

	signalCtx, stop := signal.NotifyContext(baseCtx, signals...)

	return signalCtx, func() {
		stop()
		cancel()
	}
}

func changeWorkDir(dir string) {
	if err := os.Chdir(dir); err != nil {
		logger.Fatalf("Failed to change directory to %s : %v", dir, err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		logger.Fatalf("Failed to get working directory: %v", err)
	}
	logger.Infof("Changed working directory to: %s", cwd)
}

func main() {

	if buildTag == "" {
		buildTag = "dev"
	}
	logger.Info("Build: ", buildTag)
	logger.Info("Starting agent with PID:", os.Getpid())
	cwd, _ := os.Getwd()
	logger.Info("Current working directory:", cwd)

	ctx, stop := createSignalContext()
	defer stop()

	config.ResolveAbsolutePaths()

	psk, err := appmesh.ReadPSKFromSHM()
	if err != nil || len(psk) == 0 {
		logger.Fatal("failed to read PSK from shared memory")
	}
	cloud.AgentToCPPHMAC = cloud.NewHMACVerify(string(psk))

	restDone := initializeServices(ctx)
	go monitorParentProcess(ctx, stop)

	agent.StartContainerEventsPush(ctx)

	changeWorkDir(filepath.Join(config.GetAppMeshWorkDir(), config.ShareDirName))

	<-ctx.Done()
	logger.Info("Received shutdown signal, initiating graceful shutdown...")

	select {
	case <-restDone:
		logger.Info("Graceful shutdown complete")
	case <-time.After(3 * time.Second):
		logger.Warn("Graceful shutdown timed out")
	}
}
