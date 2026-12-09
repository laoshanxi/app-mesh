// workflow is the App Mesh Workflow Engine. Every run — human-initiated,
// Engine-initiated, or recovered — executes under a short-lived, run-bound
// capability issued by the local Engine after proving the current managed
// process, renewed for the run's lifetime. A human caller's Dex bearer only
// authenticates the trigger and (forward_token) message-step payloads, and is
// kept in memory only; workflow is not an OAuth client.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/api"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/logger"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/tlsconf"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/trigger"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

// app-view rides along with app-view-all: the application list route gates on
// app-view, the workflow registry on app-view-all.
var controlOperations = []string{"app-view", "app-view-all", "app-subscribe", "workflow-secret"}

func main() {
	var server, clusterNodes string
	flag.StringVar(&server, "server", appmesh.DefaultTCPURI, "App Mesh TCP server address (host:port)")
	flag.StringVar(&clusterNodes, "cluster-nodes", "", "Comma-separated cluster node addresses")
	flag.Parse()
	// The shipped default only matches the packaged ports; resolve the daemon's
	// effective TcpApiPort so shifted/custom deployments need no hand-editing.
	if server == appmesh.DefaultTCPURI {
		if addr := tlsconf.DefaultTCPAddress(); addr != "" {
			server = addr
		}
	}
	// Cross-node triggers need the topology; deployments that never edit the
	// engine app's command declare their follower set through the daemon's
	// APPMESH_AUTH_REPLICATION_FOLLOWERS env (space or comma separated), which
	// the daemon passes to this child process.
	if clusterNodes == "" {
		clusterNodes = os.Getenv("APPMESH_AUTH_REPLICATION_FOLLOWERS")
	}

	appmesh.SetLogger(func(format string, args ...any) {
		logger.Error("SDK " + fmt.Sprintf(format, args...))
	})

	// Read the one-time pre-shared key the Engine prepared for this process;
	// every request is signed with it to prove this managed process instance.
	psk, err := appmesh.ReadPSKFromSHM()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Process proof pre-shared key error:", err)
		os.Exit(1)
	}

	engineOption := newEngineOption(server, "")
	engineOption.PSK = psk
	tcpClient, err := appmesh.NewTCPClient(engineOption)
	if err != nil {
		// Name the transport so a plain/TLS mismatch stands out from other errors.
		fmt.Fprintf(os.Stderr, "TCP client error (transport: %s): %v\n", tlsconf.TransportName(), err)
		os.Exit(1)
	}
	defer tcpClient.CloseConnection()
	tcpClient.EnableConcurrency()

	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), trigger.CapabilityRequestTimeout)
	removedOrphans, err := tcpClient.CleanupWorkflowOrphansContext(cleanupCtx)
	cleanupCancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Engine workflow orphan cleanup failed:", err)
		os.Exit(1)
	}
	if removedOrphans > 0 {
		logger.Info(fmt.Sprintf("removed %d temporary App(s) left by a prior Workflow process", removedOrphans))
	}

	controlCtx, controlCancel := context.WithTimeout(context.Background(), trigger.CapabilityRequestTimeout)
	controlCapability, err := requestCapability(controlCtx, tcpClient.AppMeshClient,
		appmesh.WorkflowControlCapabilityAudience, "", "", controlOperations)
	controlCancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Engine workflow control capability failed:", err)
		os.Exit(1)
	}
	tcpClient.SetToken(controlCapability.Capability)
	engineOption.JWTToken = controlCapability.Capability

	workflowPath := filepath.Join("..", "workflow")
	if workDir := strings.TrimSpace(os.Getenv("APPMESH_WORK_DIR")); workDir != "" {
		workflowPath = filepath.Join(workDir, "workflow")
	}
	workflowDir, err := filepath.Abs(workflowPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to resolve workflow directory:", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(workflowDir, 0755); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to create workflow directory:", err)
		os.Exit(1)
	}
	if err := os.Chdir(workflowDir); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to enter workflow directory:", err)
		os.Exit(1)
	}

	svc := trigger.NewService(tcpClient.AppMeshClient, server, parseCSV(clusterNodes), workflowDir)
	svc.SetProcessUUID(controlCapability.ProcessUUID)
	svc.SetCapabilityIssuer(func(ctx context.Context, workflowID, runID string,
		operations []string) (appmesh.WorkflowCapability, error) {
		return requestCapability(ctx, tcpClient.AppMeshClient,
			appmesh.WorkflowRunCapabilityAudience, workflowID, runID, operations)
	})
	// Shared control-capability refresh for the renewal loop and the reactive path.
	controlRefresh := func(ctx context.Context) error {
		refreshed, err := requestCapability(ctx, tcpClient.AppMeshClient,
			appmesh.WorkflowControlCapabilityAudience, "", "", controlOperations)
		if err != nil {
			return err
		}
		if refreshed.ProcessUUID != controlCapability.ProcessUUID {
			return fmt.Errorf("Engine returned a workflow control capability for a different process")
		}
		tcpClient.SetToken(refreshed.Capability)
		return nil
	}
	svc.SetControlRefresh(controlRefresh)
	// A superseded Engine cannot heal by refreshing; exit so the daemon restarts it.
	svc.SetFatalHandler(func(reason string) {
		logger.Error("Engine exiting for restart: " + reason)
		os.Exit(1)
	})

	taskHandler, taskErr := api.NewTaskHandler(svc, svc.Wdir(), tcpClient.AppMeshClient, engineOption)
	if taskErr != nil {
		logger.Error("Task handler init failed: " + taskErr.Error())
	} else {
		defer taskHandler.Close()
		go taskHandler.Run()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		cancel()
	}()

	// Renew the control capability before its TTL; a failed attempt retries next tick.
	go func() {
		ticker := time.NewTicker(trigger.CapabilityLifetime - trigger.CapabilityRefreshMargin)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				renewCtx, renewCancel := context.WithTimeout(ctx, trigger.CapabilityRequestTimeout)
				err := controlRefresh(renewCtx)
				renewCancel()
				if err != nil {
					logger.Error("workflow control capability renewal failed (retrying next tick): " + err.Error())
				}
			}
		}
	}()

	svc.Run(ctx)
}

func requestCapability(ctx context.Context, client *appmesh.AppMeshClient, audience, workflowID, runID string,
	operations []string) (appmesh.WorkflowCapability, error) {
	capability, err := client.RequestWorkflowCapabilityContext(ctx, appmesh.WorkflowCapabilityRequest{
		Audience:   audience,
		Workflow:   workflowID,
		RunID:      runID,
		Operations: operations,
		ExpiresIn:  int(trigger.CapabilityLifetime / time.Second),
	})
	// A 401 means the Engine rejected this process's proof (superseded or
	// invalid key): stop and let the Engine restart this process with a new key.
	var apiErr *appmesh.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
		logger.Error("Engine rejected the workflow process proof, exiting for restart: " + err.Error())
		os.Exit(1)
	}
	return capability, err
}

func newEngineOption(server, token string) appmesh.Option {
	option := appmesh.Option{
		AppMeshURI: server,
		JWTToken:   token,
	}
	tlsconf.Apply(&option)
	return option
}

func parseCSV(s string) []string {
	if s == "" {
		return nil
	}
	// The flag is comma separated; the daemon's follower env is space separated.
	parts := strings.Fields(strings.ReplaceAll(s, ",", " "))
	return parts
}
