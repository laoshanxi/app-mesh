package trigger

import (
	"context"
	"encoding/json"
	"os"
	"strings"

	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/logger"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/parser"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

const WorkflowAppPrefix = "workflow-"

// ScanWorkflows discovers workflow definitions registered as special Apps. Bounded by
// scanRequestTimeout: it runs on the trigger service's single Run goroutine, so an
// unbounded call would stall every subsequent scan and subscription with it.
func ScanWorkflows(client *appmesh.AppMeshClient, registry *Registry) error {
	ctx, cancel := context.WithTimeout(context.Background(), scanRequestTimeout)
	defer cancel()

	apps, err := client.ListWorkflowRegistryContext(ctx)
	if err != nil {
		logger.Error("failed to list workflow registry: " + err.Error())
		return err
	}

	found := make(map[string]bool)
	for _, app := range apps {
		if !strings.HasPrefix(app.Name, WorkflowAppPrefix) {
			continue
		}

		meta := parseMetadata(app.Metadata)
		if meta["type"] != "workflow" {
			continue
		}

		wfName := strings.TrimPrefix(app.Name, WorkflowAppPrefix)
		// A disabled definition app parks the workflow: it stays out of the
		// registry (triggers and manual runs stop) until enabled again.
		if app.Enabled != nil && !*app.Enabled {
			continue
		}
		found[wfName] = true

		yamlPath, _ := meta["yaml_path"]
		if yamlPath == "" || !fileExists(yamlPath) {
			continue
		}

		wf, err := parser.LoadWorkflow(yamlPath)
		if err != nil {
			logger.Error("failed to load workflow '" + wfName + "': " + err.Error())
			continue
		}
		registry.Update(wfName, wf, meta["owner"]) // engine-tracked owner from metadata
	}

	for name := range registry.All() {
		if !found[name] {
			registry.Remove(name)
		}
	}
	return nil
}

func parseMetadata(raw *json.RawMessage) map[string]string {
	if raw == nil {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(*raw, &m); err != nil {
		return nil
	}
	return m
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
