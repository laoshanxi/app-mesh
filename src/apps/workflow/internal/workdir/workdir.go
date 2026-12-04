// Package workdir manages the per-workflow directory structure for logs,
// checkpoints, and step stdout archives.
//
// Layout:
//
//	{baseDir}/
//	├── {workflow-name}/
//	│   ├── workflow.yaml
//	│   ├── runs.json               (run history index)
//	│   └── runs/
//	│       └── {run-id}/
//	│           ├── checkpoint.json
//	│           ├── flow.log
//	│           └── steps/
//	│               ├── {job}.{step}.log
//	│               └── ...
package workdir

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const defaultMaxRuns = 10

// RunIndex is a single entry in the run history index.
type RunIndex struct {
	RunID     string            `json:"run_id"`
	Workflow  string            `json:"workflow"`
	Status    string            `json:"status"`
	Source    string            `json:"source"`
	Actor     string            `json:"actor,omitempty"` // caller Principal or internal:workflow-trigger audit marker
	StartedAt string            `json:"started_at"`
	Duration  float64           `json:"duration,omitempty"`
	Inputs    map[string]string `json:"inputs,omitempty"`
}

// Manager handles directory creation, run indexing, and retention cleanup.
type Manager struct {
	baseDir string
	maxRuns int
	indexMu sync.Mutex // protects runs.json read-modify-write
}

func NewManager(baseDir string, maxRuns int) *Manager {
	if maxRuns <= 0 {
		maxRuns = defaultMaxRuns
	}
	return &Manager{baseDir: baseDir, maxRuns: maxRuns}
}

// BaseDir returns the root workflow directory.
func (m *Manager) BaseDir() string {
	return m.baseDir
}

// RunDir returns and creates the directory for a specific run.
func (m *Manager) RunDir(wfName, runID string) string {
	dir := filepath.Join(m.baseDir, wfName, "runs", runID)
	os.MkdirAll(dir, 0700)
	return dir
}

// StepsDir returns and creates the steps log directory for a run.
func (m *Manager) StepsDir(wfName, runID string) string {
	dir := filepath.Join(m.RunDir(wfName, runID), "steps")
	os.MkdirAll(dir, 0700)
	return dir
}

// FlowLogPath returns the path to the flow.log file for a run.
func (m *Manager) FlowLogPath(wfName, runID string) string {
	return filepath.Join(m.RunDir(wfName, runID), "flow.log")
}

// StepLogPath returns the path to a step's stdout log file.
func (m *Manager) StepLogPath(wfName, runID, jobName, stepName string) string {
	return filepath.Join(m.StepsDir(wfName, runID), jobName+"."+stepName+".log")
}

// CheckpointPath returns the path to the checkpoint file for a run.
func (m *Manager) CheckpointPath(wfName, runID string) string {
	return filepath.Join(m.RunDir(wfName, runID), "checkpoint.json")
}

// AddRunToIndex adds a run entry to the workflow's runs.json index.
// Idempotent: if a run with the same RunID exists, it is replaced.
func (m *Manager) AddRunToIndex(wfName string, entry RunIndex) {
	m.indexMu.Lock()
	defer m.indexMu.Unlock()
	indexPath := runIndexPath(m.baseDir, wfName)
	entries := m.loadIndex(indexPath)
	for i := range entries {
		if entries[i].RunID == entry.RunID {
			entries[i] = entry
			m.saveIndex(indexPath, entries)
			return
		}
	}
	entries = append(entries, entry)
	m.saveIndex(indexPath, entries)
}

// UpdateRunInIndex updates an existing run's status and duration.
func (m *Manager) UpdateRunInIndex(wfName, runID, status string, duration float64) {
	m.indexMu.Lock()
	defer m.indexMu.Unlock()
	indexPath := runIndexPath(m.baseDir, wfName)
	entries := m.loadIndex(indexPath)
	found := false
	for i := range entries {
		if entries[i].RunID == runID {
			entries[i].Status = status
			entries[i].Duration = duration
			found = true
			break
		}
	}
	if !found {
		return
	}
	m.saveIndex(indexPath, entries)
}

// ListRuns returns the run history for a workflow, newest first.
func (m *Manager) ListRuns(wfName string) []RunIndex {
	m.indexMu.Lock()
	defer m.indexMu.Unlock()
	indexPath := runIndexPath(m.baseDir, wfName)
	entries := m.loadIndex(indexPath)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].StartedAt > entries[j].StartedAt
	})
	return entries
}

// CleanOldRuns removes run directories beyond the retention limit.
func (m *Manager) CleanOldRuns(wfName string) {
	m.indexMu.Lock()
	defer m.indexMu.Unlock()
	indexPath := runIndexPath(m.baseDir, wfName)
	entries := m.loadIndex(indexPath)

	// Sort oldest first.
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].StartedAt < entries[j].StartedAt
	})

	if len(entries) <= m.maxRuns {
		return
	}

	// Only remove completed runs; never delete running/pending runs.
	var removable []RunIndex
	var protected []RunIndex
	for _, e := range entries {
		if e.Status == "running" || e.Status == "pending" {
			protected = append(protected, e)
		} else {
			removable = append(removable, e)
		}
	}

	if len(removable)+len(protected) <= m.maxRuns {
		return
	}

	keep := m.maxRuns - len(protected)
	if keep < 0 {
		keep = 0
	}
	var toRemove []RunIndex
	if len(removable) > keep {
		toRemove = removable[:len(removable)-keep]
		removable = removable[len(removable)-keep:]
	}

	for _, entry := range toRemove {
		runDir := filepath.Join(m.baseDir, wfName, "runs", entry.RunID)
		os.RemoveAll(runDir)
	}

	kept := append(protected, removable...)
	m.saveIndex(indexPath, kept)
}

// EnsureWorkflowDir creates the workflow directory structure.
func (m *Manager) EnsureWorkflowDir(wfName string) {
	os.MkdirAll(filepath.Join(m.baseDir, wfName, "runs"), 0700)
}

// WriteStepLog writes step stdout to the archived log file.
func (m *Manager) WriteStepLog(wfName, runID, jobName, stepName, content string) {
	path := m.StepLogPath(wfName, runID, jobName, stepName)
	os.MkdirAll(filepath.Dir(path), 0700)
	os.WriteFile(path, []byte(content), 0600)
}

// ReadStepLog reads an archived step log. Returns empty string if not found.
func (m *Manager) ReadStepLog(wfName, runID, jobName, stepName string) string {
	data, err := os.ReadFile(m.StepLogPath(wfName, runID, jobName, stepName))
	if err != nil {
		return ""
	}
	return string(data)
}

// ReadStepLogRange reads a window of an archived step log for pagination.
// tail > 0 reads the last tail bytes; limit <= 0 reads to the end. Returns the
// content, the next position, and the total log size.
func (m *Manager) ReadStepLogRange(wfName, runID, jobName, stepName string, position, limit, tail int64) (string, int64, int64, error) {
	f, err := os.Open(m.StepLogPath(wfName, runID, jobName, stepName))
	if err != nil {
		return "", 0, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, 0, err
	}
	total := info.Size()
	if tail > 0 {
		position = total - tail
		limit = tail
	}
	if position < 0 {
		position = 0
	}
	if position > total {
		position = total
	}
	if limit <= 0 || position+limit > total {
		limit = total - position
	}
	buf := make([]byte, limit)
	n, err := f.ReadAt(buf, position)
	if err != nil && err != io.EOF {
		return "", 0, 0, err
	}
	return string(buf[:n]), position + int64(n), total, nil
}

// scheduleStatePath returns the per-workflow persisted schedule accounting file.
func scheduleStatePath(baseDir, wfName string) string {
	return filepath.Join(baseDir, wfName, "schedule-state.json")
}

// runIndexPath returns the per-workflow persisted run index file.
func runIndexPath(baseDir, wfName string) string {
	return filepath.Join(baseDir, wfName, "runs.json")
}

// AtomicWriteFile writes data via tmp+fsync+rename so readers never observe a
// truncated file. The tmp sibling lands beside path, so path and tmp always
// share one filesystem and the rename is atomic.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// WriteScheduleState persists a workflow's last accounted schedule instant so a
// restart re-bases instead of skipping it. Atomic (tmp+fsync+rename): no truncated file.
func (m *Manager) WriteScheduleState(wfName string, last time.Time) error {
	m.EnsureWorkflowDir(wfName)
	data, err := json.Marshal(map[string]int64{"last_unix_ms": last.UnixMilli()})
	if err != nil {
		return err
	}
	return AtomicWriteFile(scheduleStatePath(m.baseDir, wfName), data, 0600)
}

// ReadScheduleStates loads every workflow's persisted schedule state at once;
// workflows that never fired under this engine are absent.
func (m *Manager) ReadScheduleStates() map[string]time.Time {
	states := make(map[string]time.Time)
	entries, err := os.ReadDir(m.baseDir)
	if err != nil {
		return states
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(scheduleStatePath(m.baseDir, entry.Name()))
		if err != nil {
			continue
		}
		var state struct {
			LastUnixMs int64 `json:"last_unix_ms"`
		}
		if json.Unmarshal(data, &state) == nil && state.LastUnixMs > 0 {
			states[entry.Name()] = time.UnixMilli(state.LastUnixMs)
		}
	}
	return states
}

// NowTimestamp returns the current UTC time formatted for indexes.
func NowTimestamp() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func (m *Manager) loadIndex(path string) []RunIndex {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []RunIndex
	if err := json.Unmarshal(data, &entries); err != nil {
		log.Printf("WARNING: failed to parse %s: %v", path, err)
	}
	return entries
}

func (m *Manager) saveIndex(path string, entries []RunIndex) {
	os.MkdirAll(filepath.Dir(path), 0700)
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		log.Printf("WARNING: failed to marshal index: %v", err)
		return
	}
	if err := AtomicWriteFile(path, data, 0600); err != nil {
		log.Printf("WARNING: failed to persist %s: %v", path, err)
	}
}
