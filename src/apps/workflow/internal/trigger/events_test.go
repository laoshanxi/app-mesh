package trigger

import (
	"testing"
	"time"
)

// --- EventListener same-source merge window ---

func TestMarkFired_MergesSameSource(t *testing.T) {
	el := NewEventListener(nil, nil, nil)
	if !el.markFired("wf", "app", "EXIT") {
		t.Error("first dispatch must fire")
	}
	if el.markFired("wf", "app", "EXIT") {
		t.Error("second dispatch of the same source within the window must merge")
	}
}

func TestMarkFired_AllowsDistinctSources(t *testing.T) {
	el := NewEventListener(nil, nil, nil)
	el.markFired("wf", "app", "EXIT")
	if !el.markFired("wf", "app", "START") {
		t.Error("a different event type is a different source")
	}
	if !el.markFired("other", "app", "EXIT") {
		t.Error("a different workflow is a different source")
	}
}

func TestMarkFired_WindowElapses(t *testing.T) {
	el := NewEventListener(nil, nil, nil)
	el.markFired("wf", "app", "EXIT")
	el.mu.Lock()
	el.lastFired["wf|app|EXIT"] = time.Now().Add(-scanInterval - time.Second)
	el.mu.Unlock()
	if !el.markFired("wf", "app", "EXIT") {
		t.Error("dispatch after the window must fire again")
	}
}
