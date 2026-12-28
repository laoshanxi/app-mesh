package trigger

import (
	"testing"
)

func TestUpdateStepAndCompletedSteps(t *testing.T) {
	c, _, _ := newTestCheckpoint(t)
	c.SaveRunning("wf", "run1", "manual", "me", nil, []string{"report", "notify"})

	c.UpdateStep("wf", "run1", "report", "kb-stats", StepState{Stdout: "kb docs: 3", Status: "success"})
	c.UpdateStep("wf", "run1", "report", "gate", StepState{Status: "skipped"})
	c.UpdateStep("wf", "run1", "report", "flaky", StepState{ExitCode: 1, Status: "failure"})

	got := c.CompletedSteps("wf", "run1")
	if len(got) != 1 || len(got["report"]) != 2 || !got["report"]["kb-stats"] || !got["report"]["gate"] {
		t.Fatalf("CompletedSteps = %v, want report:{kb-stats,gate}", got)
	}
	if got["report"]["flaky"] {
		t.Fatalf("a failed step must not count as completed")
	}

	steps := c.GetJobSteps("wf", "run1", "report")
	if steps["kb-stats"].Stdout != "kb docs: 3" {
		t.Fatalf("saved stdout lost: %+v", steps["kb-stats"])
	}
	if rec := c.GetRunRecord("wf", "run1"); rec.Jobs["report"].Status != "pending" {
		t.Fatalf("job status changed to %q by a step update", rec.Jobs["report"].Status)
	}

	c.UpdateJob("wf", "run1", "report", "success", "", steps)
	if got := c.CompletedSteps("wf", "run1"); len(got) != 0 {
		t.Fatalf("finished job still reported in CompletedSteps: %v", got)
	}
	if cj := c.CompletedJobs("wf", "run1"); cj["report"] != "success" {
		t.Fatalf("CompletedJobs = %v", cj)
	}
}

func TestUpdateStepOnUnknownRunIsNoop(t *testing.T) {
	c, _, _ := newTestCheckpoint(t)
	c.UpdateStep("wf", "ghost", "j", "s", StepState{Status: "success"})
	if c.GetRunRecord("wf", "ghost") != nil {
		t.Fatalf("UpdateStep created a checkpoint for an unknown run")
	}
}

func TestMarkCompleteErrorSurvivesMarkComplete(t *testing.T) {
	c, _, _ := newTestCheckpoint(t)
	c.SaveRunning("wf", "run1", "manual", "me", nil, []string{"a"})

	c.MarkCompleteError("wf", "run1", "issue workflow run capability: 403")
	c.MarkComplete("wf", "run1", "failure")

	rec := c.GetRunRecord("wf", "run1")
	if rec == nil || rec.Error != "issue workflow run capability: 403" {
		t.Fatalf("expected capability reason preserved, got %+v", rec)
	}
}
