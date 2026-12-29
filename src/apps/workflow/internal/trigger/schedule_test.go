package trigger

import (
	"testing"
	"time"

	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/models"
)

func schedWF(name string, crons ...string) *models.Workflow {
	wf := &models.Workflow{Name: name, On: &models.TriggerConfig{}}
	for _, c := range crons {
		wf.On.Schedule = append(wf.On.Schedule, models.ScheduleTrigger{Cron: c})
	}
	return wf
}

func TestParseScheduleAcceptsPlatformAndStandardForms(t *testing.T) {
	for _, expr := range []string{
		"0 */5 * * * *",
		"*/5 * * * *",
		"@hourly",
		"@every 90s",
	} {
		if _, err := ParseSchedule(expr); err != nil {
			t.Errorf("ParseSchedule(%q) = %v, want ok", expr, err)
		}
	}
	for _, expr := range []string{"", "not a cron", "61 * * * *", "* * * * * * *"} {
		if _, err := ParseSchedule(expr); err == nil {
			t.Errorf("ParseSchedule(%q) accepted, want error", expr)
		}
	}
}

func TestNextFirePicksEarliestEntryAndSkipsInvalid(t *testing.T) {
	after := time.Date(2026, 1, 1, 12, 0, 30, 0, time.UTC)
	wf := schedWF("w", "0 0 * * *", "bogus", "* * * * *")
	next, expr := nextFire(wf, after)
	if expr != "* * * * *" {
		t.Fatalf("earliest entry = %q, want the every-minute one", expr)
	}
	if want := time.Date(2026, 1, 1, 12, 1, 0, 0, time.UTC); !next.Equal(want) {
		t.Fatalf("next = %v, want %v", next, want)
	}
	if n, _ := nextFire(&models.Workflow{Name: "none"}, after); !n.IsZero() {
		t.Fatalf("workflow without schedules must have no next fire, got %v", n)
	}
}

func TestTickFiresDueOnceAndResumesCadence(t *testing.T) {
	d := NewScheduleDispatcher()
	wf := schedWF("w", "* * * * *")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	d.reset(map[string]*models.Workflow{"w": wf}, base, nil)

	var fired []string
	fire := func(w *models.Workflow, source string, _ time.Time) { fired = append(fired, w.Name+"|"+source) }

	if n := d.tick(base.Add(30*time.Second), fire); n != 0 {
		t.Fatalf("early tick fired %d, want 0", n)
	}
	late := base.Add(6 * time.Minute)
	for i := 0; i < 2; i++ {
		d.reset(map[string]*models.Workflow{"w": wf}, late, nil)
		if n := d.tick(late, fire); i == 0 && n != 1 {
			t.Fatalf("tick %d: fired %d, want exactly 1", i, n)
		} else if i > 0 && n != 0 {
			t.Fatalf("tick %d: fired %d again, want 0", i, n)
		}
	}
	if fired[0] != "w|schedule:* * * * *" {
		t.Fatalf("source = %q", fired[0])
	}
	next, _ := nextFire(wf, late)
	if n := d.tick(next.Add(-time.Second), fire); n != 0 {
		t.Fatalf("fired %d before the resumed boundary, want 0", n)
	}
	if n := d.tick(next.Add(time.Second), fire); n != 1 {
		t.Fatalf("fired %d at the resumed boundary, want 1", n)
	}
}

func TestResetRebasesOnDefinitionChange(t *testing.T) {
	d := NewScheduleDispatcher()
	old := schedWF("w", "* * * * *")
	base := time.Date(2026, 1, 1, 12, 0, 30, 0, time.UTC)
	d.reset(map[string]*models.Workflow{"w": old}, base, nil)
	now := base.Add(2 * time.Minute)

	edited := schedWF("w", "0 0 1 1 *")
	d.reset(map[string]*models.Workflow{"w": edited}, now, nil)
	var fired int
	if n := d.tick(now.Add(time.Hour), func(*models.Workflow, string, time.Time) { fired++ }); n != 0 || fired != 0 {
		t.Fatalf("edited definition fired %d time(s), want 0 before its first boundary", fired)
	}

	frequent := schedWF("w", "* * * * *")
	d.reset(map[string]*models.Workflow{"w": frequent}, now, nil)
	if n := d.tick(now.Add(90*time.Second), func(*models.Workflow, string, time.Time) { fired++ }); n != 1 || fired != 1 {
		t.Fatalf("frequent definition fired %d, want exactly 1 for the elapsed window", fired)
	}
	if n := d.tick(now.Add(91*time.Second), func(*models.Workflow, string, time.Time) { fired++ }); n != 0 {
		t.Fatalf("fired %d again before the next boundary, want 0", n)
	}
}

func TestTickIntervalScheduleDoesNotDrift(t *testing.T) {
	d := NewScheduleDispatcher()
	wf := schedWF("w", "@every 90s")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	d.reset(map[string]*models.Workflow{"w": wf}, base, nil)
	fire := func(*models.Workflow, string, time.Time) {}

	if n := d.tick(base.Add(100*time.Second), fire); n != 1 {
		t.Fatalf("first boundary fired %d, want 1", n)
	}
	if n := d.tick(base.Add(179*time.Second), fire); n != 0 {
		t.Fatalf("fired %d before the 180s boundary, want 0", n)
	}
	if n := d.tick(base.Add(185*time.Second), fire); n != 1 {
		t.Fatalf("second boundary fired %d at 185s, want 1 (anchored on 180s, not 190s)", n)
	}
	if n := d.tick(base.Add(272*time.Second), fire); n != 1 {
		t.Fatalf("third boundary fired %d at 272s, want 1 (grid 270s)", n)
	}
}

func TestTickManyMissedPeriodsFiresOnceAndReanchors(t *testing.T) {
	d := NewScheduleDispatcher()
	wf := schedWF("w", "@every 90s")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	d.reset(map[string]*models.Workflow{"w": wf}, base, nil)
	fire := func(*models.Workflow, string, time.Time) {}

	late := base.Add(1000 * time.Second)
	if n := d.tick(late, fire); n != 1 {
		t.Fatalf("late tick fired %d, want exactly 1", n)
	}
	if n := d.tick(late.Add(time.Second), fire); n != 0 {
		t.Fatalf("fired %d right after the late tick, want 0 (no catch-up)", n)
	}
	if n := d.tick(late.Add(89*time.Second), fire); n != 0 {
		t.Fatalf("fired %d before one period from the late tick, want 0", n)
	}
	if n := d.tick(late.Add(90*time.Second), fire); n != 1 {
		t.Fatalf("fired %d one period after the late tick, want 1", n)
	}
}

func TestResetDropsVanishedAndUnscheduledWorkflows(t *testing.T) {
	d := NewScheduleDispatcher()
	d.reset(map[string]*models.Workflow{
		"a": schedWF("a", "* * * * *"),
		"b": schedWF("b", "* * * * *"),
	}, time.Now(), nil)
	if len(d.byWF) != 2 {
		t.Fatalf("tracked %d, want 2", len(d.byWF))
	}
	d.reset(map[string]*models.Workflow{
		"a": &models.Workflow{Name: "a", On: &models.TriggerConfig{Manual: &models.ManualTrigger{}}},
		"c": &models.Workflow{Name: "c"},
	}, time.Now(), nil)
	if len(d.byWF) != 0 {
		t.Fatalf("still tracking %v after reset, want none", len(d.byWF))
	}
}

func TestResetRebasesFromPersistedState(t *testing.T) {
	d := NewScheduleDispatcher()
	wf := schedWF("w", "* * * * *")
	lastFire := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := lastFire.Add(2 * time.Hour)
	persisted := map[string]time.Time{"w": lastFire}

	d.reset(map[string]*models.Workflow{"w": wf}, now, persisted)
	var fired int
	if n := d.tick(now, func(*models.Workflow, string, time.Time) { fired++ }); n != 1 || fired != 1 {
		t.Fatalf("restarted engine fired %d, want exactly 1 for the missed boundary", n)
	}

	delete(d.byWF, "w")
	d.reset(map[string]*models.Workflow{"w": wf}, now, persisted)
	if st := d.byWF["w"]; !st.last.Equal(now) {
		t.Fatalf("re-registration must start from now, got %v", st.last)
	}
}

func TestValidateScheduleResolution(t *testing.T) {
	tooFast := []string{"*/5 * * * * *", "@every 10s"}
	for _, expr := range tooFast {
		if err := ValidateScheduleResolution(schedWF("w", expr)); err == nil {
			t.Errorf("ValidateScheduleResolution(%q) accepted, want rejection", expr)
		}
	}
	ok := []string{"* * * * *", "@every 90s", "0 */5 * * * *", "30 0 * * *"}
	for _, expr := range ok {
		if err := ValidateScheduleResolution(schedWF("w", expr)); err != nil {
			t.Errorf("ValidateScheduleResolution(%q) = %v, want ok", expr, err)
		}
	}
	if err := ValidateScheduleResolution(&models.Workflow{Name: "m"}); err != nil {
		t.Errorf("manual-only workflow rejected: %v", err)
	}
}

func TestCountSkippedPeriods(t *testing.T) {
	wf := schedWF("w", "* * * * *")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if got := countSkippedPeriods(wf, base.Add(time.Minute), base.Add(5*time.Minute)); got != 5 {
		t.Fatalf("counted %d skipped periods, want 5", got)
	}
	if got := countSkippedPeriods(wf, base.Add(time.Second), base); got != 0 {
		t.Fatalf("counted %d for a gap shorter than one period, want 0", got)
	}
}
