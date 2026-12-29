package dag

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/models"
)

// referenceAnalysis checks the graph independently of TopoSort.
// needs[j] lists dependency indices for job j. It returns whether the graph
// has a cycle and, for an acyclic graph, the longest-path level of each job.
func referenceAnalysis(n int, needs [][]int) (bool, []int) {
	color := make([]int, n)
	levels := make([]int, n)
	var visit func(int) bool
	visit = func(job int) bool {
		if color[job] == 1 {
			return false
		}
		if color[job] == 2 {
			return true
		}
		color[job] = 1
		maxDepLevel := -1
		for _, dep := range needs[job] {
			if !visit(dep) {
				return false
			}
			if levels[dep] > maxDepLevel {
				maxDepLevel = levels[dep]
			}
		}
		levels[job] = maxDepLevel + 1
		color[job] = 2
		return true
	}
	for job := 0; job < n; job++ {
		if color[job] == 0 && !visit(job) {
			return true, nil
		}
	}
	return false, levels
}

func jobNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = string(rune('a' + i))
	}
	return names
}

func buildJobs(names []string, needs [][]int) map[string]*models.Job {
	jobs := make(map[string]*models.Job, len(names))
	for i, name := range names {
		job := &models.Job{Name: name}
		for _, dep := range needs[i] {
			job.Needs = append(job.Needs, names[dep])
		}
		jobs[name] = job
	}
	return jobs
}

func verifyGraph(t *testing.T, label string, n int, needs [][]int, layers [][]string, err error) {
	t.Helper()
	cyclic, levels := referenceAnalysis(n, needs)
	if cyclic {
		if err == nil {
			t.Fatalf("%s: cyclic graph accepted with layers %v", label, layers)
		}
		if !strings.Contains(err.Error(), "cyclic") {
			t.Fatalf("%s: cyclic graph error does not name a cycle: %v", label, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("%s: acyclic graph rejected: %v", label, err)
	}
	if len(layers) == 0 {
		t.Fatalf("%s: acyclic graph returned no layers", label)
	}
	seen := make(map[string]int, n)
	for index, layer := range layers {
		if len(layer) == 0 {
			t.Fatalf("%s: layer %d is empty", label, index)
		}
		if !sort.StringsAreSorted(layer) {
			t.Fatalf("%s: layer %d is not sorted: %v", label, index, layer)
		}
		for _, name := range layer {
			if _, duplicate := seen[name]; duplicate {
				t.Fatalf("%s: job %q appears in more than one layer or twice: %v", label, name, layers)
			}
			seen[name] = index
		}
	}
	names := jobNames(n)
	if len(seen) != n {
		t.Fatalf("%s: got %d jobs across layers, want %d: %v", label, len(seen), n, layers)
	}
	for i, name := range names {
		layer, ok := seen[name]
		if !ok {
			t.Fatalf("%s: job %q is missing from layers %v", label, name, layers)
		}
		if layer != levels[i] {
			t.Fatalf("%s: job %q is in layer %d, want longest-path layer %d (layers=%v)", label, name, layer, levels[i], layers)
		}
		for _, dep := range needs[i] {
			if seen[names[dep]] >= layer {
				t.Fatalf("%s: job %q (layer %d) does not follow dependency %q (layer %d): %v",
					label, name, layer, names[dep], seen[names[dep]], layers)
			}
		}
	}
}

func TestFormalTopoSortExhaustive(t *testing.T) {
	simpleCount := 0
	// Every simple directed graph, including self-loops, on 1..4 jobs.
	for n := 1; n <= 4; n++ {
		names := jobNames(n)
		bits := n * n
		limit := uint64(1) << bits
		for mask := uint64(0); mask < limit; mask++ {
			needs := make([][]int, n)
			for job := 0; job < n; job++ {
				for dep := 0; dep < n; dep++ {
					if mask&(uint64(1)<<(job*n+dep)) != 0 {
						needs[job] = append(needs[job], dep)
					}
				}
			}
			layers, err := TopoSort(buildJobs(names, needs))
			verifyGraph(t, fmt.Sprintf("simple n=%d mask=%b", n, mask), n, needs, layers, err)
			simpleCount++
		}
	}
	if want := 2 + 16 + 512 + 65536; simpleCount != want {
		t.Fatalf("enumerated %d simple graphs, want %d", simpleCount, want)
	}

	multigraphCount := 0
	// Every multigraph with dependency multiplicities 0, 1, or 2 on 1..3 jobs.
	for n := 1; n <= 3; n++ {
		names := jobNames(n)
		total := 1
		for i := 0; i < n*n; i++ {
			total *= 3
		}
		for code := 0; code < total; code++ {
			needs := make([][]int, n)
			value := code
			for job := 0; job < n; job++ {
				for dep := 0; dep < n; dep++ {
					multiplicity := value % 3
					value /= 3
					for m := 0; m < multiplicity; m++ {
						needs[job] = append(needs[job], dep)
					}
				}
			}
			layers, err := TopoSort(buildJobs(names, needs))
			verifyGraph(t, fmt.Sprintf("multi n=%d code=%d", n, code), n, needs, layers, err)
			multigraphCount++
		}
	}
	if want := 3 + 81 + 19683; multigraphCount != want {
		t.Fatalf("enumerated %d multigraphs, want %d", multigraphCount, want)
	}

	unknownCount := 0
	// Every simple graph on 1..3 jobs with one dependency on an absent job.
	for n := 1; n <= 3; n++ {
		names := jobNames(n)
		bits := n * n
		limit := uint64(1) << bits
		for mask := uint64(0); mask < limit; mask++ {
			for target := 0; target < n; target++ {
				jobs := make(map[string]*models.Job, n)
				for job := 0; job < n; job++ {
					model := &models.Job{Name: names[job]}
					for dep := 0; dep < n; dep++ {
						if mask&(uint64(1)<<(job*n+dep)) != 0 {
							model.Needs = append(model.Needs, names[dep])
						}
					}
					if job == target {
						model.Needs = append(model.Needs, "absent-job")
					}
					jobs[names[job]] = model
				}
				_, err := TopoSort(jobs)
				if err == nil {
					t.Fatalf("unknown n=%d mask=%b target=%d: dependency on absent job accepted", n, mask, target)
				}
				if !strings.Contains(err.Error(), "unknown") {
					t.Fatalf("unknown n=%d mask=%b target=%d: error does not name the unknown dependency: %v", n, mask, target, err)
				}
				unknownCount++
			}
		}
	}
	if want := 1*2 + 2*16 + 3*512; unknownCount != want {
		t.Fatalf("enumerated %d unknown-dependency graphs, want %d", unknownCount, want)
	}
	t.Logf("verified %d simple graphs, %d multigraphs, %d unknown-dependency graphs (%d total)",
		simpleCount, multigraphCount, unknownCount, simpleCount+multigraphCount+unknownCount)
}
