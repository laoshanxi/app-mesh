---
name: formal-verify-workflow-dag
description: Exhaustively verifies the workflow DAG TopoSort contract (every dependency graph up to the stated bound) on the real Go code. Use when changing src/apps/workflow/internal/dag/dag.go, workflow job dependencies, or layer scheduling.
---

# Formal verification: workflow DAG TopoSort

Verifies the graph contract of `dag.TopoSort` in `src/apps/workflow/internal/dag/dag.go`, the function the workflow engine uses to group jobs into execution layers before running each layer in parallel and waiting for it before the next (`src/apps/workflow/internal/engine/engine.go`).

## Properties and harm

- **Acyclic graphs succeed with every dependency in an earlier layer.** A job that lands in the same or a later layer than one of its `needs` can run before its dependency finishes, producing wrong results or deadlock.
- **Each job appears exactly once, in its longest-path layer, and layers are sorted.** Missing or duplicated jobs drop work or run a job twice; an off-by-one layer breaks the parallel-wave schedule; unsorted layers make logs nondeterministic.
- **Cyclic graphs, including self-loops, are rejected with a cycle error.** Accepting a cycle hands the engine layers it cannot order and can execute dependent work without a valid schedule.
- **Dependencies on unknown jobs are rejected with an unknown-dependency error.** Silently ignoring an unknown dependency runs a job whose prerequisite never existed.
- **Repeated dependency entries are tolerated.** Duplicate `needs` entries must not drop a job or distort its layer.

## Covered code and sync point

- `src/apps/workflow/internal/dag/dag.go` — `TopoSort`.
- `src/apps/workflow/internal/models/models.go` — `Job.Needs` (line 78).
- `src/apps/workflow/internal/engine/engine.go` — `RunWithContext` consumes the layers (around line 230); not modeled, only the caller that gives the contract its meaning.
- Sync commit: `b21edf7c9fddf97a461f7c8cb904f498617dd51e` (2026-12-28).

When any covered file changes after the sync commit (including uncommitted edits), the next agent must re-read the changed code and confirm the properties below still describe it before trusting a pass. Move the sync commit forward only after that confirmation; the check script prints a `sync: WARNING` line when the covered files differ from the recorded commit.

## Tool and scope

Go has no formal verifier installed in this repository, so the check enumerates every input up to a bound against the real `TopoSort` code:

- every simple directed graph, including self-loops, on 1 to 4 jobs (66,066 graphs);
- every directed multigraph with dependency multiplicity 0, 1, or 2 on 1 to 3 jobs (19,767 graphs);
- every simple graph on 1 to 3 jobs with one dependency on an absent job added to each job in turn (1,570 graphs).

Total: 87,403 graphs. The reference model in `harness/formal_topo_test.go` computes cycle presence and longest-path levels independently of `TopoSort`.

Assumptions and limits: job map keys equal `models.Job.Name`; `models.Job` values are non-nil; node names are single letters, so name-ordering and characters are not tested. Not covered: YAML/API parsing and validation before `TopoSort`, engine execution and failure propagation between layers, concurrent callers (the function is pure over its input). A pass covers this bounded input space, not arbitrary graph sizes.

## Run

From the repository root:

```bash
.claude/skills/formal-verify-workflow-dag/scripts/run-check.sh
```

The script injects `harness/formal_topo_test.go` into the `dag` package with a Go `-overlay` in a temporary directory; it does not modify repository files. One run takes under a second.

Exit `0` with `PASS` and the `verified 66066 simple graphs, 19767 multigraphs, 1570 unknown-dependency graphs (87403 total)` line means all properties hold in scope.

## Reading a failure

The failure names the graph space (`simple`, `multi`, or `unknown`), the job count `n`, and the mask or base-3 code, plus the violated property. One of two causes:

- **Real bug.** A small graph (for example `simple n=2 mask=...`) shows `TopoSort` accepting a cycle, rejecting an acyclic graph, misplacing a job, or missing a job. Report the counterexample as jobs and `needs` edges in plain terms; do not weaken the property or change product code unless the user asks.
- **Modeling error.** The reference analysis in the harness disagrees with the intended contract (for example, a deliberate contract change to layer ordering). Fix the harness or properties, not `dag.go`.

## Updating when a change is intended

1. If the `needs` contract, error wording, layer ordering, or signature changes intentionally, update the properties and harness to match the intended behavior.
2. Re-run the check and confirm a scratch break in the real code fails it.
3. Update the covered-code list and move the sync commit in this file and in `scripts/run-check.sh` to the commit where you confirmed the verification matches the code.
