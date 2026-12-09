// wait_subscribe.rs
//! Subscribe-based `wait_for_run` shared by TCP and WSS transports.
//!
//! Event-topic contract (docs/source/engine/AppManagement.md, "Lifecycle events"):
//! `PROCESS_START`/`PROCESS_EXIT` of an on-demand run instance are published under
//! its **base application's name**, while STDOUT and registration-scoped events
//! (REMOVED) keep the `<base>_N` instance name. For an ad-hoc run (new name or
//! unnamed) the instance name is also the event name. A wait therefore subscribes
//! the instance name for output plus — when the run targets a registered
//! application — the base name for START/EXIT.
//!
//! EXIT payload association: the EXIT payload carries `pid` but no process identity,
//! and the base-name topic is shared by concurrent sibling runs of the same
//! application. A wait binds its own pid from a START event whose `process_uuid`
//! matches the run's (START payload: `pid` + `process_uuid`) and accepts only an
//! EXIT whose `pid` matches that binding; an unattributable EXIT (e.g. a sibling's,
//! or ours when the subscribe landed after START) never wakes the wait on its own —
//! the wait loop cross-checks it against the process-uuid-pinned output endpoint,
//! which reports `exit_code` only once this run's process finished.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use log::warn;
use tokio::sync::watch;

use crate::client_http::AppMeshClient;
use crate::constants::EVENT_TYPE_DISCONNECTED;
use crate::error::AppMeshError;
use crate::models::{AppEvent, AppRun, Application, OutputHandler};
use crate::models::SubscriptionResult;
use crate::subscribe::EventCallback;

/// Terminal outcome observed by the event callback. Typed (not sentinel exit
/// codes like -1/-2) so real negative exit codes can never be confused with app
/// removal or transport failure — mirrors the Go SDK's typed errors.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitDone {
    Exit(i32),
    MissingExitCode,
    Removed,
    Disconnected,
}

type DoneSender = Arc<Mutex<Option<watch::Sender<Option<WaitDone>>>>>;

/// State shared by the event callbacks (instance-name and base-name subscription)
/// and the wait loop.
struct WaitState {
    /// Next-byte offset already passed to the stdout handler (backfill/live dedup).
    delivered_until: AtomicI64,
    /// First-writer-wins terminal outcome.
    done_tx: DoneSender,
    /// OS pid of this run's process, learned from a START event whose
    /// `process_uuid` matches the run's process_uuid.
    bound_pid: Mutex<Option<i64>>,
    /// This run's process_uuid (never empty for an accepted async run).
    proc_uid: String,
    /// Set for an EXIT event that could not be attributed to this instance; the
    /// wait loop then checks the process-uuid-pinned output to decide whether our
    /// process finished.
    probe_tx: watch::Sender<bool>,
    /// Incremental stdout sink shared by live events, backfill and probe.
    stdout_handler: OutputHandler,
}

impl WaitState {
    /// Deliver an output chunk to the stdout handler with byte-offset dedup.
    fn deliver(&self, chunk: &str, pos: i64) {
        deliver(chunk.as_bytes(), pos, &self.delivered_until, &self.stdout_handler);
    }

    fn send_done(&self, done: WaitDone) {
        // Poisoning is benign here (guarded state stays valid), so recover the guard.
        if let Some(tx) = self.done_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(Some(done));
        }
    }
}

fn make_event_callback(state: Arc<WaitState>) -> EventCallback {
    Arc::new(move |event: AppEvent| match event.event_type.as_str() {
        "STDOUT" => {
            let pos = event.data.get("position").and_then(|v| v.as_i64()).unwrap_or(0);
            let output = event.data.get("output").and_then(|v| v.as_str()).unwrap_or("");
            if !output.is_empty() {
                state.deliver(output, pos);
            }
        }
        "START" => {
            // START payload: pid + process_uuid. Bind our pid so a later EXIT can be
            // attributed to this run (siblings publish their process events under the
            // same base name).
            if !state.proc_uid.is_empty()
                && event.data.get("process_uuid").and_then(|v| v.as_str()) == Some(state.proc_uid.as_str())
            {
                if let Some(pid) = event.data.get("pid").and_then(|v| v.as_i64()).filter(|pid| *pid > 0) {
                    *state.bound_pid.lock().unwrap_or_else(|e| e.into_inner()) = Some(pid);
                }
            }
        }
        "EXIT" => {
            let event_pid = event.data.get("pid").and_then(|v| v.as_i64());
            let bound = *state.bound_pid.lock().unwrap_or_else(|e| e.into_inner());
            if event_pid.is_some() && event_pid == bound {
                match event.data.get("exit_code").and_then(|v| v.as_i64()) {
                    Some(code) => state.send_done(WaitDone::Exit(code as i32)),
                    None => state.send_done(WaitDone::MissingExitCode),
                }
            } else {
                // Not attributable to this instance (no pid binding yet, or a sibling's
                // EXIT on the shared base topic): never wake on it directly — let the
                // wait loop confirm against our process-pinned output.
                let _ = state.probe_tx.send(true);
            }
        }
        "REMOVED" => state.send_done(WaitDone::Removed),
        t if t == EVENT_TYPE_DISCONNECTED => state.send_done(WaitDone::Disconnected),
        _ => {}
    })
}

/// Create the shared wait state; returns the state plus the receiver ends the wait
/// loop consumes (probe request flag, terminal outcome).
fn make_wait_state(proc_uid: &str, stdout_handler: OutputHandler) -> (Arc<WaitState>, watch::Receiver<bool>, watch::Receiver<Option<WaitDone>>) {
    let (done_tx, done_rx) = watch::channel(None::<WaitDone>);
    let (probe_tx, probe_rx) = watch::channel(false);
    let state = Arc::new(WaitState {
        delivered_until: AtomicI64::new(0),
        done_tx: Arc::new(Mutex::new(Some(done_tx))),
        bound_pid: Mutex::new(None),
        proc_uid: proc_uid.to_string(),
        probe_tx,
        stdout_handler,
    });
    (state, probe_rx, done_rx)
}

/// Map the observed outcome to the public result and clean up the run app.
///
/// Returns:
/// - `Ok(Some(code))` — process exited (code may be negative for signal kills)
/// - `Ok(None)` — caller-side timeout
/// - `Err(AppMeshError::AppRemoved)` — app removed before EXIT observed
/// - `Err(AppMeshError::TransportDisconnected)` — transport failure
async fn finish(
    client: &AppMeshClient,
    app_name: &str,
    subscription_id: &str,
    base_subscription_id: Option<&str>,
    result: Option<WaitDone>,
) -> Result<Option<i32>, AppMeshError> {
    // On Disconnected the demuxer is stopped, so skip unsubscribe (it could never
    // get a response — matches the Go SDK). Delete the run app only on a real,
    // parseable exit: on timeout/disconnect it may still be running; on REMOVED it
    // is already gone; on a missing exit_code the failure must surface, and the
    // Python SDK skips the delete there too.
    if result != Some(WaitDone::Disconnected) {
        let _ = client.unsubscribe(subscription_id).await;
        if let Some(base_id) = base_subscription_id {
            let _ = client.unsubscribe(base_id).await;
        }
    }
    if matches!(result, Some(WaitDone::Exit(_))) {
        let _ = client.delete_app(app_name).await;
    }

    match result {
        Some(WaitDone::Exit(code)) => Ok(Some(code)),
        Some(WaitDone::MissingExitCode) => Err(AppMeshError::Other("EXIT event missing exit_code".into())),
        Some(WaitDone::Removed) => Err(AppMeshError::AppRemoved),
        Some(WaitDone::Disconnected) => Err(AppMeshError::TransportDisconnected),
        None => Ok(None), // timeout
    }
}

/// Run an application asynchronously and wait for completion using subscribe.
///
/// Runs the app, then immediately subscribes and backfills output. The split
/// reader/writer transport ensures the demuxer can receive events concurrently
/// with API calls, so EXIT events are not lost. See the module docs for the
/// topic/association contract.
pub(crate) async fn run_and_wait_subscribe(
    client: &Arc<AppMeshClient>,
    app: &Application,
    max_time: i32,
    lifecycle: i32,
    stdout_handler: OutputHandler,
    timeout: i32,
) -> Result<(AppRun, Option<i32>), AppMeshError> {
    // Run the app, then subscribe with the generated instance name.
    let app_run = client.run_app_nowait(app, max_time, lifecycle).await?;

    // The requested name is the base/event name exactly when the run copied an
    // existing registration (the daemon then generates `<base>_<N>`); an ad-hoc
    // named run keeps the requested name as the instance name, and an unnamed run
    // has no requested name at all.
    let requested = app.name.as_deref().unwrap_or("");
    let base = run_event_base(client, requested, &app_run.app_name).await;

    let (state, probe_rx, done_rx) = make_wait_state(&app_run.proc_uid, stdout_handler.clone());
    let (out_sub, base_sub) = subscribe_wait_topics(client, &app_run.app_name, base, Arc::clone(&state)).await?;

    let result = backfill_and_wait(client, &app_run, &state, probe_rx, done_rx, timeout).await;

    let code = finish(
        client,
        &app_run.app_name,
        &out_sub.subscription_id,
        base_sub.as_deref(),
        result,
    )
    .await?;
    Ok((app_run, code))
}

/// Subscribe-based wait used by `AppMeshClient::wait_for_run` on TCP/WSS transports.
pub(crate) async fn wait_for_run_subscribe(
    client: &AppMeshClient,
    run: &AppRun,
    stdout_handler: OutputHandler,
    timeout: i32,
) -> Result<Option<i32>, AppMeshError> {
    // Run handles do not carry the requested base name: derive the candidate from
    // the generated `<base>_<N>` instance name and confirm it with the daemon.
    let base = match run_base_candidate(&run.app_name) {
        Some(candidate) => run_event_base(client, &candidate, &run.app_name).await,
        None => None,
    };

    let (state, probe_rx, done_rx) = make_wait_state(&run.proc_uid, stdout_handler.clone());
    let (out_sub, base_sub) = subscribe_wait_topics(client, &run.app_name, base, Arc::clone(&state)).await?;

    let result = backfill_and_wait(client, run, &state, probe_rx, done_rx, timeout).await;

    finish(client, &run.app_name, &out_sub.subscription_id, base_sub.as_deref(), result).await
}

/// Resolve the topic PROCESS_START/PROCESS_EXIT are published under for this run.
///
/// A run of an existing registration publishes its process events under the base
/// application's name; an ad-hoc run keeps the instance name. The daemon is asked
/// instead of trusting the name shape: `None` when the candidate is empty, equals
/// the instance name, or has no live registration behind it.
async fn run_event_base(client: &AppMeshClient, candidate: &str, instance: &str) -> Option<String> {
    if candidate.is_empty() || candidate == instance {
        return None;
    }
    match client.get_app(candidate).await {
        Ok(_) => Some(candidate.to_string()),
        // Not a run of an existing registration (or it vanished; its cascade then
        // removes the instance, which the instance-name subscription still reports).
        Err(_) => None,
    }
}

/// Strip the engine-generated `_<index>` suffix from a run instance name
/// (`Configuration::generateRunAppName` appends `_<index>` to the base name).
fn run_base_candidate(instance: &str) -> Option<String> {
    let idx = instance.rfind('_')?;
    let suffix = &instance[idx + 1..];
    if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
        Some(instance[..idx].to_string())
    } else {
        None
    }
}

/// Subscribe the topics a run wait needs: the instance name carries STDOUT, REMOVED
/// and — for ad-hoc runs — START/EXIT; when `base` resolves, START/EXIT are
/// additionally subscribed under the base application's name (same callback: every
/// EXIT is attributed per payload before it can wake the wait).
///
/// The base subscription is best-effort: a failure is logged and the wait keeps the
/// instance-name surface (a vanished base cascades a REMOVED under the instance
/// name, so the wait cannot hang silently).
async fn subscribe_wait_topics(
    client: &AppMeshClient,
    instance: &str,
    base: Option<String>,
    state: Arc<WaitState>,
) -> Result<(SubscriptionResult, Option<String>), AppMeshError> {
    let on_event = make_event_callback(Arc::clone(&state));

    let out_sub = client
        .subscribe(instance, Some(&["STDOUT", "START", "EXIT", "REMOVED"]), Some(on_event.clone()))
        .await?;

    let mut base_id = None;
    if let Some(base) = base {
        match client.subscribe(&base, Some(&["START", "EXIT"]), Some(on_event)).await {
            Ok(sub) => base_id = Some(sub.subscription_id),
            Err(e) => warn!("base event subscription for '{}' failed: {}", base, e),
        }
    }
    Ok((out_sub, base_id))
}

/// Probe our process-pinned output: the endpoint reports `exit_code` only once THIS
/// run's process finished, so it disambiguates an unattributable EXIT event from a
/// sibling's (and re-delivers any output the backfill missed). Returns true when the
/// wait is done.
async fn probe_output(client: &AppMeshClient, run: &AppRun, state: &WaitState) -> bool {
    match client.get_app_output(&run.app_name, 0, 0, 0, Some(&run.proc_uid), Some(0)).await {
        Ok(probe) => {
            if !probe.output.is_empty() {
                state.deliver(&probe.output, 0);
            }
            if let Some(code) = probe.exit_code {
                state.send_done(WaitDone::Exit(code));
                return true;
            }
            false
        }
        Err(e) => {
            warn!("pinned output probe failed for {}: {}", run.app_name, e);
            false
        }
    }
}

/// Backfill output emitted before subscribe events start flowing, then wait for a
/// terminal event (or the caller-side timeout).
async fn backfill_and_wait(
    client: &AppMeshClient,
    run: &AppRun,
    state: &Arc<WaitState>,
    mut probe_rx: watch::Receiver<bool>,
    mut done_rx: watch::Receiver<Option<WaitDone>>,
    timeout: i32,
) -> Option<WaitDone> {
    // Backfill output emitted before the subscription took effect; the pinned
    // process_uuid also reports exit_code once THIS process finished, so a fast run
    // that was over before any event arrived still completes the wait.
    match client.get_app_output(&run.app_name, 0, 0, 0, Some(&run.proc_uid), Some(0)).await {
        Ok(backfill) => {
            if !backfill.output.is_empty() {
                state.deliver(&backfill.output, 0);
            }
            if let Some(code) = backfill.exit_code {
                state.send_done(WaitDone::Exit(code));
            }
        }
        Err(e) => {
            warn!("backfill failed for {}: {}", run.app_name, e);
        }
    }

    // Wait for a terminal event; an unattributable EXIT raises the probe flag and is
    // settled by the pinned-output probe (first-writer-wins on done, so a racing
    // terminal event is kept).
    let wait_fut = async {
        loop {
            tokio::select! {
                done = done_rx.wait_for(|v| v.is_some()) => {
                    return match done {
                        Ok(v) => *v,
                        Err(_) => None, // sender dropped without a terminal value
                    };
                }
                changed = probe_rx.changed() => {
                    if changed.is_err() {
                        return None;
                    }
                    probe_rx.borrow_and_update();
                    probe_output(client, run, state).await;
                    // When the probe settled the exit it published the terminal outcome
                    // through done_tx; the next iteration's wait_for branch returns it.
                }
            }
        }
    };
    if timeout > 0 {
        match tokio::time::timeout(std::time::Duration::from_secs(timeout as u64), wait_fut).await {
            Ok(done) => done,
            _ => None,
        }
    } else {
        wait_fut.await
    }
}

fn deliver(chunk: &[u8], pos: i64, delivered_until: &AtomicI64, stdout_handler: &OutputHandler) {
    if chunk.is_empty() {
        return;
    }
    let end = pos + chunk.len() as i64;

    // Live STDOUT events are serialized per subscription by the demuxer, so the
    // CAS loop only arbitrates the backfill (position 0) racing a live event.
    loop {
        let current = delivered_until.load(Ordering::Acquire);
        if end <= current {
            return;
        }
        if delivered_until.compare_exchange(current, end, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            if let Some(ref handler) = stdout_handler {
                let start = if pos < current { (current - pos) as usize } else { 0 };
                let start_pos = if pos < current { current } else { pos };
                let text = String::from_utf8_lossy(&chunk[start..]);
                handler(&text, start_pos);
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::EVENT_TYPE_DISCONNECTED;
    use serde_json::json;

    /// Build callback state with an optional pid binding already in place; returns the
    /// state and the receiver of the terminal-outcome watch.
    fn make_state(proc_uid: &str, bound_pid: Option<i64>) -> (Arc<WaitState>, watch::Receiver<Option<WaitDone>>) {
        let (state, _probe_rx, done_rx) = make_wait_state(proc_uid, None);
        if bound_pid.is_some() {
            *state.bound_pid.lock().unwrap() = bound_pid;
        }
        (state, done_rx)
    }

    /// Feed one event through the wait callback and return the observed outcome.
    fn fire(state: &Arc<WaitState>, done_rx: &watch::Receiver<Option<WaitDone>>, event_type: &str, data: serde_json::Value) -> Option<WaitDone> {
        let callback = make_event_callback(Arc::clone(state));
        callback(AppEvent {
            subscription_id: "sub-1".to_string(),
            event_type: event_type.to_string(),
            app_name: "waitapp".to_string(),
            timestamp: 0,
            sequence: 0,
            data,
        });
        *done_rx.borrow()
    }

    // Conformance: S6 (partial) — a negative exit code (signal kill, e.g. -2 = SIGINT) classifies as a real exit, never as
    // an error sentinel; see docs/source/SDKContract.md.
    #[test]
    fn conformance_s6_negative_exit_code_is_exit() {
        let (state, done_rx) = make_state("uuid-1", Some(4242));
        // An EXIT whose pid matches the bound pid is ours — even with a negative code.
        assert!(matches!(
            fire(&state, &done_rx, "EXIT", json!({"exit_code" : -2, "pid" : 4242})),
            Some(WaitDone::Exit(-2))
        ));
        // A missing exit_code is a distinct outcome, not a fake exit code.
        let (state, done_rx) = make_state("uuid-1", Some(4242));
        assert!(matches!(fire(&state, &done_rx, "EXIT", json!({"pid" : 4242})), Some(WaitDone::MissingExitCode)));
    }

    // Conformance: S2 (partial) — the synthetic __disconnected__ event maps to
    // the Disconnected outcome so the wait unblocks; see docs/source/SDKContract.md.
    #[test]
    fn conformance_s2_disconnected_event_classified() {
        let (state, done_rx) = make_state("uuid-1", None);
        assert!(matches!(
            fire(&state, &done_rx, EVENT_TYPE_DISCONNECTED, serde_json::Value::Null),
            Some(WaitDone::Disconnected)
        ));
    }

    /// A START whose process_uuid matches binds the pid; a later EXIT with that pid is accepted.
    #[test]
    fn start_binds_pid_and_matching_exit_is_accepted() {
        let (state, done_rx) = make_state("uuid-1", None);
        fire(&state, &done_rx, "START", json!({"pid" : 4242, "process_uuid" : "uuid-1"}));
        assert_eq!(*state.bound_pid.lock().unwrap(), Some(4242));
        assert!(matches!(fire(&state, &done_rx, "EXIT", json!({"exit_code" : 0, "pid" : 4242})), Some(WaitDone::Exit(0))));
    }

    /// A START of a sibling (different process_uuid) must not bind our pid.
    #[test]
    fn sibling_start_does_not_bind() {
        let (state, done_rx) = make_state("uuid-1", None);
        fire(&state, &done_rx, "START", json!({"pid" : 4242, "process_uuid" : "uuid-2"}));
        assert_eq!(*state.bound_pid.lock().unwrap(), None);
    }

    /// An unattributable EXIT (sibling on the shared base topic) must not complete the
    /// wait — it only raises the probe flag for the pinned-output cross-check.
    #[test]
    fn unattributed_exit_requests_probe_instead_of_done() {
        let (state, mut probe_rx, done_rx) = make_wait_state("uuid-1", None);
        *state.bound_pid.lock().unwrap() = Some(1111);
        fire(&state, &done_rx, "EXIT", json!({"exit_code" : 0, "pid" : 9999}));
        assert!(*probe_rx.borrow_and_update(), "probe flag must be set");
        assert!(done_rx.borrow().is_none(), "wait must not be woken");

        // No pid binding at all (late subscriber): same behavior.
        let (state, mut probe_rx, done_rx) = make_wait_state("uuid-1", None);
        fire(&state, &done_rx, "EXIT", json!({"exit_code" : 0, "pid" : 9999}));
        assert!(*probe_rx.borrow_and_update());
        assert!(done_rx.borrow().is_none());
    }

    /// The engine-generated `<base>_<N>` instance name derives its base candidate.
    #[test]
    fn run_base_candidate_strips_generated_suffix() {
        assert_eq!(run_base_candidate("t9-app_1").as_deref(), Some("t9-app"));
        assert_eq!(run_base_candidate("t9-app_12").as_deref(), Some("t9-app"));
        // A base name may itself end in _<digits>: only the generated suffix is stripped.
        assert_eq!(run_base_candidate("foo_1_2").as_deref(), Some("foo_1"));
        assert_eq!(run_base_candidate("plain").as_deref(), None);
        assert_eq!(run_base_candidate("trailing_").as_deref(), None);
    }
}
