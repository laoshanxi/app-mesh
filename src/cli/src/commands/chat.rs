use anyhow::{bail, Context, Result};
use appmesh::{AppMeshClientWSS, AppMeshError, Application, StreamEnd};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::app::{ChatArgs, Cli};
use crate::client::build_client_with_auth;
use crate::util::config;

const SESSION_ID_ENV: &str = "LLMAGENT_SESSION_ID";
const SESSION_MAX_HOURS_ENV: &str = "LLMAGENT_SESSION_MAX_HOURS";
const READY_POLL_INTERVAL: Duration = Duration::from_millis(250);
const READY_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_TIMEOUT: i32 = 20;
const CLEANUP_GRACE_SECONDS: i32 = 120;
// Matches the daemon's MAX_RUN_APP_TIMEOUT_SECONDS (3 days).
const MAX_RUN_TIMEOUT_SECONDS: u64 = 259_200;

static INTERRUPT_CLEANUP: Mutex<Option<(Arc<AppMeshClientWSS>, String, String)>> = Mutex::new(None);
static INTERRUPT_HANDLE: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

enum ReplAction {
    Turn,
    Help,
    Clear,
    Status,
    Exit,
    Unknown(String),
}

struct SessionInfo<'a> {
    app: &'a str,
    run_name: &'a str,
    session_id: &'a str,
    model: String,
    timeout: i32,
    max_hours: u32,
}

pub async fn chat(cli: &Cli, args: &ChatArgs) -> Result<i32> {
    // Validate everything locally before connecting so bad arguments fail fast.
    let env_overrides = parse_env_overrides(&args.env)?;
    let timeout = validate_timeout(args.timeout)?;
    let max_time = max_time_seconds(args.max_hours)?;
    let single = single_message(&args.message)?;

    // The session id identifies both the worker and the conversation the CLI prints,
    // so -e must not redirect it to a different id. The worker max lifetime follows
    // --max-hours so its reaper cleans up before the daemon run timeout kills it.
    let session_id = Uuid::new_v4().simple().to_string();
    let env_map = build_session_env(&session_id, args.max_hours, env_overrides);
    let client: Arc<AppMeshClientWSS> = build_client_with_auth(cli).await?;
    let app = Application { name: Some(args.app.clone()), env: Some(env_map), ..Default::default() };
    let run = client
        .run_app_nowait(&app, max_time, 0)
        .await
        .with_context(|| format!("Starting chat worker from '{}' failed", args.app))?;
    let run_name = run.app_name;
    eprintln!("Session {} (worker {})", session_id, run_name);

    register_interrupt_cleanup(Arc::clone(&client), run_name.clone(), session_id.clone());
    let outcome = async {
        let worker = wait_until_ready(&client, &run_name).await?;
        let info = SessionInfo {
            app: &args.app,
            run_name: &run_name,
            session_id: &session_id,
            model: model_summary(worker.env.as_ref()),
            timeout,
            max_hours: args.max_hours,
        };
        eprintln!("Model {}", info.model);
        run_session(&client, &info, single).await
    }
    .await;
    // Best effort: session_close deletes the session and makes a Scenario B worker exit,
    // so the daemon removes the OneShot run instance. Failures must not mask the outcome.
    let _ = client.run_task(&run_name, session_close_payload(&session_id), CLOSE_TIMEOUT).await;
    clear_interrupt_cleanup();
    outcome
}

async fn run_session(client: &AppMeshClientWSS, info: &SessionInfo<'_>, single: Option<String>) -> Result<i32> {
    if let Some(message) = single {
        return match send_turn(client, info.run_name, info.session_id, &message, info.timeout).await {
            Ok(()) => Ok(0),
            Err(error) => {
                eprintln!("{}", crate::extract_error_message(&error));
                Ok(1)
            }
        };
    }

    let history_path = config::chat_history_path();
    let mut rl = rustyline::DefaultEditor::new().context("Failed to initialize readline")?;
    let _ = rl.load_history(&history_path);
    eprintln!("{}", help_text());

    let mut return_code = 0;
    loop {
        match rl.readline("chat> ") {
            Ok(line) => {
                let input = line.trim();
                if input.is_empty() {
                    continue;
                }
                let _ = rl.add_history_entry(input);

                match parse_repl_action(input) {
                    ReplAction::Exit => break,
                    ReplAction::Help => {
                        eprintln!("{}", help_text());
                        continue;
                    }
                    ReplAction::Clear => {
                        return_code = match clear_context(client, info).await {
                            Ok(()) => {
                                eprintln!("Conversation context cleared.");
                                0
                            }
                            Err(error) => {
                                eprintln!("{}", crate::extract_error_message(&error));
                                1
                            }
                        };
                        continue;
                    }
                    ReplAction::Status => {
                        eprintln!("{}", format_status(info));
                        continue;
                    }
                    ReplAction::Unknown(command) => {
                        eprintln!("Unknown command: {}. Type /help for commands.", command);
                        continue;
                    }
                    ReplAction::Turn => {}
                }

                match send_turn(client, info.run_name, info.session_id, input, info.timeout).await {
                    Ok(()) => return_code = 0,
                    Err(error) => {
                        eprintln!("{}", crate::extract_error_message(&error));
                        return_code = 1;
                    }
                }
            }
            Err(rustyline::error::ReadlineError::Interrupted) => continue,
            Err(rustyline::error::ReadlineError::Eof) => {
                eprintln!("End of input (Ctrl+D pressed)");
                break;
            }
            Err(e) => {
                eprintln!("Error: {}", e);
                return_code = 1;
                break;
            }
        }
    }

    let _ = rl.save_history(&history_path);
    Ok(return_code)
}

async fn clear_context(client: &AppMeshClientWSS, info: &SessionInfo<'_>) -> Result<()> {
    let result = client
        .run_task(info.run_name, session_clear_payload(info.session_id), CLOSE_TIMEOUT)
        .await
        .with_context(|| format!("Clearing the conversation in worker '{}' failed", info.run_name))?;
    check_envelope(&result).map_err(anyhow::Error::msg)
}

fn parse_repl_action(input: &str) -> ReplAction {
    match input {
        "exit" | "q" | "/exit" | "/quit" => ReplAction::Exit,
        "/help" => ReplAction::Help,
        "/clear" | "/new" => ReplAction::Clear,
        "/status" => ReplAction::Status,
        // The Claude Code engine handles /compact itself (query_source=compact).
        "/compact" => ReplAction::Turn,
        other if other.starts_with('/') => ReplAction::Unknown(other.to_string()),
        _ => ReplAction::Turn,
    }
}

fn help_text() -> &'static str {
    "Commands:
  /help     Show this help
  /clear    Clear the conversation context in this session (alias: /new)
  /compact  Compact the conversation context
  /status   Show session details
  /exit     Close the session and exit (aliases: /quit, exit, q)
  Ctrl+D    Close the session and exit"
}

fn format_status(info: &SessionInfo<'_>) -> String {
    format!(
        "Session:  {}\nWorker:   {}\nTemplate: {}\nModel:    {}\nTimeout:  {}s per turn\nMax lifetime: {}h",
        info.session_id, info.run_name, info.app, info.model, info.timeout, info.max_hours
    )
}

fn model_summary(env: Option<&HashMap<String, String>>) -> String {
    let value = |key: &str| env.and_then(|map| map.get(key)).map(|v| v.trim()).filter(|v| !v.is_empty());
    let model = value("LLMAGENT_MODEL").unwrap_or("default");
    match value("ANTHROPIC_BASE_URL") {
        Some(base_url) => format!("{} ({})", model, base_url),
        None => model.to_string(),
    }
}

async fn wait_until_ready(client: &AppMeshClientWSS, run_name: &str) -> Result<Application> {
    let deadline = Instant::now() + READY_TIMEOUT;
    let mut last_error: Option<String> = None;
    loop {
        match client.get_app(run_name).await {
            Ok(app) => {
                if app.pid.is_some() {
                    return Ok(app);
                }
                if let Some(code) = app.exit_code {
                    let detail = app.last_error.clone().unwrap_or_else(|| format!("exit code {}", code));
                    bail!("Chat worker '{}' exited before it was ready: {}", run_name, detail);
                }
                if let Some(error) = app.last_error.as_deref().filter(|error| !error.is_empty()) {
                    bail!("Chat worker '{}' failed to start: {}", run_name, error);
                }
            }
            Err(error) if is_access_denied(&error) => {
                bail!(
                    "Cannot read chat worker '{}': {} (the chat role needs the app-view permission)",
                    run_name,
                    error
                );
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        if Instant::now() >= deadline {
            let suffix = last_error.map(|error| format!(" (last error: {})", error)).unwrap_or_default();
            bail!("Chat worker '{}' did not start within {} seconds{}", run_name, READY_TIMEOUT.as_secs(), suffix);
        }
        tokio::time::sleep(READY_POLL_INTERVAL).await;
    }
}

fn is_access_denied(error: &AppMeshError) -> bool {
    match error {
        AppMeshError::PermissionDenied(_) => true,
        AppMeshError::RequestFailed { status, .. } => matches!(status.as_u16(), 401 | 403),
        _ => false,
    }
}

fn register_interrupt_cleanup(client: Arc<AppMeshClientWSS>, run_name: String, session_id: String) {
    clear_interrupt_cleanup();
    if let Ok(mut guard) = INTERRUPT_CLEANUP.lock() {
        *guard = Some((client, run_name, session_id));
    }
    let handle = tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sig = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .expect("failed to register SIGINT handler");
            sig.recv().await;
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await.ok();
        }
        let entry = INTERRUPT_CLEANUP.lock().ok().and_then(|mut guard| guard.take());
        if let Some((client, run_name, session_id)) = entry {
            let closed = tokio::time::timeout(
                Duration::from_secs(5),
                client.run_task(&run_name, session_close_payload(&session_id), CLOSE_TIMEOUT),
            )
            .await;
            if !matches!(closed, Ok(Ok(_))) {
                let _ = tokio::time::timeout(Duration::from_secs(2), client.delete_app(&run_name)).await;
            }
        }
        std::process::exit(130);
    });
    if let Ok(mut slot) = INTERRUPT_HANDLE.lock() {
        if let Some(old) = slot.take() {
            old.abort();
        }
        *slot = Some(handle);
    }
}

fn clear_interrupt_cleanup() {
    if let Ok(mut slot) = INTERRUPT_HANDLE.lock() {
        if let Some(handle) = slot.take() {
            handle.abort();
        }
    }
    if let Ok(mut guard) = INTERRUPT_CLEANUP.lock() {
        *guard = None;
    }
}

async fn send_turn(client: &AppMeshClientWSS, run_name: &str, session_id: &str, input: &str, timeout: i32) -> Result<()> {
    let mut stream = client
        .run_task_stream(run_name, session_send_payload(session_id, input), timeout)
        .await
        .with_context(|| format!("Sending the message to worker '{}' failed", run_name))?;

    let mut ended_with_newline = true;
    loop {
        match stream.next().await {
            Ok(Some(chunk)) => {
                if !chunk.is_empty() {
                    let mut stdout = std::io::stdout().lock();
                    stdout
                        .write_all(chunk.as_bytes())
                        .and_then(|_| stdout.flush())
                        .context("Writing the chat response to stdout failed")?;
                    ended_with_newline = chunk.ends_with('\n');
                }
            }
            Ok(None) => break,
            // next() maps error/timeout end frames to an error and records the end marker.
            Err(error) => {
                if !ended_with_newline {
                    eprintln!();
                }
                return Err(turn_stream_error(stream.end(), &error));
            }
        }
    }

    let end = stream.end().cloned().unwrap_or_default();
    check_stream_end(&end)?;
    if !ended_with_newline {
        println!();
    }
    Ok(())
}

fn session_send_payload(session_id: &str, input: &str) -> Value {
    json!({"action": "session_send", "session_id": session_id, "input": input})
}

fn session_close_payload(session_id: &str) -> Value {
    json!({"action": "session_close", "session_id": session_id})
}

fn session_clear_payload(session_id: &str) -> Value {
    json!({"action": "session_clear", "session_id": session_id})
}

fn parse_env_overrides(entries: &[String]) -> Result<Vec<(String, String)>> {
    let mut overrides = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some((key, value)) = entry.split_once('=') else {
            bail!("Invalid environment variable format: {}", entry);
        };
        if key.is_empty() {
            bail!("Invalid environment variable format: {}", entry);
        }
        if key == SESSION_ID_ENV || key == SESSION_MAX_HOURS_ENV {
            bail!("{} is set by the chat command and cannot be overridden with --env", key);
        }
        overrides.push((key.to_string(), value.to_string()));
    }
    Ok(overrides)
}

fn build_session_env(session_id: &str, max_hours: u32, overrides: Vec<(String, String)>) -> HashMap<String, String> {
    let mut env_map = HashMap::new();
    env_map.insert(SESSION_ID_ENV.to_string(), session_id.to_string());
    env_map.insert(SESSION_MAX_HOURS_ENV.to_string(), max_hours.to_string());
    env_map.extend(overrides);
    env_map
}

fn validate_timeout(timeout: i32) -> Result<i32> {
    if timeout <= 0 {
        bail!("--timeout must be greater than 0");
    }
    if timeout as u64 > MAX_RUN_TIMEOUT_SECONDS {
        bail!("--timeout must be at most {} seconds", MAX_RUN_TIMEOUT_SECONDS);
    }
    Ok(timeout)
}

fn max_time_seconds(hours: u32) -> Result<i32> {
    if hours == 0 {
        bail!("--max-hours must be greater than 0");
    }
    // Extra grace over the worker's own max-lifetime so its reaper cleans the
    // session workdir before the daemon hard-kills the process.
    let seconds = (hours as u64).saturating_mul(3600) + CLEANUP_GRACE_SECONDS as u64;
    if seconds > MAX_RUN_TIMEOUT_SECONDS {
        bail!("--max-hours must be at most 71 (the daemon run timeout limit is 72 hours)");
    }
    Ok(seconds as i32)
}

fn single_message(parts: &[String]) -> Result<Option<String>> {
    if parts.is_empty() {
        return Ok(None);
    }
    let message = parts.join(" ");
    if message.trim().is_empty() {
        bail!("The chat message is empty");
    }
    Ok(Some(message))
}

fn check_stream_end(end: &StreamEnd) -> Result<()> {
    if end.reason == "final" {
        return match &end.result {
            Some(result) => check_envelope(result).map_err(anyhow::Error::msg),
            None => Err(anyhow::Error::msg("Chat stream ended without a final result")),
        };
    }
    Err(anyhow::Error::msg(stream_end_error(end)))
}

fn turn_stream_error(end: Option<&StreamEnd>, error: &appmesh::AppMeshError) -> anyhow::Error {
    match end {
        Some(end) => anyhow::Error::msg(stream_end_error(end)),
        None => anyhow::anyhow!("Chat turn failed: {}", error),
    }
}

fn stream_end_error(end: &StreamEnd) -> String {
    if let Some(result) = &end.result {
        if let Err(message) = check_envelope(result) {
            return message;
        }
    }
    match end.reason.as_str() {
        "error" => {
            let detail = end.message.clone().unwrap_or_else(|| "stream failed with an error".into());
            match end.http_status {
                Some(status) => format!("Chat turn failed (HTTP {}): {}", status, detail),
                None => format!("Chat turn failed: {}", detail),
            }
        }
        "timeout" => end
            .message
            .clone()
            .map(|message| format!("Chat turn timed out: {}", message))
            .unwrap_or_else(|| "Chat turn timed out".into()),
        "closed" => "Chat stream closed before the worker sent a result".into(),
        "disconnected" => "Chat stream disconnected before the worker sent a result".into(),
        "removed" => "Chat worker was removed before the turn finished".into(),
        other => format!("Chat stream ended unexpectedly (reason: {})", other),
    }
}

fn check_envelope(result: &str) -> std::result::Result<(), String> {
    let value: Value = serde_json::from_str(result).map_err(|e| format!("Invalid response from chat worker: {}", e))?;
    match value.get("status").and_then(Value::as_str) {
        Some("ok") => Ok(()),
        Some("error") => {
            let code = value.get("code").and_then(Value::as_str).unwrap_or("error");
            let message = value.get("message").and_then(Value::as_str).unwrap_or("chat turn failed");
            Err(format_envelope_error(code, message))
        }
        other => Err(format!("Unexpected response status from chat worker: {}", other.unwrap_or("missing"))),
    }
}

fn format_envelope_error(code: &str, message: &str) -> String {
    if code == "no_credential" {
        format!(
            "no_credential: {} (register the model key as a secured env var on the worker template, e.g. `appm add -a <template> -z ANTHROPIC_API_KEY=<key>`)",
            message
        )
    } else {
        format!("{}: {}", code, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repl_commands_are_handled_locally() {
        assert!(matches!(parse_repl_action("/help"), ReplAction::Help));
        assert!(help_text().contains("/new"));
        assert!(help_text().contains("/compact"));
        for clear in ["/clear", "/new"] {
            assert!(matches!(parse_repl_action(clear), ReplAction::Clear), "{}", clear);
        }
        assert!(help_text().contains("/clear"));
        assert!(matches!(parse_repl_action("/status"), ReplAction::Status));
        for exit in ["exit", "q", "/exit", "/quit"] {
            assert!(matches!(parse_repl_action(exit), ReplAction::Exit), "{}", exit);
        }
        // /compact must reach the Claude Code engine, which owns compaction.
        assert!(matches!(parse_repl_action("/compact"), ReplAction::Turn));
        assert!(matches!(parse_repl_action("hello"), ReplAction::Turn));
        assert!(matches!(parse_repl_action("/hemp"), ReplAction::Unknown(_)));
    }

    #[test]
    fn status_shows_session_identity_and_limits() {
        let model = "deepseek-flash[1m]".to_string();
        let info = SessionInfo { app: "template", run_name: "template_1", session_id: "sid", model, timeout: 300, max_hours: 8 };
        let status = format_status(&info);
        for expected in ["sid", "template_1", "template", "deepseek-flash[1m]", "300s", "8h"] {
            assert!(status.contains(expected), "status missing {}", expected);
        }
    }

    #[test]
    fn model_summary_reads_worker_effective_env() {
        let mut env = HashMap::new();
        assert_eq!(model_summary(Some(&env)), "default");
        assert_eq!(model_summary(None), "default");
        env.insert("LLMAGENT_MODEL".into(), " deepseek-flash[1m] ".into());
        assert_eq!(model_summary(Some(&env)), "deepseek-flash[1m]");
        env.insert("ANTHROPIC_BASE_URL".into(), "https://api.deepseek.com/anthropic".into());
        assert_eq!(model_summary(Some(&env)), "deepseek-flash[1m] (https://api.deepseek.com/anthropic)");
        env.insert("LLMAGENT_MODEL".into(), "   ".into());
        assert_eq!(model_summary(Some(&env)), "default (https://api.deepseek.com/anthropic)");
    }

    #[test]
    fn session_id_uses_the_worker_charset() {
        let sid = Uuid::new_v4().simple().to_string();
        assert_eq!(sid.len(), 32);
        assert!(sid.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')));
    }

    #[test]
    fn env_overrides_reject_malformed_and_cli_owned_keys() {
        assert!(parse_env_overrides(&["NO_EQUALS".into()]).is_err());
        assert!(parse_env_overrides(&["=value".into()]).is_err());
        for entry in ["LLMAGENT_SESSION_ID=other", "LLMAGENT_SESSION_MAX_HOURS=99"] {
            let error = parse_env_overrides(&[entry.into()]).unwrap_err().to_string();
            assert!(error.contains(entry.split('=').next().unwrap()));
        }
        let parsed = parse_env_overrides(&["A=b=c".into()]).unwrap();
        assert_eq!(parsed, vec![("A".to_string(), "b=c".to_string())]);
    }

    #[test]
    fn session_env_carries_id_max_hours_and_overrides() {
        let env = build_session_env("sid", 3, vec![("M".into(), "v".into())]);
        assert_eq!(env.get("LLMAGENT_SESSION_ID").map(String::as_str), Some("sid"));
        // The worker reaper must use the same ceiling as the daemon run timeout.
        assert_eq!(env.get("LLMAGENT_SESSION_MAX_HOURS").map(String::as_str), Some("3"));
        assert_eq!(env.get("M").map(String::as_str), Some("v"));
        assert_eq!(env.len(), 3);
    }

    #[test]
    fn max_hours_is_validated_within_daemon_limit() {
        assert_eq!(max_time_seconds(8).unwrap(), 28800 + CLEANUP_GRACE_SECONDS);
        assert_eq!(max_time_seconds(71).unwrap(), 71 * 3600 + CLEANUP_GRACE_SECONDS);
        assert!(max_time_seconds(0).is_err());
        assert!(max_time_seconds(72).is_err());
        assert!(max_time_seconds(u32::MAX).is_err());
    }

    #[test]
    fn timeout_is_validated() {
        assert_eq!(validate_timeout(300).unwrap(), 300);
        assert!(validate_timeout(0).is_err());
        assert!(validate_timeout(-1).is_err());
        assert!(validate_timeout(MAX_RUN_TIMEOUT_SECONDS as i32 + 1).is_err());
    }

    #[test]
    fn single_message_joins_trailing_args() {
        assert_eq!(single_message(&[]).unwrap(), None);
        assert_eq!(single_message(&["hello".into(), "world".into()]).unwrap().as_deref(), Some("hello world"));
        assert!(single_message(&["   ".into()]).is_err());
    }

    #[test]
    fn payloads_have_the_expected_shape() {
        let send = session_send_payload("sid", "hi");
        assert_eq!(send, json!({"action": "session_send", "session_id": "sid", "input": "hi"}));
        let close = session_close_payload("sid");
        assert_eq!(close, json!({"action": "session_close", "session_id": "sid"}));
        let clear = session_clear_payload("sid");
        assert_eq!(clear, json!({"action": "session_clear", "session_id": "sid"}));
    }

    #[test]
    fn envelope_ok_and_errors_are_parsed() {
        assert!(check_envelope(r#"{"status":"ok","data":{"answer":"a"}}"#).is_ok());
        assert_eq!(
            check_envelope(r#"{"status":"error","code":"invalid_request","message":"bad"}"#).unwrap_err(),
            "invalid_request: bad"
        );
        let error = check_envelope(r#"{"status":"error","code":"no_credential","message":"missing key"}"#).unwrap_err();
        assert!(error.starts_with("no_credential: missing key"));
        assert!(error.contains("-z"));
        assert!(check_envelope("not json").unwrap_err().contains("Invalid response"));
        assert!(check_envelope(r#"{"data":{}}"#).unwrap_err().contains("missing"));
    }

    #[test]
    fn stream_end_reports_error_and_unexpected_reasons() {
        let ok = StreamEnd { reason: "final".into(), result: Some(r#"{"status":"ok"}"#.into()), ..Default::default() };
        assert!(check_stream_end(&ok).is_ok());
        let no_result = StreamEnd { reason: "final".into(), ..Default::default() };
        assert!(check_stream_end(&no_result).is_err());

        let envelope = StreamEnd {
            reason: "final".into(),
            result: Some(r#"{"status":"error","code":"agent_error","message":"boom"}"#.into()),
            ..Default::default()
        };
        assert_eq!(stream_end_error(&envelope), "agent_error: boom");

        let closed = StreamEnd { reason: "closed".into(), ..Default::default() };
        assert!(check_stream_end(&closed).is_err());
        assert!(stream_end_error(&closed).contains("closed"));
        let closed_with_result =
            StreamEnd { reason: "closed".into(), result: Some(r#"{"status":"ok"}"#.into()), ..Default::default() };
        assert!(check_stream_end(&closed_with_result).is_err());

        let failed = StreamEnd {
            reason: "error".into(),
            http_status: Some(503),
            message: Some("overloaded".into()),
            ..Default::default()
        };
        assert_eq!(stream_end_error(&failed), "Chat turn failed (HTTP 503): overloaded");

        let timed_out = StreamEnd { reason: "timeout".into(), message: Some("too slow".into()), ..Default::default() };
        assert_eq!(stream_end_error(&timed_out), "Chat turn timed out: too slow");
    }
}
