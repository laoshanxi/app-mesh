use anyhow::{bail, Context, Result};
use appmesh::{AppEvent, AppMeshClient, Application, ExitAction};
use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read, Write};
use std::sync::Arc;

use super::run;
use crate::app::{AddArgs, Cli, DisableArgs, EnableArgs, RestartArgs, RmArgs, ViewArgs};
use crate::client::build_client_with_auth;
use crate::output::{format, table};
use crate::util::{confirm, parse};

pub async fn add(cli: &Cli, args: &AddArgs) -> Result<i32> {
    if args.stdin.is_some() {
        let conflicts = stdin_conflicts(args);
        if !conflicts.is_empty() {
            bail!(
                "The option(s) {} cannot be used with -D/--stdin; put these fields in the YAML document instead.",
                conflicts.join(", ")
            );
        }
    }

    let client = build_client_with_auth(cli).await?;

    let (app, raw_app) = if let Some(ref stdin_src) = args.stdin {
        read_app_from_stdin(stdin_src)?
    } else {
        if args.app.is_none() && args.docker_image.is_none() && args.cmd.is_none() {
            bail!("Application name (-a) and command (-c) or docker image (-I) are required.");
        }
        (build_app_from_args(args)?, serde_json::Value::Null)
    };

    let app_name = app.name.as_deref().unwrap_or("unknown");

    // Only prompt when app already exists (matching C++ behavior). A declined
    // confirmation is a non-zero exit: nothing was registered, and scripts must
    // not mistake a skipped update for success (same rule as a failed request).
    let app_exists = client.get_app(app_name).await.is_ok();
    if app_exists
        && !args.force
        && (args.stdin.as_deref() != Some("std"))
        && !confirm::confirm(&format!(
            "Application already exists, are you sure you want to update the application <{}>?",
            app_name
        ))
    {
        return Ok(1);
    }

    // Validate interval > stop_grace_period
    if args.interval.is_some() && args.stop_grace_period.is_some() {
        let interval =
            AppMeshClient::parse_duration(args.interval.as_deref().unwrap()).map_err(|e| anyhow::anyhow!("{}", e))?;
        let stop_grace_period = AppMeshClient::parse_duration(args.stop_grace_period.as_deref().unwrap())
            .map_err(|e| anyhow::anyhow!("{}", e))?;
        if interval <= stop_grace_period {
            bail!("The stop-grace-period must be less than the interval.");
        }
    }

    let result = if args.stdin.is_some() {
        // Submit the caller's document unchanged (including keys the typed model
        // lacks, e.g. a legacy `owner:`), so daemon-side fail-loud validation —
        // like the explicit legacy-owner migration error — reaches the user
        // instead of the app being silently registered to the caller.
        // -e/-z bypass build_app_from_args on this path; overlay them onto the document.
        let raw_app = overlay_env_args(raw_app, args)?;
        client.register_app_raw(raw_app).await.context("Failed to add application")?
    } else {
        client.register_app(&app, None).await.context("Failed to add application")?
    };
    let json = serde_json::to_value(&result)?;
    format::print_yaml(&json)?;
    Ok(0)
}

/// Flags that a -D/--stdin document would silently swallow. -e/-z/--depends-on
/// and -f/--force are allowed: they overlay onto the document (see overlay_env_args).
fn stdin_conflicts(args: &AddArgs) -> Vec<&'static str> {
    let mut conflicts = Vec::new();
    if args.app.is_some() {
        conflicts.push("-a/--app");
    }
    if args.cmd.is_some() {
        conflicts.push("-c/--cmd");
    }
    if args.description.is_some() {
        conflicts.push("-d/--description");
    }
    if args.working_dir.is_some() {
        conflicts.push("-w/--working-dir");
    }
    if args.enabled.is_some() {
        conflicts.push("-s/--enabled");
    }
    if args.shell {
        conflicts.push("-u/--shell");
    }
    if args.session_login {
        conflicts.push("-G/--session-login");
    }
    if args.health_check.is_some() {
        conflicts.push("-K/--health-check");
    }
    if args.docker_image.is_some() {
        conflicts.push("-I/--docker-image");
    }
    if !args.docker_port.is_empty() {
        conflicts.push("--docker-port");
    }
    if !args.docker_volume.is_empty() {
        conflicts.push("--docker-volume");
    }
    if args.docker_network.is_some() {
        conflicts.push("--docker-network");
    }
    if args.pid.is_some() {
        conflicts.push("-P/--pid");
    }
    if args.begin_time.is_some() {
        conflicts.push("-b/--begin-time");
    }
    if args.end_time.is_some() {
        conflicts.push("-x/--end-time");
    }
    if args.daily_begin.is_some() {
        conflicts.push("-S/--daily-begin");
    }
    if args.daily_end.is_some() {
        conflicts.push("-E/--daily-end");
    }
    if args.interval.is_some() {
        conflicts.push("-i/--interval");
    }
    if args.cron_schedule.is_some() {
        conflicts.push("-Y/--cron-schedule");
    }
    if args.memory_limit.is_some() {
        conflicts.push("-M/--memory-limit");
    }
    if args.virtual_memory.is_some() {
        conflicts.push("-V/--virtual-memory");
    }
    if args.cpu_shares.is_some() {
        conflicts.push("-C/--cpu-shares");
    }
    if args.cpu_cores.is_some() {
        conflicts.push("--cpu-cores");
    }
    if args.stdout_backup_count.is_some() {
        conflicts.push("-N/--stdout-backup-count");
    }
    if args.permission.is_some() {
        conflicts.push("-p/--permission");
    }
    if args.metadata.is_some() {
        conflicts.push("-m/--metadata");
    }
    if args.stop_grace_period.is_some() {
        conflicts.push("-R/--stop-grace-period");
    }
    if args.exit.is_some() {
        conflicts.push("-Q/--exit");
    }
    if !args.exit_code_actions.is_empty() {
        conflicts.push("-T/--exit-code-actions");
    }
    conflicts
}

/// Parse a `--stdin` document (`std`, `<file>` or `@<file>`) into the typed
/// [`Application`] (for early field validation and the name lookup) and also
/// return the raw JSON, which `add` forwards to the daemon because the typed
/// model silently ignores unknown keys.
fn read_app_from_stdin(source: &str) -> Result<(Application, serde_json::Value)> {
    let content = if source == "std" {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    } else {
        let path = source.strip_prefix('@').unwrap_or(source);
        std::fs::read_to_string(path).context("Failed to read input file")?
    };

    let yaml: serde_json::Value = serde_yaml::from_str(&content).context("Invalid YAML input")?;
    let app: Application = serde_json::from_value(yaml.clone()).context("Invalid application definition")?;
    Ok((app, yaml))
}

/// Overlay -e/-z/--depends-on onto a --stdin/-D document; without it they were silently dropped.
fn overlay_env_args(mut doc: Value, args: &AddArgs) -> Result<Value> {
    fn overlay(doc: &mut Value, field: &str, pairs: &[String]) -> Result<()> {
        if pairs.is_empty() {
            return Ok(());
        }
        let object = doc.as_object_mut().ok_or_else(|| anyhow::anyhow!("the document is not a JSON object"))?;
        let slot = object.entry(field).or_insert_with(|| json!({}));
        let map = slot.as_object_mut().ok_or_else(|| anyhow::anyhow!("document field `{}` is not a map", field))?;
        for pair in pairs {
            let (key, value) =
                pair.split_once('=').ok_or_else(|| anyhow::anyhow!("Invalid environment variable format: {}", pair))?;
            map.insert(key.to_string(), json!(value));
        }
        Ok(())
    }
    overlay(&mut doc, "env", &args.env)?;
    overlay(&mut doc, "secret_env", &args.secret_env)?;
    if !args.depends_on.is_empty() {
        let object = doc.as_object_mut().ok_or_else(|| anyhow::anyhow!("the document is not a JSON object"))?;
        object.insert("depends_on".to_string(), json!(args.depends_on));
    }
    Ok(doc)
}

fn build_app_from_args(args: &AddArgs) -> Result<Application> {
    let name = args.app.as_deref().ok_or_else(|| anyhow::anyhow!("Application name is required"))?;
    let mut builder = Application::builder(name);

    if let Some(ref cmd) = args.cmd {
        builder = builder.command(cmd);
    }
    if let Some(ref desc) = args.description {
        builder = builder.description(desc);
    }
    if let Some(ref dir) = args.working_dir {
        builder = builder.working_dir(dir);
    }
    // Always set shell and session_login (C++ always sends false/true)
    builder = builder.shell(args.shell);
    builder = builder.login_shell(args.session_login);
    if let Some(ref hc) = args.health_check {
        builder = builder.health_check_cmd(hc);
    }
    if !args.depends_on.is_empty() {
        builder = builder.depends_on(args.depends_on.clone());
    }
    if let Some(ref img) = args.docker_image {
        builder = builder.docker_image(img);
    }
    if !args.docker_port.is_empty() {
        builder = builder.docker_ports(args.docker_port.clone());
    }
    if !args.docker_volume.is_empty() {
        builder = builder.docker_volumes(args.docker_volume.clone());
    }
    if let Some(ref network) = args.docker_network {
        builder = builder.docker_network(network);
    }
    if let Some(num) = args.stdout_backup_count {
        builder = builder.stdout_backup_count(num);
    }

    // Schedule: interval (period) or cron expression
    if let Some(ref interval) = args.interval {
        AppMeshClient::parse_duration(interval).map_err(|e| anyhow::anyhow!("{}", e))?;
        builder = builder.interval(interval);
    }
    if let Some(ref expr) = args.cron_schedule {
        builder = builder.cron_schedule(expr);
    }

    if let Some(ref period) = args.stop_grace_period {
        builder = builder.stop_grace_period(period);
    }

    // Exit behavior
    if let Some(ref exit_behavior) = args.exit {
        let action = parse_exit_action(exit_behavior)?;
        builder = builder.exit_behavior(action);
    }
    for ctrl in &args.exit_code_actions {
        let (code, action) = parse_exit_code_action(ctrl)?;
        builder = builder.exit_code_action(code, action);
    }

    // Metadata
    if let Some(ref meta) = args.metadata {
        let val = parse::parse_metadata(meta)?;
        builder = builder.metadata(val);
    }

    // Environment variables
    for env_str in &args.env {
        if let Some((k, v)) = env_str.split_once('=') {
            builder = builder.env(k, v);
        } else {
            bail!("Invalid environment variable format: {}", env_str);
        }
    }
    for env_str in &args.secret_env {
        if let Some((k, v)) = env_str.split_once('=') {
            builder = builder.secret_env(k, v);
        } else {
            bail!("Invalid environment variable format: {}", env_str);
        }
    }

    // Resource limits
    if args.memory_limit.is_some() || args.virtual_memory.is_some() || args.cpu_shares.is_some() || args.cpu_cores.is_some()
    {
        builder = builder.resource_limits(args.cpu_shares, args.memory_limit, args.virtual_memory);
        if let Some(cores) = args.cpu_cores {
            builder = builder.cpu_cores(cores);
        }
    }

    // Daily limitation (both required together)
    if args.daily_begin.is_some() && args.daily_end.is_some() {
        let start = parse_daily_time(args.daily_begin.as_deref().unwrap())?;
        let end = parse_daily_time(args.daily_end.as_deref().unwrap())?;
        builder = builder.daily_range(start, end);
    }

    let mut app = builder.build();

    // Fields that need direct assignment on the struct
    if let Some(enabled) = args.enabled {
        app.enabled = Some(enabled);
    }
    if let Some(pid) = args.pid {
        app.pid = Some(pid);
    }
    if let Some(perm) = args.permission {
        app.permission = Some(perm);
    }

    // Validity window as epoch seconds
    if let Some(ref begin) = args.begin_time {
        app.valid_from = Some(parse_iso8601_datetime(begin)?);
    }
    if let Some(ref end) = args.end_time {
        app.valid_until = Some(parse_iso8601_datetime(end)?);
    }

    Ok(app)
}

fn parse_exit_action(s: &str) -> Result<ExitAction> {
    match s.to_lowercase().as_str() {
        "restart" => Ok(ExitAction::Restart),
        "standby" => Ok(ExitAction::Standby),
        "keepalive" => Ok(ExitAction::Keepalive),
        "remove" => Ok(ExitAction::Remove),
        _ => bail!("Invalid behavior '{}' for exit event. Use: restart|standby|keepalive|remove", s),
    }
}

fn parse_exit_code_action(ctrl: &str) -> Result<(i32, ExitAction)> {
    let (code_str, action_str) = ctrl
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("Invalid exit code action format: '{}'. Use CODE:ACTION", ctrl))?;
    let code: i32 = code_str.trim().parse().context("Invalid exit code")?;
    let action = parse_exit_action(action_str.trim())?;
    Ok((code, action))
}

/// Parse an ISO 8601 datetime to epoch seconds. Accepts an explicit offset or
/// `Z` (an absolute instant), a zoneless datetime (interpreted in the system
/// local timezone, matching the C++ CLI), or a bare integer (epoch seconds).
fn parse_iso8601_datetime(s: &str) -> Result<u64> {
    let s = s.trim();
    if let Ok(epoch) = parse_datetime_to_epoch(s) {
        return Ok(epoch.max(0) as u64);
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(secs);
    }
    bail!("Cannot parse datetime '{}'. Use ISO 8601 format: '2020-10-11T09:22:05'", s)
}

/// Convert an ISO 8601 datetime string to a UTC epoch second using `jiff`.
fn parse_datetime_to_epoch(s: &str) -> Result<i64> {
    use std::str::FromStr;
    // An explicit offset (e.g. "+08:00", "+08") or trailing "Z" is an absolute instant.
    if let Ok(ts) = jiff::Timestamp::from_str(s) {
        return Ok(ts.as_second());
    }
    // Otherwise it is zoneless: interpret it in the system local timezone.
    let dt = jiff::civil::DateTime::from_str(s).map_err(|e| anyhow::anyhow!("invalid datetime '{}': {}", s, e))?;
    let zoned = dt.to_zoned(jiff::tz::TimeZone::system()).map_err(|e| anyhow::anyhow!("invalid datetime '{}': {}", s, e))?;
    Ok(zoned.timestamp().as_second())
}

/// Parse a daily time like "09:00:00+08" or "20:00:00" into seconds-of-day in
/// UTC. An explicit offset is honored; without one the time is interpreted in
/// the system local timezone (matching the C++ CLI's `parseDayTimeUtcDuration`).
fn parse_daily_time(s: &str) -> Result<u64> {
    let s = s.trim();
    // Reuse the datetime parser on a fixed reference date, then take the UTC time-of-day.
    let epoch = parse_datetime_to_epoch(&format!("2000-01-01T{}", s))
        .with_context(|| format!("Invalid daily time format: '{}'", s))?;
    Ok(epoch.rem_euclid(86400) as u64)
}

pub async fn rm(cli: &Cli, args: &RmArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    // Fail fast on unknown names before any confirmation prompt: a typo should
    // error out, not offer to remove something that is not there.
    let mut known = Vec::new();
    for name in &args.app {
        let lookup = client.get_app(name).await;
        match lookup {
            Ok(_) => known.push(name.clone()),
            Err(e) => {
                if format!("{}", e).contains("404") {
                    eprintln!("Warning: application '{}' does not exist", name);
                } else {
                    return Err(e).context(format!("Failed to look up '{}'", name));
                }
            }
        }
    }
    if known.is_empty() {
        bail!("No matching application to remove");
    }

    if !args.force {
        let names = known.join(", ");
        if !confirm::confirm(&format!("Remove application(s) '{}'?", names)) {
            return Ok(1);
        }
    }

    for name in &known {
        // delete_app maps 404 to Ok(false); surface it instead of exiting 0
        // while nothing was actually removed.
        if !client.delete_app(name).await.context(format!("Failed to remove '{}'", name))? {
            eprintln!("Warning: application '{}' does not exist", name);
        }
    }
    Ok(0)
}

pub async fn view(cli: &Cli, args: &ViewArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    if let Some(ref app_name) = args.app {
        if args.show_output || args.follow {
            return view_output(&client, app_name, args).await;
        }

        let app = client.get_app(app_name).await.context("Failed to get application")?;

        if args.pstree {
            if let Some(ref tree) = app.pstree {
                println!("{}", tree);
            }
            return Ok(0);
        }

        let json = serde_json::to_value(&app)?;
        if args.json {
            format::print_json(&json)?;
        } else {
            format::print_yaml(&json)?;
        }
        return Ok(0);
    }

    // List all apps
    if args.follow {
        return watch_apps(&client, args).await;
    }

    let apps = client.list_apps().await.context("Failed to list applications")?;

    print_app_list(&apps, args)?;
    Ok(0)
}

fn print_app_list(apps: &[Application], args: &ViewArgs) -> Result<()> {
    if args.json {
        let json = serde_json::to_value(apps)?;
        format::print_json(&json)?;
    } else {
        table::print_apps(apps, args.long);
    }
    Ok(())
}

/// Redraw interval for `ls -f` watch mode.
const WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Consecutive list failures tolerated, so one dropped request doesn't kill the watch.
const WATCH_MAX_ERRORS: u32 = 5;

/// Watch mode (`ls -f` without `-a`): redraw the list until interrupted with Ctrl-C.
async fn watch_apps(client: &Arc<appmesh::AppMeshClientWSS>, args: &ViewArgs) -> Result<i32> {
    let tty = io::stdout().is_terminal();
    let mut errors = 0u32;
    loop {
        match client.list_apps().await {
            Ok(apps) => {
                errors = 0;
                if tty {
                    // Home cursor and clear below, like top(1): avoids full-clear flicker.
                    print!("\x1b[H\x1b[J");
                }
                print_app_list(&apps, args)?;
                io::stdout().flush().ok();
            }
            Err(e) => {
                errors += 1;
                if errors >= WATCH_MAX_ERRORS {
                    return Err(anyhow::anyhow!("{}", e)).context("Lost connection while watching applications");
                }
            }
        }
        tokio::time::sleep(WATCH_INTERVAL).await;
    }
}

/// One raw stdout page from `position` (0 = head). Sent raw like `run` so pages join
/// byte-exactly, and with fail_on_error=false so a non-2xx body formats the error.
async fn fetch_output_page(client: &AppMeshClient, app_name: &str, log_index: i32, position: i64) -> Result<Vec<u8>> {
    let mut query = std::collections::HashMap::new();
    if log_index > 0 {
        query.insert("stdout_index".to_string(), log_index.to_string());
    }
    if position > 0 {
        query.insert("stdout_position".to_string(), position.to_string());
    }
    let response = client
        .raw_request(
            http::Method::GET,
            &format!("/appmesh/apps/{}/output", run::encode_path_segment(app_name)),
            None,
            None,
            Some(query),
            false,
        )
        .await
        .context("Failed to get output")?;
    if !(200..300).contains(&response.status().as_u16()) {
        let detail = String::from_utf8_lossy(response.body()).trim().to_string();
        bail!("Failed to get output: {}", if detail.is_empty() { format!("HTTP {}", response.status()) } else { detail });
    }
    Ok(response.into_body().to_vec())
}

async fn view_output(client: &Arc<appmesh::AppMeshClientWSS>, app_name: &str, args: &ViewArgs) -> Result<i32> {
    let log_index = args.log_index.unwrap_or(0);

    if !args.follow {
        // One-shot: the daemon answers one page per request, so page from the head to the
        // tail like `run` does instead of silently showing only the first page.
        let stdout = io::stdout();
        let mut writer = run::LossyUtf8Writer::new(stdout.lock());
        let first = match fetch_output_page(client.client(), app_name, log_index, 0).await {
            Ok(page) => page,
            Err(error) => {
                writer.finish().ok();
                return Err(error);
            }
        };
        writer.write_all(&first);
        let mut position = first.len() as i64;
        let mut extra = 0usize;
        while first.len() == appmesh::SYNC_RUN_OUTPUT_PAGE_BYTES {
            let page = match fetch_output_page(client.client(), app_name, log_index, position).await {
                Ok(page) => page,
                Err(error) => {
                    writer.finish().ok();
                    return Err(error);
                }
            };
            let complete = page.len() < appmesh::SYNC_RUN_OUTPUT_PAGE_BYTES;
            position += page.len() as i64;
            extra += page.len();
            writer.write_all(&page);
            if complete {
                break;
            }
        }
        writer.finish().context("Writing the application output to stdout failed")?;
        if extra > 0 {
            eprintln!(
                "Note: output exceeds the {} MiB request page; the remaining {} bytes were fetched.",
                appmesh::SYNC_RUN_OUTPUT_PAGE_BYTES / (1024 * 1024),
                extra
            );
        }
        return Ok(0);
    }

    // Follow mode: use subscribe for real-time STDOUT events via WSS
    let (done_tx, done_rx) = tokio::sync::watch::channel(false);
    let done_tx = Arc::new(std::sync::Mutex::new(Some(done_tx)));
    let done_tx_cb = Arc::clone(&done_tx);

    let on_event: appmesh::EventCallback = Arc::new(move |event: AppEvent| match event.event_type.as_str() {
        "STDOUT" => {
            let output = event.data.get("output").and_then(|v| v.as_str()).unwrap_or("");
            if !output.is_empty() {
                print!("{}", output);
                io::stdout().flush().ok();
            }
        }
        "EXIT" | "REMOVED" | appmesh::EVENT_TYPE_DISCONNECTED => {
            if let Some(tx) = done_tx_cb.lock().ok().and_then(|mut g| g.take()) {
                let _ = tx.send(true);
            }
        }
        _ => {}
    });

    let sub = client
        .subscribe(app_name, Some(&["STDOUT", "EXIT", "REMOVED"]), Some(on_event))
        .await
        .context("Failed to subscribe")?;

    // Backfill output emitted before subscribe
    let backfill = client.get_app_output(app_name, 0, log_index, 0, None, Some(0)).await;
    if let Ok(bf) = backfill {
        if !bf.output.is_empty() {
            print!("{}", bf.output);
            io::stdout().flush().ok();
        }
    }

    let mut done_rx = done_rx;
    let _ = done_rx.wait_for(|v| *v).await;

    let _ = client.unsubscribe(&sub.subscription_id).await;
    Ok(0)
}

pub async fn enable(cli: &Cli, args: &EnableArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    let names = get_app_names(&client, &args.app, args.all).await?;
    if names.is_empty() {
        eprintln!("No applications processed.");
        return Ok(0);
    }
    for name in &names {
        client.enable_app(name).await.context(format!("Failed to enable '{}'", name))?;
    }
    Ok(0)
}

pub async fn disable(cli: &Cli, args: &DisableArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    let names = get_app_names(&client, &args.app, args.all).await?;
    if names.is_empty() {
        eprintln!("No applications processed.");
        return Ok(0);
    }
    for name in &names {
        client.disable_app(name).await.context(format!("Failed to disable '{}'", name))?;
    }
    Ok(0)
}

pub async fn restart(cli: &Cli, args: &RestartArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    let names = get_app_names(&client, &args.app, args.all).await?;
    if names.is_empty() {
        eprintln!("No applications processed.");
        return Ok(0);
    }
    for name in &names {
        client.disable_app(name).await.context(format!("Failed to disable '{}'", name))?;
        client.enable_app(name).await.context(format!("Failed to enable '{}'", name))?;
    }
    Ok(0)
}

async fn get_app_names(client: &appmesh::AppMeshClientWSS, explicit: &[String], all: bool) -> Result<Vec<String>> {
    if all {
        let apps = client.list_apps().await.context("Failed to list apps")?;
        // System Apps (including the bundled authentication service) are lifecycle-managed
        // by the daemon and its service manager. The application API rejects
        // attempts to disable them, so --all means every non-system App.
        Ok(apps.iter().filter(|app| app.system != Some(true)).filter_map(|app| app.name.clone()).collect())
    } else if explicit.is_empty() {
        bail!("No application name specified. Use -a <name> or -A for all.");
    } else {
        Ok(explicit.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_document_keeps_legacy_owner_key_for_daemon() {
        // The typed `Application` drops unknown keys, so `add --stdin` must submit
        // the raw document; otherwise a legacy `owner:` is silently swallowed and
        // the daemon's explicit migration error never fires — the app would be
        // registered to the caller without the user ever seeing why that is wrong.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.yaml");
        std::fs::write(&path, "name: old\ncommand: echo hi\nowner: admin\n").unwrap();
        let (app, raw) = read_app_from_stdin(path.to_str().unwrap()).unwrap();
        assert_eq!(app.name.as_deref(), Some("old"));
        assert!(app.owner_principal_id.is_none(), "typed model must not invent an owner");
        assert_eq!(raw["owner"], "admin", "raw document is what gets forwarded");
    }

    #[test]
    fn stdin_rejects_conflicting_flags() {
        use clap::Parser;
        let args = AddArgs::try_parse_from(["add", "-D", "app.yaml", "-a", "name", "-c", "echo hi"]).unwrap();
        let conflicts = stdin_conflicts(&args);
        assert!(conflicts.contains(&"-a/--app"));
        assert!(conflicts.contains(&"-c/--cmd"));
    }

    #[test]
    fn stdin_allows_overlay_and_force_flags() {
        use clap::Parser;
        let args = AddArgs::try_parse_from([
            "add", "-D", "app.yaml", "-f", "-e", "K=V", "-z", "S=V", "--depends-on", "db",
        ])
        .unwrap();
        assert!(stdin_conflicts(&args).is_empty());
    }

    #[test]
    fn cpu_cores_flag_sets_the_wire_cpu_limit() {
        use clap::Parser;
        let args = AddArgs::try_parse_from(["add", "-a", "web", "-I", "nginx:1.27", "--cpu-cores", "0.5"]).unwrap();
        let app = build_app_from_args(&args).unwrap();
        let limits = app.resource_limits.expect("resource limit present");
        assert_eq!(limits.cpu_cores, Some(0.5));
        assert_eq!(limits.cpu_shares, None);
    }

    #[test]
    fn stdin_conflicts_report_cpu_cores() {
        use clap::Parser;
        let args = AddArgs::try_parse_from(["add", "-D", "app.yaml", "--cpu-cores", "0.5"]).unwrap();
        assert!(stdin_conflicts(&args).contains(&"--cpu-cores"));
    }

    #[test]
    fn datetime_offset_is_absolute() {
        // Explicit offsets / "Z" are absolute instants regardless of the system timezone.
        let utc = parse_iso8601_datetime("2020-10-11T09:22:05Z").unwrap();
        let plus8 = parse_iso8601_datetime("2020-10-11T09:22:05+08:00").unwrap();
        let short = parse_iso8601_datetime("2020-10-11T09:22:05+08").unwrap();
        assert_eq!(utc - plus8, 8 * 3600);
        assert_eq!(plus8, short); // "+08" and "+08:00" are equivalent
    }

    #[test]
    fn datetime_accepts_epoch_seconds() {
        assert_eq!(parse_iso8601_datetime("1602379325").unwrap(), 1602379325);
    }

    #[test]
    fn daily_time_applies_offset_to_utc() {
        // 09:00:00 at +08 == 01:00:00 UTC == 3600s, matching C++ parseDayTimeUtcDuration.
        assert_eq!(parse_daily_time("09:00:00+08").unwrap(), 3600);
        assert_eq!(parse_daily_time("09:00:00+08:00").unwrap(), 3600);
        // Wrap-around: 04:00:00 at +08 == 20:00:00 UTC the previous day.
        assert_eq!(parse_daily_time("04:00:00+08").unwrap(), 20 * 3600);
    }

    #[test]
    fn offsetless_inputs_parse_in_local_zone() {
        // Value depends on the system timezone, but parsing must succeed (civil fallback).
        assert!(parse_iso8601_datetime("2020-10-11T09:22:05").is_ok());
        let d = parse_daily_time("09:00:00").unwrap();
        assert!(d < 86400);
    }
}
