use anyhow::{bail, Context, Result};
use appmesh::{AppMeshClient, AppMeshClientWSS, AppMeshError, AppRun, Application, ExitAction};
use std::io::Write;
use std::sync::Arc;
use uuid::Uuid;

use crate::app::{Cli, ExecArgs, RunArgs, ShellArgs};
use crate::client::build_client_with_auth;
use crate::util::{config, parse, signal};

/// Join trailing arguments into the shell string the daemon runs. A lone argument is
/// already a shell string (`appm exec "ls | wc -l"`) so it passes through; separate argv
/// entries are re-quoted, else `exec -- sh -c 'exit 7'` flattens to `sh -c exit 7`.
fn join_command(parts: &[String]) -> String {
    if parts.len() <= 1 {
        return parts.first().cloned().unwrap_or_default();
    }
    parts.iter().map(|p| shell_quote(p)).collect::<Vec<_>>().join(" ")
}

/// Single-quote for POSIX shells; arguments of only safe characters are left bare.
fn shell_quote(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '=' | '@' | ','));
    if safe {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', r"'\''"))
}

pub async fn run(cli: &Cli, args: &RunArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    if args.app.is_none() && args.cmd.is_none() {
        bail!("The 'run' command requires either '--app' or '--cmd' (also with '--docker-image').");
    }

    // Build Application — only set name if user specified -a (C++ behavior)
    let mut app = Application {
        behavior: Some(appmesh::Behavior { default_action: Some(ExitAction::Remove), exit_code_actions: None }),
        ..Default::default()
    };

    if let Some(ref name) = args.app {
        app.name = Some(name.clone());
    }
    if let Some(ref cmd) = args.cmd {
        app.command = Some(cmd.clone());
    }
    if let Some(ref desc) = args.description {
        app.description = Some(desc.clone());
    }
    if let Some(ref dir) = args.working_dir {
        app.working_dir = Some(dir.clone());
    }
    if let Some(ref image) = args.docker_image {
        app.docker_image = Some(image.clone());
    }
    if !args.docker_port.is_empty() {
        app.docker_ports = Some(args.docker_port.clone());
    }
    if !args.docker_volume.is_empty() {
        app.docker_volumes = Some(args.docker_volume.clone());
    }
    if let Some(ref network) = args.docker_network {
        app.docker_network = Some(network.clone());
    }
    app.shell = Some(args.shell);
    app.login_shell = Some(args.session_login);

    if let Some(ref meta) = args.metadata {
        app.metadata = Some(parse::parse_metadata(meta)?);
    }

    if !args.env.is_empty() {
        let mut envs = std::collections::HashMap::new();
        for env_str in &args.env {
            if let Some((k, v)) = env_str.split_once('=') {
                envs.insert(k.to_string(), v.to_string());
            } else {
                bail!("Invalid environment variable format: {}", env_str);
            }
        }
        app.env = Some(envs);
    }

    let timeout = AppMeshClient::parse_duration(&args.timeout).map_err(|e| anyhow::anyhow!("{}", e))?;
    let lifecycle = match args.lifetime.as_deref() {
        Some(value) => Some(AppMeshClient::parse_duration(value).map_err(|e| anyhow::anyhow!("{}", e))?),
        None => None,
    };

    if let Some(ref name) = args.app {
        // `run` copies an existing app; a keepalive task app silently does nothing,
        // and a restart app's run copy restarts forever — only its timeout ends it.
        if let Ok(existing) = client.get_app(name).await {
            if args.docker_image.is_some()
                || !args.docker_port.is_empty()
                || !args.docker_volume.is_empty()
                || args.docker_network.is_some()
            {
                bail!(
                    "'{}' already exists; Docker options apply only to a new on-demand run. Pass a new --app name or omit --app.",
                    name
                );
            }
            let exit = existing.behavior.as_ref().and_then(|behavior| behavior.default_action.as_ref());
            if exit.is_some_and(|exit| *exit == ExitAction::Keepalive) {
                bail!(
                    "'{}' is a keepalive task application; nothing was run. Send it a task instead: appm task {} '<payload>'",
                    name,
                    name
                );
            }
            if exit.is_some_and(|exit| *exit == ExitAction::Restart) {
                bail!(
                    "'{}' restarts whenever it exits, so an on-demand run of it never completes — only its timeout ends it. \
                     Enable the application, or send it a task if it serves one: appm task {} '<payload>'",
                    name,
                    name
                );
            }
        }
    }

    if timeout < 0 {
        // "<0: wait until exit" — the daemon treats timeout 0 as no forced termination;
        // abs() would instead kill the run after |timeout| seconds. Output is held back
        // and written once the run exits.
        let output = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let sink = Arc::clone(&output);
        let handler: appmesh::OutputHandler = Some(Arc::new(move |data: &str, _position: i64| {
            if let Ok(mut buffer) = sink.lock() {
                buffer.extend_from_slice(data.as_bytes());
            }
        }));
        let (_app_run, exit_code) =
            wait_for_run(&client, &app, 0, lifecycle, 0, handler, true).await.context("Run failed")?;
        let stdout = std::io::stdout();
        let mut writer = LossyUtf8Writer::new(stdout.lock());
        writer.write_all(&output.lock().map(|buffer| buffer.clone()).unwrap_or_default());
        writer.finish().context("Writing the run output to stdout failed")?;
        signal::clear_cleanup();
        return Ok(parse::normalize_exit_code(exit_code));
    }

    // Async mode: run + subscribe + wait
    let declared = lifecycle.filter(|seconds| *seconds > 0);
    let runtime_bound = declared.map(|seconds| timeout.min(seconds)).unwrap_or(timeout);
    let (app_run, exit_code) =
        wait_for_run(&client, &app, runtime_bound, lifecycle, timeout, appmesh::print_output_handler(), true)
            .await
            .context("Run failed")?;

    // Best-effort delete if run_and_wait didn't already clean up; terminal failures
    // (transport disconnect) surface as typed errors and propagate above.
    if let (None, Some(app_run)) = (&exit_code, app_run) {
        let _ = client.delete_app(&app_run.app_name).await;
    }

    signal::clear_cleanup();
    Ok(parse::normalize_exit_code(exit_code))
}

/// Percent-encode a URL path segment (`%20` for a space, `%2B` for a plus).
pub(crate) fn encode_path_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')) {
        return value.to_string();
    }
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => encoded.push(byte as char),
            _ => {
                encoded.push('%');
                encoded.push(HEX[(byte >> 4) as usize] as char);
                encoded.push(HEX[(byte & 0x0F) as usize] as char);
            }
        }
    }
    encoded
}

/// Writes UTF-8 text to a sink as it arrives, replacing invalid bytes with U+FFFD exactly
/// as `String::from_utf8_lossy` would over the whole output. An incomplete multi-byte
/// character split across pages is held back until its remainder arrives. A failed write
/// is kept back and reported once by `finish`, so page loop and sink error stay apart.
pub(crate) struct LossyUtf8Writer<W: Write> {
    out: W,
    pending: Vec<u8>,
    error: Option<std::io::Error>,
}

impl<W: Write> LossyUtf8Writer<W> {
    pub(crate) fn new(out: W) -> Self {
        Self { out, pending: Vec::new(), error: None }
    }

    pub(crate) fn write_all(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        let mut buffer = std::mem::take(&mut self.pending);
        loop {
            match std::str::from_utf8(&buffer).map_err(|error| (error.valid_up_to(), error.error_len())) {
                Ok(_) => {
                    self.emit(&buffer);
                    return;
                }
                Err((valid, error_len)) => {
                    self.emit(&buffer[..valid]);
                    match error_len {
                        // A malformed sequence: one replacement character, then read on.
                        Some(len) => {
                            self.emit("\u{FFFD}".as_bytes());
                            buffer.drain(..valid + len);
                        }
                        // Cut off mid-character: hold it back for the next page.
                        None => {
                            buffer.drain(..valid);
                            self.pending = buffer;
                            return;
                        }
                    };
                }
            }
        }
    }

    /// Report the first failed write. A character still cut off at the very end of the
    /// output becomes one replacement character, as in `String::from_utf8_lossy`.
    pub(crate) fn finish(&mut self) -> std::io::Result<()> {
        if !self.pending.is_empty() {
            self.pending.clear();
            self.emit("\u{FFFD}".as_bytes());
        }
        match self.error.take() {
            Some(error) => Err(error),
            None => self.out.flush(),
        }
    }

    fn emit(&mut self, bytes: &[u8]) {
        if self.error.is_none() && !bytes.is_empty() {
            self.error = self.out.write_all(bytes).err();
        }
    }
}

pub async fn exec(cli: &Cli, args: &ExecArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    let command = join_command(&args.command);
    if command.is_empty() {
        bail!("The 'exec' command requires a command to execute.");
    }

    let app_name = derive_exec_app_name().await;

    // Clean up any existing session
    let _ = client.delete_app(&app_name).await;

    let timeout = AppMeshClient::parse_duration(&args.timeout).map_err(|e| anyhow::anyhow!("{}", e))?;
    let lifecycle = match args.lifetime.as_deref() {
        Some(value) => Some(AppMeshClient::parse_duration(value).map_err(|e| anyhow::anyhow!("{}", e))?),
        None => None,
    };

    signal::register_cleanup(client.clone(), app_name.clone());

    loop {
        let app = build_exec_app(&app_name, &command, args.session_login, &args.env, cli.forward_to.is_some());

        let declared = lifecycle.filter(|seconds| *seconds > 0);
        let runtime_bound = declared.map(|seconds| timeout.min(seconds)).unwrap_or(timeout);
        let (_app_run, exit_code) =
            wait_for_run(&client, &app, runtime_bound, lifecycle, timeout, appmesh::print_output_handler(), true)
                .await
                .context("Exec failed")?;

        let return_code = parse::normalize_exit_code(exit_code);
        if !args.retry || return_code == 0 {
            signal::clear_cleanup();
            return Ok(return_code);
        }

        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    }
}

pub async fn shell(cli: &Cli, args: &ShellArgs) -> Result<i32> {
    let client = build_client_with_auth(cli).await?;

    let app_name = derive_exec_app_name().await;

    let _ = client.delete_app(&app_name).await;

    let timeout = AppMeshClient::parse_duration(&args.timeout).map_err(|e| anyhow::anyhow!("{}", e))?;
    let lifecycle = match args.lifetime.as_deref() {
        Some(value) => Some(AppMeshClient::parse_duration(value).map_err(|e| anyhow::anyhow!("{}", e))?),
        None => None,
    };

    // The daemon resolves the immutable principal and its execution mapping.
    let url = crate::client::get_current_url(cli);
    println!("Connected to <{}>", url);

    let history_path = config::shell_history_path();
    let mut rl = rustyline::DefaultEditor::new().context("Failed to initialize readline")?;
    let _ = rl.load_history(&history_path);

    let mut return_code = 0i32;

    // Execute initial command if provided
    if !args.command.is_empty() {
        let initial_cmd = join_command(&args.command);
        return_code = match execute_shell_command(
            &client,
            &app_name,
            &initial_cmd,
            args,
            timeout,
            lifecycle,
            cli.forward_to.is_some(),
        )
        .await
        {
            Ok(code) => code,
            // The session stays interactive: report the failure like exec does and
            // drop back to the prompt instead of silently swallowing the error.
            Err(error) => {
                eprintln!("{}", crate::extract_error_message(&error));
                1
            }
        };
    }

    loop {
        match rl.readline("appmesh> ") {
            Ok(line) => {
                let cmd = line.trim();
                if cmd.is_empty() {
                    continue;
                }
                let _ = rl.add_history_entry(cmd);

                match cmd {
                    "exit" | "q" => break,
                    "clear" | "cls" => {
                        print!("\x1B[2J\x1B[1;1H");
                        std::io::Write::flush(&mut std::io::stdout()).ok();
                        continue;
                    }
                    _ => {}
                }

                return_code =
                    match execute_shell_command(&client, &app_name, cmd, args, timeout, lifecycle, cli.forward_to.is_some())
                        .await
                    {
                        Ok(code) => code,
                        Err(error) => {
                            eprintln!("{}", crate::extract_error_message(&error));
                            1
                        }
                    };
            }
            Err(rustyline::error::ReadlineError::Interrupted) => continue,
            Err(rustyline::error::ReadlineError::Eof) => {
                eprintln!("End of input (Ctrl+D pressed)");
                break;
            }
            Err(e) => {
                eprintln!("Error: {}", e);
                break;
            }
        }
    }

    let _ = rl.save_history(&history_path);
    let _ = client.delete_app(&app_name).await;
    Ok(return_code)
}

/// Start the run, then wait for its exit. Ctrl+C deletes only the transient run
/// instance the daemon created, never the application it was copied from.
async fn wait_for_run(
    client: &Arc<AppMeshClientWSS>,
    app: &Application,
    runtime_bound: i32,
    lifecycle: Option<i32>,
    timeout: i32,
    stdout_handler: appmesh::OutputHandler,
    cleanup_on_interrupt: bool,
) -> Result<(Option<AppRun>, Option<i32>), AppMeshError> {
    // An unset lifecycle is sent as 0, which the SDK keeps out of the run request so
    // the daemon removes the run after its default exit grace.
    let app_run = client.run_app_nowait(app, runtime_bound, lifecycle.unwrap_or(0)).await?;
    if cleanup_on_interrupt {
        signal::register_cleanup(Arc::clone(client), app_run.app_name.clone());
    }
    let result = client.wait_for_run(&app_run, stdout_handler, timeout).await;
    // A run app removed before its exit is seen (its lifecycle end, or a delete by
    // another client) is reported as a timeout, as the synchronous run is.
    match result {
        Err(AppMeshError::AppRemoved) => Ok((None, Some(124))),
        result => result.map(|exit_code| (Some(app_run), exit_code)),
    }
}

async fn execute_shell_command(
    client: &Arc<appmesh::AppMeshClientWSS>,
    app_name: &str,
    command: &str,
    args: &ShellArgs,
    timeout: i32,
    lifecycle: Option<i32>,
    forwarded: bool,
) -> Result<i32> {
    let app = build_exec_app(app_name, command, args.session_login, &args.env, forwarded);

    // On Ctrl+C, delete the app so the in-flight run observes REMOVED and returns
    // cleanly (unsubscribing itself); the shell then drops back to the prompt instead
    // of exiting the whole session. A background watcher does the delete so run_and_wait
    // is never cancelled mid-flight (which would leak its subscription). The delete is
    // bounded so a stuck connection can't wedge the prompt.
    let watcher = {
        let client = Arc::clone(client);
        let app_name = app_name.to_string();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), client.delete_app(&app_name)).await;
            }
        })
    };

    let declared = lifecycle.filter(|seconds| *seconds > 0);
    let runtime_bound = declared.map(|seconds| timeout.min(seconds)).unwrap_or(timeout);
    let result =
        wait_for_run(client, &app, runtime_bound, lifecycle, timeout, appmesh::print_output_handler(), false).await;
    watcher.abort();

    let (_app_run, exit_code) = result.context("Shell command failed")?;
    Ok(parse::normalize_exit_code(exit_code))
}

fn build_exec_app(app_name: &str, command: &str, session_login: bool, extra_env: &[String], forwarded: bool) -> Application {
    let mut builder = Application::builder(app_name)
        .command(command)
        .shell(true)
        .description("App Mesh exec environment")
        .exit_behavior(ExitAction::Remove);

    if session_login {
        builder = builder.login_shell(true);
    }

    // Forward current working directory. A forwarded exec runs on another host
    // where the local cwd does not exist, so keep the server default instead.
    if !forwarded {
        if let Ok(cwd) = std::env::current_dir() {
            builder = builder.working_dir(&cwd.to_string_lossy());
        }
    }

    // Ambient process variables are never copied to the remote application. Name-
    // based secret deny-lists miss standard credentials such as AWS_SECRET_ACCESS_KEY;
    // every forwarded value must therefore be an explicit --env decision.
    for env_str in extra_env {
        if let Some((k, v)) = env_str.split_once('=') {
            builder = builder.env(k, v);
        }
    }

    builder.build()
}

async fn derive_exec_app_name() -> String {
    let os_user: String = get_os_username()
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
        .take(32)
        .collect();
    let os_user = if os_user.is_empty() { "user" } else { &os_user };
    format!("shell_{}_{}", os_user, Uuid::new_v4().simple())
}

fn get_os_username() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "user".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_in_chunks(chunks: &[&[u8]]) -> String {
        let mut writer = LossyUtf8Writer::new(Vec::new());
        for chunk in chunks {
            writer.write_all(chunk);
        }
        writer.finish().expect("writing to a Vec cannot fail");
        String::from_utf8(writer.out).unwrap()
    }

    #[test]
    fn output_is_decoded_like_from_utf8_lossy() {
        for body in [
            b"".to_vec(),
            b"hello\n".to_vec(),
            "caf\u{e9} \u{4e16}\u{754c}".as_bytes().to_vec(),
            vec![0xFF, b'a', 0xC3],
            "s".repeat(4096).into_bytes(),
        ] {
            assert_eq!(decode_in_chunks(&[&body]), String::from_utf8_lossy(&body));
        }
    }

    #[test]
    fn character_split_across_chunks_stays_whole() {
        // The first chunk ends inside a 3-byte character, the second completes it and
        // ends inside a 4-byte one, the third completes that.
        let first = [&[b'p', b'r', b'e', 0xE4][..]];
        let second = [&[0xB8, 0x96, b'\n', 0xF0, 0x9F][..]];
        let third = [&[0x98, 0x80][..]];
        assert_eq!(decode_in_chunks(&[&first[0], &second[0], &third[0]]), "pre\u{4e16}\n\u{1f600}");
    }

    #[test]
    fn decode_matches_from_utf8_lossy_at_every_chunk_split() {
        let text: Vec<u8> =
            "ab\u{4e16}cd\u{1f600}e\u{e9}".as_bytes().iter().chain(&[0xFF, b'z', 0xC3, 0x28]).copied().collect();
        let expected = String::from_utf8_lossy(&text).into_owned();
        for split in 0..=text.len() {
            assert_eq!(decode_in_chunks(&[&text[..split], &text[split..]]), expected, "split at {split}");
        }
    }

    #[test]
    fn path_segment_is_percent_encoded_like_the_sdk() {
        assert_eq!(encode_path_segment("run-1.2_3~"), "run-1.2_3~");
        assert_eq!(encode_path_segment("a b+c/d\u{e9}"), "a%20b%2Bc%2Fd%C3%A9");
    }
}
