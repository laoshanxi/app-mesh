mod app;
mod client;
mod commands;
mod output;
mod util;

use anyhow::Result;
use app::{AuthCommand, Cli, Commands, GroupCommand, NamespaceCommand, WorkflowCommand};
use appmesh::AppMeshError;
use std::process;

#[tokio::main]
async fn main() {
    // A closed consumer (`appm view -o | head`) must end the process like any
    // classic Unix tool; Rust ignores SIGPIPE by default and print! would panic.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL)
    };
    // ring provider, deliberate (pure-Rust build chain): see the SDK's tls_config.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider().install_default().ok();
    env_logger::init();

    let cli = app::parse_cli_from(std::env::args_os());

    if cli.verbose {
        log::set_max_level(log::LevelFilter::Debug);
    }

    let code = match run_with_session_recovery(&cli).await {
        Ok(code) => code,
        Err(e) => {
            let msg = extract_error_message(&e);
            eprintln!("{}", msg);

            if is_error_tolerant_mode(&cli) {
                0
            } else {
                1
            }
        }
    };
    process::exit(code);
}

fn is_error_tolerant_mode(cli: &Cli) -> bool {
    match &cli.command {
        Commands::View(args) => args.follow && args.app.is_some(),
        _ => false,
    }
}

async fn run_with_session_recovery(cli: &Cli) -> Result<i32> {
    match run(cli).await {
        Err(error) if session_recovery_applies(&cli.command, &error) => {
            match client::recover_session_after_unauthorized(cli).await {
                Ok(true) => run(cli).await,
                Err(session_error) => Err(session_error),
                Ok(false) => Err(error),
            }
        }
        outcome => outcome,
    }
}

fn is_read_only_command(command: &Commands) -> bool {
    match command {
        Commands::Loginfo(_)
        | Commands::View(_)
        | Commands::Get(_)
        | Commands::Config(_)
        | Commands::Resource(_)
        | Commands::Metric(_) => true,
        Commands::Workflow(args) => matches!(
            args.command,
            WorkflowCommand::Get(_)
                | WorkflowCommand::List(_)
                | WorkflowCommand::Runs(_)
                | WorkflowCommand::Logs(_)
                | WorkflowCommand::Output(_)
                | WorkflowCommand::Detail(_)
                | WorkflowCommand::Inputs(_)
        ),
        Commands::Label(args) => !args.add && !args.delete,
        Commands::Namespace(args) => matches!(args.command, NamespaceCommand::Ls(_) | NamespaceCommand::Describe(_)),
        Commands::Auth(args) => matches!(
            args.command,
            AuthCommand::Can(_) | AuthCommand::Effective(_) | AuthCommand::Ls(_) | AuthCommand::Get(_)
        ),
        Commands::Group(args) => matches!(args.command, GroupCommand::Ls(_) | GroupCommand::Get(_)),
        Commands::Apply(args) => args.dry_run,
        _ => false,
    }
}

fn session_recovery_applies(command: &Commands, error: &anyhow::Error) -> bool {
    is_read_only_command(command) && is_unauthorized(error)
}

/// Only a typed 401 status counts: error text mentioning "401" (server messages,
/// connection errors) must not trigger a token refresh.
fn is_unauthorized(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<AppMeshError>(),
            Some(AppMeshError::RequestFailed { status, .. }) if status.as_u16() == 401
        )
    })
}

async fn run(cli: &Cli) -> Result<i32> {
    match &cli.command {
        Commands::Logon(args) => commands::auth::logon(cli, args).await,
        Commands::Logoff(args) => commands::auth::logoff(cli, args).await,
        Commands::Loginfo(args) => commands::auth::loginfo(cli, args).await,
        Commands::Add(args) => commands::apps::add(cli, args.as_ref()).await,
        Commands::Rm(args) => commands::apps::rm(cli, args).await,
        Commands::View(args) => commands::apps::view(cli, args).await,
        Commands::Enable(args) => commands::apps::enable(cli, args).await,
        Commands::Disable(args) => commands::apps::disable(cli, args).await,
        Commands::Restart(args) => commands::apps::restart(cli, args).await,
        Commands::Run(args) => commands::run::run(cli, args).await,
        Commands::Task(args) => commands::task::task(cli, args).await,
        Commands::Chat(args) => commands::chat::chat(cli, args).await,
        Commands::Exec(args) => commands::run::exec(cli, args).await,
        Commands::Shell(args) => commands::run::shell(cli, args).await,
        Commands::Get(args) => commands::file::get(cli, args).await,
        Commands::Put(args) => commands::file::put(cli, args).await,
        Commands::Rmfile(args) => commands::file::rmfile(cli, args).await,
        Commands::Label(args) => commands::system::label(cli, args).await,
        Commands::Log(args) => commands::system::log_level(cli, args).await,
        Commands::Config(_) => commands::system::config(cli).await,
        Commands::Resource(_) => commands::system::resource(cli).await,
        Commands::Metric(_) => commands::system::metric(cli).await,
        Commands::Namespace(args) => commands::namespace::namespace(cli, args).await,
        Commands::Auth(args) => commands::authz::auth(cli, args).await,
        Commands::Group(args) => commands::group::group(cli, args).await,
        Commands::Apply(args) => commands::apply::apply(cli, args).await,
        Commands::Workflow(args) => commands::workflow::workflow(cli, args).await,
    }
}

fn extract_error_message(err: &anyhow::Error) -> String {
    let mut parts = Vec::new();
    for cause in err.chain() {
        let msg = cause.to_string();
        parts.push(extract_json_message(&msg));
    }
    parts.dedup();
    parts.join(": ")
}

/// Extract "message" field from JSON embedded anywhere in the string.
fn extract_json_message(s: &str) -> String {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(s) {
        if let Some(m) = json.get("message").and_then(|v| v.as_str()) {
            return m.to_string();
        }
    }
    if let Some(start) = s.find('{') {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&s[start..]) {
            if let Some(m) = json.get("message").and_then(|v| v.as_str()) {
                let prefix = s[..start].trim().trim_end_matches(':').trim();
                if prefix.is_empty() {
                    return m.to_string();
                }
                return format!("{}: {}", prefix, m);
            }
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Cli {
        app::parse_cli_from(std::iter::once("appm").chain(args.iter().copied()))
    }

    #[test]
    fn force_never_suppresses_error_exit_code() {
        for args in [
            vec!["add", "-a", "x", "-c", "y", "--force"],
            vec!["reg", "-a", "x", "-c", "y", "-f"],
            vec!["rm", "-a", "x", "--force"],
            vec!["remove", "-a", "x", "-f"],
            vec!["unreg", "-a", "x", "-f"],
        ] {
            assert!(!is_error_tolerant_mode(&cli(&args)), "{:?} must propagate errors", args);
        }
    }

    #[test]
    fn only_output_follow_tolerates_errors() {
        assert!(is_error_tolerant_mode(&cli(&["view", "-a", "x", "-f"])));
        assert!(!is_error_tolerant_mode(&cli(&["ls", "-f"])));
        assert!(!is_error_tolerant_mode(&cli(&["view", "-a", "x"])));
        assert!(!is_error_tolerant_mode(&cli(&["config"])));
    }

    fn unauthorized_status(status: u16) -> AppMeshError {
        AppMeshError::RequestFailed {
            status: http::StatusCode::from_u16(status).expect("valid status"),
            message: "WebSocket connect failed".into(),
        }
    }

    #[test]
    fn only_a_typed_401_status_triggers_recovery() {
        let chained = anyhow::Error::new(unauthorized_status(401)).context("Failed to list applications");
        assert!(is_unauthorized(&chained));

        assert!(!is_unauthorized(&anyhow::Error::new(unauthorized_status(403))));
        assert!(!is_unauthorized(&anyhow::Error::new(AppMeshError::ConnectionError(
            "WebSocket connect failed: 401 Unauthorized".into()
        ))));
        assert!(!is_unauthorized(&anyhow::anyhow!("Engine rejected the access token: 401 Unauthorized")));
    }

    #[test]
    fn read_only_commands_may_recover() {
        let err = anyhow::Error::new(unauthorized_status(401));
        for args in [
            vec!["view"],
            vec!["view", "-a", "x", "-f"],
            vec!["view", "-f"],
            vec!["loginfo"],
            vec!["resource"],
            vec!["metric"],
            vec!["config"],
            vec!["get", "-r", "/remote", "-l", "local"],
            vec!["label", "--view"],
            vec!["workflow", "list"],
            vec!["workflow", "get", "wf"],
            vec!["workflow", "runs", "wf"],
            vec!["workflow", "logs", "-w", "wf", "RUN"],
            vec!["workflow", "output", "-w", "wf", "RUN", "-j", "job", "-s", "step"],
            vec!["workflow", "detail", "-w", "wf", "RUN"],
            vec!["workflow", "inputs", "wf"],
        ] {
            assert!(session_recovery_applies(&cli(&args).command, &err), "{:?} may recover", args);
        }
    }

    #[test]
    fn state_changing_commands_never_replay() {
        let err = anyhow::Error::new(unauthorized_status(401));
        for args in [
            vec!["logon"],
            vec!["logoff"],
            vec!["shell"],
            vec!["exec", "true"],
            vec!["run", "-a", "x", "-c", "true"],
            vec!["task", "app", "payload"],
            vec!["chat", "-a", "worker", "hello"],
            vec!["add", "-a", "x", "-c", "y"],
            vec!["rm", "-a", "x"],
            vec!["enable", "-a", "x"],
            vec!["disable", "-a", "x"],
            vec!["restart", "-a", "x"],
            vec!["put", "-r", "/remote", "-l", "local"],
            vec!["rmfile", "-r", "/remote"],
            vec!["log", "-L", "INFO"],
            vec!["label", "-a", "-l", "k=v"],
            vec!["label", "-d", "-l", "k"],
            vec!["workflow", "add", "-f", "wf.yaml"],
            vec!["workflow", "rm", "wf"],
            vec!["workflow", "run", "wf"],
            vec!["workflow", "cancel", "-w", "wf", "RUN"],
            vec!["workflow", "rerun", "-w", "wf", "RUN"],
        ] {
            assert!(!session_recovery_applies(&cli(&args).command, &err), "{:?} must not replay", args);
        }
    }

    #[test]
    fn add_short_n_keeps_legacy_dependency_semantics() {
        let legacy = cli(&["add", "-a", "orders", "-c", "run", "-n", "db"]);
        assert_eq!(legacy.namespace, None);
        let Commands::Add(args) = &legacy.command else {
            panic!("expected add command");
        };
        assert_eq!(args.depends_on, vec!["db"]);

        let global = cli(&["-n", "team-a", "add", "-a", "orders", "-c", "run", "-n", "db"]);
        assert_eq!(global.namespace.as_deref(), Some("team-a"));
        let Commands::Add(args) = &global.command else {
            panic!("expected add command");
        };
        assert_eq!(args.depends_on, vec!["db"]);

        let explicit = cli(&["add", "--namespace", "team-a", "-a", "orders", "-c", "run", "-n", "db", "-n", "cache"]);
        assert_eq!(explicit.namespace.as_deref(), Some("team-a"));
        let Commands::Add(args) = &explicit.command else {
            panic!("expected add command");
        };
        assert_eq!(args.depends_on, vec!["db", "cache"]);
    }

    #[test]
    fn add_normalization_skips_global_values_and_preserves_other_commands() {
        let add_valued_namespace = cli(&["-n", "add", "reg", "-a", "orders", "-c", "run", "-n", "db"]);
        assert_eq!(add_valued_namespace.namespace.as_deref(), Some("add"));
        let Commands::Add(args) = &add_valued_namespace.command else {
            panic!("expected reg alias");
        };
        assert_eq!(args.depends_on, vec!["db"]);

        let auth = cli(&["auth", "-n", "team-a", "ls", "roles"]);
        assert_eq!(auth.namespace.as_deref(), Some("team-a"));
        let Commands::Auth(args) = &auth.command else {
            panic!("expected auth command");
        };
        assert!(matches!(args.command, AuthCommand::Ls(_)));

        let tls = cli(&["--client-cert", "add", "--client-key", "reg", "view"]);
        assert_eq!(tls.client_cert.as_deref(), Some(std::path::Path::new("add")));
        assert_eq!(tls.client_key.as_deref(), Some(std::path::Path::new("reg")));
        assert!(matches!(tls.command, Commands::View(_)));
    }

    #[test]
    fn error_text_mentioning_401_never_recovers() {
        let text = anyhow::anyhow!("Engine rejected the access token: 401 Unauthorized");
        assert!(!session_recovery_applies(&cli(&["view"]).command, &text));
        assert!(!session_recovery_applies(&cli(&["loginfo"]).command, &text));
    }
}
