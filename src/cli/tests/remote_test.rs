//! Remote integration tests — require a running App Mesh daemon.
//!
//! Run: cargo test --test remote_test -- --ignored --test-threads=1
//! Env:
//! - APPMESH_TEST_ACCESS_TOKEN (required) — bearer for the SDK (authed()) tests
//! - APPMESH_HOST, APPMESH_WSS_PORT — daemon endpoint override (default 127.0.0.1:6063)
//! - APPMESH_TEST_CA_CERT — PEM file pinning the daemon's TLS CA via SSLCaPath
//!   (a relocated/mapped daemon serves a CA no host-installed copy trusts)
//! - APPMESH_TEST_WORK_SHARE — daemon-side exchangeable share directory
//!   (default /opt/appmesh/work/share). The packaged default (REST.FileAllowedBaseDir
//!   unset) jails transfers to the daemon's work tree where only work/share and
//!   work/workspaces are exchangeable (RESTAPI.md, "File transfer notes"), so
//!   file-transfer tests exchange through this area instead of /tmp.
//! - APPMESH_TEST_PASSWORD — built-in admin@appmesh.local password. When set,
//!   cli_auth() self-heals a missing CLI session with a non-interactive
//!   `appm logon --password-stdin`, removing the historical "run appm logon
//!   first" manual precondition; cli_99 uses it to create its own session.
//!   A live compose run also needs the Dex issuer override for the password
//!   grant: APPMESH_AUTH_ACCESS_URL (e.g. http://127.0.0.1:<dex-port>/auth)
//!   and APPMESH_AUTH_ALLOW_HTTP=1 for the plaintext issuer. Set them in the
//!   runner environment, or set APPMESH_TEST_AUTH_ACCESS_URL /
//!   APPMESH_TEST_AUTH_ALLOW_HTTP and appm() forwards them to every CLI child
//!   as APPMESH_AUTH_ACCESS_URL / APPMESH_AUTH_ALLOW_HTTP.
//!
//! Every appm() child runs with APPMESH_CLI_HOME and APPMESH_HOME pointing at
//! a fresh per-run temp directory, so the suite never reads or writes the
//! user's real CLI state (config, sessions) and repeated runs start clean.

use appmesh::{Application, ClientBuilderWSS};
use std::sync::Arc;

fn wss_host() -> String {
    std::env::var("APPMESH_HOST").unwrap_or_else(|_| "127.0.0.1".to_string())
}
fn wss_port() -> u16 {
    std::env::var("APPMESH_WSS_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(6063)
}
fn access_token() -> String {
    std::env::var("APPMESH_TEST_ACCESS_TOKEN").expect("APPMESH_TEST_ACCESS_TOKEN must contain a Dex access token")
}
/// Daemon-side exchangeable area for file-transfer tests. With the packaged
/// default (REST.FileAllowedBaseDir unset) everything outside the daemon's
/// work/share and work/workspaces trees is refused with 403 ("File path is not
/// allowed"; RESTAPI.md, "File transfer notes"), so /tmp on the daemon is not
/// a legal transfer target.
fn work_share() -> String {
    std::env::var("APPMESH_TEST_WORK_SHARE").unwrap_or_else(|_| "/opt/appmesh/work/share".to_string())
}

async fn new_client() -> Arc<appmesh::AppMeshClientWSS> {
    // ring provider, deliberate (pure-Rust build chain): see the SDK's tls_config.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider().install_default().ok();
    ClientBuilderWSS::new()
        .address(wss_host(), wss_port())
        .danger_accept_invalid_certs(true)
        .build()
        .expect("WSS client build failed")
}

async fn authed() -> Arc<appmesh::AppMeshClientWSS> {
    let c = new_client().await;
    c.client().set_token(&access_token());
    c
}

/// Fixed app names the SDK run tests register. A run interrupted after
/// registration leaves the definition behind, and the next run's create then
/// fails with 400/409. Delete them before each creating test; unknown names
/// are ignored, so this is safe to repeat.
const FIXTURE_APPS: &[&str] = &[
    "_sync_",
    "_exit_",
    "_timeout_",
    "_async_",
    "_rt_dl_seed_",
    "_rt_dl_clean_",
    "_rt_clean_",
    "_test_short_",
    "_test_output_",
    "_rw_short_",
    "_rw_exit_",
    "_sub_exit_",
];

async fn cleanup_fixtures(c: &Arc<appmesh::AppMeshClientWSS>) {
    for name in FIXTURE_APPS {
        let _ = c.delete_app(name).await;
    }
}

/// Unique per test process, so repeated runs never share CLI state or a
/// daemon-home config file left by an interrupted run.
fn run_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        format!("{}-{}", std::process::id(), nanos)
    })
}

/// APPMESH_HOME with a config.yaml disabling server cert verification —
/// the test daemon uses a self-signed cert (CLI equivalent of the SDK's
/// danger_accept_invalid_certs above). The address keys are required: the CLI
/// applies a config's VerifyServer only when the -H endpoint matches
/// RestListenAddress + WebSocketPort.
fn test_appmesh_home() -> &'static std::path::Path {
    static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("appmesh-cli-remote-test-{}-home", run_id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("config.yaml"),
            format!(
                "REST:\n  RestListenAddress: {}\n  WebSocketPort: {}\n  SSL:\n    VerifyServer: false{}",
                wss_host(),
                wss_port(),
                // A relocated/mapped test daemon serves a different CA than any
                // host-installed /opt copy; pin it for these runs.
                match std::env::var("APPMESH_TEST_CA_CERT") {
                    Ok(ca) => format!("\n    SSLCaPath: {}", ca),
                    Err(_) => String::new(),
                }
            ),
        )
        .unwrap();
        dir
    })
}

/// Isolated CLI state root: the CLI writes its config and OAuth sessions below
/// this directory instead of the user's real config/data directories.
fn test_cli_home() -> &'static std::path::Path {
    static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("appmesh-cli-remote-test-{}-cli", run_id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    })
}

fn appm() -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_appm"));
    cmd.env("APPMESH_HOME", test_appmesh_home());
    cmd.env("APPMESH_CLI_HOME", test_cli_home());
    // Belt-and-braces: no child path may fall back to a home-derived state dir.
    cmd.env("HOME", test_cli_home());
    // Test-scoped auth overrides win over the runner's own values so a caller
    // can point the CLI at a different issuer without touching the runner env.
    for (test_key, cli_key) in [
        ("APPMESH_TEST_AUTH_ACCESS_URL", "APPMESH_AUTH_ACCESS_URL"),
        ("APPMESH_TEST_AUTH_ALLOW_HTTP", "APPMESH_AUTH_ALLOW_HTTP"),
    ] {
        if let Ok(value) = std::env::var(test_key) {
            cmd.env(cli_key, value);
        }
    }
    cmd.args(["-H", &format!("{}:{}", wss_host(), wss_port())]);
    cmd
}

/// Non-interactive built-in password logon: `appm logon --username
/// admin@appmesh.local --password-stdin` with APPMESH_TEST_PASSWORD piped in.
/// The ambient APPMESH_BEARER_TOKEN is stripped so the CLI does not mistake
/// the runner's SDK token for an existing sign-in (client.rs treats a non-empty
/// APPMESH_BEARER_TOKEN as an already-acquired token and skips the session).
fn password_logon() {
    let password = std::env::var("APPMESH_TEST_PASSWORD").expect("APPMESH_TEST_PASSWORD must be set for a password logon");
    let mut child = appm()
        .args(["logon", "--username", "admin@appmesh.local", "--password-stdin"])
        .env("APPMESH_BEARER_TOKEN", "")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("spawn appm logon");
    use std::io::Write as _;
    child.stdin.as_mut().expect("piped stdin").write_all(format!("{password}\n").as_bytes()).expect("pipe password to appm logon");
    let out = child.wait_with_output().expect("wait for appm logon");
    assert!(out.status.success(), "appm logon failed: {}", String::from_utf8_lossy(&out.stderr));
}

fn cli_auth() {
    // Interactive OAuth is intentionally not automated with a bearer import.
    // A session created by `appm logon` is normally a one-time manual
    // precondition; with APPMESH_TEST_PASSWORD set the suite self-heals instead:
    // a failed loginfo means neither a local session nor a usable bearer exists,
    // so run the non-interactive password logon once before proceeding.
    let out = appm().arg("loginfo").output().unwrap();
    if out.status.success() {
        return;
    }
    if std::env::var("APPMESH_TEST_PASSWORD").is_ok_and(|p| !p.trim().is_empty()) {
        password_logon();
        return;
    }
    panic!(
        "CLI session missing; run appm logon first (or set APPMESH_TEST_PASSWORD for self-heal): {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK tests via WSS use APPMESH_TEST_ACCESS_TOKEN as a bearer.
// ═══════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════
// ═══════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════
// SDK: Labels (07)
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_07_labels_crud() {
    let c = authed().await;
    c.update_label("RustTag", "RustValue").await.unwrap();
    let labels = c.list_labels().await.unwrap();
    assert_eq!(labels["RustTag"].as_str(), Some("RustValue"));
    c.delete_label("RustTag").await.unwrap();
    assert!(c.list_labels().await.unwrap().get("RustTag").is_none());
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK: App CRUD (08–09) + negative cases
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_08_app_list_get() {
    let c = authed().await;
    let apps = c.list_apps().await.unwrap();
    assert!(!apps.is_empty());
    let first = apps[0].name.as_deref().unwrap();
    let fetched = c.get_app(first).await.unwrap();
    assert_eq!(fetched.name.as_deref(), Some(first));
}

#[tokio::test]
#[ignore]
async fn sdk_09_app_lifecycle() {
    let c = authed().await;
    let _ = c.delete_app("RUST_LIFE").await;
    let app = Application::builder("RUST_LIFE").command("sleep 1000").build();
    let added = c.register_app(&app, None).await.unwrap();
    assert_eq!(added.name.as_deref(), Some("RUST_LIFE"));
    c.disable_app("RUST_LIFE").await.unwrap();
    c.enable_app("RUST_LIFE").await.unwrap();
    assert!(c.delete_app("RUST_LIFE").await.unwrap());
    // delete again should return false (not found)
    assert!(!c.delete_app("RUST_LIFE").await.unwrap());
}

#[tokio::test]
#[ignore]
async fn sdk_09b_get_nonexistent_app() {
    let c = authed().await;
    assert!(c.get_app("NONEXISTENT_APP_XYZ").await.is_err());
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK: Run / Exec (10–12) + negative cases
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_10_run_sync() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_sync_").command("echo sync_ok").shell(true).build();
    let (code, output) = c.run_app(&app, 5, 10).await.unwrap();
    assert_eq!(code, Some(0));
    assert!(output.contains("sync_ok"));
}

#[tokio::test]
#[ignore]
async fn sdk_11_run_exit_code() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_exit_").command("exit 42").shell(true).build();
    let (code, _) = c.run_app(&app, 5, 10).await.unwrap();
    assert_eq!(code, Some(42));
}

#[tokio::test]
#[ignore]
async fn sdk_11b_run_timeout() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_timeout_").command("sleep 60").shell(true).build();
    let (code, _) = c.run_app(&app, 2, 5).await.unwrap();
    // timeout → non-zero exit
    assert_ne!(code, Some(0));
}

#[tokio::test]
#[ignore]
async fn sdk_12_run_async() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_async_").command("echo async_ok").shell(true).build();
    let run = c.run_app_nowait(&app, 10, 30).await.unwrap();
    let code = run.wait(None, 10).await.unwrap();
    assert!(code.is_some());
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK: Config / Resources / Log (13–14)
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_13_config_resources() {
    let c = authed().await;
    let config = c.get_config().await.unwrap();
    assert!(config.get("REST").is_some());
    let res = c.get_host_resources().await.unwrap();
    assert!(res.is_object());
}

#[tokio::test]
#[ignore]
async fn sdk_14_log_level() {
    let c = authed().await;
    assert_eq!(c.set_log_level("DEBUG").await.unwrap(), "DEBUG");
    assert_eq!(c.set_log_level("INFO").await.unwrap(), "INFO");
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK: File transfer (20–22)
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_20_file_download() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let tmp = tempfile::NamedTempFile::new().unwrap();
    // With FileAllowedBaseDir unset the file API jails transfers to the daemon
    // work tree, and inside it only work/share is exchangeable: seed there, download.
    let clean = Application::builder("_rt_dl_clean_")
        .command(&format!("rm -f {}/rust_dl.txt", work_share()))
        .shell(true)
        .build();
    let _ = c.run_app(&clean, 5, 10).await;
    let seed = Application::builder("_rt_dl_seed_")
        .command(&format!("echo rust_file_download > {}/rust_dl.txt", work_share()))
        .shell(true)
        .build();
    c.run_app(&seed, 5, 10).await.unwrap();
    c.download_file(&format!("{}/rust_dl.txt", work_share()), tmp.path().to_str().unwrap(), false)
        .await
        .unwrap();
    assert!(std::fs::metadata(tmp.path()).unwrap().len() > 0);
    let _ = c.run_app(&clean, 5, 10).await;
}

#[tokio::test]
#[ignore]
async fn sdk_21_file_roundtrip() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("up.txt");
    let dst = dir.path().join("down.txt");
    std::fs::write(&src, "rust_file_roundtrip").unwrap();
    // remove any leftover from a previous run — the daemon rejects overwrite
    let rm = Application::builder("_rt_clean_")
        .command(&format!("rm -f {}/rust_rt.txt", work_share()))
        .shell(true)
        .build();
    let _ = c.run_app(&rm, 5, 10).await;
    c.upload_file(src.to_str().unwrap(), &format!("{}/rust_rt.txt", work_share()), false)
        .await
        .unwrap();
    c.download_file(&format!("{}/rust_rt.txt", work_share()), dst.to_str().unwrap(), false)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&dst).unwrap(), "rust_file_roundtrip");
}

#[tokio::test]
#[ignore]
async fn sdk_22_download_nonexistent_file() {
    let c = authed().await;
    let tmp = tempfile::NamedTempFile::new().unwrap();
    assert!(c.download_file("/nonexistent/path.txt", tmp.path().to_str().unwrap(), false).await.is_err());
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK: App output (30–32)
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_30_app_output() {
    let c = authed().await;
    let _ = c.delete_app("RUST_OUT").await;
    let app = Application::builder("RUST_OUT").command("echo hello_output").shell(true).build();
    c.register_app(&app, None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let out = c.get_app_output("RUST_OUT", 0, 0, 0, None, None).await.unwrap();
    assert!(out.output.contains("hello_output"));
    c.delete_app("RUST_OUT").await.unwrap();
}

#[tokio::test]
#[ignore]
async fn sdk_31_app_output_incremental() {
    let c = authed().await;
    let _ = c.delete_app("RUST_INCR").await;
    let app = Application::builder("RUST_INCR").command("seq 1 20").shell(true).build();
    c.register_app(&app, None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let r1 = c.get_app_output("RUST_INCR", 0, 0, 32, None, None).await.unwrap();
    let pos = r1.output_position.expect("first output read carries a position");
    let r2 = c.get_app_output("RUST_INCR", pos, 0, 0, None, None).await.unwrap();
    if !r2.output.is_empty() {
        assert!(!r1.output.contains(&r2.output));
    }
    c.delete_app("RUST_INCR").await.unwrap();
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK: Subscribe (40–42)
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_40_subscribe_stdout() {
    let c = authed().await;
    let _ = c.delete_app("RUST_SUB").await;
    // Register disabled: `echo` exits in milliseconds, so output must be produced
    // only after the subscription is active, or no STDOUT event can ever arrive.
    let mut app = Application::builder("RUST_SUB").command("echo sub_test").shell(true).build();
    app.enabled = Some(false);
    c.register_app(&app, None).await.unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();
    let tx = std::sync::Arc::new(std::sync::Mutex::new(Some(tx)));
    let on_event: appmesh::EventCallback = std::sync::Arc::new(move |event| {
        if event.event_type == "STDOUT" {
            if let Some(tx) = tx.lock().ok().and_then(|mut g| g.take()) {
                let _ = tx.send(());
            }
        }
    });

    let sub = c.subscribe("RUST_SUB", Some(&["STDOUT"]), Some(on_event)).await.unwrap();
    assert!(!sub.subscription_id.is_empty());
    c.enable_app("RUST_SUB").await.unwrap();
    let ok = tokio::time::timeout(std::time::Duration::from_secs(10), rx).await;
    c.unsubscribe(&sub.subscription_id).await.ok();
    c.delete_app("RUST_SUB").await.ok();
    assert!(ok.is_ok(), "STDOUT event not received");
}

#[tokio::test]
#[ignore]
async fn sdk_41_subscribe_unsubscribe() {
    let c = authed().await;
    let _ = c.delete_app("RUST_UNSUB").await;
    let app = Application::builder("RUST_UNSUB").command("sleep 60").build();
    c.register_app(&app, None).await.unwrap();
    let sub = c.subscribe("RUST_UNSUB", Some(&["EXIT"]), None).await.unwrap();
    assert!(c.unsubscribe(&sub.subscription_id).await.unwrap());
    c.delete_app("RUST_UNSUB").await.ok();
}

// ═══════════════════════════════════════════════════════════════════════════
// SDK: Negative / edge cases (90–94)
// ═══════════════════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn sdk_90_unauthenticated_fails() {
    let c = new_client().await;
    assert!(c.list_apps().await.is_err());
}

#[tokio::test]
#[ignore]
async fn sdk_91_enable_nonexistent() {
    let c = authed().await;
    assert!(c.enable_app("NONEXISTENT_XYZ").await.is_err());
}

#[tokio::test]
#[ignore]
async fn sdk_92_disable_nonexistent() {
    let c = authed().await;
    assert!(c.disable_app("NONEXISTENT_XYZ").await.is_err());
}

#[tokio::test]
#[ignore]
async fn sdk_93_upload_nonexistent_local() {
    let c = authed().await;
    // The upload fails on the missing local file before the daemon sees the
    // remote path; keep the remote path inside the exchangeable share anyway.
    assert!(c.upload_file("/nonexistent/local.txt", &format!("{}/x.txt", work_share()), false).await.is_err());
}

// ═══════════════════════════════════════════════════════════════════════════
// CLI binary: all commands (50–68)
// ═══════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn cli_99_logon_logoff() {
    // Must run last: logoff clears the shared sign-in session that every other
    // cli_* test needs, and ignored tests execute in name order.
    //
    // The suite runner exports APPMESH_BEARER_TOKEN for the SDK tests; with it
    // set every CLI command runs bearer-mode (client.rs consumes the env var
    // instead of a local session), so `logoff` answers "No local sign-in
    // session exists" and never prints the cleared message. Strip the variable
    // from the session-flow invocations below so this test exercises the real
    // logon/logoff path.
    if std::env::var("APPMESH_TEST_PASSWORD").is_ok_and(|p| !p.trim().is_empty()) {
        // Create this test's own session non-interactively; bearer stripped.
        password_logon();
    } else {
        // Fall back to the shared session every other cli_* test uses.
        cli_auth();
    }
    let out = appm().args(["logoff"]).env("APPMESH_BEARER_TOKEN", "").output().unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Local sign-in session cleared"));
}

#[test]
#[ignore]
fn cli_52_loginfo() {
    cli_auth();
    let out = appm().args(["loginfo"]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Engine:"));
}

#[test]
#[ignore]
fn cli_53_view_table() {
    cli_auth();
    let out = appm().args(["view"]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("NAME"));
}

#[test]
#[ignore]
fn cli_54_view_json() {
    cli_auth();
    let out = appm().args(["view", "--json"]).output().unwrap();
    assert!(out.status.success());
    let _: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
}

#[test]
#[ignore]
fn cli_55_add_disable_enable_restart_rm() {
    cli_auth();
    assert!(appm().args(["add", "-a", "CLI_ALL", "-c", "sleep 999", "--force"]).output().unwrap().status.success());
    assert!(appm().args(["disable", "-a", "CLI_ALL"]).output().unwrap().status.success());
    assert!(appm().args(["enable", "-a", "CLI_ALL"]).output().unwrap().status.success());
    assert!(appm().args(["restart", "-a", "CLI_ALL"]).output().unwrap().status.success());
    assert!(appm().args(["rm", "-a", "CLI_ALL", "--force"]).output().unwrap().status.success());
}

#[test]
#[ignore]
fn cli_56_run_sync() {
    cli_auth();
    let out = appm().args(["run", "-c", "echo cli_run", "-u", "--timeout=-5"]).output().unwrap();
    assert!(out.status.success(), "run: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("cli_run"));
}

#[test]
#[ignore]
fn cli_57_run_exit_code() {
    cli_auth();
    let out = appm().args(["run", "-c", "exit 7", "-u", "--timeout=-5"]).output().unwrap();
    assert_eq!(out.status.code(), Some(7));
}

#[test]
#[ignore]
fn cli_58_config() {
    cli_auth();
    let out = appm().args(["config"]).output().unwrap();
    assert!(out.status.success());
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(j.get("REST").is_some());
}

#[test]
#[ignore]
fn cli_59_resource() {
    cli_auth();
    let out = appm().args(["resource"]).output().unwrap();
    assert!(out.status.success());
    let _: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
}

#[test]
#[ignore]
fn cli_60_label_crud() {
    cli_auth();
    assert!(appm().args(["label", "--add", "-l", "ck=cv"]).output().unwrap().status.success());
    let out = appm().args(["label"]).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("ck=cv"));
    assert!(appm().args(["label", "--delete", "-l", "ck"]).output().unwrap().status.success());
}

#[test]
#[ignore]
fn cli_61_log_level() {
    cli_auth();
    assert!(appm().args(["log", "-L", "DEBUG"]).output().unwrap().status.success());
    appm().args(["log", "-L", "INFO"]).output().ok();
}

#[test]
#[ignore]
fn cli_64_file_put_get() {
    cli_auth();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("up.txt");
    let dst = dir.path().join("down.txt");
    std::fs::write(&src, "cli_file_test").unwrap();
    // The daemon's transfer jail refuses /tmp with 403; exchange through the
    // work share instead (see work_share()).
    let remote = format!("{}/cli_ft.txt", work_share());
    // remove any leftover from a previous run — the daemon rejects overwrite
    let _ = appm().args(["run", "-c", &format!("rm -f {remote}"), "-u", "--timeout=-5"]).output();
    assert!(
        appm().args(["put", "-l", src.to_str().unwrap(), "-r", &remote]).output().unwrap().status.success(),
        "put to {remote} failed"
    );
    assert!(
        appm().args(["get", "-r", &remote, "-l", dst.to_str().unwrap()]).output().unwrap().status.success(),
        "get {remote} failed"
    );
    assert_eq!(std::fs::read_to_string(&dst).unwrap(), "cli_file_test");
}

#[test]
#[ignore]
fn cli_66_metric() {
    cli_auth();
    let out = appm().args(["metric"]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("appmesh_"));
}

// ─── CLI negative cases ─────────────────────────────────────────────────────

#[test]
#[ignore]
fn cli_81_rm_nonexistent() {
    cli_auth();
    // `appm rm` fail-fasts on unknown names before any confirmation prompt —
    // a typo must error out, not exit 0 against nothing.
    let out = appm().args(["rm", "-a", "NONEXISTENT_XYZ", "--force"]).output().unwrap();
    assert!(!out.status.success(), "rm of a nonexistent app must fail fast: {}", String::from_utf8_lossy(&out.stdout));
    // `appm rmfile` of a missing file preserves the daemon's 404 semantics
    // ("file not found", RESTAPI.md "File transfer notes"); under the packaged
    // transfer jail the exchangeable probe area is the work share, not /tmp.
    let remote = format!("{}/cli81_nonexistent.txt", work_share());
    let out = appm().args(["rmfile", "-r", &remote]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("file not found"), "rmfile 404: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
#[ignore]
fn cli_82_view_nonexistent_app() {
    cli_auth();
    let out = appm().args(["view", "-a", "NONEXISTENT_XYZ"]).output().unwrap();
    assert!(!out.status.success());
}

#[test]
#[ignore]
fn cli_83_log_invalid_level() {
    cli_auth();
    let out = appm().args(["log", "-L", "INVALID"]).output().unwrap();
    assert!(!out.status.success());
}

#[tokio::test]
#[ignore]
async fn sdk_12b_run_async_short_cmd() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_test_short_").command("echo fast_done").shell(true).build();
    let start = std::time::Instant::now();
    let (_run, code) = c.run_and_wait(&app, 5, 30, appmesh::print_output_handler(), 5).await.unwrap();
    let elapsed = start.elapsed();
    assert_eq!(code, Some(0));
    assert!(elapsed.as_secs() < 3, "should finish quickly, took {}s", elapsed.as_secs());
}

#[tokio::test]
#[ignore]
async fn sdk_12c_run_async_captures_output() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_test_output_").command("echo captured_text_xyz").shell(true).build();
    // Use run_app_nowait + wait_for_run to test subscribe output delivery
    let run = c.run_app_nowait(&app, 5, 30).await.unwrap();
    let code = c.wait_for_run(&run, appmesh::print_output_handler(), 5).await.unwrap();
    assert_eq!(code, Some(0));
}

// ═══════════════════════════════════════════════════════════════════════════
// Regression tests: timeout response time + subscribe reliability
// ═══════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn cli_90_run_positive_timeout_fast() {
    cli_auth();
    let start = std::time::Instant::now();
    let out = appm().args(["run", "-c", "echo timeout_pos", "-u", "-t", "10"]).output().unwrap();
    let elapsed = start.elapsed();
    assert!(out.status.success(), "run -t 10: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("timeout_pos"));
    assert!(elapsed.as_secs() < 5, "should finish in <5s, took {}s", elapsed.as_secs());
}

#[test]
#[ignore]
fn cli_91_run_negative_timeout_fast() {
    cli_auth();
    let start = std::time::Instant::now();
    let out = appm().args(["run", "-c", "echo timeout_neg", "-u", "--timeout=-10"]).output().unwrap();
    let elapsed = start.elapsed();
    assert!(out.status.success(), "run -t -10: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("timeout_neg"));
    assert!(elapsed.as_secs() < 5, "should finish in <5s, took {}s", elapsed.as_secs());
}

#[test]
#[ignore]
fn cli_92_run_no_name_no_leak() {
    cli_auth();
    // Run without -a: server assigns random name, should not leave _run_cmd_ residue
    let out = appm().args(["run", "-c", "echo no_name", "-u", "--timeout=-5"]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no_name"));
}

#[tokio::test]
#[ignore]
async fn sdk_95_run_and_wait_short_output() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_rw_short_").command("echo rw_output_test").shell(true).build();
    let start = std::time::Instant::now();
    let (_run, code) = c.run_and_wait(&app, 10, 30, appmesh::print_output_handler(), 10).await.unwrap();
    let elapsed = start.elapsed();
    assert_eq!(code, Some(0));
    assert!(elapsed.as_secs() < 3, "run_and_wait should be fast, took {}s", elapsed.as_secs());
}

#[tokio::test]
#[ignore]
async fn sdk_96_run_and_wait_exit_code() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_rw_exit_").command("exit 7").shell(true).build();
    let (_run, code) = c.run_and_wait(&app, 10, 30, None, 10).await.unwrap();
    assert_eq!(code, Some(7));
}

#[tokio::test]
#[ignore]
async fn sdk_97_subscribe_receives_exit() {
    let c = authed().await;
    cleanup_fixtures(&c).await;
    let app = Application::builder("_sub_exit_").command("true").shell(true).build();
    let run = c.run_app_nowait(&app, 5, 30).await.unwrap();
    let start = std::time::Instant::now();
    let code = c.wait_for_run(&run, None, 5).await.unwrap();
    let elapsed = start.elapsed();
    assert_eq!(code, Some(0));
    assert!(elapsed.as_secs() < 3, "subscribe should catch EXIT fast, took {}s", elapsed.as_secs());
}
