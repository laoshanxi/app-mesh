use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn appm() -> Command {
    // The tests deliberately target unreachable endpoints, and every CLI run
    // persists its endpoint into the user's real config. Redirect HOME so the
    // suite never poisons the developer's session state.
    let home = TempDir::new().expect("create isolated HOME").keep();
    let mut command = Command::new(env!("CARGO_BIN_EXE_appm"));
    command.env("HOME", &home);
    command.env("XDG_CONFIG_HOME", home.join(".config"));
    command.env_remove("APPMESH_CLI_HOME");
    command
}

// ═══════════════════════════════════════════════════════════════════════════
// Help & Version
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_help_lists_core_commands() {
    let out = appm().arg("--help").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for cmd in [
        "logon", "logoff", "loginfo", "add", "rm", "view", "enable", "disable", "restart", "run", "exec", "shell", "get",
        "put", "label", "log", "config", "resource", "metric", "workflow", "chat",
    ] {
        assert!(s.contains(cmd), "missing command: {}", cmd);
    }
}

#[test]
fn test_version_output() {
    let out = appm().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("appm"));
}

#[test]
fn test_short_help_flag() {
    let out = appm().arg("-h").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("App Mesh CLI"));
}

// ═══════════════════════════════════════════════════════════════════════════
// Global flags
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_global_flags_in_help() {
    let s = stdout_of(&["--help"]);
    for flag in ["--host-url", "--home", "--forward-to", "--verbose"] {
        assert!(s.contains(flag), "missing global flag: {}", flag);
    }
}

#[test]
fn test_global_short_flags_accepted() {
    // All short global flags before subcommand + --help
    let out = appm().args(["-H", "localhost:6063", "-F", "worker-1", "-v", "logon", "--help"]).output().unwrap();
    assert!(out.status.success());
}

#[test]
fn test_add_short_n_dependency_and_namespace_positions_are_accepted() {
    for args in [
        vec!["add", "-a", "orders", "-c", "run", "-n", "db", "--help"],
        vec!["-n", "team-a", "add", "-a", "orders", "-c", "run", "-n", "db", "--help"],
        vec!["add", "--namespace", "team-a", "-a", "orders", "-c", "run", "-n", "db", "--help"],
        vec!["reg", "-a", "orders", "-c", "run", "-n", "db", "--help"],
    ] {
        let out = appm().args(&args).output().unwrap();
        assert!(out.status.success(), "failed to parse {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn test_auth_rejects_unknown_resources_before_connecting() {
    for args in [
        vec!["auth", "ls", "unknown"],
        vec!["auth", "get", "unknown", "resource-id"],
        vec!["-H", "127.0.0.1:1", "auth", "ls", "unknown"],
    ] {
        let out = appm().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "unexpected exit for {:?}", args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("invalid value 'unknown'"), "unexpected error for {:?}: {}", args, stderr);
        assert!(!stderr.contains("connect") && !stderr.contains("sign-in"), "validation attempted a connection: {}", stderr);
    }
}

#[test]
fn test_unknown_global_flag_rejected() {
    let out = appm().args(["--nonexistent-flag", "view"]).output().unwrap();
    assert!(!out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// Aliases  (6 total)
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_alias_ls() {
    assert!(appm().args(["ls", "--help"]).output().unwrap().status.success());
}
#[test]
fn test_alias_list() {
    assert!(appm().args(["list", "--help"]).output().unwrap().status.success());
}
#[test]
fn test_alias_reg() {
    assert!(appm().args(["reg", "--help"]).output().unwrap().status.success());
}
#[test]
fn test_alias_remove() {
    assert!(appm().args(["remove", "--help"]).output().unwrap().status.success());
}
#[test]
fn test_alias_unreg() {
    assert!(appm().args(["unreg", "--help"]).output().unwrap().status.success());
}
#[test]
fn test_alias_logout() {
    assert!(appm().args(["logout", "--help"]).output().unwrap().status.success());
}

#[test]
fn test_alias_content_matches_primary() {
    let rm_help = String::from_utf8_lossy(&appm().args(["rm", "--help"]).output().unwrap().stdout).to_string();
    let rem_help = String::from_utf8_lossy(&appm().args(["remove", "--help"]).output().unwrap().stdout).to_string();
    // Both should list the same flags
    assert!(rm_help.contains("--app") && rem_help.contains("--app"));
    assert!(rm_help.contains("--force") && rem_help.contains("--force"));
}

// ═══════════════════════════════════════════════════════════════════════════
// Subcommand help — exhaustive flag coverage per command
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_help_logon_all_flags() {
    let s = stdout_of(&["logon", "--help"]);
    for flag in ["--device", "--browser", "--auth-access-url", "--login-timeout", "--password", "--password-stdin"] {
        // Match the option name itself: a plain `contains` lets "--password"
        // pass on the "--password-stdin" line.
        assert!(s.lines().any(|line| line.trim().split_whitespace().next() == Some(flag)), "logon missing {}", flag);
    }
}

#[test]
fn test_logon_password_stdin_conflicts_with_other_flows() {
    // --password-stdin shares the built-in password flow with --username, so it
    // must be rejected next to --device/--browser rather than silently ignored.
    for conflict in [["--password-stdin", "--device"], ["--password-stdin", "--browser"]] {
        let out =
            appm().args(["-H", "localhost:6063", "logon", "-u", "nobody@example.com"]).args(conflict).output().unwrap();
        assert!(!out.status.success(), "logon accepted {:?}", conflict);
    }
}

#[test]
fn test_logon_password_conflicts_with_other_flows() {
    // --password is the explicit built-in password selector; it must not
    // combine with the other flows or with --password-stdin.
    for conflict in [["--password", "--device"], ["--password", "--browser"], ["--password", "--password-stdin"]] {
        let out = appm().args(["-H", "localhost:6063", "logon"]).args(conflict).output().unwrap();
        // Assert the usage error, not just a failed command: an unreachable
        // Engine also exits non-zero, which would pass without the conflict.
        assert_eq!(out.status.code(), Some(2), "logon accepted {:?}", conflict);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("cannot be used with"), "logon reported no conflict for {:?}: {}", conflict, stderr);
    }
}

#[test]
fn test_help_add_all_flags() {
    let s = stdout_of(&["add", "--help"]);
    for f in [
        "--app",
        "--cmd",
        "--description",
        "--working-dir",
        "--enabled",
        "--shell",
        "--session-login",
        "--health-check",
        "--depends-on",
        "--docker-image",
        "--docker-port",
        "--docker-volume",
        "--docker-network",
        "--pid",
        "--begin-time",
        "--end-time",
        "--daily-begin",
        "--daily-end",
        "--interval",
        "--cron-schedule",
        "--memory-limit",
        "--virtual-memory",
        "--cpu-shares",
        "--cpu-cores",
        "--stdout-backup-count",
        "--permission",
        "--metadata",
        "--env",
        "--secret-env",
        "--stop-grace-period",
        "--exit",
        "--exit-code-actions",
        "--stdin",
        "--force",
    ] {
        assert!(s.contains(f), "add missing {}", f);
    }
}

#[test]
fn test_help_rm_all_flags() {
    let s = stdout_of(&["rm", "--help"]);
    for f in ["--app", "--force"] {
        assert!(s.contains(f), "rm missing {}", f);
    }
}

#[test]
fn test_help_view_all_flags() {
    let s = stdout_of(&["view", "--help"]);
    for f in ["--long", "--show-output", "--pstree", "--app", "--log-index", "--follow", "--json"] {
        assert!(s.contains(f), "view missing {}", f);
    }
}

#[test]
fn test_help_enable_all_flags() {
    let s = stdout_of(&["enable", "--help"]);
    for f in ["--app", "--all"] {
        assert!(s.contains(f), "enable missing {}", f);
    }
}

#[test]
fn test_help_disable_all_flags() {
    let s = stdout_of(&["disable", "--help"]);
    for f in ["--app", "--all"] {
        assert!(s.contains(f), "disable missing {}", f);
    }
}

#[test]
fn test_help_restart_all_flags() {
    let s = stdout_of(&["restart", "--help"]);
    for f in ["--app", "--all"] {
        assert!(s.contains(f), "restart missing {}", f);
    }
}

#[test]
fn test_help_run_all_flags() {
    let s = stdout_of(&["run", "--help"]);
    for f in [
        "--app",
        "--cmd",
        "--description",
        "--working-dir",
        "--docker-image",
        "--docker-port",
        "--docker-volume",
        "--docker-network",
        "--metadata",
        "--env",
        "--shell",
        "--session-login",
        "--lifetime",
        "--timeout",
    ] {
        assert!(s.contains(f), "run missing {}", f);
    }
    // No CLI-pinned lifetime default: unset -T leaves run removal to daemon governance.
    assert!(!s.contains("216000"));
}

#[test]
fn test_docker_wiring_flags_require_docker_image() {
    for args in [
        vec!["add", "-a", "web", "--docker-port", "8080:80"],
        vec!["add", "-a", "web", "--docker-volume", "/a:/b"],
        vec!["add", "-a", "web", "--docker-network", "host"],
        vec!["run", "--cmd", "echo hi", "--docker-port", "8080:80"],
        vec!["run", "--cmd", "echo hi", "--docker-volume", "/a:/b"],
        vec!["run", "--cmd", "echo hi", "--docker-network", "host"],
    ] {
        let out = appm().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{:?} was accepted without --docker-image", args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("--docker-image"), "{:?} did not name the missing --docker-image: {}", args, stderr);
    }
}

#[test]
fn test_help_exec_all_flags() {
    let s = stdout_of(&["exec", "--help"]);
    for f in ["--shell", "--session-login", "--lifetime", "--timeout", "--retry", "--env"] {
        assert!(s.contains(f), "exec missing {}", f);
    }
    // No CLI-pinned lifetime default: unset -T leaves run removal to daemon governance.
    assert!(!s.contains("216000"));
}

#[test]
fn test_help_shell_all_flags() {
    let s = stdout_of(&["shell", "--help"]);
    for f in ["--session-login", "--lifetime", "--timeout", "--retry", "--env"] {
        assert!(s.contains(f), "shell missing {}", f);
    }
}

#[test]
fn test_help_chat_all_flags() {
    let s = stdout_of(&["chat", "--help"]);
    for f in ["--app", "--timeout", "--max-hours", "--env"] {
        assert!(s.contains(f), "chat missing {}", f);
    }
}

#[test]
fn test_help_get_all_flags() {
    let s = stdout_of(&["get", "--help"]);
    for f in ["--remote", "--local", "--apply-permissions"] {
        assert!(s.contains(f), "get missing {}", f);
    }
}

#[test]
fn test_help_put_all_flags() {
    let s = stdout_of(&["put", "--help"]);
    for f in ["--remote", "--local", "--apply-permissions"] {
        assert!(s.contains(f), "put missing {}", f);
    }
}

#[test]
fn test_help_label_all_flags() {
    let s = stdout_of(&["label", "--help"]);
    for f in ["--view", "--add", "--delete", "--label"] {
        assert!(s.contains(f), "label missing {}", f);
    }
}

#[test]
fn test_help_log_all_flags() {
    let s = stdout_of(&["log", "--help"]);
    assert!(s.contains("--level"));
}

// ═══════════════════════════════════════════════════════════════════════════
// Required argument validation
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_missing_subcommand() {
    assert!(!appm().output().unwrap().status.success());
}
#[test]
fn test_invalid_subcommand() {
    assert!(!appm().arg("xyz").output().unwrap().status.success());
}
#[test]
fn test_rm_requires_app() {
    assert_err_contains(&["rm", "-f"], "--app");
}
#[test]
fn test_get_requires_remote() {
    assert_err_contains(&["get", "--local", "/tmp/x"], "--remote");
}
#[test]
fn test_get_requires_local() {
    assert_err_contains(&["get", "--remote", "/tmp/x"], "--local");
}
#[test]
fn test_put_requires_remote() {
    assert_err_contains(&["put", "--local", "/tmp/x"], "--remote");
}
#[test]
fn test_put_requires_local() {
    assert_err_contains(&["put", "--remote", "/tmp/x"], "--local");
}
#[test]
fn test_log_requires_level() {
    assert_err_contains(&["log"], "--level");
}
#[test]
fn test_chat_requires_app() {
    assert_err_contains(&["chat"], "--app");
}

#[test]
fn test_chat_rejects_malformed_env_before_connecting() {
    assert_err_contains(&["chat", "-a", "worker", "-e", "NO_EQUALS"], "Invalid environment variable format");
}

#[test]
fn test_chat_rejects_session_id_override() {
    assert_err_contains(&["chat", "-a", "worker", "-e", "LLMAGENT_SESSION_ID=other"], "LLMAGENT_SESSION_ID");
}

#[test]
fn test_chat_rejects_max_hours_out_of_range() {
    assert_err_contains(&["chat", "-a", "worker", "--max-hours", "0"], "--max-hours");
    assert_err_contains(&["chat", "-a", "worker", "--max-hours", "72"], "--max-hours");
}

#[test]
fn test_chat_rejects_max_hours_env_override() {
    assert_err_contains(&["chat", "-a", "worker", "-e", "LLMAGENT_SESSION_MAX_HOURS=1"], "LLMAGENT_SESSION_MAX_HOURS");
}

#[test]
fn test_chat_rejects_non_positive_timeout() {
    assert_err_contains(&["chat", "-a", "worker", "-t", "0"], "--timeout");
}
#[test]
fn test_exec_requires_command() {
    assert!(!appm().args(["exec"]).output().unwrap().status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// Clap type validation
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_add_invalid_enabled_bool() {
    let out = appm().args(["add", "-a", "x", "-c", "y", "--enabled", "notbool"]).output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn test_add_invalid_pid_type() {
    let out = appm().args(["add", "-a", "x", "-c", "y", "--pid", "abc"]).output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn test_add_invalid_memory_limit_type() {
    let out = appm().args(["add", "-a", "x", "-c", "y", "--memory-limit", "abc"]).output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn test_add_invalid_permission_type() {
    let out = appm().args(["add", "-a", "x", "-c", "y", "--permission", "abc"]).output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn test_view_invalid_log_index_type() {
    let out = appm().args(["view", "-a", "x", "-i", "abc"]).output().unwrap();
    assert!(!out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// ═══════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════
// ═══════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════
// Exit code behavior
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_error_exits_1() {
    let out = appm().args(["-H", "127.0.0.1:1", "config"]).output().unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn test_rm_force_error_exits_nonzero() {
    // `rm --force` only skips the interactive confirmation; a failed request
    // (here: unreachable server — same Err propagation as a 401/403/5xx from
    // the daemon) must still exit 1, so `appm rm -a x --force || die` works.
    let out = appm().args(["-H", "127.0.0.1:1", "rm", "-a", "nonexist", "--force"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn test_add_force_error_exits_nonzero() {
    // `add --force` must not mask a failed registration (e.g. server 400)
    // as success — the exit code is the only signal a script gets.
    let out = appm().args(["-H", "127.0.0.1:1", "add", "-a", "nonexist", "-c", "echo", "--force"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn test_error_with_follow_flag_exits_zero() {
    let out = appm().args(["-H", "127.0.0.1:1", "view", "-a", "nonexist", "--follow"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn test_watch_mode_failure_exits_nonzero() {
    // `ls -f` (no -a) is watch mode, not output-follow: a connection failure is
    // a real failure and must not be masked as success.
    let out = appm().args(["-H", "127.0.0.1:1", "ls", "--follow"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn test_rm_short_f_error_exits_nonzero() {
    // -f on rm is --force: skip confirmation only, never skip the error exit.
    let out = appm().args(["-H", "127.0.0.1:1", "rm", "-a", "nonexist", "-f"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn test_help_always_exits_zero() {
    for cmd in [
        "logon", "logoff", "loginfo", "add", "rm", "view", "enable", "disable", "restart", "run", "exec", "shell", "get",
        "put", "label", "log", "config", "resource", "metric", "workflow", "chat",
    ] {
        let out = appm().args([cmd, "--help"]).output().unwrap();
        assert!(out.status.success(), "{} --help should exit 0", cmd);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Default values in help text
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_default_run_lifetime() {
    // The lifecycle is only sent when -T is passed explicitly; no CLI default.
    assert!(!stdout_of(&["run", "--help"]).contains("216000"));
}

#[test]
fn test_default_exec_lifetime() {
    assert!(!stdout_of(&["exec", "--help"]).contains("216000"));
}

#[test]
fn test_default_shell_lifetime() {
    assert!(!stdout_of(&["shell", "--help"]).contains("216000"));
}

// ═══════════════════════════════════════════════════════════════════════════
// put — local file validation (no daemon)
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(unix)]
#[test]
fn test_put_nonexistent_local_file() {
    let out =
        appm().args(["-H", "127.0.0.1:1", "put", "--remote", "/tmp/r", "--local", "/no/such/file.txt"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    // `put` authenticates before touching the local file, so without a stored
    // sign-in session, the authentication gate fires first. The command must fail.
    assert!(
        err.contains("Local file not found")
            || err.contains("not found")
            || err.contains("No sign-in session is configured")
    );
}

// ═══════════════════════════════════════════════════════════════════════════
// ═══════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════
// Multiple -e env flags accumulate
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_add_multiple_env_flags_accepted() {
    // Should parse successfully (daemon-dependent for actual operation)
    let out = appm().args(["add", "-a", "test", "-c", "echo", "-e", "K1=V1", "-e", "K2=V2", "--help"]).output().unwrap();
    // --help always exits 0; this verifies -e can appear multiple times
    assert!(out.status.success());
}

#[test]
fn test_add_multiple_exit_code_actions_flags_accepted() {
    let out = appm()
        .args([
            "add",
            "-a",
            "x",
            "-c",
            "y",
            "--exit-code-actions",
            "0:standby",
            "--exit-code-actions",
            "1:restart",
            "--help",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// add --stdin with temp file (no daemon for parse validation)
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_add_stdin_nonexistent_file() {
    // No --force: raw argv won't contain --force, so exit code is -1 (255)
    let out = appm().args(["-H", "127.0.0.1:1", "add", "--stdin", "/no/such/app.yaml"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    // `add` authenticates before reading the file, so without a stored Dex
    // session the auth gate fires first; either way the command must fail.
    assert!(
        err.contains("Failed to read") || err.contains("No such file") || err.contains("No sign-in session is configured")
    );
}

#[test]
fn test_add_stdin_conflicting_flags_rejected() {
    // -a/-c would be silently dropped in favor of the document; fail loudly instead.
    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("app.yaml");
    std::fs::write(&yaml_path, "name: testapp\ncommand: echo hello\n").unwrap();

    let out = appm()
        .args(["add", "--stdin", yaml_path.to_str().unwrap(), "-a", "other", "-c", "echo bye"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot be used with -D/--stdin"), "got: {}", err);
    assert!(err.contains("-a/--app") && err.contains("-c/--cmd"), "got: {}", err);
}

#[test]
fn test_add_stdin_valid_yaml_file() {
    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("app.yaml");
    std::fs::write(&yaml_path, "name: testapp\ncommand: echo hello\n").unwrap();

    // Will fail at network level but should parse YAML successfully
    let out = appm().args(["-H", "127.0.0.1:1", "add", "--stdin", yaml_path.to_str().unwrap(), "--force"]).output().unwrap();
    // Expect network error, not parse error
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.contains("Invalid YAML") && !err.contains("Invalid application"),
        "YAML parsing should succeed; got: {}",
        err
    );
}

#[test]
fn test_add_stdin_legacy_owner_yaml_is_accepted_locally() {
    // A legacy `owner:` key must be forwarded to the daemon (which rejects it
    // with an explicit migration error), never rejected or swallowed locally:
    // local parsing succeeds and the request proceeds to the network stage.
    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("legacy.yaml");
    std::fs::write(&yaml_path, "name: legacyapp\ncommand: echo hi\nowner: admin\n").unwrap();

    let out = appm().args(["-H", "127.0.0.1:1", "add", "--stdin", yaml_path.to_str().unwrap(), "--force"]).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.contains("Invalid YAML") && !err.contains("Invalid application"),
        "legacy owner YAML should parse locally; got: {}",
        err
    );
}

// ═══════════════════════════════════════════════════════════════════════════
// add --metadata with @file (no daemon)
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_add_metadata_file_not_found() {
    // No --force so error exit code is not suppressed
    let out = appm().args(["-H", "127.0.0.1:1", "add", "-a", "x", "-c", "y", "-m", "@/nonexistent.json"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    // Without a stored sign-in session, the authentication gate fires before metadata parsing.
    assert!(err.contains("does not exist") || err.contains("No sign-in session is configured"));
}

#[test]
fn test_add_metadata_valid_json_file() {
    let dir = tempfile::tempdir().unwrap();
    let meta_path = dir.path().join("meta.json");
    std::fs::write(&meta_path, r#"{"key":"value"}"#).unwrap();

    let out = appm()
        .args(["-H", "127.0.0.1:1", "add", "-a", "x", "-c", "y", "-m", &format!("@{}", meta_path.display()), "--force"])
        .output()
        .unwrap();
    // Parse succeeds; network error expected
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("does not exist"), "metadata file should be found");
}

// ═══════════════════════════════════════════════════════════════════════════
// rm — multiple apps
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_rm_multiple_apps_flag() {
    // Verify multiple -a flags are accepted by clap
    let out = appm().args(["rm", "-a", "app1", "-a", "app2", "-a", "app3", "--help"]).output().unwrap();
    assert!(out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// enable/disable/restart — --all flag
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_enable_all_flag_accepted() {
    let out = appm().args(["enable", "--all", "--help"]).output().unwrap();
    assert!(out.status.success());
}

#[test]
fn test_disable_all_flag_accepted() {
    let out = appm().args(["disable", "--all", "--help"]).output().unwrap();
    assert!(out.status.success());
}

#[test]
fn test_restart_all_flag_accepted() {
    let out = appm().args(["restart", "--all", "--help"]).output().unwrap();
    assert!(out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// label — multiple -l flags
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_label_multiple_label_flags_accepted() {
    let out = appm().args(["label", "--add", "-l", "os=linux", "-l", "arch=x86", "--help"]).output().unwrap();
    assert!(out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// exec — trailing command args
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_exec_trailing_args_accepted() {
    // exec uses trailing_var_arg; verify clap accepts it
    let out = appm().args(["exec", "--help"]).output().unwrap();
    assert!(out.status.success());
    assert!(stdout_of(&["exec", "--help"]).contains("command"));
}

// ═══════════════════════════════════════════════════════════════════════════
// shell — optional trailing command
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_shell_trailing_args_optional() {
    let out = appm().args(["shell", "--help"]).output().unwrap();
    assert!(out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════

fn stdout_of(args: &[&str]) -> String {
    String::from_utf8_lossy(&appm().args(args).output().unwrap().stdout).to_string()
}

fn assert_err_contains(args: &[&str], needle: &str) {
    let out = appm().args(args).output().unwrap();
    assert!(!out.status.success(), "expected failure for {:?}", args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(needle), "stderr for {:?} should contain '{}', got: {}", args, needle, stderr);
}

// ═══════════════════════════════════════════════════════════════════════════
// Workflow subcommands (argument parsing only — no daemon needed)
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_workflow_help_lists_all_12_subcommands() {
    let s = stdout_of(&["workflow", "--help"]);
    for sub in ["add", "get", "list", "rm", "run", "runs", "logs", "output", "cancel", "rerun", "detail", "inputs"] {
        assert!(s.contains(sub), "missing workflow subcommand: {}", sub);
    }
}

#[test]
fn test_workflow_add_requires_file() {
    assert_err_contains(&["workflow", "add"], "--file");
}

#[test]
fn test_workflow_add_missing_file_errors() {
    assert_err_contains(&["workflow", "add", "-f", "/nonexistent/wf.yaml"], "File not found");
}

#[test]
fn test_workflow_get_requires_name() {
    assert_err_contains(&["workflow", "get"], "NAME");
}

#[test]
fn test_workflow_run_rejects_input_without_equals() {
    // -e without key=value must fail loudly, not be silently dropped.
    assert_err_contains(&["workflow", "run", "wf-x", "-e", "noequals"], "expected key=value");
}

#[test]
fn test_workflow_run_rejects_invalid_input_key() {
    assert_err_contains(&["workflow", "run", "wf-x", "-e", "1bad=v"], "[A-Za-z_][A-Za-z0-9_]*");
}

#[test]
fn test_workflow_logs_requires_workflow_flag() {
    assert_err_contains(&["workflow", "logs", "some-run-id"], "--workflow");
}

#[test]
fn test_workflow_output_requires_job_and_step() {
    assert_err_contains(&["workflow", "output", "-w", "wf", "run-1"], "--job");
}

#[test]
fn test_workflow_cancel_requires_run_id() {
    assert_err_contains(&["workflow", "cancel", "-w", "wf"], "RUN_ID");
}

#[test]
fn test_workflow_list_alias_ls() {
    let out = appm().args(["workflow", "ls", "--help"]).output().unwrap();
    assert!(out.status.success());
}

// ═══════════════════════════════════════════════════════════════════════════
// discovery degradation — a stored session rides out an authentication outage
// ═══════════════════════════════════════════════════════════════════════════

/// Mirror the product's session directory for a redirected HOME: it lives under
/// the platform data directory, which differs per operating system.
#[cfg(unix)]
fn session_dir(home: &Path) -> PathBuf {
    let (base, app) =
        if cfg!(target_os = "macos") { ("Library/Application Support", "AppMesh") } else { (".local/share", "appmesh") };
    home.join(base).join(app).join("oauth")
}

/// Store a session the spawned CLI resolves for `engine_endpoint`. Discovery
/// matches sessions by endpoint, so the file name is free.
#[cfg(unix)]
fn write_stored_session(home: &Path, engine_endpoint: &str, expires_at: u64) {
    use std::os::unix::fs::PermissionsExt;
    let dir = session_dir(home);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("stored-session.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"version":1,"engine_endpoint":"{engine_endpoint}",
                 "oauth":{{"issuer":"https://auth.example","access_url":"https://auth.example","client_id":"appmesh-cli"}},
                 "tokens":{{"access_token":"stored-access-token","expires_at":{expires_at}}}}}"#
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// These cases assert on the stored session, so the spawned CLI must read the
/// same HOME the test writes to; `appm()` owns a private one.
#[cfg(unix)]
fn appm_with_home(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_appm"));
    command.env("HOME", home);
    command.env("XDG_CONFIG_HOME", home.join(".config"));
    command.env("XDG_DATA_HOME", home.join(".local/share"));
    // An ambient token or CLI state root would bypass the isolated HOME.
    command.env_remove("APPMESH_BEARER_TOKEN");
    command.env_remove("APPMESH_CLI_HOME");
    command
}

#[test]
#[cfg(unix)]
fn test_stored_session_rides_out_a_discovery_outage() {
    let home = TempDir::new().expect("create isolated HOME");
    // 4102444800 is 2100-01-01, so the token outlives the outage.
    write_stored_session(home.path(), "wss://127.0.0.1:1", 4_102_444_800);

    let out = appm_with_home(home.path()).args(["-H", "127.0.0.1:1", "loginfo"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Using the stored access token"), "expected the degraded-mode warning, got: {stderr}");
}

#[test]
#[cfg(unix)]
fn test_expired_stored_session_reports_the_discovery_failure() {
    let home = TempDir::new().expect("create isolated HOME");
    write_stored_session(home.path(), "wss://127.0.0.1:1", 1_000_000_000);

    let out = appm_with_home(home.path()).args(["-H", "127.0.0.1:1", "loginfo"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "an expired token must not be reused");
    assert!(stderr.contains("Engine OAuth discovery failed"), "expected the discovery error, got: {stderr}");
    assert!(
        !stderr.contains("Using the stored access token"),
        "an expired token must not enter degraded mode, got: {stderr}"
    );
}
