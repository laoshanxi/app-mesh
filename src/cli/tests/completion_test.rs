#![cfg(unix)]

use std::path::Path;
use std::process::Command;

fn complete(words: &[&str]) -> Vec<String> {
    complete_in(words, None)
}

fn complete_in(words: &[&str], cwd: Option<&Path>) -> Vec<String> {
    assert!(!words.is_empty());
    let completion = Path::new(env!("CARGO_MANIFEST_DIR")).join("bash_completion.sh");
    let script = r#"
source "$1"
shift
COMP_CWORD="$1"
shift
COMP_WORDS=("$@")
COMPREPLY=()
_appm
printf '%s\n' "${COMPREPLY[@]}"
"#;
    let mut command = Command::new("bash");
    command.arg("-c").arg(script).arg("appm-completion-test").arg(completion).arg((words.len() - 1).to_string()).args(words);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let output = command.output().expect("run bash completion");
    assert!(output.status.success(), "completion failed: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).lines().filter(|line| !line.is_empty()).map(str::to_owned).collect()
}

#[test]
fn test_global_options_and_values_do_not_hide_commands() {
    let commands = complete(&["appm", "-n", "team-a", "a"]);
    assert!(commands.contains(&"add".to_string()));
    assert!(commands.contains(&"auth".to_string()));
    assert!(commands.contains(&"apply".to_string()));

    let auth = complete(&["appm", "auth", "-n", "team-a", "g"]);
    assert!(auth.contains(&"grant".to_string()));
    assert!(auth.contains(&"get".to_string()));
    assert!(!auth.contains(&"add".to_string()));

    let add_flags = complete(&["appm", "--host-url", "example:6063", "--namespace=team-a", "add", "--d"]);
    assert!(add_flags.contains(&"--depends-on".to_string()));
}

#[test]
fn test_apply_file_options_complete_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), "documents: []\n").unwrap();
    std::fs::write(dir.path().join("notes.txt"), "not a policy\n").unwrap();

    for option in ["-f", "--file"] {
        let files = complete_in(&["appm", "apply", option, "pol"], Some(dir.path()));
        assert_eq!(files, vec!["policy.yaml"], "unexpected completion for {option}");
    }
}
