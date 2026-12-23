use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::app::{ApplyArgs, Cli};
use crate::client::build_client_with_auth;
use crate::output::format;

pub async fn apply(cli: &Cli, args: &ApplyArgs) -> Result<i32> {
    let path = std::path::Path::new(&args.file);
    if !path.exists() {
        bail!("File not found: {}", args.file);
    }
    let content = std::fs::read_to_string(path).with_context(|| format!("Failed to read {}", args.file))?;
    let documents = parse_policy_documents(&content)?;

    let client = build_client_with_auth(cli).await?;
    let response = client.apply_policy(&documents, args.dry_run).await.context(if args.dry_run {
        "Policy validation failed"
    } else {
        "Failed to apply policy"
    })?;

    for line in apply_status_lines(&response, &documents, args.dry_run) {
        println!("{}", line);
    }
    if !response.is_null() && !response.as_object().is_some_and(|object| object.is_empty()) {
        format::print_yaml(&response)?;
    }
    Ok(0)
}

/// Parse multi-document YAML or JSON policy files, including the export wrapper
/// `{"revision": N, "documents": [...]}` and document arrays, and validate each document locally.
pub(crate) fn parse_policy_documents(content: &str) -> Result<Vec<Value>> {
    let mut documents = Vec::new();
    for (index, document) in serde_yaml::Deserializer::from_str(content).enumerate() {
        let value = Value::deserialize(document).with_context(|| format!("Invalid YAML in document {}", index + 1))?;
        if value.is_null() {
            continue;
        }
        collect_policy_documents(value, &mut documents)?;
    }
    if documents.is_empty() {
        bail!("No policy documents found");
    }
    Ok(documents)
}

fn collect_policy_documents(value: Value, documents: &mut Vec<Value>) -> Result<()> {
    match value {
        Value::Array(items) => {
            for item in items {
                collect_policy_documents(item, documents)?;
            }
        }
        Value::Object(map) => {
            if !map.contains_key("kind") {
                if let Some(Value::Array(items)) = map.get("documents") {
                    for item in items {
                        collect_policy_documents(item.clone(), documents)?;
                    }
                    return Ok(());
                }
            }
            let index = documents.len() + 1;
            let value = Value::Object(map);
            validate_policy_document(&value, index)?;
            documents.push(value);
        }
        other => {
            let index = documents.len() + 1;
            validate_policy_document(&other, index)?;
        }
    }
    Ok(())
}

fn validate_policy_document(document: &Value, index: usize) -> Result<()> {
    let Some(object) = document.as_object() else {
        bail!("Document {} is not a YAML mapping", index);
    };
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .filter(|kind| !kind.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Document {} is missing a non-empty 'kind'", index))?;
    let name = object
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|metadata| metadata.get("name"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Document {} ({}) is missing metadata.name", index, kind))?;
    if !matches!(kind, "Namespace" | "Role" | "Group" | "RoleBinding") {
        bail!("Document {} ({}) has unknown kind '{}'", index, name, kind);
    }
    Ok(())
}

fn document_label(document: &Value) -> String {
    let kind = document.get("kind").and_then(Value::as_str).unwrap_or("?");
    let name = document.get("metadata").and_then(|metadata| metadata.get("name")).and_then(Value::as_str).unwrap_or("?");
    format!("{}/{}", kind, name)
}

fn change_label(change: &Value) -> String {
    let kind = change.get("kind").and_then(Value::as_str).unwrap_or("?");
    let namespace = change.get("namespace").and_then(Value::as_str).filter(|value| !value.is_empty());
    let name = change.get("name").and_then(Value::as_str).unwrap_or("?");
    match namespace {
        Some(namespace) => format!("{}/{}/{}", kind, namespace, name),
        None => format!("{}/{}", kind, name),
    }
}

fn apply_status_lines(response: &Value, documents: &[Value], dry_run: bool) -> Vec<String> {
    if let Some(changes) = response.get("changes").and_then(Value::as_array).filter(|changes| !changes.is_empty()) {
        return changes
            .iter()
            .map(|change| {
                let action = change.get("action").and_then(Value::as_str).unwrap_or("");
                let status = if action == "unchanged" {
                    "unchanged"
                } else if dry_run {
                    "validated"
                } else {
                    "applied"
                };
                format!("{} {}", status, change_label(change))
            })
            .collect();
    }
    documents
        .iter()
        .map(|document| format!("{} {}", if dry_run { "validated" } else { "applied" }, document_label(document)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_multiple_documents_into_json() {
        let yaml = "apiVersion: appmesh.io/v1\nkind: Namespace\nmetadata:\n  name: team-a\n---\nkind: Role\nmetadata:\n  name: deployer\nrules:\n  - resources: [apps]\n    actions: [view, run]\n";
        let documents = parse_policy_documents(yaml).unwrap();
        assert_eq!(documents.len(), 2);
        assert_eq!(documents[0]["kind"], "Namespace");
        assert_eq!(documents[1]["rules"][0]["actions"], json!(["view", "run"]));
    }

    #[test]
    fn parses_export_wrapper_and_document_arrays() {
        let wrapper = r#"{"revision": 4, "documents": [
            {"apiVersion": "appmesh.io/v1", "kind": "Namespace", "metadata": {"name": "team-a"}},
            {"apiVersion": "appmesh.io/v1", "kind": "Role", "metadata": {"name": "deployer"}, "rules": []}
        ]}"#;
        let documents = parse_policy_documents(wrapper).unwrap();
        assert_eq!(documents.len(), 2);
        assert_eq!(documents[0]["metadata"]["name"], "team-a");
        assert_eq!(documents[1]["kind"], "Role");

        let wrapped_yaml = "revision: 2\ndocuments:\n  - kind: Role\n    metadata:\n      name: deployer\n    rules: []\n";
        assert_eq!(parse_policy_documents(wrapped_yaml).unwrap()[0]["kind"], "Role");

        let array = r#"[{"kind": "Namespace", "metadata": {"name": "team-a"}}]"#;
        assert_eq!(parse_policy_documents(array).unwrap().len(), 1);
    }

    #[test]
    fn accepts_group_documents() {
        let yaml = "kind: Group\nmetadata:\n  name: g-team\nmembers:\n  - alice\n---\nkind: RoleBinding\nmetadata:\n  name: b-team\n  namespace: team-a\nroleRef: deployer\nsubjects:\n  - kind: Group\n    name: g-team\n";
        let documents = parse_policy_documents(yaml).unwrap();
        assert_eq!(documents.len(), 2);
        assert_eq!(documents[0]["kind"], "Group");
        assert_eq!(documents[0]["members"], json!(["alice"]));

        let wrapped_yaml = "revision: 3\ndocuments:\n  - kind: Group\n    metadata:\n      name: g-team\n    members: []\n";
        assert_eq!(parse_policy_documents(wrapped_yaml).unwrap()[0]["kind"], "Group");
    }

    #[test]
    fn rejects_unknown_kinds() {
        for kind in ["Secret", "Deployment"] {
            let yaml = format!("kind: {kind}\nmetadata:\n  name: db\n");
            let error = parse_policy_documents(&yaml).unwrap_err().to_string();
            assert!(error.contains("unknown kind"), "unexpected error: {error}");
        }
    }

    #[test]
    fn rejects_documents_missing_kind_or_name() {
        assert!(parse_policy_documents("metadata:\n  name: team-a\n").is_err());
        assert!(parse_policy_documents("kind: Namespace\nmetadata: {}\n").is_err());
        assert!(parse_policy_documents("---\n").is_err());
    }

    #[test]
    fn status_lines_follow_server_change_actions() {
        let response = json!({
            "changes": [
                {"kind": "Namespace", "name": "team-a", "namespace": "", "action": "create"},
                {"kind": "RoleBinding", "name": "b-team-a", "namespace": "team-a", "action": "unchanged"}
            ]
        });
        assert_eq!(
            apply_status_lines(&response, &[], false),
            vec!["applied Namespace/team-a".to_string(), "unchanged RoleBinding/team-a/b-team-a".to_string()]
        );
        assert_eq!(
            apply_status_lines(&response, &[], true),
            vec!["validated Namespace/team-a".to_string(), "unchanged RoleBinding/team-a/b-team-a".to_string()]
        );

        // Older servers without change detail fall back to the input documents.
        let input = vec![json!({"kind": "Namespace", "metadata": {"name": "team-a"}})];
        assert_eq!(apply_status_lines(&json!({}), &input, false), vec!["applied Namespace/team-a".to_string()]);
    }
}
