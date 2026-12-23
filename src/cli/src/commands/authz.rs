use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

use super::{namespace_or_default, print_result_or_message};
use crate::app::{
    AuthArgs, AuthCanArgs, AuthCommand, AuthDenyArgs, AuthEffectiveArgs, AuthGetArgs, AuthLsArgs, AuthRoleBindingArgs, Cli,
};
use crate::client::build_client_with_auth;
use crate::output::format;

pub async fn auth(cli: &Cli, args: &AuthArgs) -> Result<i32> {
    match &args.command {
        AuthCommand::Grant(args) | AuthCommand::Bind(args) => grant(cli, args).await,
        AuthCommand::Deny(args) => deny(cli, args).await,
        AuthCommand::Can(args) => can(cli, args).await,
        AuthCommand::Effective(args) => effective(cli, args).await,
        AuthCommand::Ls(args) => ls(cli, args).await,
        AuthCommand::Get(args) => get(cli, args).await,
    }
}

fn build_subjects(groups: &[String], principals: &[String], services: &[String]) -> Result<Vec<Value>> {
    let mut subjects = Vec::new();
    for group in groups {
        subjects.push(json!({ "kind": "group", "name": group }));
    }
    for principal in principals {
        subjects.push(json!({ "kind": "principal", "name": principal }));
    }
    for service in services {
        subjects.push(json!({ "kind": "service", "name": service }));
    }
    if subjects.is_empty() {
        bail!("At least one subject is required (--group, --principal, or --service)");
    }
    Ok(subjects)
}

/// Derive a stable binding ID from the namespace and binding content so repeated grants are idempotent.
fn binding_id(
    namespace: &str,
    effect: &str,
    role: Option<&str>,
    actions: &[String],
    resources: &[String],
    resource_names: &[String],
    subjects: &[Value],
) -> String {
    let mut canonical = Vec::new();
    canonical.push(format!("namespace={}", namespace));
    if let Some(role) = role {
        canonical.push(format!("role={}", role));
    }
    let mut sorted_actions: Vec<&str> = actions.iter().map(String::as_str).collect();
    sorted_actions.sort_unstable();
    let mut sorted_resources: Vec<&str> = resources.iter().map(String::as_str).collect();
    sorted_resources.sort_unstable();
    let mut sorted_names: Vec<&str> = resource_names.iter().map(String::as_str).collect();
    sorted_names.sort_unstable();
    let mut sorted_subjects: Vec<String> = subjects
        .iter()
        .map(|subject| format!("{}:{}", subject["kind"].as_str().unwrap_or(""), subject["name"].as_str().unwrap_or("")))
        .collect();
    sorted_subjects.sort();
    canonical.push(format!("actions={}", sorted_actions.join(",")));
    canonical.push(format!("resources={}", sorted_resources.join(",")));
    canonical.push(format!("resourceNames={}", sorted_names.join(",")));
    canonical.push(format!("subjects={}", sorted_subjects.join(",")));

    let mut hasher = Sha256::new();
    hasher.update(effect.as_bytes());
    for part in canonical {
        hasher.update(b"\0");
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut suffix = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(suffix, "{:02x}", byte);
    }
    format!("b-{}-{}", effect, suffix)
}

async fn grant(cli: &Cli, args: &AuthRoleBindingArgs) -> Result<i32> {
    let namespace = namespace_or_default(cli);
    let subjects = build_subjects(&args.group, &args.principal, &args.service)?;
    let id = binding_id(namespace, "allow", Some(&args.role), &[], &[], &[], &subjects);
    let body = json!({
        "id": id,
        "namespace": namespace,
        "effect": "allow",
        "role": args.role,
        "subjects": subjects,
    });
    let client = build_client_with_auth(cli).await?;
    let value = client
        .put_namespace_binding(namespace, &id, body)
        .await
        .with_context(|| format!("Failed to grant role '{}' in namespace '{}'", args.role, namespace))?;
    print_result_or_message(&value, &format!("Binding '{}' applied in namespace '{}'.", id, namespace))?;
    Ok(0)
}

async fn deny(cli: &Cli, args: &AuthDenyArgs) -> Result<i32> {
    let namespace = namespace_or_default(cli);
    for resource in &args.resource {
        if resource != "apps" {
            bail!("Invalid resource '{}': expected apps", resource);
        }
    }
    let subjects = build_subjects(&args.group, &args.principal, &args.service)?;
    let id = binding_id(namespace, "deny", None, &args.action, &args.resource, &args.resource_name, &subjects);
    let mut body = json!({
        "id": id,
        "namespace": namespace,
        "effect": "deny",
        "actions": args.action,
        "resources": args.resource,
        "subjects": subjects,
    });
    if !args.resource_name.is_empty() {
        body["resourceNames"] = json!(args.resource_name);
    }
    let client = build_client_with_auth(cli).await?;
    let value = client
        .put_namespace_binding(namespace, &id, body)
        .await
        .with_context(|| format!("Failed to add deny binding in namespace '{}'", namespace))?;
    print_result_or_message(&value, &format!("Deny binding '{}' applied in namespace '{}'.", id, namespace))?;
    Ok(0)
}

async fn can(cli: &Cli, args: &AuthCanArgs) -> Result<i32> {
    let namespace = namespace_or_default(cli);
    let resource = match (&args.resource, &args.app) {
        (Some(resource), None) => resource.clone(),
        (None, Some(app)) => format!("apps/{}", app),
        (Some(_), Some(_)) => bail!("Use either --resource or --app, not both"),
        (None, None) => bail!("Specify --resource <type[/name]> or --app <name>"),
    };
    let client = build_client_with_auth(cli).await?;
    let principal = client.get_current_principal().await.context("Failed to read the current principal")?;
    let subject = principal
        .get("principal_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("Current principal response has no 'principal_id'"))?;
    let decision = client
        .effective_namespace_bindings(namespace, subject, Some(&resource))
        .await
        .with_context(|| format!("Failed to check permission in namespace '{}'", namespace))?;
    let allowed = match decision.get("effective_actions").and_then(Value::as_array) {
        Some(actions) => actions.iter().filter_map(Value::as_str).any(|action| action == args.action),
        None => decision.get("allow").and_then(Value::as_bool).unwrap_or(false),
    };
    println!("{}", if allowed { "allowed" } else { "denied" });
    if let Some(reason) = decision.get("reason").and_then(Value::as_str) {
        println!("reason: {}", reason);
    }
    if let Some(revision) = decision.get("revision") {
        println!("revision: {}", revision);
    }
    Ok(if allowed { 0 } else { 1 })
}

async fn effective(cli: &Cli, args: &AuthEffectiveArgs) -> Result<i32> {
    let namespace = namespace_or_default(cli);
    let client = build_client_with_auth(cli).await?;
    let value = client
        .effective_namespace_bindings(namespace, &args.subject, args.resource.as_deref())
        .await
        .with_context(|| format!("Failed to explain permissions in namespace '{}'", namespace))?;
    format::print_yaml(&value)?;
    Ok(0)
}

async fn ls(cli: &Cli, args: &AuthLsArgs) -> Result<i32> {
    let namespace = namespace_or_default(cli);
    let client = build_client_with_auth(cli).await?;
    let value = match args.resource.as_str() {
        "roles" | "role" => client
            .list_namespace_roles(namespace)
            .await
            .with_context(|| format!("Failed to list roles in namespace '{}'", namespace))?,
        "bindings" | "binding" => client
            .list_namespace_bindings(namespace)
            .await
            .with_context(|| format!("Failed to list bindings in namespace '{}'", namespace))?,
        other => bail!("Unknown resource '{}': expected roles or bindings", other),
    };
    format::print_yaml(&value)?;
    Ok(0)
}

async fn get(cli: &Cli, args: &AuthGetArgs) -> Result<i32> {
    let namespace = namespace_or_default(cli);
    let client = build_client_with_auth(cli).await?;
    let value = match args.resource.as_str() {
        "roles" | "role" => client
            .get_namespace_role(namespace, &args.name)
            .await
            .with_context(|| format!("Failed to get role '{}' in namespace '{}'", args.name, namespace))?,
        "bindings" | "binding" => client
            .get_namespace_binding(namespace, &args.name)
            .await
            .with_context(|| format!("Failed to get binding '{}' in namespace '{}'", args.name, namespace))?,
        other => bail!("Unknown resource '{}': expected roles or bindings", other),
    };
    format::print_yaml(&value)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_id_is_stable_and_order_independent() {
        let subjects_a =
            vec![json!({"kind": "group", "name": "team-a"}), json!({"kind": "principal", "name": "oidc:alice"})];
        let subjects_b = vec![subjects_a[1].clone(), subjects_a[0].clone()];
        let first =
            binding_id("team-a", "deny", None, &["delete".into(), "edit".into()], &["apps".into()], &[], &subjects_a);
        let second =
            binding_id("team-a", "deny", None, &["edit".into(), "delete".into()], &["apps".into()], &[], &subjects_b);
        assert_eq!(first, second);
        assert!(first.starts_with("b-deny-"));
        assert_ne!(first, binding_id("team-a", "deny", None, &["delete".into()], &["apps".into()], &[], &subjects_a));
    }

    #[test]
    fn binding_id_includes_namespace() {
        let subjects = vec![json!({"kind": "group", "name": "team-a"})];
        let team_a = binding_id("team-a", "allow", Some("app-operator"), &[], &[], &[], &subjects);
        let team_b = binding_id("team-b", "allow", Some("app-operator"), &[], &[], &[], &subjects);
        assert_ne!(team_a, team_b);
        assert_eq!(team_a, binding_id("team-a", "allow", Some("app-operator"), &[], &[], &[], &subjects));
    }

    #[test]
    fn subjects_require_at_least_one_and_use_wire_kinds() {
        assert!(build_subjects(&[], &[], &[]).is_err());
        let subjects = build_subjects(&["team-a".into()], &["oidc:alice".into()], &["svc".into()]).unwrap();
        assert_eq!(subjects[0], json!({"kind": "group", "name": "team-a"}));
        assert_eq!(subjects[1], json!({"kind": "principal", "name": "oidc:alice"}));
        assert_eq!(subjects[2], json!({"kind": "service", "name": "svc"}));
    }
}
