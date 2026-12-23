use anyhow::{anyhow, bail, Context, Result};
use appmesh::AppMeshError;
use serde_json::{json, Value};

use super::print_result_or_message;
use crate::app::{Cli, GroupArgs, GroupCommand};
use crate::client::build_client_with_auth;
use crate::output::format;

pub async fn group(cli: &Cli, args: &GroupArgs) -> Result<i32> {
    match &args.command {
        GroupCommand::Ls(_) => {
            let client = build_client_with_auth(cli).await?;
            let value = client.list_groups().await.context("Failed to list groups")?;
            format::print_yaml(&value)?;
        }
        GroupCommand::Create(args) => {
            let client = build_client_with_auth(cli).await?;
            let exists = match client.get_group(&args.name).await {
                Ok(_) => true,
                Err(error) if is_not_found(&error) => false,
                Err(error) => return Err(error).context(format!("Failed to get group '{}'", args.name)),
            };
            ensure_group_absent(&args.name, exists, args.force)?;
            let value = client
                .put_group(&args.name, group_body(&args.name, Vec::new()))
                .await
                .with_context(|| format!("Failed to create group '{}'", args.name))?;
            print_result_or_message(&value, &format!("Group '{}' created.", args.name))?;
        }
        GroupCommand::AddMember(args) => {
            let client = build_client_with_auth(cli).await?;
            let mut members = fetch_group(&client, &args.group).await?;
            if members.iter().any(|member| member == &args.principal) {
                eprintln!("Principal '{}' is already a member of group '{}'.", args.principal, args.group);
                return Ok(0);
            }
            members.push(args.principal.clone());
            let value = client
                .put_group(&args.group, group_body(&args.group, members))
                .await
                .with_context(|| format!("Failed to add '{}' to group '{}'", args.principal, args.group))?;
            print_result_or_message(&value, &format!("Principal '{}' added to group '{}'.", args.principal, args.group))?;
        }
        GroupCommand::RemoveMember(args) => {
            let client = build_client_with_auth(cli).await?;
            let mut members = fetch_group(&client, &args.group).await?;
            let Some(index) = members.iter().position(|member| member == &args.principal) else {
                bail!("Principal '{}' is not a member of group '{}'", args.principal, args.group);
            };
            members.remove(index);
            let value = client
                .put_group(&args.group, group_body(&args.group, members))
                .await
                .with_context(|| format!("Failed to remove '{}' from group '{}'", args.principal, args.group))?;
            print_result_or_message(
                &value,
                &format!("Principal '{}' removed from group '{}'.", args.principal, args.group),
            )?;
        }
        GroupCommand::Get(args) => {
            let client = build_client_with_auth(cli).await?;
            let value =
                client.get_group(&args.name).await.with_context(|| format!("Failed to get group '{}'", args.name))?;
            format::print_yaml(&value)?;
        }
        GroupCommand::Delete(args) => {
            let client = build_client_with_auth(cli).await?;
            let deleted =
                client.delete_group(&args.name).await.with_context(|| format!("Failed to delete group '{}'", args.name))?;
            if deleted {
                eprintln!("Group '{}' deleted.", args.name);
            } else {
                eprintln!("Warning: group '{}' does not exist.", args.name);
            }
        }
    }
    Ok(0)
}

fn is_not_found(error: &AppMeshError) -> bool {
    matches!(error, AppMeshError::RequestFailed { status, .. } if status.as_u16() == 404)
}

fn ensure_group_absent(name: &str, exists: bool, force: bool) -> Result<()> {
    if exists && !force {
        bail!("Group '{}' already exists; use --force to replace it or add members with 'appm group add-member'", name);
    }
    Ok(())
}

async fn fetch_group(client: &appmesh::AppMeshClient, group: &str) -> Result<Vec<String>> {
    let value = client.get_group(group).await.with_context(|| format!("Failed to get group '{}'", group))?;
    let members = value
        .get("members")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("Group '{}' response has no 'members' array", group))?;
    members
        .iter()
        .map(|member| {
            member
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("Group '{}' has a non-string member: {}", group, member))
        })
        .collect::<Result<Vec<_>>>()
}

fn group_body(name: &str, members: Vec<String>) -> Value {
    json!({ "name": name, "members": members })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_requires_overwrite_for_existing_group() {
        assert!(ensure_group_absent("team-a", false, false).is_ok());
        assert!(ensure_group_absent("team-a", true, true).is_ok());
        let error = ensure_group_absent("team-a", true, false).unwrap_err().to_string();
        assert!(error.contains("already exists") && error.contains("--force"), "unexpected error: {error}");
    }

    #[test]
    fn group_body_carries_only_name_and_members() {
        assert_eq!(group_body("team-a", vec!["p1".into()]), json!({"name": "team-a", "members": ["p1"]}));
    }
}
