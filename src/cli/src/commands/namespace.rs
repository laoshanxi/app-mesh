use anyhow::{Context, Result};

use super::print_result_or_message;
use crate::app::{Cli, NamespaceArgs, NamespaceCommand};
use crate::client::build_client_with_auth;
use crate::output::format;

pub async fn namespace(cli: &Cli, args: &NamespaceArgs) -> Result<i32> {
    match &args.command {
        NamespaceCommand::Ls(_) => {
            let client = build_client_with_auth(cli).await?;
            let value = client.list_namespaces().await.context("Failed to list namespaces")?;
            format::print_yaml(&value)?;
        }
        NamespaceCommand::Create(args) => {
            let client = build_client_with_auth(cli).await?;
            let value = client
                .create_namespace(&args.name)
                .await
                .with_context(|| format!("Failed to create namespace '{}'", args.name))?;
            print_result_or_message(&value, &format!("Namespace '{}' created.", args.name))?;
        }
        NamespaceCommand::Describe(args) => {
            let client = build_client_with_auth(cli).await?;
            let value = client
                .describe_namespace(&args.name)
                .await
                .with_context(|| format!("Failed to describe namespace '{}'", args.name))?;
            format::print_yaml(&value)?;
        }
        NamespaceCommand::Delete(args) => {
            let client = build_client_with_auth(cli).await?;
            let deleted = client
                .delete_namespace(&args.name, args.force)
                .await
                .with_context(|| format!("Failed to delete namespace '{}'", args.name))?;
            if deleted {
                eprintln!("Namespace '{}' deleted.", args.name);
            } else {
                eprintln!("Warning: namespace '{}' does not exist.", args.name);
            }
        }
    }
    Ok(0)
}
