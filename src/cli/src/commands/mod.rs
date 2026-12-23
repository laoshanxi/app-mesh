use anyhow::Result;
use serde_json::Value;

use crate::app::Cli;
use crate::output::format;

pub mod apply;
pub mod apps;
pub mod auth;
pub mod authz;
pub mod chat;
pub mod file;
pub mod group;
pub mod namespace;
pub mod run;
pub mod system;
pub mod task;
pub mod workflow;

/// Target namespace for namespace-scoped commands: `-n/--namespace` or `default`.
pub(crate) fn namespace_or_default(cli: &Cli) -> &str {
    cli.namespace.as_deref().filter(|value| !value.is_empty()).unwrap_or("default")
}

/// Print a mutation response, or a confirmation when the server returned no body.
pub(crate) fn print_result_or_message(value: &Value, message: &str) -> Result<()> {
    if value.is_null() || value.as_object().is_some_and(|object| object.is_empty()) {
        eprintln!("{}", message);
        Ok(())
    } else {
        format::print_yaml(value)
    }
}
