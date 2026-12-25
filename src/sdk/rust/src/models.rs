// models.rs

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

use crate::client_http::AppMeshClient;
use crate::error::AppMeshError;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

/// Application permission level for RBAC
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum Permission {
    Deny = 1,
    Read = 2,
    Write = 3,
}

/// Exit behavior action when a process terminates
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitAction {
    Restart,
    Standby,
    Keepalive,
    Remove,
    /// An exit behavior this SDK version does not know; the original string is
    /// preserved so a newer daemon never breaks deserialization.
    Unknown(String),
}

impl ExitAction {
    /// Returns the wire string for this exit action.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Restart => "restart",
            Self::Standby => "standby",
            Self::Keepalive => "keepalive",
            Self::Remove => "remove",
            Self::Unknown(other) => other,
        }
    }
}

impl Serialize for ExitAction {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ExitAction {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.to_lowercase().as_str() {
            "restart" => Ok(Self::Restart),
            "standby" => Ok(Self::Standby),
            "keepalive" => Ok(Self::Keepalive),
            "remove" => Ok(Self::Remove),
            _ => Ok(Self::Unknown(s)),
        }
    }
}

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Result of a completed run: exit code and captured stdout tail.
pub struct AppOutput {
    pub status_code: u16,
    pub output: String,
    /// Next stdout cursor (`X-Output-Position` header); `None` when the daemon
    /// reported no new output.
    pub output_position: Option<i64>,
    pub exit_code: Option<i32>,
}

/// Handle for an asynchronous application run started via [`AppMeshClient::run_app_nowait`].
/// Call [`AppRun::wait`] to await completion.
#[derive(Debug, Clone)]
pub struct AppRun {
    pub(crate) client: Arc<AppMeshClient>,
    pub app_name: String,
    pub proc_uid: String,
    /// Forwarding target captured when the run was started; [`AppMeshClient::wait_for_run`]
    /// temporarily pins the client to it so polling keeps talking to the same cluster node.
    pub(crate) forward_to: Option<String>,
}

impl AppRun {
    /// Wait for this async run to finish through the originating client; see
    /// [`AppMeshClient::wait_for_run`] for the full result semantics.
    /// Returns the process exit code on success, or `None` on caller-side timeout.
    pub async fn wait(&self, stdout_handler: OutputHandler, timeout: i32) -> Result<Option<i32>, AppMeshError> {
        self.client.wait_for_run(self, stdout_handler, timeout).await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Action taken when a process exits (standby, keepalive, restart, remove).
pub struct Behavior {
    /// Default exit behavior (wire field `exit`): restart | standby | keepalive | remove.
    #[serde(rename = "exit")]
    pub default_action: Option<ExitAction>,
    pub exit_code_actions: Option<HashMap<String, String>>,
}

impl Behavior {
    /// Set the default exit behavior
    pub fn set_exit_behavior(&mut self, action: ExitAction) {
        self.default_action = Some(action);
    }

    /// Map a specific exit code to a behavior action
    pub fn set_exit_code_action(&mut self, exit_code: i32, action: ExitAction) {
        self.exit_code_actions.get_or_insert_with(HashMap::new).insert(exit_code.to_string(), action.as_str().to_string());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Daily availability window (wire field `daily_limitation`). Values are seconds
/// after UTC midnight; the daemon reads them modulo one day.
pub struct DailyWindow {
    /// Window start, seconds after UTC midnight.
    pub daily_start: Option<u64>,
    /// Window end, seconds after UTC midnight.
    pub daily_end: Option<u64>,
}

impl DailyWindow {
    /// Set the daily active range; values are seconds after UTC midnight, NOT epoch timestamps.
    pub fn set_daily_range(&mut self, start: u64, end: u64) {
        self.daily_start = Some(start);
        self.daily_end = Some(end);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// CPU shares and memory limits applied to the process or container.
pub struct ResourceLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_shares: Option<i32>,
    /// CPU core limit (fractional, wire field `cpu`); containers map it to NanoCPUs.
    #[serde(rename = "cpu", skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    /// Total virtual memory cap in MiB (wire field `memory_virt_mb`).
    #[serde(rename = "memory_virt_mb", skip_serializing_if = "Option::is_none")]
    pub memory_total_mb: Option<u64>,
}

/// Comprehensive application configuration.
///
/// Use [`ApplicationBuilder`] for ergonomic construction:
/// ```no_run
/// use appmesh::{Application, ExitAction, Permission};
///
/// let app = Application::builder("myapp")
///     .command("/bin/echo hello")
///     .shell(true)
///     .exit_behavior(ExitAction::Restart)
///     .build();
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Application {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shell: Option<bool>,
    /// Whether to run in a login shell (wire field `session_login`), inheriting
    /// the user's full login environment.
    #[serde(rename = "session_login", skip_serializing_if = "Option::is_none")]
    pub login_shell: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Stdin wiring: `"pipe"` keeps the daemon-side write end open for
    /// `send_input`; unset (default) uses /dev/null or the metadata launch file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker_image: Option<String>,
    /// Container port publishings, docker run -p spelling: "[hostIp:]hostPort:containerPort[/protocol]".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker_ports: Option<Vec<String>>,
    /// Container bind mounts, docker run -v spelling.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker_volumes: Option<Vec<String>>,
    /// Container network mode (host, bridge, none or a network name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker_network: Option<String>,
    /// Number of rotated stdout files kept on disk; the response-only produced
    /// count is `stdout_file_count`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_backup_count: Option<u32>,
    /// App validity window start (wire field `start_time`): epoch timestamp from
    /// which the app may start.
    #[serde(rename = "start_time", skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<u64>,
    /// App validity window end (wire field `end_time`): epoch timestamp after
    /// which the app no longer starts.
    #[serde(rename = "end_time", skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// Start interval: integer seconds or ISO 8601 duration string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    /// Cron expression schedule (mutually exclusive with `interval`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cron_schedule: Option<String>,
    /// Daily availability window (wire field `daily_limitation`); values are
    /// seconds after UTC midnight.
    #[serde(rename = "daily_limitation", skip_serializing_if = "Option::is_none")]
    pub daily_window: Option<DailyWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_grace_period: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_check_cmd: Option<String>,
    /// Dependency names; each must be registered, enabled, running, and healthy
    /// before this application starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depends_on: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior: Option<Behavior>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Resource limits (wire field `resource_limit`).
    #[serde(rename = "resource_limit", skip_serializing_if = "Option::is_none")]
    pub resource_limits: Option<ResourceLimits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub register_time: Option<u64>,
    /// Number of times started (wire field `starts`).
    #[serde(rename = "starts", skip_serializing_if = "Option::is_none")]
    pub start_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_principal_id: Option<String>,
    /// Response-only human label for the owner. Authorization always uses
    /// `owner_principal_id`; the daemon ignores this mutable value in requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    /// Present only in daemon responses (omitted by `AsJson` when unset).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_user: Option<String>,
    /// True only for daemon-managed system applications.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<bool>,
    /// Startup phase name; the daemon omits the default ("normal") phase.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub startup_phase: Option<String>,
    /// Process OS user name (wire field `pid_user`); distinct from the owning principal.
    #[serde(rename = "pid_user", skip_serializing_if = "Option::is_none")]
    pub process_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pstree: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// Process-tree memory usage in bytes (wire field `memory`).
    #[serde(rename = "memory", skip_serializing_if = "Option::is_none")]
    pub memory_usage: Option<u64>,
    /// Process-tree CPU usage in percent; can exceed 100 on multi-core (wire field `cpu`).
    #[serde(rename = "cpu", skip_serializing_if = "Option::is_none")]
    pub cpu_usage: Option<f64>,
    /// Open file descriptor count of the process tree (wire field `fd`).
    #[serde(rename = "fd", skip_serializing_if = "Option::is_none")]
    pub fd_count: Option<u32>,
    /// Response-only: count of rotated stdout output files on disk; the
    /// configured retention is `stdout_backup_count`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_file_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_start_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Response-only: dependencies not yet satisfied at the last scheduler pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_start_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<u32>,
    /// Last process exit code (wire field `return_code`).
    #[serde(rename = "return_code", skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Event Subscription Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
/// One subscribed application event (status change, output, exit).
pub struct AppEvent {
    pub subscription_id: String,
    pub event_type: String,
    pub app_name: String,
    pub timestamp: i64,
    pub sequence: u64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Handle of a subscription started with the event stream.
pub struct SubscriptionResult {
    pub subscription_id: String,
    pub app_name: String,
    pub events: Vec<String>,
}

// ---------------------------------------------------------------------------
// Output Handler
// ---------------------------------------------------------------------------

/// Callback for incremental stdout output.
/// Parameters: (data, position) where data is the text chunk and position is the byte offset.
pub type OutputFn = Arc<dyn Fn(&str, i64) + Send + Sync>;

/// Optional [`OutputFn`]; `None` discards output.
pub type OutputHandler = Option<OutputFn>;

/// Pre-built OutputHandler that prints data to stdout.
pub fn print_output_handler() -> OutputHandler {
    Some(Arc::new(|data: &str, _position: i64| {
        print!("{}", data);
        use std::io::Write;
        std::io::stdout().flush().ok();
    }))
}

impl Application {
    /// Create a builder pre-populated with the application name.
    pub fn builder(name: &str) -> ApplicationBuilder {
        ApplicationBuilder { app: Application { name: Some(name.to_string()), ..Default::default() } }
    }
}

// ---------------------------------------------------------------------------
// ApplicationBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for constructing [`Application`] instances.
pub struct ApplicationBuilder {
    app: Application,
}

impl ApplicationBuilder {
    /// Sets the command line to execute.
    pub fn command(mut self, cmd: &str) -> Self {
        self.app.command = Some(cmd.to_string());
        self
    }

    /// Runs the command through a shell when `true`.
    pub fn shell(mut self, shell: bool) -> Self {
        self.app.shell = Some(shell);
        self
    }

    /// Marks the app as an interactive login session (wire field `session_login`).
    pub fn login_shell(mut self, enabled: bool) -> Self {
        self.app.login_shell = Some(enabled);
        self
    }

    /// Sets the free-form description shown in listings.
    pub fn description(mut self, desc: &str) -> Self {
        self.app.description = Some(desc.to_string());
        self
    }

    /// Attaches a JSON document as application metadata.
    pub fn metadata(mut self, meta: serde_json::Value) -> Self {
        self.app.metadata = Some(meta);
        self
    }

    /// Sets the stdin wiring: `"pipe"` lets `send_input` drive the process while it runs.
    pub fn stdin(mut self, mode: &str) -> Self {
        self.app.stdin = Some(mode.to_string());
        self
    }

    /// Sets the working directory for the process.
    pub fn working_dir(mut self, dir: &str) -> Self {
        self.app.working_dir = Some(dir.to_string());
        self
    }

    /// Runs the app as a container from this image instead of a host process.
    pub fn docker_image(mut self, image: &str) -> Self {
        self.app.docker_image = Some(image.to_string());
        self
    }

    /// Publishes container ports, docker run -p spelling: "[hostIp:]hostPort:containerPort[/protocol]".
    pub fn docker_ports(mut self, ports: Vec<String>) -> Self {
        self.app.docker_ports = Some(ports);
        self
    }

    /// Bind-mounts volumes, docker run -v spelling.
    pub fn docker_volumes(mut self, volumes: Vec<String>) -> Self {
        self.app.docker_volumes = Some(volumes);
        self
    }

    /// Sets the container network mode (host, bridge, none or a network name).
    pub fn docker_network(mut self, network: &str) -> Self {
        self.app.docker_network = Some(network.to_string());
        self
    }

    /// Number of rotated stdout files kept on disk.
    pub fn stdout_backup_count(mut self, num: u32) -> Self {
        self.app.stdout_backup_count = Some(num);
        self
    }

    /// Set the start interval (integer seconds or ISO 8601 duration).
    pub fn interval(mut self, interval: &str) -> Self {
        self.app.interval = Some(interval.to_string());
        self
    }

    /// Set a cron expression schedule.
    pub fn cron_schedule(mut self, expr: &str) -> Self {
        self.app.cron_schedule = Some(expr.to_string());
        self
    }

    /// Delay between SIGTERM and SIGKILL when stopping.
    pub fn stop_grace_period(mut self, period: &str) -> Self {
        self.app.stop_grace_period = Some(period.to_string());
        self
    }

    /// Command used to probe application health.
    pub fn health_check_cmd(mut self, cmd: &str) -> Self {
        self.app.health_check_cmd = Some(cmd.to_string());
        self
    }

    /// Set the dependency names (continuously scheduled applications only).
    pub fn depends_on(mut self, names: Vec<String>) -> Self {
        self.app.depends_on = Some(names);
        self
    }

    /// Set the app availability window (epoch timestamps).
    pub fn valid_time(mut self, start: u64, end: u64) -> Self {
        self.app.valid_from = Some(start);
        self.app.valid_until = Some(end);
        self
    }

    /// Set a plain-text environment variable.
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.app.env.get_or_insert_with(HashMap::new).insert(key.to_string(), value.to_string());
        self
    }

    /// Set an encrypted (secure) environment variable.
    pub fn secret_env(mut self, key: &str, value: &str) -> Self {
        self.app.secret_env.get_or_insert_with(HashMap::new).insert(key.to_string(), value.to_string());
        self
    }

    /// Set RBAC permission (encoded as `others_permission * 10 + group_permission`:
    /// ones digit = group, tens digit = others — matches the daemon's `checkOwnerPermission`).
    pub fn permission(mut self, group: Permission, others: Permission) -> Self {
        self.app.permission = Some(others as u32 * 10 + group as u32);
        self
    }

    /// Set the default exit behavior.
    pub fn exit_behavior(mut self, action: ExitAction) -> Self {
        self.app
            .behavior
            .get_or_insert(Behavior { default_action: None, exit_code_actions: None })
            .set_exit_behavior(action);
        self
    }

    /// Map a specific exit code to a behavior action.
    pub fn exit_code_action(mut self, exit_code: i32, action: ExitAction) -> Self {
        self.app
            .behavior
            .get_or_insert(Behavior { default_action: None, exit_code_actions: None })
            .set_exit_code_action(exit_code, action);
        self
    }

    /// Set the daily availability window; values are seconds after UTC midnight, NOT epoch timestamps.
    pub fn daily_range(mut self, start: u64, end: u64) -> Self {
        self.app.daily_window.get_or_insert(DailyWindow { daily_start: None, daily_end: None }).set_daily_range(start, end);
        self
    }

    /// Set resource limits. A CPU core limit set earlier by [`Self::cpu_cores`] is preserved.
    pub fn resource_limits(mut self, cpu_shares: Option<i32>, memory_mb: Option<u64>, memory_total_mb: Option<u64>) -> Self {
        let cpu_cores = self.app.resource_limits.as_ref().and_then(|limits| limits.cpu_cores);
        self.app.resource_limits = Some(ResourceLimits { cpu_shares, cpu_cores, memory_mb, memory_total_mb });
        self
    }

    /// Set the fractional CPU core limit (wire field `cpu`); containers map it to NanoCPUs.
    pub fn cpu_cores(mut self, cpu_cores: f64) -> Self {
        self.app
            .resource_limits
            .get_or_insert(ResourceLimits {
                cpu_shares: None,
                cpu_cores: None,
                memory_mb: None,
                memory_total_mb: None,
            })
            .cpu_cores = Some(cpu_cores);
        self
    }

    /// Consume the builder and return the finished [`Application`].
    pub fn build(self) -> Application {
        self.app
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_action_known_variants_round_trip() {
        for (text, action) in [
            ("restart", ExitAction::Restart),
            ("standby", ExitAction::Standby),
            ("keepalive", ExitAction::Keepalive),
            ("remove", ExitAction::Remove),
        ] {
            assert_eq!(serde_json::from_str::<ExitAction>(&format!("\"{}\"", text)).unwrap(), action);
            assert_eq!(serde_json::to_string(&action).unwrap(), format!("\"{}\"", text));
        }
        // The daemon accepts case-insensitive values.
        assert_eq!(serde_json::from_str::<ExitAction>("\"Restart\"").unwrap(), ExitAction::Restart);
    }

    #[test]
    fn exit_action_unknown_variant_is_preserved() {
        // Forward compatibility: a daemon that adds one exit behavior must not
        // fail every get_app/list_apps/register_app call in this SDK.
        let action: ExitAction = serde_json::from_str("\"deferred\"").unwrap();
        assert_eq!(action, ExitAction::Unknown("deferred".to_string()));
        assert_eq!(serde_json::to_string(&action).unwrap(), "\"deferred\"");
    }

    #[test]
    fn renamed_fields_serialize_under_wire_names() {
        // SDK field names diverge from the REST wire names (Python `_WIRE_NAMES`);
        // serde renames must keep the wire contract unchanged in both directions.
        let app = Application {
            login_shell: Some(true),
            daily_window: Some(DailyWindow { daily_start: Some(3600), daily_end: Some(7200) }),
            resource_limits: Some(ResourceLimits {
                cpu_shares: Some(1024),
                cpu_cores: None,
                memory_mb: Some(512),
                memory_total_mb: None,
            }),
            process_user: Some("daemon".into()),
            valid_from: Some(1000),
            valid_until: Some(2000),
            start_count: Some(3),
            memory_usage: Some(4096),
            cpu_usage: Some(150.0),
            fd_count: Some(12),
            exit_code: Some(-2),
            behavior: Some(Behavior { default_action: Some(ExitAction::Restart), exit_code_actions: None }),
            ..Default::default()
        };
        let json: serde_json::Value = serde_json::to_value(&app).unwrap();
        assert_eq!(json["session_login"], true);
        assert_eq!(json["daily_limitation"]["daily_start"], 3600);
        assert_eq!(json["resource_limit"]["memory_mb"], 512);
        assert_eq!(json["pid_user"], "daemon");
        assert_eq!(json["start_time"], 1000);
        assert_eq!(json["end_time"], 2000);
        assert_eq!(json["starts"], 3);
        assert_eq!(json["memory"], 4096);
        assert_eq!(json["cpu"], 150.0);
        assert_eq!(json["fd"], 12);
        assert_eq!(json["return_code"], -2);
        assert_eq!(json["behavior"]["exit"], "restart");

        let back: Application = serde_json::from_value(json).unwrap();
        assert_eq!(back.login_shell, Some(true));
        assert_eq!(back.daily_window.unwrap().daily_end, Some(7200));
        assert_eq!(back.resource_limits.unwrap().cpu_shares, Some(1024));
        assert_eq!(back.process_user, Some("daemon".into()));
        assert_eq!(back.valid_from, Some(1000));
        assert_eq!(back.valid_until, Some(2000));
        assert_eq!(back.start_count, Some(3));
        assert_eq!(back.memory_usage, Some(4096));
        assert_eq!(back.cpu_usage, Some(150.0));
        assert_eq!(back.fd_count, Some(12));
        assert_eq!(back.exit_code, Some(-2));
        assert_eq!(back.behavior.unwrap().default_action, Some(ExitAction::Restart));
    }
}

#[cfg(test)]
mod resource_limits_tests {
    use super::*;

    #[test]
    fn unset_resource_limit_fields_are_omitted() {
        // The daemon treats a present null member as "specified", so None fields
        // must be absent from the JSON rather than serialized as null.
        let app = Application {
            resource_limits: Some(ResourceLimits {
                cpu_shares: Some(100),
                cpu_cores: None,
                memory_mb: None,
                memory_total_mb: None,
            }),
            ..Default::default()
        };
        let json: serde_json::Value = serde_json::to_value(&app).unwrap();
        let rl = &json["resource_limit"];
        assert_eq!(rl["cpu_shares"], 100);
        assert!(rl.get("memory_mb").is_none());
        assert!(rl.get("memory_virt_mb").is_none());
        assert!(rl.get("cpu").is_none());
    }

    #[test]
    fn cpu_cores_builder_writes_the_cpu_wire_field() {
        let app = Application::builder("web")
            .docker_image("nginx:1.27")
            .command("nginx -g 'daemon off;'")
            .resource_limits(Some(1024), None, None)
            .cpu_cores(0.5)
            .build();
        let json: serde_json::Value = serde_json::to_value(&app).unwrap();
        assert_eq!(json["resource_limit"]["cpu"], 0.5);
        assert_eq!(json["resource_limit"]["cpu_shares"], 1024);

        // Builder call order must not silently drop the CPU core limit.
        let reversed = Application::builder("web")
            .cpu_cores(0.5)
            .resource_limits(Some(1024), None, None)
            .build();
        let reversed_json: serde_json::Value = serde_json::to_value(&reversed).unwrap();
        assert_eq!(reversed_json["resource_limit"]["cpu"], 0.5);
        assert_eq!(reversed_json["resource_limit"]["cpu_shares"], 1024);
    }
}
