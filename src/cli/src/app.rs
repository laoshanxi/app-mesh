use clap::{Parser, Subcommand};
use std::ffi::OsString;
use std::path::PathBuf;

const BUILD_TAG: &str = match option_env!("BUILD_TAG") {
    Some(tag) => tag,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(name = "appm", about = "App Mesh CLI", version = BUILD_TAG)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// Server host URL (default: last used, or wss://127.0.0.1:6063; ws:// when the local daemon runs plaintext)
    #[arg(short = 'H', long = "host-url", global = true)]
    pub host_url: Option<String>,

    /// Local App Mesh installation directory (env: APPMESH_HOME; separate from APPMESH_CLI_HOME)
    #[arg(long = "home", global = true, value_name = "PATH")]
    pub home: Option<PathBuf>,

    /// Forward request to target host
    #[arg(short = 'F', long = "forward-to", global = true)]
    pub forward_to: Option<String>,

    /// CA bundle (PEM) trusted for the Engine's TLS certificate; applies to any
    /// endpoint, including an explicit remote -H, and is remembered at logon
    #[arg(long = "ca-cert", global = true, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Client certificate (PEM) for mutual TLS; applies to any endpoint, including
    /// an explicit remote -H; requires --client-key and is not remembered
    #[arg(long = "client-cert", global = true, value_name = "PATH", requires = "client_key")]
    pub client_cert: Option<PathBuf>,

    /// Client private key (PEM) for mutual TLS; applies to any endpoint, including
    /// an explicit remote -H; requires --client-cert and is not remembered
    #[arg(long = "client-key", global = true, value_name = "PATH", requires = "client_cert")]
    pub client_key: Option<PathBuf>,

    /// Skip Engine TLS certificate verification (insecure; remembered at logon)
    #[arg(long = "no-verify", global = true, conflicts_with = "ca_cert")]
    pub no_verify: bool,

    /// API key id for HMAC request signing (env: APPMESH_API_KEY); requires --api-secret
    #[arg(long = "api-key", global = true, value_name = "KEY_ID")]
    pub api_key: Option<String>,

    /// API key secret for HMAC request signing (env: APPMESH_API_SECRET); never stored.
    /// Use `-` to read one line from stdin and keep the secret out of argv; with
    /// `logon --password-stdin` the secret line comes first, the password second
    #[arg(long = "api-secret", global = true, value_name = "SECRET")]
    pub api_secret: Option<String>,

    /// Namespace for namespaced commands and legacy app requests (default: server default).
    /// Before `add`, -n selects the namespace; after `add`, use --namespace for the namespace
    /// and legacy -n for an application dependency.
    #[arg(short = 'n', long = "namespace", global = true, value_name = "NS")]
    pub namespace: Option<String>,

    /// Enable debug logging
    #[arg(short = 'v', long = "verbose", global = true)]
    pub verbose: bool,
}

pub fn parse_cli_from<I, T>(args: I) -> Cli
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    Cli::parse_from(normalize_add_short_options(args))
}

fn normalize_add_short_options<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut args = args.into_iter().map(Into::into);
    let mut normalized = Vec::new();
    let Some(program) = args.next() else {
        return normalized;
    };
    normalized.push(program);

    let mut in_add = false;
    let mut after_double_dash = false;
    while let Some(arg) = args.next() {
        if after_double_dash {
            normalized.push(arg);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            normalized.push(arg);
            continue;
        }
        if in_add {
            normalized.push(if arg == "-n" { OsString::from("--depends-on") } else { arg });
            continue;
        }
        if arg == "add" || arg == "reg" {
            in_add = true;
            normalized.push(arg);
            continue;
        }

        let takes_value = matches!(
            arg.to_str(),
            Some(
                "-H" | "--host-url"
                    | "--home"
                    | "-F"
                    | "--forward-to"
                    | "--ca-cert"
                    | "--client-cert"
                    | "--client-key"
                    | "--api-key"
                    | "--api-secret"
                    | "-n"
                    | "--namespace"
            )
        );
        normalized.push(arg);
        if takes_value {
            if let Some(value) = args.next() {
                normalized.push(value);
            }
        }
    }
    normalized
}

#[derive(Subcommand)]
pub enum Commands {
    /// Sign in (browser, device, or password login, chosen automatically)
    Logon(LogonArgs),

    /// Revoke tokens when supported and clear the local session
    #[command(alias = "logout")]
    Logoff(LogoffArgs),

    /// Show the current sign-in session and Engine principal
    Loginfo(LoginfoArgs),

    /// Register a new application
    #[command(alias = "reg")]
    Add(Box<AddArgs>),

    /// Remove an application
    #[command(aliases =["remove", "unreg"])]
    Rm(RmArgs),

    /// List applications
    #[command(aliases =["list", "ls"])]
    View(ViewArgs),

    /// Enable applications
    Enable(EnableArgs),

    /// Disable applications
    Disable(DisableArgs),

    /// Restart applications (disable then enable)
    Restart(RestartArgs),

    /// Run a command or application
    Run(RunArgs),

    /// Send a task payload to a running application and print its response
    Task(TaskArgs),

    /// Chat interactively with an llm-agent worker template
    Chat(ChatArgs),

    /// Execute a single remote command
    Exec(ExecArgs),

    /// Interactive remote shell
    Shell(ShellArgs),

    /// Download a remote file
    Get(GetArgs),

    /// Upload a local file
    Put(PutArgs),

    /// Remove a remote file
    Rmfile(RmfileArgs),

    /// Manage host labels
    Label(LabelArgs),

    /// Set log level
    Log(LogArgs),

    /// View server configuration
    Config(ConfigArgs),

    /// Show host resources
    Resource(ResourceArgs),

    /// Show Prometheus metrics
    Metric(MetricArgs),

    /// Manage namespaces
    Namespace(NamespaceArgs),

    /// Manage namespace authorization (roles, bindings, decisions)
    Auth(AuthArgs),

    /// Manage security groups
    Group(GroupArgs),

    /// Apply a declarative policy file
    Apply(ApplyArgs),

    /// Manage workflows
    #[command(alias = "wf")]
    Workflow(WorkflowArgs),
}

// ─── Auth ────────────────────────────────────────────────────────────────────

#[derive(Parser)]
pub struct LogonArgs {
    /// Built-in username; password is read from the TTY prompt, or from standard input with --password-stdin
    #[arg(short = 'u', long = "username", conflicts_with_all =["device", "browser"])]
    pub username: Option<String>,

    /// Use built-in password login and read the password from the TTY prompt
    #[arg(long = "password", conflicts_with_all =["device", "browser", "password_stdin"])]
    pub password: bool,

    /// Read the password from standard input instead of the TTY prompt (implies built-in password login)
    #[arg(long = "password-stdin", conflicts_with_all =["device", "browser"])]
    pub password_stdin: bool,

    /// Use RFC 8628 Device Authorization
    #[arg(long = "device", conflicts_with = "browser")]
    pub device: bool,

    /// Open the system browser and use loopback PKCE
    #[arg(long = "browser", conflicts_with = "device")]
    pub browser: bool,

    /// Optional client route to the authentication service; defaults to the issuer
    #[arg(long = "auth-access-url")]
    pub auth_access_url: Option<String>,

    /// Allow a plain-HTTP issuer and access URL on non-loopback hosts (trusted networks only)
    #[arg(long = "auth-allow-http")]
    pub auth_allow_http: bool,

    /// Maximum seconds to wait for the browser callback when using --browser
    #[arg(long = "login-timeout", default_value_t = 300)]
    pub login_timeout: u64,
}

#[derive(Parser)]
pub struct LogoffArgs {
    /// Clear local state without attempting token revocation
    #[arg(long = "local-only")]
    pub local_only: bool,
}

#[derive(Parser)]
pub struct LoginfoArgs {}

// ─── App Management ──────────────────────────────────────────────────────────

#[derive(Parser)]
pub struct AddArgs {
    /// Application name
    #[arg(short = 'a', long = "app")]
    pub app: Option<String>,

    /// Command with arguments (split on whitespace; use -u/--shell for shell syntax such as pipes and ';')
    #[arg(short = 'c', long = "cmd")]
    pub cmd: Option<String>,

    /// Application description
    #[arg(short = 'd', long = "description")]
    pub description: Option<String>,

    /// Working directory
    #[arg(short = 'w', long = "working-dir")]
    pub working_dir: Option<String>,

    /// Initial enabled state (true=enabled, false=disabled)
    #[arg(short = 's', long = "enabled")]
    pub enabled: Option<bool>,

    /// Enable shell mode
    #[arg(short = 'u', long = "shell")]
    pub shell: bool,

    /// Execute with session login context
    #[arg(short = 'G', long = "session-login")]
    pub session_login: bool,

    /// Health check command
    #[arg(short = 'K', long = "health-check")]
    pub health_check: Option<String>,

    /// Dependencies: start only after each named app is running and healthy
    /// (repeatable: after `add`, legacy -n and --depends-on both select dependencies)
    #[arg(long = "depends-on")]
    pub depends_on: Vec<String>,

    /// Docker image
    #[arg(short = 'I', long = "docker-image")]
    pub docker_image: Option<String>,

    /// Publish a container port: [hostIp:]hostPort:containerPort[/protocol]
    /// (repeatable, docker run -p spelling; requires --docker-image)
    #[arg(long = "docker-port", requires = "docker_image")]
    pub docker_port: Vec<String>,

    /// Bind-mount a volume (repeatable, docker run -v spelling)
    #[arg(long = "docker-volume", requires = "docker_image")]
    pub docker_volume: Vec<String>,

    /// Container network mode: host, bridge, none or a network name
    #[arg(long = "docker-network", requires = "docker_image")]
    pub docker_network: Option<String>,

    /// Attach to existing process ID
    #[arg(short = 'P', long = "pid")]
    pub pid: Option<u32>,

    /// Start time (ISO 8601)
    #[arg(short = 'b', long = "begin-time")]
    pub begin_time: Option<String>,

    /// End time (ISO 8601)
    #[arg(short = 'x', long = "end-time")]
    pub end_time: Option<String>,

    /// Daily start time (e.g., '09:00:00+08')
    #[arg(short = 'S', long = "daily-begin")]
    pub daily_begin: Option<String>,

    /// Daily end time (e.g., '20:00:00+08')
    #[arg(short = 'E', long = "daily-end")]
    pub daily_end: Option<String>,

    /// Start interval (seconds or ISO 8601 duration)
    #[arg(short = 'i', long = "interval")]
    pub interval: Option<String>,

    /// Cron expression schedule (e.g., '0 5 * * * *')
    #[arg(short = 'Y', long = "cron-schedule")]
    pub cron_schedule: Option<String>,

    /// Memory limit in MB
    #[arg(short = 'M', long = "memory-limit")]
    pub memory_limit: Option<u64>,

    /// Total memory+swap limit in MB (must be >= memory)
    #[arg(short = 'V', long = "virtual-memory")]
    pub virtual_memory: Option<u64>,

    /// CPU shares (relative weight, 2-262144)
    #[arg(short = 'C', long = "cpu-shares")]
    pub cpu_shares: Option<i32>,

    /// CPU core limit (fractional, e.g. 0.5); containers map it to NanoCPUs
    #[arg(long = "cpu-cores", value_name = "CORES")]
    pub cpu_cores: Option<f64>,

    /// Number of rotated stdout backup files
    #[arg(short = 'N', long = "stdout-backup-count")]
    pub stdout_backup_count: Option<u32>,

    /// Permission bits
    #[arg(short = 'p', long = "permission")]
    pub permission: Option<u32>,

    /// Metadata (string/JSON, '@' prefix for file)
    #[arg(short = 'm', long = "metadata")]
    pub metadata: Option<String>,

    /// Environment variables (repeatable: -e K=V)
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,

    /// Encrypted environment variables (repeatable: -z K=V)
    #[arg(short = 'z', long = "secret-env")]
    pub secret_env: Vec<String>,

    /// Buffer time for a recurring schedule whose previous run is still
    /// running (e.g. 'PT30S'); stopping an app always SIGKILLs its group
    #[arg(short = 'R', long = "stop-grace-period")]
    pub stop_grace_period: Option<String>,

    /// Exit behavior: restart|standby|keepalive|remove
    #[arg(short = 'Q', long = "exit")]
    pub exit: Option<String>,

    /// Exit code behavior (repeatable: --exit-code-actions CODE:ACTION)
    #[arg(short = 'T', long = "exit-code-actions")]
    pub exit_code_actions: Vec<String>,

    /// Read YAML from stdin ('std') or file
    #[arg(short = 'D', long = "stdin")]
    pub stdin: Option<String>,

    /// Skip confirmation
    #[arg(short = 'f', long = "force")]
    pub force: bool,
}

#[derive(Parser)]
pub struct RmArgs {
    /// Application name (repeatable: -a name1 -a name2)
    #[arg(short = 'a', long = "app", required = true)]
    pub app: Vec<String>,

    /// Skip confirmation
    #[arg(short = 'f', long = "force")]
    pub force: bool,
}

#[derive(Parser)]
pub struct ViewArgs {
    /// Show detailed information
    #[arg(short = 'l', long = "long")]
    pub long: bool,

    /// View application output
    #[arg(short = 'o', long = "show-output")]
    pub show_output: bool,

    /// Display process tree
    #[arg(short = 'P', long = "pstree")]
    pub pstree: bool,

    /// Specific application name
    #[arg(short = 'a', long = "app")]
    pub app: Option<String>,

    /// Specify output log index
    #[arg(short = 'i', long = "log-index")]
    pub log_index: Option<i32>,

    /// Follow output in real-time (with -a), otherwise refresh the list
    #[arg(short = 'f', long = "follow")]
    pub follow: bool,

    /// Output in JSON format
    #[arg(short = 'j', long = "json")]
    pub json: bool,
}

#[derive(Parser)]
pub struct EnableArgs {
    /// Application name (repeatable: -a name1 -a name2)
    #[arg(short = 'a', long = "app")]
    pub app: Vec<String>,

    /// Apply to all applications
    #[arg(short = 'A', long = "all")]
    pub all: bool,
}

#[derive(Parser)]
pub struct DisableArgs {
    /// Application name (repeatable: -a name1 -a name2)
    #[arg(short = 'a', long = "app")]
    pub app: Vec<String>,

    /// Apply to all applications
    #[arg(short = 'A', long = "all")]
    pub all: bool,
}

#[derive(Parser)]
pub struct RestartArgs {
    /// Application name (repeatable: -a name1 -a name2)
    #[arg(short = 'a', long = "app")]
    pub app: Vec<String>,

    /// Apply to all applications
    #[arg(short = 'A', long = "all")]
    pub all: bool,
}

// ─── Execution ───────────────────────────────────────────────────────────────

#[derive(Parser)]
pub struct RunArgs {
    /// Application name (optional, auto-generated if empty)
    #[arg(short = 'a', long = "app")]
    pub app: Option<String>,

    /// Command line to run (split on whitespace; use -u/--shell for shell syntax such as pipes and ';')
    #[arg(short = 'c', long = "cmd")]
    pub cmd: Option<String>,

    /// Application description
    #[arg(short = 'd', long = "description")]
    pub description: Option<String>,

    /// Working directory
    #[arg(short = 'w', long = "working-dir")]
    pub working_dir: Option<String>,

    /// Docker image: run the command inside a container of this image
    #[arg(short = 'I', long = "docker-image")]
    pub docker_image: Option<String>,

    /// Publish a container port: [hostIp:]hostPort:containerPort[/protocol]
    /// (repeatable, docker run -p spelling; requires --docker-image)
    #[arg(long = "docker-port", requires = "docker_image")]
    pub docker_port: Vec<String>,

    /// Bind-mount a volume (repeatable, docker run -v spelling)
    #[arg(long = "docker-volume", requires = "docker_image")]
    pub docker_volume: Vec<String>,

    /// Container network mode: host, bridge, none or a network name
    #[arg(long = "docker-network", requires = "docker_image")]
    pub docker_network: Option<String>,

    /// Metadata input (passed to stdin, '@' for file)
    #[arg(short = 'm', long = "metadata")]
    pub metadata: Option<String>,

    /// Environment variables (repeatable: -e K=V)
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,

    /// Enable shell mode
    #[arg(short = 'u', long = "shell")]
    pub shell: bool,

    /// Execute with session login context
    #[arg(short = 'G', long = "session-login")]
    pub session_login: bool,

    /// Max lifecycle in seconds (or ISO 8601) keeping the finished run readable;
    /// unset lets the daemon remove the run after its default exit grace
    #[arg(short = 'T', long = "lifetime")]
    pub lifetime: Option<String>,

    /// Max wait time (seconds or ISO 8601; >0: poll, <0: wait until exit and print the whole output)
    #[arg(short = 't', long = "timeout", default_value = "172800", allow_hyphen_values = true)]
    pub timeout: String,
}

#[derive(Parser)]
pub struct TaskArgs {
    /// Application name
    pub app: String,

    /// Task payload (text or JSON; '@' reads from a file)
    pub payload: Option<String>,

    /// Seconds to wait for the application's response
    #[arg(short = 't', long = "timeout", default_value_t = 300)]
    pub timeout: i32,
}

#[derive(Parser)]
pub struct ChatArgs {
    /// llm-agent worker template Application to start each session from
    #[arg(short = 'a', long = "app", required = true)]
    pub app: String,

    /// Seconds to wait for each turn's response (1-259200)
    #[arg(short = 't', long = "timeout", default_value_t = 300)]
    pub timeout: i32,

    /// Maximum lifetime of the session worker and run instance, in hours (1-71; a short cleanup grace is added)
    #[arg(long = "max-hours", default_value_t = 8)]
    pub max_hours: u32,

    /// Extra environment variables for the session worker (repeatable: -e K=V)
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,

    /// Send one message and exit instead of starting an interactive session
    #[arg(trailing_var_arg = true)]
    pub message: Vec<String>,
}

#[derive(Parser)]
pub struct ExecArgs {
    /// Enable shell mode
    #[arg(short = 'u', long = "shell")]
    pub shell: bool,

    /// Execute with session login context
    #[arg(short = 'G', long = "session-login")]
    pub session_login: bool,

    /// Max lifecycle in seconds (or ISO 8601) keeping the finished run readable;
    /// unset lets the daemon remove the run after its default exit grace
    #[arg(short = 'T', long = "lifetime")]
    pub lifetime: Option<String>,

    /// Max wait time (seconds or ISO 8601)
    #[arg(short = 't', long = "timeout", default_value = "172800", allow_hyphen_values = true)]
    pub timeout: String,

    /// Retry until success
    #[arg(short = 'r', long = "retry")]
    pub retry: bool,

    /// Environment variables (repeatable: -e K=V)
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,

    /// Command to execute
    #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Parser)]
pub struct ShellArgs {
    /// Execute with session login context
    #[arg(short = 'G', long = "session-login")]
    pub session_login: bool,

    /// Max lifecycle in seconds (or ISO 8601) keeping the finished run readable;
    /// unset lets the daemon remove the run after its default exit grace
    #[arg(short = 'T', long = "lifetime")]
    pub lifetime: Option<String>,

    /// Max wait time (seconds or ISO 8601)
    #[arg(short = 't', long = "timeout", default_value = "172800")]
    pub timeout: String,

    /// Retry until success
    #[arg(short = 'r', long = "retry")]
    pub retry: bool,

    /// Environment variables (repeatable: -e K=V)
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,

    /// Initial command to execute
    #[arg(trailing_var_arg = true)]
    pub command: Vec<String>,
}

// ─── File Operations ─────────────────────────────────────────────────────────

#[derive(Parser)]
pub struct GetArgs {
    /// Remote file path
    #[arg(short = 'r', long = "remote", required = true)]
    pub remote: String,

    /// Local file path
    #[arg(short = 'l', long = "local", required = true)]
    pub local: String,

    /// Apply remote POSIX permissions and ownership to the downloaded file
    #[arg(long = "apply-permissions")]
    pub apply_permissions: bool,
}

#[derive(Parser)]
pub struct PutArgs {
    /// Remote file path
    #[arg(short = 'r', long = "remote", required = true)]
    pub remote: String,

    /// Local file to upload
    #[arg(short = 'l', long = "local", required = true)]
    pub local: String,

    /// Replace the remote file when it already exists
    #[arg(short = 'f', long = "overwrite")]
    pub overwrite: bool,

    /// Send local POSIX permissions and ownership with the uploaded file
    #[arg(long = "apply-permissions")]
    pub apply_permissions: bool,
}

#[derive(Parser)]
pub struct RmfileArgs {
    /// Remote file path
    #[arg(short = 'r', long = "remote", required = true)]
    pub remote: String,
}

// ─── System Management ──────────────────────────────────────────────────────

#[derive(Parser)]
pub struct LabelArgs {
    /// List labels
    #[arg(long = "view")]
    pub view: bool,

    /// Add labels
    #[arg(short = 'a', long = "add")]
    pub add: bool,

    /// Remove labels
    #[arg(short = 'd', long = "delete")]
    pub delete: bool,

    /// Labels (repeatable: -l key=value)
    #[arg(short = 'l', long = "label")]
    pub label: Vec<String>,
}

#[derive(Parser)]
pub struct LogArgs {
    /// Log level: DEBUG, INFO, NOTICE, WARN, ERROR
    #[arg(short = 'L', long = "level", required = true)]
    pub level: String,
}

#[derive(Parser)]
pub struct ConfigArgs {}

#[derive(Parser)]
pub struct ResourceArgs {}

#[derive(Parser)]
pub struct MetricArgs {}

// ─── Namespaces, Authorization, Groups, Apply ───────────────────────────────

#[derive(Parser)]
pub struct NamespaceArgs {
    #[command(subcommand)]
    pub command: NamespaceCommand,
}

#[derive(Subcommand)]
pub enum NamespaceCommand {
    /// List namespaces
    #[command(alias = "list")]
    Ls(NamespaceLsArgs),

    /// Create a namespace
    Create(NamespaceCreateArgs),

    /// Show a namespace
    Describe(NamespaceNameArgs),

    /// Delete a namespace
    Delete(NamespaceDeleteArgs),
}

#[derive(Parser)]
pub struct NamespaceLsArgs {}

#[derive(Parser)]
pub struct NamespaceCreateArgs {
    /// Namespace name
    pub name: String,
}

#[derive(Parser)]
pub struct NamespaceNameArgs {
    /// Namespace name
    pub name: String,
}

#[derive(Parser)]
pub struct NamespaceDeleteArgs {
    /// Namespace name
    pub name: String,

    /// Delete the namespace together with its applications and bindings
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Parser)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub command: AuthCommand,
}

#[derive(Subcommand)]
pub enum AuthCommand {
    /// Grant a role to subjects with an allow binding
    Grant(AuthRoleBindingArgs),

    /// Bind a role to subjects with an allow binding
    Bind(AuthRoleBindingArgs),

    /// Add an explicit deny binding
    Deny(AuthDenyArgs),

    /// Check whether the current principal may perform an action (exit 1 when denied)
    Can(AuthCanArgs),

    /// Explain effective permissions for a subject
    Effective(AuthEffectiveArgs),

    /// List namespace roles or bindings
    #[command(alias = "list")]
    Ls(AuthLsArgs),

    /// Show one namespace role or binding
    Get(AuthGetArgs),
}

#[derive(Parser)]
pub struct AuthRoleBindingArgs {
    /// Role name
    #[arg(long = "role", required = true)]
    pub role: String,

    /// Group subject (repeatable)
    #[arg(long = "group")]
    pub group: Vec<String>,

    /// Principal ID subject (repeatable)
    #[arg(long = "principal")]
    pub principal: Vec<String>,

    /// Service subject (repeatable)
    #[arg(long = "service")]
    pub service: Vec<String>,
}

#[derive(Parser)]
pub struct AuthDenyArgs {
    /// Action to deny (repeatable)
    #[arg(long = "action", required = true)]
    pub action: Vec<String>,

    /// Resource type: apps (repeatable)
    #[arg(long = "resource", required = true)]
    pub resource: Vec<String>,

    /// Resource name to restrict the deny to (repeatable)
    #[arg(long = "resource-name")]
    pub resource_name: Vec<String>,

    /// Group subject (repeatable)
    #[arg(long = "group")]
    pub group: Vec<String>,

    /// Principal ID subject (repeatable)
    #[arg(long = "principal")]
    pub principal: Vec<String>,

    /// Service subject (repeatable)
    #[arg(long = "service")]
    pub service: Vec<String>,
}

#[derive(Parser)]
pub struct AuthCanArgs {
    /// Action to check (e.g. view, run, edit, use)
    #[arg(long = "action", required = true)]
    pub action: String,

    /// Resource type or type/name (e.g. apps or apps/orders-api)
    #[arg(long = "resource")]
    pub resource: Option<String>,

    /// Application name; checks apps/<name>
    #[arg(long = "app")]
    pub app: Option<String>,
}

#[derive(Parser)]
pub struct AuthEffectiveArgs {
    /// Principal ID or group subject
    #[arg(long = "subject", required = true)]
    pub subject: String,

    /// Resource type or type/name to explain
    #[arg(long = "resource")]
    pub resource: Option<String>,
}

#[derive(Parser)]
pub struct AuthLsArgs {
    /// Resource to list: roles or bindings
    #[arg(value_parser = ["roles", "role", "bindings", "binding"])]
    pub resource: String,
}

#[derive(Parser)]
pub struct AuthGetArgs {
    /// Resource to show: roles or bindings
    #[arg(value_parser = ["roles", "role", "bindings", "binding"])]
    pub resource: String,

    /// Role name or binding ID
    pub name: String,
}

#[derive(Parser)]
pub struct GroupArgs {
    #[command(subcommand)]
    pub command: GroupCommand,
}

#[derive(Subcommand)]
pub enum GroupCommand {
    /// List groups
    #[command(alias = "list")]
    Ls(GroupLsArgs),

    /// Create an empty group
    Create(GroupCreateArgs),

    /// Add a principal to a group
    AddMember(GroupMemberArgs),

    /// Remove a principal from a group
    RemoveMember(GroupMemberArgs),

    /// Show a group
    Get(GroupNameArgs),

    /// Delete a group
    #[command(alias = "rm")]
    Delete(GroupNameArgs),
}

#[derive(Parser)]
pub struct GroupLsArgs {}

#[derive(Parser)]
pub struct GroupCreateArgs {
    /// Group name
    pub name: String,

    /// Replace an existing group and clear its members
    #[arg(short = 'f', long = "force")]
    pub force: bool,
}

#[derive(Parser)]
pub struct GroupNameArgs {
    /// Group name
    pub name: String,
}

#[derive(Parser)]
pub struct GroupMemberArgs {
    /// Group name
    pub group: String,

    /// Principal ID
    pub principal: String,
}

#[derive(Parser)]
pub struct ApplyArgs {
    /// Declarative policy file (multi-document YAML)
    #[arg(short = 'f', long = "file", required = true)]
    pub file: String,

    /// Validate and report without applying
    #[arg(long = "dry-run")]
    pub dry_run: bool,
}

// ─── Workflow Management ───────────────────────────────────────────────────

#[derive(Parser)]
pub struct WorkflowArgs {
    #[command(subcommand)]
    pub command: WorkflowCommand,
}

#[derive(Subcommand)]
pub enum WorkflowCommand {
    /// Register a workflow from a YAML file
    Add(WorkflowAddArgs),

    /// Show a workflow definition
    Get(WorkflowGetArgs),

    /// List all registered workflows
    #[command(alias = "ls")]
    List(WorkflowListArgs),

    /// Remove a workflow
    #[command(alias = "remove")]
    Rm(WorkflowRmArgs),

    /// Trigger a workflow run
    Run(WorkflowRunArgs),

    /// List run history for a workflow
    Runs(WorkflowRunsArgs),

    /// View workflow run flow log
    Logs(WorkflowLogsArgs),

    /// View step stdout output
    Output(WorkflowOutputArgs),

    /// Cancel a running workflow
    Cancel(WorkflowCancelArgs),

    /// Re-run a previous workflow run with the same inputs
    Rerun(WorkflowRerunArgs),

    /// Show detailed run status (per-job/step breakdown)
    Detail(WorkflowDetailArgs),

    /// Show input parameters for a workflow
    Inputs(WorkflowInputsArgs),
}

#[derive(Parser)]
pub struct WorkflowAddArgs {
    /// Path to workflow YAML file
    #[arg(short = 'f', long = "file", required = true)]
    pub file: String,
}

#[derive(Parser)]
pub struct WorkflowGetArgs {
    /// Workflow name
    #[arg(required = true)]
    pub name: String,
}

#[derive(Parser)]
pub struct WorkflowListArgs {}

#[derive(Parser)]
pub struct WorkflowRmArgs {
    /// Workflow name
    #[arg(required = true)]
    pub name: String,
}

#[derive(Parser)]
pub struct WorkflowRunArgs {
    /// Workflow name
    #[arg(required = true)]
    pub name: String,

    /// Input values (repeatable: -e key=value)
    #[arg(short = 'e', long = "input")]
    pub input: Vec<String>,

    /// Follow output in real-time
    #[arg(short = 'f', long = "follow")]
    pub follow: bool,
}

#[derive(Parser)]
pub struct WorkflowRunsArgs {
    /// Workflow name
    #[arg(required = true)]
    pub name: String,
}

pub type WorkflowLogsArgs = WorkflowRunRef;

#[derive(Parser)]
pub struct WorkflowOutputArgs {
    /// Workflow name
    #[arg(short = 'w', long = "workflow", required = true)]
    pub workflow: String,

    /// Run ID
    #[arg(required = true)]
    pub run_id: String,

    /// Job name
    #[arg(short = 'j', long = "job", required = true)]
    pub job: String,

    /// Step name
    #[arg(short = 's', long = "step", required = true)]
    pub step: String,

    /// Byte offset to start reading from (0 by default)
    #[arg(long = "position")]
    pub position: Option<i64>,

    /// Maximum number of bytes to read (to the end by default)
    #[arg(long = "limit")]
    pub limit: Option<i64>,

    /// Read only the last N bytes of the log
    #[arg(long = "tail")]
    pub tail: Option<i64>,
}

/// Shared args for commands that operate on a specific workflow run.
#[derive(Parser)]
pub struct WorkflowRunRef {
    /// Workflow name
    #[arg(short = 'w', long = "workflow", required = true)]
    pub workflow: String,

    /// Run ID
    #[arg(required = true)]
    pub run_id: String,
}

pub type WorkflowCancelArgs = WorkflowRunRef;
pub type WorkflowRerunArgs = WorkflowRunRef;
pub type WorkflowDetailArgs = WorkflowRunRef;

#[derive(Parser)]
pub struct WorkflowInputsArgs {
    /// Workflow name
    #[arg(required = true)]
    pub name: String,
}
