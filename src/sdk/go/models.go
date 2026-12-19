package appmesh

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/rs/xid"
	"github.com/vmihailenco/msgpack/v5"
)

// Client-facing defaults.
const (
	DefaultHTTPURI            = "https://127.0.0.1:6060"
	DefaultTCPURI             = "127.0.0.1:6062"
	DefaultWSSURI             = "https://127.0.0.1:6063"
	DefaultTokenExpireSeconds = 7 * (60 * 60 * 24) // default 7 day(s)
)

// Internal wire-protocol constants (headers and user agents).
const (
	userAgentHeaderName  = "User-Agent"
	userAgent            = "appmesh/golang"
	userAgentTCP         = "appmesh/golang/tcp"
	userAgentWSS         = "appmesh/golang/wss"
	headerSendFileSocket = "X-Send-File-Socket"
	headerRecvFileSocket = "X-Recv-File-Socket"
	headerFilePath       = "X-File-Path"
	headerFileOverwrite  = "X-File-Overwrite"
	headerFileMode       = "X-File-Mode"
	headerFileUser       = "X-File-User"
	headerFileGroup      = "X-File-Group"
	headerTargetHost     = "X-Target-Host"
	headerInputClose     = "X-Input-Close"
	headerAuthorization  = "Authorization"
	headerBearerSpace    = "Bearer "
	headerExitCode       = "X-Exit-Code"
	headerOutputPosition = "X-Output-Position"
	headerSubscriptionId = "X-Subscription-Id"
	headerProcessKey     = "X-AppMesh-Process-Key"
	headerNamespace      = "X-AppMesh-Namespace"
)

// Platform-aware default SSL paths.
var (
	defaultSSLDir            string
	DefaultClientCertFile    string
	DefaultClientCertKeyFile string
	DefaultCAFile            string
)

func init() {
	if runtime.GOOS == "windows" {
		defaultSSLDir = "c:/local/appmesh/ssl"
	} else {
		defaultSSLDir = "/opt/appmesh/ssl"
	}

	DefaultClientCertFile = filepath.Join(defaultSSLDir, "client.pem")
	DefaultClientCertKeyFile = filepath.Join(defaultSSLDir, "client-key.pem")
	DefaultCAFile = filepath.Join(defaultSSLDir, "ca.pem")
}

// Application represents the application configuration and status.
type Application struct {
	// Main definition
	Name             string  `json:"name"`
	OwnerPrincipalID *string `json:"owner_principal_id,omitempty"`
	// OwnerDisplayName is response-only presentation data; authorization uses OwnerPrincipalID.
	OwnerDisplayName *string `json:"owner_display_name,omitempty"`
	Permission       *int    `json:"permission"`
	ShellMode        *bool   `json:"shell"`
	// LoginShell runs the app in a login shell, inheriting the user's full login
	// environment (JSON tag "session_login" is wire-fixed).
	LoginShell     *bool   `json:"session_login"`
	Command        *string `json:"command"`
	Description    *string `json:"description"`
	WorkingDir     *string `json:"working_dir"`
	HealthCheckCMD *string `json:"health_check_cmd"`
	// DependsOn lists app names that must be running and healthy before this
	// app starts (continuously scheduled apps only).
	DependsOn []string `json:"depends_on,omitempty"`
	// Enabled is nil-able so an unset value is omitted: the daemon then keeps its
	// default (a registered application starts enabled), like the other SDKs.
	Enabled *bool `json:"enabled,omitempty"`
	// StdoutBackupCount is the rotation retention: how many rotated stdout files to keep (see StdoutFileCount).
	StdoutBackupCount *int             `json:"stdout_backup_count"`
	Metadata          *json.RawMessage `json:"metadata,omitempty"`
	// Stdin selects the stdin wiring: empty (default) /dev/null or metadata
	// launch file; "pipe" keeps the write end open for SendInput.
	Stdin *string `json:"stdin,omitempty"`

	// Time
	ValidFrom     *int64 `json:"start_time"`
	ValidUntil    *int64 `json:"end_time"`
	LastStartTime *int64 `json:"last_start_time"`
	LastExitTime  *int64 `json:"last_exit_time"`
	NextStartTime *int64 `json:"next_start_time"`
	RegisterTime  *int64 `json:"register_time"`

	StopGracePeriod *string   `json:"stop_grace_period"`
	Behavior        *Behavior `json:"behavior"`
	// Short running definition
	// Interval schedules the app periodically: integer seconds or a duration string.
	Interval *string `json:"interval"`
	// CronSchedule schedules the app with a cron expression string.
	CronSchedule *string `json:"cron_schedule"`

	// Runtime attributes
	Pid *int `json:"pid"`
	// ProcessUser is the OS user name of the process; distinct from the owning principal.
	ProcessUser *string `json:"pid_user"`
	// ExitCode is the last process exit code (JSON tag "return_code" is wire-fixed).
	ExitCode *int `json:"return_code"`
	Health   *int `json:"health"`
	// FdCount is the process tree's open file descriptor count (JSON tag "fd" is wire-fixed).
	FdCount *int `json:"fd"`
	// StartCount is how many times the app was started (JSON tag "starts" is wire-fixed).
	StartCount  *int    `json:"starts"`
	PsTree      *string `json:"pstree"`
	ContainerID *string `json:"container_id"`

	// CpuUsage is the process tree CPU percent; can exceed 100 on multi-core (JSON tag "cpu").
	CpuUsage *float64 `json:"cpu"`
	// MemoryUsage is the process tree RSS in bytes (JSON tag "memory" is wire-fixed).
	MemoryUsage *int `json:"memory"`
	// UUID identifies a run-application process.
	UUID *string `json:"process_uuid,omitempty"` // For run application
	// StdoutFileCount is the read-only count of rotated output files; the configured retention is StdoutBackupCount.
	StdoutFileCount *int `json:"stdout_file_count"`

	LastError *string `json:"last_error"`
	// WaitingFor lists unsatisfied dependencies at the last scheduler pass; response-only.
	WaitingFor []string `json:"waiting_for,omitempty"`

	DockerImage *string `json:"docker_image"`
	// DockerPorts publishes container ports, docker run -p spelling.
	DockerPorts []string `json:"docker_ports,omitempty"`
	// DockerVolumes bind-mounts volumes, docker run -v spelling.
	DockerVolumes []string `json:"docker_volumes,omitempty"`
	// DockerNetwork is the container network mode: host, bridge, none or a network name.
	DockerNetwork *string `json:"docker_network,omitempty"`

	// DailyWindow is the daily availability window; DailyStart/DailyEnd are seconds
	// after UTC midnight (JSON tag "daily_limitation" is wire-fixed).
	DailyWindow *DailyWindow `json:"daily_limitation"`
	// ResourceLimits are the CPU and memory limits (JSON tag "resource_limit" is wire-fixed).
	ResourceLimits *ResourceLimits `json:"resource_limit"`
	Env            *Environments   `json:"env"`
	SecretEnv      *Environments   `json:"secret_env"`

	TaskId     *int    `json:"task_id"`
	TaskStatus *string `json:"task_status"`

	SubscriptionID string `json:"subscription_id,omitempty"`
}

// AppRun represents the state of an asynchronous application run.
// ForwardTo snapshots the client's forwarding target so Wait can keep polling the same node.
type AppRun struct {
	AppName   string
	ProcUid   string
	ForwardTo string
}

// Behavior represents the behavior configuration of an application.
type Behavior struct {
	// DefaultAction is the default exit behavior: "restart", "standby", "keepalive"
	// or "remove" (JSON tag "exit" is wire-fixed).
	DefaultAction   string            `json:"exit"`
	ExitCodeActions map[string]string `json:"exit_code_actions,omitempty"`
}

// DailyWindow represents the daily availability window of an application.
// DailyStart/DailyEnd are seconds after UTC midnight; the daemon reads them modulo one day.
type DailyWindow struct {
	DailyStart *int64 `json:"daily_start"`
	DailyEnd   *int64 `json:"daily_end"`
}

// ResourceLimits represents the CPU and memory limitations for an application.
// The numeric fields are pointers so an unset limit is omitted from the JSON:
// the daemon treats an explicit 0/null as "specified", not as "absent".
type ResourceLimits struct {
	MemoryMb      *int `json:"memory_mb,omitempty"`
	MemoryTotalMB *int `json:"memory_virt_mb,omitempty"`
	CpuShares     *int `json:"cpu_shares,omitempty"`
	// CpuCores is the CPU core limit (fractional), mapped to NanoCPUs for containers.
	CpuCores float64 `json:"cpu,omitempty"`
}

// AppOutput represents the result of an AppMeshClient.GetAppOutput call.
type AppOutput struct {
	// HTTPSuccess is true only when the server responded with HTTP 200 OK.
	HTTPSuccess bool
	// HTTPBody is the raw response body: output text on success, the server error text otherwise.
	HTTPBody string
	// OutputPosition is the next read cursor (X-Output-Position header), when present.
	OutputPosition *int64
	// ExitCode is the process exit code (X-Exit-Code header), populated once the process has finished.
	ExitCode *int
	// Error is non-nil on transport failure or any non-200 HTTP status.
	Error error
}

// Environments represents a map of environment variables.
type Environments = map[string]string

// Labels represents a map of labels.
type Labels = map[string]string

// Headers represents a map of HTTP headers.
type Headers = map[string]string

// OutputHandler is a callback for incremental stdout output.
// data is the text chunk; position is the byte offset in the full output stream.
type OutputHandler func(data string, position int64)

// UploadOptions carries optional settings for the file upload methods. The zero
// value keeps the server's default behavior: an upload to an existing remote
// file answers 409 Conflict.
type UploadOptions struct {
	// Overwrite replaces an existing remote file. The default (false) keeps
	// the server's 409 refusal for an existing destination.
	Overwrite bool
}

// applyUploadOptions maps upload options onto the wire headers. The last
// occurrence of an option wins, matching variadic override semantics.
func applyUploadOptions(headers map[string]string, opts []UploadOptions) {
	for _, opt := range opts {
		if opt.Overwrite {
			headers[headerFileOverwrite] = "true"
		}
	}
}

// PrintOutputHandler is a convenience OutputHandler that prints data to stdout.
func PrintOutputHandler(data string, position int64) {
	fmt.Print(data)
}

// SSLConfig represents the SSL configuration.
type SSLConfig struct {
	// Nil (key absent) keeps TLS on: no silent downgrade to plaintext.
	SSLEnabled                  *bool  `yaml:"SSLEnabled"`
	VerifyClient                bool   `yaml:"VerifyClient"`
	VerifyServer                bool   `yaml:"VerifyServer"`
	SSLCAPath                   string `yaml:"SSLCaPath"`
	SSLCertificateFile          string `yaml:"SSLCertificateFile"`
	SSLCertificateKeyFile       string `yaml:"SSLCertificateKeyFile"`
	SSLClientCertificateFile    string `yaml:"SSLClientCertificateFile"`
	SSLClientCertificateKeyFile string `yaml:"SSLClientCertificateKeyFile"`
}

// Enabled reports whether TLS is on. An absent SSLEnabled key means true.
func (s SSLConfig) Enabled() bool {
	return s.SSLEnabled == nil || *s.SSLEnabled
}

// Request represents the message sent over TCP.
// Wire-protocol internal shared with the App Mesh agent; not covered by SDK compatibility guarantees.
type Request struct {
	UUID          string            `msgpack:"uuid"`
	RequestURI    string            `msgpack:"request_uri"`
	HTTPMethod    string            `msgpack:"http_method"`
	ClientAddress string            `msgpack:"client_addr"`
	Body          []byte            `msgpack:"body"`
	Headers       map[string]string `msgpack:"headers"`
	Query         map[string]string `msgpack:"query"`
}

// NewRequest creates a Request with all fields initialized.
// Wire-protocol internal shared with the App Mesh agent; not covered by SDK compatibility guarantees.
func NewRequest() *Request {
	return &Request{
		UUID:          xid.New().String(),
		RequestURI:    "",
		HTTPMethod:    "",
		ClientAddress: "",
		Body:          []byte{},
		Headers:       map[string]string{},
		Query:         map[string]string{},
	}
}

// Serialize serializes the Request into a byte slice.
func (r *Request) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

// Response represents the message received over TCP.
// Wire-protocol internal shared with the App Mesh agent; not covered by SDK compatibility guarantees.
type Response struct {
	UUID        string            `msgpack:"uuid"`
	RequestURI  string            `msgpack:"request_uri"`
	HTTPStatus  int               `msgpack:"http_status"`
	BodyMsgType string            `msgpack:"body_msg_type"`
	Body        []byte            `msgpack:"body"`
	Headers     map[string]string `msgpack:"headers"`
}

// Serialize serializes the Response into a byte slice.
func (r *Response) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

// Deserialize deserializes the byte slice into a Response.
func (r *Response) Deserialize(data []byte) error {
	return msgpack.Unmarshal(data, r)
}

// iso8601DurationRe matches ISO 8601 duration strings like P1W, P2DT12H, PT5M30S, P1Y2M3DT4H5M6S.
var iso8601DurationRe = regexp.MustCompile(
	`^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`,
)

// ParseDuration parses a duration string that is either an integer (seconds) or an ISO 8601
// duration (e.g. "P1W", "P2DT12H", "PT5M30S"). Returns the total number of seconds.
// Approximate conversion: 1 month ≈ 30 days, 1 year ≈ 365 days.
func ParseDuration(s string) (int, error) {
	s = strings.TrimSpace(s)
	// Try integer first
	if secs, err := strconv.Atoi(s); err == nil {
		return secs, nil
	}
	// Try ISO 8601 duration
	s = strings.ToUpper(s)
	m := iso8601DurationRe.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("invalid duration: %q (expected integer seconds or ISO 8601 duration like P1W, P2DT12H)", s)
	}
	atoi := func(v string) int {
		n, _ := strconv.Atoi(v)
		return n
	}
	years := atoi(m[1])
	months := atoi(m[2])
	weeks := atoi(m[3])
	days := atoi(m[4])
	hours := atoi(m[5])
	minutes := atoi(m[6])
	seconds := atoi(m[7])

	total := years*365*86400 + months*30*86400 + weeks*7*86400 + days*86400 + hours*3600 + minutes*60 + seconds
	return total, nil
}
