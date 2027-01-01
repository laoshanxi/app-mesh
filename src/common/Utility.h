#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <typeinfo>
#include <utility>
#include <vector>

#include <json/json.h>
#include <yaml-cpp/yaml.h>

#include "HttpHeaderMap.h"
#include "StreamLogger.h"

namespace fs = std::filesystem;
#define ARRAY_LEN(T) (sizeof(T) / sizeof(T[0]))

/// __MICRO_KEY__ stringizes literally; __MICRO_VAR__ expands first (build-variable injection, e.g. BUILD_TAG).
#define __MICRO_KEY__(str) #str
#define __MICRO_VAR__(str) __MICRO_KEY__(str)

#define PRINT_VERSION()                                                                                                     \
	if (argc >= 2 && (std::string("-V") == argv[1] || std::string("--version") == argv[1]))                                 \
	{                                                                                                                       \
		std::cout << "Build: " << __MICRO_VAR__(BUILD_TAG) << std::endl;                                                    \
		return 0;                                                                                                           \
	}

#define SET_COMPARE(x, y)                                                                                                   \
	if ((x) != (y))                                                                                                         \
	{                                                                                                                       \
		(x) = (y);                                                                                                          \
		LOG_INF << fname << "Configuration value updated: " << #x;                                                          \
	}

#define GET_JSON_STR_VALUE(jsonObj, key)                                                                                    \
	Utility::stdStringTrim(HAS_JSON_FIELD(jsonObj, key) ? Utility::jsonStringField(jsonObj, key) : std::string(""))
#define GET_JSON_INT_VALUE(jsonObj, key) (HAS_JSON_FIELD(jsonObj, key) ? (jsonObj)[key].asInt() : 0)
#define GET_JSON_INT64_VALUE(jsonObj, key) (HAS_JSON_FIELD(jsonObj, key) ? (jsonObj)[key].asInt64() : 0L)
#define SET_JSON_INT_VALUE(jsonObj, key, value)                                                                             \
	do                                                                                                                      \
	{                                                                                                                       \
		if (HAS_JSON_FIELD(jsonObj, key))                                                                                   \
			value = GET_JSON_INT_VALUE(jsonObj, key);                                                                       \
	} while (0)
#define GET_JSON_BOOL_VALUE(jsonObj, key) (HAS_JSON_FIELD(jsonObj, key) ? Utility::jsonBoolField(jsonObj, key) : false)
#define SET_JSON_BOOL_VALUE(jsonObj, key, value)                                                                            \
	do                                                                                                                      \
	{                                                                                                                       \
		if (HAS_JSON_FIELD(jsonObj, key))                                                                                   \
			value = GET_JSON_BOOL_VALUE(jsonObj, key);                                                                      \
	} while (0)
#define HAS_JSON_FIELD(jsonObj, key) ((jsonObj).isMember(key) && !(jsonObj)[key].isNull())
#define GET_JSON_STR_INT_TEXT(jsonObj, key)                                                                                 \
	Utility::stdStringTrim(                                                                                                 \
		HAS_JSON_FIELD(jsonObj, key)                                                                                        \
			? ((jsonObj)[key].isString() ? (jsonObj)[key].asString() : std::to_string((jsonObj)[key].asInt64()))            \
			: std::string(""))

#if defined(_WIN32)
#define DEV_NULL "NUL"
#else
#define DEV_NULL "/dev/null"
#endif

#define APPMESH_CONFIG_YAML_FILE "config.yaml"
#define APPMESH_OIDC_CONFIG_FILE "oidc.yaml"
#define APPMESH_AUTHORIZATION_CONFIG_FILE "authorization.yaml"
#define APPMESH_APPLICATION_DIR "apps"
#define APPMESH_WORK_DIR "work"
/// Shared exchange area between apps (default app workdir).
#define APPMESH_WORK_SHARE_DIR "share"
/// Per-principal sandbox workdir root.
#define APPMESH_WORKSPACES_DIR "workspaces"
/// Daemon-private state root (stdio, shell, uploads, snapshot).
#define APPMESH_RUNTIME_DIR "runtime"
/// Drogon upload cache; lives under work/runtime.
#define APPMESH_WORK_UPLOAD_DIR "uploads"
#define APPMESH_WORK_CONFIG_DIR "config"
#define DEFAULT_PROM_LISTEN_PORT 0
#define DEFAULT_REST_LISTEN_PORT 6060
#define DEFAULT_TCP_REST_LISTEN_PORT 6062
#define DEFAULT_WEB_SOCKET_PORT 6063
#define DEFAULT_SCHEDULE_INTERVAL 2
#define DEFAULT_REQUEST_REPLAY_WINDOW_SECONDS 300
/// 0 = derive from the CPUs the daemon may use (same for TransportIoThreads).
#define DEFAULT_WORKER_THREADS 0
#define DEFAULT_TRANSPORT_IO_THREADS 0
#define MIN_WORKER_THREADS 2
/// Cap for the CPU-derived default; an explicit WorkerThreads value is honored as-is.
#define MAX_DEFAULT_WORKER_THREADS 8
#define MIN_TRANSPORT_IO_THREADS 2
#define MAX_TRANSPORT_IO_THREADS 4
#define REST_REQUEST_TIMEOUT_SECONDS 60
/// One ".bak" name shared by both stdout rotation sites (restart slot, pump disk cap).
#define STDOUT_BAK_POSTFIX ".bak"
#define STDOUT_FILE_SIZE_CHECK_INTERVAL 30
#define WEBSOCKET_FILE_OPERATION_TIMEOUT 30
#define DEFAULT_HEALTH_CHECK_INTERVAL 10
#define MAX_COMMAND_LINE_LENGTH 2048

constexpr size_t TCP_MESSAGE_HEADER_LENGTH = 8;    // TCP header protocol: 4 bytes magic number + 4 bytes body length
constexpr uint32_t TCP_MESSAGE_MAGIC = 0x07C707F8; // Magic number for message validation (host byte order)
/// 16KB chunk target, 256 bytes reserved for protocol overhead.
constexpr size_t TCP_CHUNK_BLOCK_SIZE = 16 * 1024 - 256;
constexpr size_t TCP_MAX_BLOCK_SIZE = 2UL * 1024 * 1024 * 1024;
/// Single non-file TCP message cap (DoS protection).
constexpr size_t TCP_MAX_RECV_MSG_SIZE = 200 * 1024 * 1024;
constexpr size_t MAX_HTTP_BODY_SIZE = 128 * 1024 * 1024;
constexpr size_t MAX_APP_DEFINITION_SIZE = 4 * 1024 * 1024;
constexpr size_t MAX_UPLOAD_SIZE = 2ULL * 1024 * 1024 * 1024;

#define DEFAULT_LABEL_HOST_NAME "HOST_NAME"
#define SNAPSHOT_FILE_NAME ".snapshot"
#define APPMESH_LOCAL_HOST_URL "https://127.0.0.1:6060"

/// Deliberately a null Json::Value, not an empty-string object.
inline const Json::Value EMPTY_STR_JSON;

/// ASCII-only; matches std::isalnum under the global "C" locale this process never changes.
inline bool isAsciiAlnum(unsigned char c)
{
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/// Namespace name as a DNS label: lowercase alphanumeric or '-', at most 63 characters.
inline bool isValidNamespaceName(const std::string &name)
{
	if (name.empty() || name.size() > 63)
		return false;
	const auto lowerAlnum = [](unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z'); };
	if (!lowerAlnum(static_cast<unsigned char>(name.front())) || !lowerAlnum(static_cast<unsigned char>(name.back())))
		return false;
	for (const unsigned char c : name)
		if (!lowerAlnum(c) && c != '-')
			return false;
	return true;
}

/// Role/group identifier: 1-128 characters of ASCII alphanumerics, '-' or '_'.
inline bool isValidRoleName(const std::string &name)
{
	return !name.empty() && name.size() <= 128 &&
		   std::all_of(name.begin(), name.end(), [](unsigned char c) { return isAsciiAlnum(c) || c == '-' || c == '_'; });
}

/// Binding identifier: the isValidRoleName charset plus '.', starting with an alphanumeric.
inline bool isValidBindingId(const std::string &id)
{
	if (id.empty() || id.size() > 128 || !isAsciiAlnum(static_cast<unsigned char>(id.front())))
		return false;
	return std::all_of(id.begin(), id.end(),
					   [](unsigned char c) { return isAsciiAlnum(c) || c == '-' || c == '_' || c == '.'; });
}

class Utility
{
public:
	static const std::string getExecutablePath();
	static const std::string &getBinDir();
	/// Set startup paths once before worker threads start.
	/// Startup-only: getHomeDir/getWorkDir references are stable only while initPaths() never re-runs.
	static void initPaths(const std::string &homeOverride = "", const std::string &workDirOverride = "",
						  const std::string &configPeekPath = "");
	static const std::string &getHomeDir();
	static const std::string &getWorkDir();
	static const std::string getPidFilePath();
	static std::string resolveReadablePath(const std::string &filePath);
	static std::string expandPathTokens(const std::string &input);
	static const std::string getWorkConfigFilePath(const std::string &configFile);
	static const std::string getConfigFilePath(const std::string &configFile, bool write = false);
	static bool isDirExist(const std::string &path);
	static bool isFileExist(const std::string &path);
	static bool isPathTraversalSafe(const std::string &baseDir, const std::string &filePath);
	/// principalWorkspaceDir: the caller's own workspace path; empty denies the whole workspaces/ tree (no default permissive form exists).
	static bool validateFilePath(const std::string &filePath, const std::string &allowedBaseDir,
								 const std::string &principalWorkspaceDir);
	/// Caller's own sandbox workspace (<work>/workspaces/<sha256(principalId)[0:16]>).
	static std::string principalWorkspaceDir(const std::string &principalId);
	/// 403 body text naming the allowed base directory.
	static std::string filePathNotAllowedMessage(const std::string &allowedBaseDir, const std::string &principalWorkspaceDir);

	/// Outcome of unlinkFileWithinJail: Removed=200, NotFound=404, Rejected=403, Failed=500.
	enum class JailUnlinkStatus
	{
		Removed,
		NotFound,
		Rejected,
		Failed
	};
	/// Open-then-verify: full jail rules run on the fd's resolved location, so a path component swapped to a symlink cannot escape.
	/// *rejectedOut marks a jail violation (403) vs plain open failure; dirFdOut (POSIX write path) pins the parent (caller closes).
	/// Open a jailed file and return an owned fd, or -1 on failure.
	static int openFileWithinJail(const std::string &filePath, bool forWrite, const std::string &allowedBaseDir,
								  const std::string &principalWorkspaceDir, std::string &resolvedOut,
								  bool *rejectedOut = nullptr, int *dirFdOut = nullptr);
	/// Pins each parent with openat(O_NOFOLLOW), so a middle directory swapped outside the jail cannot steer the unlink.
	/// Delete-then-verify mirror of openFileWithinJail; Windows stays lexical.
	static JailUnlinkStatus unlinkFileWithinJail(const std::string &filePath, const std::string &allowedBaseDir,
												 const std::string &principalWorkspaceDir, std::string &resolvedOut);
	/// Every missing component is created with O_NOFOLLOW below a verified jail ancestor; explicitDirMode is fchmod'd (umask-immune).
	/// Create directories within the jail; explicitDirMode != 0 sets created components to it.
	static bool createDirectoriesWithinJail(const std::string &dirPath, const std::string &allowedBaseDir,
											const std::string &principalWorkspaceDir, uint16_t explicitDirMode = 0);
	static bool createDirectory(const std::string &path, fs::perms perms = fs::perms::owner_all | fs::perms::group_all |
																		   fs::perms::others_read | fs::perms::others_exec);
	static bool createRecursiveDirectory(const std::string &path,
										 fs::perms perms = fs::perms::owner_all | fs::perms::group_all |
														   fs::perms::others_read | fs::perms::others_exec);
	static bool removeDir(const std::string &path);
	static void removeFile(const std::string &path);
	/// Writes a temp sibling file with mode, renames it over path, removes the temp on failure.
	/// Throws std::runtime_error naming `what` (e.g. "tenancy configuration").
	static void writeFileAtomic(const std::string &path, const std::string &content, uint16_t mode, const std::string &what);
	static bool runningInContainer();
	static bool ensureSystemRoot();

	/// Resolve a host or literal to a numeric address; empty on failure.
	/// timeoutSeconds > 0 bounds the resolver; literals take a fast path.
	static std::string resolveHostAddress(const std::string &host, std::string &errorText, long timeoutSeconds = 0);

	static bool isNumber(const std::string &str);
	static bool isDouble(const std::string &str);
	/// Strict decimal port 1-65535; empty on failure.
	static std::optional<int> parsePort(const std::string &text);
	static std::string stdStringTrim(const std::string &str);
	static std::string stdStringTrim(const std::string &str, char trimChar, bool leftTrim = true, bool rightTrim = true);
	static std::string stdStringTrim(const std::string &str, const std::string &trimChars, bool leftTrim = true,
									 bool rightTrim = true);
	static std::vector<std::string> splitString(const std::string &s, const std::string &c);
	static bool startWith(const std::string &str, const std::string &head);
	static bool endWith(const std::string &str, const std::string &end);
	static size_t charCount(const std::string &str, char c);
	static std::string stringReplace(const std::string &strBase, const std::string &strSrc, const std::string &strDst,
									 int startPos = 0);
	static std::string shortID();
	static std::string uuid();
	static std::string stringFormat(const char *fmt_str, ...);
	static std::string strToupper(std::string s);
	static std::string strTolower(std::string s);
	static bool containsSpecialCharacters(const std::string &str);
	static std::vector<std::string> str2argv(const std::string &commandLine);

	/// JSON field reads: wrong-typed fields throw (client fault -> 400).
	static std::string jsonStringField(const Json::Value &value, const std::string &key);
	static bool jsonBoolField(const Json::Value &value, const std::string &key);
	static Json::Value text2json(const std::string &str);
	static std::string jsonToYaml(const Json::Value &j, std::shared_ptr<YAML::Emitter> out = nullptr);
	static Json::Value yamlToJson(const YAML::Node &node);

	static void initLogging(const std::string &name);
	static bool setLogLevel(const std::string &level);

	static unsigned long long getThreadId();
	static void setThreadName(const std::string &name);

	static std::map<std::string, std::string> fileAttributeHeaders(const std::string &file);
	/// Strict decimal permission bits 0-511; octal-style text ("755", "0755") is rejected.
	static std::optional<int> parseFilePermission(const std::string &mode);
	/// fd >= 0 (committed upload) applies the change to the still-open fd, so a symlink swapped onto the name cannot take the chmod outside the jail.
	/// Apply permission bits; fd >= 0 targets that open descriptor instead of the path.
	static void applyFilePermission(const std::string &file, HttpHeaderMap headers, int fd = -1);

	static std::string getenv(const std::string &envName, const std::string &defaultValue = "");
	static std::string getenvTrimmed(const std::string &envName, const std::string &defaultValue = "");
	static std::map<std::string, std::string> getenvs();

	static std::string encode64(const std::string &val);
	static std::string decode64(const std::string &val);
	static std::string encodeURIComponent(const std::string &str);
	static std::string decodeURIComponent(const std::string &encoded);
	/// Decode X-File-Path once when '%' is present; values without '%' stay unchanged.
	static std::string decodeHeaderFilePath(const std::string &val);
	/// Detect and convert non-UTF-8 stdout/log bytes to UTF-8.
	static std::string fileBytesToUtf8(const std::string &input);
	/// Convert system-locale text to UTF-8 (Windows system attributes).
	static std::string localEncodingToUtf8(const std::string &input);
	static bool isValidUTF8(const std::string &str);
	/// Length (2-4) of the UTF-8 sequence led by c, or 0 when invalid.
	static size_t utf8LeadByteLength(unsigned char c);
	/// Length (0-4) of a trailing incomplete UTF-8 sequence.
	static size_t utf8IncompleteTailBytes(const std::string &str);
	static std::string convertToUTF8(const std::string &input, unsigned int codepage);

	static std::string readFile(const std::string &path);
	static std::string readFileCpp(const std::string &path);
	static std::string readFileCpp(const std::string &path, long *position, long maxSize, bool readLine = false);
	// Reads one page from path, treating the path+".bak" rotation prefix as a transparent
	// continuation of the same byte space; byte offsets only (no readLine, no negative maxSize).
	static std::string readFilePage(const std::string &path, long *position, long maxSize);

	static bool createPidFile();
	/// True only for the process that owns the PID-file lock.
	static bool ownsPidFileLock();

	static void appendStrTimeAttr(Json::Value &jsonObj, const std::string &key);
	static void appendStrDayTimeAttr(Json::Value &jsonObj, const std::string &key);
	static void addExtraAppTimeReferStr(Json::Value &jsonObj);
	static void initDateTimeZone(const std::string &posixTimezone, bool writeLog);

	/// The credential after a case-insensitive "Bearer" scheme; empty when absent.
	static std::string bearerCredential(const std::string &authorization);
	static std::string escapeCommandLine(const std::string &input);
	static std::string maskSecret(const std::string &secret, size_t visibleChars = 2, const std::string &mask = "***");
	/// Constant-time string comparison to prevent timing attacks.
	static bool secureCompare(const std::string &a, const std::string &b);
	/// Lowercase hex encoding of raw bytes (HMAC digests, principal IDs).
	static std::string toHex(const unsigned char *data, size_t size);
	/// Lowercase hex SHA-256 of text.
	static std::string sha256Hex(const std::string &text);

private:
	static bool &pidFileLockOwned();
};

#define PID_FILE "appmesh.pid"
#define ENV_APPMESH_APPLICATION_NAME "APP_MESH_APPLICATION_NAME"
#define ENV_APPMESH_LAUNCH_TIME "APP_MESH_LAUNCH_TIME"
#define ENV_APPMESH_PROCESS_KEY "APP_MESH_PROCESS_KEY"
/// Docker image pull timeout in seconds (app manager).
#define ENV_APPMESH_DOCKER_IMG_PULL_TIMEOUT "APP_DOCKER_IMG_PULL_TIMEOUT"
/// Private-registry credentials for the daemon-side image pull (X-Registry-Auth); never forwarded to containers.
#define ENV_APPMESH_DOCKER_REGISTRY_SERVER "APP_DOCKER_REGISTRY_SERVER"
#define ENV_APPMESH_DOCKER_REGISTRY_USER "APP_DOCKER_REGISTRY_USER"
#define ENV_APPMESH_DOCKER_REGISTRY_PASSWORD "APP_DOCKER_REGISTRY_PASSWORD"
#define ENV_APPMESH_PREFIX "APPMESH_"
#define ENV_APPMESH_POSIX_TIMEZONE "APPMESH_POSIX_TIMEZONE"
#define DEFAULT_TOKEN_EXPIRE_SECONDS int(7 * (60 * 60 * 24))
#define MAX_TOKEN_EXPIRE_SECONDS int(30 * (60 * 60 * 24))
/// Refresh TTL = MULTIPLE x access TTL, but at least MIN_MARGIN_SECONDS longer; derived from the access
/// TTL rather than a fixed floor so renew-after-expiry stays reachable.
#define REFRESH_TOKEN_EXPIRE_MULTIPLE 2
#define REFRESH_TOKEN_EXPIRE_MIN_MARGIN_SECONDS int(60 * 60)
#define JWT_CLOCK_LEEWAY_SECONDS 60
#define DEFAULT_RUN_APP_TIMEOUT_SECONDS int((60 * 60 * 24) * 2)
#define DEFAULT_RUN_APP_LIFECYCLE_SECONDS int((60 * 60 * 24) * 2.5)
#define MAX_RUN_APP_TIMEOUT_SECONDS int((60 * 60 * 24) * 3)
#define DEFAULT_RUN_TASK_TIMEOUT_SECONDS int(300)
/// Run instance is deregistered this long after process exit; late output readers (SDK exit backfill) still reach it.
#define RUN_INSTANCE_EXIT_GRACE_SECONDS int(60)
/// A sync run whose output filled the reply page stays readable this long for output-endpoint pagination.
#define SYNC_RUN_TRUNCATED_RETENTION_SECONDS int(600)
/// Output long-poll max wait; a dropped client is held this long.
#define MAX_OUTPUT_VIEW_TIMEOUT_SECONDS int(300)
#define DEFAULT_SSE_STREAM_TIMEOUT_SECONDS int(60 * 60)
#define MAX_SSE_STREAM_TIMEOUT_SECONDS int(24 * 60 * 60)
/// SSE keep-alive cadence; also bounds disconnect detection.
#define SSE_HEARTBEAT_MILLISECONDS long(15 * 1000)
#define APP_STD_OUT_MAX_FILE_SIZE 1024 * 1024 * 100
#define APP_STD_OUT_VIEW_DEFAULT_SIZE 1024 * 1024 * 5
#define SEPARATE_AGENT_APP_NAME "agent"
#define WORKFLOW_APP_NAME "workflow"
#define WORKFLOW_DEFINITION_PREFIX "workflow-"
#define WORKFLOW_STEP_PREFIX "wf-cmd-"
#define WORKFLOW_CONTROLLER_PRINCIPAL_PREFIX "internal:workflow-controller:"
#define REST_TEXT_MESSAGE_JSON_KEY "message"

#define JSON_KEY_BaseConfig "BaseConfig"
#define JSON_KEY_Docker "Docker"
#define JSON_KEY_Docker_Enable "Enable"
#define JSON_KEY_Docker_HostSecurityPolicy "HostSecurityPolicy"
#define JSON_KEY_Sandbox "Sandbox"
#define JSON_KEY_Sandbox_Enable "Enable"
#define JSON_KEY_Sandbox_Mode "Mode"
#define JSON_KEY_DefaultExecUser "DefaultExecUser"
#define JSON_KEY_DisableExecUser "DisableExecUser"
#define JSON_KEY_WorkingDirectory "WorkingDirectory"

#define JSON_KEY_REST "REST"
#define JSON_KEY_RestEnabled "RestEnabled"
#define JSON_KEY_RestListenPort "RestListenPort"
#define JSON_KEY_RestListenAddress "RestListenAddress"
#define JSON_KEY_TcpApiPort "TcpApiPort"
#define JSON_KEY_FileAllowedBaseDir "FileAllowedBaseDir"
#define JSON_KEY_CorsDisabled "CorsDisabled"
#define JSON_KEY_CorsAllowOrigins "CorsAllowOrigins"
#define JSON_KEY_MetricsRequireAuth "MetricsRequireAuth"
#define JSON_KEY_CsrfAllowedOrigins "CsrfAllowedOrigins"
#define JSON_KEY_AnonymousRoles "AnonymousRoles"
#define JSON_KEY_RequestReplayProtection "RequestReplayProtection"
#define JSON_KEY_RequestSignature "RequestSignature"
#define JSON_KEY_RequestReplayWindowSeconds "RequestReplayWindowSeconds"
#define JSON_KEY_WebSocketPort "WebSocketPort"
#define JSON_KEY_PrometheusExporterListenPort "PrometheusExporterListenPort"

/// One canonical file route; GET downloads, POST uploads, DELETE removes, addressed by X-File-Path.
#define REST_PATH_FILES "/appmesh/files"

#define JSON_KEY_ScheduleIntervalSeconds "ScheduleIntervalSeconds"
#define JSON_KEY_LogLevel "LogLevel"
#define JSON_KEY_PosixTimezone "PosixTimezone"

#define JSON_KEY_SSL "SSL"
/// False = every listener accepts plaintext (TLS terminates at an upstream gateway).
#define JSON_KEY_SSLEnabled "SSLEnabled"
#define JSON_KEY_SSLVerifyServer "VerifyServer"
#define JSON_KEY_SSLVerifyClient "VerifyClient"
#define JSON_KEY_SSLCertificateFile "SSLCertificateFile"
#define JSON_KEY_SSLCertificateKeyFile "SSLCertificateKeyFile"
#define JSON_KEY_SSLClientCertificateFile "SSLClientCertificateFile"
#define JSON_KEY_SSLClientCertificateKeyFile "SSLClientCertificateKeyFile"
#define JSON_KEY_SSLCaPath "SSLCaPath"

#define JSON_KEY_WorkerThreads "WorkerThreads"
#define JSON_KEY_TransportIoThreads "TransportIoThreads"
/// Renamed keys, still reported so an upgraded config fails loudly instead of silently dropping the value.
#define JSON_KEY_LEGACY_WorkerThreadPoolSize "WorkerThreadPoolSize"
#define JSON_KEY_LEGACY_IOThreadPoolSize "IOThreadPoolSize"
#define JSON_KEY_Labels "Labels"
#define JSON_KEY_VERSION "Version"
#define JSON_KEY_APP_name "name"
#define JSON_KEY_APP_namespace "namespace"
#define JSON_KEY_APP_owner "owner"
#define JSON_KEY_APP_owner_principal_id "owner_principal_id"
#define JSON_KEY_APP_owner_display_name "owner_display_name"
#define JSON_KEY_APP_execution_user "execution_user"
#define JSON_KEY_APP_system "system"
#define JSON_KEY_APP_startup_phase "startup_phase"
#define JSON_KEY_APP_depends_on "depends_on"
#define JSON_KEY_APP_permission "permission"
#define JSON_KEY_APP_metadata "metadata"
/// stdin wiring: "pipe" keeps the daemon-side write end open so the input API can inject bytes.
#define JSON_KEY_APP_stdin "stdin"
#define JSON_KEY_APP_stdin_pipe "pipe"
#define JSON_KEY_APP_shell "shell"
#define JSON_KEY_APP_session_login "session_login"
#define JSON_KEY_APP_command "command"
#define JSON_KEY_APP_description "description"
#define JSON_KEY_APP_stdout_file_count "stdout_file_count"
#define JSON_KEY_APP_stdout_backup_count "stdout_backup_count"
#define JSON_KEY_APP_stdout_dispatched_bytes "stdout_dispatched_bytes"
#define JSON_KEY_APP_health_check_cmd "health_check_cmd"
#define JSON_KEY_APP_working_dir "working_dir"
/// Runtime-only sandbox view of an application; never accepted as input.
#define JSON_KEY_APP_sandbox_mode "sandbox_mode"
#define JSON_KEY_APP_sandbox_workdir "sandbox_workdir"
#define JSON_KEY_APP_register_time "register_time"
#define JSON_KEY_APP_enabled "enabled"
#define JSON_KEY_APP_daily_limitation "daily_limitation"
#define JSON_KEY_APP_resource_limit "resource_limit"
#define JSON_KEY_APP_env "env"
#define JSON_KEY_APP_secret_env "secret_env"
#define JSON_KEY_APP_fd "fd"
#define JSON_KEY_APP_pstree "pstree"
#define JSON_KEY_APP_docker_image "docker_image"
/// First-class container wiring compiled into the Docker create request body; no raw HostConfig knowledge needed.
#define JSON_KEY_APP_docker_ports "docker_ports"
#define JSON_KEY_APP_docker_volumes "docker_volumes"
#define JSON_KEY_APP_docker_network "docker_network"
#define JSON_KEY_APP_last_error "last_error"
#define JSON_KEY_APP_from_recover "from_recover"
/// Engine-injected marker: the base application an on-demand run instance was spawned from.
#define JSON_KEY_APP_run_base "run_base"
#define JSON_KEY_APP_starts "starts"
#define JSON_KEY_APP_waiting_for "waiting_for"

#define JSON_KEY_APP_behavior "behavior"
#define JSON_KEY_APP_behavior_exit "exit"
#define JSON_KEY_APP_behavior_exit_code_actions "exit_code_actions"
#define JSON_KEY_APP_behavior_restart "restart"
#define JSON_KEY_APP_behavior_keepalive "keepalive"
#define JSON_KEY_APP_behavior_standby "standby"
#define JSON_KEY_APP_behavior_remove "remove"

#define JSON_KEY_APP_pid "pid"
#define JSON_KEY_APP_pid_user "pid_user"
#define JSON_KEY_APP_return_code "return_code"
#define JSON_KEY_APP_memory "memory"
#define JSON_KEY_APP_cpu "cpu"
#define JSON_KEY_APP_last_start "last_start_time"
#define JSON_KEY_APP_last_exit "last_exit_time"
#define JSON_KEY_APP_container_id "container_id"
#define JSON_KEY_APP_health "health"
#define JSON_KEY_APP_task_status "task_status"
#define JSON_KEY_APP_task_id "task_id"
#define JSON_KEY_process_uuid "process_uuid"

#define JSON_KEY_APP_stop_grace_period "stop_grace_period"
/// Periodic schedule: int seconds or duration string.
#define JSON_KEY_APP_interval "interval"
#define JSON_KEY_APP_start_time "start_time"
#define JSON_KEY_APP_end_time "end_time"
/// Presence selects the cron schedule kind.
#define JSON_KEY_APP_cron_schedule "cron_schedule"

#define JSON_KEY_APP_next_start_time "next_start_time"

#define JSON_KEY_DAILY_LIMITATION_daily_start "daily_start"
#define JSON_KEY_DAILY_LIMITATION_daily_end "daily_end"

#define JSON_KEY_RESOURCE_LIMITATION_memory_mb "memory_mb"
#define JSON_KEY_RESOURCE_LIMITATION_memory_virt_mb "memory_virt_mb"
#define JSON_KEY_RESOURCE_LIMITATION_cpu_shares "cpu_shares"
/// CPU cores (fractional), compiled to NanoCPUs.
#define JSON_KEY_RESOURCE_LIMITATION_cpu "cpu"

#define JSON_KEY_TIME_POSTFIX_STR "_TEXT"
#define EMPTY_PLACEHOLDER "-"

#define GET_HTTP_HEADER(message, headerName)                                                                                \
	message->m_headers.count(headerName) > 0 ? message->m_headers.find(headerName)->second : std::string()
#define HTTP_HEADER_JWT_Authorization web::http::header_names::authorization
#define HTTP_HEADER_JWT_Bearer "Bearer"
#define HTTP_HEADER_JWT_BearerSpace "Bearer "
/// WWW-Authenticate challenge value; concatenate ", error=..." spellings onto it.
#define HTTP_HEADER_VALUE_BEARER_CHALLENGE "Bearer realm=\"appmesh\""
#define HTTP_HEADER_KEY_exit_code "X-Exit-Code"
#define HTTP_HEADER_KEY_output_pos "X-Output-Position"
#define HTTP_HEADER_KEY_output_truncated "X-Output-Truncated"
#define HTTP_HEADER_KEY_file_path "X-File-Path"
#define HTTP_HEADER_KEY_file_mode "X-File-Mode"
#define HTTP_HEADER_KEY_file_user "X-File-User"
#define HTTP_HEADER_KEY_file_group "X-File-Group"
#define HTTP_HEADER_KEY_file_overwrite "X-File-Overwrite"
#define HTTP_HEADER_KEY_X_Send_File_Socket "X-Send-File-Socket"
#define HTTP_HEADER_KEY_X_Recv_File_Socket "X-Recv-File-Socket"
/// Reply header (daemon-set) carrying the socket transfer's jail scope: the caller's workspace dir.
#define HTTP_HEADER_KEY_file_jail_workspace "X-File-Jail-Workspace"
#define HTTP_HEADER_KEY_Forwarding_Host "X-Target-Host"
#define HTTP_HEADER_KEY_APPMESH_FORWARDED "X-AppMesh-Forwarded"
#define HTTP_HEADER_KEY_APPMESH_FORWARD_ROUTE "X-AppMesh-Forward-Route"
#define HTTP_HEADER_KEY_AppMesh_Node_Host "X-AppMesh-Node-Host"
#define HTTP_HEADER_KEY_AppMesh_Node_Port "X-AppMesh-Node-Port"
#define HTTP_HEADER_KEY_AppMesh_Node_Interval "X-AppMesh-Node-Interval"
#define HTTP_HEADER_KEY_X_Forwarded_Host "X-Forwarded-Host"
#define HTTP_HEADER_KEY_X_APPMESH_PROCESS_KEY "X-AppMesh-Process-Key"
#define HTTP_HEADER_KEY_X_Request_Key "X-Request-Key"
#define HTTP_HEADER_KEY_X_Timestamp "X-Timestamp"
#define HTTP_HEADER_KEY_X_Nonce "X-Nonce"
#define HTTP_HEADER_KEY_X_Signature "X-Signature"
/// Agent forwarding precheck marker: exempts the bearer-only GET /appmesh/principals/self probe.
#define HTTP_HEADER_KEY_X_Appmesh_Agent_Precheck "X-Appmesh-Agent-Precheck"
#define HTTP_HEADER_KEY_X_App_Name "X-App-Name"
#define HTTP_HEADER_KEY_X_Event_Type "X-Event-Type"
#define HTTP_HEADER_KEY_X_Subscription_Id "X-Subscription-Id"
/// Internal marker linking an SSE task-stream request to its live sink across the msgpack worker boundary.
#define HTTP_HEADER_KEY_X_AppMesh_Sse_Stream "X-AppMesh-Sse-Stream"
/// Namespace for legacy /appmesh/apps* routes; also accepted as the namespace query parameter.
#define HTTP_HEADER_KEY_X_AppMesh_Namespace "X-AppMesh-Namespace"
/// stdin injection: "true" closes the pipe write end (the process reads EOF).
#define HTTP_HEADER_KEY_X_Input_Close "X-Input-Close"

#define HTTP_QUERY_KEY_namespace "namespace"
#define HTTP_QUERY_KEY_stdout_position "stdout_position"
/// Defined only to be rejected at the output endpoint: the wire takes stdout_position.
#define HTTP_QUERY_KEY_position "position"
#define HTTP_QUERY_KEY_stdout_index "stdout_index"
#define HTTP_QUERY_KEY_stdout_maxsize "stdout_maxsize"
#define HTTP_QUERY_KEY_stdout_timeout "timeout"
#define HTTP_QUERY_KEY_process_uuid "process_uuid"
#define HTTP_QUERY_KEY_html "html"
#define HTTP_QUERY_KEY_json "json"
#define HTTP_QUERY_KEY_timeout "timeout"
#define HTTP_QUERY_KEY_lifecycle "lifecycle"
#define HTTP_QUERY_KEY_action_start "enable"
#define HTTP_QUERY_KEY_action_stop "disable"
#define HTTP_QUERY_KEY_loglevel "level"
#define HTTP_QUERY_KEY_label_value "value"

#define PERMISSION_KEY_view_app "app-view"
#define PERMISSION_KEY_view_app_output "app-output-view"
#define PERMISSION_KEY_view_all_app "app-view-all"
#define PERMISSION_KEY_view_host_resource "host-resource-view"
#define PERMISSION_KEY_app_reg "app-reg"
#define PERMISSION_KEY_app_control "app-control"
#define PERMISSION_KEY_app_delete "app-delete"
#define PERMISSION_KEY_app_manage_all "app-manage-all"
#define PERMISSION_KEY_run_app_async "app-run-async"
#define PERMISSION_KEY_run_app_sync "app-run-sync"
#define PERMISSION_KEY_run_task "app-run-task"
#define PERMISSION_KEY_file_download "file-download"
#define PERMISSION_KEY_file_upload "file-upload"
#define PERMISSION_KEY_file_delete "file-delete"
#define PERMISSION_KEY_host_forward "host-forward"
#define PERMISSION_KEY_label_view "label-view"
#define PERMISSION_KEY_label_set "label-set"
#define PERMISSION_KEY_label_delete "label-delete"
#define PERMISSION_KEY_config_view "config-view"
#define PERMISSION_KEY_config_set "config-set"
#define PERMISSION_KEY_principal_update "principal-set"
#define PERMISSION_KEY_principal_delete "principal-delete"
#define PERMISSION_KEY_principal_list "principal-list"
#define PERMISSION_KEY_role_update "role-set"
#define PERMISSION_KEY_role_delete "role-delete"
#define PERMISSION_KEY_role_view "role-view"
#define PERMISSION_KEY_permission_list "permission-list"
#define PERMISSION_KEY_app_subscribe "app-subscribe"
#define PERMISSION_KEY_workflow_admin "workflow-admin"
#define PERMISSION_KEY_namespace_set "namespace-set"
#define PERMISSION_KEY_policy_view "policy-view"
#define PERMISSION_KEY_policy_set "policy-set"
/// Internal Workflow-controller operation; not a role permission.
#define PERMISSION_KEY_workflow_secret "workflow-secret"
#define PERMISSION_KEY_docker_image_view "docker-image-view"
#define PERMISSION_KEY_docker_image_pull "docker-image-pull"
#define PERMISSION_KEY_docker_image_delete "docker-image-delete"

namespace web
{
	namespace http
	{
		typedef std::string method;

		class methods
		{
		public:
#define _METHODS
#define DAT(a, b) const static method a;
#include "http_constants.dat"
#undef _METHODS
#undef DAT
		};

		typedef unsigned short status_code;

		class status_codes
		{
		public:
#define _PHRASES
#define DAT(a, b, c) const static status_code a = b;
#include "http_constants.dat"
#undef _PHRASES
#undef DAT
		};

		class header_names
		{
		public:
#define _HEADER_NAMES
#define DAT(a, b) const static std::string a;
#include "http_constants.dat"
#undef _HEADER_NAMES
#undef DAT
		};

		class mime_types
		{
		public:
#define _MIME_TYPES
#define DAT(a, b) const static std::string a;
#include "http_constants.dat"
#undef _MIME_TYPES
#undef DAT
		};
	}
}

class NotFoundException : public std::logic_error
{
public:
	explicit NotFoundException(const char *) noexcept;
	explicit NotFoundException(const std::string &) noexcept;
};

/// HTTP 409: a name or file already exists.
class ConflictException : public std::runtime_error
{
public:
	explicit ConflictException(const char *msg) noexcept : std::runtime_error(msg) {}
	explicit ConflictException(const std::string &msg) noexcept : std::runtime_error(msg) {}
};

/// Cross-platform, thread-safe last-error text.
const char *last_error_msg();
