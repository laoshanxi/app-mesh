# app.py
"""Application definition"""

import json
import copy
from datetime import datetime
from typing import Optional, Any, Dict
from enum import Enum, unique


def _get_str(data: Optional[dict], key: str) -> Optional[str]:
    """Retrieve a string value from a dictionary by key, if it exists and is a valid string."""
    if not data or key not in data:
        return None
    value = data[key]
    return value if value and isinstance(value, str) else None


def _get_int(data: Optional[dict], key: str) -> Optional[int]:
    """Retrieve an integer value from a dictionary by key, if it exists and is a valid integer."""
    if not data or key not in data or data[key] is None:
        return None

    value = data[key]
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _get_number(data: Optional[dict], key: str):
    """Retrieve a numeric value (int or float) from a dictionary by key."""
    if not data or key not in data or data[key] is None:
        return None
    value = data[key]
    if isinstance(value, (int, float)):
        return value
    return None


def _get_bool(data: Optional[dict], key: str) -> Optional[bool]:
    """Retrieve a boolean value from a dictionary by key, if it exists and is boolean-like."""
    if not data or key not in data or data[key] is None:
        return None
    return bool(data[key])


def _get_item(data: Optional[dict], key: str) -> Optional[Any]:
    """Retrieve a deep copy of a value from a dictionary by key, if it exists."""
    if not data or key not in data or data[key] is None:
        return None
    return copy.deepcopy(data[key])


class App:
    """
    An application in App Mesh, include all the process attributes,
    resource limitations, behaviors, and permissions.
    """

    @unique
    class Permission(Enum):
        """Application permission levels."""

        DENY = "1"
        READ = "2"
        WRITE = "3"

    class Behavior:
        """
        Application error handling behavior, including the default exit action and per-exit-code actions.
        """

        @unique
        class Action(Enum):
            """Actions for application exit behaviors."""

            RESTART = "restart"
            STANDBY = "standby"
            KEEPALIVE = "keepalive"
            REMOVE = "remove"

        def __init__(self, data: Optional[dict] = None) -> None:
            if isinstance(data, (str, bytes, bytearray)):
                data = json.loads(data)

            self.default_action = _get_str(data, "exit")
            """Default exit behavior (wire field ``exit``), options: 'restart', 'standby', 'keepalive', 'remove'."""

            self.exit_code_actions = _get_item(data, "exit_code_actions") or {}
            """Exit code specific behavior (exit code -> action, e.g., 0:restart, 1:standby), """
            """higher priority than default exit behavior."""

        def set_exit_behavior(self, action: "App.Behavior.Action") -> None:
            """Set default behavior for application exit."""
            self.default_action = action.value

        def set_exit_code_action(self, exit_code: int, action: "App.Behavior.Action") -> None:
            """Define the action for a specific exit code."""
            self.exit_code_actions[str(exit_code)] = action.value

        # SDK attribute name -> REST wire field name where the two differ.
        _WIRE_NAMES = {
            "default_action": "exit",
        }

        def _to_wire(self) -> dict:
            """Serialize attributes under their wire names (``_WIRE_NAMES``)."""
            output = copy.deepcopy(self.__dict__)
            for attr, wire in self._WIRE_NAMES.items():
                if attr in output:
                    output[wire] = output.pop(attr)
            return output

    class DailyWindow:
        """
        Application availability within a daily time window.
        Values are seconds after UTC midnight; the daemon reads them modulo one day.
        """

        def __init__(self, data: Optional[dict] = None) -> None:
            if isinstance(data, (str, bytes, bytearray)):
                data = json.loads(data)

            self.daily_start = _get_int(data, "daily_start")
            """Window start, seconds after UTC midnight."""

            self.daily_end = _get_int(data, "daily_end")
            """Window end, seconds after UTC midnight."""

        def set_daily_range(self, start: datetime, end: datetime) -> None:
            """Set the window from clock times; each argument is projected to UTC seconds of day (naive counts as local)."""
            self.daily_start = int(start.timestamp()) % 86400
            self.daily_end = int(end.timestamp()) % 86400

    class ResourceLimits:
        """
        Application resource limits, such as CPU and memory usage.
        """

        def __init__(self, data: Optional[dict] = None) -> None:
            if isinstance(data, (str, bytes, bytearray)):
                data = json.loads(data)

            self.cpu_shares = _get_int(data, "cpu_shares")
            """CPU shares, relative weight of CPU usage."""

            self.cpu_cores = _get_number(data, "cpu")
            """CPU core limit (fractional, e.g. 0.5, wire field ``cpu``); containers map it to NanoCPUs."""

            self.memory_mb = _get_int(data, "memory_mb")
            """Physical memory limit in MB."""

            self.memory_total_mb = _get_int(data, "memory_virt_mb")
            """Total memory plus swap limit in MB (wire field ``memory_virt_mb``); must be at least memory_mb."""

        # SDK attribute name -> REST wire field name where the two differ.
        _WIRE_NAMES = {
            "cpu_cores": "cpu",
            "memory_total_mb": "memory_virt_mb",
        }

        def _to_wire(self) -> dict:
            """Serialize attributes under their wire names (``_WIRE_NAMES``)."""
            output = copy.deepcopy(self.__dict__)
            for attr, wire in self._WIRE_NAMES.items():
                if attr in output:
                    output[wire] = output.pop(attr)
            return output

    def __init__(self, data: Optional[dict] = None) -> None:
        """Initialize an App instance with optional configuration data."""
        if isinstance(data, (str, bytes, bytearray)):
            data = json.loads(data)

        # Application configuration
        self.name = _get_str(data, "name")
        """app name (unique)"""
        self.command = _get_str(data, "command")
        """full command line with arguments"""
        self.shell = _get_bool(data, "shell")
        """Whether run command in shell mode (enables shell syntax such as pipes and compound commands)"""
        self.login_shell = _get_bool(data, "session_login")
        """Whether to run the app in a login shell (wire field ``session_login``), inheriting the user's full login environment"""
        self.description = _get_str(data, "description")
        """app description string"""
        self.metadata = _get_item(data, "metadata")
        """metadata string/JSON (input for app, pass to process stdin)"""
        self.stdin = _get_str(data, "stdin")
        """stdin wiring: "pipe" keeps the daemon write end open for send_input() byte injection while the process runs; "none" (default) uses /dev/null or the metadata launch file"""
        self.working_dir = _get_str(data, "working_dir")
        """working directory"""
        self.enabled = _get_bool(data, "enabled")
        """app enable flag: True for enabled, False for disabled"""
        self.docker_image = _get_str(data, "docker_image")
        """Docker image for containerized execution"""
        self.docker_ports = data.get("docker_ports", []) if data else []
        """container port publishings, docker run -p spelling (``[hostIp:]hostPort:containerPort[/protocol]``)"""
        self.docker_volumes = data.get("docker_volumes", []) if data else []
        """container bind mounts, docker run -v spelling"""
        self.docker_network = _get_str(data, "docker_network")
        """container network mode: host, bridge, none or a network name"""
        self.stdout_backup_count = _get_int(data, "stdout_backup_count")
        """maximum number of stdout log files to retain; the currently retained count is ``stdout_file_count``"""
        self.valid_from = _get_int(data, "start_time")
        """start date time for app (wire field ``start_time``, ISO8601 time format, e.g., '2020-10-11T09:22:05')"""
        self.valid_until = _get_int(data, "end_time")
        """end date time for app (wire field ``end_time``, ISO8601 time format, e.g., '2020-10-11T10:22:05')"""
        self.interval = _get_item(data, "interval")
        """start interval for short running app: integer seconds or ISO 8601 duration (e.g., 30, 'P1Y2M3DT4H5M6S', """
        """'P5W'); use ``cron_schedule`` for a cron expression"""
        self.cron_schedule = _get_str(data, "cron_schedule")
        """cron expression for the start schedule (e.g., '* */5 * * * *'); presence means the app runs on a cron schedule"""
        self.daily_window = App.DailyWindow(_get_item(data, "daily_limitation"))
        """Daily availability window (wire field ``daily_limitation``)"""
        self.stop_grace_period = _get_str(data, "stop_grace_period")
        """extra timeout seconds for stopping current process, support ISO 8601 durations (e.g., 'P1Y2M3DT4H5M6S' 'P5W')."""
        self.health_check_cmd = _get_str(data, "health_check_cmd")
        """health check script command (e.g., sh -x 'curl host:port/health', return 0 is health)"""
        self.depends_on = _get_item(data, "depends_on")
        """list of application names this app depends on; each must be registered, enabled, running and healthy before """
        """this app starts (continuously scheduled apps only, ``Optional[List[str]]``)"""
        self.permission = _get_int(data, "permission")
        """app user permission, two decimal digits [others][group], each digit deny:1, read:2, write:3. Only the tens """
        """digit (others) is evaluated by the daemon for non-owner access; see ``set_permission()``."""
        self.behavior = App.Behavior(_get_item(data, "behavior"))

        self.env = data.get("env", {}) if data else {}
        """environment variables (e.g., -e env1=value1 -e env2=value2); registry credentials (APP_DOCKER_REGISTRY_SERVER/USER/PASSWORD) """
        """belong in ``secret_env`` (``set_env(..., secure=True)``) so they stay protected at rest"""
        self.secret_env = data.get("secret_env", {}) if data else {}
        """security environment variables protected by Engine at rest"""
        self.pid = _get_int(data, "pid")
        """process id used to attach to the running process"""
        self.resource_limits = App.ResourceLimits(_get_item(data, "resource_limit"))
        """Resource limits (wire field ``resource_limit``)"""

        # Read-only attributes
        self.register_time = _get_int(data, "register_time")
        """app register time"""
        self.start_count = _get_int(data, "starts")
        """number of times started (wire field ``starts``)"""
        self.owner_principal_id = _get_str(data, "owner_principal_id")
        """immutable principal ID that owns the app (assigned by Engine)"""
        self.owner_display_name = _get_str(data, "owner_display_name")
        """response-only owner label for display; never an authorization key"""
        self.process_user = _get_str(data, "pid_user")
        """process OS user name (wire field ``pid_user``); distinct from the owning principal"""
        self.pstree = _get_str(data, "pstree")
        """process tree"""
        self.container_id = _get_str(data, "container_id")
        """docker container id"""
        self.memory_usage = _get_int(data, "memory")
        """memory usage of the process tree in bytes (wire field ``memory``)"""
        self.cpu_usage = _get_number(data, "cpu")
        """cpu usage of the process tree in percent, can exceed 100 on multi-core (wire field ``cpu``)"""
        self.fd_count = _get_int(data, "fd")
        """open file descriptor count of the process tree (wire field ``fd``)"""
        self.stdout_file_count = _get_int(data, "stdout_file_count")
        """count of rotated stdout log files currently retained (retention cap is ``stdout_backup_count``)"""
        self.last_start_time = _get_int(data, "last_start_time")
        """last start time"""
        self.last_exit_time = _get_int(data, "last_exit_time")
        """last exit time"""
        self.last_error = _get_str(data, "last_error")
        """last error message"""
        self.waiting_for = _get_item(data, "waiting_for")
        """read-only: dependency names not yet satisfied at the last scheduler pass (``Optional[List[str]]``, absent """
        """when nothing is held)"""
        self.next_start_time = _get_int(data, "next_start_time")
        """next start time"""
        self.health = _get_int(data, "health")
        """health status: 0 for healthy, 1 for unhealthy"""
        self.exit_code = _get_int(data, "return_code")
        """last process exit code (wire field ``return_code``)"""
        self.task_id = _get_int(data, "task_id")
        """current task id"""
        self.task_status = _get_str(data, "task_status")
        """task status"""
        self.subscription_id = _get_str(data, "subscription_id")
        """subscription id returned by the daemon when register_app is called atomically with subscribe_events on a TCP/WSS """
        """client; empty for HTTP or when no subscribe_events was supplied"""

    @staticmethod
    def _permission_digit(digit: int) -> Optional["App.Permission"]:
        """Map a single permission digit to a ``Permission`` enum value, or None when out of range."""
        try:
            return App.Permission(str(digit))
        except ValueError:
            return None

    @property
    def others_permission(self) -> Optional["App.Permission"]:
        """Typed view of the other-users digit (tens place) of the ``permission`` int."""
        return None if self.permission is None else self._permission_digit(self.permission // 10 % 10)

    def set_valid_time(self, start: Optional[datetime], end: Optional[datetime]) -> None:
        """Define the valid time window for the application."""
        self.valid_from = int(start.timestamp()) if start else None
        self.valid_until = int(end.timestamp()) if end else None

    def set_env(self, key: str, value: str, secure: bool = False) -> None:
        """Set an environment variable, marking it secure if specified."""
        target = self.secret_env if secure else self.env
        target[key] = value

    def set_permission(self, others: Permission) -> None:
        """Define the application permission for non-owner principals.

        The daemon reads only the ``others`` grant (tens digit); the ones digit mirrors
        it because the daemon never evaluates a group digit.
        """
        digit = int(others.value)
        self.permission = digit * 10 + digit

    def __str__(self) -> str:
        """Return a JSON string representation of the application (display path; NaN-safe)."""
        return json.dumps(self.to_dict())

    # SDK attribute name -> REST wire field name where the two differ.
    _WIRE_NAMES = {
        "exit_code": "return_code",
        "cpu_usage": "cpu",
        "memory_usage": "memory",
        "start_count": "starts",
        "fd_count": "fd",
        "login_shell": "session_login",
        "resource_limits": "resource_limit",
        "daily_window": "daily_limitation",
        "valid_from": "start_time",
        "valid_until": "end_time",
        "process_user": "pid_user",
    }

    def to_dict(self) -> Dict[str, Any]:
        """Convert the application data into a JSON-compatible dictionary, removing empty items.
        Attributes are serialized under their wire names (``_WIRE_NAMES``); nested objects
        with ``_to_wire()`` serialize their own fields under their wire names."""
        output = copy.deepcopy(self.__dict__)
        for attr, wire in self._WIRE_NAMES.items():
            if attr in output:
                output[wire] = output.pop(attr)
        for attr, value in output.items():
            if hasattr(value, "_to_wire"):
                output[attr] = value._to_wire()
            elif hasattr(value, "__dict__"):
                output[attr] = value.__dict__

        self._clean_empty(output)
        return output

    @staticmethod
    def _clean_empty(data: dict) -> None:
        """Recursively remove None, empty string, and empty dict values from nested dictionaries (except 'metadata')."""
        keys_to_delete = []
        for key, value in data.items():
            if isinstance(value, dict) and key != "metadata":
                App._clean_empty(value)
                if not value:
                    keys_to_delete.append(key)
            elif value in (None, "", {}):
                keys_to_delete.append(key)

        for key in keys_to_delete:
            del data[key]
