#!/usr/bin/env bash

################################################################################
# RPM/DEB/PKG Post-Uninstallation Script
# Purpose: Remove App Mesh service files and clean up related files after
# package uninstallation.
# Usage: Automatically executed after package uninstallation.
# Supports: Linux (systemd/init.d) and macOS (launchd)
################################################################################

set +e # Allow script to continue on errors
set -u # Exit on undefined variables

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
info() { log "INFO" "$@"; }
error() { log "ERROR" "$@"; }
die() { error "$@" && exit 1; }

detect_os() {
    case "$(uname -s)" in
    Darwin*) echo "macos" ;;
    Linux*) echo "linux" ;;
    *) echo "unknown" ;;
    esac
}

# Same distro detection as setup.sh's get_os_type, so the unregister below
# mirrors exactly the registration install performed.
detect_linux_distro() {
    if [ -f /etc/os-release ]; then
        # shellcheck source=/dev/null
        . /etc/os-release
        printf '%s\n' "${ID:-unknown}"
    elif [ -f /etc/redhat-release ]; then
        printf '%s\n' rhel
    elif [ -f /etc/debian-version ]; then
        printf '%s\n' debian
    else
        printf '%s\n' unknown
    fi
}

detect_install_dir() {
    local os_type="$1"
    shift
    local install_path=""

    if [[ "$os_type" == "macos" && -n "${2:-}" ]]; then
        install_path="$2"
    fi
    if [[ -z "$install_path" && -n "${RPM_INSTALL_PREFIX:-}" ]]; then
        install_path="$RPM_INSTALL_PREFIX"
    fi
    if [[ -z "$install_path" && -n "$SYSTEMD_FILE" && -f "$SYSTEMD_FILE" ]]; then
        install_path=$(sed -n 's/^WorkingDirectory=//p' "$SYSTEMD_FILE" | tail -n 1)
    fi
    if [[ -z "$install_path" && -n "$LAUNCHD_FILE" && -f "$LAUNCHD_FILE" ]]; then
        install_path=$(plutil -extract WorkingDirectory raw "$LAUNCHD_FILE" 2>/dev/null || true)
    fi
    if [[ -z "$install_path" && -n "$INITD_FILE" && -L "$INITD_FILE" ]]; then
        local initd_target=""
        initd_target=$(readlink -f "$INITD_FILE" 2>/dev/null || readlink -m "$INITD_FILE" 2>/dev/null || readlink "$INITD_FILE" 2>/dev/null || true)
        case "$initd_target" in
        /*) ;;
        "") ;;
        *) initd_target="/etc/init.d/${initd_target}" ;;
        esac
        if [[ -n "$initd_target" ]]; then
            install_path=$(cd "$(dirname "$initd_target")/.." 2>/dev/null && pwd -P || dirname "$(dirname "$initd_target")")
        fi
    fi

    install_path="${install_path%/}"
    printf '%s\n' "${install_path:-/opt/appmesh}"
}

setup_platform_vars() {
    local os_type
    os_type=$(detect_os)

    if [[ "$os_type" == "macos" ]]; then
        readonly BASH_COMPLETION_DIR="$(brew --prefix 2>/dev/null || echo /opt/homebrew)/etc/bash_completion.d"
        readonly LAUNCHD_FILE="/Library/LaunchDaemons/com.laoshanxi.appmesh.plist"
        readonly SERVICE_NAME="com.laoshanxi.appmesh"
        readonly SYSTEMD_FILE=""
        readonly INITD_FILE=""
    else
        # Same fallback order as setup.sh, which selected the path at install time.
        if [[ -d /usr/share/bash-completion/completions ]]; then
            readonly BASH_COMPLETION_DIR="/usr/share/bash-completion/completions"
        else
            readonly BASH_COMPLETION_DIR="/etc/bash_completion.d"
        fi
        readonly SYSTEMD_FILE="/etc/systemd/system/appmesh.service"
        readonly INITD_FILE="/etc/init.d/appmesh"
        readonly SERVICE_NAME="appmesh"
        readonly LAUNCHD_FILE=""
    fi

    # Detect install dir before cleanup_service removes unit/plist/initd files.
    readonly PROG_HOME="$(detect_install_dir "$os_type" "$@")"
    readonly BASH_COMPLETION_PATH="${BASH_COMPLETION_DIR}/appm"
    readonly APPM_SOFTLINK="/usr/local/bin/appm"
}

cleanup_linux_systemd_service() {
    [[ -z "$SYSTEMD_FILE" ]] && return 0

    if [[ -f "$SYSTEMD_FILE" ]]; then
        info "Removing systemd service"
        if ! systemctl stop "$SERVICE_NAME" 2>/dev/null; then
            error "Failed to stop $SERVICE_NAME service"
        fi
        if ! systemctl disable "$SERVICE_NAME" 2>/dev/null; then
            error "Failed to disable $SERVICE_NAME service"
        fi
        rm -f "$SYSTEMD_FILE"
        systemctl daemon-reload
    fi
}

cleanup_linux_initd_service() {
    [[ -z "$INITD_FILE" ]] && return 0

    if [[ -f "$INITD_FILE" || -L "$INITD_FILE" ]]; then
        info "Removing init.d service"
        if ! service appmesh stop 2>/dev/null; then
            error "Failed to stop $SERVICE_NAME service"
        fi
        # Undo the registration setup.sh performed, or the runlevel links
        # outlive the removed init script.
        case "$(detect_linux_distro)" in
        rhel | centos)
            command -v chkconfig >/dev/null 2>&1 && chkconfig --del appmesh 2>/dev/null || true
            ;;
        debian | ubuntu)
            command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f appmesh remove 2>/dev/null || true
            ;;
        esac
        rm -f "$INITD_FILE"
    fi
}

cleanup_macos_launchd_service() {
    [[ -z "$LAUNCHD_FILE" ]] && return 0

    if [[ -f "$LAUNCHD_FILE" ]]; then
        info "Removing launchd service"
        if ! launchctl unload "$LAUNCHD_FILE" 2>/dev/null; then
            error "Failed to unload $SERVICE_NAME service"
        fi
        rm -f "$LAUNCHD_FILE"
    fi

    local user_launchd_dir="/Users/${SUDO_USER:-$USER}/Library/LaunchAgents"
    local user_launchd_file="${user_launchd_dir}/${SERVICE_NAME}.plist"
    if [[ -f "$user_launchd_file" ]]; then
        info "Removing user-specific launchd service"
        if [[ -n "${SUDO_USER:-}" ]]; then
            sudo -u "$SUDO_USER" launchctl unload "$user_launchd_file" 2>/dev/null || true
        else
            launchctl unload "$user_launchd_file" 2>/dev/null || true
        fi
        rm -f "$user_launchd_file"
    fi
}

cleanup_service() {
    local os_type
    os_type=$(detect_os)

    if [[ "$os_type" == "macos" ]]; then
        cleanup_macos_launchd_service
    else
        cleanup_linux_systemd_service
        cleanup_linux_initd_service
    fi
}

cleanup_bash_completion() {
    if [[ -f "$BASH_COMPLETION_PATH" ]]; then
        info "Removing bash completion file"
        rm -f "$BASH_COMPLETION_PATH"
    fi
}

cleanup_temp_files() {
    info "Cleaning up temporary files"
    local user_home
    local os_type
    os_type=$(detect_os)

    if [[ -n "${SUDO_USER:-}" ]]; then
        if [[ "$os_type" == "macos" ]]; then
            user_home="/Users/$SUDO_USER"
        else
            user_home="/home/$SUDO_USER"
        fi
        sudo -u "$SUDO_USER" rm -f "${user_home}"/.appmesh.* 2>/dev/null || true
    else
        user_home="$HOME"
        rm -f "${user_home}"/.appmesh.* 2>/dev/null || true
    fi
}

cleanup_binary() {
    if [[ -L "$APPM_SOFTLINK" ]]; then
        local target=""
        target=$(readlink -f "$APPM_SOFTLINK" 2>/dev/null || readlink -m "$APPM_SOFTLINK" 2>/dev/null || readlink "$APPM_SOFTLINK" 2>/dev/null || true)
        case "$target" in
        /*) ;;
        "") ;;
        *) target="$(dirname "$APPM_SOFTLINK")/${target}" ;;
        esac
        local prefix="${PROG_HOME%/}/"
        if [[ "$target" == "${prefix}"* ]]; then
            info "Removing symbolic link to binary: $APPM_SOFTLINK -> $target"
            rm -f "$APPM_SOFTLINK"
        else
            info "Keeping $APPM_SOFTLINK (points outside ${PROG_HOME}: ${target:-unknown})"
        fi
    fi
}

cleanup_macos_specific() {
    local os_type
    os_type=$(detect_os)

    if [[ "$os_type" == "macos" ]]; then
        info "Performing macOS-specific cleanup"
        find "$PROG_HOME" -name ".DS_Store" -delete 2>/dev/null || true
        xattr -rc "$PROG_HOME" 2>/dev/null || true
    fi
}

cleanup_purge_config() {
    [[ "${1:-}" == "purge" ]] || return 0
    local env_file="${PROG_HOME%/}/appmesh.default"
    if [[ -f "$env_file" ]]; then
        info "Removing environment configuration: $env_file"
        rm -f "$env_file"
    fi
}

################################################################################
# Main Function
################################################################################
main() {
    # Only clean up on real removal (RPM $1=0, DEB remove/purge, or direct invocation).
    if [[ "$(detect_os)" == "linux" ]]; then
        case "${1:-}" in
        "" | 0 | remove | purge) ;;
        *)
            info "Skipping post-uninstallation cleanup for package action: ${1}"
            return 0
            ;;
        esac
    fi

    info "Starting post-uninstallation cleanup"

    setup_platform_vars "$@"
    cleanup_service
    cleanup_bash_completion
    # cleanup_temp_files
    cleanup_binary
    cleanup_purge_config "$@"
    cleanup_macos_specific

    info "Post-uninstallation cleanup completed successfully"
}

# Execute main function
main "$@"
