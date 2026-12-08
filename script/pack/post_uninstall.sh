#!/usr/bin/env bash

################################################################################
# RPM/DEB Post-Uninstallation Script
# Purpose: Remove App Mesh service files and clean up related files after
# package uninstallation.
# Usage: Automatically executed after package uninstallation.
# Supports: Linux (systemd/init.d)
################################################################################

set +e # Allow script to continue on errors
set -u # Exit on undefined variables

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
info() { log "INFO" "$@"; }
error() { log "ERROR" "$@"; }
die() { error "$@" && exit 1; }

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

setup_platform_vars() {
    # Same fallback order as setup.sh, which selected the path at install time.
    if [[ -d /usr/share/bash-completion/completions ]]; then
        readonly BASH_COMPLETION_DIR="/usr/share/bash-completion/completions"
    else
        readonly BASH_COMPLETION_DIR="/etc/bash_completion.d"
    fi
    readonly SYSTEMD_FILE="/etc/systemd/system/appmesh.service"
    readonly INITD_FILE="/etc/init.d/appmesh"
    readonly SERVICE_NAME="appmesh"

    readonly BASH_COMPLETION_PATH="${BASH_COMPLETION_DIR}/appm"
    readonly APPM_SOFTLINK="/usr/local/bin/appm"
}

cleanup_systemd_service() {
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

cleanup_initd_service() {
    if [[ -f "$INITD_FILE" || -L "$INITD_FILE" ]]; then
        info "Removing init.d service"
        if ! service "$SERVICE_NAME" stop 2>/dev/null; then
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

cleanup_service() {
    cleanup_systemd_service
    cleanup_initd_service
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

    if [[ -n "${SUDO_USER:-}" ]]; then
        user_home="/home/$SUDO_USER"
        sudo -u "$SUDO_USER" rm -f "${user_home}"/.appmesh.* 2>/dev/null || true
    else
        user_home="$HOME"
        rm -f "${user_home}"/.appmesh.* 2>/dev/null || true
    fi
}

cleanup_binary() {
    if [[ -L "$APPM_SOFTLINK" ]]; then
        info "Removing symbolic link to binary"
        rm -f "$APPM_SOFTLINK"
    fi
}

cleanup_purge_config() {
    [[ "${1:-}" == "purge" ]] || return 0
    local install_dir="/opt/appmesh"
    if [[ -n "${PROMPT_INSTALL_PATH:-}" && "$PROMPT_INSTALL_PATH" != "1" ]]; then
        install_dir="$PROMPT_INSTALL_PATH"
    fi
    install_dir="${install_dir%/}"
    if [[ "$(basename "$install_dir")" != "appmesh" && -f "${install_dir}/appmesh/appmesh.default" ]]; then
        install_dir="${install_dir}/appmesh"
    fi
    if [[ -f "${install_dir}/appmesh.default" ]]; then
        info "Removing environment configuration: ${install_dir}/appmesh.default"
        rm -f "${install_dir}/appmesh.default"
    fi
}

################################################################################
# Main Function
################################################################################
main() {
    # Only clean up on real removal (RPM $1=0, DEB remove/purge, or direct invocation).
    case "${1:-}" in
    "" | 0 | remove | purge) ;;
    *)
        info "Skipping post-uninstallation cleanup for package action: ${1}"
        return 0
        ;;
    esac

    info "Starting post-uninstallation cleanup"

    setup_platform_vars
    cleanup_service
    cleanup_bash_completion
    # cleanup_temp_files
    cleanup_binary
    cleanup_purge_config "$@"

    info "Post-uninstallation cleanup completed successfully"
}

# Execute main function
main "$@"
