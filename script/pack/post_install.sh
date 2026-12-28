#!/usr/bin/env bash


set -u

readonly BUILT_IN_PREFIX="/opt/appmesh"

declare TARGET_INSTALL_PATH="$BUILT_IN_PREFIX"
declare NATIVE_RELOCATION=0

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
info() { log "INFO" "$@"; }
die() { log "ERROR" "$@" && exit 1; }

detect_os() {
    case "$(uname -s)" in
    Darwin*) echo "macos" ;;
    Linux*) echo "linux" ;;
    *) echo "unknown" ;;
    esac
}

get_realpath() {
    local path="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath "$path" 2>/dev/null || echo "$path"
    elif command -v readlink >/dev/null 2>&1; then
        local resolved
        resolved=$(readlink -f "$path" 2>/dev/null) && echo "$resolved" && return
        if [[ "$(detect_os)" == "macos" ]]; then
            python3 -c "import os,sys; print(os.path.realpath(sys.argv[1]))" "$path" 2>/dev/null || echo "$path"
        else
            echo "$path"
        fi
    else
        if [[ "$path" == /* ]]; then
            echo "$path"
        else
            echo "$(pwd)/$path"
        fi
    fi
}

determine_target_path() {
    local os_type
    os_type=$(detect_os)

    # PRIORITY 1: MacOS Native Installer Destination
    # The macOS installer passes the destination path as the $2 argument to this script
    if [[ "$os_type" == "macos" ]] && [[ -n "${2:-}" ]]; then
        TARGET_INSTALL_PATH="$2"
        NATIVE_RELOCATION=1
        info "MacOS Installer requested install to: $TARGET_INSTALL_PATH"
        return
    fi

    # PRIORITY 2: RPM Native Relocation
    # RPM sets RPM_INSTALL_PREFIX environment variable if --prefix or --relocate is used
    if [[ -n "${RPM_INSTALL_PREFIX:-}" ]]; then
        TARGET_INSTALL_PATH="$RPM_INSTALL_PREFIX"
        NATIVE_RELOCATION=1
        info "RPM Relocation detected at: $TARGET_INSTALL_PATH"
        return
    fi
}

finalize_files() {
    TARGET_INSTALL_PATH="${TARGET_INSTALL_PATH%/}"
    local built_in_normalized="${BUILT_IN_PREFIX%/}"

    TARGET_INSTALL_PATH=$(get_realpath "$TARGET_INSTALL_PATH")

    info "Finalizing installation at: $TARGET_INSTALL_PATH"

    if [[ "$TARGET_INSTALL_PATH" == "$built_in_normalized" ]]; then
        info "Installing to default location, no relocation needed."
        return
    fi

    if [[ "$NATIVE_RELOCATION" -eq 1 ]]; then
        [[ -d "$TARGET_INSTALL_PATH/bin" ]] || die "Cannot find natively relocated installation files at $TARGET_INSTALL_PATH"
        info "Files found at target. Native relocation successful."
    elif [[ -d "$TARGET_INSTALL_PATH/bin" ]]; then
        info "Files found at target: $TARGET_INSTALL_PATH"
    else
        die "Cannot find installation files at $TARGET_INSTALL_PATH"
    fi

    update_service_paths "$TARGET_INSTALL_PATH"
}

update_service_paths() {
    local install_path="$1"
    local escaped_path=""
    local os_type
    os_type=$(detect_os)

    info "Updating service configuration paths..."
    escaped_path=$(printf '%s' "$install_path" | sed -e 's/[\\&|]/\\&/g')

    if [[ "$os_type" == "macos" ]]; then
        local plist="$install_path/script/appmesh.launchd.plist"
        if [[ -f "$plist" ]]; then
            info "Patching macOS plist: $plist"
            sed -i '' "s|/opt/appmesh|$escaped_path|g" "$plist" || die "Failed to update plist: $plist"
        fi
    else
        local service="$install_path/script/appmesh.systemd.service"
        if [[ -f "$service" ]]; then
            info "Patching systemd service: $service"
            sed -i "s|/opt/appmesh|$escaped_path|g" "$service" || die "Failed to update service: $service"
        fi
    fi
}

run_setup() {
    local setup_script="$TARGET_INSTALL_PATH/script/setup.sh"
    if [[ -f "$setup_script" ]]; then
        info "Executing setup script: $setup_script"
        if [[ -x /usr/bin/bash ]]; then
            /usr/bin/bash "$setup_script" || die "Setup script failed: $setup_script"
        elif [[ -x /bin/bash ]]; then
            /bin/bash "$setup_script" || die "Setup script failed: $setup_script"
        else
            bash "$setup_script" || die "Setup script failed: $setup_script"
        fi
    else
        info "Setup script not found at $setup_script, skipping."
    fi
}

main() {
    info "Starting post installation"
    determine_target_path "$@"
    finalize_files
    run_setup
    info "Post-install complete."
}

main "$@"
