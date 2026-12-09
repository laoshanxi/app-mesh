#!/usr/bin/env bash

################################################################################
## RPM/DEB Post-installation script
## Handles native relocation (RPM) and runs setup.sh
################################################################################

set -u # Exit on undefined variables

# The fixed path where the package payload was originally built to go
readonly BUILT_IN_PREFIX="/opt/appmesh"

# Default target is the built-in prefix, unless detected otherwise
declare TARGET_INSTALL_PATH="$BUILT_IN_PREFIX"
declare NATIVE_RELOCATION=0

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
info() { log "INFO" "$@"; }
die() { log "ERROR" "$@" && exit 1; }

# realpath helper
get_realpath() {
    local path="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath "$path" 2>/dev/null || echo "$path"
    elif command -v readlink >/dev/null 2>&1; then
        local resolved
        resolved=$(readlink -f "$path" 2>/dev/null) && echo "$resolved" && return
        echo "$path"
    else
        if [[ "$path" == /* ]]; then
            echo "$path"
        else
            echo "$(pwd)/$path"
        fi
    fi
}

# 1. Detect where the user/installer WANTS the files
determine_target_path() {
    # RPM sets RPM_INSTALL_PREFIX environment variable if --prefix or --relocate is used
    if [[ -n "${RPM_INSTALL_PREFIX:-}" ]]; then
        TARGET_INSTALL_PATH="$RPM_INSTALL_PREFIX"
        NATIVE_RELOCATION=1
        info "RPM Relocation detected at: $TARGET_INSTALL_PATH"
        return
    fi
}

# 2. Verify installation files at target path
finalize_files() {
    # Normalize paths (remove trailing slashes)
    TARGET_INSTALL_PATH="${TARGET_INSTALL_PATH%/}"
    local built_in_normalized="${BUILT_IN_PREFIX%/}"

    # Resolve to absolute path
    TARGET_INSTALL_PATH=$(get_realpath "$TARGET_INSTALL_PATH")

    info "Finalizing installation at: $TARGET_INSTALL_PATH"

    # If target == built-in, nothing to relocate
    if [[ "$TARGET_INSTALL_PATH" == "$built_in_normalized" ]]; then
        info "Installing to default location, no relocation needed."
        return
    fi

    # Native relocation (RPM) places files directly at TARGET_INSTALL_PATH.
    if [[ "$NATIVE_RELOCATION" -eq 1 ]]; then
        [[ -d "$TARGET_INSTALL_PATH/bin" ]] || die "Cannot find natively relocated installation files at $TARGET_INSTALL_PATH"
        info "Files found at target. Native relocation successful."
    elif [[ -d "$TARGET_INSTALL_PATH/bin" ]]; then
        info "Files found at target: $TARGET_INSTALL_PATH"
    else
        die "Cannot find installation files at $TARGET_INSTALL_PATH"
    fi

    # Update service templates with the relocated path
    update_service_paths "$TARGET_INSTALL_PATH"
}

update_service_paths() {
    local install_path="$1"
    local escaped_path=""
    info "Updating service configuration paths..."
    escaped_path=$(printf '%s' "$install_path" | sed -e 's/[\\&|]/\\&/g')

    local service="$install_path/script/appmesh.systemd.service"
    if [[ -f "$service" ]]; then
        info "Patching systemd service: $service"
        sed -i "s|/opt/appmesh|$escaped_path|g" "$service" || die "Failed to update service: $service"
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

# Execute main function
main "$@"
