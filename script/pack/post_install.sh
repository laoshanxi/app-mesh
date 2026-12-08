#!/usr/bin/env bash

################################################################################
## RPM/DEB Post-installation script
## Handles: Native Relocation (RPM) and Manual Relocation (DEB)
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
    # PRIORITY 1: RPM Native Relocation
    # RPM sets RPM_INSTALL_PREFIX environment variable if --prefix or --relocate is used
    if [[ -n "${RPM_INSTALL_PREFIX:-}" ]]; then
        TARGET_INSTALL_PATH="$RPM_INSTALL_PREFIX"
        NATIVE_RELOCATION=1
        info "RPM Relocation detected at: $TARGET_INSTALL_PATH"
        return
    fi

    # PRIORITY 2: Manual Environment Variable (User Override)
    # Useful for DEB packages or manual script runs
    if [[ -n "${PROMPT_INSTALL_PATH:-}" ]] && [[ "$PROMPT_INSTALL_PATH" != "1" ]]; then
        TARGET_INSTALL_PATH="$PROMPT_INSTALL_PATH"
        info "Environment variable requested install to: $TARGET_INSTALL_PATH"
        return
    fi

    # PRIORITY 3: Interactive Prompt (Only if explicitly enabled)
    if [[ "${PROMPT_INSTALL_PATH:-}" == "1" ]]; then
        read -r -p "Enter installation path [${BUILT_IN_PREFIX}]: " USER_INPUT
        TARGET_INSTALL_PATH="${USER_INPUT:-$BUILT_IN_PREFIX}"
    fi
}

# 2. Handle the files (Move if necessary, or just verify)
finalize_files() {
    # Normalize paths (remove trailing slashes)
    TARGET_INSTALL_PATH="${TARGET_INSTALL_PATH%/}"
    local built_in_normalized="${BUILT_IN_PREFIX%/}"

    # Resolve to absolute path
    TARGET_INSTALL_PATH=$(get_realpath "$TARGET_INSTALL_PATH")

    # Only append /appmesh if files don't exist at the target and we're doing manual relocation
    # Native relocation (RPM) installs directly to the target path
    if [[ "$(basename "$TARGET_INSTALL_PATH")" != "appmesh" ]] && [[ ! -d "$TARGET_INSTALL_PATH/bin" ]]; then
        TARGET_INSTALL_PATH="$TARGET_INSTALL_PATH/appmesh"
    fi

    info "Finalizing installation at: $TARGET_INSTALL_PATH"

    # If target == built-in, nothing to relocate
    if [[ "$TARGET_INSTALL_PATH" == "$built_in_normalized" ]]; then
        info "Installing to default location, no relocation needed."
        return
    fi

    # CASE A: Native Relocation Happened (RPM)
    # The installer placed files directly at $TARGET_INSTALL_PATH.
    if [[ "$NATIVE_RELOCATION" -eq 1 ]]; then
        [[ -d "$TARGET_INSTALL_PATH/bin" ]] || die "Cannot find natively relocated installation files at $TARGET_INSTALL_PATH"
        info "Files found at target. Native relocation successful."

    # CASE B: Manual Relocation Needed (DEB or Custom Move)
    # Copy newly unpacked payload over target even when upgrading an existing relocated install.
    elif [[ -d "$built_in_normalized/bin" ]]; then
        info "Moving files from $built_in_normalized to $TARGET_INSTALL_PATH"

        # Create target directory
        mkdir -p "$TARGET_INSTALL_PATH" || die "Failed to create directory: $TARGET_INSTALL_PATH"

        # Include hidden runtime state and support cross-filesystem relocation.
        cp -RPpf "$built_in_normalized/." "$TARGET_INSTALL_PATH/" || die "Failed to copy files"
        rm -rf "$built_in_normalized"
    elif [[ -d "$TARGET_INSTALL_PATH/bin" ]]; then
        info "Files already present at target: $TARGET_INSTALL_PATH"
    else
        die "Cannot find installation files at $TARGET_INSTALL_PATH or $built_in_normalized"
    fi

    # Update Service Files with the REAL path
    update_service_paths "$TARGET_INSTALL_PATH"
}

update_service_paths() {
    local install_path="$1"
    info "Updating service configuration paths..."

    local service="$install_path/script/appmesh.systemd.service"
    if [[ -f "$service" ]]; then
        info "Patching systemd service: $service"
        # Use | as delimiter to avoid escaping issues with paths
        sed -i "s|/opt/appmesh|$install_path|g" "$service" || die "Failed to update service: $service"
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
