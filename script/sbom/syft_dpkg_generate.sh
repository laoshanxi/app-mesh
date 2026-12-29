#!/bin/bash

set -euo pipefail

readonly SCAN_DIR="package_root/lib"
readonly OUTPUT_DIR="package_root"
readonly PACKAGE_LIST_FILE="dependency_list.txt"
readonly DPKG_STATUS_FILE="/var/lib/dpkg/status"
readonly DPKG_INFO_DIR="/var/lib/dpkg/info"
readonly TEMP_STATUS_FILE=$(mktemp)

cleanup() {
    rm -f "$TEMP_STATUS_FILE"
}
trap cleanup EXIT

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >&2
}

die() {
    log "ERROR: $1"
    exit 1
}

find_binaries() {
    local scan_dir="$1"
    local -a binaries=()

    [[ -d "$scan_dir" ]] || die "Directory $scan_dir does not exist"

    log "Scanning directory: $scan_dir"

    while IFS= read -r -d '' file; do
        if [[ -x "$file" || "$file" == *.so* ]]; then
            binaries+=("$(basename "$file")")
        fi
    done < <(find "$scan_dir" -type f -print0)

    [[ ${#binaries[@]} -gt 0 ]] || die "No binaries found in $scan_dir"

    log "Found ${#binaries[@]} binaries"
    printf '%s\n' "${binaries[@]}"
}

find_package_for_binary() {
    local binary="$1"
    local package=""

    package=$(dpkg -S "$binary" 2>/dev/null | head -1 | cut -d: -f1 || true)

    if [[ -z "$package" ]]; then
        package=$(dpkg -S "*/$binary" 2>/dev/null | head -1 | cut -d: -f1 || true)
    fi

    if [[ -z "$package" ]]; then
        local full_path
        full_path=$(which "$binary" 2>/dev/null || true)
        if [[ -n "$full_path" ]]; then
            package=$(dpkg -S "$full_path" 2>/dev/null | head -1 | cut -d: -f1 || true)
        fi
    fi

    echo "$package"
}

find_packages() {
    local -a binaries=("$@")
    local -a packages=()
    local package

    log "Looking up packages for ${#binaries[@]} binaries..."

    for binary in "${binaries[@]}"; do
        package=$(find_package_for_binary "$binary")

        if [[ -n "$package" ]]; then
            packages+=("$package")
            log "Found package for $binary: $package"
        else
            log "Warning: No package found for binary: $binary"
        fi
    done

    [[ ${#packages[@]} -gt 0 ]] || die "No packages found for any binaries"

    printf '%s\n' "${packages[@]}"
}

create_package_list() {
    local -a packages=("$@")
    local -a dedup_packages

    log "Creating deduplicated package list..."
    readarray -t dedup_packages < <(printf '%s\n' "${packages[@]}" | sort -u)

    printf '%s\n' "${dedup_packages[@]}" >"$PACKAGE_LIST_FILE"
    log "Wrote ${#dedup_packages[@]} packages to $PACKAGE_LIST_FILE"
}

update_dpkg_database() {
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    log "Filtering dpkg database..."
    if ! python3 "$script_dir/syft_dpkg_filter.py" "$DPKG_STATUS_FILE" "$TEMP_STATUS_FILE" "$PACKAGE_LIST_FILE"; then
        die "Failed to filter dpkg database"
    fi

    mkdir -p "$OUTPUT_DIR/var/lib/dpkg"

    cp -rf --parents /var/lib/dpkg "$OUTPUT_DIR/" || true
    if ! cp "$TEMP_STATUS_FILE" "$OUTPUT_DIR/var/lib/dpkg/status"; then
        die "Failed to update status file"
    fi

    log "Updated dpkg status file"
}

copy_package_info() {
    local target_info_dir="$OUTPUT_DIR/var/lib/dpkg/info"

    log "Setting up package info directory..."
    rm -rf "$target_info_dir"
    mkdir -p "$target_info_dir"

    log "Copying package info files..."
    while IFS= read -r package; do
        if compgen -G "$DPKG_INFO_DIR/${package}*" >/dev/null 2>&1; then
            cp "$DPKG_INFO_DIR/${package}"* "$target_info_dir/"
            log "Copied info for package: $package"
        else
            log "Warning: No info files found for package: $package"
        fi
    done <"$PACKAGE_LIST_FILE"

    log "Package info setup completed"
}

main() {
    log "Starting dependency extraction process..."

    readarray -t binaries < <(find_binaries "$SCAN_DIR")

    readarray -t packages < <(find_packages "${binaries[@]}")

    create_package_list "${packages[@]}"

    update_dpkg_database

    copy_package_info

    log "Process completed successfully"
}

main "$@"
