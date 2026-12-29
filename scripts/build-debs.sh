#!/usr/bin/env bash
set -euo pipefail

# Build Debian packages from pre-built binaries in build/binaries/.
#
# Usage: ./scripts/build-debs.sh [TARGET...]
#
# If no targets are specified, packages are built for all targets found
# in build/binaries/. The output .deb files are placed in build/debs/.

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BINARIES_DIR="${PROJECT_DIR}/build/binaries"
OUTPUT_DIR="${PROJECT_DIR}/build/debs"

# Map Rust target triples to Debian architectures.
rust_target_to_deb_arch() {
    local target="$1"
    case "${target}" in
        x86_64-unknown-linux-*)  echo "amd64" ;;
        i686-unknown-linux-*)    echo "i386" ;;
        aarch64-unknown-linux-*) echo "arm64" ;;
        armv7-unknown-linux-*)   echo "armhf" ;;
        arm-unknown-linux-*hf)   echo "armhf" ;;
        arm-unknown-linux-*)     echo "armel" ;;
        riscv64gc-unknown-linux-*) echo "riscv64" ;;
        *)
            echo "error: unsupported target: ${target}" >&2
            return 1
            ;;
    esac
}

# Extract the libc variant (musl or gnu) from a Rust target triple.
rust_target_to_libc() {
    local target="$1"
    case "${target}" in
        *-musl*) echo "musl" ;;
        *-gnu*)  echo "gnu" ;;
        *)
            echo "error: cannot determine libc for target: ${target}" >&2
            return 1
            ;;
    esac
}

source "${PROJECT_DIR}/scripts/debian-version.sh"

# Descriptions keyed by binary name.
description_for() {
    case "$1" in
        rugix-ctrl)    echo "Rugix system management tool" ;;
        rugix-bundler) echo "Rugix bundle creation tool" ;;
        rugix-bakery)  echo "Rugix image builder" ;;
        rugix-isolate) echo "Rugix isolation utility" ;;
        *)             echo "Rugix component" ;;
    esac
}

build_deb() {
    local binary_path="$1"
    local deb_arch="$2"
    local version="$3"
    local libc="$4"

    local binary_name
    binary_name="$(basename "${binary_path}")"

    # Package name includes the libc variant to distinguish musl from gnu
    # builds. Both install the same binary path, so they conflict.
    local package_name="${binary_name}-${libc}"

    # Build the Conflicts list excluding the package itself.
    local conflicts=""
    for variant in musl gnu; do
        if [ "${variant}" != "${libc}" ]; then
            conflicts="${binary_name}-${variant}"
        fi
    done

    local description
    description="$(description_for "${binary_name}") (${libc})"

    local staging_dir
    staging_dir="$(mktemp -d)"
    trap "rm -rf '${staging_dir}'" RETURN

    # Install the binary.
    install -Dm755 "${binary_path}" "${staging_dir}/usr/bin/${binary_name}"

    local depends=""
    if [ "${binary_name}" = "rugix-ctrl" ]; then
        depends="ca-certificates, init-system-helpers (>= 1.63)"
        if [ -z "${RUGIX_COMPLETIONS_DIR:-}" ]; then
            (
                cd "$PROJECT_DIR"
                host=$(rustc --print host-tuple)
                target_dir=${CARGO_TARGET_DIR:-target}
                cargo build --locked --bin rugix-ctrl --target "$host" --target-dir "$target_dir"
                bash scripts/build-completions.sh "$target_dir/$host/debug/rugix-ctrl"
            )
            RUGIX_COMPLETIONS_DIR="$PROJECT_DIR/build/completions"
        fi
        local share="$staging_dir/usr/share"
        install -Dm644 "$RUGIX_COMPLETIONS_DIR/rugix-ctrl.bash" "$share/bash-completion/completions/rugix-ctrl"
        install -Dm644 "$RUGIX_COMPLETIONS_DIR/rugix-ctrl.fish" "$share/fish/vendor_completions.d/rugix-ctrl.fish"
        install -Dm644 "$RUGIX_COMPLETIONS_DIR/rugix-ctrl.zsh" "$share/zsh/vendor-completions/_rugix-ctrl"
        for unit in rugix-apps-restore-units.service rugix-apps-recover.service; do
            install -Dm644 "${PROJECT_DIR}/crates/apps/rugix-ctrl/assets/${unit}" \
                "${staging_dir}/usr/lib/systemd/system/${unit}"
        done
        for script in postinst prerm postrm; do
            install -Dm755 "${PROJECT_DIR}/packaging/debian/rugix-ctrl.${script}" \
                "${staging_dir}/DEBIAN/${script}"
        done
    fi

    # Install the copyright file (required by Debian Policy 12.5).
    local doc_dir="${staging_dir}/usr/share/doc/${package_name}"
    mkdir -p "${doc_dir}"
    cat > "${doc_dir}/copyright" <<COPY
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ${binary_name}
Upstream-Contact: Silitics GmbH <info@silitics.com>
Source: https://github.com/rugix/rugix/
Comment: This binary statically links third-party Rust crates. A full
 machine-readable Software Bill of Materials (SBOM) in CycloneDX format
 is available in the upstream release tarballs at
 https://github.com/rugix/rugix/releases

Files: *
Copyright: Silitics GmbH <info@silitics.com>
License: MIT or Apache-2.0

License: MIT
 On Debian systems, the full text of the MIT license
 can be found in /usr/share/common-licenses/MIT.

License: Apache-2.0
 On Debian systems, the full text of the Apache License Version 2.0
 can be found in /usr/share/common-licenses/Apache-2.0.
COPY

    # Compute installed size in KiB (as Debian expects).
    local installed_size
    installed_size="$(du -sk "${staging_dir}" | cut -f1)"

    # Write the control file.
    mkdir -p "${staging_dir}/DEBIAN"
    cat > "${staging_dir}/DEBIAN/control" <<EOF
Package: ${package_name}
Source: rugix-debian
Version: ${version}
Architecture: ${deb_arch}
Maintainer: Silitics GmbH <info@silitics.com>
Installed-Size: ${installed_size}
Conflicts: ${conflicts}
Depends: ${depends}
Priority: optional
Section: embedded
Description: ${description}
Homepage: https://rugix.org/
License: MIT or Apache-2.0
EOF

    # Build the .deb.
    local deb_file="${OUTPUT_DIR}/${package_name}_${version}_${deb_arch}.deb"
    dpkg-deb --build --root-owner-group "${staging_dir}" "${deb_file}"
    echo "Built ${deb_file}"
}

main() {
    local version
    version="$(rugix_debian_version)"
    echo "Version: ${version}"

    if [ ! -d "${BINARIES_DIR}" ]; then
        echo "error: ${BINARIES_DIR} does not exist, build binaries first" >&2
        exit 1
    fi

    mkdir -p "${OUTPUT_DIR}"

    # Determine which targets to process.
    local targets=()
    if [ $# -gt 0 ]; then
        targets=("$@")
    else
        for dir in "${BINARIES_DIR}"/*/; do
            [ -d "${dir}" ] || continue
            targets+=("$(basename "${dir}")")
        done
    fi

    if [ ${#targets[@]} -eq 0 ]; then
        echo "error: no targets found in ${BINARIES_DIR}" >&2
        exit 1
    fi

    for target in "${targets[@]}"; do
        local target_dir="${BINARIES_DIR}/${target}"
        if [ ! -d "${target_dir}" ]; then
            echo "error: target directory ${target_dir} does not exist" >&2
            exit 1
        fi

        local deb_arch libc
        deb_arch="$(rust_target_to_deb_arch "${target}")"
        libc="$(rust_target_to_libc "${target}")"
        echo "Processing ${target} -> ${deb_arch} (${libc})"

        for binary in "${target_dir}"/rugix-*; do
            [ -f "${binary}" ] || continue
            # Skip .d dependency files and SBOM files.
            [[ "${binary}" == *.d ]] && continue
            [[ "${binary}" == *.json ]] && continue
            build_deb "${binary}" "${deb_arch}" "${version}" "${libc}"
        done
    done
}

main "$@"
