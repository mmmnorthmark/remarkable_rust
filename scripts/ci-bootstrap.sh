#!/usr/bin/env bash
# Pinned, checksum-verified CI bootstrap for CircleCI release jobs.
#
# Usage:
#   scripts/ci-bootstrap.sh ensure-rust
#   scripts/ci-bootstrap.sh install-rustup
#   scripts/ci-bootstrap.sh install-zig
#   scripts/ci-bootstrap.sh install-cargo-zigbuild
#   scripts/ci-bootstrap.sh isolate-release-credentials
set -euo pipefail

# Bump deliberately; refresh checksums from official sources when changing.
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.82.0}"
ZIG_VERSION="${ZIG_VERSION:-0.13.0}"
CARGO_ZIGBUILD_VERSION="${CARGO_ZIGBUILD_VERSION:-0.19.5}"

ZIG_LINUX_X86_64_SHA256="d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea"

# From https://static.rust-lang.org/rustup/dist/{target}/rustup-init.sha256
rustup_init_sha256() {
    case "$1" in
        x86_64-unknown-linux-gnu) echo "4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10" ;;
        aarch64-apple-darwin) echo "aeb4105778ca1bd3c6b0e75768f581c656633cd51368fa61289b6a71696ac7e1" ;;
        x86_64-apple-darwin) echo "33cf85df9142bc6d29cbc62fa5ca1d4c29622cddb55213a4c1a43c457fb9b2d7" ;;
        *)
            echo "no pinned rustup-init checksum for target $1" >&2
            return 1
            ;;
    esac
}

host_rustup_target() {
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64) echo "x86_64-unknown-linux-gnu" ;;
        Darwin/arm64 | Darwin/aarch64) echo "aarch64-apple-darwin" ;;
        Darwin/x86_64) echo "x86_64-apple-darwin" ;;
        *)
            echo "unsupported host $(uname -s)/$(uname -m)" >&2
            return 1
            ;;
    esac
}

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual

    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$file" | awk '{print $1}')
    else
        actual=$(shasum -a 256 "$file" | awk '{print $1}')
    fi

    if [ "$actual" != "$expected" ]; then
        echo "checksum mismatch for $(basename "$file")" >&2
        echo "  expected: $expected" >&2
        echo "  actual:   $actual" >&2
        return 1
    fi
}

download_verified() {
    local url="$1"
    local dest="$2"
    local expected="$3"

    curl -fsSL "$url" -o "$dest"
    verify_sha256 "$dest" "$expected"
}

ensure_rust() {
    if ! command -v rustup >/dev/null 2>&1; then
        echo "rustup is not installed; run install-rustup first" >&2
        return 1
    fi

    rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal
    rustup default "$RUST_TOOLCHAIN"
    rustc --version
    cargo --version
}

install_rustup() {
    local target expected dest

    target="$(host_rustup_target)"
    expected="$(rustup_init_sha256 "$target")"
    dest="$(mktemp)"

    download_verified \
        "https://static.rust-lang.org/rustup/dist/${target}/rustup-init" \
        "$dest" \
        "$expected"
    chmod +x "$dest"
    "$dest" -y --profile minimal --default-toolchain "$RUST_TOOLCHAIN"
    rm -f "$dest"

    if [ -f "$HOME/.cargo/env" ]; then
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
    fi

    rustc --version
}

install_zig() {
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64)
            local archive="zig-linux-x86_64-${ZIG_VERSION}.tar.xz"
            local url="https://ziglang.org/download/${ZIG_VERSION}/${archive}"
            local dest

            dest="$(mktemp)"
            download_verified "$url" "$dest" "$ZIG_LINUX_X86_64_SHA256"
            tar -xJf "$dest" -C "$HOME"
            rm -f "$dest"
            echo "export PATH=\"$HOME/zig-linux-x86_64-${ZIG_VERSION}:\$PATH\"" >> "${BASH_ENV:-/dev/null}"
            export PATH="$HOME/zig-linux-x86_64-${ZIG_VERSION}:$PATH"
            zig version
            ;;
        *)
            echo "install-zig only supports Linux x86_64 in CI" >&2
            return 1
            ;;
    esac
}

install_cargo_zigbuild() {
    if [ -f "$HOME/.cargo/env" ]; then
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
    fi

    cargo install --locked --version "$CARGO_ZIGBUILD_VERSION" cargo-zigbuild
    cargo zigbuild --version
}

isolate_release_credentials() {
    unset GITHUB_TOKEN GH_TOKEN GITHUB_PAT
    echo "Release credentials cleared for build job."
}

usage() {
    sed -n '2,10p' "$0"
}

main() {
    local cmd="${1:-}"
    shift || true

    case "$cmd" in
        ensure-rust) ensure_rust "$@" ;;
        install-rustup) install_rustup "$@" ;;
        install-zig) install_zig "$@" ;;
        install-cargo-zigbuild) install_cargo_zigbuild "$@" ;;
        isolate-release-credentials) isolate_release_credentials "$@" ;;
        -h | --help | "") usage ;;
        *)
            echo "unknown command: $cmd" >&2
            usage >&2
            return 2
            ;;
    esac
}

main "$@"
