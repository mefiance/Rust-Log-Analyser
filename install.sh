#!/bin/sh
set -eu

REPO="mefiance/Rust-Log-Analyser"
BIN_NAME="rla"
VERSION="${RLA_VERSION:-latest}"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required command '$1' not found." >&2
        exit 1
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Darwin) os_part="apple-darwin" ;;
        Linux)  os_part="unknown-linux-gnu" ;;
        MINGW*|MSYS*|CYGWIN*)
            echo "Windows detected. Run the PowerShell installer instead:" >&2
            echo "  irm https://raw.githubusercontent.com/$REPO/main/install.ps1 | iex" >&2
            exit 1
            ;;
        *)
            echo "Error: unsupported OS '$os'. Install via: cargo install --git https://github.com/$REPO rla-cli" >&2
            exit 1
            ;;
    esac

    case "$arch" in
        arm64|aarch64) arch_part="aarch64" ;;
        x86_64|amd64)  arch_part="x86_64" ;;
        *)
            echo "Error: unsupported CPU architecture '$arch'. Install via: cargo install --git https://github.com/$REPO rla-cli" >&2
            exit 1
            ;;
    esac

    echo "${arch_part}-${os_part}"
}

choose_install_dir() {
    if [ -n "${RLA_INSTALL_DIR:-}" ]; then
        echo "$RLA_INSTALL_DIR"
        return
    fi
    if [ -d "/opt/homebrew/bin" ] && [ -w "/opt/homebrew/bin" ]; then
        echo "/opt/homebrew/bin"
        return
    fi
    if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
        echo "/usr/local/bin"
        return
    fi
    echo "$HOME/.local/bin"
}

verify_checksum() {
    archive_file="$1"
    checksums_file="$2"
    archive_name="$3"

    expected="$(awk -v name="$archive_name" '$2 == name { print $1 }' "$checksums_file")"
    if [ -z "$expected" ]; then
        echo "Error: checksum entry for '$archive_name' not found in checksums.txt." >&2
        exit 1
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_file" | awk '{ print $1 }')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_file" | awk '{ print $1 }')"
    else
        echo "Warning: neither sha256sum nor shasum found; skipping checksum verification." >&2
        return
    fi

    if [ "$actual" != "$expected" ]; then
        echo "Error: SHA256 checksum mismatch for $archive_name!" >&2
        echo "  expected: $expected" >&2
        echo "  actual:   $actual" >&2
        exit 1
    fi
}

main() {
    need_cmd curl
    need_cmd tar

    target="$(detect_target)"
    archive_name="${BIN_NAME}-${target}.tar.gz"

    if [ "$VERSION" = "latest" ]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
    else
        base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT

    echo "Downloading ${BIN_NAME} (${target})..."
    curl -fsSL "${base_url}/${archive_name}" -o "${tmpdir}/${archive_name}"
    curl -fsSL "${base_url}/checksums.txt" -o "${tmpdir}/checksums.txt"

    verify_checksum "${tmpdir}/${archive_name}" "${tmpdir}/checksums.txt" "$archive_name"

    tar -xzf "${tmpdir}/${archive_name}" -C "$tmpdir"

    install_dir="$(choose_install_dir)"
    mkdir -p "$install_dir"
    mv "${tmpdir}/${BIN_NAME}" "${install_dir}/${BIN_NAME}"
    chmod 755 "${install_dir}/${BIN_NAME}"

    echo "Installed ${BIN_NAME} to ${install_dir}/${BIN_NAME}"
    "${install_dir}/${BIN_NAME}" --version

    case ":${PATH}:" in
        *":${install_dir}:"*) ;;
        *)
            echo ""
            echo "Add ${install_dir} to your PATH to run '${BIN_NAME}' from anywhere:"
            echo "  export PATH=\"${install_dir}:\$PATH\""
            ;;
    esac
}

main "$@"
