#!/usr/bin/env sh
# Install tuxmend as a single executable. POSIX sh only.
set -eu

TUXMEND_REF="${TUXMEND_REF:-main}"
TUXMEND_INSTALL_DIR="${TUXMEND_INSTALL_DIR:-}"
TUXMEND_SHA256="${TUXMEND_SHA256:-}"
TUXMEND_SOURCE="${TUXMEND_SOURCE:-}"
USER_INSTALL=0
TMPDIR_INSTALL=""

die() {
    printf '%s\n' "install.sh: $*" >&2
    exit 1
}

cleanup() {
    if [ -n "${TMPDIR_INSTALL}" ] && [ -d "${TMPDIR_INSTALL}" ]; then
        rm -rf "${TMPDIR_INSTALL}"
    fi
}

trap cleanup EXIT INT TERM HUP

usage() {
    cat <<'EOF'
Install tuxmend.

Usage:
  curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh | sudo sh
  curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh | sh
  sh install.sh --user

Options:
  --user     Install to ${HOME}/.local/bin/tuxmend
  -h, --help Show this help

Environment:
  TUXMEND_REF          Git ref to download (default: main)
  TUXMEND_INSTALL_DIR  Custom install directory
  TUXMEND_SHA256       Optional SHA-256 checksum of linux_guardian.py
  TUXMEND_SOURCE       Optional local linux_guardian.py to install instead of downloading
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --user) USER_INSTALL=1 ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument: $1"
            ;;
    esac
    shift
done

need_cmd() {
    command -v "$1" >/dev/null 2>&1
}

if ! need_cmd python3; then
    die "python3 is required but was not found in PATH"
fi

case "${TUXMEND_REF}" in
    ""|*[!A-Za-z0-9._/-]*)
        die "TUXMEND_REF contains unsupported characters"
        ;;
esac

if [ -n "${TUXMEND_SHA256}" ]; then
    case "${TUXMEND_SHA256}" in
        *[!A-Fa-f0-9]* )
            die "TUXMEND_SHA256 must be a hexadecimal SHA-256 digest"
            ;;
    esac
    SHA_LEN=$(printf '%s' "${TUXMEND_SHA256}" | wc -c | awk '{print $1}')
    if [ "${SHA_LEN}" -ne 64 ]; then
        die "TUXMEND_SHA256 must be 64 hexadecimal characters"
    fi
fi

if [ -n "${TUXMEND_INSTALL_DIR}" ]; then
    INSTALL_DIR="${TUXMEND_INSTALL_DIR}"
elif [ "${USER_INSTALL}" -eq 1 ] || [ "$(id -u)" -ne 0 ]; then
    if [ -z "${HOME:-}" ]; then
        die "HOME is not set; cannot choose a user install directory"
    fi
    INSTALL_DIR="${HOME}/.local/bin"
else
    INSTALL_DIR="/usr/local/bin"
fi

DEST="${INSTALL_DIR}/tuxmend"
URL="https://raw.githubusercontent.com/vplkos/tuxmend/${TUXMEND_REF}/linux_guardian.py"

fetch() {
    _url=$1
    _out=$2
    if need_cmd curl; then
        curl -fsSL "${_url}" -o "${_out}"
    elif need_cmd wget; then
        wget -qO- "${_url}" > "${_out}"
    else
        die "curl or wget is required to download tuxmend"
    fi
}

sha256_file() {
    if need_cmd sha256sum; then
        sha256sum "$1" | awk '{print $1}'
    elif need_cmd shasum; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "sha256sum or shasum is required to verify TUXMEND_SHA256"
    fi
}

tolower() {
    printf '%s' "$1" | tr 'A-F' 'a-f'
}

TMPDIR_INSTALL=$(mktemp -d "${TMPDIR:-/tmp}/tuxmend-install.XXXXXX")
TMPFILE=$(mktemp "${TMPDIR_INSTALL}/linux_guardian.py.XXXXXX")

if [ -n "${TUXMEND_SOURCE}" ]; then
    if [ ! -f "${TUXMEND_SOURCE}" ] || [ -L "${TUXMEND_SOURCE}" ]; then
        die "TUXMEND_SOURCE must be a regular file: ${TUXMEND_SOURCE}"
    fi
    printf '%s\n' "Using local source ${TUXMEND_SOURCE}"
    cp "${TUXMEND_SOURCE}" "${TMPFILE}"
else
    printf '%s\n' "Downloading ${URL}"
    fetch "${URL}" "${TMPFILE}"
fi

if [ ! -s "${TMPFILE}" ]; then
    die "downloaded file is empty"
fi

if ! grep -q 'tuxmend' "${TMPFILE}"; then
    die "downloaded file is missing the tuxmend marker"
fi

if ! grep -q 'tuxmend（Linux 安全管家）' "${TMPFILE}"; then
    die "downloaded file is missing the tuxmend identity marker"
fi

if [ -n "${TUXMEND_SHA256}" ]; then
    ACTUAL=$(tolower "$(sha256_file "${TMPFILE}")")
    EXPECTED=$(tolower "${TUXMEND_SHA256}")
    if [ "${ACTUAL}" != "${EXPECTED}" ]; then
        die "SHA-256 mismatch: expected ${EXPECTED}, got ${ACTUAL}"
    fi
    printf '%s\n' "SHA-256 verified"
fi

if ! python3 -m py_compile "${TMPFILE}"; then
    die "downloaded file failed python3 -m py_compile"
fi

if [ -L "${DEST}" ]; then
    die "refusing to overwrite symlink: ${DEST}"
fi

if [ -e "${DEST}" ] && [ ! -f "${DEST}" ]; then
    die "refusing to overwrite non-file path: ${DEST}"
fi

mkdir -p "${INSTALL_DIR}"

if [ -L "${INSTALL_DIR}" ]; then
    die "refusing to install into symlink directory: ${INSTALL_DIR}"
fi

STAGE=$(mktemp "${INSTALL_DIR}/.tuxmend.XXXXXX")
cleanup_stage() {
    if [ -n "${STAGE:-}" ] && [ -e "${STAGE}" ]; then
        rm -f "${STAGE}"
    fi
    cleanup
}
trap cleanup_stage EXIT INT TERM HUP

if need_cmd install; then
    install -m 755 "${TMPFILE}" "${STAGE}"
else
    chmod 755 "${TMPFILE}"
    mv -f "${TMPFILE}" "${STAGE}"
fi

if [ -L "${DEST}" ]; then
    die "refusing to overwrite symlink: ${DEST}"
fi

mv -f "${STAGE}" "${DEST}"
STAGE=""

ALIAS="${INSTALL_DIR}/tmd"
ALIAS_OK=0
if [ ! -e "${ALIAS}" ] && [ ! -L "${ALIAS}" ]; then
    ALIAS_OK=1
elif [ -L "${ALIAS}" ]; then
    if need_cmd readlink; then
        ALIAS_TARGET=$(readlink "${ALIAS}")
        if [ "${ALIAS_TARGET}" = "tuxmend" ] || [ "${ALIAS_TARGET}" = "${DEST}" ]; then
            ALIAS_OK=1
        fi
    fi
fi

if [ "${ALIAS_OK}" -eq 1 ]; then
    if [ -L "${ALIAS}" ]; then
        rm -f "${ALIAS}"
    fi
    ln -s tuxmend "${ALIAS}"
    printf '%s\n' "Alias: tmd -> tuxmend"
else
    printf '%s\n' "Note: skipping tmd alias; ${ALIAS} already exists and is not a tuxmend symlink."
fi

printf '%s\n' "Installed: ${DEST}"
"${DEST}" --version

case ":${PATH}:" in
    *:"${INSTALL_DIR}":*) ;;
    *)
        printf '%s\n' "PATH hint: ${INSTALL_DIR} is not on PATH."
        printf '%s\n' "Add it with: export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

printf '\n%s\n' "Next steps:"
printf '%s\n' "  tuxmend doctor"
printf '%s\n' "  sudo tuxmend doctor -i"
printf '%s\n' "  sudo tuxmend web"
if [ "${ALIAS_OK}" -eq 1 ]; then
    printf '%s\n' "  tmd doctor"
    printf '%s\n' "  sudo tmd fix"
    printf '%s\n' "  sudo tmd web"
fi
if [ "${DEST}" = "/usr/local/bin/tuxmend" ]; then
    printf '%s\n' "  sudo tuxmend uninstall --apply"
else
    printf '%s\n' "  sudo tuxmend uninstall --apply"
    printf '%s\n' "Note: uninstall removes /usr/local/bin/tuxmend. Delete ${DEST} yourself if this was a user or custom install."
fi
