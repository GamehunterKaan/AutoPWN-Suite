#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: [VARIABLE=value ...] bash install.sh

Installs AutoPWN Suite system-wide from this checkout: a virtual environment
in the application directory holds the package and its dependencies, and the
autopwn-suite command in BINDIR links to it. Defaults are unchanged from earlier
releases: application in /opt/autopwn-suite, command in /usr/local/bin.
Re-running it upgrades an existing installation: the old virtual environment is
set aside while the new one is built and put back if that fails.

Variables (standard GNU/packaging conventions):
  PREFIX             Installation prefix. Default: /usr/local. When set
                     explicitly, the application directory defaults to
                     $PREFIX/lib/autopwn-suite.
  BINDIR             Where the autopwn-suite command goes. Default: $PREFIX/bin
  APPDIR             Application directory. Default: /opt/autopwn-suite, or
                     $PREFIX/lib/autopwn-suite when PREFIX is set.
  DESTDIR            Staging root for packagers. Every file is written under
                     "$DESTDIR"; the command link still refers to the final
                     (non-DESTDIR) path. No sudo, ownership change, or virtualenv
                     is created when DESTDIR is set: the files the build needs are staged in
                     "$DESTDIR$APPDIR/src" and the commands that create the
                     virtualenv on the target system are printed instead.
  PYTHON             Python interpreter (3.11.5 or newer) used to create the
                     virtualenv. Default: python3
  REQUIREMENTS_FILE  Hash-pinned dependency file inside the repository,
                     installed with --require-hashes before the package.
                     Default: requirements-locked.txt (the lockfile's exact
                     versions, without the update extra)
  SYSTEMDDIR         Directory holding the daemon unit, checked for a service
                     that runs from APPDIR (then the script needs sudo) or
                     that an earlier release installed. Default:
                     /etc/systemd/system
USAGE
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    "") ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
esac

# Path setup (mirrored in uninstall.sh)
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
PYTHON="${PYTHON:-python3}"
REQUIREMENTS_FILE="${REQUIREMENTS_FILE:-requirements-locked.txt}"
DESTDIR="${DESTDIR:-}"

strip_slashes() {
    local value="$1"
    while [ "${#value}" -gt 1 ] && [ "${value%/}" != "$value" ]; do
        value="${value%/}"
    done
    printf '%s' "$value"
}

PREFIX_GIVEN="${PREFIX:-}"
PREFIX="$(strip_slashes "${PREFIX:-/usr/local}")"
BINDIR="$(strip_slashes "${BINDIR:-$PREFIX/bin}")"
if [ -n "${APPDIR:-}" ]; then
    APPDIR="$(strip_slashes "$APPDIR")"
elif [ -n "$PREFIX_GIVEN" ]; then
    APPDIR="$PREFIX/lib/autopwn-suite"
else
    APPDIR="/opt/autopwn-suite"
fi
SYSTEMDDIR="$(strip_slashes "${SYSTEMDDIR:-/etc/systemd/system}")"
if [ -n "$DESTDIR" ]; then
    DESTDIR="$(strip_slashes "$DESTDIR")"
    case "$DESTDIR" in
        /*) ;;
        *) mkdir -p "$DESTDIR"; DESTDIR="$(cd "$DESTDIR" && pwd)" ;;
    esac
fi

for var in PREFIX BINDIR APPDIR SYSTEMDDIR; do
    value="${!var}"
    case "$value" in
        /*) ;;
        *) echo "Error: $var must be an absolute path, got '$value'" >&2; exit 2 ;;
    esac
done
if [ "$APPDIR" = "/" ] || [ "$BINDIR" = "/" ]; then
    echo "Error: refusing to use / as APPDIR or BINDIR" >&2
    exit 2
fi
case "$REQUIREMENTS_FILE" in
    /*|*..*) echo "Error: REQUIREMENTS_FILE must be a path inside the repository" >&2; exit 2 ;;
esac
if [ ! -f "$REPO_DIR/$REQUIREMENTS_FILE" ]; then
    echo "Error: REQUIREMENTS_FILE $REQUIREMENTS_FILE is not a file in $REPO_DIR" >&2
    exit 2
fi

# Final (runtime) locations vs. where files are written now.
TARGET_DIR="$APPDIR"
VENV_DIR="$TARGET_DIR/.venv"
WRAPPER="$BINDIR/autopwn-suite"
STAGE_TARGET_DIR="$DESTDIR$TARGET_DIR"
STAGE_BINDIR="$DESTDIR$BINDIR"
STAGE_WRAPPER="$DESTDIR$WRAPPER"

# The daemon runs as root, so the installation and the configuration it starts from must stay root's: run as a
# normal user, the steps below would hand them to that user. A unit that cannot be read counts as one that does.
SERVICE_UNIT="$SYSTEMDDIR/autopwn-daemon.service"
if [ -z "$DESTDIR" ] && [ "$(id -u)" -ne 0 ] && [ -f "$SERVICE_UNIT" ] &&
    { [ ! -r "$SERVICE_UNIT" ] || grep -qF -- "$APPDIR/" "$SERVICE_UNIT"; }; then
    echo "Error: the daemon in $SERVICE_UNIT runs as root from $APPDIR," >&2
    echo "which would then belong to $(id -un). Nothing was changed. Use 'sudo bash install.sh' (with the same variables)." >&2
    exit 1
fi

# Use sudo only when needed: never for a staged install, never as root, and
# not when the nearest existing parent directory is already writable.
needs_sudo() {
    local path="$1"
    [ -z "$DESTDIR" ] || return 1
    [ "$(id -u)" -ne 0 ] || return 1
    # Replacing a symlink needs write access to its directory; -w would follow the link to its target.
    if [ -L "$path" ]; then
        path="$(dirname "$path")"
    fi
    while [ ! -e "$path" ] && [ "$path" != "/" ]; do
        path="$(dirname "$path")"
    done
    [ ! -w "$path" ]
}

run_for() {
    local path="$1"
    shift
    if needs_sudo "$path"; then
        sudo "$@"
    else
        "$@"
    fi
}

if [ -n "$DESTDIR" ]; then
    echo "Staged install into DESTDIR=$DESTDIR (no virtualenv, no ownership changes)."
fi

# Final (runtime) location of the staged source, and what pip installs from.
if [ -n "$DESTDIR" ]; then
    SOURCE_DIR="$TARGET_DIR/src"
else
    SOURCE_DIR="$REPO_DIR"
fi

if [ -n "$DESTDIR" ]; then
    echo "[1/3] Staging source in $STAGE_TARGET_DIR/src ..."
    run_for "$STAGE_TARGET_DIR/src" rm -rf "$STAGE_TARGET_DIR/src"
    run_for "$STAGE_TARGET_DIR/src" mkdir -p "$STAGE_TARGET_DIR/src"
    # Only what the build needs: a checkout that was used for scanning also holds the API key, reports and
    # configurations, and earlier releases kept the dashboard's data inside the package.
    stage_files=(./pyproject.toml ./README.md ./LICENSE ./NOTICE ./autopwn.py ./api.py ./autopwn_suite
                 "./$REQUIREMENTS_FILE" ./packaging/requirements-install.txt)
    stage_excludes=()
    for name in __pycache__ api.txt lapi.txt hosts.txt autopwn.log autopwn.html autopwn.svg '*.conf' outputs exploits \
                'web_ui_*.json*' '.web_ui_*' 'vulnerabilities.sqlite3*' '.nvd-*'; do
        stage_excludes+=(--exclude="$name")
    done
    (cd "$REPO_DIR" && tar -cf - "${stage_excludes[@]}" "${stage_files[@]}") | (cd "$STAGE_TARGET_DIR/src" && tar -xpf - --no-same-owner)
    echo "[2/3] Skipping virtualenv and package installation (DESTDIR is set)."
else
    echo "[1/3] Creating virtual environment at $VENV_DIR ..."
    # Check the interpreter before an existing installation is touched.
    if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11, 5))' 2>/dev/null; then
        echo "Error: $PYTHON is missing or older than Python 3.11.5; set PYTHON to a newer interpreter" >&2
        exit 1
    fi
    if ! "$PYTHON" -c 'import venv, ensurepip' 2>/dev/null; then
        echo "Error: $PYTHON cannot create virtual environments with pip (on Debian or Ubuntu: apt install python3-venv)" >&2
        exit 1
    fi

    # A virtual environment records its own path, so the new one is built at the final path
    # while the working one waits beside it; a failed build puts the working one back.
    VENV_OLD="$VENV_DIR.old"
    if [ -e "$VENV_OLD" ]; then
        echo "Error: $VENV_OLD was left by an upgrade that did not finish. Delete it if $VENV_DIR works;" >&2
        echo "otherwise replace $VENV_DIR with it. Then run this script again." >&2
        exit 1
    fi
    SET_ASIDE=0
    restore_if_set_aside() {
        if [ "$SET_ASIDE" = 1 ]; then
            echo "Installation failed: restoring the previous virtual environment ..." >&2
            { run_for "$VENV_DIR" rm -rf "$VENV_DIR" && run_for "$TARGET_DIR" mv "$VENV_OLD" "$VENV_DIR"; } ||
                echo "Could not restore it; the previous environment is in $VENV_OLD." >&2
        fi
    }
    trap restore_if_set_aside EXIT
    if [ -e "$VENV_DIR" ]; then
        run_for "$TARGET_DIR" mv "$VENV_DIR" "$VENV_OLD"
        SET_ASIDE=1
    fi
    run_for "$TARGET_DIR" mkdir -p "$TARGET_DIR"
    if needs_sudo "$TARGET_DIR"; then
        # The directory was just created by root; hand it to the invoking user first.
        sudo chown "$(id -un)":"$(id -gn)" "$TARGET_DIR"
    elif [ "$(id -u)" -eq 0 ]; then
        # The root daemon only accepts an installation that no other user can modify. A directory that an
        # earlier run as a normal user left (owned by that user) would stay theirs without this.
        chown "$(id -un)":"$(id -gn)" "$TARGET_DIR"
        chmod go-w "$TARGET_DIR"
    fi
    "$PYTHON" -m venv "$VENV_DIR"

    echo "[2/3] Installing Python dependencies and AutoPWN Suite ..."
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
    # Every download is checked against a pinned hash: the dependencies against REQUIREMENTS_FILE (the default
    # leaves out the `update` extra: this installation updates from PyPI and never verifies a release manifest,
    # so it has no use for sigstore) and the build backend against packaging/requirements-install.txt. The
    # package is then built from this checkout without build isolation, so pip fetches nothing else.
    pip install --require-hashes --only-binary=:all: -r "$REPO_DIR/$REQUIREMENTS_FILE"
    pip install --require-hashes --only-binary=:all: -r "$REPO_DIR/packaging/requirements-install.txt"
    WHEEL_DIR="$(mktemp -d)"
    pip wheel --no-deps --no-build-isolation --wheel-dir "$WHEEL_DIR" "$SOURCE_DIR"
    (cd "$WHEEL_DIR" && pip install --no-deps ./*.whl)
    rm -rf "$WHEEL_DIR"
    deactivate
    SET_ASIDE=0
    run_for "$VENV_OLD" rm -rf "$VENV_OLD"
fi

echo "[3/3] Linking command $STAGE_WRAPPER -> $VENV_DIR/bin/autopwn-suite ..."
run_for "$STAGE_BINDIR" mkdir -p "$STAGE_BINDIR"
# The link targets the final path ($VENV_DIR), never the DESTDIR path.
run_for "$STAGE_WRAPPER" ln -sfn "$VENV_DIR/bin/autopwn-suite" "$STAGE_WRAPPER"

if [ -n "$DESTDIR" ]; then
    echo "Staged installation complete under $DESTDIR."
    echo "On the target system, create the virtualenv the command links to:"
    echo "  $PYTHON -m venv $VENV_DIR"
    echo "  $VENV_DIR/bin/pip install --require-hashes --only-binary=:all: -r $SOURCE_DIR/$REQUIREMENTS_FILE"
    echo "  $VENV_DIR/bin/pip install --require-hashes --only-binary=:all: -r $SOURCE_DIR/packaging/requirements-install.txt"
    echo "  $VENV_DIR/bin/pip wheel --no-deps --no-build-isolation --wheel-dir WHEEL_DIR $SOURCE_DIR"
    echo "  $VENV_DIR/bin/pip install --no-deps WHEEL_DIR/*.whl"
    exit 0
fi

echo "Installation complete!"
echo "You can now run AutoPWN Suite simply with:"
echo "  autopwn-suite"
echo "or as root:"
echo "  sudo autopwn-suite"
if [ "$(id -u)" -ne 0 ]; then
    echo "Note: this installation belongs to $(id -un), so 'sudo autopwn-suite' runs files that account can"
    echo "change, and 'autopwn-suite --daemon-install' refuses it. Run 'sudo bash install.sh' for an installation"
    echo "that belongs to root."
fi

# A daemon that release 2.6 or earlier installed runs its own copy of the source (autopwn.py) that this
# script never touches, so it keeps running that older version until its unit is regenerated.
if [ -f "$SERVICE_UNIT" ] && grep -q 'autopwn\.py' "$SERVICE_UNIT"; then
    echo
    echo "WARNING: $SERVICE_UNIT still starts the copy of AutoPWN Suite that an"
    echo "earlier release installed (autopwn.py), so the daemon keeps running that older version."
    echo "Regenerate the service so it runs this installation (this also restarts it):"
    echo "  sudo autopwn-suite --daemon-install     # asks for the configuration again"
    if [ "$(id -u)" -ne 0 ]; then
        echo "The daemon runs as root and only accepts a root-owned installation: run 'sudo bash install.sh' first."
    fi
fi
