#!/usr/bin/env bash
# Bootstrap explicitly; normal calls never install or compile tools implicitly.
set -euo pipefail
# `--client NAME` or `--client=NAME` as the first words names the client without a shell-specific
# environment assignment in a hooks file. The argument wins over HARNESS_CLIENT and is not passed on.
case "${1:-}" in
    --client|--client=*)
        if [ "$1" = --client ]; then
            CLIENT_NAME="${2:-}"
            if [ $# -ge 2 ]; then shift 2; else shift 1; fi
        else
            CLIENT_NAME="${1#--client=}"
            shift 1
        fi
        case "$CLIENT_NAME" in
            claude|codex|cursor|none) ;;
            *) echo "BLOCKED: unknown HARNESS_CLIENT $CLIENT_NAME; use claude, codex, cursor or none" >&2; exit 2;;
        esac
        export HARNESS_CLIENT="$CLIENT_NAME";;
esac
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GIT_DIR_PATH=$(git -C "$ROOT" rev-parse --absolute-git-dir 2>/dev/null) || {
    echo 'BLOCKED: the harness keeps its state in the Git directory; run it inside a Git checkout' >&2
    exit 2
}
STATE="$GIT_DIR_PATH/harness"
# rustup looks for rust-toolchain.toml from the current folder upward, not from --manifest-path, and the
# repository root has no such file. Every cargo started from here, by bootstrap or by a stage of the
# runner, gets the version pinned in the shared workspace. A RUSTUP_TOOLCHAIN of the caller wins.
if [ -z "${RUSTUP_TOOLCHAIN:-}" ] && [ -f "$ROOT/tools/harness-cli/rust-toolchain.toml" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        if [[ "$line" =~ ^channel\ *=\ *\"([^\"]+)\" ]]; then export RUSTUP_TOOLCHAIN="${BASH_REMATCH[1]}"; break; fi
    done <"$ROOT/tools/harness-cli/rust-toolchain.toml"
fi
# The Rust install runs with --no-modify-path, so a new shell lacks the install folder on its search
# path. Look in the rustup default folder, and only there (CARGO_HOME, RUSTUP_HOME and XDG_* are not
# read), so the setup chain continues in that shell without a profile edit.
if ! command -v cargo >/dev/null 2>&1 && [ -n "${HOME:-}" ] \
    && { [ -x "$HOME/.cargo/bin/cargo" ] || [ -x "$HOME/.cargo/bin/cargo.exe" ]; }; then
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
fi
EXE_SUFFIX=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE_SUFFIX=".exe";; esac
BIN="$ROOT/tools/harness-cli/target/release/harness$EXE_SUFFIX"
# Content stamp written at build time: a hash of the Rust sources, Cargo.toml and Cargo.lock. Staleness
# is decided by content, so `git stash` or checkout (which rewrite mtimes) do not invalidate a binary.
STAMP="$BIN.srchash"
source_hash() {
    (
        cd "$ROOT/tools" || exit 1
        if command -v sha256sum >/dev/null 2>&1; then set -- sha256sum
        elif command -v shasum >/dev/null 2>&1; then set -- shasum -a 256
        else set -- cksum; fi
        {
            for file in harness-cli/Cargo.toml harness-cli/Cargo.lock harness/Cargo.toml harness/Cargo.lock; do
                if [ -f "$file" ]; then printf '%s\0' "$file"; fi
            done
            for dir in harness-cli/crates harness-cli/schemas harness/checks; do
                if [ -d "$dir" ]; then
                    find "$dir" -type f \( -name '*.rs' -o -name Cargo.toml -o -name '*.json' \) -print0
                fi
            done
        } | LC_ALL=C sort -z | xargs -0 "$@" | "$@" | cut -d' ' -f1
    )
}

# `bootstrap --json` prints one JSON object on stdout (schema: schema --name bootstrap); the text form
# stays the default. The launcher builds the object itself because the binary may not exist yet.
# Free text (the log path, build error lines) goes through this escaper: backslash, quote and every
# control character below 0x20 (as \u00XX). Tool names and details come from `doctor --tools --json`
# and are embedded as that JSON, never re-escaped here.
json_string() {
    local s=$1 out="" c n i
    for ((i = 0; i < ${#s}; i++)); do
        c=${s:i:1}
        case "$c" in
            '\') out+='\\';;
            '"') out+='\"';;
            *)
                printf -v n '%d' "'$c"
                if [ "$n" -lt 32 ]; then printf -v c '\\u%04x' "$n"; fi
                out+=$c;;
        esac
    done
    printf '"%s"' "$out"
}
# Guided setup. These run before any harness binary exists, so they are shell and read only what
# the launcher can see: the search path, `uname`, the policy pins and the engineer's approvals file.
platform_kind() {
    case "$(uname -s)" in
        Darwin) echo macos;;
        MINGW*|MSYS*|CYGWIN*) echo windows;;
        *) echo linux;;
    esac
}
# Platform instructions for what no setup command installs (jq, bash, build tools) and for a Rust
# install that cannot run. Every text ends with the command that resumes the setup.
manual_instructions() {
    case "$(platform_kind)" in
        macos) echo "Manual setup (macOS): install jq with brew install jq; install Rust with curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh and open a new shell; then run: bash tools/harness.sh bootstrap";;
        windows) echo "Manual setup (Windows): install Git for Windows (it provides bash), jq (for example winget install jqlang.jq), the Visual Studio Build Tools workload that the Rust installer asks for, and Rust from https://rustup.rs; open a new Git Bash; then run: bash tools/harness.sh bootstrap";;
        *) echo "Manual setup (Linux): install jq with your package manager (for example apt install jq or dnf install jq); install Rust with curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh and open a new shell; then run: bash tools/harness.sh bootstrap";;
    esac
}
# The first cause that stops the setup, in the order of the setup chain.
setup_cause() {
    if ! command -v jq >/dev/null 2>&1; then echo jq-missing
    elif ! command -v cargo >/dev/null 2>&1; then echo rust-missing
    elif ! command -v rustup >/dev/null 2>&1; then echo rustup-missing
    else echo binary-missing
    fi
}
# The next command for a cause, or the instruction text where no command applies.
setup_next() {
    case "$1" in
        rust-missing) echo 'bash tools/harness.sh bootstrap --install-rust';;
        binary-missing) echo 'bash tools/harness.sh bootstrap';;
        rustup-missing) echo "cargo is present but rustup is not, so the pinned toolchain cannot be selected. $(manual_instructions)";;
        *) manual_instructions;;
    esac
}
SETUP_TAIL='bash tools/harness.sh doctor --tools, bash tools/harness.sh doctor --fix --yes, bash tools/install-hooks.sh; for Codex also trust the project and run /hooks. Details: tools/harness-cli/docs/install.md.'
# Session-start text for a cause.
setup_message() {
    case "$1" in
        rust-missing) echo "Harness not ready: Rust is not installed. Run bash tools/harness.sh bootstrap --install-rust; the engineer approves it. Then run bash tools/harness.sh bootstrap, $SETUP_TAIL If it fails, follow the printed instructions for your platform. Verification is unavailable until bootstrap succeeds.";;
        binary-missing) echo "Harness not ready: the harness binary is not built. Run bash tools/harness.sh bootstrap. Then run $SETUP_TAIL Verification is unavailable until bootstrap succeeds.";;
        *) echo "Harness not ready: $(setup_next "$1") Afterwards run bash tools/harness.sh bootstrap, then $SETUP_TAIL Verification is unavailable until bootstrap succeeds.";;
    esac
}
# Pre-tool deny reason for a cause. Every text starts with `Harness unavailable`.
setup_deny_reason() {
    case "$1" in
        rust-missing) echo 'Harness unavailable: Rust is not installed. Run `bash tools/harness.sh bootstrap --install-rust` first; the engineer approves it. Until then only reads and the setup commands are allowed.';;
        binary-missing) echo 'Harness unavailable. Run `bash tools/harness.sh bootstrap` first. Until then only reads and that command are allowed.';;
        *) echo "Harness unavailable: $(setup_next "$1") Until then only reads and the setup commands are allowed.";;
    esac
}
POLICY_FILE="$ROOT/tools/harness/harness.json"
policy_option() {
    jq -r --arg k "$1" '(.repository_tool.options[$k] // empty) | strings' "$POLICY_FILE" 2>/dev/null || true
}
rust_target() {
    case "$(uname -s)/$(uname -m)" in
        Darwin/arm64|Darwin/aarch64) echo aarch64-apple-darwin;;
        Darwin/x86_64) echo x86_64-apple-darwin;;
        Linux/x86_64) echo x86_64-unknown-linux-gnu;;
        Linux/aarch64|Linux/arm64) echo aarch64-unknown-linux-gnu;;
        MINGW*/x86_64|MSYS*/x86_64|CYGWIN*/x86_64) echo x86_64-pc-windows-msvc;;
        MINGW*/aarch64|MINGW*/arm64|MSYS*/aarch64|MSYS*/arm64|CYGWIN*/aarch64|CYGWIN*/arm64) echo aarch64-pc-windows-msvc;;
        *) echo "";;
    esac
}
# Standing approval: the line `install-rust` in $HOME/.config/FOLDER/approvals, FOLDER from the policy.
# Only HOME is read: a variable that names the file could be set by a command line, and so approve itself.
approvals_file() {
    local folder
    folder="$(policy_option approvals_folder)"
    case "$folder" in ''|*/*|*..*) return 1;; esac
    [ -n "${HOME:-}" ] || return 1
    printf '%s' "$HOME/.config/$folder/approvals"
}
standing_approval() {
    local file
    file="$(approvals_file)" || return 1
    [ -f "$file" ] && grep -qx 'install-rust' "$file"
}
# The facts of the install that the engineer approves, stated before anything is downloaded.
install_request_text() {
    local version target folder
    version="$(policy_option rustup_version)"
    target="$(rust_target)"
    folder="$(policy_option approvals_folder)"
    echo "Install request: rustup ${version:-?} for ${target:-this platform} from https://static.rust-lang.org/rustup/archive/${version:-?}/${target:-?}/rustup-init (HTTPS only). Its SHA-256 is pinned in harness.json and checked before the installer runs. It installs into $HOME/.cargo and $HOME/.rustup; the shell profile is not changed. To approve, the engineer runs bash tools/harness.sh bootstrap --install-rust, or adds the line install-rust to \$HOME/.config/${folder:-FOLDER}/approvals."
}
sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    else return 1
    fi
}
# Stop the install: message, optional detail, the platform instructions (unless told otherwise).
rust_stop() {
    local message=$1 detail=${2:-} manual=${3:-yes} cause
    {
        echo "$message"
        if [ -n "$detail" ]; then echo "$detail"; fi
        if [ "$manual" = yes ]; then manual_instructions; fi
    } >&2
    if [ "$BOOT_JSON" = 1 ]; then
        cause="$(setup_cause)"
        printf '{"schema_version":1,"kind":"bootstrap","status":"blocked","exit_code":2,"log":"","ready":null,"prerequisites":null,"errors":[%s],"cause":%s,"next":%s}\n' \
            "$(json_string "$message")" "$(json_string "$cause")" "$(json_string "$(setup_next "$cause")")"
    fi
    exit 2
}
# `bootstrap --install-rust`: install rustup and cargo, only with approval and only when the installer's
# SHA-256 equals the pin of this platform. Installs no toolchain: the first build fetches the pinned one.
install_rust() {
    local version target pin url dir file digest ilog lock
    if command -v cargo >/dev/null 2>&1 && command -v rustup >/dev/null 2>&1; then
        if [ "$BOOT_JSON" = 1 ]; then
            echo 'Rust: already in place' >&2
            printf '%s\n' '{"schema_version":1,"kind":"bootstrap","status":"passed","exit_code":0,"log":"","ready":null,"prerequisites":null,"errors":[],"cause":"binary-missing","next":"bash tools/harness.sh bootstrap"}'
        else
            echo 'Rust: already in place'
            echo 'next: bash tools/harness.sh bootstrap'
        fi
        exit 0
    fi
    command -v jq >/dev/null 2>&1 || rust_stop 'BLOCKED: jq missing' 'The installer pins are read with jq, which no setup command installs.'
    version="$(policy_option rustup_version)"
    target="$(rust_target)"
    pin=""
    if [ -n "$target" ]; then pin="$(policy_option "rustup_sha256_$target")"; fi
    if [ -z "$version" ] || [ -z "$pin" ]; then
        rust_stop 'BLOCKED: no installer pin' "No rustup version or SHA-256 is pinned for ${target:-this platform} in tools/harness/harness.json."
    fi
    # Cursor asks the engineer in its hook; without a standing approval the command itself asks too.
    if [ "${HARNESS_CLIENT:-}" = cursor ] && ! standing_approval; then
        rust_stop 'BLOCKED: approval needed' "$(install_request_text)"
    fi
    mkdir -p "$STATE"
    lock="$STATE/install-rust.lock"
    if ! mkdir "$lock" 2>/dev/null; then
        rust_stop 'BLOCKED: already running' 'Another install-rust run holds the lock; wait for it, then rerun.' no
    fi
    dir=""
    trap 'rmdir "$lock" 2>/dev/null || true; if [ -n "$dir" ]; then rm -rf "$dir"; fi' EXIT
    ilog="$STATE/install-rust.log"
    dir="$(mktemp -d "$STATE/install-rust.XXXXXX")"
    file="$dir/rustup-init$EXE_SUFFIX"
    url="https://static.rust-lang.org/rustup/archive/$version/$target/rustup-init$EXE_SUFFIX"
    if ! curl --proto '=https' --tlsv1.2 -fsSL -o "$file" "$url" >"$ilog" 2>&1; then
        rust_stop 'BLOCKED: download failed' "Could not download $url (log: $ilog)."
    fi
    digest="$(sha256_file "$file")" || rust_stop 'BLOCKED: checksum mismatch' 'No hash tool found (need shasum or sha256sum); the installer was not run.'
    if [ "$digest" != "$pin" ]; then
        rm -f "$file"
        rust_stop 'BLOCKED: checksum mismatch' "Downloaded SHA-256 $digest, pinned SHA-256 $pin; the installer was not run."
    fi
    chmod +x "$file"
    if ! "$file" -y --no-modify-path --profile minimal --default-toolchain none >>"$ilog" 2>&1; then
        rust_stop 'BLOCKED: installer failed' "Last lines of the installer output ($ilog):
$(tail -n 20 "$ilog")"
    fi
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
    if ! command -v cargo >/dev/null 2>&1; then
        rust_stop 'BLOCKED: installer failed' "The installer finished but cargo is not in $HOME/.cargo/bin (log: $ilog)."
    fi
    report="Rust: installed (rustup $version, $target)
Installed rustup and cargo in $HOME/.cargo/bin; toolchain data goes to $HOME/.rustup. No toolchain is installed now: the first build fetches the pinned one.
Rust is installed and the shell profile unchanged (--no-modify-path); for a new shell add the line: . \"\$HOME/.cargo/env\"
To remove it all: rustup self uninstall"
    if [ "$BOOT_JSON" = 1 ]; then
        printf '%s\n' "$report" >&2
        printf '{"schema_version":1,"kind":"bootstrap","status":"passed","exit_code":0,"log":%s,"ready":null,"prerequisites":null,"errors":[],"cause":"binary-missing","next":"bash tools/harness.sh bootstrap"}\n' "$(json_string "$ilog")"
    else
        printf '%s\n' "$report"
        echo 'next: bash tools/harness.sh bootstrap'
    fi
    exit 0
}
if [ "${1:-}" = bootstrap ]; then
    BOOT_JSON=0
    BOOT_INSTALL=0
    for arg in "${@:2}"; do
        case "$arg" in
            --json) BOOT_JSON=1;;
            --install-rust) BOOT_INSTALL=1;;
        esac
    done
    if [ "$BOOT_INSTALL" = 1 ]; then install_rust; fi
    command -v cargo >/dev/null || {
        cause="$(setup_cause)"
        next="$(setup_next "$cause")"
        if [ "$BOOT_JSON" = 1 ]; then
            printf '{"schema_version":1,"kind":"bootstrap","status":"blocked","exit_code":2,"log":"","ready":null,"prerequisites":null,"errors":[%s],"cause":%s,"next":%s}\n' \
                "$(json_string "BLOCKED: Rust (cargo) is not installed; next: $next")" "$(json_string "$cause")" "$(json_string "$next")"
        fi
        echo 'BLOCKED: Rust (cargo) is not installed.' >&2
        echo "next: $next" >&2
        exit 2
    }
    mkdir -p "$STATE"
    LOG="$STATE/bootstrap.log"
    before="$(source_hash)" || before=""
    # Cargo decides freshness by mtime, so sources copied with old mtimes (rsync -t, cp -p, restore) make
    # it skip the rebuild and exit 0. When the content hash differs from the stamp (or no stamp exists),
    # drop the local crates' build products and the binary first, so a stale binary can never be stamped.
    clean_local_crates() {
        cargo clean --release --manifest-path "$ROOT/tools/harness-cli/Cargo.toml" -p harness-cli -p harness-core -p harness-adapters -p harness-client-claude -p harness-client-codex -p harness-client-cursor >>"$LOG" 2>&1 || return $?
        if [ -f "$ROOT/tools/harness/Cargo.toml" ]; then
            cargo clean --release --manifest-path "$ROOT/tools/harness/Cargo.toml" -p pubnub-checks >>"$LOG" 2>&1 || return $?
        fi
        rm -f "$BIN"
    }
    : >"$LOG"
    PREVIOUS="$BIN.previous"
    if [ ! -x "$BIN" ] && [ -x "$PREVIOUS" ]; then
        mv -f "$PREVIOUS" "$BIN"
        if [ -f "$PREVIOUS.srchash" ]; then mv -f "$PREVIOUS.srchash" "$STAMP"; fi
    fi
    # Decided after the restore above, so the stamp read here belongs to the binary now in place.
    # An empty hash (no hash tool, or the hash failed) or an empty stamp never counts as a match.
    if [ -z "$before" ] || [ ! -f "$STAMP" ] || [ "$(cat "$STAMP")" != "$before" ]; then CLEAN=clean_local_crates; else CLEAN=true; fi
    rm -f "$PREVIOUS" "$PREVIOUS.srchash"
    if [ -x "$BIN" ]; then
        cp -p "$BIN" "$PREVIOUS"
        if [ -f "$STAMP" ]; then cp -p "$STAMP" "$PREVIOUS.srchash"; fi
    fi
    # Until the build has finished, any way out of bootstrap (a failed build, an exit, INT, TERM or
    # HUP) puts the previous binary and its stamp back, once. Armed only now, when the copy is whole.
    RESTORE_PREVIOUS=1
    restore_previous_once() {
        if [ "$RESTORE_PREVIOUS" != 1 ]; then return 0; fi
        RESTORE_PREVIOUS=0
        if [ -x "$PREVIOUS" ]; then
            mv -f "$PREVIOUS" "$BIN"
            if [ -f "$PREVIOUS.srchash" ]; then mv -f "$PREVIOUS.srchash" "$STAMP"; else rm -f "$STAMP"; fi
        fi
    }
    bootstrap_interrupted() {
        restore_previous_once
        # End by the same signal, so the caller sees an interrupted bootstrap and not a failed build.
        trap - EXIT "$1"
        kill -s "$1" "$$"
        exit 1
    }
    trap restore_previous_once EXIT
    trap 'bootstrap_interrupted INT' INT
    trap 'bootstrap_interrupted TERM' TERM
    trap 'bootstrap_interrupted HUP' HUP
    # The repository check utility is optional: build it only when the repository ships its crate.
    # The stamp is written only when the rebuilt runner exists and answers `version`.
    if "$CLEAN" && cargo build --locked --release --manifest-path "$ROOT/tools/harness-cli/Cargo.toml" -p harness-cli --bin harness >>"$LOG" 2>&1 && { [ ! -f "$ROOT/tools/harness/Cargo.toml" ] || cargo build --locked --release --manifest-path "$ROOT/tools/harness/Cargo.toml" --bin pubnub-checks >>"$LOG" 2>&1; } && [ -x "$BIN" ] && "$BIN" --root "$ROOT" version >>"$LOG" 2>&1; then
        # Remove only obsolete local build products, after the replacement built successfully.
        rm -f "$ROOT/tools/harness/target/release/harness" \
            "$ROOT/tools/harness/target/release/harness.srchash" \
            "$ROOT/tools/harness/target/release/harness.exe" \
            "$ROOT/tools/harness/target/release/harness.exe.srchash"
        # Without a hash there is nothing to record. The stamp of the replaced binary stays, and an
        # empty hash never matches a stamp, so the new binary is not reported fresh. Without any hash
        # tool the binary can never be marked current: fail, and put the previous binary back.
        if [ -n "$before" ]; then
            printf '%s\n' "$before" >"$STAMP"
        elif command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || command -v cksum >/dev/null 2>&1; then
            echo 'bootstrap: the source hash could not be computed; the binary stays marked stale.' >&2
        else
            restore_previous_once
            echo 'bootstrap: no hash tool found (need shasum or sha256sum); the binary cannot be marked current' >&2
            if [ "$BOOT_JSON" = 1 ]; then
                printf '{"schema_version":1,"kind":"bootstrap","status":"failed","exit_code":2,"log":%s,"ready":null,"prerequisites":null,"errors":["bootstrap: no hash tool found (need shasum or sha256sum); the binary cannot be marked current"]}\n' "$(json_string "$LOG")"
            fi
            exit 2
        fi
        RESTORE_PREVIOUS=0
        rm -f "$PREVIOUS" "$PREVIOUS.srchash"
        # Read-only report of missing external tools; bootstrap installs nothing (see doctor --fix).
        # Run through the launcher so the pinned-prettier lookup below applies to the report.
        if [ "$BOOT_JSON" = 1 ]; then
            # `doctor --tools --json` exits 0 when every tool is present; its object is embedded as is.
            if report="$(HARNESS_BIN="$BIN" bash "$0" doctor --tools --json 2>/dev/null)"; then ready=true; else ready=false; fi
            case "$report" in
                '{'*'}') ;;
                *) report=null; ready=null;;
            esac
            printf '{"schema_version":1,"kind":"bootstrap","status":"passed","exit_code":0,"log":%s,"ready":%s,"prerequisites":%s,"cause":"ready","next":"bash tools/harness.sh doctor --tools"}\n' "$(json_string "$LOG")" "$ready" "$report"
        else
            echo "bootstrap: PASSED log=$LOG"
            HARNESS_BIN="$BIN" bash "$0" doctor --tools || true
            echo 'next: bash tools/harness.sh doctor --tools'
        fi
        exit 0
    else
        rc=$?
        restore_previous_once
        if [ "$BOOT_JSON" = 1 ]; then
            errors=""
            while IFS= read -r line; do
                if [ -n "$errors" ]; then errors="$errors,"; fi
                errors="$errors$(json_string "$line")"
            done < <(grep -m 5 '^error' "$LOG" || true)
            printf '{"schema_version":1,"kind":"bootstrap","status":"failed","exit_code":%s,"log":%s,"ready":null,"prerequisites":null,"errors":[%s]}\n' "$rc" "$(json_string "$LOG")" "$errors"
            echo "bootstrap: FAILED log=$LOG" >&2
        else
            echo "bootstrap: FAILED log=$LOG"
            grep -m 5 '^error' "$LOG" >&2 || true
        fi
        exit "$rc"
    fi
fi
if [ -n "${HARNESS_BIN:-}" ]; then BIN="$HARNESS_BIN"; fi
# Cursor approves hook commands one by one and cannot ask about a command whose event fires after
# the turn ended, so its hooks file gives every event one command text: `hook event`. The input
# names the event. The launcher decides by the hook word in several places below, so it reads the
# input here, puts the word of the named event in place of `event` and gives the same bytes back as
# standard input. A name that no word stands for keeps the word `event`.
EVENT_UNREADABLE=0
if [ "${1:-}" = hook ] && [ "${2:-}" = event ]; then
    # For every other client the word means nothing: silent, and nothing is read.
    if [ "${HARNESS_CLIENT:-}" != cursor ]; then exit 0; fi
    # The marker keeps the line ends that a command substitution would drop.
    HOOK_INPUT="$(cat; printf x)"
    HOOK_INPUT="${HOOK_INPUT%x}"
    if name="$(printf '%s' "$HOOK_INPUT" | jq -r '.hook_event_name // empty | strings' 2>/dev/null)"; then
        case "$name" in
            sessionStart) word=session-start;;
            beforeSubmitPrompt) word=prompt-start;;
            preToolUse) word=pre-tool;;
            postToolUse) word=post-edit;;
            stop) word=stop;;
            subagentStart) word=subagent-start;;
            subagentStop) word=subagent-stop;;
            sessionEnd) word=session-end;;
            *) word=event;;
        esac
        shift 2
        set -- hook "$word" "$@"
    else
        # jq is missing or the input is no JSON object: the event is not known.
        EVENT_UNREADABLE=1
    fi
    exec < <(printf '%s' "$HOOK_INPUT")
fi
unavailable() {
    if [ "${1:-}" = hook ]; then
        case "${2:-}" in
            session-start)
                cause="$(setup_cause)"
                setup="$(setup_message "$cause")"
                if [ "${HARNESS_CLIENT:-}" = cursor ]; then
                    printf '{"additional_context":%s}\n' "$(json_string "$setup")"
                else
                    printf '{"systemMessage":%s,"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":%s}}\n' "$(json_string "$setup")" "$(json_string "$setup")"
                fi
                exit 0;;
            prompt-start) exit 0;;
            pre-tool)
                if ! command -v jq >/dev/null 2>&1; then
                    echo "BLOCKED: harness unavailable; jq is missing. $(manual_instructions)" >&2
                    exit 2
                fi
                input="$(cat)"
                if ! tool="$(printf '%s' "$input" | jq -r '.tool_name // empty' 2>/dev/null)"; then
                    echo 'BLOCKED: harness unavailable; the hook input is invalid.' >&2
                    exit 2
                fi
                reason="$(setup_deny_reason "$(setup_cause)")"
                deny="$(printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":%s}}' "$(json_string "$reason")")"
                if [ "${HARNESS_CLIENT:-}" = cursor ]; then
                    # Cursor names its tools Shell, Write, Delete and Task and reads another answer.
                    deny="$(printf '{"permission":"deny","agent_message":%s}' "$(json_string "$reason")")"
                    case "$tool" in
                        Shell)
                            command="$(printf '%s' "$input" | jq -r '.tool_input.command // empty' 2>/dev/null)" || command=""
                            case "$command" in
                                'bash tools/harness.sh bootstrap'|'bash tools/harness.sh bootstrap --json') ;;
                                'bash tools/harness.sh bootstrap --install-rust'|'bash tools/harness.sh bootstrap --install-rust --json')
                                    # A standing approval lets the command run; otherwise Cursor asks the engineer.
                                    if standing_approval; then
                                        printf '{}\n'
                                    else
                                        printf '{"permission":"ask","agent_message":%s}\n' "$(json_string "$(install_request_text)")"
                                    fi;;
                                *) printf '%s\n' "$deny";;
                            esac;;
                        Write|Delete|Task|'') printf '%s\n' "$deny";;
                    esac
                    exit 0
                fi
                case "$tool" in
                    Read) ;;
                    Bash)
                        command="$(printf '%s' "$input" | jq -r '.tool_input.command // empty' 2>/dev/null)" || command=""
                        case "$command" in
                            'bash tools/harness.sh bootstrap'|'bash tools/harness.sh bootstrap --json') ;;
                            'bash tools/harness.sh bootstrap --install-rust'|'bash tools/harness.sh bootstrap --install-rust --json') ;;
                            *) printf '%s\n' "$deny"; exit 0;;
                        esac;;
                    # A tool that no rule judges (TodoWrite, a tool of an MCP server) is left alone.
                    # apply_patch and the tools that end in spawn_agent are the edit and agent tools of Codex.
                    Edit|MultiEdit|Write|NotebookEdit|Agent|Task|apply_patch|*spawn_agent|'') printf '%s\n' "$deny"; exit 0;;
                    *) exit 0;;
                esac
                event=PreToolUse;;
            post-edit)
                if [ "${HARNESS_CLIENT:-}" = cursor ]; then
                    jq -n --arg text 'Harness binary missing or stale. Run tools/harness.sh bootstrap before coding; verification is unavailable.' '{additional_context:$text}'
                    exit 0
                fi
                event=PostToolUse;;
            stop)
                # Stop.additionalContext asks Claude to continue. A setup warning must not.
                printf '%s\n' '{"systemMessage":"Harness binary missing or stale; verification is unavailable. Run bash tools/harness.sh bootstrap before implementation verification. This notice does not block a read-only response or establish verified completion."}'
                exit 0;;
            session-end|subagent-start|subagent-stop|plan-approved|model-request) exit 0;;
            event)
                # Cursor input whose event has no word. An input that could not be read may be a
                # tool call: refuse it as `pre-tool` does.
                if [ "$EVENT_UNREADABLE" = 1 ]; then
                    echo 'BLOCKED: harness unavailable; jq is missing or the hook input is invalid.' >&2
                    exit 2
                fi
                exit 0;;
            *) echo 'BLOCKED: unknown hook event' >&2; exit 2;;
        esac
        printf '{"hookSpecificOutput":{"hookEventName":"%s","additionalContext":"Harness binary missing or stale. Run tools/harness.sh bootstrap before coding; verification is unavailable."}}\n' "$event"
        exit 0
    fi
    echo 'BLOCKED: run tools/harness.sh bootstrap, or set HARNESS_BIN to an installed shared harness' >&2
    exit 2
}
if [ ! -x "$BIN" ]; then
    unavailable "$@"
fi
STALE=0
# Never inherit the marker from the environment; only this launcher sets it.
unset HARNESS_STALE_BINARY
unset HARNESS_STALE_NOTICE
# HARNESS_STALE_OK is honoured only for the three calls the commit hook makes: `hook ...`,
# `check index`, and `verify ... --staged`. Anywhere else it is ignored.
stale_ok_allowed() {
    case "${1:-}" in
        hook) return 0;;
        check) [ "${2:-}" = index ];;
        verify)
            for arg in "$@"; do
                if [ "$arg" = --staged ]; then return 0; fi
            done
            return 1;;
        *) return 1;;
    esac
}
# Tool-call and prompt hooks run constantly, and a stale binary keeps running for them anyway
# (see the STALE case below). Hashing every harness source file there changes nothing.
# Staleness is still decided for session-start, stop, the subagent events and every command.
NEEDS_STALE_CHECK=1
if [ "${1:-}" = hook ]; then
    case "${2:-}" in
        pre-tool|post-edit|prompt-start|session-end) NEEDS_STALE_CHECK=0;;
    esac
fi
if [ -z "${HARNESS_BIN:-}" ] && [ "$NEEDS_STALE_CHECK" = 1 ]; then
    # With a stamp, staleness is always decided by content (mtimes can be preserved by cp -p, rsync -t
    # or restore, or change during a build). Without a stamp, fall back to mtime against the binary.
    # An empty hash (no hash tool, or the hash failed) or an empty stamp is never a match: stale.
    if [ -f "$STAMP" ]; then
        CURRENT="$(source_hash)" || CURRENT=""
        if [ -z "$CURRENT" ] || [ "$(cat "$STAMP")" != "$CURRENT" ]; then STALE=1; fi
    elif ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1 && ! command -v cksum >/dev/null 2>&1; then
        # A bootstrap without a hash tool writes no stamp; the mtime fallback must not call it fresh.
        STALE=1
    else
        NEWER=0
        for source in "$ROOT/tools/harness/Cargo.toml" "$ROOT/tools/harness/Cargo.lock" "$ROOT/tools/harness-cli/Cargo.toml" "$ROOT/tools/harness-cli/Cargo.lock"; do
            if [ "$source" -nt "$BIN" ]; then NEWER=1; fi
        done
        if [ -d "$ROOT/tools/harness-cli/crates" ] && [ -n "$(find "$ROOT/tools/harness-cli/crates" -type f \( -name '*.rs' -o -name Cargo.toml \) -newer "$BIN" -print -quit)" ]; then NEWER=1; fi
        if [ -d "$ROOT/tools/harness-cli/schemas" ] && [ -n "$(find "$ROOT/tools/harness-cli/schemas" -name '*.json' -newer "$BIN" -print -quit)" ]; then NEWER=1; fi
        if [ -d "$ROOT/tools/harness/checks" ] && [ -n "$(find "$ROOT/tools/harness/checks" -name '*.rs' -newer "$BIN" -print -quit)" ]; then NEWER=1; fi
        if [ "$NEWER" = 1 ]; then STALE=1; fi
    fi
fi
if [ "$STALE" = 1 ] && [ "${1:-}" != hook ]; then
    echo 'NOTICE: harness sources differ in content from the installed binary; run tools/harness.sh bootstrap.' >&2
    if [ "${HARNESS_AUTO_BOOTSTRAP:-}" = 1 ] && [ "${HARNESS_STALE_OK:-}" != 1 ]; then
        # Opt-in implicit rebuild for the interactive CLI only; hooks and CI never compile implicitly.
        # HARNESS_STALE_OK=1 (the commit hook) wins: a commit must not rebuild from a stash-rewritten
        # tree. Bootstrap output goes to stderr so the triggering command's stdout stays clean JSON.
        bash "$0" bootstrap >&2 || exit "$?"
        STALE=0
    elif [ "${HARNESS_STALE_OK:-}" = 1 ] && stale_ok_allowed "$@"; then
        # Used by the pre-commit hook: a stash rewrites the sources, a commit must not need a rebuild.
        echo 'WARNING: HARNESS_STALE_OK=1: using the last built harness binary; new harness code is not applied.' >&2
        export HARNESS_STALE_BINARY=1
        STALE=0
    fi
fi
if [ "$STALE" = 1 ]; then
    case "${1:-}" in
        hook)
            if [ "${2:-}" = stop ]; then
                printf '%s\n' '{"systemMessage":"Harness binary is stale. Maintenance may continue with installed guards; bootstrap before verification or a verified-completion claim."}'
                exit 0
            fi
            if [ "${2:-}" = subagent-start ] || [ "${2:-}" = subagent-stop ] || [ "${2:-}" = plan-approved ] || [ "${2:-}" = model-request ] || { [ "${2:-}" = event ] && [ "$EVENT_UNREADABLE" = 0 ]; }; then
                # An older binary rejects this event; the rules resume after bootstrap.
                exit 0
            fi
            if [ "${2:-}" = session-start ]; then export HARNESS_STALE_NOTICE=1; fi
            # Do not consume stdin or mix a notice into hook decision JSON.
            # Existing guards remain active; source changes take effect after bootstrap.
            ;;
        check)
            case "${2:-}" in
                rustfmt|markdown) echo 'NOTICE: formatting uses the installed runner; bootstrap before verification.' >&2;;
                *) unavailable "$@";;
            esac;;
        self-check)
            printf '%s\n' '{"ready":false,"runner_fresh":false,"note":"Harness sources are newer than the installed binary. Maintenance may continue; run bootstrap before verification. Current guard behavior is the installed version."}'
            exit 1;;
        plan|inspect|doctor|recommend|activity|progress|job|timings|explain|help|version|task-assess)
            echo 'NOTICE: discovery may reflect the previous implementation until bootstrap.' >&2;;
        *) unavailable "$@";;
    esac
fi
# `check markdown` needs the prettier version pinned in .pre-commit-config.yaml. When HARNESS_PRETTIER is
# unset, use the newest pre-commit cache install whose `--version` equals that pin. Never override an
# explicit value; stay quiet when nothing matches (the runner then reports the missing prettier).
find_pinned_prettier() {
    local pin="" line cand best="" cache
    while IFS= read -r line || [ -n "$line" ]; do
        if [[ "$line" =~ prettier@([0-9]+\.[0-9]+\.[0-9]+) ]]; then pin="${BASH_REMATCH[1]}"; break; fi
    done 2>/dev/null <"$ROOT/.pre-commit-config.yaml" || return 0
    [ -n "$pin" ] || return 0
    cache="${PRE_COMMIT_HOME:-${HOME:-}/.cache/pre-commit}"
    for cand in "$cache"/repo*/node_env-default/bin/prettier; do
        [ -x "$cand" ] || continue
        if [ -n "$best" ] && ! [ "$cand" -nt "$best" ]; then continue; fi
        if [ "$("$cand" --version 2>/dev/null)" = "$pin" ]; then best="$cand"; fi
    done
    if [ -n "$best" ]; then HARNESS_PRETTIER="$best"; export HARNESS_PRETTIER; fi
}
# Only `check markdown` and `doctor` read HARNESS_PRETTIER. The lookup starts Node once per
# cached install, so every other command skips it.
if [ -z "${HARNESS_PRETTIER:-}" ]; then
    case "${1:-} ${2:-}" in
        "check markdown"|"doctor "*) find_pinned_prettier;;
    esac
fi
export HARNESS_LAUNCHER=tools/harness.sh
export HARNESS_REQUIRED=1
export HARNESS_CONFIG="${HARNESS_CONFIG:-tools/harness/harness.json}"
# Keep input on stdin intact. Failed Stop adapters must not become continuation loops.
if [ "${1:-}" = hook ]; then
    if "$BIN" --root "$ROOT" "$@"; then
        exit 0
    else
        status=$?
    fi
    if [ "${2:-}" = stop ]; then
        printf '%s\n' '{"systemMessage":"Harness Stop adapter failed; verification is unavailable. Inspect its diagnostic and report any unverified implementation honestly. This notice does not block the response."}'
        exit 0
    fi
    exit "$status"
fi
exec "$BIN" --root "$ROOT" "$@"
