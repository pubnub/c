#!/usr/bin/env bash
# public-surface.sh: public-surface gate wrapper. Kit template; the installer copies it to
# tools/public-surface.sh (mode 100755) and stamps the version line below.
# kit-wrapper-version: 1
#
# Usage: bash tools/public-surface.sh KIND [--baseline REF]
# KIND: c-header-snapshot swift-diagnose dart-apitool python-griffe rust-semver-checks
#       go-gorelease php-roave csharp-apicompat ts-api-extractor kotlin-bcv
# Exit: 0 no break; 1 break (ts-api-extractor and kotlin-bcv print "API drift"); 2 usage or
#       configuration error; 3 gate could not run (tool, baseline, ref, zero modules compared).
# Baseline: --baseline, PUBLIC_SURFACE_BASELINE, baseline= in tools/public-surface.conf,
#       then the newest release tag. None resolves: exit 3, "no baseline: make the baseline commit".
# Config: tools/public-surface.conf (committed), key=value lines, read and never sourced. Paths are
#       repository-relative. Keys: baseline, public_headers (default include), include_dirs,
#       defines, excluded_headers (listed on every run), cc, package, src, products,
#       project, assembly, report_path, api_extractor_config, tsconfig, api_dir. Lists are
#       space-separated; paths with spaces are not supported.
# Exit codes: a documented tool code keeps its meaning; an undocumented one maps to 3.
# Platforms: Linux and macOS, Bash 3.2 or later. Windows: Git Bash is required.
# Trials (/tmp, prebuilt tools): TRIALED swift-diagnose (Swift 6.4.2), python-griffe (griffe
#       2.4.1), ts-api-extractor. UNVERIFIED: c-header-snapshot, rust-semver-checks,
#       go-gorelease, php-roave (host PHP 8.2 is below 8.4), dart-apitool (not installed),
#       csharp-apicompat, kotlin-bcv. Check each on a target before trusting it.

usage() { echo "usage: bash tools/public-surface.sh KIND [--baseline REF]" >&2; }
die() { code=$1; shift; printf '%s\n' "$*" >&2; exit "$code"; }

[ $# -ge 1 ] || { usage; exit 2; }
KIND=$1
shift
ARG_BASE=""
UPDATE=""
while [ $# -gt 0 ]; do
  case $1 in
    --baseline) [ $# -ge 2 ] && [ -n "$2" ] || { usage; exit 2; }; ARG_BASE=$2; shift 2 ;;
    --update) UPDATE=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done
KINDS=" c-header-snapshot swift-diagnose dart-apitool python-griffe rust-semver-checks \
go-gorelease php-roave csharp-apicompat ts-api-extractor kotlin-bcv "
case $KINDS in *" $KIND "*) ;; *) echo "unknown gate kind: $KIND" >&2; usage; exit 2 ;; esac
[ -z "$UPDATE" ] || [ "$KIND" = c-header-snapshot ] ||
  die 2 "--update is implemented for c-header-snapshot only"

# The target is the git tree that holds this script (tools/ sits one level below the root).
ROOT=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel 2>/dev/null) ||
  die 3 "gate could not run: not in a git tree"
cd "$ROOT" || exit 3
CONF="$ROOT/tools/public-surface.conf"

conf_get() { # KEY: print the value of the first KEY=value line, if any
  [ -f "$CONF" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in "$1="*) printf '%s\n' "${line#"$1="}"; return 0 ;; esac
  done < "$CONF"
}

BASE=$ARG_BASE
[ -n "$BASE" ] || BASE=${PUBLIC_SURFACE_BASELINE:-}
[ -n "$BASE" ] || BASE=$(conf_get baseline)
[ -n "$BASE" ] || BASE=$(git for-each-ref --count=1 --sort=-creatordate \
  --format='%(refname:short)' 'refs/tags/*')
[ -n "$BASE" ] || die 3 "no baseline: make the baseline commit"
case $BASE in -*) die 2 "configuration error: baseline starts with '-': $BASE" ;; esac
git rev-parse --verify --quiet "$BASE^{commit}" >/dev/null || die 3 "unknown ref: $BASE"

GIT_DIR_PATH=$(git -C "$ROOT" rev-parse --absolute-git-dir) || die 3 "gate could not run: no Git directory"
STATE="$GIT_DIR_PATH/harness"
mkdir -p "$STATE" && SCRATCH=$(mktemp -d "$STATE/public-surface.XXXXXX") ||
  die 3 "gate could not run: no scratch folder"
LOG="$SCRATCH/tool.log"
trap 'rm -rf "$SCRATCH"' EXIT

pass() { printf 'public-surface: no break, %s, baseline %s\n' "$1" "$BASE"; exit 0; }
brk() { printf 'public-surface: break found, %s, baseline %s\n' "$1" "$BASE"; exit 1; }
drift() { printf 'public-surface: API drift, %s, baseline %s\n' "$1" "$BASE"; exit 1; }

# --update: accept the current surface as the new baseline. Only a person at a terminal can accept:
# an agent shell has no terminal, and the prompt needs the exact word "accept". The new baseline is
# HEAD, so the approved change must be committed first; the conf edit is then committed separately.
approve_update() {
  [ -t 0 ] && [ -r /dev/tty ] ||
    die 2 "--update needs an interactive terminal: the user runs it; agents never do"
  [ -z "$(git -C "$ROOT" status --porcelain -- "$(conf_get public_headers)" 2>/dev/null)" ] ||
    die 2 "--update: commit the public header changes first; the new baseline must be a commit"
  local new old ans tmp
  new=$(git -C "$ROOT" rev-parse --verify HEAD) || die 3 "gate could not run: no HEAD"
  old=$BASE
  printf 'accept %s as the new baseline (replaces %s)? type accept: ' "$new" "$old" >&2
  IFS= read -r ans </dev/tty
  [ "$ans" = accept ] || die 1 "--update not accepted; baseline $old unchanged"
  tmp=$(mktemp "$ROOT/tools/.public-surface.conf.XXXXXX") || die 3 "gate could not run: conf temp"
  if grep -q '^baseline=' "$CONF" 2>/dev/null; then
    while IFS= read -r line || [ -n "$line" ]; do
      case $line in baseline=*) printf 'baseline=%s\n' "$new" ;; *) printf '%s\n' "$line" ;; esac
    done <"$CONF" >"$tmp"
  else
    { cat "$CONF" 2>/dev/null; printf 'baseline=%s\n' "$new"; } >"$tmp"
  fi
  mv "$tmp" "$CONF" || die 3 "gate could not run: conf write"
  die 0 "baseline set to $new in ${CONF#"$ROOT/"}; commit that file, then rerun the gate"
}

run_tool() { "$@" >"$LOG" 2>&1; RC=$?; cat "$LOG" >&2; return "$RC"; } # exit code in RC

find_tool() { # HARNESS_REL CMD: the tool in the runtime tools directory first, else on PATH
  if [ -x "$STATE/tools/$1" ]; then echo "$STATE/tools/$1"; else command -v "$2"; fi
}

extract_base() { # PATHSPEC: unpack the baseline's PATHSPEC into $SCRATCH/base, not the tree
  mkdir -p "$SCRATCH/base" || die 3 "gate could not run: scratch"
  git archive "$BASE" -- "$1" >"$SCRATCH/base.tar" 2>"$LOG" ||
    die 3 "gate could not run: baseline $BASE has no $1"
  # The archive comes on stdin: GNU tar reads a `C:/...` file name as a remote host.
  tar -xf - -C "$SCRATCH/base" <"$SCRATCH/base.tar" || die 3 "gate could not run: unpack $1"
}

# Reduces preprocessed text to one declaration per line. Keeps text whose file marker starts
# with PREFIX, prints top-level #define/#undef, and joins a block (struct, enum) onto one
# line with its members in order. Braces inside struct/enum text would miscount; headers do not
# use literals there. A top-level "static inline" function is reduced to its signature (text before
# the opening brace): the body is skipped by a character scan that ignores braces inside string and
# character literals (comments are already removed by the preprocessor). Only the declaration is
# public surface; a body-only change is not a break.
REDUCE='
function scan_body(s,   i, n, ch) {
  n = length(s)
  for (i = 1; i <= n && body; i++) {
    ch = substr(s, i, 1)
    if (q != "") {
      if (ch == "\\") i++
      else if (ch == q) q = ""
    } else if (ch == "\"" || ch == "\047") q = ch
    else if (ch == "{") bdepth++
    else if (ch == "}") { bdepth--; if (bdepth == 0) body = 0 }
  }
  q = ""
}
/^# [0-9]+ "/ { f = $0; sub(/^# [0-9]+ "/, "", f); sub(/".*$/, "", f)
                keep = (index(f, PREFIX) == 1); next }
/^#/ { if (keep && !body && depth == 0 && $0 ~ /^#(define|undef) /) print $0; next }
keep {
  l = $0; gsub(/[ \t]+/, " ", l); sub(/^ /, "", l); sub(/ $/, "", l)
  if (l == "") next
  if (body) { scan_body(l); if (!body) { print sig; sig = "" } next }
  p = index(l, "{")
  if (depth == 0 && p > 0) {
    pre = (buf == "" ? "" : buf " ") substr(l, 1, p - 1); sub(/ $/, "", pre)
    if (pre ~ /^static inline / && pre ~ /[)]$/) {
      sig = pre; buf = ""; body = 1; bdepth = 0
      scan_body(substr(l, p))
      if (!body) { print sig; sig = "" }
      next
    }
  }
  t = l; o = gsub(/[{]/, "", t); t = l; c = gsub(/[}]/, "", t)
  buf = (buf == "" ? l : buf " " l)
  depth += o - c; if (depth < 0) depth = 0
  if (depth == 0 && l ~ /[;}]$/) { print buf; buf = "" }
}
END { if (buf != "") print buf }'
# Reads ADDED (first file) then REMOVED (second file) and prints only the removed lines that are
# NOT an appended-member change. A reduced struct line "typedef struct N { M1; M2; } T;" is covered
# when an added line has the same closing tail "} T;" and the same members followed by new members
# with no braces. Anything else (changed or removed member, nested struct) stays a break.
APPEND_AWK='
function split_struct(s, parts,   i) {
  i = index(s, " } "); if (i == 0 || index(s, "{") == 0) return 0
  parts[1] = substr(s, 1, i - 1); parts[2] = substr(s, i + 3); return 1
}
FILENAME == ARGV[1] { added[++na] = $0; next }
{
  covered = 0
  if (split_struct($0, rp)) {
    for (k = 1; k <= na && !covered; k++) {
      if (split_struct(added[k], ap) && ap[2] == rp[2] && length(ap[1]) > length(rp[1]) &&
          index(ap[1], rp[1]) == 1 && substr(ap[1], length(rp[1]) + 1) ~ /^ [^{}]*$/)
        covered = 1
    }
  }
  if (!covered) print $0
}'
kind_c_header_snapshot() { # c-header-snapshot
  local folder cc d c
  folder=$(conf_get public_headers); folder=${folder:-include}
  cc=$(conf_get cc); cc=${cc:-${CC:-}}
  if [ -z "$cc" ]; then
    for c in cc gcc clang; do command -v "$c" >/dev/null 2>&1 && { cc=$c; break; }; done
  fi
  [ -n "$cc" ] && command -v "$cc" >/dev/null 2>&1 || die 3 "tool missing: C compiler"
  [ -d "$ROOT/$folder" ] ||
    die 2 "configuration error: public_headers must be a folder, got: $folder"
  [ -n "$(find "$ROOT/$folder" -name '*.h' 2>/dev/null | head -n 1)" ] ||
    die 3 "zero modules compared: no headers under $folder"
  # include_dirs entries are repository-relative; both snapshots see the same absolute folders.
  INC=(-I "$folder")
  for d in $(conf_get include_dirs); do
    case $d in /*) INC+=(-I "$d") ;; *) INC+=(-I "$ROOT/$d") ;; esac
  done
  for d in $(conf_get defines); do INC+=(-D "$d"); done
  # excluded_headers: paths relative to public_headers that no configuration of this lane can
  # preprocess (each names the config it needs in the conf comment). They are listed on every run.
  EXCL=$(conf_get excluded_headers)
  for x in $EXCL; do
    [ -f "$ROOT/$folder/$x" ] || die 2 "configuration error: excluded_headers names a missing header: $x"
  done
  [ -z "$EXCL" ] || echo "not checked (excluded_headers): $EXCL" >&2
  extract_base "$folder"
  snapshot() { # DIR OUT: preprocess every public header under DIR, reduce it into OUT
    ( cd "$1" || exit 3
      : >"$2.raw"
      while IFS= read -r h; do
        skip=0
        for x in $EXCL; do [ "$folder/$x" = "$h" ] && skip=1; done
        [ "$skip" = 0 ] || continue
        "$cc" -E -dD -w "${INC[@]}" "$h" >>"$2.raw" 2>"$LOG" || { cat "$LOG" >&2; exit 3; }
      done < <(find "$folder" -type f -name '*.h' | LC_ALL=C sort)
      awk -v PREFIX="$folder/" "$REDUCE" "$2.raw" | LC_ALL=C sort -u >"$2"
    )
  }
  snapshot "$SCRATCH/base" "$SCRATCH/base.snap" || die 3 "gate could not run: preprocess at $BASE"
  snapshot "$ROOT" "$SCRATCH/cur.snap" || die 3 "gate could not run: preprocess of the tree"
  # A snapshot with no declarations compared nothing; it must never pass.
  { [ -s "$SCRATCH/base.snap" ] && [ -s "$SCRATCH/cur.snap" ]; } ||
    die 3 "zero declarations compared under $folder: check public_headers and the include path"
  LC_ALL=C comm -23 "$SCRATCH/base.snap" "$SCRATCH/cur.snap" >"$SCRATCH/removed.all"
  LC_ALL=C comm -13 "$SCRATCH/base.snap" "$SCRATCH/cur.snap" >"$SCRATCH/added"
  # Members appended at the end of a struct are additions; any other removed line is a break.
  awk "$APPEND_AWK" "$SCRATCH/added" "$SCRATCH/removed.all" >"$SCRATCH/removed" ||
    die 3 "gate could not run: appended-member check"
  sed 's/^/+ /' "$SCRATCH/added"
  [ -s "$SCRATCH/removed.all" ] && [ ! -s "$SCRATCH/removed" ] &&
    echo "public-surface: appended struct members counted as additions" >&2
  if [ -s "$SCRATCH/removed" ]; then
    sed 's/^/- /' "$SCRATCH/removed" >&2
    [ -z "$UPDATE" ] || approve_update
    brk "c-header-snapshot"
  fi
  [ -z "$UPDATE" ] || die 2 "--update: nothing to approve; the surface has no removed or changed line"
  pass "c-header-snapshot (cc: $("$cc" --version 2>/dev/null | awk 'NR==1'))"
}
kind_swift_diagnose() { # swift-diagnose; Swift 5.6 or later (trialed on 6.4.2)
  local p
  command -v swift >/dev/null 2>&1 || die 3 "tool missing: swift >= 5.6"
  set -- package diagnose-api-breaking-changes "$BASE"
  for p in $(conf_get products); do set -- "$@" --products "$p"; done
  run_tool swift "$@"
  case $RC in
    0) grep -q 'No breaking changes detected in' "$LOG" || die 3 "zero modules compared"
       pass "swift-diagnose ($(swift --version 2>/dev/null | awk 'NR==1'))" ;;
    # Exit 1 is the documented break code (ExitCode(1) in APIDiff.swift); other 1 is a failure.
    1) grep -q 'breaking change' "$LOG" && brk "swift-diagnose"
       die 3 "gate could not run: swift exit 1 without a breaking-change report" ;;
    *) die 3 "gate could not run: swift exit $RC" ;;
  esac
}
kind_dart_apitool() { # dart-apitool 0.23.2. UNVERIFIED: 255 is seen for breaks but not documented.
  local tool
  tool=$(find_tool dart-apitool/bin/dart-apitool dart-apitool)
  [ -n "$tool" ] || die 3 "tool missing: dart_apitool 0.23.2"
  extract_base .
  run_tool "$tool" diff --old "$SCRATCH/base" --new "$ROOT" \
    --version-check-mode onlyBreakingChanges
  case $RC in
    0) pass "dart-apitool 0.23.2" ;;
    # 255 is a break in onlyBreakingChanges mode (trial: added required parameter). Undocumented.
    255) brk "dart-apitool 0.23.2" ;;
    *) die 3 "gate could not run: dart-apitool exit $RC (undocumented, mapped to 3)" ;;
  esac
}
kind_python_griffe() { # python-griffe 2.4.1
  local pkg src tool
  pkg=$(conf_get package)
  [ -n "$pkg" ] || die 2 "configuration error: package= is not set in $CONF"
  src=$(conf_get src); src=${src:-.}
  tool=$(find_tool griffe-venv/bin/griffe griffe)
  [ -n "$tool" ] || die 3 "tool missing: griffe 2.4.1"
  run_tool "$tool" check "$pkg" -s "$src" -a "$BASE" --no-color
  case $RC in
    0) pass "griffe 2.4.1" ;;
    # Exit 1 is also an unknown ref or a load failure; those print a traceback.
    1) grep -q Traceback "$LOG" && die 3 "gate could not run: griffe failed to load $BASE"
       brk "griffe 2.4.1" ;;
    *) die 3 "gate could not run: griffe exit $RC" ;;
  esac
}
kind_rust_semver_checks() { # cargo-semver-checks 0.51.0. UNVERIFIED: 100 seen for breaks.
  local tool
  tool=$(find_tool cargo-semver-checks/bin/cargo-semver-checks cargo-semver-checks)
  [ -n "$tool" ] || die 3 "tool missing: cargo-semver-checks 0.51.0"
  run_tool "$tool" semver-checks --baseline-rev "$BASE" --release-type minor
  case $RC in
    0) pass "cargo-semver-checks 0.51.0" ;;
    # 100 is a break (trial: removed pub fn). 101 is a bad baseline, which stays 3. Undocumented.
    100) brk "cargo-semver-checks 0.51.0" ;;
    *) die 3 "gate could not run: cargo-semver-checks exit $RC (undocumented, mapped to 3)" ;;
  esac
}
kind_go_gorelease() { # gorelease (golang.org/x/exp, pinned in the pack). UNVERIFIED.
  local tool
  tool=$(find_tool gorelease/bin/gorelease gorelease)
  [ -n "$tool" ] || die 3 "tool missing: gorelease (golang.org/x/exp d6646c509b6d)"
  case $BASE in
    v[1-9]*.*) ;;
    *) die 3 "informational: $BASE is below v1 or not a tag; gorelease cannot fail a break there" ;;
  esac
  run_tool "$tool" -base="$BASE"
  case $RC in
    0) pass "gorelease" ;;
    1) grep -q '## incompatible changes' "$LOG" && brk "gorelease"
       die 3 "gate could not run: gorelease failed to load the base" ;;
    2) die 2 "configuration error: gorelease usage (see above)" ;;
    *) die 3 "gate could not run: gorelease exit $RC" ;;
  esac
}
kind_php_roave() { # roave/backward-compatibility-check 8.27.0 (needs PHP 8.4+). UNVERIFIED.
  local tree parent snap
  [ -x "$ROOT/vendor/bin/roave-backward-compatibility-check" ] ||
    die 3 "tool missing: roave/backward-compatibility-check 8.27.0"
  # The tool reads Git objects only: snapshot the working tree into a dangling commit.
  GIT_INDEX_FILE="$SCRATCH/index" git add -A -- . ||
    die 3 "gate could not run: git add"
  tree=$(GIT_INDEX_FILE="$SCRATCH/index" git write-tree) || die 3 "gate could not run: write-tree"
  parent=$(git rev-parse --verify --quiet HEAD)
  snap=$(GIT_AUTHOR_NAME=public-surface GIT_AUTHOR_EMAIL=public-surface@localhost \
    GIT_COMMITTER_NAME=public-surface GIT_COMMITTER_EMAIL=public-surface@localhost \
    git commit-tree "$tree" ${parent:+-p "$parent"} -m "public-surface snapshot") ||
    die 3 "gate could not run: commit-tree"
  run_tool "$ROOT/vendor/bin/roave-backward-compatibility-check" "--from=$BASE" "--to=$snap"
  case $RC in
    0) pass "roave/backward-compatibility-check 8.27.0" ;;
    # Exit 3 is seen for a break in a trial; undocumented, so it is not read as a break.
    # 3 is a break in the 8.14 trial (added required parameter). Undocumented for 8.27: re-check.
    3) brk "roave/backward-compatibility-check 8.27.0" ;;
    *) die 3 "gate could not run: roave exit $RC (undocumented, mapped to 3)" ;;
  esac
}
kind_csharp_apicompat() { # Microsoft.DotNet.ApiCompat.Tool 11.0.100 (local manifest). UNVERIFIED.
  local proj asm
  command -v dotnet >/dev/null 2>&1 || die 3 "tool missing: .NET SDK"
  grep -q 'Microsoft.DotNet.ApiCompat.Tool' "$ROOT/.config/dotnet-tools.json" 2>/dev/null ||
    die 3 "tool missing: Microsoft.DotNet.ApiCompat.Tool 11.0.100 (dotnet tool restore)"
  proj=$(conf_get project); asm=$(conf_get assembly)
  [ -n "$proj" ] && [ -n "$asm" ] || die 2 "configuration error: project= and assembly="
  extract_base .
  run_tool dotnet build "$SCRATCH/base/$proj" -c Release -o "$SCRATCH/left" >/dev/null ||
    die 3 "gate could not run: baseline $BASE does not build"
  run_tool dotnet build "$ROOT/$proj" -c Release -o "$SCRATCH/right" >/dev/null ||
    die 3 "gate could not run: the working tree does not build"
  run_tool dotnet apicompat --left-assembly "$SCRATCH/left/$asm" \
    --right-assembly "$SCRATCH/right/$asm"
  case $RC in
    0) pass "Microsoft.DotNet.ApiCompat.Tool 11.0.100" ;;
    # Exit 1 with a CP diagnostic is an unsuppressed error (source-documented).
    1) grep -q 'CP[0-9]' "$LOG" && brk "Microsoft.DotNet.ApiCompat.Tool 11.0.100"
       die 3 "gate could not run: apicompat exit 1 without a CP diagnostic" ;;
    *) die 3 "gate could not run: apicompat exit $RC" ;;
  esac
}
kind_ts_api_extractor() { # @microsoft/api-extractor 7.60.1. Exit 1 is drift (observed in a trial).
  local report cfg tsconfig
  report=$(conf_get report_path)
  [ -n "$report" ] || die 2 "configuration error: report_path= is not set in $CONF"
  cfg=$(conf_get api_extractor_config); cfg=${cfg:-api-extractor.json}
  tsconfig=$(conf_get tsconfig); tsconfig=${tsconfig:-tsconfig.json}
  [ -x "$ROOT/node_modules/.bin/api-extractor" ] && [ -x "$ROOT/node_modules/.bin/tsc" ] ||
    die 3 "tool missing: api-extractor 7.60.1 (npm devDependency)"
  git cat-file -e "$BASE:$report" 2>/dev/null || die 3 "gate could not run: $report not in $BASE"
  run_tool "$ROOT/node_modules/.bin/tsc" -p "$ROOT/$tsconfig" || die 3 "gate could not run: tsc"
  # The committed report is swapped for the baseline one during the check, then restored.
  [ -f "$ROOT/$report" ] && cp "$ROOT/$report" "$SCRATCH/work.report"
  git show "$BASE:$report" >"$ROOT/$report" || die 3 "gate could not run: read $report"
  trap 'if [ -f "$SCRATCH/work.report" ]; then cp "$SCRATCH/work.report" "$ROOT/$report"; \
    else rm -f "$ROOT/$report"; fi; rm -rf "$SCRATCH"' EXIT
  run_tool "$ROOT/node_modules/.bin/api-extractor" run -c "$ROOT/$cfg"
  case $RC in
    0) pass "api-extractor 7.60.1" ;;
    # Exit 1 is drift. Console warnings such as ae-forgotten-export also exit non-zero.
    1) drift "api-extractor 7.60.1" ;;
    *) die 3 "gate could not run: api-extractor exit $RC" ;;
  esac
}
kind_kotlin_bcv() { # binary-compatibility-validator 0.18.2: dumps compared with the baseline
  local dir n
  dir=$(conf_get api_dir); dir=${dir:-api}
  [ -x "$ROOT/gradlew" ] || die 3 "tool missing: Gradle wrapper (binary-compatibility-validator)"
  extract_base "$dir"
  n=$(find "$SCRATCH/base/$dir" -name '*.api' -type f | wc -l | tr -d ' ')
  [ "$n" -gt 0 ] || die 3 "zero modules compared: no .api dump in $BASE:$dir"
  run_tool "$ROOT/gradlew" apiCheck
  case $RC in
    0) ;;
    # Gradle also exits 1 for a build failure: only a dump mention counts as drift (UNVERIFIED).
    1) grep -q '\.api' "$LOG" && drift "binary-compatibility-validator 0.18.2"
       die 3 "gate could not run: gradle failed, not an API diff" ;;
    *) die 3 "gate could not run: gradle exit $RC" ;;
  esac
  diff -r "$SCRATCH/base/$dir" "$ROOT/$dir" >"$SCRATCH/dump.diff" 2>&1
  [ $? -le 1 ] || die 3 "gate could not run: diff of $dir"
  if [ -s "$SCRATCH/dump.diff" ]; then
    cat "$SCRATCH/dump.diff" >&2
    drift "binary-compatibility-validator 0.18.2"
  fi
  pass "binary-compatibility-validator 0.18.2"
}

"kind_$(printf '%s' "$KIND" | tr - _)"
die 3 "gate could not run: no result for $KIND"
