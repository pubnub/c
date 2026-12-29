#!/usr/bin/env python3
"""Check agent-facing Markdown and the instruction owner table.

Called by tools/check-agent-docs.sh (run as `python3 -I`). Standard library only; it needs no
harness binary. Categories that need the CLI print "skipped: harness unavailable" without it.
Every category is reported before the exit status is chosen (1 on any failure).
"""

import glob
import json
import os
import re
import subprocess
import sys

ROOT = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
os.chdir(ROOT)

HARNESS_JSON = "tools/harness/harness.json"
OWNER_DOC = "docs/development/instruction-maintenance.md"
REVIEW_SCHEMA = "tools/harness-cli/schemas/review.schema.json"
REVIEWERS = [".claude/agents/sdk-contract-reviewer.md", ".claude/agents/embedded-arch-reviewer.md"]
LAUNCHER_ONLY = {"bootstrap"}

failures = {}


def fail(category, message):
    failures.setdefault(category, []).append(message)


def tracked(patterns):
    out = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard"], text=True).split("\n")
    rx = re.compile("|".join(patterns))
    return sorted(f for f in out if f and rx.search(f) and os.path.exists(f))


# Instruction Markdown (all categories) and shared-CLI Markdown (link validity only).
PROSE = tracked([
    r"^(AGENTS|CLAUDE)\.md$",
    r"^\.claude/(agents|rules)/[^/]+\.md$",
    r"^\.claude/skills/[^/]+/SKILL\.md$",
    r"^\.claude/hooks/[^/]+\.md$",
    r"^docs/(development|engineering)/[^/]+\.md$",
    r"^tools/harness/.*\.md$",
    r"^\.github/pull_request_template\.md$",
])
CLI_DOCS = tracked([r"^tools/harness-cli/.*\.md$"])

_cache = {}


def read(path):
    if path not in _cache:
        with open(path, encoding="utf-8") as handle:
            _cache[path] = handle.read()
    return _cache[path]


def split_fences(text):
    """Return (prose, fenced) as lists of lines."""
    prose, fenced, inside = [], [], False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            inside = not inside
            continue
        (fenced if inside else prose).append(line)
    return prose, fenced


def paragraphs(lines):
    """Join prose lines into whitespace-normalised paragraphs (undoes prettier wraps)."""
    out, cur = [], []
    for line in lines + [""]:
        if line.strip():
            cur.append(line.strip())
        elif cur:
            out.append(re.sub(r"\s+", " ", " ".join(cur)))
            cur = []
    return out


def clean(text):
    return re.sub(r"\s+", " ", text.replace("\\", "").replace("`", "")).strip()


def headings(path):
    if ("h", path) not in _cache:
        found = []
        prose, _ = split_fences(read(path))
        for line in prose:
            match = re.match(r"#+\s+(.*)", line)
            if match:
                found.append(clean(match.group(1)))
        _cache[("h", path)] = found
    return _cache[("h", path)]


def slug(heading):
    text = re.sub(r"[^\w\- ]", "", heading.lower().replace("`", ""))
    return text.replace(" ", "-")


def heading_prefix(path, rest):
    """True when some heading of `path` begins `rest` (heading text may contain punctuation)."""
    for heading in headings(path):
        if rest.startswith(heading) and not re.match(r"[\w-]", rest[len(heading):len(heading) + 1]):
            return heading
    return None


def resolve(path, source):
    for candidate in (path, os.path.join(os.path.dirname(source), path)):
        if os.path.exists(candidate):
            return candidate
    return None


# 0. Links, skill names ------------------------------------------------------------------------
def check_links():
    for source in PROSE + CLI_DOCS:
        text = read(source)
        for target in re.findall(r"\]\(([^)\s]*)\)", text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path, _, anchor = target.partition("#")
            if path and not os.path.exists(os.path.join(os.path.dirname(source), path)):
                fail("BROKEN LINK", f"{source} -> {target}")
                continue
            if anchor and (path or True):
                dest = os.path.join(os.path.dirname(source), path) if path else source
                if dest.endswith(".md") and os.path.isfile(dest):
                    if anchor not in [slug(h) for h in headings(dest)]:
                        fail("BROKEN ANCHOR", f"{source} -> {target}")


def check_skills():
    for skill in sorted(glob.glob(".claude/skills/*/SKILL.md")):
        directory = os.path.basename(os.path.dirname(skill))
        text = read(skill)
        name = re.search(r"^name: *(.*)$", text, re.M)
        if not name or name.group(1).strip() != directory:
            fail("SKILL NAME MISMATCH", f"{skill} name={name.group(1) if name else None!r} dir={directory!r}")
        if not re.search(r"^description: ..", text, re.M):
            fail("SKILL WITHOUT DESCRIPTION", skill)


# Each authoring skill is self-contained, so it carries its own copy of the shared scripts.
def check_script_copies():
    skills = sorted(glob.glob(".claude/skills/*-authoring"))
    for name in ("sdlc_check.py", "document_approval.py"):
        copies = [os.path.join(skill, "scripts", name) for skill in skills]
        missing = [p for p in copies if not os.path.isfile(p)]
        if missing or len({read(p) for p in copies}) > 1:
            fail("SCRIPT COPIES DIFFER", f"{name}: {', '.join(missing or copies)} must be identical copies")


# Codex and Cursor agent files are generated from the Claude Code agent files
# (tools/sync-codex-agents.py). A line that names a file of `.cursor/` is reported for Cursor.
def check_codex_agents():
    run = subprocess.run([sys.executable, "-I", "tools/sync-codex-agents.py", "--check"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if run.returncode:
        for line in run.stdout.splitlines() or [f"tools/sync-codex-agents.py --check: exit {run.returncode}"]:
            kind = "CURSOR AGENTS DIFFER" if ": .cursor/" in line else "CODEX AGENTS DIFFER"
            fail(kind, f"{line} (run `python3 -I tools/sync-codex-agents.py`)")


# 1. Backticked repo paths ------------------------------------------------------------------
def check_paths():
    roots = {p.split("/")[0] for p in subprocess.check_output(["git", "ls-files"], text=True).split("\n") if p}
    for source in PROSE:
        prose, _ = split_fences(read(source))
        for para in paragraphs(prose):
            for span in re.findall(r"`([^`]+)`", para):
                token = re.sub(r":\d+(-\d+)?$", "", span.strip().rstrip(".,;:").replace("\\", ""))
                if " " in token or "/" not in token or "..." in token or re.search(r"[*<>{}$()|=\[\]]", token):
                    continue
                if NEGATION.search(para):
                    continue  # "do not create src/utils" names a path that must not exist
                if not re.match(r"^[\w.@+-]+(/[\w.@+-]*)*$", token) or token.split("/")[0] not in roots:
                    continue
                if not resolve(token, source):
                    fail("MISSING PATH", f"{source}: `{token}`")


# 2. `path § Heading` and `#anchor` ---------------------------------------------------------------
def check_headings():
    pattern = re.compile(r"(?<![\w./*@-])([\w./@-]+\.(?:md|json|sh|ya?ml|rs|toml))\s+§\s+(?=(.+))")  # lookahead: keep later matches
    for source in PROSE:
        text = clean(read(source))
        for match in pattern.finditer(text):
            path, rest = match.group(1), match.group(2)
            dest = resolve(path, source)
            if not dest:
                fail("MISSING § TARGET FILE", f"{source}: {path}")
            elif dest.endswith(".md") and not rest.startswith("all") and not heading_prefix(dest, rest):
                fail("MISSING § HEADING", f"{source}: '{rest[:60]}' is not a heading of {path}")


# Profiles (3) and CLI command ids (4) ------------------------------------------------------------
def harness_json():
    with open(HARNESS_JSON, encoding="utf-8") as handle:
        return json.load(handle)


def cli(argv):
    binary = os.environ.get("HARNESS_BIN") or "tools/harness-cli/target/release/harness"
    if not os.path.exists(binary):
        return None
    try:
        out = subprocess.run(["bash", "tools/harness.sh", *argv], capture_output=True, text=True, timeout=60)
        return json.loads(out.stdout) if out.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def check_profiles():
    if not os.path.exists(HARNESS_JSON):
        print("skipped: profile names (harness.json unavailable)")
        return
    profiles = set(harness_json().get("profiles", {}))
    patterns = [r"--profile[ =]([A-Za-z][\w-]*)", r"`([a-z][\w-]*)` (?:verification )?profile\b",
                r"\bprofile `([a-z][\w-]*)`"]
    for source in PROSE:
        text = re.sub(r"\s+", " ", read(source).replace("\\", ""))
        for pattern in patterns:
            for name in re.findall(pattern, text):
                if name.isupper() or name in profiles or name in {"profile", "name", "id"}:
                    continue
                fail("UNKNOWN PROFILE", f"{source}: {name}")


def check_commands():
    helped, repo = cli(["help", "--json"]), cli(["capabilities", "--repository", "--json"])
    if helped is None or repo is None or not repo.get("repository"):
        print("skipped: harness unavailable (command ids)")
        return
    if not helped.get("shared_checks"):
        print("skipped: harness unavailable (shared check names; rebuild with bootstrap)")
        return
    ids = {c["id"] for c in helped["commands"]} | LAUNCHER_ONLY
    checks = {c["id"].split()[1] for c in repo["repository"]["commands"] if c["id"].startswith("check ")}
    checks |= set(helped["shared_checks"])  # `help --json` owns the shared names
    pattern = re.compile(r"tools/harness\.sh\s+((?:--?[\w-]+\s+)*)([a-z][a-z0-9-]*)(?:\s+([a-z][a-z-]*))?")
    for source in PROSE:
        text = re.sub(r"\s+", " ", read(source).replace("\\", "").replace("`", " "))
        for match in pattern.finditer(text):
            command, sub = match.group(2), match.group(3)
            if command not in ids:
                fail("UNKNOWN COMMAND", f"{source}: tools/harness.sh {command}")
            elif command == "check" and sub and sub not in checks:
                fail("UNKNOWN CHECK", f"{source}: check {sub}")
        for sub in re.findall(r"`check ([a-z][a-z-]*)", read(source).replace("\\", "")):
            if sub not in checks:
                fail("UNKNOWN CHECK", f"{source}: check {sub}")


# 5. Workflow files ----------------------------------------------------------------------------
def check_workflows():
    known = {os.path.basename(p) for p in subprocess.check_output(["git", "ls-files"], text=True).split("\n")}
    for source in PROSE:
        text = read(source)
        for name in re.findall(r"\.github/workflows/([\w.-]+\.ya?ml)", text):
            if not os.path.exists(f".github/workflows/{name}"):
                fail("MISSING WORKFLOW", f"{source}: {name}")
        for name in re.findall(r"(?<![\w./-])([a-z][\w-]*\.ya?ml)\b", text):
            if name not in known:
                fail("MISSING WORKFLOW", f"{source}: {name}")


# 6. Forbidden phrases -------------------------------------------------------------------------
PHRASES = [
    (r"\bextend the (?:rust )?cli\b", "extend the CLI"),
    (r"\bfor now\b", "for now"),
    (r"\bthis change\b", "this change"),
    (r"\bplanned\b", "planned"),
    (r"\buntil\b[^.]{0,60}\badded\b", "until ... added"),
    # Reference-style "see" must name a path or `§` target; only a backticked name
    # (`see the `skill` skill`) is exempt. In-document pointers (below, above, a quoted heading) fail.
    (r"(?:\(|[;,:] |^)see (?!the `)(?![`\[(]?[\w.-]*[/.§])[\w`\"]+", "see X without a path"),
    # Internal ticket IDs, placeholders included; public identifiers (SHA-256, CVE-...) are exempt.
    (r"\b(?!(?:SHA|UTF|AES|ISO|RFC|CVE|TLS|HTTP|ADR)-)[A-Z][A-Z0-9]{1,9}-\d+\b", "ticket ID"),
]
CASED = {"ticket ID"}  # matched case-sensitively and against the raw paragraph
NEGATION = re.compile(r"\b(never|do not|don't|denied|must not|not call|raw|banned|forbidden)\b", re.I)


def tool_guard_names():
    guard = harness_json()["hooks"]["tool_guard"]
    names = set()
    for rule in guard["rules"]:
        names |= set(rule.get("names") or []) | set(rule.get("prefixes") or [])
    return names


def check_phrases():
    names = tool_guard_names() if os.path.exists(HARNESS_JSON) else set()
    tool_rx = re.compile(r"^(?:\$ )?(?:[A-Z_]+=\S+ )*(" + "|".join(map(re.escape, sorted(names))) + r")(?:\s+(\S.*))?$") if names else None
    for source in PROSE:
        if source == OWNER_DOC:
            continue  # defines the banned wording
        prose, fenced = split_fences(read(source))
        for line in prose:
            if re.search(r"^#+ .*\(20\d\d-\d\d-\d\d\)", line):
                fail("DATED HEADING", f"{source}: {line.strip()}")
        for para in paragraphs(prose):
            plain = re.sub(r"`[^`]*`", "", para)
            unquoted = re.sub(r"\"[^\"]{1,40}\"", "", plain)  # a quoted phrase is a mention, not a use
            for pattern, label in PHRASES:
                subject = para if label.startswith("see") or label in CASED else unquoted
                flags = 0 if label in CASED else re.I
                if re.search(pattern, subject, flags) and not (label == "extend the CLI" and NEGATION.search(plain)):
                    fail("FORBIDDEN PHRASE", f"{source}: '{label}' in: {para[:90]}")
            if tool_rx:
                for span in re.findall(r"`([^`]+)`", para):
                    m = tool_rx.match(span.strip())
                    if m and m.group(2) and not NEGATION.search(para) and not re.match(r"--(version|help)\b", m.group(2)):
                        fail("RAW TOOL RUN INSTRUCTION", f"{source}: `{span}`")
        if tool_rx:
            for line in fenced:
                m = tool_rx.match(line.strip())
                if m and m.group(2) and not re.match(r"--(version|help)\b", m.group(2)):
                    fail("RAW TOOL RUN INSTRUCTION", f"{source}: {line.strip()}")


# 7. Owner pointers ----------------------------------------------------------------------------
def owner_rows():
    section = read(OWNER_DOC).split("## Owner table", 1)[1]
    rows = [l for l in section.splitlines() if l.startswith("|")][2:]
    for row in rows:
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        if len(cells) == 5:
            yield cells


def json_path(data, dotted):
    for key in dotted.split("."):
        if not isinstance(data, dict) or key not in data:
            return False
        data = data[key]
    return True


def check_owners():
    for fid, kind, owner, phrase, restated in owner_rows():
        owner = owner.replace("\\*", "*").replace("`", "")
        path, _, heading = owner.partition(" § ")
        heading = clean(heading)
        if "*" not in path and not os.path.exists(path):
            fail("OWNER FILE MISSING", f"{fid}: {path}")
            continue
        if kind == "prose":
            if not heading_prefix(path, heading):
                fail("OWNER HEADING MISSING", f"{fid}: '{heading}' in {path}")
            if clean(phrase) not in clean(read(path)):
                fail("OWNER PHRASE MISSING", f"{fid}: '{phrase}' not in {path}")
        elif path.endswith(".json") and heading and not heading.startswith("§"):
            key = heading
            if not json_path(json.loads(read(path)), key):
                fail("OWNER KEY MISSING", f"{fid}: {key} in {path}")
        for target in [t.strip() for t in restated.split(",") if t.strip() not in ("", "-")]:
            if not os.path.exists(target):
                fail("OWNER RESTATEMENT FILE MISSING", f"{fid}: {target}")
                continue
            text = clean(read(target))
            wanted = "owner: " + clean(path) + (" § " + heading if kind == "prose" else "")
            if wanted not in text:
                fail("OWNER MARKER MISSING", f"{fid}: {target} lacks (owner: {path}{' § ' + heading if kind == 'prose' else ''})")


# 8. Reviewer envelopes ------------------------------------------------------------------------
def shape(value):
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items() if k not in ("scope", "role")}
    if isinstance(value, list):
        return [shape(v) for v in value]
    return type(value).__name__ if not isinstance(value, str) else value


def envelope(path):
    match = re.search(r"```json\n(.*?)```", read(path), re.S)
    return json.loads(match.group(1)) if match else None


def check_envelopes():
    schema = json.loads(read(REVIEW_SCHEMA))
    props, required = set(schema["properties"]), set(schema["required"])
    item = schema["properties"]["findings"]["items"]
    envs = {}
    for path in REVIEWERS:
        try:
            envs[path] = envelope(path)
        except ValueError as error:
            fail("REVIEW ENVELOPE", f"{path}: invalid JSON ({error})")
            continue
        env = envs[path]
        if env is None:
            fail("REVIEW ENVELOPE", f"{path}: no json example")
            continue
        keys = set(env)
        if not required <= keys or not keys <= props:
            fail("REVIEW ENVELOPE", f"{path}: keys {sorted(keys)} differ from schema required {sorted(required)}")
        if env.get("findings"):
            fkeys = set(env["findings"][0])
            if not set(item["required"]) <= fkeys or not fkeys <= set(item["properties"]):
                fail("REVIEW ENVELOPE", f"{path}: finding keys {sorted(fkeys)} differ from schema")
    values = [e for e in envs.values() if e]
    if len(values) == 2 and shape(values[0]) != shape(values[1]):
        fail("REVIEW ENVELOPE", "the two reviewer envelopes differ (only `scope` and `role` may differ)")


ORDER = [check_links, check_skills, check_script_copies, check_codex_agents, check_paths, check_headings, check_profiles, check_commands,
         check_workflows, check_phrases, check_owners, check_envelopes]
for step in ORDER:
    step()

for category, items in failures.items():
    for item in items:
        print(f"{category}: {item}")
if failures:
    sys.exit(1)
print("agent docs OK")
