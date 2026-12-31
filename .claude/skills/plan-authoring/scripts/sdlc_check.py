#!/usr/bin/env python3
"""sdlc_check.py — mechanical checks for intent.md, spec.md and plan.md (schema_version 1).

Shared by the intent-authoring, spec-authoring and plan-authoring skills. All copies must be
identical.

Usage:
  sdlc_check.py validate --kind intent --part A|B|all <intent.md>
  sdlc_check.py freeze --write|--verify|--print <intent.md>
                                                  Part A checksum (base_checksum). --verify exits
                                                  0 match, 1 mismatch, 2 no checksum stored
  sdlc_check.py hash <file>                       body hash used for upstream links
  sdlc_check.py digest <file>                     SHA-256 of exact bytes, or "missing"
  sdlc_check.py publish --kind intent|spec|plan <preview> --output DEST
      --preview-digest SHA256 --expected-destination SHA256|missing
  sdlc_check.py gate --kind spec <intent.md>      may a spec be drafted from this intent?
  sdlc_check.py gate --kind plan <spec.md>        may a plan be drafted from this spec?
  sdlc_check.py link --kind spec|plan <file> [--base-dir DIR]
                                                  write upstream checksums into front matter
  sdlc_check.py validate --kind spec|plan <file> [--base-dir DIR] [--upstream-only]

--base-dir: folder that holds intent.md / spec.md when <file> is a temp copy.
Exit 0 = ok, 1 = errors (one per line on stdout). Standard library only. Python 3.8+.
"""
import argparse
import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path

from document_approval import (
    approval_lines, document_digest, encoded_candidate, publish_candidate, publish_reviewed,
    replace_document, update_approval,
    update_field,
)

SCHEMA_VERSION = 1
ENVIRONMENTS = {"sdk", "tooling", "example-app", "poc"}

INTENT_PART_A = [
    "A1. Summary", "A2. Problem and motivation", "A3. Users and use cases", "A4. Goals",
    "A5. Non-goals", "A6. Requirements", "A7. Acceptance criteria", "A8. Constraints",
    "A9. Affected scope (product view)", "A10. Success metrics", "A11. Dependencies and risks",
    "A12. Sources", "A13. Open questions (base)",
]
INTENT_PART_B = [
    "B1. Target environment", "B2. Current state", "B3. REST API surface",
    "B4. Public interface impact", "B5. Cross-product parity", "B6. Compatibility and migration",
    "B7. Security and privacy", "B8. Quality and verification intent",
    "B9. Observability and diagnostics", "B10. Documentation and release",
    "B11. Requirement traceability", "B12. Open questions (engineering)",
    "B13. Engineering approval",
]
INTENT_NA = {"sdk": {"B9"}, "tooling": {"B3", "B5", "B9"}, "example-app": {"B6", "B9"},
             "poc": {"B5", "B6", "B9"}}
INTENT_STAGES = {"base", "inflated", "approved"}
INTENT_ROLES = {"product_owner", "engineer"}
BASE_RE = re.compile(r"<!-- BASE:BEGIN -->(.*?)<!-- BASE:END -->", re.S)
ENG_RE = re.compile(r"<!-- ENGINEERING:BEGIN -->(.*?)<!-- ENGINEERING:END -->", re.S)
OQ_RE = re.compile(r"^- \*\*(E?OQ-\d+)\*\* \[(OPEN|RESOLVED)\] .+", re.M)
SEVERITY_RE = re.compile(r"<!-- SEVERITY:BEGIN -->(.*?)<!-- SEVERITY:END -->", re.S)
SEVERITY_FACTORS = ("F1", "F2", "F3", "F4", "F5", "F6", "F7")
SEVERITY_LEVELS = (("low", 5), ("medium", 10), ("high", 15), ("critical", 21))
SEVERITY_ROW_RE = re.compile(
    r"^\|\s*(F[1-7])\s*\|[^|]*\|\s*([0-9]*)\s*\|\s*([a-z_]*)\s*\|\s*$", re.M)

SPEC_HEADINGS = [
    "S1. Context and inputs", "S2. Requirements", "S3. Behavior", "S4. Public interface",
    "S5. Wire and service contract", "S6. Data, state and concurrency", "S7. Error model",
    "S8. Configuration and feature toggles", "S9. Compatibility",
    "S10. Non-functional requirements", "S11. Change map", "S12. Verification design",
    "S13. Decisions", "S14. Assumptions", "S15. Out of scope", "S16. Open questions",
    "S17. Approval",
]
SPEC_NA = {"sdk": set(), "tooling": {"S5", "S9"}, "example-app": {"S6", "S9"},
           "poc": {"S6", "S9", "S15"}}

PLAN_HEADINGS = [
    "P1. Preconditions", "P2. Execution rules", "P3. Agents and skills", "P4. Traceability",
    "P5. Red tests", "P6. Steps", "P7. Final verification", "P8. Risks", "P9. Open questions",
    "P10. Approval",
]
TEST_STRATEGIES = {"red-first", "test-alongside", "test-after", "none"}
STEP_FIELDS = ["Type", "Depends on", "Owner", "Implements", "Files", "Do", "Verify",
               "Expected", "Done when", "On failure"]
STEP_TYPES = {"setup", "test", "red-gate", "code", "docs", "human-gate", "review", "verify"}
P2_LABELS = ["Test strategy", "Edit paths", "Protected paths", "Commit policy",
             "Stop conditions"]

FM_MAPPINGS = {"author", "base_author", "engineering_author"}
COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
# An entry the task CLI may count as an open question: any letter case, blanks in the brackets.
QUESTION_ENTRY_RE = re.compile(
    r"^- \*\*([A-Z]{2,3}-\d+)\*\* \[([ \t]*(?:open|resolved)[ \t]*)\](.*)$", re.M | re.I)
CELL_BORDER_RE = re.compile(r"(?<!\\)\|")  # an escaped pipe is text of the cell
CODE_RE = re.compile(r"```.*?```|`[^`\n]*`", re.S)  # code is exempt from placeholder checks
PLACEHOLDER_RE = re.compile(r"<(?!https?:|mailto:|!--|br\s*/?>)[^>\n]{1,80}>")
HEDGE_RE = re.compile(r"\b(INFERRED|TBD|TODO|possibly|probably|maybe)\b|\babout \d+", re.I)
CHOICE_RE = re.compile(r"\b(as needed|if needed|as appropriate|etc\.|and so on|decide|choose|"
                       r"consider|figure out|accordingly)\b", re.I)
NA_RE = re.compile(r"^\s*N/A\s+[—-]\s+\S")
REVIEW_FORM = "review: <reviewer> — <reason>"
RED_EXCEPTIONS = ("cannot-fail-first", "already-satisfied")


# ─── shared helpers ───────────────────────────────────────────────────────

def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def split_front_matter(text):
    if not text.startswith("---\n"):
        return None, text
    end = text.find("\n---\n", 4)
    if end < 0:
        return None, text
    return text[4:end], text[end + 5:]


def strip_inline_comment(value):
    out, quote = [], None
    for i, ch in enumerate(value):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or value[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).strip()


def parse_front_matter(fm):
    data, parent = {}, None
    for raw in (fm or "").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#") or ":" not in raw:
            continue
        indent = len(raw) - len(raw.lstrip())
        key, _, value = raw.strip().partition(":")
        value = strip_inline_comment(value)
        quoted = len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'"
        if quoted:
            value = value[1:-1]
        if indent == 0:
            # Nothing after the colon opens a block; a quoted empty value is an empty value.
            opens = value == "" and not quoted
            data[key] = {} if opens else value
            parent = key if opens else None
        elif parent is not None:
            data[parent][key] = value
    # Only the author keys hold a mapping. Any other key reads as text, so that a check of an
    # unfilled or wrongly nested value reports the field instead of failing on its type.
    for key, value in data.items():
        if isinstance(value, dict) and (not value or key not in FM_MAPPINGS):
            data[key] = ""
    return data


def load(path):
    text = read(path)
    fm_text, body = split_front_matter(text)
    return text, parse_front_matter(fm_text), body, fm_text is not None


def normalized_hash(block):
    """SHA-256 of text with comments stripped and whitespace normalized."""
    block = COMMENT_RE.sub("", block).replace("\r\n", "\n")
    lines, out, blank = [ln.rstrip() for ln in block.split("\n")], [], False
    for ln in lines:
        if ln == "":
            if not blank:
                out.append("")
            blank = True
        else:
            out.append(ln)
            blank = False
    return hashlib.sha256(("\n".join(out).strip() + "\n").encode("utf-8")).hexdigest()


def body_hash(path):
    """Hash of the body (front matter excluded). Used to link spec/plan to upstream files."""
    return normalized_hash(load(path)[2])


def part_a_checksum(text):
    """Hash of intent Part A (between BASE markers). Stored as base_checksum."""
    m = BASE_RE.search(text)
    return normalized_hash(m.group(1)) if m else None


def sections(body):
    heads = re.findall(r"^## (.+?)\s*$", body, re.M)
    parts = re.split(r"^## .+?$", body, flags=re.M)[1:]
    return heads, {h.split(".")[0]: COMMENT_RE.sub("", p).strip() for h, p in zip(heads, parts)}


def check_headings(found, expected, errors, label=""):
    pre = label + ": " if label else ""
    missing = [h for h in expected if h not in found]
    extra = [h for h in found if h not in expected]
    if missing:
        errors.append("%smissing heading(s): %s" % (pre, "; ".join(missing)))
    if extra:
        errors.append("%sunexpected heading(s): %s" % (pre, "; ".join(extra)))
    if not missing and not extra and found != expected:
        errors.append("%sheadings out of template order" % pre)


def check_bodies(bodies, errors, na_allowed, hedge_skip=(), hedge=True):
    for sid, body in bodies.items():
        if not body:
            errors.append("%s: empty section body" % sid)
            continue
        if re.search(r"^\s*Pending\b", body, re.M):
            errors.append("%s: still 'Pending' — resolve its open question" % sid)
        for ph in PLACEHOLDER_RE.findall(CODE_RE.sub("", body)):
            errors.append("%s: placeholder left: %s" % (sid, ph))
        if "YYYY-MM-DD" in body:
            errors.append("%s: date placeholder left" % sid)
        if NA_RE.match(body) and sid not in na_allowed:
            errors.append("%s: N/A not allowed here for this target_environment" % sid)
        if hedge and sid not in hedge_skip:
            for m in HEDGE_RE.finditer(CODE_RE.sub("", body)):
                errors.append("%s: hedge word '%s' — make it a fact or an open question"
                              % (sid, m.group(0)))


def table_rows(body):
    rows = []
    for ln in body.splitlines():
        ln = ln.strip()
        if not ln.startswith("|") or re.match(r"^\|[\s\-|:]+\|$", ln):
            continue
        rows.append([c.strip() for c in CELL_BORDER_RE.split(ln.strip("|"))])
    return rows[1:] if rows else []


# The checks below hold a document to what the project's plan gate reads from it later, so that an
# approved document does not have to be edited, and approved again, for its format.

def check_table_shape(body, sid, width, errors):
    """Every table line of a section ends with '|' and has `width` cells."""
    for ln in body.splitlines():
        ln = ln.strip()
        if not ln.startswith("|"):
            continue
        if len(ln) < 2 or not ln.endswith("|"):
            errors.append("%s: table row must end with '|': %s" % (sid, ln))
        elif len(CELL_BORDER_RE.split(ln[1:-1])) != width:
            errors.append("%s: table row needs %d cells (write a '|' inside a cell as '\\|'): %s"
                          % (sid, width, ln))


def t_ids(cell):
    """T ids of a table cell: only commas, spaces and backticks separate them."""
    return [t for t in re.split(r"[, `]", cell) if re.fullmatch(r"T-[0-9]+", t)]


def review_entry(cell):
    """(reviewer, reason) of a 'review:' cell, a missing part empty; None for any other cell."""
    if not cell.startswith("review:"):
        return None
    value = cell[len("review:"):]
    for separator in (" — ", " - "):
        if separator in value:
            reviewer, reason = value.split(separator, 1)
            return reviewer.strip(), reason.strip()
    return value.strip(), ""


def check_requirement_rows(s2, errors):
    """S2 rules that the plan stage depends on: row shape, unique ids, Verification cells."""
    check_table_shape(s2, "S2", 4, errors)
    seen = set()
    for c in table_rows(s2):
        if len(c) < 4 or not re.fullmatch(r"SR-\d+", c[0]):
            continue
        if c[0] in seen:
            errors.append("S2: duplicate id %s" % c[0])
        seen.add(c[0])
        review = review_entry(c[3])
        named = set(re.findall(r"\bT-\d+\b", c[3]))
        if review is not None:
            complete = all(review)
        else:
            complete = bool(named) or "review:" not in c[3]
        if not complete:
            errors.append("S2: %s Verification must read '%s', all of it in the cell and not in a "
                          "note below the table; found '%s'" % (c[0], REVIEW_FORM, c[3]))
        elif review is None and named != set(t_ids(c[3])):
            errors.append("S2: %s separate T ids with a comma and nothing else; found '%s'"
                          % (c[0], c[3]))


def check_questions(body, prefix, targets, errors, sid):
    q_re = re.compile(r"^- \*\*(%s-\d+)\*\* \[(OPEN|RESOLVED)\] .+$" % prefix, re.M)
    if not q_re.search(body) and not re.match(r"None\s+[—-]", body):
        errors.append("%s: use '- **%s-n** [OPEN|RESOLVED] …' lines or 'None — <reason>'"
                      % (sid, prefix))
    n_open = 0
    for m in q_re.finditer(body):
        if not re.search(r"\bto:\s*(%s)\b" % "|".join(targets), m.group(0)):
            errors.append("%s: %s missing 'to: %s'" % (sid, m.group(1), "|".join(targets)))
        if m.group(2) == "OPEN":
            n_open += 1
    return n_open


def check_question_entries(text, home, errors):
    """Refuse every entry the task CLI counts as an open question and this script does not.

    The CLI counts '- **ID** [open]' outside comments in any letter case, with blanks inside the
    brackets, in any section. `home` maps each questions section of the kind to its body and its
    id prefix; `text` is the document, or the part of it being validated."""
    def entries(block):
        return [m.groups() for m in QUESTION_ENTRY_RE.finditer(block)]

    def exact(qid, status, where):
        if status in ("OPEN", "RESOLVED"):
            return True
        errors.append("%s: %s has '[%s]' — write [OPEN] or [RESOLVED], upper case and without "
                      "spaces" % (where, qid, status))
        return False

    inside = []
    for sid, (body, prefix) in home.items():
        for qid, status, rest in entries(body):
            inside.append((qid, status, rest))
            if not exact(qid, status, sid) or status != "OPEN":
                continue
            if not re.fullmatch(r"%s-\d+" % prefix, qid):
                errors.append("%s: open question %s must use a %s-n id" % (sid, qid, prefix))
            elif not re.match(r" .+", rest):
                errors.append("%s: open question %s has no text" % (sid, qid))
    names = " or ".join(home)
    outside = entries(COMMENT_RE.sub("", text))
    for entry in inside:
        if entry in outside:
            outside.remove(entry)
    for qid, status, _ in outside:
        exact(qid, status, "outside %s" % names)
        if status.strip().upper() == "OPEN":
            errors.append("%s: an open question entry outside %s — move it to %s"
                          % (qid, names, names))


def check_common_fm(fm, id_key, errors):
    if not re.fullmatch(r"INT-\d{8}-[a-z0-9]+(-[a-z0-9]+)*", fm.get(id_key, "")):
        errors.append("front matter: %s must be INT-YYYYMMDD-kebab-slug" % id_key)
    if fm.get("stage") not in ("draft", "approved"):
        errors.append("front matter: stage must be draft|approved")
    if fm.get("target_environment") not in ENVIRONMENTS:
        errors.append("front matter: target_environment must be one of %s" % sorted(ENVIRONMENTS))
    a = fm.get("author") or {}
    if not isinstance(a, dict) or not a.get("name") or "<" in a.get("name", ""):
        errors.append("front matter: author.name is empty")
    if not fm.get("title") or PLACEHOLDER_RE.search(fm.get("title", "")):
        errors.append("front matter: title is a placeholder")


def resolve(file_path, rel, base_dir):
    root = base_dir or os.path.dirname(os.path.abspath(file_path))
    return os.path.join(root, rel)


def check_schema(fm, label, errors):
    if str(fm.get("schema_version")) != str(SCHEMA_VERSION):
        errors.append("%s: schema_version %s unsupported (need %d)"
                      % (label, fm.get("schema_version"), SCHEMA_VERSION))
        return False
    return True


# ─── upstream gates ───────────────────────────────────────────────────────

def intent_gate(intent_path, errors):
    """Upstream check used by spec and plan: intent approved and fully valid."""
    if not os.path.isfile(intent_path):
        errors.append("intent: not found at %s — create it with intent-authoring" % intent_path)
        return None
    _, fm, body, _ = load(intent_path)
    if not check_schema(fm, "intent", errors):
        return None
    if fm.get("stage") != "approved":
        errors.append("intent: stage is '%s', need 'approved' — finish it with intent-authoring"
                      % fm.get("stage"))
    errors += ["intent: " + e for e in validate_intent(intent_path, "all")]
    return body


def spec_gate(spec_path, base_dir, errors):
    if not os.path.isfile(spec_path):
        errors.append("spec: not found at %s — create it with spec-authoring" % spec_path)
        return None, None
    _, fm, body, _ = load(spec_path)
    if not check_schema(fm, "spec", errors):
        return None, None
    if fm.get("stage") != "approved":
        errors.append("spec: stage is '%s', need 'approved' — finish it with spec-authoring"
                      % fm.get("stage"))
    if str(fm.get("open_questions")) != "0":
        errors.append("spec: open_questions=%s, need 0" % fm.get("open_questions"))
    s2_errors = []
    check_requirement_rows(sections(body)[1].get("S2", ""), s2_errors)
    if s2_errors:
        errors += ["spec: " + e for e in s2_errors]
        errors.append("spec: the plan cannot use these S2 rows — reopen the spec with "
                      "spec-authoring, correct them and have the spec approved again")
    ipath = resolve(spec_path, fm.get("intent_path", "intent.md"), base_dir)
    ibody = intent_gate(ipath, errors)
    if ibody is not None and fm.get("intent_checksum") != body_hash(ipath):
        errors.append("spec: approved against an older intent (intent changed) — "
                      "revise the spec with spec-authoring")
    return body, ipath


def intent_ids(intent_body):
    """R ids (non-retired) from A6 and AC ids from A7."""
    _, b = sections(intent_body.replace("<!-- BASE:BEGIN -->", "").replace("<!-- BASE:END -->", ""))
    r_ids = [c[0] for c in table_rows(b.get("A6", "")) if c and re.fullmatch(r"R-\d+", c[0])]
    ac_ids = sorted(set(re.findall(r"\bAC-\d+\b", b.get("A7", ""))),
                    key=lambda x: int(x.split("-")[1]))
    return r_ids, ac_ids


def spec_ids(spec_body):
    _, b = sections(spec_body)
    rows = [c for c in table_rows(b.get("S2", "")) if c and re.fullmatch(r"SR-\d+", c[0])]
    return [c[0] for c in rows]


# ─── intent validation ────────────────────────────────────────────────────

def count_open(block):
    return sum(1 for _, st in OQ_RE.findall(block) if st == "OPEN")


def requirement_ids(a6, errors):
    ids, must = [], []
    for cells in table_rows(a6):
        if len(cells) < 4:
            errors.append("A6: row needs 4 columns: %s" % " | ".join(cells))
            continue
        rid, level, text, uc = cells[:4]
        if rid.startswith("~~"):
            continue  # retired id
        if not re.fullmatch(r"R-\d+", rid):
            errors.append("A6: bad requirement id '%s'" % rid)
            continue
        if level not in ("MUST", "SHOULD", "MAY"):
            errors.append("A6: %s level must be MUST/SHOULD/MAY, got '%s'" % (rid, level))
        if not text:
            errors.append("A6: %s has empty requirement text" % rid)
        if not re.search(r"UC-\d+", uc):
            errors.append("A6: %s has no UC reference" % rid)
        if rid in ids:
            errors.append("A6: duplicate id %s" % rid)
        ids.append(rid)
        if level == "MUST":
            must.append(rid)
    if not ids:
        errors.append("A6: no requirements")
    return ids, must


def validate_intent_a(text, fm, errors):
    m = BASE_RE.search(text)
    if not m:
        errors.append("BASE:BEGIN/BASE:END markers not found")
        return [], [], 0
    found, b = sections(m.group(1))
    check_headings(found, INTENT_PART_A, errors, "Part A")
    check_bodies(b, errors, set(), hedge=False)
    r_ids, must = requirement_ids(b.get("A6", ""), errors)
    a7 = b.get("A7", "")
    ac_ids = sorted(set(re.findall(r"\bAC-\d+\b", a7)))
    if not ac_ids:
        errors.append("A7: no AC-n acceptance criteria")
    for rid in must:
        if not re.search(r"\(\s*[^)]*\b%s\b[^)]*\)" % re.escape(rid), a7):
            errors.append("A7: MUST requirement %s has no acceptance criterion" % rid)
    if not re.search(r"\bUC-\d+\b", b.get("A3", "")):
        errors.append("A3: no UC-n use case")
    a12 = b.get("A12", "")
    for ln in [l for l in a12.splitlines() if l.strip().startswith("- [")]:
        if not re.search(r"status:\s*(read|inaccessible|not-provided)", ln):
            errors.append("A12: source line without valid status: %s" % ln.strip()[:80])
    if "status: inaccessible" in a12:
        errors.append("A12: inaccessible source blocks finalization")
    a13 = b.get("A13", "")
    if not (OQ_RE.search(a13) or re.match(r"None\s+[—-]", a13)):
        errors.append("A13: use '- **OQ-n** [OPEN|RESOLVED] …' lines or 'None — <reason>'")
    for qid, _ in OQ_RE.findall(a13):
        if qid.startswith("E"):
            errors.append("A13: %s belongs in B12" % qid)
    return r_ids, ac_ids, count_open(a13)


def validate_intent_b(text, fm, r_ids, ac_ids, errors):
    m = ENG_RE.search(text)
    if not m:
        errors.append("ENGINEERING:BEGIN/ENGINEERING:END markers not found")
        return 0
    env = fm.get("target_environment", "")
    if env not in ENVIRONMENTS:
        errors.append("front matter: target_environment must be one of %s" % sorted(ENVIRONMENTS))
    if not fm.get("target_products", "").strip("[] "):
        errors.append("front matter: target_products is empty")
    eng = fm.get("engineering_author") or {}
    if not isinstance(eng, dict) or not eng.get("name"):
        errors.append("front matter: engineering_author.name is empty")
    found, b = sections(m.group(1))
    check_headings(found, INTENT_PART_B, errors, "Part B")
    check_bodies({k: v for k, v in b.items() if k != "B13" or fm.get("stage") == "approved"},
                 errors, INTENT_NA.get(env, set()), hedge=False)
    b8 = b.get("B8", "")
    for ac in ac_ids:
        if not re.search(r"\b%s\b" % re.escape(ac), b8):
            errors.append("B8: acceptance criterion %s not mapped" % ac)
    rows = table_rows(b.get("B11", ""))
    listed = [c[0] for c in rows if c]
    for rid in r_ids:
        if listed.count(rid) != 1:
            errors.append("B11: %s listed %d times (must be exactly 1)" % (rid, listed.count(rid)))
    for rid in listed:
        if rid not in r_ids:
            errors.append("B11: %s not in A6" % rid)
    for c in rows:
        if len(c) < 2 or c[1] not in ("covered", "partially", "not-applicable", "blocked"):
            errors.append("B11: %s status must be covered|partially|not-applicable|blocked"
                          % (c[0] if c else "?"))
        elif c[1] == "blocked":
            errors.append("B11: %s is blocked — resolve before approval" % c[0])
    b12 = b.get("B12", "")
    if not (OQ_RE.search(b12) or re.match(r"None\s+[—-]", b12)):
        errors.append("B12: use '- **EOQ-n** [OPEN|RESOLVED] …' lines or 'None — <reason>'")
    for ln in OQ_RE.finditer(b12):
        if not ln.group(1).startswith("EOQ"):
            errors.append("B12: %s must use EOQ-n id" % ln.group(1))
        if not re.search(r"\bto:\s*(base-author|engineer|other-team)\b", ln.group(0)):
            errors.append("B12: %s missing 'to: base-author|engineer|other-team'" % ln.group(1))
    if fm.get("stage") == "approved":
        b13 = b.get("B13", "")
        if not re.search(r"Approved by:\s*\S", b13):
            errors.append("B13: 'Approved by' missing")
        if not re.search(r"date:\s*\d{4}-\d{2}-\d{2}", b13):
            errors.append("B13: approval date missing")
        if not re.search(r"Base checksum verified:\s*yes", b13):
            errors.append("B13: 'Base checksum verified: yes' missing")
    return count_open(b12)


def validate_intent(path, part):
    errors = []
    text, fm, _, has_fm = load(path)
    if not has_fm or not check_schema(fm, "front matter", errors):
        return errors or ["front matter: missing or malformed '---' block"]
    if not re.fullmatch(r"INT-\d{8}-[a-z0-9]+(-[a-z0-9]+)*", fm.get("intent_id", "")):
        errors.append("front matter: intent_id must be INT-YYYYMMDD-kebab-slug")
    if fm.get("stage") not in INTENT_STAGES:
        errors.append("front matter: stage must be one of %s" % sorted(INTENT_STAGES))
    ba = fm.get("base_author") or {}
    if not isinstance(ba, dict) or ba.get("role") not in INTENT_ROLES:
        errors.append("front matter: base_author.role must be product_owner|engineer")
    elif not ba.get("name") or "<" in ba.get("name", ""):
        errors.append("front matter: base_author.name is empty")
    if not fm.get("title") or PLACEHOLDER_RE.search(fm.get("title", "")):
        errors.append("front matter: title is a placeholder")

    r_ids, ac_ids, open_a = validate_intent_a(text, fm, errors)
    open_b = 0
    if part in ("B", "all"):
        if fm.get("stage") == "base":
            errors.append("front matter: stage is 'base' but Part B is being validated")
        open_b = validate_intent_b(text, fm, r_ids, ac_ids, errors)
        stored = fm.get("base_checksum", "")
        if not stored:
            errors.append("front matter: base_checksum empty — Part A was never frozen")
        elif stored != part_a_checksum(text):
            errors.append("Part A changed after freeze (checksum mismatch) — Part A is read-only")
        # A document without the block stays valid; `finalize` requires it for a new intent.
        parse_severity(text, errors)
    elif SEVERITY_RE.search(text):
        # Base stage: the product owner may have scored only their own factors.
        parse_severity(text, errors, complete=False)
    home, scope = {}, text
    base, eng = BASE_RE.search(text), ENG_RE.search(text)
    if base:
        home["A13"] = (sections(base.group(1))[1].get("A13", ""), "OQ")
    if part == "A":
        scope = base.group(1) if base else ""
    elif eng:
        home["B12"] = (sections(eng.group(1))[1].get("B12", ""), "EOQ")
    if home:
        check_question_entries(scope, home, errors)
    total_open = open_a + open_b
    if str(fm.get("open_questions")) != str(total_open):
        errors.append("front matter: open_questions=%s but document has %d OPEN"
                      % (fm.get("open_questions"), total_open))
    if total_open:
        errors.append("%d open question(s) remain — cannot finalize" % total_open)
    return errors


def cmd_freeze(a):
    text = read(a.file)
    current = part_a_checksum(text)
    if current is None:
        print("error: BASE:BEGIN/BASE:END markers not found")
        return 1
    stored = parse_front_matter(split_front_matter(text)[0]).get("base_checksum", "")
    if a.mode == "print":
        print(current)
        return 0
    if a.mode == "verify":
        if not stored:
            print("no base_checksum stored")
            return 2
        if stored != current:
            print("mismatch: stored %s current %s" % (stored[:12], current[:12]))
            return 1
        print("ok %s" % current[:12])
        return 0
    if stored:
        print("error: Part A is already frozen; reopen it before changing the checksum")
        return 1
    if parse_front_matter(split_front_matter(text)[0]).get("stage") not in {"base", "inflated"}:
        print("error: freeze --write requires a draft intent")
        return 1
    with open(a.file, "w", encoding="utf-8") as fh:
        fh.write(set_key(text, "base_checksum", current))
    print("written %s" % current[:12])
    return 0


# ─── severity assessment ──────────────────────────────────────────────────
# Language-agnostic change severity: seven factors scored 0-3 against the anchors in
# references/sections.md. The level follows from the sum and two floors; the document states the
# level and the sum, and this check recomputes both. The same block is used twice: `(initial)` in
# intent.md and `(final)` in severity.md next to it. Nothing here says what a pipeline does with a
# level.

def severity_level(scores):
    """Return (sum, level) for a dict of factor id to score."""
    total = sum(scores.values())
    order = [name for name, _ in SEVERITY_LEVELS]
    level = next(name for name, top in SEVERITY_LEVELS if total <= top)
    floor = 0
    if scores.get("F3") == 3 or scores.get("F6") == 3:
        floor = order.index("high")
    elif scores.get("F5") == 3:
        floor = order.index("medium")
    return total, order[max(order.index(level), floor)]


def parse_severity(text, errors, complete=True):
    """Parse the SEVERITY block of `text`; append problems to `errors`.

    Return a dict with scores, total, level and stage, or None when there is no block. With
    `complete` False (a base intent filled by the product owner alone) missing factors are allowed
    and the stated total and level are not compared.
    """
    block = SEVERITY_RE.search(text)
    if not block:
        return None
    body = block.group(1)
    scores, seen = {}, set()
    for fid, score, who in SEVERITY_ROW_RE.findall(body):
        if fid in seen:
            errors.append("severity: factor %s appears twice" % fid)
        seen.add(fid)
        if who not in INTENT_ROLES:
            errors.append("severity: %s needs 'Assessed by' product_owner or engineer" % fid)
        if score == "":
            if complete:
                errors.append("severity: %s has no score" % fid)
            continue
        value = int(score)
        if value > 3:
            errors.append("severity: %s score %d is outside 0-3" % (fid, value))
        else:
            scores[fid] = value
    missing = [f for f in SEVERITY_FACTORS if f not in seen]
    if missing:
        errors.append("severity: missing factor row(s) %s" % ", ".join(missing))
    stage = re.search(r"^- Assessed: (\d{4}-\d{2}-\d{2}) \((initial|final)\)\s*$", body, re.M)
    if not stage:
        errors.append("severity: '- Assessed: YYYY-MM-DD (initial|final)' line missing")
    result = {"scores": scores, "stage": stage.group(2) if stage else None,
              "total": None, "level": None}
    if not complete or len(scores) != len(SEVERITY_FACTORS):
        return result
    total, level = severity_level(scores)
    result["total"], result["level"] = total, level
    stated_total = re.search(r"^- Score: (\d+)/21\s*$", body, re.M)
    stated_level = re.search(r"^- Level: (low|medium|high|critical)\s*$", body, re.M)
    if not stated_total or int(stated_total.group(1)) != total:
        errors.append("severity: '- Score: N/21' must read %d/21" % total)
    if not stated_level or stated_level.group(1) != level:
        errors.append("severity: '- Level:' must read %s" % level)
    return result


def severity_line(result):
    return "severity: stage=%s level=%s score=%s/21" % (
        result["stage"], result["level"], result["total"])


def cmd_severity(args):
    """Check one severity block and print its line; with --compare print the drift."""
    errors = []
    text = read(args.file)
    block = parse_severity(text if SEVERITY_RE.search(text) else
                           "<!-- SEVERITY:BEGIN -->%s<!-- SEVERITY:END -->" % text, errors)
    if errors or not block or block["level"] is None:
        return report(errors or ["severity: no complete assessment found"], "")
    print(severity_line(block))
    if args.what_if:
        changed = dict(block["scores"])
        for pair in args.what_if.split(","):
            fid, _, value = pair.partition("=")
            if fid not in SEVERITY_FACTORS or value not in ("0", "1", "2", "3"):
                return report(["severity: --what-if wants pairs like F1=1,F6=0 (score 0-3), got '%s'"
                               % pair], "")
            changed[fid] = int(value)
        total, level = severity_level(changed)
        print("what-if: %s -> level=%s score=%d/21 (nothing was written)" % (
            args.what_if, level, total))
    if args.compare:
        other_errors = []
        other = parse_severity(read(args.compare), other_errors)
        if other_errors or not other or other["level"] is None:
            return report(other_errors or ["severity: no complete assessment in --compare file"], "")
        order = [name for name, _ in SEVERITY_LEVELS]
        print("drift: %s=%s %s=%s levels=%+d score=%+d" % (
            other["stage"], other["level"], block["stage"], block["level"],
            order.index(block["level"]) - order.index(other["level"]),
            block["total"] - other["total"]))
    return 0


# ─── spec validation ──────────────────────────────────────────────────────

def validate_spec(path, base_dir, upstream_only):
    errors = []
    _, fm, body, has_fm = load(path)
    if not has_fm or not check_schema(fm, "front matter", errors):
        return errors or ["front matter: missing"]
    ipath = resolve(path, fm.get("intent_path", "intent.md"), base_dir)
    ibody = intent_gate(ipath, errors)
    if ibody is not None and fm.get("intent_checksum") != body_hash(ipath):
        errors.append("intent changed: intent_checksum does not match intent.md — "
                      "re-check the spec against the intent, then run link")
    if upstream_only:
        return errors

    check_common_fm(fm, "spec_id", errors)
    heads, b = sections(body)
    check_headings(heads, SPEC_HEADINGS, errors)
    bodies = {k: v for k, v in b.items() if k != "S17" or fm.get("stage") == "approved"}
    check_bodies(bodies, errors, SPEC_NA.get(fm.get("target_environment"), set()),
                 hedge_skip=("S16",))

    r_ids, _ = intent_ids(ibody) if ibody else ([], [])
    rows = table_rows(b.get("S2", ""))
    check_requirement_rows(b.get("S2", ""), errors)
    sr_ids, derived, sr_t = [], set(), {}
    for c in rows:
        if not c or c[0].startswith("~~"):
            continue
        if len(c) < 4 or not re.fullmatch(r"SR-\d+", c[0]):
            errors.append("S2: bad row: %s" % " | ".join(c))
            continue
        sr_ids.append(c[0])
        derived.update(re.findall(r"\bR-\d+\b", c[1]))
        if not c[2]:
            errors.append("S2: %s has empty requirement" % c[0])
        ts = re.findall(r"\bT-\d+\b", c[3])
        if not ts and "review:" not in c[3]:
            errors.append("S2: %s has no T id or '%s'" % (c[0], REVIEW_FORM))
        sr_t[c[0]] = ts
    if not sr_ids:
        errors.append("S2: no SR rows")
    for rid in r_ids:
        if rid not in derived:
            errors.append("S2: intent %s not covered by any SR" % rid)

    t_rows = {}
    for c in table_rows(b.get("S12", "")):
        if c and re.fullmatch(r"T-\d+", c[0]):
            t_rows[c[0]] = c
            if len(c) < 2 or not re.search(r"\bSR-\d+\b", c[1]):
                errors.append("S12: %s has no SR" % c[0])
            for sr in re.findall(r"\bSR-\d+\b", c[1] if len(c) > 1 else ""):
                if sr not in sr_ids:
                    errors.append("S12: %s references unknown %s" % (c[0], sr))
    for sr, ts in sr_t.items():
        for t in ts:
            if t not in t_rows:
                errors.append("S2: %s references %s missing from S12" % (sr, t))
    if "|" not in b.get("S11", ""):
        errors.append("S11: needs change tables (existing files / new files)")
    for ln in re.findall(r"^.*\bA-\d+\b.*$", b.get("S14", ""), re.M):
        if "confirmed" not in ln.lower():
            errors.append("S14: assumption without 'confirmed by': %s" % ln.strip()[:70])

    n_open = check_questions(b.get("S16", ""), "SOQ", ["engineer", "intent-owner", "other-team"],
                             errors, "S16")
    check_question_entries(body, {"S16": (b.get("S16", ""), "SOQ")}, errors)
    if str(fm.get("open_questions")) != str(n_open):
        errors.append("front matter: open_questions=%s but S16 has %d OPEN"
                      % (fm.get("open_questions"), n_open))
    if n_open:
        errors.append("%d open question(s) remain" % n_open)
    if fm.get("stage") == "approved":
        s17 = b.get("S17", "")
        if not re.search(r"Approved by:\s*\S", s17) or not re.search(r"date:\s*\d{4}-\d{2}-\d{2}", s17):
            errors.append("S17: approver and date required")
        if not re.search(r"Intent checksum verified:\s*yes", s17):
            errors.append("S17: 'Intent checksum verified: yes' missing")
    return errors


# ─── plan validation ──────────────────────────────────────────────────────

def parse_steps(p6, errors):
    steps = []
    blocks = re.split(r"^### ", p6, flags=re.M)[1:]
    if not blocks:
        errors.append("P6: no '### ST-n — title' step blocks")
    for blk in blocks:
        head, _, rest = blk.partition("\n")
        m = re.match(r"(ST-\d+)\s+[—-]\s+\S", head)
        if not m:
            errors.append("P6: bad step heading '### %s'" % head.strip())
            continue
        sid = m.group(1)
        fields = re.findall(r"^- \*\*(.+?):\*\*", rest, re.M)
        if fields != STEP_FIELDS:
            errors.append("%s: fields must be, in order: %s (found: %s)"
                          % (sid, ", ".join(STEP_FIELDS), ", ".join(fields)))
        vals = {}
        parts = re.split(r"^- \*\*(.+?):\*\*", rest, flags=re.M)
        for i in range(1, len(parts) - 1, 2):
            vals[parts[i]] = parts[i + 1].strip()
        steps.append((sid, vals))
    return steps


def check_red_exception(tid, cell, errors):
    """The marker that starts an expected-failure cell; None when there is none."""
    if not cell:
        errors.append("P5: %s has no expected failure" % tid)
    m = re.match(r"[`*\"'(]*(%s)\b" % "|".join(RED_EXCEPTIONS), cell)
    if not m:
        return None
    if not re.match(r"%s\s+[—-]\s*\S" % m.group(1), cell):
        errors.append("P5: %s expected failure must read '%s — <reason>', without backticks; "
                      "found '%s'" % (tid, m.group(1), cell))
    return m.group(1)


def check_traceability(p4_rows, p5_rows, s2_rows, steps, red_first, errors):
    """P4 against S2, P5 and the review steps of P6."""
    reviews = {sid for sid, v in steps
               if v.get("Type", "").strip("` ") == "review" and v.get("Done when")}
    spec = {c[0]: c[3] for c in s2_rows if len(c) >= 4}
    red, mapped = {}, set()
    for tid, sr, _, expected in (c for c in p5_rows if len(c) == 4):
        red[(tid, sr.strip("`"))] = check_red_exception(tid, expected, errors)
    for sr, tests, _, verified in (c for c in p4_rows if len(c) == 4):
        if sr not in spec:
            errors.append("P4: %s is not in spec S2" % sr)
            continue
        ids = set(t_ids(tests))
        reviewed = bool(reviews & set(re.split(r"[, `]", verified)))
        if not ids and tests in ("", "—", "-", "none", "N/A"):
            if not reviewed or review_entry(spec[sr]) is None:
                errors.append("P4: %s has no T id, so spec S2 must say '%s' and 'Verified in' must "
                              "name a review step of P6" % (sr, REVIEW_FORM))
            continue
        if not red_first:
            continue
        if ids != set(t_ids(spec[sr])):
            errors.append("P4: %s test ids differ from spec S2: '%s' here, '%s' there (separate "
                          "them with a comma)" % (sr, tests, spec[sr]))
        for tid in sorted(ids):
            mapped.add((tid, sr))
            if (tid, sr) not in red:
                errors.append("P4: %s %s has no P5 row" % (sr, tid))
            elif red[(tid, sr)] == "cannot-fail-first" and not reviewed:
                errors.append("P5: %s is cannot-fail-first, so 'Verified in' of %s in P4 must name "
                              "a review step of P6" % (tid, sr))
    for tid, sr in red:
        if (tid, sr) not in mapped:
            errors.append("P5: %s for %s is not in the P4 row of that requirement" % (tid, sr))


def edit_path(line):
    """Path of an Edit paths line: its first word, without a list marker, backticks and './'."""
    line = re.sub(r"^[-*] ", "", line.strip()).strip().strip("`")
    token = (line.split() or [""])[0].strip("`")
    return token[2:] if token.startswith("./") else token


def validate_plan(path, base_dir, upstream_only):
    errors = []
    _, fm, body, has_fm = load(path)
    if not has_fm or not check_schema(fm, "front matter", errors):
        return errors or ["front matter: missing"]
    spath = resolve(path, fm.get("spec_path", "spec.md"), base_dir)
    sbody, ipath = spec_gate(spath, base_dir, errors)
    if sbody is not None and fm.get("spec_checksum") != body_hash(spath):
        errors.append("spec changed: spec_checksum does not match spec.md — re-check the plan, then run link")
    if ipath and os.path.isfile(ipath) and fm.get("intent_checksum") != body_hash(ipath):
        errors.append("intent changed: intent_checksum does not match intent.md")
    if upstream_only:
        return errors

    check_common_fm(fm, "plan_id", errors)
    strategy = fm.get("test_strategy")
    if strategy not in TEST_STRATEGIES:
        errors.append("front matter: test_strategy must be one of %s" % sorted(TEST_STRATEGIES))
    if not fm.get("executor_min_model"):
        errors.append("front matter: executor_min_model is empty")
    if "Build and test systems" not in sections(body)[1].get("P1", ""):
        errors.append("P1: missing '**Build and test systems:**' (plan-authoring Step 2a)")

    heads, b = sections(body)
    check_headings(heads, PLAN_HEADINGS, errors)
    bodies = {k: v for k, v in b.items() if k != "P10" or fm.get("stage") == "approved"}
    check_bodies(bodies, errors, {"P5"} if strategy != "red-first" else set(),
                 hedge_skip=("P9",))

    # P2
    p2 = b.get("P2", "")
    for label in P2_LABELS:
        if not re.search(r"\*\*%s:\*\*" % re.escape(label), p2):
            errors.append("P2: missing '**%s:**'" % label)
    m = re.search(r"\*\*Test strategy:\*\*\s*`?([a-z-]+)", p2)
    if m and m.group(1) != strategy:
        errors.append("P2: test strategy '%s' differs from front matter '%s'" % (m.group(1), strategy))
    em = re.search(r"^\s*\*\*Edit paths:\*\*[^\n]*\n\s*```[a-z]*\n(.*?)```", p2, re.S | re.M)
    edit_paths = [edit_path(ln) for ln in em.group(1).splitlines() if edit_path(ln)] if em else []
    if not edit_paths:
        errors.append("P2: Edit paths needs a code block with at least one path, directly below "
                      "the '**Edit paths:**' line")
    for p in edit_paths:
        if p.startswith("/") or ".." in p.split("/"):
            errors.append("P2: edit path must be relative to the checkout, without '..': %s" % p)

    # P6 steps
    steps = parse_steps(b.get("P6", ""), errors)
    ids = [s for s, _ in steps]
    p3 = b.get("P3", "")
    for idx, (sid, v) in enumerate(steps):
        t = v.get("Type", "").strip("` ")
        if t not in STEP_TYPES:
            errors.append("%s: Type '%s' not in %s" % (sid, t, sorted(STEP_TYPES)))
        for dep in re.findall(r"\bST-\d+\b", v.get("Depends on", "")):
            if dep not in ids[:idx]:
                errors.append("%s: depends on %s which is not an earlier step" % (sid, dep))
        owner = v.get("Owner", "").strip("` ")
        if owner and owner not in p3:
            errors.append("%s: owner '%s' not listed in P3" % (sid, owner))
        if t != "human-gate":
            for f in re.findall(r"`([^`]+)`\s*\((?:create|edit|delete)\)", v.get("Files", "")):
                f = f.strip().rstrip("/")
                if any(f == p.rstrip("/") or (p.endswith("/") and f.startswith(p))
                       for p in edit_paths):
                    continue
                folder = next((p for p in edit_paths if f.startswith(p + "/")), None)
                if folder:
                    errors.append("%s: file %s is not covered by edit path %s, which names a "
                                  "single file: write %s/ for the folder" % (sid, f, folder, folder))
                else:
                    errors.append("%s: file %s is outside P2 Edit paths" % (sid, f))
        if t in ("setup", "test", "red-gate"):
            files = v.get("Files", "")
            on_line = {i.split("(")[0].strip("` ") for i in files.partition("\n")[0].split(",")}
            for f in re.findall(r"`([^`]+)`\s*\((?:create|edit|delete)\)", files):
                if f.strip() not in on_line:
                    errors.append("%s: write file %s on the Files line itself, separated by commas; "
                                  "a continuation line is not read" % (sid, f))
        if not re.search(r"`[^`]+`", v.get("Verify", "")):
            errors.append("%s: Verify needs a command in backticks" % sid)
        for field in ("Do", "Expected", "Done when", "On failure"):
            for mm in CHOICE_RE.finditer(v.get(field, "")):
                errors.append("%s: %s has open-choice word '%s'" % (sid, field, mm.group(0)))
    types = [v.get("Type", "").strip("` ") for _, v in steps]

    # P5 + red-first ordering
    if strategy == "red-first":
        p5_t = [c[0] for c in table_rows(b.get("P5", "")) if c and re.fullmatch(r"T-\d+", c[0])]
        if not p5_t:
            errors.append("P5: red-first needs a table of T ids with expected failures")
        gates = [i for i, t in enumerate(types) if t == "red-gate"]
        if len(gates) != 1:
            errors.append("P6: red-first needs exactly one red-gate step (found %d)" % len(gates))
        else:
            g = gates[0]
            for i, t in enumerate(types):
                if t == "code" and i < g:
                    errors.append("%s: code step before the red-gate" % ids[i])
            before = " ".join(v.get("Implements", "") for (_, v), t in zip(steps[:g], types[:g])
                              if t == "test")
            for tid in p5_t:
                if not re.search(r"\b%s\b" % tid, before):
                    errors.append("P5: %s is not implemented by a test step before the red-gate" % tid)
    elif not NA_RE.match(b.get("P5", "")):
        errors.append("P5: must be 'N/A — test_strategy: %s' when not red-first" % strategy)

    # P4 traceability
    if sbody is not None:
        p4_rows = [c for c in table_rows(b.get("P4", "")) if c]
        listed = [c[0] for c in p4_rows]
        for sr in spec_ids(sbody):
            if listed.count(sr) != 1:
                errors.append("P4: %s listed %d times (must be exactly 1)" % (sr, listed.count(sr)))
        check_table_shape(b.get("P4", ""), "P4", 4, errors)
        p5_rows = []
        if strategy == "red-first":
            check_table_shape(b.get("P5", ""), "P5", 4, errors)
            p5_rows = [c for c in table_rows(b.get("P5", ""))
                       if c and re.fullmatch(r"T-\d+", c[0])]
        s2_rows = [c for c in table_rows(sections(sbody)[1].get("S2", ""))
                   if re.fullmatch(r"SR-\d+", c[0])]
        check_traceability(p4_rows, p5_rows, s2_rows, steps, strategy == "red-first", errors)
        for c in p4_rows:
            for st in re.findall(r"\bST-\d+\b", " ".join(c[1:])):
                if st not in ids:
                    errors.append("P4: %s references unknown %s" % (c[0], st))
    # P7 acceptance
    if ipath and os.path.isfile(ipath):
        _, _, ibody, _ = load(ipath)
        _, acs = intent_ids(ibody)
        for ac in acs:
            if not re.search(r"\b%s\b" % ac, b.get("P7", "")):
                errors.append("P7: intent %s missing from acceptance table" % ac)

    n_open = check_questions(b.get("P9", ""), "POQ", ["engineer", "spec", "intent-owner"],
                             errors, "P9")
    check_question_entries(body, {"P9": (b.get("P9", ""), "POQ")}, errors)
    if str(fm.get("open_questions")) != str(n_open):
        errors.append("front matter: open_questions=%s but P9 has %d OPEN"
                      % (fm.get("open_questions"), n_open))
    if n_open:
        errors.append("%d open question(s) remain" % n_open)
    if fm.get("stage") == "approved":
        p10 = b.get("P10", "")
        if not re.search(r"Approved by:\s*\S", p10) or not re.search(r"date:\s*\d{4}-\d{2}-\d{2}", p10):
            errors.append("P10: approver and date required")
        if not re.search(r"Upstream checksums verified:\s*yes", p10):
            errors.append("P10: 'Upstream checksums verified: yes' missing")
    return errors


# ─── commands ─────────────────────────────────────────────────────────────

def set_key(text, key, value):
    new, n = re.subn(r"^%s:.*$" % key, '%s: "%s"' % (key, value), text, count=1, flags=re.M)
    if n != 1:
        raise SystemExit("error: front matter key %s not found" % key)
    return new


def cmd_link(args):
    text, fm, _, _ = load(args.file)
    if fm.get("stage") != "draft":
        print("error: reopen an approved document before refreshing upstream links")
        return 1
    ipath = resolve(args.file, fm.get("intent_path", "intent.md"), args.base_dir)
    if not os.path.isfile(ipath):
        print("error: intent not found at %s" % ipath)
        return 1
    text = set_key(text, "intent_checksum", body_hash(ipath))
    if args.kind == "plan":
        spath = resolve(args.file, fm.get("spec_path", "spec.md"), args.base_dir)
        if not os.path.isfile(spath):
            print("error: spec not found at %s" % spath)
            return 1
        text = set_key(text, "spec_checksum", body_hash(spath))
    with open(args.file, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("linked")
    return 0


def report(errors, ok_msg):
    for e in errors:
        print(e)
    if not errors:
        print(ok_msg)
    return 1 if errors else 0


def finalize_intent(args):
    text = read(args.file)
    fm, _ = split_front_matter(text)
    stage = parse_front_matter(fm or "").get("stage")
    is_base = args.mode == "base"
    if stage != ("base" if is_base else "inflated"):
        raise ValueError("finalize requires a draft in the selected mode")
    if not is_base and not ENG_RE.search(text):
        raise ValueError("missing engineering block")
    if not is_base and not SEVERITY_RE.search(text):
        raise ValueError("missing severity assessment block (SEVERITY:BEGIN/SEVERITY:END)")
    check = part_a_checksum(text)
    if not check:
        raise ValueError("missing Part A delimiters")
    stored = parse_front_matter(fm or "").get("base_checksum")
    if ((args.mode == "inflate" or stored) and stored != check):
        raise ValueError("Part A checksum mismatch or missing frozen base")
    if is_base and stored:
        raise ValueError("Part A is already frozen")
    text = update_field(text, "base_checksum", '"%s"' % check)
    if not is_base:
        text = update_field(text, "stage", "approved")
        label = "Base checksum verified"
        text = update_approval(text, "B13. Engineering approval", label,
                               approval_lines(args.approver, args.date, label))
    data = encoded_candidate(args.file, text)
    with tempfile.TemporaryDirectory() as folder:
        scratch = Path(folder) / "intent.md"
        scratch.write_bytes(data)
        errors = validate_intent(scratch, "A" if is_base else "all")
        if errors:
            return report(errors, "")
    publish_candidate(args.output, data)
    found = parse_severity(text, [], complete=not is_base)
    if found and found["level"]:
        # The approval question quotes this line (SKILL.md Step 7).
        print(severity_line(found))
    return 0


def reopen_intent(args):
    text = read(args.file)
    fm, _ = split_front_matter(text)
    metadata = parse_front_matter(fm or "")
    stage = metadata.get("stage")
    if str(metadata.get("schema_version")) != str(SCHEMA_VERSION) or stage not in INTENT_STAGES:
        raise ValueError("unsupported intent document")
    if args.part == "A":
        text = update_field(text, "base_checksum", '""')
    elif stage != "approved" or not part_a_checksum(text) or (
        metadata.get("base_checksum") != part_a_checksum(text)
    ):
        raise ValueError("Part B reopen requires approved intent with an intact frozen base")
    if ENG_RE.search(text):
        text = update_approval(text, "B13. Engineering approval", "Base checksum verified")
    next_stage = "base" if args.part == "A" else "inflated"
    text = update_field(text, "stage", next_stage)
    replace_document(args.file, encoded_candidate(args.file, text))
    return 0


APPROVALS = {
    "spec": ("S17. Approval", "Intent checksum verified"),
    "plan": ("P10. Approval", "Upstream checksums verified"),
}


def cmd_finalize(args):
    if args.kind == "intent":
        if not args.mode or (args.mode != "base" and not (args.approver and args.date)):
            raise ValueError("intent finalize requires --mode and, for full or inflate, --approver and --date")
        return finalize_intent(args)
    if args.mode or not (args.approver and args.date):
        raise ValueError("spec and plan finalize require --approver and --date")
    text, fm, _, _ = load(args.file)
    if fm.get("stage") != "draft":
        raise ValueError("finalize requires a draft; reopen an approved document first")
    heading, label = APPROVALS[args.kind]
    text = update_field(text, "stage", "approved")
    text = update_approval(text, heading, label, approval_lines(args.approver, args.date, label))
    data = encoded_candidate(args.file, text)
    base_dir = args.base_dir or os.path.dirname(os.path.abspath(args.file))
    validate = validate_spec if args.kind == "spec" else validate_plan
    with tempfile.TemporaryDirectory() as folder:
        scratch = Path(folder) / (args.kind + ".md")
        scratch.write_bytes(data)
        errors = validate(scratch, base_dir, False)
    if errors:
        return report(errors, "")
    publish_candidate(args.output, data)
    return 0


def cmd_reopen(args):
    if args.kind == "intent":
        if not args.part:
            raise ValueError("intent reopen requires --part A or B")
        return reopen_intent(args)
    if args.part:
        raise ValueError("--part is only available for intent")
    text, fm, _, has_fm = load(args.file)
    if not has_fm or not check_schema(fm, args.kind, []) or not fm.get(args.kind + "_id"):
        raise ValueError("file does not match the selected document kind or schema")
    if fm.get("stage") != "approved":
        raise ValueError("reopen requires an approved document")
    heading, label = APPROVALS[args.kind]
    text = update_field(text, "stage", "draft")
    text = update_approval(text, heading, label)
    replace_document(args.file, encoded_candidate(args.file, text))
    return 0


def count_open_items(kind, path):
    """Open questions of a document, counted as validate counts them."""
    text, fm, body, _ = load(path)
    if kind == "intent":
        r_ids, ac_ids, open_a = validate_intent_a(text, fm, [])
        open_b = validate_intent_b(text, fm, r_ids, ac_ids, []) if ENG_RE.search(text) else 0
        return open_a + open_b
    _, b = sections(body)
    if kind == "spec":
        return check_questions(b.get("S16", ""), "SOQ", ["engineer", "intent-owner", "other-team"],
                               [], "S16")
    return check_questions(b.get("P9", ""), "POQ", ["engineer", "spec", "intent-owner"], [], "P9")


def cmd_recount(args):
    count = count_open_items(args.kind, args.file)
    text = update_field(read(args.file), "open_questions", str(count))
    replace_document(args.file, encoded_candidate(args.file, text))
    print("open_questions: %d" % count)
    return 0


def cmd_restore(args):
    path = Path(args.file)
    pattern = re.compile(r"^%s-(.+)\.md$" % args.kind)
    stamped = sorted(
        (m.group(1), p)
        for p in (path.parent / "superseded").glob("*.md")
        for m in [pattern.match(p.name)] if m
    )
    if not stamped:
        print("no superseded %s document" % args.kind, file=sys.stderr)
        return 2
    if path.exists() and path.stat().st_size > 0:
        print("%s document exists; reopen or remove it first" % args.kind, file=sys.stderr)
        return 2
    path.write_bytes(stamped[-1][1].read_bytes())
    heading, label = APPROVALS[args.kind]
    text = update_field(read(path), "stage", "draft")
    text = update_approval(text, heading, label)
    path.write_bytes(encoded_candidate(path, text))
    linked = cmd_link(argparse.Namespace(kind=args.kind, file=args.file, base_dir=None))
    if linked:
        return linked
    print("restored")
    return 0


def cmd_publish(args):
    data = Path(args.file).read_bytes()
    if hashlib.sha256(data).hexdigest() != args.preview_digest:
        raise ValueError("review preview changed after it was presented")
    destination = Path(args.output)
    if Path(args.file).resolve() == destination.resolve():
        raise ValueError("review preview and publication destination must be separate files")
    with tempfile.TemporaryDirectory() as folder:
        scratch = Path(folder) / (args.kind + ".md")
        scratch.write_bytes(data)
        _, metadata, _, _ = load(scratch)
        stage = metadata.get("stage")
        if args.kind == "intent" and stage == "base":
            if not metadata.get("base_checksum") or metadata["base_checksum"] != part_a_checksum(read(scratch)):
                raise ValueError("base intent needs a verified checksum")
            errors = validate_intent(scratch, "A")
        elif stage != "approved":
            raise ValueError("publication requires a finalized approval preview")
        elif args.kind == "intent":
            errors = validate_intent(scratch, "all")
        else:
            validate = validate_spec if args.kind == "spec" else validate_plan
            errors = validate(scratch, str(destination.parent.resolve()), False)
        if errors:
            return report(errors, "")
    publish_reviewed(destination, data, args.preview_digest, args.expected_destination)
    return report([], "published %s" % destination)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hash")
    h.add_argument("file")
    d = sub.add_parser("digest")
    d.add_argument("file")
    publish = sub.add_parser("publish")
    publish.add_argument("--kind", choices=["intent", "spec", "plan"], required=True)
    publish.add_argument("file")
    publish.add_argument("--output", required=True)
    publish.add_argument("--preview-digest", required=True)
    publish.add_argument("--expected-destination", required=True)
    sv = sub.add_parser("severity")
    sv.add_argument("file")
    sv.add_argument("--compare", help="earlier assessment to report the drift against")
    sv.add_argument("--what-if", dest="what_if",
                    help="comma list such as F1=1,F6=0: print the level these scores would give")
    f = sub.add_parser("freeze")
    g = f.add_mutually_exclusive_group(required=True)
    for m in ("write", "verify", "print"):
        g.add_argument("--" + m, dest="mode", action="store_const", const=m)
    f.add_argument("file")
    for name in ("gate", "link", "validate"):
        s = sub.add_parser(name)
        kinds = ["intent", "spec", "plan"] if name == "validate" else ["spec", "plan"]
        s.add_argument("--kind", choices=kinds, required=True)
        s.add_argument("file")
        if name != "gate":
            s.add_argument("--base-dir")
        if name == "validate":
            s.add_argument("--upstream-only", action="store_true")
            s.add_argument("--part", choices=["A", "B", "all"],
                           help="intent only: which part to validate")
    for name in ("finalize", "reopen"):
        command = sub.add_parser(name)
        command.add_argument("--kind", choices=["intent", "spec", "plan"], required=True)
        command.add_argument("file")
        if name == "finalize":
            command.add_argument("--output", required=True)
            command.add_argument("--approver")
            command.add_argument("--date")
            command.add_argument("--mode", choices=["base", "full", "inflate"])
            command.add_argument("--base-dir")
        else:
            command.add_argument("--part", choices=["A", "B"])
    for name in ("recount", "restore"):
        command = sub.add_parser(name)
        command.add_argument("--kind", required=True,
                             choices=["intent", "spec", "plan"] if name == "recount"
                             else ["spec", "plan"])
        command.add_argument("file")
    a = p.parse_args()
    if a.cmd in ("finalize", "reopen", "digest", "publish", "recount", "restore"):
        try:
            if a.cmd == "digest":
                print(document_digest(a.file))
                return 0
            return {"finalize": cmd_finalize, "reopen": cmd_reopen, "publish": cmd_publish,
                    "recount": cmd_recount, "restore": cmd_restore}[a.cmd](a)
        except (ValueError, OSError) as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 1
    if a.cmd == "hash":
        print(body_hash(a.file))
        return 0
    if a.cmd == "severity":
        return cmd_severity(a)
    if a.cmd == "gate":
        errors = []
        if a.kind == "spec":
            intent_gate(a.file, errors)
        else:
            spec_gate(a.file, None, errors)
        return report(errors, "gate open: %s may be drafted" % a.kind)
    if a.cmd == "link":
        return cmd_link(a)
    if a.cmd == "freeze":
        return cmd_freeze(a)
    if a.kind == "intent":
        if not a.part:
            print("error: --part A|B|all is required for --kind intent")
            return 1
        return report(validate_intent(a.file, a.part), "valid (intent, part %s)" % a.part)
    fn = validate_spec if a.kind == "spec" else validate_plan
    return report(fn(a.file, a.base_dir, a.upstream_only), "valid (%s)" % a.kind)


if __name__ == "__main__":
    sys.exit(main())
