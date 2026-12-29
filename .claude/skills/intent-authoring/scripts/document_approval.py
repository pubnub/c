"""Shared approval edits for self-contained authoring skill packages."""
import datetime
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile


def approval_lines(name, date, verification):
    if not name.strip() or any(char in name for char in "\r\n<>"):
        raise ValueError("supply the approver name on one line")
    if datetime.date.fromisoformat(date).isoformat() != date:
        raise ValueError("supply an approval date as YYYY-MM-DD")
    return "- Approved by: %s — date: %s\n- %s: yes\n" % (name.strip(), date, verification)


def update_field(text, name, value):
    front, sep, body = text[4:].partition("\n---\n")
    if not text.startswith("---\n") or not sep:
        raise ValueError("missing front matter")
    pattern = r"^" + re.escape(name) + r":[^\n]*$"
    front, count = re.subn(pattern, lambda _: name + ": " + value, front, flags=re.M)
    if count != 1:
        raise ValueError("expected exactly one %s front matter field" % name)
    return "---\n" + front + sep + body


def update_approval(text, heading, verification, lines=""):
    pattern = r"(^## " + re.escape(heading) + r"[^\S\n]*\n)(.*?)(?=^## |^<!-- ENGINEERING:END -->|\Z)"
    matches = list(re.finditer(pattern, text, re.M | re.S))
    if len(matches) != 1:
        raise ValueError("expected exactly one %s section" % heading)
    match = matches[0]
    body = re.sub(r"<!--(?:(?!-->).)*Approved by:(?:(?!-->).)*-->", "", match[2], flags=re.S)
    fields = r"^[ \t]*-[ \t]*(?:Approved by|" + re.escape(verification) + r"):[^\n]*\n?"
    body = re.sub(fields, "", body, flags=re.M).strip("\n")
    replacement = match[1] + "\n" + lines + (body + "\n" if body else "") + "\n"
    return text[:match.start()] + replacement + text[match.end():]


def encoded_candidate(source, text):
    original = Path(source).read_bytes()
    if b"\r" in original.replace(b"\r\n", b"") or (
        b"\r\n" in original and b"\n" in original.replace(b"\r\n", b"")
    ):
        raise ValueError("mixed or unsupported line endings")
    if b"\r\n" in original:
        text = text.replace("\n", "\r\n")
    return text.encode("utf-8")


def publish_candidate(path, data):
    with open(path, "xb") as candidate:
        candidate.write(data)


def document_digest(path):
    path = Path(path)
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return "missing"
    if not stat.S_ISREG(mode):
        raise ValueError("expected a regular document at %s" % path)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def copy_mode(handle, scratch, path):
    """Give the scratch file the permission bits of path; by name where os.fchmod is absent."""
    mode = stat.S_IMODE(path.stat().st_mode)
    if hasattr(os, "fchmod"):
        os.fchmod(handle.fileno(), mode)
    else:
        os.chmod(scratch, mode)


def publish_reviewed(path, data, reviewed_digest, expected_destination):
    current = document_digest(path)
    if current == reviewed_digest:
        return
    if current != expected_destination:
        raise ValueError("publication destination changed after review: %s" % path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        scratch = Path(handle.name)
        try:
            if current != "missing":
                copy_mode(handle, scratch, path)
            handle.write(data)
            handle.close()
            if current == "missing":
                # Linking is exclusive, so a newly created destination is never overwritten.
                os.link(scratch, path)
            else:
                # Recheck after staging the replacement, immediately before the atomic rename.
                if document_digest(path) != expected_destination:
                    raise ValueError("publication destination changed after review: %s" % path)
                os.replace(scratch, path)
        finally:
            scratch.unlink(missing_ok=True)


def replace_document(path, data):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError("reopen requires a regular document")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        scratch = Path(handle.name)
        try:
            copy_mode(handle, scratch, path)
            handle.write(data)
            handle.close()
            os.replace(scratch, path)
        finally:
            scratch.unlink(missing_ok=True)
