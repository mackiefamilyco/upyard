"""Repository hygiene checks. Never include matched text in diagnostics."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

scripts = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument("--history", action="store_true")
parser.add_argument("target", nargs="?", type=Path, default=scripts.parent)
args = parser.parse_args()
root = args.target.resolve()
if not root.is_dir():
    parser.error("target directory does not exist")


def literals(path):
    return [line.lower() for line in map(bytes.strip, Path(path).read_bytes().splitlines())
            if line and not line.startswith(b"#")]


public = literals(scripts / "forbidden-strings.txt")
extra = os.environ.get("FORBIDDEN_STRINGS_EXTRA")
private = literals(extra) if extra else []
brand = rb"(?:logo|bear|icon|favicon|mark|brand)"
filename = re.compile(rb"kuma[^/]*" + brand + rb"|" + brand +
                      rb"[^/]*kuma|bear[^/]*\.(png|svg|ico|jpg|jpeg|webp)$")
product = re.compile(rb"(?:upyard|steadyharden)[-_ ]+kuma|kuma[-_ ]+upyard")
# Name of an internal sibling product that Upyard material must never mention,
# even separated by punctuation or whitespace. Assembled from fragments so the
# literal never lands in the repository, and checked only when requested (see
# the scan loop) so --history stays usable on pre-existing commits.
internal = re.compile(rb"harde" + rb"n" + rb"[-_.\s]?" + rb"watch")
email = re.compile(rb"[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})")
allowed = {b"users.noreply.github.com", b"mackiefamilyco.com", b"steadyharden.com"}


def forbidden(path, data, check_internal=True):
    name = os.fsencode(path).lower()
    body = data.lower()
    if any(value in name or value in body for value in private):
        return True
    if filename.search(name):
        return True
    if check_internal and (internal.search(name) or internal.search(body)):
        return True
    if path in ("scripts/forbidden-strings.txt", "scripts/forbidden-strings.sh",
                "scripts/forbidden-strings.py"):
        return False  # Older generic patterns match their own definitions.
    if any(value in body for value in public) or product.search(body):
        return True
    if b"kuma" in body and re.search(rb"^assets/brand/|favicon|icon|logo|mark|\.svg$", name):
        return True
    if b"@" in body:
        stripped = re.sub(rb"""[a-z][a-z0-9+.-]*://[^\s"'<>]+""", b"", body)
        return any(domain not in allowed for domain in email.findall(stripped))
    return False


def git(*command):
    return subprocess.check_output(["git", *command], cwd=root)


def history():
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        parser.error("history scan requires a complete clone")
    seen = set()
    for commit in git("rev-list", "--all", "HEAD").decode().splitlines():
        for entry in git("ls-tree", "-rz", commit).split(b"\0"):
            if not entry:
                continue
            header, name = entry.split(b"\t", 1)
            _, kind, oid = header.split()
            if kind == b"blob" and (name, oid) not in seen:
                seen.add((name, oid))
                yield commit, os.fsdecode(name), git("cat-file", "blob", oid.decode())


def head_tree():
    # Scan every blob in HEAD on its own, independent of the (name, oid)
    # deduplication in history(), so the internal-name check cannot be skipped
    # because another commit happened to claim the same blob first.
    for entry in git("ls-tree", "-rz", "-r", "HEAD").split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        _, kind, oid = header.split()
        if kind == b"blob":
            yield "HEAD", os.fsdecode(name), git("cat-file", "blob", oid.decode())


def working_tree():
    def onerror(error):
        raise error

    for folder, dirs, files in os.walk(root, onerror=onerror):
        dirs[:] = [d for d in dirs if d not in (".git", "dist", "__pycache__")
                   and not (Path(folder) / d / ".git").exists()]
        for file in files:
            path = Path(folder) / file
            if file != ".git" and not path.is_symlink() and path.is_file():
                yield "working tree", str(path.relative_to(root)), path.read_bytes()


def scans():
    if args.history:
        yield from history()
        yield from head_tree()
    else:
        yield from working_tree()


failed = False
# Existing patterns scan every reachable commit; the internal-name pattern is
# enforced on the current tree and on HEAD only, since pre-existing older
# commits legitimately contain that name and history must not be rewritten.
head = git("rev-parse", "HEAD").decode().strip() if args.history else None
for revision, path, data in scans():
    if forbidden(path, data,
                 check_internal=not args.history or revision == "HEAD" or revision == head):
        if any(value in os.fsencode(path).lower() for value in private):
            path = "[redacted]"
        print(f"FAIL: {revision} {path!r}", file=sys.stderr)
        failed = True
if failed:
    sys.exit(1)
print("forbidden-strings check passed.")
