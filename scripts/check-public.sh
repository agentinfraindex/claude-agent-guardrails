#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Fail if a committed text file contains an absolute local path.
# Ignore generated binaries, local caches, and Git internals.
python3 - <<'PY'
import re
import subprocess
from pathlib import Path

# Pieces are joined so that this file does not match its own check.
pattern = re.compile("(/Us" + "ers/|/ho" + "me/[a-z_][a-z0-9_-]*/|[A-Za-z]:\\\\Us" + "ers\\\\)")
names = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]).decode().split("\0")
violations = []
for name in set(names) - {""}:
    path = Path(name)
    if not path.is_file():
        continue
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if pattern.search(line):
            violations.append(f"{name}:{number}: absolute local path")
if violations:
    raise SystemExit("\n".join(sorted(violations)))
print("Public content check passed.")
PY
