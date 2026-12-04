#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Inspect publishable files, including new files. Ignore generated binaries,
# local caches, and Git internals. Fragments keep the check self-applicable.
python3 - <<'PY'
import re
import subprocess
from pathlib import Path

fragments = ["/Us" + "ers/", "bre" + "tt", "stu" + "dio", "co" + "dex", "clau" + "de code", "g" + "pt", "j" + "5"]
pattern = re.compile("|".join(re.escape(s) for s in fragments), re.I)
names = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]).decode().split("\0")
violations = []
for name in set(names) - {""}:
    path = Path(name)
    if not path.is_file():
        continue
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if pattern.search(line):
            violations.append(f"{name}:{number}: prohibited public content")
if violations:
    raise SystemExit("\n".join(sorted(violations)))
print("Public content check passed.")
PY
