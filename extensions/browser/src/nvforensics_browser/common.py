"""Bounded input/output and evidence manifests."""
import hashlib
import json
from pathlib import Path

class BrowserError(ValueError):
    pass

def fail(code, detail):
    raise BrowserError(f"BROWSER_{code}: {detail}")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def positive(options):
    if any(type(v) is not int or v <= 0 for v in options.values()):
        fail("BUDGET", "limits must be positive integers")

def load(path, maximum=64 << 20):
    with Path(path).open("rb") as f:
        raw = f.read(maximum + 1)
    if len(raw) > maximum:
        fail("BUDGET", "JSON byte limit")
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        fail("INPUT", str(exc))
    return value, dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=sha(raw))

def save(path, value):
    with Path(path).open("x") as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")

def seal(output):
    root = Path(output)
    rows = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        rows.append(dict(file=str(p.relative_to(root)), bytes=p.stat().st_size, sha256=h.hexdigest()))
    save(root / "evidence-manifest.json", dict(schema="nvforensics-browser/evidence/1", files=rows,
         meaning="Derived-output integrity only; not acquisition-time custody."))
