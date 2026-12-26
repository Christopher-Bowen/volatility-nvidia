#!/usr/bin/env python3
"""Build a local analysis profile for an NVIDIA open kernel module release.

Use check to verify build prerequisites and tags to list available releases.
Build uses the selected release's source to produce a debug object, extract
its type information, generate tables and assess the resulting profile.
Use a dedicated output directory outside the repository. The source checkout
under OUT/src/VERSION is replaced on each build and removed unless --keep-src
is specified.

Pack combines existing files from one build. Compare checks a profile against
separate ISF, RM and GMMU files. Build metadata can differ across builds of
the same version. See docs/INSTALL.md for prerequisites and examples.
"""
from __future__ import annotations

import argparse
import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from nvforensics import identity, profile  # noqa: E402

URL = "https://github.com/NVIDIA/open-gpu-kernel-modules.git"
REPAIR = REPO / "tools" / "isf_build" / "repair_isf.py"
GEN_RM = REPO / "tools" / "rm_tables" / "gen_rm_tables.py"
GEN_GMMU = REPO / "tools" / "gmmu_fmt" / "gen_gmmu_fmt.py"
OBJ = Path("src/nvidia/_out/Linux_x86_64/nv-kernel.o")
NVID = Path("src/nvidia/_out/Linux_x86_64/g_nvid_string.c")
TOOLS = ("gcc", "make", "git", "gzip", "readelf")
CONTRACT = REPO / "contract" / "nvidia_core.yaml"
RELEASE_VERSION = re.compile(r"[0-9]{3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?")


class BuildFailed(Exception):
    """The version could not be built; the message says at which step and why."""


def _first_line(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
        return (r.stdout or r.stderr).splitlines()[0].strip() if (r.stdout or r.stderr) else "?"
    except OSError:
        return "?"


def _run(cmd: list[str], log: Path, **kw) -> int:
    with open(log, "a") as f:
        f.write(f"$ {' '.join(cmd)}\n")
        f.flush()
        return subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, **kw).returncode


# ---------------------------------------------------------------------------------------------- steps
def build_route(src: Path) -> tuple[str, dict]:
    """(how -g reaches the compiler, the environment additions for make): EXTRA_CFLAGS=-g where the tree's utils.mk
    takes it (525 on), else the tree's own `CFLAGS ?=` default plus -g in the environment (515, 520)."""
    mk = (src / "utils.mk").read_text()
    if "EXTRA_CFLAGS" in mk:
        return "EXTRA_CFLAGS=-g", {}
    m = re.search(r"^CFLAGS\s+\?=\s*(.*)$", mk, re.M)
    if not m:
        raise BuildFailed("utils.mk has neither EXTRA_CFLAGS nor a CFLAGS ?= default")
    return f"CFLAGS='{m.group(1).strip()} -g' in the environment (this utils.mk has no EXTRA_CFLAGS)", \
        {"CFLAGS": f"{m.group(1).strip()} -g"}


def nvrm_id(src: Path) -> str:
    """The NVRM_ID string the build wrote (g_nvid_string.c), as a module built from this tree reports it."""
    p = src / NVID
    if not p.is_file():
        raise BuildFailed(f"the build wrote no {NVID}")
    m = re.search(r'NVRM_ID\[\]\s*=\s*"([^"]*)"', p.read_text())
    if not m:
        raise BuildFailed(f"{NVID} holds no NVRM_ID string")
    return m.group(1)


def has_debug_info(obj: Path) -> bool:
    r = subprocess.run(["readelf", "-S", "--wide", str(obj)], capture_output=True, text=True)
    return ".debug_info" in r.stdout


def gzip_n(path: Path) -> Path:
    """`gzip -9 -n`, omitting the name and timestamp."""
    if subprocess.run(["gzip", "-9", "-n", "-f", str(path)]).returncode != 0:
        raise BuildFailed(f"gzip failed on {path}")
    return path.with_name(path.name + ".gz")


def to_isf(obj: Path, d2j: Path, work: Path, log: Path) -> tuple[Path, list[str], str | None]:
    """(nvidia.json.gz, the repaired paths, sha256 of dwarf2json's own output when repaired)."""
    raw = work / "nvidia.json"
    with open(raw, "w") as out, open(log, "a") as err:
        if subprocess.run([str(d2j), "linux", "--elf", str(obj)], stdout=out, stderr=err).returncode != 0:
            raise BuildFailed(f"dwarf2json failed (see {log})")
    if raw.stat().st_size == 0:
        raise BuildFailed("dwarf2json wrote nothing")
    fixed = work / "nvidia.repaired.json"
    r = subprocess.run([sys.executable, str(REPAIR), str(raw), str(fixed)], capture_output=True, text=True)
    if r.returncode != 0:
        raise BuildFailed(f"repair_isf.py failed: {r.stderr.strip()[:300]}")
    repaired = [ln for ln in r.stdout.splitlines() if ln]
    raw_sha = None
    if repaired:
        raw_sha = profile.sha256(raw)
        fixed.replace(raw)
    else:
        fixed.unlink()
    return gzip_n(raw), repaired, raw_sha


def generate_tables(src: Path, work: Path, log: Path) -> tuple[Path, Path]:
    rm, gm = work / "rm_tables.json", work / "gmmu_formats.json"
    for gen, out in ((GEN_RM, rm), (GEN_GMMU, gm)):
        if _run([sys.executable, str(gen), str(src), "-o", str(out)], log) != 0 or not out.is_file():
            raise BuildFailed(f"{gen.relative_to(REPO)} failed (see {log})")
    return rm, gm


def assemble(out: Path, key: dict, isf_gz: Path, rm: Path, gm: Path, provenance: list[str], meta: dict) -> Path:
    """Assess the ISF with its own tables (layout.json) and write the profile."""
    import json
    tag = key["version"]
    rm_tag = json.loads(rm.read_text()).get("tag")
    gm_tag = json.loads(gm.read_text()).get("tag")
    if rm_tag != tag or gm_tag != tag:
        raise BuildFailed(f"the tables are tag {rm_tag} / {gm_tag}, the key says {tag}")
    with tempfile.TemporaryDirectory() as td:
        lay = Path(td) / "layout.json"
        a = profile.assess(isf_gz, rm, tag)
        lay.write_text(json.dumps(a, indent=1, sort_keys=True) + "\n")
        prov = Path(td) / "provenance.txt"
        prov.write_text("\n".join(provenance) + "\n")
        meta = {**meta, "assessment": {"breaks": a["breaks"], "counts": a["counts"]}}
        return profile.write(out, key, {"isf": isf_gz, "rm_tables": rm, "gmmu_formats": gm, "layout": lay,
                                        "provenance": prov}, meta)


def source_checkout(out: Path, version: str) -> Path:
    """Return a source child of the anchored OUT; refuse path syntax and symlink redirection before cleanup."""
    if RELEASE_VERSION.fullmatch(version) is None:
        raise BuildFailed(f"invalid release version {version!r}: expected NNN.N or NNN.N.N (1-3 digits per suffix)")
    root = out / "src"                                      # build resolves OUT once, never re-anchor during cleanup
    src = root / version
    if root.resolve() != root or src.resolve() != src:
        raise BuildFailed(f"source checkout must be an immediate, non-symlink child of {root}: {src}")
    return src


def build(version: str, out: Path, d2j: Path, jobs: int, keep_src: bool = False) -> Path:
    out = Path(out).resolve()
    src = source_checkout(out, version)                         # validate before writing logs or removing stale sources
    logs = out / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log = logs / f"build-{version}.log"
    log.write_text("")
    shutil.rmtree(source_checkout(out, version), ignore_errors=True)
    try:
        if _run(["git", "clone", "-q", "--depth", "1", "--branch", version, URL, str(src)], log) != 0:
            raise BuildFailed(f"clone failed (see {log})")
        commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True,
                                text=True).stdout.strip()
        m = re.search(r"^NVIDIA_VERSION\s*=\s*(\S+)", (src / "version.mk").read_text(), re.M)
        if not m or m.group(1) != version:
            raise BuildFailed(f"version.mk says {m.group(1) if m else '?'}, the tag is {version}")
        how, env = build_route(src)
        start = datetime.datetime.now(datetime.timezone.utc)
        cmd = ["make", "-C", str(src / "src" / "nvidia"), f"-j{jobs}"] + (["EXTRA_CFLAGS=-g"] if not env else [])
        if _run(cmd, log, env={**os.environ, **env}) != 0:
            raise BuildFailed(f"make failed (see {log})")
        secs = int((datetime.datetime.now(datetime.timezone.utc) - start).total_seconds())
        obj = src / OBJ
        if not obj.is_file() or obj.stat().st_size == 0:
            raise BuildFailed("make succeeded but wrote no nv-kernel.o")
        if not has_debug_info(obj):
            raise BuildFailed(f"nv-kernel.o has no .debug_info: -g did not reach the compiler ({how})")
        build_ = identity.driver_build(nvrm_id(src))
        if build_ is None or build_["version"] != version:
            raise BuildFailed(f"the build's NVRM_ID names {build_}, not version {version}")
        with tempfile.TemporaryDirectory(dir=out) as td:
            work = Path(td)
            isf_gz, repaired, raw_sha = to_isf(obj, d2j, work, log)
            rm, gm = generate_tables(src, work, log)
            prov = [f"tag {version}", f"commit {commit}",
                    f"built {start.strftime('%Y-%m-%dT%H:%M:%SZ')} in {secs}s, -j{jobs}",
                    f"gcc {_first_line(['gcc', '-dumpfullversion'])} ({_first_line(['gcc', '--version'])})",
                    f"make {_first_line(['make', '--version'])}",
                    f"dwarf2json {_first_line([str(d2j), '--version'])} sha256 {profile.sha256(d2j)}",
                    f"flags: production + -g via {how} (no DEBUG=1); src/nvidia only, no kernel headers",
                    f"nvrm_id {nvrm_id(src)}",
                    f"tool tools/profile/build_profile.py sha256 {profile.sha256(Path(__file__))}"]
            if repaired:
                prov += [f"repair: {len(repaired)} null subtypes (C11 _Atomic) set to void by repair_isf.py sha256 "
                         f"{profile.sha256(REPAIR)}: {' '.join(repaired)}",
                         f"sha256 dwarf2json output before repair {raw_sha}"]
            prov += [f"sha256 nv-kernel.o {profile.sha256(obj)}", f"sha256 nvidia.json.gz {profile.sha256(isf_gz)}"]
            meta = {"commit": commit, "built": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "nvrm_id": nvrm_id(src),
                    "how": "build", "repaired": repaired}
            root = assemble(out, build_, isf_gz, rm, gm, prov, meta)
        return root
    finally:
        if not keep_src:
            shutil.rmtree(source_checkout(out, version), ignore_errors=True)


# ---------------------------------------------------------------------------------------------- commands
def cmd_check(a) -> int:
    ok = True
    for t in TOOLS:
        if shutil.which(t):
            print(f"{t:<12}{_first_line([t, '--version'])}")
        else:
            print(f"{t}: MISSING")
            ok = False
    d2j = Path(a.dwarf2json)
    if d2j.is_file() and os.access(d2j, os.X_OK):
        print(f"dwarf2json  {d2j}  version {_first_line([str(d2j), '--version'])}  sha256 "
              f"{profile.sha256(d2j)[:16]}")
    else:
        print(f"dwarf2json: {d2j} is not executable")
        ok = False
    import importlib.util
    if importlib.util.find_spec("yaml") is not None:                 # the contract the profile is assessed with
        print(f"python      {sys.version.split()[0]} ({sys.executable}), yaml ok")
    else:
        print(f"python {sys.executable}: no yaml (the contract cannot be read)")
        ok = False
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    print(f"out         {out.resolve()}: {shutil.disk_usage(out).free // 2**30} GiB free")
    r = subprocess.run(["git", "ls-remote", "--exit-code", "--tags", URL, "570.133.07"], capture_output=True)
    print("github      reachable" if r.returncode == 0 else f"github: {URL} not reachable")
    ok = ok and r.returncode == 0
    print("CHECK OK" if ok else "CHECK FAILED")
    return 0 if ok else 1


def release_tags(lines: list[str]) -> list[str]:
    """The release tags of `git ls-remote --tags` output, oldest first (peeled ^{} entries dropped)."""
    tags = {ln.split("refs/tags/", 1)[1] for ln in lines if "refs/tags/" in ln and not ln.endswith("^{}")}
    tags = [t for t in tags if RELEASE_VERSION.fullmatch(t)]
    return sorted(tags, key=lambda t: tuple(int(x) for x in t.split(".")))


def cmd_tags(a) -> int:
    r = subprocess.run(["git", "ls-remote", "--tags", URL], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"{URL} not reachable", file=sys.stderr)
        return 1
    print("\n".join(release_tags(r.stdout.splitlines())))
    return 0


def cmd_build(a) -> int:
    try:
        root = build(a.version, Path(a.out), Path(a.dwarf2json), a.jobs, a.keep_src)
    except (BuildFailed, profile.ProfileError) as e:
        print(f"{a.version}: not built — {e}")
        return 1
    return _report(root)


def nvrm_id_of_object(obj: Path) -> str:
    """Read the NUL-terminated build identity, preserving its optional NVRM_ID prefix."""
    data = obj.read_bytes()
    i = data.find(b"NVIDIA UNIX ")
    if i < 0:
        raise BuildFailed(f"{obj}: no NVRM_ID string ('NVIDIA UNIX ...') in the object")
    # NVIDIA's utils.mk includes this prefix in the NVRM_ID array. Its
    # length must agree with the full array count recorded in the ISF.
    prefix = b"nvidia id: "
    if i >= len(prefix) and data[i - len(prefix):i] == prefix:
        i -= len(prefix)
    return data[i:data.index(b"\0", i)].decode("ascii", "replace")


def pack_key(nvrm: str, isf_gz: Path) -> dict:
    """The key `pack` records: parsed from the build's own NVRM_ID string (it used to be whatever the
    operator typed as --key, with only the version cross-checked), and tied to the ISF: the ISF's NVRM_ID symbol is a
    char array whose count is the string's length + 1, so a string of another length is not this build's."""
    b = identity.driver_build(nvrm)
    if b is None or b["flavor"] != "open":
        raise BuildFailed(f"the NVRM_ID given names no open kernel module build: {nvrm!r}")
    from nvforensics.isf import Isf
    sym = Isf.load(isf_gz).symbols.get("NVRM_ID")
    count = ((sym or {}).get("type") or {}).get("count")
    if count is None:
        raise BuildFailed(f"{isf_gz}: the ISF has no NVRM_ID array symbol to tie the key to")
    if int(count) != len(nvrm) + 1:
        raise BuildFailed(f"the NVRM_ID given is {len(nvrm)} characters; the ISF's build wrote {int(count) - 1} "
                          f"(NVRM_ID[{count}]): not this build's string")
    return b


def cmd_pack(a) -> int:
    try:
        if a.nvrm_id:
            nvrm = a.nvrm_id.strip()
        elif a.nvid_string:
            src = Path(a.nvid_string).read_text()
            m = re.search(r'NVRM_ID\[\]\s*=\s*"([^"]*)"', src)
            if not m:
                raise BuildFailed(f"{a.nvid_string} holds no NVRM_ID string")
            nvrm = m.group(1)
        else:
            nvrm = nvrm_id_of_object(Path(a.object))
        key = pack_key(nvrm, Path(a.isf))
    except (BuildFailed, profile.ProfileError, OSError) as e:
        print(f"not packed — {e}")
        return 1
    version = key["version"]
    prov = Path(a.provenance).read_text().splitlines() + [
        f"nvrm_id {nvrm}",
        f"packed {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
        f"tools/profile/build_profile.py pack from {a.isf}, {a.rm_tables}, {a.gmmu_formats}"]
    import json
    commit = json.loads(Path(a.rm_tables).read_text()).get("commit")
    try:
        root = assemble(Path(a.out), key, Path(a.isf), Path(a.rm_tables), Path(a.gmmu_formats), prov,
                        {"commit": commit, "how": "pack", "nvrm_id": nvrm})
    except (BuildFailed, profile.ProfileError) as e:
        print(f"{version}: not packed — {e}")
        return 1
    return _report(root)


def _report(root: Path) -> int:
    p = profile.Profile.load(root)
    from nvforensics import layout
    breaks = p.doc["assessment"]["breaks"]
    print(f"profile {p.root}")
    print(f"key     {p.key}")
    for reader in layout.READERS:
        why = layout.refusal(breaks, p.tag, reader)
        print(f"reads   {reader:<9} {'ok' if not why else why}")
    for kind, f in sorted(p.doc["files"].items()):
        print(f"sha256  {f['sha256'][:16]}  {f['name']}")
    return 0


def compare(prof: profile.Profile, isf: Path, rm: Path, gm: Path) -> dict[str, bool]:
    """{part: equal} between a profile and other files: the ISF's user_types, base_types, enums, symbols and metadata,
    and the two tables byte for byte."""
    import gzip
    import json

    def load(p: Path) -> dict:
        b = Path(p).read_bytes()
        return json.loads(gzip.decompress(b) if str(p).endswith(".gz") else b)
    a, b = load(prof.path("isf")), load(isf)
    out = {part: a.get(part) == b.get(part) for part in ("user_types", "base_types", "enums", "symbols", "metadata")}
    out["isf bytes"] = profile.sha256(prof.path("isf")) == profile.sha256(isf)
    out["rm_tables"] = prof.path("rm_tables").read_bytes() == Path(rm).read_bytes()
    out["gmmu_formats"] = prof.path("gmmu_formats").read_bytes() == Path(gm).read_bytes()
    return out


def cmd_compare(a) -> int:
    res = compare(profile.Profile.load(a.profile), Path(a.isf), Path(a.rm_tables), Path(a.gmmu_formats))
    for part, same in res.items():
        print(f"{part:<14}{'same' if same else 'DIFFERS'}")
    return 0 if all(v for k, v in res.items() if k not in ("metadata", "isf bytes")) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--out", required=True)
    c.add_argument("--dwarf2json", required=True)
    sub.add_parser("tags")
    b = sub.add_parser("build")
    b.add_argument("version")
    b.add_argument("--out", required=True)
    b.add_argument("--dwarf2json", required=True)
    b.add_argument("--jobs", type=int, required=True)
    b.add_argument("--keep-src", action="store_true", help="keep the source tree under OUT/src")
    p = sub.add_parser("pack", description="a profile from files already built; its key is the build's own NVRM_ID "
                       "string (give it one way), never typed")
    for k in ("--isf", "--rm-tables", "--gmmu-formats", "--provenance", "--out"):
        p.add_argument(k, required=True)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--nvrm-id", help="the NVRM_ID string the build wrote (`strings nv-kernel.o | grep 'NVIDIA UNIX'`)")
    src.add_argument("--nvid-string", help=f"the built tree's {NVID}")
    src.add_argument("--object", help="the built nv-kernel.o (the string is read from it)")
    c = sub.add_parser("compare")
    c.add_argument("profile")
    for k in ("--isf", "--rm-tables", "--gmmu-formats"):
        c.add_argument(k, required=True)
    a = ap.parse_args(argv)
    return {"check": cmd_check, "tags": cmd_tags, "build": cmd_build, "pack": cmd_pack, "compare": cmd_compare}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
