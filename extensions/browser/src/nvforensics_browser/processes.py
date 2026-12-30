"""Captured executable, role and family observations; no live /proc access."""
from pathlib import Path
import re
from volatility3.framework import exceptions
from volatility3.framework.objects import utility
from volatility3.framework.symbols.linux import LinuxUtilities
from nvforensics_desktop.evidence import Host, Reader, elf_identity
from .common import fail, sha
from .identities import identify

BROWSER_NAMES = {"chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable"}
FIREFOX_NAMES = {"firefox", "firefox-bin"}


def classify(executable, argv, identity, process_title=None, qualified_engine=None):
    name = Path(executable or "").name
    types = [a.split("=", 1)[1] for a in argv[1:] if a.startswith("--type=")]
    if process_title is not None:
        types = re.findall(r"(?:^|\s)--type=([^\s]+)", process_title)
    if len(types) > 1:
        return dict(engine="unknown", role="ambiguous", status="conflicting_role_arguments")
    role = {"gpu-process": "gpu", "renderer": "renderer", "utility": "utility", "zygote": "zygote"}.get(types[0], "other_child") if types else "browser"
    if not identity:
        return dict(engine="unknown", role="unknown", status="executable_identity_unreadable")
    if name in BROWSER_NAMES:
        return dict(engine="chromium" if qualified_engine=="chromium" else "unknown", role=role,
                    candidate_engine="chromium", status="qualified_executable_and_observed_role" if qualified_engine=="chromium" else "unqualified_browser_executable")
    if name in FIREFOX_NAMES:
        return dict(engine="firefox", role="content" if "-contentproc" in argv else "browser", status="control_only")
    return dict(engine="unknown", role=role if types else "unknown",
                status="chromium_role_candidate" if types else "unrecognized_executable")


def families(rows):
    by = {r["pid"]: r for r in rows}
    for row in rows:
        row["family_root_pid"] = None
        if row.get("engine") not in ("chromium", "firefox"):
            continue
        at = row; seen = set()
        while at["pid"] not in seen:
            seen.add(at["pid"])
            if at.get("role") == "browser":
                row["family_root_pid"] = at["pid"]
                break
            parent = by.get(at.get("ppid"))
            if not parent or parent.get("engine") != row["engine"]:
                break
            if (parent.get("executable_identity") or {}).get("gnu_build_id") != row["executable_identity"]["gnu_build_id"]:
                break
            at = parent
        row["family_status"] = "captured_parent_chain" if row["family_root_pid"] else "unresolved_parent_chain"
    return rows


def observe(doc, ram, kernel_isf, output, *, max_processes=4096, max_host_bytes=32 << 20):
    host = Host(doc, ram, kernel_isf, allow_la57=True)
    reader = None
    try:
        tasks = host.tasks()
        if len(tasks) > max_processes:
            fail("BUDGET", "captured task limit")
        # Candidates include all registered clients and known browser comm values.
        # Descendants are expanded using the captured parent graph, not PID adjacency.
        metadata = {}
        for pid, t in tasks.items():
            try:
                metadata[pid] = dict(pid=pid, ppid=int(t.real_parent.pid),
                    name=utility.array_to_string(t.comm), task=hex(t.vol.offset))
            except exceptions.InvalidAddressException:
                metadata[pid] = dict(pid=pid, ppid=None, name="", task=hex(t.vol.offset))
        chosen = {c["pid"] for c in doc["clients"]}
        chosen.update(pid for pid, m in metadata.items() if m["name"] in BROWSER_NAMES | FIREFOX_NAMES)
        while True:
            before = len(chosen)
            chosen.update(pid for pid, m in metadata.items() if m["ppid"] in chosen)
            if len(chosen) == before: break
        # Add ancestors without then expanding unrelated siblings/descendants.
        while True:
            before = len(chosen)
            chosen.update(metadata[pid]["ppid"] for pid in list(chosen) if pid in metadata)
            if len(chosen) == before: break
        processes = {}; rows = []
        reader = Reader(processes, output, max_bytes=max_host_bytes)
        for pid in sorted(p for p in chosen if p is not None):
            if pid not in tasks:
                rows.append(dict(pid=pid, engine="unknown", role="unknown", status="task_absent"))
                continue
            t = tasks[pid]; row = dict(metadata[pid], modules=[]); rows.append(row)
            try:
                p = host.process(t); processes[pid] = p; row["process"] = p.info
                for label, obj, n in [("task pid", t.pid, 4), ("task parent", t.real_parent, 8),
                                      ("task mm", t.mm, 8), ("mm executable", t.mm.exe_file, 8),
                                      ("arguments start", t.mm.arg_start, 8), ("arguments end", t.mm.arg_end, 8)]:
                    reader.kernel(host, obj.vol.offset, n, label)
                row["executable"] = LinuxUtilities.path_for_file(host.ctx, t, t.mm.exe_file)
                lo, hi = int(t.mm.arg_start), int(t.mm.arg_end)
                if not 0 < lo < hi <= lo + (64 << 10):
                    fail("PROCESS_ARGUMENTS", "invalid or over-cap argument extent")
                raw = bytearray(); at = lo
                while at < hi:
                    n = min(hi - at, 4096 - at % 4096)
                    raw.extend(reader.read(pid, at, n, "captured argv")); at += n
                # Chromium rewrites argv into a process title, sometimes extending
                # past the original arg_end. Preserve that representation; do not
                # claim space-splitting reconstructs the original argument vector.
                title = None
                if b"\0" not in raw or (raw.count(0) == 1 and b" --type=" in raw):
                    at = lo + len(raw)
                    while b"\0" not in raw and len(raw) < (64 << 10):
                        n = min(64, (64 << 10)-len(raw), 4096-at%4096)
                        raw.extend(reader.read(pid,at,n,"rewritten process title")); at += n
                    if b"\0" not in raw: fail("PROCESS_ARGUMENTS", "unterminated bounded process title")
                    title = bytes(raw).split(b"\0",1)[0].decode("utf8", "backslashreplace")
                    row["argv"] = []
                    row["process_title"] = title
                    row["argument_representation"] = "rewritten_title; role flags observed, original argv boundaries unavailable"
                else:
                    complete = raw[-1:] == b"\0"
                    parts = bytes(raw).split(b"\0")
                    row["argv"] = [a.decode("utf8", "backslashreplace") for a in parts[:-1]]
                    row["argument_representation"] = "nul_separated_captured_arguments" if complete else "partial_argument_vector"
                    if not complete: row["trailing_argument_hex"] = parts[-1].hex()
                row["argv_sha256"] = sha(raw)
                selected = [v for v in p.vmas if v["file"] and v["pgoff"] == 0 and "r" in v["permissions"]
                            and (v["path"] == row["executable"] or any(x in (v["path"] or "") for x in ("libEGL", "libGLES", "libGLX", "libnvidia-glcore", "libvulkan", "libvk_swiftshader")))]
                for v in selected:
                    module = dict(path=v["path"], base=hex(v["start"])); row["modules"].append(module)
                    try:
                        module["identity"] = elf_identity(lambda a, n: reader.read(pid, a, n, "captured ELF"), v["start"])
                        module["status"] = "fingerprinted" if module["identity"] else "unrecognized_elf"
                    except (ValueError, exceptions.InvalidAddressException) as exc:
                        if "BUDGET" in str(exc): raise
                        module.update(status="unreadable", reason=str(exc))
                executable = [m for m in row["modules"] if m["path"] == row["executable"] and m.get("identity")]
                row["executable_identity"] = executable[0]["identity"] if len(executable) == 1 else None
                row["runtime_identity"] = identify(reader,pid,row["executable_identity"])
                row.update(classify(row["executable"], row["argv"], row["executable_identity"], row.get("process_title"), row["runtime_identity"].get("engine")))
                if row.get("argument_representation") == "partial_argument_vector":
                    row["role"] = "unknown"
                    row["status"] = "executable_observed_arguments_incomplete"
            except (ValueError, exceptions.InvalidAddressException) as exc:
                if "BUDGET" in str(exc): raise
                row.update(engine="unknown", role="unknown", status="unreadable_process", reason=str(exc))
        host.check_unchanged()
        return dict(processes=families(rows), ram_binding=host.binding, records=reader.records,
                    host_bytes=reader.used, identity_limit="ELF build identity and observed executable/argv, not full executable authenticity; arguments can be modified.")
    finally:
        if reader: reader.close()
        host.close()
