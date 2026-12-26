"""linux.nvidia.info — what a capture is: the kernel and boot it came from, the NVIDIA modules loaded, whether the
nvidia ISF describes the driver build in the image, the GPU(s) as the image records them and the options a map would
be built with, and (given VRAM) what the acquisition holds.

See docs/plugins/info.md for example invocations and input requirements.

Source=image rows are read from RAM through Volatility's own objects, nothing scanned for: uname (init_uts_ns), the
boot time (Volatility's task.get_boottime, from tk_core), the boot id (sysctl_bootid, what
/proc/sys/kernel/random/boot_id prints), the modules list, and for each nvidia* module its version, srcversion,
taints, memory regions, section bases (module.sect_attrs) and its own symbol table (module.kallsyms, what
/proc/kallsyms prints for the module). Source=input rows come from the config or the command line.

GPU identity (nvforensics.rm.gpuid): the gpu rows give each attribute and every route the image gives it
by (RM's GPU manager from g_pSys, the Linux glue's nv_linux_devices, OBJGPU's own fields, the FB size records, the
page-table formats RM built); the options rows give what a map would use for --tag/--chip/--fb-size/--bus/--devfn and
where each came from, or why it would be refused. Info reports profile problems as rows.
Conflicting kernel paging evidence stops the shared image check before GPU analysis.
GPU registries use the same verified GPU selection as mapping plugins; selection failures appear as acquisition
REFUSED rows, without opening an unrelated GPU's VRAM.

Checks (Check column):
    driver.version   the nvidia module's version string vs --tag (the ISF and the generated tables in use)
    gpu.*            ok: every route the image gives agrees (two or more); "1 route": one place gives it;
                     MISMATCH: the routes disagree; UNKNOWN: no route readable
    options.*        image / override (agrees) / OVERRIDE (the image has no value) / TRUSTED (differs, trusted) /
                     REFUSED (and why)
    driver.base      g_clientListBehindGpusLock in the module's symbol table vs --base (the acquisition's kallsyms)
    isf.layout       every symbol the ISF and the module share sits at the ISF's section offset from one of the
                     module's section bases (nvforensics.identity.isf_agreement); the RM globals one by one.
                     offset disagreement means the ISF symbol offsets do not match the linked module (a prelinked object
                     or another build): its type layouts may still be
                     right (the contract and the RM walk check those), but no address may be taken from its symbols.

Global addresses always come from the image (--base from kallsyms, or the module's own symbol table).
A locally built ISF may have matching types even when its symbol offsets differ from the captured module.
"""
from __future__ import annotations

import collections
import logging
from pathlib import Path
from typing import List
from urllib.parse import unquote, urlparse

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements

from nvforensics import anomalies, identity, layout, profile
from nvforensics.acq import READABLE, STATUSES
from nvforensics.isf import Isf
from nvforensics.rm import gpuid

from . import adapters
from .base import IdentityError, acquisition, gpu_identity, image_checked, image_checks, image_status, rm_requirements, \
    open_vram, settle_options, vram_label, \
    vram_requirements

vollog = logging.getLogger(__name__)
ANCHORS = ("g_clientListBehindGpusLock", "g_userInfoList", "g_osInfoList")


def _local_path(isf: str) -> Path | None:
    if "://" not in isf:
        return Path(isf)
    u = urlparse(isf)
    return Path(unquote(u.path)) if u.scheme == "file" else None


def _mib(n: int) -> str:
    return f"{n:#x} ({n / 2**20:,.1f} MiB)"


def _hx(v) -> str:
    return "None" if v is None else f"{v:#x}"


def _show(key: str, v) -> str | None:
    """A rendered identity value as one cell: sizes in hex and MiB, PCI ids as vendor:device, dicts as k=v."""
    if v is None:
        return None
    if key == "fb_size" and isinstance(v, int):
        return _mib(v)
    if key == "devfn" and isinstance(v, int):
        return f"{v:#x} ({v >> 3:02x}.{v & 7})"
    if key == "pci_ids" and isinstance(v, dict):
        return (f"{(v.get('vendor') or '?')[2:]}:{(v.get('device') or '?')[2:]} subsystem "
                f"{(v.get('subsystem_vendor') or '?')[2:]}:{(v.get('subsystem') or '?')[2:]}")
    return str(v)


class Info(interfaces.plugins.PluginInterface):
    """Kernel and boot identity, NVIDIA modules, ISF check, acquisition summary."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        from volatility3.framework.symbols.linux.utilities import tainting
        return rm_requirements() + vram_requirements() + [
            requirements.VersionRequirement(name="tainting", component=tainting.Tainting, version=(1, 0, 0))]

    # ------------------------------------------------------------------ sections of the report
    def _kernel(self, kernel):
        k = adapters.kernel_identity(self.context, kernel)
        for f in ("release", "version", "machine", "nodename"):
            yield "kernel", f, k.get(f), "image", ""
        bt = k.get("boot_time")
        yield "kernel", "boot_time", bt.isoformat() if bt else None, "image", ""
        ca = k.get("captured_at")
        yield "kernel", "captured_at", ca.isoformat() if ca else None, "image", ""
        yield "kernel", "monotonic_s", None if k.get("monotonic_s") is None else str(k["monotonic_s"]), "image", ""
        boot_status = "" if k.get("boot_id") else (
            "never generated" if k.get("boot_id_status") == "zero" else "unavailable")
        yield "kernel", "boot_id", k.get("boot_id"), "image", boot_status
        yield "kernel", "isf", Path(urlparse(k["isf"]).path).name if k.get("isf") else None, "input", ""
        yield "kernel", "kaslr_shift", f"{k['kaslr']:#x}", "input", ""
        found = image_checks(self.context, self.config)           # RAM_IMAGE_TRUNCATED, KERNEL_ISF_MISMATCH
        for an in found:
            yield "kernel", "image.anomaly", anomalies.text(an), "image", "ANOMALY"
        if not found:
            text, compared = image_checked(self.context, self.config)
            yield "kernel", "image.checks", text, "image", image_status(self.context, self.config)

    def _modules(self, kernel_name: str):
        nvidia = None
        for mod in adapters.kernel_modules(self.context, kernel_name):
            name = mod.get_name() or ""
            if not name.startswith("nvidia"):
                continue
            r = adapters.module_record(self.context, kernel_name, mod)
            if name == "nvidia":
                nvidia = (mod, r)
            yield "module", f"{name}.version", r["version"], "image", ""
            yield "module", f"{name}.srcversion", r["srcversion"], "image", ""
            t = r["taints"]
            yield "module", f"{name}.taints", None if t is None else (
                f"{t:#x}" + (f" ({r['taint_letters'].strip()})" if r.get("taint_letters") else "")), "image", ""
            for typ, (b, n) in r["mem"].items():
                yield "module", f"{name}.{typ}", f"{b:#x} +{n:#x}", "image", ""
            yield "module", f"{name}.sections", str(len(r["sections"])), "image", ""
        if nvidia is None:
            yield "module", "nvidia", "not in the modules list", "image", "ABSENT"
        self._nvidia = nvidia

    def _driver(self, kernel):
        ident = gpu_identity(self.context, self.config)
        tag = self.config.get("tag") or ident["tag_used"]
        if tag is None:
            yield "driver", "tag", None, "image", "UNKNOWN"
            return
        yield "driver", "tag", tag, "input" if self.config.get("tag") else "image", ""
        # Report the module version even when the analyst has not generated a profile yet.
        isf_spec = None
        if ident.get("profile_refused"):
            yield "driver", "profile", ident["profile_refused"], "input", "REFUSED"
        elif not ident.get("unsupported"):
            isf_spec = self.config.get("nvidia_isf") or str(adapters.bundled_isf(tag))
            yield "driver", "isf", Path(urlparse(isf_spec).path).name, "input", ""
            t = profile.tables_record(tag)
            yield "driver", "profile", t["profile"] or "none (the package's tables)", \
                "input" if t["profile"] else "package", ""
        if self._nvidia is None:
            return
        mod, rec = self._nvidia
        syms = adapters.module_symbols(mod)
        yield "driver", "symbols", f"{len(syms)} unique names in the module's symbol table", "image", ""
        nvrm = None
        if "NVRM_ID" in syms:
            nvrm = adapters.read_cstr_nul(self.context, kernel.layer_name, syms["NVRM_ID"])
        yield "driver", "NVRM_ID", nvrm, "image", ""
        b = identity.driver_build(nvrm)
        yield "driver", "build", None if b is None else ", ".join(
            x for x in (f"{b['flavor']} kernel module", b["arch"], b["build"] and f"{b['build']} build") if x), \
            "image", "UNKNOWN" if b is None else "ok" if b["flavor"] == "open" else "NOT SUPPORTED"
        ver = rec["version"] or identity.driver_version(nvrm)
        if rec["version"] and nvrm and identity.driver_version(nvrm) != rec["version"]:
            yield "driver", "version", f"module {rec['version']}, NVRM_ID {identity.driver_version(nvrm)}", "image", \
                "MISMATCH"
        yield "driver", "version", ver, "image", "UNKNOWN" if ver is None else self._check(
            ver == tag, f"the image runs {ver}; --tag (ISF and generated tables) is {tag}")
        anchor = syms.get(ANCHORS[0])
        yield "driver", ANCHORS[0], f"{anchor:#x}" if anchor is not None else None, "image", \
            "" if anchor is not None else "ABSENT"
        base = self.config.get("base")
        if base is None:
            yield "driver", "base", None, "input", "not given"
        else:
            base = adapters.canon(int(base))
            yield "driver", "base", f"{base:#x}", "input", self._check(
                anchor is None or anchor == base, f"--base {base:#x}, the module's symbol table has {anchor:#x}"
                if anchor is not None else "")
        if ident.get("unsupported"):
            yield "driver", "isf.tag_layout", "not assessed (closed kernel module: not supported)", "isf", ""
        if isf_spec is None:
            return
        yield from self._tag_layout(tag)
        path = _local_path(isf_spec)
        if path is None:
            yield "driver", "isf.layout", "not checked (ISF is not a local file)", "isf", ""
            return
        if not path.is_file():
            yield "driver", "isf.layout", (
                f"not checked for tag {tag} because {path.name} is missing. Generate a profile for "
                f"{tag} and supply its directory with --nvidia-profile"), "isf", "TAG_UNSUPPORTED"
            return
        isf = Isf.load(path)
        hashes = isf.module_hashes()                       # dwarf2json: the sha256 of the .ko it read
        if len(set(hashes.values())) == 1:
            yield "driver", "isf.module_sha256", next(iter(hashes.values())), "isf", ""
        else:
            for name, h in sorted(hashes.items()):
                yield "driver", f"isf.{name}.sha256", h, "isf", ""
        ag = identity.isf_agreement({n: int(s["address"]) for n, s in isf.symbols.items()}, syms, rec["sections"],
                                    ANCHORS, regions=rec["mem"] or None)
        same = bool(ag["matched"]) and not ag["disagree"]
        yield "driver", "isf.layout", f"{ag['agree']}/{ag['matched']} shared symbols at the ISF's section offsets", \
            "image+isf", ("not checked (no shared symbols)" if not ag["matched"] else
                          "ok" if same else f"symbol offsets differ ({ag['disagree']}); prelinked object or other build")
        yield "driver", "isf.layout.meaning", ("Compares symbol offsets, not type layouts. Prelinked objects "
            "can differ after module linking; offset disagreement alone does not establish wrong type layouts. "
            "Runtime addresses come from the captured module, not these ISF offsets."), "image+isf", ""
        b = ag["bounds"]
        yield "driver", "isf.layout.bounds", (
            f"{b['past_end']} past the end of their section's memory region, {b['no_region']} in a section no "
            f"region holds ({', '.join(sorted(rec['mem']))})" if b["checked"] else
            "not checked (no module memory regions read)"), "image+isf", (
            "" if not b["checked"] else "ok" if not b["past_end"] else f"{b['past_end']} past their section")
        top = list(ag["per_section"].items())[:8]
        yield "driver", "isf.layout.sections", ", ".join(f"{s} {n}" for s, n in top) or None, "image+isf", ""
        for a, v in ag["anchors"].items():
            if v["agree"] is None:
                yield "driver", f"isf.{a}", "not in both", "image+isf", "ABSENT"
            elif v["agree"]:
                yield "driver", f"isf.{a}", f"{v['runtime']:#x} = {v['section']} + {v['isf']:#x}", "image+isf", "ok"
            else:
                yield "driver", f"isf.{a}", f"{v['runtime']:#x}; ISF offset {v['isf']:#x} fits no section base", \
                    "image+isf", "symbol offset differs"

    def _tag_layout(self, tag: str):
        """Check the ISF against the available reference layout and report reader compatibility."""
        from nvforensics.vol.symbols import nvidia_layout
        try:
            a = nvidia_layout(tag, self.config.get("nvidia_isf"))
        except Exception as e:                          # no tables or ISF for the tag: said, not raised (info reports)
            yield "driver", "isf.tag_layout", f"not assessed: {e}", "isf+tables", "UNKNOWN"
            return
        d = a["differs"]
        if d is None:
            yield "driver", "isf.tag_layout", f"not compared (no reference layout for tag {tag})", "isf", ""
        else:
            n = sum(len(v) for v in d.values())
            reference = "profile layout.json" if profile.active(tag) else f"tag {tag} reference layout"
            yield "driver", "isf.tag_layout", (f"the tag's ({reference})" if not n else
                                               f"not the tag's: {n} items differ (" + ", ".join(
                                                   f"{s} {len(v)}" for s, v in d.items()) + ")"), \
                "isf+tables", self._check(not n, f"the ISF's layout is not tag {tag}'s in {n} contract items")
        for reader in layout.READERS:
            why = layout.refusal(a["breaks"], tag, reader) or layout.mismatch(d, tag, reader)
            yield "driver", f"isf.reads.{reader}", "ok" if not why else f"refused ({why.split(':', 1)[0]})", \
                "isf+tables", "ok" if not why else "REFUSED"

    # ------------------------------------------------------------------ the GPU(s) and the options
    @staticmethod
    def _attr_check(a: dict | None) -> str:
        if not a or a.get("value") is None:
            return "UNKNOWN"
        if not a.get("agree"):
            return "MISMATCH"
        return "ok" if (a.get("checked") or 0) >= 2 else "1 route"

    def _gpus(self):
        ident = gpu_identity(self.context, self.config)
        if ident.get("error"):
            yield "gpu", "read", ident["error"], "image", "UNKNOWN"
        disc = ident.get("discovery") or {}
        mgr, lin = disc.get("gpu_mgr") or {}, disc.get("nv_linux_devices") or {}
        gpus = ident.get("gpus") or []
        yield "gpu", "count", str(len(gpus)), "image", ""
        if mgr.get("pGpuMgr"):
            yield "gpu", "gpu_manager", (f"g_pSys -> OBJSYS {_hx(mgr.get('objsys'))} -> OBJGPUMGR "
                                         f"{_hx(mgr.get('pGpuMgr'))}: {mgr.get('numGpuHandles')} handle(s), "
                                         f"{len(mgr.get('probed') or [])} probed, attach count "
                                         f"{mgr.get('gpuAttachCount')}" + (f"; {mgr['handles_cut']}"
                                                                           if mgr.get("handles_cut") else "")), \
                "image", ""
        else:
            yield "gpu", "gpu_manager", mgr.get("note"), "image", "ABSENT"
        if lin.get("nv_linux_devices") is not None and "note" not in lin:
            extra = "".join(f"; {lin[k]}" for k in ("cut", "loop") if lin.get(k))
            yield "gpu", "nv_linux_devices", f"{len(lin.get('entries') or [])} entries{extra}", "image", ""
        else:
            yield "gpu", "nv_linux_devices", lin.get("note"), "image", "ABSENT"
        for i, gp in enumerate(gpus):
            pfx = "" if len(gpus) == 1 else f"[{i}]."
            sm = gpuid.summary(gp)
            yield "gpu", f"{pfx}objgpu", f"{sm['objgpu']} (found by {', '.join(sm['found_by'])})", "image", ""
            for key in ("chip", "pci", "pci_ids", "product", "fb_size", "gpu_id", "iovaspace_id"):
                a = sm.get(key)
                if not isinstance(a, dict) or "error" in a:
                    yield "gpu", f"{pfx}{key}", (a or {}).get("error"), "image", "UNKNOWN"
                    continue
                check = self._attr_check(gp.get(key))
                if key == "product":
                    check = "" if check == "MISMATCH" and a.get("value") else check   # informational: names vary
                yield "gpu", f"{pfx}{key}", _show(key, a.get("value")), "image", check
                for route, v in a["sources"].items():
                    yield "gpu", f"{pfx}{key} <- {route}", _show(key, v), "image", ""
                if key == "chip" and a.get("pmc_boot_42"):
                    b = a["pmc_boot_42"]
                    yield "gpu", f"{pfx}chip.pmc_boot_42", ", ".join(f"{k} {v}" for k, v in b.items()), "image", ""
                if key == "fb_size":
                    for k, v in (a.get("informational") or {}).items():
                        shown = _show("fb_size", v) if isinstance(v, int) and v > 0xFFFF else (
                            None if v is None else str(v))
                        yield "gpu", f"{pfx}fb_size ({k})", shown, "image", ""
                if key == "pci":
                    fn = f"{a.get('function_assumed')} (assumed: no structure records it)"
                    yield "gpu", f"{pfx}pci.function", fn, "image", ""
            g = gp.get("gmmu") or {}
            shown = ", ".join(f"{k} {'=' if v['match'] else '!='} {g['chip']}"
                              for k, v in (g.get("by_big_page") or {}).items()) or None
            yield "gpu", f"{pfx}gmmu", shown, "image", {True: "ok", False: "MISMATCH", None: "UNKNOWN"}[g.get("agree")]

    def _options(self):
        try:
            st = settle_options(self.context, self.config)
        except IdentityError as e:
            yield "options", "status", "refused: a map would not be built", "image+input", "REFUSED"
            for reason in e.reasons:
                yield "options", "refused", reason, "image+input", "REFUSED"
            return
        for k, rec in st["provenance"].items():
            src = rec.get("source")
            check = {"image": "ok" if rec.get("override") is None else "ok (override agrees)",
                     "override": "OVERRIDE", "override (trusted)": "TRUSTED",
                     gpuid.IMAGE_AT_OVERRIDE_TAG: "TRUSTED (read at --tag's layout)"}.get(src, src)
            where = "input" if src and src.startswith("override") else "image"
            yield "options", k, _show(k, rec.get("value")), where, check
        for a in st["anomalies"]:
            yield "options", "anomaly", anomalies.text(a), "image+input", "ANOMALY"
        for n in st["notes"]:
            yield "options", "note", n, "image", ""
        self._fb_size = st["options"]["fb_size"]
        src = st["provenance"]["fb_size"].get("source") or ""
        self._fb_source = "input" if src.startswith("override") else "image"

    def _acquisition(self):
        if not (self.config.get("gpu_data") or self.config.get("vram_manifest") or self.config.get("vram")):
            yield "acquisition", "vram", "not given", "input", ""
            return
        try:
            if self.config.get("gpu_data") or self.config.get("vram_manifest"):
                acq = open_vram(self.context, self.config)
            else:
                acq = acquisition(self.config, self._fb_size)
        except (IdentityError, ValueError, OSError) as e:
            yield "acquisition", "source", vram_label(self.config), "input", ""
            yield "acquisition", "refused", str(e), "image+input", "REFUSED"
            return
        yield "acquisition", "source", vram_label(self.config), "input", ""
        yield "acquisition", "fb_size", f"{acq.fb_size:#x}" if acq.fb_size else None, self._fb_source, \
            "" if acq.fb_size else "not settled"
        for k, v in sorted(acq.source.items()):
            if isinstance(v, (str, int, float, bool)) and k not in ("format",):
                yield "acquisition", f"source.{k}", f"{v:#x}" if isinstance(v, int) and not isinstance(v, bool) \
                    else str(v), "acquisition", ""
        tot = acq.totals()
        for st in STATUSES:
            if st == "copied-unverified" and not tot.get(st):
                continue                        # shown only when present (the row set is unchanged otherwise)
            yield "acquisition", st, _mib(tot.get(st, 0)), "acquisition", ""
        by_file = collections.OrderedDict()
        for e in acq.extents:
            if e.file:
                lo, hi, n = by_file.get(e.file, (e.fb_start, e.fb_end, 0))
                by_file[e.file] = (min(lo, e.fb_start), max(hi, e.fb_end), n + (e.length if e.status in
                                                                                 READABLE else 0))
        for f, (lo, hi, n) in by_file.items():
            yield "acquisition", f"file {Path(f).name}", f"FB [{lo:#x}, {hi:#x}), copied {_mib(n)}", \
                "acquisition", ""
        for a in acq.anomalies:
            yield "acquisition", "anomaly", anomalies.text(a), "acquisition", "WARN"

    # ------------------------------------------------------------------
    @staticmethod
    def _check(ok: bool, why: str = "") -> str:
        if not ok and why:
            vollog.warning(why)
        return "ok" if ok else "MISMATCH"

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        self._nvidia = None
        self._fb_size, self._fb_source = None, ""
        for part in (self._kernel(kernel), self._modules(self.config["kernel"]), self._driver(kernel), self._gpus(),
                     self._options(), self._acquisition()):
            for sec, item, value, source, check in part:
                yield 0, (sec, item, renderers.NotAvailableValue() if value is None else str(value), source, check)

    def run(self):
        return renderers.TreeGrid([("Section", str), ("Item", str), ("Value", str), ("Source", str),
                                   ("Check", str)], self._generator())
