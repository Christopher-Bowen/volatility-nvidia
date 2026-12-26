"""What the linux.nvidia plugins share: their requirements, the GPU's identity from the image, the RM walker over
Volatility, the VRAM acquisition, and the analysis every view of a capture starts from (nvforensics.gpumap.analyse).
No plugin lives here.

For a single GPU, supply a VRAM manifest with --vram-manifest or image files with
--vram FILE@FB_BASE. For multiple GPUs, use --gpu-data to select the matching inputs.
Only ranges recorded as readable can supply data.

GPU identity: the driver tag, chip, FB size and PCI address come from the image (gpu_identity: the
nvidia module's NVRM_ID and version, then RM's own GPU lists from g_pSys and nv_linux_devices, read through Volatility
by nvforensics.vol.gpu and decided by nvforensics.rm.gpuid).
--tag, --chip, --fb-size, --bus and --devfn are overrides: equal to the image, noted; different, refused unless
--trust-override (then an anomaly in the map's producer block); where the image gives no value, required. There are no
built-in defaults.
"""
from __future__ import annotations

import logging
import weakref
from pathlib import Path
from typing import Callable, List, Optional
from urllib.parse import unquote, urlparse

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements

from nvforensics import anomalies, gpumap, layout, lists, profile
from nvforensics import identity as host_identity
from nvforensics.acq import Acquisition
from nvforensics.acq_gpu import select_acquisition, vram_mode
from nvforensics.addr import canon
from nvforensics.vol.intel import virtual_bits
from nvforensics.channels.hardware import Hardware
from nvforensics.gmmu.instance_layout import for_chip as instance_layout
from nvforensics.gmmu.spaces import page_size_conflict
from nvforensics.iommu.pageruns import PageRuns
from nvforensics.iommu.vtd import check_pci
from nvforensics.rm import gpuid
from nvforensics.rm.tables import RmTables
from nvforensics.vol import gpu as vol_gpu
from nvforensics.vol import channels as vol_channels
from nvforensics.vol import intel as _intel_layers  # register LA57 for saved-config construction
from nvforensics.vol.reader import Reader as VolReader, LayoutError
from nvforensics.vol.rmwalk import RmWalker
from nvforensics.vol.symbols import bundled_isf, nvidia_layout, nvidia_table

from . import adapters

vollog = logging.getLogger(__name__)
IdentityError = gpuid.IdentityError


def host_requirements() -> List[interfaces.configuration.RequirementInterface]:
    """The kernel module and the Volatility components the adapters call (versioned, so an API change fails here)."""
    from volatility3.framework.symbols.linux.utilities import modules as linux_modules
    from volatility3.plugins.linux import pslist
    return [
        requirements.ModuleRequirement(name="kernel", description="Linux kernel",
                                       architectures=["Intel32", "Intel64"]),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
        requirements.VersionRequirement(name="linux_modules", component=linux_modules.Modules, version=(3, 0, 0)),
    ]


def profile_requirements() -> List[interfaces.configuration.RequirementInterface]:
    """A single generated profile or roots containing per-build profile directories."""
    return [
        requirements.StringRequirement(name="nvidia_profile", description="directory containing the generated "
                                       "profile for the captured driver build (see tools/profile/README.md)",
                                       optional=True, default=None),
        requirements.ListRequirement(name="profile_dirs", element_type=str, description="directories holding "
                                     "profiles: the one whose key is the image's driver build reads the image",
                                     optional=True, default=None),
    ]


def rm_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return host_requirements() + [
        # optional for the CLI so a saved config (vol -c vol.json) can supply it; checked in make_walker
        requirements.IntRequirement(name="base", description="runtime address of g_clientListBehindGpusLock",
                                    optional=True, default=None),
        # Defaults are applied in code, not declared: Volatility's CLI copies every requirement default over a
        # `-c` config value, so a declared default would silently replace what the config says.
        requirements.StringRequirement(name="tag", description="driver tag override (normally read from the image)",
                                       optional=True, default=None),
        requirements.StringRequirement(name="nvidia_isf", description="standalone ISF, which requires matching "
                                       "tables for RM analysis. Use --nvidia-profile for a complete profile",
                                       optional=True, default=None),
        *profile_requirements(),
        requirements.BooleanRequirement(name="no_verify_parent", description="also descend into a child whose "
                                        "pParent does not point back at the node it was reached from",
                                        optional=True, default=None),
        requirements.BooleanRequirement(name="trust_override", description="use --tag/--chip/--fb-size "
                                        "and --base where they differ from the image; use an ISF whose build "
                                        "compatibility is unverified or differs (and an image whose own records "
                                        "disagree), and --nvidia-profile by its version alone when the image's "
                                        "NVRM_ID names no build; each is recorded as an anomaly", optional=True,
                                        default=None),
        requirements.IntRequirement(name="fb_size", description="GPU framebuffer size (from the image; this "
                                    "overrides)", optional=True, default=None),
        requirements.StringRequirement(name="chip", description="GPU chip, as the driver names it (GMMU format; from "
                                       "the image; this overrides)", optional=True, default=None),
        requirements.IntRequirement(name="bus", description="GPU PCI bus (VT-d context); an explicit selector "
                                    "must uniquely match the verified inventory", optional=True, default=None),
        requirements.IntRequirement(name="devfn", description="GPU PCI devfn, (device << 3) | function; combined "
                                    "with bus when given, must uniquely match the verified inventory", optional=True,
                                    default=None),
    ]


def vram_requirements() -> List[interfaces.configuration.RequirementInterface]:
    """VRAM registry, manifest and image options. The selected plugin determines when VRAM is required."""
    return [
        requirements.StringRequirement(name="gpu_data", description="GPU-labelled VRAM input registry (required for multi-GPU analysis)", optional=True, default=None),
        requirements.StringRequirement(name="vram_manifest", description="VRAM manifest describing image files "
                                       "and framebuffer coverage", optional=True, default=None),
        # A list default would overwrite saved raw inputs before the exclusivity check.
        requirements.ListRequirement(name="vram", element_type=str, optional=True, default=None,
                                     description="one or more VRAM image files as FILE@FB_BASE, "
                                                 "using the framebuffer start offset of each file"),
        requirements.BooleanRequirement(name="sweep_ram", description="also search RAM for instance blocks",
                                        optional=True, default=None),
    ]


# ---------------------------------------------------------------------------------------------- GPU identity
_IDENTITY: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def _local(spec: str) -> Optional[Path]:
    if "://" not in spec:
        return Path(spec)
    u = urlparse(spec)
    return Path(unquote(u.path)) if u.scheme == "file" else None


def overrides(config) -> dict:
    """The identity options as given (None where not given); --bus/--devfn outside 0..255 are refused."""
    return {"tag": config.get("tag") or None, "chip": config.get("chip") or None,
            "fb_size": None if config.get("fb_size") is None else int(config["fb_size"]),
            "bus": None if config.get("bus") is None else check_pci("bus", int(config["bus"])),
            "devfn": None if config.get("devfn") is None else check_pci("devfn", int(config["devfn"]))}


def gpu_identity(context: interfaces.context.ContextInterface, config) -> dict:
    """What the image says about the driver and its GPUs (computed once per context and inputs):
    {"tag": attribute (NVRM_ID, the module's version), "tag_used": the tag whose ISF and tables read the rest,
    "isf", "discovery", "gpus": [nvforensics.rm.gpuid.identify() per OBJGPU], "error": why it could not read them}.
    Nothing here refuses; settle_options does."""
    kname = config["kernel"]
    kernel = context.modules[kname]
    mod = adapters.nvidia_module(context, kname)
    tag = gpuid.attr({"NVRM_ID (nvidia module .rodata)": host_identity.driver_version(mod["nvrm_id"]) if mod else None,
                      "nvidia module version (struct module)": mod["record"]["version"] if mod else None})
    over = config.get("tag") or None
    use = over if over and (tag["value"] is None or over == tag["value"] or config.get("trust_override")) \
        else tag["value"]
    build = host_identity.driver_build(mod["nvrm_id"]) if mod else None
    rec: dict = {"tag": tag, "tag_used": use, "nvidia_module": mod is not None, "driver_build": build, "nvrm_id": mod["nvrm_id"] if mod else None, "gpus": []}
    if mod is None:
        rec["error"] = "the nvidia module is not in the image's module list"
    if build and build["flavor"] == "closed":                # not read at all: no option settles (settle_options)
        rec["error"] = rec["unsupported"] = gpuid.closed_driver(mod["nvrm_id"])
        return rec
    try:                                                     # the run's profile, chosen by the image's own build
        prof = profile.select(build, use, config.get("nvidia_profile"), config.get("profile_dirs") or None,
                              trust=bool(config.get("trust_override")))
        if prof is not None:
            if config.get("nvidia_isf"):
                raise profile.ProfileError("a profile carries its own ISF: --nvidia-isf is not taken with a profile")
            if use != prof.tag:
                raise profile.ProfileError(f"PROFILE_MISMATCH: {prof.root.name} is version {prof.tag}; the run reads "
                                           f"{use}")
            profile.activate(prof)
            rec["profile"] = prof.root.name
            note = getattr(prof, "match_note", None)
            if note:                                         # by version alone, trusted: settle records it
                rec["profile_note"] = note
                _warn_once(context, note)
    except profile.ProfileError as e:
        rec["error"] = rec["profile_refused"] = str(e)
        return rec
    if use is None:
        rec["error"] = (rec.get("error", "") + "; " if rec.get("error") else "") + "no driver tag (no NVRM_ID, no --tag)"
        return rec
    try:
        RmTables(use)  # keep the named unsupported-tag/build-profile refusal before ISF matching
    except (FileNotFoundError, ValueError, KeyError) as error:
        rec["error"] = f"cannot read RM's GPU objects at tag {use}: {error}"
        return rec
    spec = config.get("nvidia_isf") or str(bundled_isf(use))
    if not rec.get("profile"):
        try:
            note, trusted = profile.isf_build_check(_local(spec), build, trust=bool(config.get("trust_override")))
            rec["isf_build_note"] = note
            if trusted:
                rec["isf_build_trusted"] = note
        except profile.ProfileError as error:
            rec["error"] = rec["profile_refused"] = str(error)
            return rec
    path = _local(spec)
    rec["isf"] = Path(path).name if path else spec
    try:
        if path is not None and not path.is_file():
            raise FileNotFoundError(f"no ISF file {path}")
        tables = RmTables(use)
        layout.require(nvidia_layout(use, config.get("nvidia_isf")), use, "identity")
        table = nvidia_table(context, "nvforensics.identity", use, config.get("nvidia_isf"))
        r = VolReader(context, table, kernel.layer_name)
        if not r.has_type("OBJGPU"):
            raise ValueError(f"the ISF {rec['isf']} has no OBJGPU")
    except Exception as e:                              # a table Volatility cannot load fails identity, not the run
        rec["error"] = f"cannot read RM's GPU objects at tag {use}: {e}"
        return rec
    # Revalidate the selection first. The same path can contain a rebuilt ISF, new RM tables, or a
    # damaged profile. No cached success or refusal may bypass those checks.
    key = (config.get("kernel"), config.get("tag"), config.get("nvidia_isf"), bool(config.get("trust_override")),
           config.get("nvidia_profile"), tuple(config.get("profile_dirs") or ()), weakref.ref(context.symbol_space[table]),
           prof.manifest_sha256 if prof is not None else None)
    cache = _IDENTITY.setdefault(context, {})
    if key in cache:
        return cache[key]
    syms = mod["symbols"] if mod else {}
    disc = vol_gpu.discover(r, invalid_id=tables.gpu_invalid_id, g_psys=syms.get("g_pSys"),
                            nv_linux_devices=syms.get("nv_linux_devices"))
    rec["discovery"] = disc
    rec["gpus"] = [gpuid.identify(vol_gpu.read_identity(r, g), tables, disc) for g in disc["objgpus"]]
    rec["unreadable"] = lists.first(r.unreadable, 50)
    cache[key] = rec
    return rec


def settle_options(context: interfaces.context.ContextInterface, config, need=gpuid.OPTIONS) -> dict:
    """gpuid.settle over this image and the given options: {"options": {tag, chip, fb_size, bus, devfn}, provenance,
    anomalies, ...}. Raises IdentityError (a ValueError, so the CLI reports it) when it refuses; need: the options the
    caller uses (all of them for a map)."""
    ident = gpu_identity(context, config)
    if ident.get("unsupported"):
        raise gpuid.DriverUnsupported([ident["unsupported"]])
    if ident.get("profile_refused"):
        raise gpuid.ProfileRefused([ident["profile_refused"]])
    st = gpuid.settle(ident, overrides(config), trust_override=bool(config.get("trust_override")), need=need, partitioned=True)
    if ident.get("isf_build_note"):
        st["notes"].append(ident["isf_build_note"])
    if ident.get("isf_build_trusted"):
        st["anomalies"].append(anomalies.coded("ID_ISF_BUILD_TRUSTED", ident["isf_build_trusted"]))
    if config.get("base") is not None:
        kernel = context.modules[config["kernel"]]
        bits = virtual_bits(context.layers[kernel.layer_name])
        base = canon(int(config["base"]), bits)
        anchor = adapters.nvidia_module_anchor(context, config["kernel"])
        if anchor is None:
            st["notes"].append(f"RM base {base:#x}: image anchor unavailable; not compared")
        elif base != canon(anchor, bits):
            note = f"RM_BASE_MISMATCH: --base {base:#x}, image g_clientListBehindGpusLock {canon(anchor, bits):#x}"
            if not config.get("trust_override"):
                raise IdentityError([note + "; --trust-override to use the supplied address with a recorded anomaly"])
            st["anomalies"].append(anomalies.coded("ID_BASE_TRUSTED", note + " (trusted)"))
        else:
            st["notes"].append(f"RM base {base:#x}: matches the image's g_clientListBehindGpusLock")
    return st


def image_checks(context: interfaces.context.ContextInterface, config) -> list:
    """RAM extent, kernel ISF and paging checks, warned once per run. Known paging
    mismatches refuse before GPU/RM reads; missing paging evidence is unverified.
    """
    cache = _IMAGE.setdefault(context, {})
    key = config["kernel"]
    if key not in cache:
        try:
            facts = adapters.ram_image_facts(context, context.modules[key])
            cache[key] = (adapters.image_anomalies(facts), adapters.image_checked(facts), adapters.image_check_states(facts))
            if facts.get("paging", {}).get("observed") is None:
                _warn_once(context, facts.get("paging", {}).get("detail", "kernel paging: no evidence; not compared"))
        except (exceptions.VolatilityException, AttributeError, KeyError, TypeError, ValueError) as e:
            note = f"the image checks did not run: {type(e).__name__}: {e}"
            cache[key] = ([anomalies.coded("IMAGE_CHECK_UNVERIFIED", note)], (note, False), {})
    for a in cache[key][0]:
        _warn_once(context, f"image anomaly: {anomalies.text(a)}")
    # Keep refusal outside the best-effort evidence-read exception handler above.
    if any(anomalies.code_of(a) == "KERNEL_PAGING_MISMATCH" for a in cache[key][0]):
        raise ValueError("KERNEL_PAGING_MISMATCH: select the kernel layer matching the image's paging evidence")
    return list(cache[key][0])


def image_status(context, config) -> str:
    image_checks(context, config)
    states = _IMAGE[context][config["kernel"]][2]
    return ("ok" if all(states.values()) else "partially compared") if any(states.values()) else "not compared"


def image_checked(context: interfaces.context.ContextInterface, config) -> tuple:
    """What image_checks compared (for info's row when nothing fired), and whether anything was compared."""
    image_checks(context, config)
    return _IMAGE[context][config["kernel"]][1]


_IMAGE: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def gpu_options(context: interfaces.context.ContextInterface, config, need=gpuid.OPTIONS) -> dict:
    """tag, fb_size, chip, bus, devfn as settled from the image and the overrides (refuses: IdentityError; an option
    outside `need` that cannot be settled is None), plus "identity": the record a map's producer block carries, whose
    anomalies include the image's own (image_checks), so a map counts them in checks.anomalies."""
    vram_mode(config)
    found = image_checks(context, config) if config.get("kernel") else []      # a run always has its kernel
    st = settle_options(context, config, need)
    for a in st["anomalies"]:
        _warn_once(context, f"GPU identity anomaly: {anomalies.text(a)}")
    ident = producer_identity(st)
    if config.get("kernel"):
        text, _compared = image_checked(context, config)
        ident["notes"].append("Image checks: " + text)
    if found:
        ident["anomalies"] = list(ident.get("anomalies") or []) + anomalies.as_json(found)
    return {**st["options"], "identity": ident, "scope": st.get("scope"),
            "nvrm_id": gpu_identity(context, config).get("nvrm_id")}  # cached raw image string, never profile text


def producer_identity(st: dict) -> dict:
    """The identity part of a map's producer block: each option's value and source, the anomalies, the GPU."""
    return {"options": st["provenance"], "anomalies": anomalies.as_json(st["anomalies"]), "notes": st["notes"],
            "gpu": st["gpu"],
            "selected": st["selected"], "gmmu": st["gmmu"], "summary": st["summary"]}


_WARNED: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def _warn_once(context, msg: str) -> None:
    seen = _WARNED.setdefault(context, set())
    if msg not in seen:
        seen.add(msg)
        vollog.warning(msg)


def make_walker(context: interfaces.context.ContextInterface, config_path: str, config) -> RmWalker:
    """RmWalker (nvforensics.vol.rmwalk) reading the kernel layer through the nvidia ISF as a Volatility symbol table."""
    if config.get("base") is None:
        raise ValueError("--base (runtime address of g_clientListBehindGpusLock) is required, on the command line "
                         "or in the config")
    kernel = context.modules[config["kernel"]]
    tag = gpu_options(context, config, need=("tag",))["tag"]
    tables = RmTables(tag)                       # apertures, the contiguous flag, the descriptor size limit
    require_layout(config, tag, "rm_walk", context)
    table = nvidia_table(context, config_path, tag, config.get("nvidia_isf"))
    return RmWalker(VolReader(context, table, kernel.layer_name),
                    lambda: adapters.leader_comms(context, kernel), config["base"],
                    tables=tables, verify_parent=not bool(config.get("no_verify_parent")))


def require_layout(config, tag: str, reader: str, context=None) -> None:
    """Check the reader's required layouts and report any missing reference layout once.

    A broken layout raises LAYOUT_UNSUPPORTED. A conflicting layout raises ISF_MISMATCH.
    """
    assessed = nvidia_layout(tag, config.get("nvidia_isf"))
    if assessed["differs"] is None and context is not None:
        _warn_once(context, f"ISF comparison skipped because no reference layout is available for tag {tag}.")
    layout.require(assessed, tag, reader)


def check_walk(walker: RmWalker, clients: list) -> None:
    """After walk(): say loudly when the result cannot be the capture's client list."""
    if walker.stats.stopped:
        vollog.warning(f"RM walk stopped early: {walker.stats.stopped}")
    if not clients:
        vollog.warning("RM walk found no clients: --base is probably not g_clientListBehindGpusLock of this image "
                       "(compare with linux.nvidia.info's driver.g_clientListBehindGpusLock)")
    for w in lists.first(walker.stats.warnings, 20):
        vollog.warning(w)
    if walker.stats.warnings_more:
        vollog.warning(f"+{walker.stats.warnings_more} more RM walk warnings not kept (the walk keeps 200)")
    if walker.stats.flags():
        vollog.warning(f"RM walk integrity counters: {walker.stats.flags()}")
    for a in walker.stats.anomalies:
        vollog.warning(f"RM walk: {anomalies.text(a)}")


def parse_vram_spec(spec: str) -> tuple[str, int]:
    path, _, base = spec.rpartition("@")
    if not path:
        raise ValueError(f"--vram {spec!r}: expected FILE@FB_BASE")
    return path, int(base, 0)


def open_vram(context: interfaces.context.ContextInterface, config) -> Acquisition:
    """The VRAM acquisition over the FB size settled from the image (and --fb-size)."""
    mode = vram_mode(config)
    o = gpu_options(context, config)
    pci = ((o["identity"].get("summary") or {}).get("pci") or {}).get("value")
    if mode == "gpu_data":
        acq = select_acquisition(config["gpu_data"], pci, o["fb_size"])
    else:
        if o.get("scope"):
            raise ValueError("GPU_DATA_REQUIRED: multi-GPU analysis needs --gpu-data with PCI-labelled VRAM inputs")
        acq = acquisition(config, o["fb_size"], expected_pci=pci)
    if acq.source.get("manifest_pci_verified") is False:
        vollog.warning("VRAM manifest PCI unverified: manifest or RAM identity lacks a PCI address")
    return acq


def acquisition(config, fb_size: Optional[int], *, expected_pci=None) -> Acquisition:
    """--vram-manifest or --vram, over `fb_size` (None: the acquisition's own extent)."""
    if vram_mode(config) == "vram_manifest":
        return Acquisition.from_manifest(config["vram_manifest"], fb_size=fb_size, expected_pci=expected_pci)
    specs = list(config.get("vram") or [])
    if specs:
        return Acquisition.from_files([parse_vram_spec(s) for s in specs], fb_size=fb_size,
                                      source={"format": "files", "specs": specs})
    raise ValueError("VRAM is required: --vram-manifest MANIFEST or --vram FILE@FB_BASE [...]")


def vram_label(config) -> str:
    # Info also shows the source row for a refusal, so name every supplied input.
    return " ".join(str(v) for v in (config.get("gpu_data"), config.get("vram_manifest"),
                                      *(config.get("vram") or [])) if v)


def url_path(url: str) -> str:
    """A Volatility location (file:// URL) as a path; anything else as it is."""
    u = urlparse(url)
    return unquote(u.path) if u.scheme == "file" else url


def ram_file(context: interfaces.context.ContextInterface, layer_name: str) -> str | None:
    """The file under a physical layer (LiME -> FileLayer), as a path."""
    from volatility3.framework.layers import physical
    seen = set()
    while layer_name and layer_name not in seen:
        seen.add(layer_name)
        layer = context.layers[layer_name]
        if isinstance(layer, physical.FileLayer):
            return url_path(layer.config["location"])
        layer_name = layer.config.get("base_layer")
    return None


def sources_record(context: interfaces.context.ContextInterface, kernel, config, acq: Acquisition) -> dict:
    """What a check read, named in its own output: the RAM image under the
    kernel's physical layer (path, size), and the VRAM acquisition — the manifest with its sha256 when one was given,
    the FILE@BASE specs when not; the files read with their FB ranges and sizes; the copied regions — so a verdict
    names its evidence rather than resting on the command as typed. The same facts the map's `capture` block
    carries (linux.nvidia.map), in the same words."""
    import os
    from nvforensics.acq import COPIED, READABLE
    from . import adapters
    phys = adapters.physical_layer_name(context, kernel)
    ram = ram_file(context, phys)
    files: dict[str, dict] = {}
    for e in acq.extents:
        if e.status in READABLE and e.file:
            f = files.setdefault(e.file, {"path": e.file, "size": os.stat(e.file).st_size if os.path.isfile(e.file)
                                          else None, "fb_ranges": []})
            f["fb_ranges"].append([f"{e.fb_start:#x}", f"{e.fb_end:#x}"])
    return {"ram": {"path": ram or phys, "layer": phys, "size": os.stat(ram).st_size if ram else None},
            "vram": {"path": vram_label(config), "format": acq.source.get("format"),
                     "manifest": acq.source.get("manifest"), "manifest_sha256": acq.source.get("manifest_sha256"),
                     "manifest_pci": acq.source.get("manifest_pci"),
                     "manifest_pci_verified": acq.source.get("manifest_pci_verified"),
                     "specs": list(acq.source.get("specs") or []),
                     "files": [files[k] for k in sorted(files)],
                     "regions": [[f"{e.fb_start:#x}", f"{e.fb_end:#x}"] for e in acq.extents if e.status == COPIED]}}


def process_inventory(context, config, tag, chip, walker, clients, fb):
    """Bounded associations from the same walk, with explicit layout refusal."""
    unavailable = {"channels": [], "cut": False, "driver": tag, "chip": chip,
                   "ring_discovery": "unsupported_chip_or_tag"}
    try:
        Hardware(tag, chip)
    except ValueError as error:
        if instance_layout(chip, tag) is None:
            return {**unavailable, "reason": "unsupported_chip_or_tag", "detail": str(error)}
    try:
        require_layout(config, tag, "channels", context)
        return vol_channels.inventory(walker, clients, tag=tag, chip=chip, fb=fb, read_ramfc=False)
    except (layout.LayoutUnsupported, layout.IsfMismatch, LayoutError) as error:
        vollog.warning(f"Structural process association unavailable: {error}")
        return {**unavailable, "reason": "channel_layout_unverified", "detail": str(error)}


def analyse(context: interfaces.context.ContextInterface, config_path: str, config,
            log: Optional[Callable[[str], None]] = None):
    """(Analysis, Acquisition, kernel module): RM walk, FB owners, IOVA map, VA spaces, for this capture."""
    log = log or (lambda m: None)
    kernel = context.modules[config["kernel"]]
    acq = open_vram(context, config)
    for a in acq.anomalies:
        vollog.warning(f"acquisition anomaly: {anomalies.text(a)}")
        log(f"acquisition anomaly: {anomalies.text(a)}")
    o = gpu_options(context, config)
    phys = adapters.LayerAccess(context, adapters.physical_layer_name(context, kernel))
    units, _ = adapters.hardware_inputs(context, kernel, phys, bus=o["bus"], devfn=o["devfn"], options=o)
    an = gpumap.analyse(
        walker=make_walker(context, config_path, config), units=units,
        phys=phys, fb=acq.open(),
        tables=RmTables(o["tag"], o["chip"]), chip=o["chip"], fb_size=o["fb_size"], tag=o["tag"], bus=o["bus"],
        devfn=o["devfn"], gpu_scope=o.get("scope"), sweep_ram=bool(config.get("sweep_ram")), log=log,
        segment=adapters.gpu_segment(o), scalable_mode=adapters.iommu_scalable_mode(kernel), warn=vollog.warning,
        channel_inventory=lambda w, c, fb: process_inventory(context, config, o["tag"], o["chip"], w, c, fb))
    return an, acq, kernel


# ---------------------------------------------------------------------------------------------- layers from an analysis
def iova_runs(iova_map) -> list:
    """Merge contiguous IOVA and physical ranges as (iova, phys, length).
    Preserve PageRuns directly so memory use scales with runs, even for large superpages.
    """
    if isinstance(iova_map.pages, PageRuns):
        return [tuple(r) for r in iova_map.pages.runs]
    out: list = []
    for io, ph in sorted(iova_map.pages.items()):
        if out and out[-1][0] + out[-1][2] == io and out[-1][1] + out[-1][2] == ph:
            out[-1][2] += 4096
        else:
            out.append([io, ph, 4096])
    return [tuple(r) for r in out]


def select_space(spaces, pdb: int) -> dict:
    """Select a numeric PDB only when it identifies exactly one reported root."""
    matches = [s for s in spaces if int(s["pdb"], 16) == pdb]
    if not matches:
        raise ValueError(f"no VA space with PDB {pdb:#x}; the capture has: "
                         + ", ".join(s["pdb"] for s in spaces))
    if len(matches) != 1:
        raise ValueError(f"ambiguous PDB {pdb:#x}: {len(matches)} VA spaces in apertures "
                         + ", ".join(s.get("pdb_aperture", "unknown") for s in matches)
                         + "; numeric PDB selection refused")
    if page_size_conflict(matches[0]):
        raise ValueError(f"VAS_BIG_PAGE_DISAGREE: VA space {pdb:#x} has conflicting big-page sizes, selection refused")
    return matches[0]


def space_report(an, pdb: int) -> dict:
    return select_space(an.spaces.spaces, pdb)


def gpu_layers(context, kernel, config, an, acq, pdb: int):
    """(fb layer name, gpu layer name) for one VA space of the analysis: NvidiaFBLayer over the acquisition and
    NvidiaGMMULayer over it and the kernel's physical layer, with the analysis's IOVA map."""
    from .layers import NvidiaFBLayer, NvidiaGMMULayer
    s = space_report(an, pdb)
    if s.get("big64k") is None:                 # the big-page size decides the format; it is never assumed
        raise ValueError(f"VA space {pdb:#x}: the space record does not give its big-page size; refused")
    o = gpu_options(context, config)
    scope = getattr(an.walker, "gpu_scope", None)
    if scope and acq.source.get("gpu_pci") != scope["pci"]:
        raise ValueError("GPU_DATA_MISMATCH: analysis and framebuffer identify different GPUs")
    fb = NvidiaFBLayer.create(context, acq)
    gpu = NvidiaGMMULayer.create(context, fb.name, adapters.physical_layer_name(context, kernel), pdb, o["chip"],
                                 iova_runs(an.iova), pdb_aperture=s.get("pdb_aperture", "VID"), tag=o["tag"],
                                 big_page_shift=16 if s["big64k"] else 17,
                                 identity_sys=an.vtd.sys_is_physical)   # the map's route
    return fb.name, gpu.name
