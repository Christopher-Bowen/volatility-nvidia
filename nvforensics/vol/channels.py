"""Contract-gated channel inventory; all driver bytes through Volatility Reader.

Instance fields come from pinned hardware manuals, corroborated by driver sources.
Only directly addressed VID instance descriptors are decoded here; the CPU/GPU
address domain of GSP-returned SYSMEM descriptors needs separate verification.
"""
from __future__ import annotations

from ..addr import canon, is_kernel
from ..channels import instance
from ..channels.hardware import Hardware
from ..channels.ownership import verified_resource_link
from ..gmmu.fmt import Format
from ..gmmu.instance_layout import for_chip as instance_layout
from ..rm.walk import MemInfo, PastArray, Unreadable
from .gpuroute import fb_root_refusal

SCALARS = ("ChID", "ProcessID", "SubProcessID", "hVASpace",
           "subctxId", "runlistId", "bGspOwned", "bUvmOwned")
VAS_SCALARS = ("vaspaceId", "vasUniqueId", "vasStart", "vasLimit")


def resource_link(walker, client, row) -> dict:
    """Check this resource's reciprocal ref/client links, independent of tree coverage.

    A sibling pruned from a resource map limits enumeration, not these reads.
    Neither the map's membership nor its resource-count agreement substitutes
    for the resource's own back-pointer. All offsets use the gated ISF.
    """
    r = walker.r
    ref = row.base + r.sizeof("MapNode")
    has_map = r.has_field("MapNode", "pMap")
    checks = {
        "resource_backref": r.get("RsResource", row.p_resource, "pResourceRef") == ref,
        "ref_resource": r.get("RsResourceRef", ref, "pResource") == row.p_resource,
        "ref_client": r.get("RsResourceRef", ref, "pClient") == client.rs,
        "ref_handle": r.get("RsResourceRef", ref, "hResource") == row.h_resource,
        "ref_class": r.get("RsResourceRef", ref, "internalClassId") == row.class_id,
        "node_key": r.get("MapNode", row.base, "key") == row.h_resource,
        "client_base": client.rs == client.rm + r.field_offset("RmClient", "__nvoc_base_RsClient"),
        "client_handle": r.get("RsClient", client.rs, "hClient") == client.h_client,
        "client_pid": r.get("RmClient", client.rm, "ProcID") == client.pid,
    }
    node_map = (r.get("MapNode", row.base, "pMap") ==
                client.rs + r.field_offset("RsClient", "resourceMap.real.base")) if has_map else None
    return {"verified": all(checks.values()) and (not has_map or node_map is True),
            "resource_ref": hex(ref), "resource_address": hex(row.p_resource),
            "client_rm": hex(client.rm), "client_rs": hex(client.rs),
            "checks": checks, "node_map_available": has_map, "node_map": node_map}


def verified_client_pid(channel: dict) -> int | None:
    """Only attach a client PID when the reciprocal links and independent channel PID agree."""
    pid = channel.get("client_pid")
    if (verified_resource_link(channel.get("resource_link"))
            and channel.get("process_id_matches_client") is True
            and isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
            and channel["fields"].get("ProcessID") == pid):
        return pid
    return None


def descriptor(walker, md: int | None) -> dict:
    r = walker.r
    rec = {"memdesc": md, "status": "null" if md == 0 else "unreadable"}
    if not md or not is_kernel(md, r.virtual_bits):
        return rec
    scope = getattr(walker, "gpu_scope", None)
    if scope:
        g = r.get("MEMORY_DESCRIPTOR", md, "pGpu")
        rec["objgpu"] = g
        if g != scope["objgpu"]:
            rec["status"] = "other_gpu" if g in scope["inventory"] else "gpu_unverified"
            return rec
    size = r.get("MEMORY_DESCRIPTOR", md, "Size")
    aperture = r.get("MEMORY_DESCRIPTOR", md, "_addressSpace")
    gran = r.get("MEMORY_DESCRIPTOR", md, "pageArrayGranularity")
    rec.update(size=size, aperture=aperture)
    if size is None or aperture is None:
        return rec
    if size > 65536 or gran is None or gran < walker.rm_page or gran & (gran - 1):
        rec["status"] = "descriptor_limit_or_invalid_granularity"
        return rec
    if aperture == walker.fbmem:
        refusal = fb_root_refusal(walker, md, scope)
        if refusal:
            rec["status"] = refusal
            return rec
    m = MemInfo(size=size, aspace=aperture)
    m.page_count = r.get("MEMORY_DESCRIPTOR", md, "PageCount")
    if r.has_field("MEMORY_DESCRIPTOR", "pageArraySize"):
        m.page_array_size = r.get("MEMORY_DESCRIPTOR", md, "pageArraySize")
    notes = []
    try:
        runs, pages, short = walker._memdesc_runs(md, aperture, m, notes)
    except (PastArray, Unreadable) as error:
        rec.update(status="unreadable_or_invalid", reason=str(error))
        return rec
    rec.update(status="partial" if short else "read", runs=runs, pages=pages, notes=notes + ([short] if short else []),
               domain="VID" if aperture == walker.fbmem else "SYS_UNVERIFIED" if aperture == walker.sysmem else "OTHER")
    return rec


def inventory(walker, clients, *, tag: str, chip: str, fb=None, max_channels: int = 4096,
              read_ramfc: bool = True) -> dict:
    if max_channels <= 0:
        raise ValueError("positive channel limit required")
    r = walker.r
    fmt = Format.for_chip(chip, 16, tag)
    try:
        hw = Hardware(tag, chip)
    except ValueError:
        hw = None
    special = instance_layout(chip, tag) if hw is None else None
    result = {"channels": [], "cut": False, "driver": tag, "chip": chip,
              "ring_discovery": "referenced_ramfc" if hw else "referenced_instance" if special else "unsupported_chip_or_tag"}
    seen = set()
    for client in clients:
        for row in client.rows:
            if not row.p_resource:
                continue
            key = (row.class_id, "KernelChannel")
            failures_before = walker.nvoc.failures[key]
            address = walker.nvoc.cast(row.p_resource, row.class_id, "KernelChannel")
            if address is None:
                # A known non-channel is an ordinary exclusion; an unresolved cast
                # may hide a channel. Only refusals in this enumeration cut it.
                if walker.nvoc.failures[key] > failures_before:
                    result["cut"] = True
                continue
            identity = (address, client.h_client, row.h_resource)
            if identity in seen:
                continue
            seen.add(identity)
            if len(result["channels"]) >= max_channels:
                result["cut"] = True
                return result
            rec = {"address": address, "client": client.h_client, "resource": row.h_resource,
                   "client_pid": client.pid, "client_process": client.proc,
                   "class_name": row.class_name, "fields": r.scalars("KernelChannel", address, SCALARS),
                   "resource_link": resource_link(walker, client, row),
                   "slots": []}
            result["channels"].append(rec)
            vas = walker._pointer(r.get("KernelChannel", address, "pVAS"))
            rec["vaspace"] = {"address": vas, "fields": r.scalars("OBJVASPACE", vas, VAS_SCALARS) if vas else None}
            # pVAS is a driver object identity, not a GPU VA or PDB.
            rec["process_id_matches_client"] = (None if rec["fields"]["ProcessID"] is None
                                                else rec["fields"]["ProcessID"] == client.pid)
            if verified_client_pid(rec) is None:
                # Preserve the raw channel fields and failed checks as diagnostic evidence.
                rec["client_pid"] = rec["client_process"] = None
            base, _name, stride, count, template = r.array("KernelChannel", address, "pFifoHalData")
            if count > 32:
                rec["array_status"] = "invalid_slot_count"
                result["cut"] = True
                continue
            for slot in range(count):
                raw = r.scalar_at(base + slot * stride, template, f"KernelChannel.pFifoHalData[{slot}]")
                if raw == 0:
                    continue
                ptr = canon(raw, r.virtual_bits) if raw is not None else None
                item = {"slot": slot, "fifo_instance_block": ptr}
                rec["slots"].append(item)
                if raw is None or not is_kernel(raw, r.virtual_bits):
                    item["status"] = "unreadable_slot" if raw is None else "invalid_slot_pointer"
                    result["cut"] = True
                    continue
                md = r.get("FIFO_INSTANCE_BLOCK", ptr, "pInstanceBlockDesc")
                ramfc = r.get("FIFO_INSTANCE_BLOCK", ptr, "pRamfcDesc") if read_ramfc else None
                item["instance"] = descriptor(walker, md)
                item["ramfc"] = descriptor(walker, ramfc) if read_ramfc else {"status": "not_requested"}
                info = item["instance"]
                item["pdb"] = {"status": "not_read"}
                item["subcontext_pdb"] = {"status": "not_read"}
                item["ramfc_state"] = {"status": "not_read"}
                # Explicit absence or another verified GPU excludes this instance.
                # Unreadable required evidence can instead hide a conflicting PID.
                if info["status"] in ("null", "other_gpu"):
                    continue
                if fb is None or info["status"] != "read" or info.get("domain") != "VID":
                    result["cut"] = True
                    continue
                runs = info.get("runs", [])
                if len(runs) != 1 or runs[0][1] - runs[0][0] != info["size"]:
                    item["pdb"] = {"status": "instance_not_contiguous"}
                    result["cut"] = True
                    continue
                data = fb.read(runs[0][0], info["size"])
                item["pdb"] = ({"status": "unreadable"} if data is None else
                               instance.decode(data, version=fmt.version, tag=tag, chip=chip))
                if item["pdb"]["status"] not in ("read", "ats_translation_unsupported"):
                    result["cut"] = True
                # Host/CE use the base PDB; subcontext-aware engines have their
                # own selected entry, including index zero (not the base entry).
                item["pdb"]["channel_va_link"] = "base_pdb"
                if special:
                    item["subcontext_pdb"] = {"status": "unsupported_subcontext_validity", "index": rec["fields"]["subctxId"]}
                    item["ramfc_state"] = {"status": "unsupported_ramfc_format"}
                if hw and data is not None:
                    try:
                        item["pdb"]["ats"] = bool(hw.extract(data, "NV_RAMIN_ENABLE_ATS"))
                    except ValueError:
                        item["pdb"]["ats"] = None
                        result["cut"] = True
                    item["subcontext_pdb"] = hw.subcontext(data, rec["fields"]["subctxId"])
                    # An explicitly unbound or ATS-selected entry is accounted for;
                    # a missing/unsupported selected entry leaves its route unknown.
                    if item["subcontext_pdb"]["status"] not in ("read", "unbound", "ats_translation_unsupported"):
                        result["cut"] = True
    return result
