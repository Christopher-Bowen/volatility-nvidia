"""Normalize PCI addresses to a common domain, bus, slot and function format, and read the GPU a map selects."""
import re


def normalize_pci(value: str) -> str:
    match = re.fullmatch(r"([0-9a-fA-F]{4}|[0-9a-fA-F]{8}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])", value)
    if match is None:
        raise ValueError("PCI address must be DOMAIN:BUS:SLOT.FUNCTION (4 or 8 hex domain digits)")
    domain, bus, slot, function = (int(x, 16) for x in match.groups())
    if slot > 31:
        raise ValueError("PCI slot must be between 00 and 1f")
    return f"{domain:04x}:{bus:02x}:{slot:02x}.{function:x}"


def selected_pci(doc: dict) -> str | None:
    """Full selected identity: scoped captures or verified single-GPU metadata.

    Do not infer identity from the hardware context we are trying to check.
    Existing Intel/single-GPU maps store this in producer.identity.summary.
    """
    captured = ((doc.get("capture") or {}).get("gpu") or {}).get("pci")
    summary = ((doc.get("producer") or {}).get("identity") or {}).get("summary") or {}
    identity = summary.get("pci") or {}
    observed = identity.get("value")
    try:
        if captured is not None:
            captured = normalize_pci(captured)
        if observed is not None:
            observed = normalize_pci(observed)
        if captured is not None and observed is not None and captured != observed:
            return None
        if captured is not None:
            return captured
        return observed if identity.get("agree") is True and (identity.get("checked") or 0) >= 2 else None
    except (ValueError, TypeError):
        return None
