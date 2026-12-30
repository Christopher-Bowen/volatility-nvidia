"""Compatibility adapter for the shared, application-neutral allocation index."""
from nvforensics.artifacts.inventory import (
    load_map, InventoryError, MAX_MAP_BYTES, MAX_ITEMS, _addr, _merge, _overlap_size,
    build_inventory as _build_inventory,
)
from . import __version__
SCHEMA = "nvforensics-ai/allocation-inventory/1"

def build_inventory(doc, *, source=None, max_items=MAX_ITEMS):
    result = _build_inventory(doc, source=source, max_items=max_items)
    result['schema'] = SCHEMA
    result['producer']['version'] = __version__
    result['summary']['recognized_ai_artifacts'] = None
    return result
