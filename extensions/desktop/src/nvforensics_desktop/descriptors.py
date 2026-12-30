"""Bounded texture-descriptor grammar. A valid header is only a candidate."""
import hashlib
import json
from importlib.resources import files
import numpy as np

FORMATS = {7: ('X8B8G8R8', 4), 8: ('A8B8G8R8', 4), 9: ('A2B10G10R10', 4),
           24: ('G8R8', 2), 29: ('R8', 1)}

class SurfaceError(ValueError):
    """Named refusal; no successful inventory is emitted on a budget failure."""

def fail(code, detail):
    raise SurfaceError(f'{code}: {detail}')

def profile(chip):
    name = {'GA106': 'nvc797', 'TU106': 'nvc797', 'GB202': 'nvcb97'}.get(chip)
    if name is None:
        fail('SURFACE_PROFILE_UNSUPPORTED', str(chip))
    raw = files('nvforensics_desktop').joinpath('profiles', name+'.json').read_bytes()
    result = json.loads(raw)
    result['profile_sha256'] = hashlib.sha256(raw).hexdigest()
    return result

def parse(raw, prof, version, *, max_dimension=8192, max_surface_bytes=256 << 20):
    if len(raw) != 32:
        fail('SURFACE_HEADER_SIZE', 'texture headers must contain exactly 32 bytes')
    value = int.from_bytes(raw, 'little')
    def field(fields, name, default=0):
        pair = fields.get(name)
        if pair is None:
            return default
        hi, lo = pair
        return (value >> lo) & ((1 << (hi-lo+1))-1)
    fields = prof['fields'][f'{version}_BL']
    hv = field(fields, 'HEADER_VERSION')
    if hv not in (2, 3):
        return None
    fields = prof['fields'][f'{version}_'+('BL' if hv == 3 else 'PITCH')]
    g = lambda name: field(fields, name)
    component = g('COMPONENTS')
    if component not in FORMATS or g('TEXTURE_TYPE') not in (1, 7):
        return None
    if any(g(k) for k in fields if k.startswith('RESERVED')):
        return None
    # Only the source-defined normalized integer representations in this first pass.
    if version == 1:
        needed = ['R_DATA_TYPE'] if component == 29 else ['R_DATA_TYPE', 'G_DATA_TYPE'] if component == 24 else ['R_DATA_TYPE', 'G_DATA_TYPE', 'B_DATA_TYPE']
        if any(g(k) != 2 for k in needed):
            return None
    elif g('DATA_TYPE') != 0:
        return None
    w = g('WIDTH_MINUS_ONE')+1
    h = g('HEIGHT_MINUS_ONE')+1+(g('HEIGHT_MINUS_ONE_BIT16') << 16)
    addr = (g('ADDRESS_BITS31TO9' if hv == 3 else 'ADDRESS_BITS31TO5') << (9 if hv == 3 else 5)) | (g('ADDRESS_BITS56TO32' if version == 2 else 'ADDRESS_BITS48TO32') << 32)
    if not addr or not (1 <= w <= max_dimension and 1 <= h <= max_dimension):
        return None
    fmt, cpp = FORMATS[component]
    bh = 1 << g('GOBS_PER_BLOCK_HEIGHT') if hv == 3 else 1
    pitch = ((w*cpp+63)//64)*64 if hv == 3 else g('PITCH_BITS21TO5' if version == 2 else 'PITCH_BITS20TO5') << 5
    if version == 1 and hv == 2:
        pitch |= g('PITCH_BIT21') << 21
    reasons = []
    for name in ('DEPTH_MINUS_ONE', 'DEPTH_MINUS_ONE_BIT14', 'MAX_MIP_LEVEL', 'RES_VIEW_MIN_MIP_LEVEL',
                 'RES_VIEW_MAX_MIP_LEVEL', 'MULTI_SAMPLE_COUNT', 'PACK_COMPONENTS', 'DEPTH_TEXTURE'):
        if g(name):
            reasons.append(name.lower())
    if hv == 3:
        for name in ('GOBS_PER_BLOCK_WIDTH', 'GOBS_PER_BLOCK_DEPTH', 'GOB3D', 'GOB_DEPTH_OFFSET', 'TILE_WIDTH_IN_GOBS'):
            if g(name):
                reasons.append(name.lower())
        if bh > 32:
            reasons.append('block_height')
    if pitch < w*cpp or pitch > 1 << 21:
        reasons.append('pitch')
    height_storage = ((h+8*bh-1)//(8*bh))*8*bh if hv == 3 else h
    n = pitch*height_storage
    if n <= 0 or n > max_surface_bytes or addr+n > 1 << 57:
        reasons.append('extent_budget')
    return dict(descriptor_version=version, header_version=hv, layout='BLOCK_LINEAR' if hv == 3 else 'PITCH',
                format=fmt, component_code=component, bytes_per_pixel=cpp, gpu_va=hex(addr), width=w, height=h,
                pitch_bytes=pitch, block_height_gobs=bh, component_sources=[g(c+'_SOURCE') for c in 'XYZW'],
                srgb_conversion=bool(g('S_R_G_B_CONVERSION')), data_types=[g(c+'_DATA_TYPE') for c in 'RGBA'] if version == 1 else [g('DATA_TYPE')],
                extent_bytes=None if reasons else n, unsupported_extent_reasons=reasons,
                extent_basis='descriptor-derived base 2D storage; compression not interpreted',
                pixel_decoding='not_attempted')

def candidates(data, prof):
    """Cheap vector prefilter; parse validates all fields before retaining a row."""
    words = np.frombuffer(data[:len(data)//32*32], dtype='<u4').reshape(-1, 8)
    for version in prof['versions']:
        if version == 1:
            mask = np.isin((words[:, 2] >> 21) & 7, [2, 3]) & np.isin(words[:, 0] & 127, list(FORMATS))
        else:
            mask = np.isin(words[:, 3] >> 28, [2, 3]) & np.isin((words[:, 3] >> 16) & 127, list(FORMATS))
        for index in np.flatnonzero(mask):
            yield int(index)*32, version
