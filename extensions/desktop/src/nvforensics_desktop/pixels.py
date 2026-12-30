"""Strict uncompressed 2D storage decoding; no geometry search or hole filling."""
import struct
import zlib
import numpy as np

CPP = {'R8': 1, 'G8R8': 2, 'A8B8G8R8': 4, 'X8B8G8R8': 4}


def unsupported(d, kind_names):
    expected = {'PITCH': 'PITCH', 'BLOCK_LINEAR': 'GENERIC_MEMORY'}.get(d['layout'])
    if not expected or set(kind_names) != {expected}:
        return 'unsupported_pte_kind_or_layout'  # Includes compression-capable kinds, even if bytes look plausible.
    if d['format'] not in CPP:
        return 'unsupported_component_format'
    if d['data_types'] != [2, 2, 2, 2]:
        return 'unsupported_component_data_types'
    available = set(range(2, 2+min(CPP[d['format']], 3 if d['format']=='X8B8G8R8' else 4)))
    if any(s not in available | {0, 7} for s in d['component_sources']):
        return 'unsupported_component_source'
    return None


def component_rows(raw, d):
    """Yield cropped storage-component bytes. Work memory is bounded by one row.

    NVIDIA 64-byte x 8-row, 16Bx2 GOBs; block height comes only from the header.
    No heuristic pitch, block-height, color order or compression selection.
    """
    w, h, pitch, bh = (d[k] for k in ('width','height','pitch_bytes','block_height_gobs'))
    cpp = CPP[d['format']]
    if (len(raw) != d['extent_bytes'] or not 0 < w*cpp <= pitch or h <= 0
            or bh not in (1,2,4,8,16,32)):
        raise ValueError('SURFACE_DECODE_GEOMETRY: inconsistent storage')
    if d['layout'] == 'PITCH':
        if len(raw) != pitch*h: raise ValueError('SURFACE_DECODE_GEOMETRY: pitch extent')
        for y in range(h):
            yield np.frombuffer(raw, dtype=np.uint8, count=w*cpp, offset=y*pitch).reshape(w,cpp)
    elif d['layout'] == 'BLOCK_LINEAR':
        if pitch % 64 or len(raw) != pitch*((h+8*bh-1)//(8*bh))*(8*bh):
            raise ValueError('SURFACE_DECODE_GEOMETRY: block extent')
        x = np.arange(w*cpp, dtype=np.int64)
        xpart = (x//64)*(512*bh) + ((x%64)//32)*256 + ((x%32)//16)*64 + x%16
        buf = np.frombuffer(raw, dtype=np.uint8)
        for y in range(h):
            off = (y//(8*bh))*pitch*8*bh + (y%(8*bh)//8)*512 + (y%8//4)*128 + (y%4//2)*32 + (y%2)*16
            yield buf[xpart+off].reshape(w,cpp)
    else:
        raise ValueError('SURFACE_DECODE_GEOMETRY: unsupported layout')


def rgba(raw, d):
    """Stored UNORM values with descriptor component selectors, in RGBA8.

    sRGB values remain encoded for display; no shader sampling, inverse-sRGB,
    alpha unpremultiplication, compositor transform or color management is claimed.
    """
    if unsupported(d, ['PITCH' if d['layout']=='PITCH' else 'GENERIC_MEMORY']):
        raise ValueError('SURFACE_DECODE_FORMAT: unsupported conversion')
    out = np.empty((d['height'], d['width'], 4), dtype=np.uint8)
    for y, row in enumerate(component_rows(raw, d)):
        for channel, source in enumerate(d['component_sources']):
            out[y,:,channel] = 0 if source==0 else 255 if source==7 else row[:,source-2]
    return out.tobytes()


def png(width, height, pixels):
    """Deterministic RGBA8 PNG using the standard library, no optional image dependency."""
    if width <= 0 or height <= 0 or len(pixels) != width*height*4:
        raise ValueError('SURFACE_PNG_SIZE: RGBA byte count')
    def chunk(kind, payload):
        return struct.pack('>I',len(payload))+kind+payload+struct.pack('>I',zlib.crc32(kind+payload)&0xffffffff)
    compressor = zlib.compressobj(6)
    parts = []
    stride = width*4
    for y in range(height):
        parts.append(compressor.compress(b'\0'+pixels[y*stride:(y+1)*stride]))
    parts.append(compressor.flush())
    # No gamma/profile declaration: encoding and compositor color state are not established.
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',width,height,8,6,0,0,0))+chunk(b'IDAT',b''.join(parts))+chunk(b'IEND',b'')
