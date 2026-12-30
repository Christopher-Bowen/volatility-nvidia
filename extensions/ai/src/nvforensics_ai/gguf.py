"""Bounded, read-only GGUF v2/v3 little-endian tensor directory.

Sizes follow ggml's public gguf.md, ggml.h and ggml-common.h, not tensor name
heuristics. Unknown types and overlapping storage are refused. No model code is
loaded and no dequantization is performed here. Vocabulary strings are retained
only when explicitly requested by the layer-zero KV reader.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import stat
import struct


class ReferenceError(ValueError):
    """Named refusal; incomplete work is never a negative match result."""


def fail(code, message):
    raise ReferenceError(f"{code}: {message}")


# Explicit subset of the upstream on-disk type table: name, elements/block,
# bytes/block. In particular Q8_1 uses two fp16 scalars, Q8_K uses fp32 + sums.
TYPES = {
    0: ("F32", 1, 4), 1: ("F16", 1, 2), 2: ("Q4_0", 32, 18),
    3: ("Q4_1", 32, 20), 6: ("Q5_0", 32, 22), 7: ("Q5_1", 32, 24),
    8: ("Q8_0", 32, 34), 9: ("Q8_1", 32, 36), 10: ("Q2_K", 256, 84),
    11: ("Q3_K", 256, 110), 12: ("Q4_K", 256, 144),
    13: ("Q5_K", 256, 176), 14: ("Q6_K", 256, 210), 15: ("Q8_K", 256, 292),
    24: ("I8", 1, 1), 25: ("I16", 1, 2), 26: ("I32", 1, 4),
    27: ("I64", 1, 8), 28: ("F64", 1, 8), 30: ("BF16", 1, 2),
}
SCALARS = {0: 'B', 1: 'b', 2: 'H', 3: 'h', 4: 'I', 5: 'i', 6: 'f',
           7: '?', 10: 'Q', 11: 'q', 12: 'd'}


def file_identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class GGUF:
    def __init__(self, path, *, max_metadata_bytes=64 << 20, max_tensors=100_000,
                 max_values=2_000_000, max_file_bytes=64 << 30, retain_kv_metadata=False):
        self.path = Path(path).resolve()
        self.file = self.path.open('rb')
        self.initial = os.fstat(self.file.fileno())
        self.size = self.initial.st_size
        self.limit = max_metadata_bytes
        self.values_left = max_values
        try:
            if not stat.S_ISREG(self.initial.st_mode) or self.size > max_file_bytes:
                fail('GGUF_BUDGET', 'reference must be a bounded regular file')
            if min(max_metadata_bytes, max_tensors, max_values, max_file_bytes) <= 0:
                fail('GGUF_BUDGET', 'limits must be positive')
            if self.take(4) != b'GGUF':
                fail('GGUF_MAGIC', 'not a GGUF file')
            self.version = self.unpack('I')
            if self.version not in (2, 3):
                fail('GGUF_VERSION', 'only little-endian v2/v3 is supported')
            nt, nk = self.unpack('Q'), self.unpack('Q')
            if nt > max_tensors or nk > max_values or not nt:
                fail('GGUF_BUDGET', 'tensor/metadata count exceeds bounds or no tensors')
            self.metadata, keys = {}, set()
            for _ in range(nk):
                key = self.string(65535)
                if not key or not key.isascii() or key in keys:
                    fail('GGUF_METADATA', 'invalid or duplicate key')
                keys.add(key)
                kind = self.unpack('I')
                keep = key in ('general.name', 'general.architecture', 'general.file_type',
                               'general.quantization_version', 'general.alignment') or key.endswith('.block_count')
                keep = keep or (retain_kv_metadata and (key.startswith('llama.') or key in (
                    'tokenizer.ggml.model', 'tokenizer.ggml.pre', 'tokenizer.ggml.tokens', 'tokenizer.ggml.token_type')))
                if retain_kv_metadata and key in ('tokenizer.ggml.tokens', 'tokenizer.ggml.token_type'):
                    if kind != 9: fail('KV_VOCAB', 'token vocabulary/type must be arrays')
                    subtype, count = self.unpack('I'), self.unpack('Q')
                    if not 2 <= count <= 262144 or count > self.values_left:
                        fail('KV_VOCAB', 'vocabulary array budget exceeded')
                    if subtype != (8 if key.endswith('.tokens') else 5):
                        fail('KV_VOCAB', 'unexpected vocabulary element type')
                    value = [self.value(subtype, keep=True) for _ in range(count)]
                else:
                    value = self.value(kind, keep=keep)
                if keep:
                    self.metadata[key] = value
            alignment = self.metadata.get('general.alignment', 32)
            if type(alignment) is not int or not 1 <= alignment <= 1 << 20 or alignment & (alignment - 1):
                fail('GGUF_ALIGNMENT', 'alignment must be a bounded power of two')
            self.alignment = alignment
            self.tensors, names = [], set()
            for _ in range(nt):
                name = self.string(64)
                if not name or name in names:
                    fail('GGUF_TENSOR', 'empty or duplicate tensor name')
                names.add(name)
                nd = self.unpack('I')
                if not 1 <= nd <= 4:
                    fail('GGUF_DIMENSIONS', 'expected 1..4 dimensions')
                dims = [self.unpack('Q') for _ in range(nd)]
                code, offset = self.unpack('I'), self.unpack('Q')
                if code not in TYPES:
                    fail('GGUF_TYPE_UNSUPPORTED', f'{name}: type {code}')
                label, block, width = TYPES[code]
                if not all(dims) or dims[0] % block or math.prod(dims) > (1 << 63) - 1:
                    fail('GGUF_DIMENSIONS', f'{name}: invalid dimensions/block multiple')
                size = math.prod(dims) // block * width
                if offset % alignment or size > self.size or offset > self.size - size:
                    fail('GGUF_TENSOR_RANGE', f'{name}: invalid offset/length')
                self.tensors.append(dict(name=name, dimensions=dims, type_code=code,
                                         type=label, bytes=size, relative_offset=offset))
            self.data_offset = (self.file.tell() + alignment - 1) // alignment * alignment
            if self.data_offset > self.limit or self.data_offset > self.size:
                fail('GGUF_BUDGET', 'tensor directory exceeds metadata/file bounds')
            last = self.data_offset
            for t in sorted(self.tensors, key=lambda x: x['relative_offset']):
                t['file_offset'] = self.data_offset + t['relative_offset']
                end = t['file_offset'] + t['bytes']
                if t['file_offset'] < last or end > self.size:
                    fail('GGUF_TENSOR_RANGE', 'overlapping or truncated tensor data')
                last = end
            self.directory_sha256 = hashlib.sha256(self.read_at(0, self.data_offset)).hexdigest()
        except Exception:
            self.close()
            raise

    def take(self, n, *, skip=False):
        if n < 0 or self.file.tell() + n > min(self.limit, self.size):
            fail('GGUF_BUDGET', 'metadata exceeds file/byte limit')
        if skip:
            self.file.seek(n, 1)
            return None
        data = self.file.read(n)
        if len(data) != n:
            fail('GGUF_TRUNCATED', 'short metadata read')
        return data

    def unpack(self, fmt):
        return struct.unpack('<' + fmt, self.take(struct.calcsize('<' + fmt)))[0]

    def string(self, limit=1 << 20, *, keep=True):
        n = self.unpack('Q')
        if n > limit:
            fail('GGUF_BUDGET', 'string limit exceeded')
        raw = self.take(n, skip=not keep)
        if not keep:
            return None
        try:
            return raw.decode('utf-8')
        except UnicodeError:
            fail('GGUF_STRING', 'invalid UTF-8')

    def value(self, kind, *, keep=False, depth=0):
        self.values_left -= 1
        if self.values_left < 0 or depth > 8:
            fail('GGUF_BUDGET', 'metadata value/depth budget exhausted')
        if kind in SCALARS:
            v = self.unpack(SCALARS[kind])
            if keep and isinstance(v, float) and not math.isfinite(v):
                fail('GGUF_METADATA', 'nonfinite retained metadata')
            return v if keep else None
        if kind == 8:
            return self.string(keep=keep)
        if kind == 9:
            subtype, count = self.unpack('I'), self.unpack('Q')
            if count > self.values_left:
                fail('GGUF_BUDGET', 'array value budget exhausted')
            if keep:
                fail('GGUF_METADATA', 'scalar model metadata supplied as an array')
            if subtype in SCALARS:
                self.values_left -= count
                self.take(count * struct.calcsize('<' + SCALARS[subtype]), skip=True)
            else:
                for _ in range(count):
                    self.value(subtype, depth=depth + 1)
            return None
        fail('GGUF_METADATA_TYPE', f'unknown type {kind}')

    def read_at(self, offset, n):
        if offset < 0 or n < 0 or offset + n > self.size:
            fail('GGUF_TENSOR_RANGE', 'reference read outside file')
        data = os.pread(self.file.fileno(), n, offset)
        if len(data) != n:
            fail('GGUF_TRUNCATED', 'short reference read')
        return data

    def sha256(self, chunk=4 << 20):
        h = hashlib.sha256()
        for at in range(0, self.size, chunk):
            h.update(self.read_at(at, min(chunk, self.size - at)))
        self.check_unchanged()
        return h.hexdigest()

    def check_unchanged(self):
        if file_identity(os.fstat(self.file.fileno())) != file_identity(self.initial) or file_identity(self.path.stat()) != file_identity(self.initial):
            fail('GGUF_CHANGED', 'reference changed during analysis')

    def close(self):
        self.file.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
