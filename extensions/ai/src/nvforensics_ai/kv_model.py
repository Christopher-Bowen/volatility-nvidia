"""Read-only, bounded Llama layer-zero reference projection; no model execution."""
import math
import numpy as np
from .gguf import TYPES, fail

WEIGHTS = ('blk.0.attn_norm.weight', 'blk.0.attn_k.weight', 'blk.0.attn_v.weight')


def dequantize(raw, kind, columns):
    """F32/F16/Q4_0 only; Q4_0 low 16 nibbles precede high 16 nibbles."""
    if kind not in (0, 1, 2): fail('KV_TYPE', 'projection supports F32/F16/Q4_0 only')
    _, block, width = TYPES[kind]
    if columns <= 0 or columns % block or len(raw) % (columns // block * width):
        fail('KV_TYPE', 'invalid tensor row storage')
    if kind in (0, 1):
        out = np.frombuffer(raw, '<f4' if kind == 0 else '<f2').astype(np.float64).reshape(-1, columns)
    else:
        b = np.frombuffer(raw, np.uint8).reshape(-1, columns // 32, 18)
        scale = np.ascontiguousarray(b[..., :2]).view('<f2').astype(np.float64)
        q = b[..., 2:]
        codes = np.concatenate((q & 15, q >> 4), axis=-1).astype(np.int16) - 8
        out = (codes * scale).reshape(-1, columns)
    if not np.isfinite(out).all(): fail('KV_NONFINITE', 'nonfinite reference weights')
    return out


class LayerZero:
    def __init__(self, gguf, captured_weights):
        self.g = gguf; m = gguf.metadata; self.table = {t['name']:t for t in gguf.tensors}
        if m.get('general.architecture') != 'llama' or m.get('tokenizer.ggml.model') != 'gpt2':
            fail('KV_ARCH', 'initial decoder requires Llama with GPT-2 byte vocabulary')
        for key in ('embedding_length','attention.head_count','attention.head_count_kv','context_length','rope.dimension_count'):
            value = m.get('llama.'+key)
            if type(value) is not int or value <= 0: fail('KV_ARCH', 'missing/invalid '+key)
        self.e=m['llama.embedding_length']; self.nh=m['llama.attention.head_count_kv']
        heads=m['llama.attention.head_count']; self.hd=self.e//heads; self.dk=self.hd*self.nh
        self.context_length=m['llama.context_length']
        if self.e*self.dk*16>256<<20:fail('KV_BUDGET','dequantized projection weights exceed 256 MiB')
        if self.e%heads or heads%self.nh or self.hd%2 or not 2<=self.hd<=256 or not 1<=self.nh<=64 or self.e>16384 or self.dk>8192:
            fail('KV_ARCH','unsupported attention dimensions')
        if m['llama.rope.dimension_count']!=self.hd: fail('KV_ARCH','partial rotary dimensions unsupported')
        self.eps=m.get('llama.attention.layer_norm_rms_epsilon');self.base=m.get('llama.rope.freq_base')
        if any(type(x) not in (int,float) or not math.isfinite(x) for x in (self.eps,self.base)) or not 0<self.eps<1 or self.base<=1:
            fail('KV_ARCH','invalid RMS/RoPE parameters')
        allowed_rope={'llama.rope.dimension_count','llama.rope.freq_base','llama.rope.scaling.type','llama.rope.scaling.factor'}
        if any(k.startswith('llama.rope.') and k not in allowed_rope for k in m):fail('KV_ARCH','unsupported RoPE metadata')
        if m.get('llama.rope.scaling.type','none')!='none' or m.get('llama.rope.scaling.factor',1)!=1:
            fail('KV_ARCH','scaled RoPE unsupported')
        if any(m.get(k,0) for k in ('llama.expert_count','llama.attention.use_kq_norm')):
            fail('KV_ARCH','unsupported architecture variant')
        allowed={'blk.0.attn_norm.weight','blk.0.attn_q.weight','blk.0.attn_k.weight','blk.0.attn_v.weight','blk.0.attn_output.weight'}
        if any(t.startswith('blk.0.attn_') and t not in allowed or 'rope_freq' in t for t in self.table):
            fail('KV_ARCH','bias, extra norm, scaled weights or frequency tensors unsupported')
        self.tokens=m.get('tokenizer.ggml.tokens');self.token_types=m.get('tokenizer.ggml.token_type')
        if not isinstance(self.tokens,list) or not isinstance(self.token_types,list) or len(self.tokens)!=len(self.token_types):
            fail('KV_VOCAB','missing complete vocabulary/type arrays')
        self.vocab=len(self.tokens)
        emb=self.table.get('token_embd.weight')
        if not emb or emb['dimensions']!=[self.e,self.vocab] or emb['type_code'] not in (0,1,2):
            fail('KV_ARCH','unsupported embedding matrix')
        self.emb=emb;self.rb=emb['bytes']//self.vocab
        self.weights={}
        for name in WEIGHTS:
            t=self.table.get(name);expected=[self.e] if name==WEIGHTS[0] else [self.e,self.dk]
            if not t or t['dimensions']!=expected or len(captured_weights[name])!=t['bytes']:
                fail('KV_WEIGHT','projection shape mismatch')
            self.weights[name]=dequantize(captured_weights[name],t['type_code'],self.e)
        self.norm=self.weights[WEIGHTS[0]][0];self.wk=self.weights[WEIGHTS[1]];self.wv=self.weights[WEIGHTS[2]]
        bs=list(range(33,127))+list(range(161,173))+list(range(174,256));cs=bs[:];n=0
        for b in range(256):
            if b not in bs:bs.append(b);cs.append(256+n);n+=1
        inverse={chr(c):b for b,c in zip(bs,cs)};self.pieces=[]
        for token,kind in zip(self.tokens,self.token_types):
            if kind in (2,3,4):self.pieces.append(token.encode('utf-8'))
            elif kind==1:
                try:self.pieces.append(bytes(inverse[ch] for ch in token))
                except KeyError:fail('KV_VOCAB','unrepresentable ordinary token byte; no replacement guessing')
            else:fail('KV_VOCAB','unsupported token type')

    def rows(self, first, last):
        if not 0<=first<last<=self.vocab:fail('KV_TOKEN','embedding row outside vocabulary')
        return dequantize(self.g.read_at(self.emb['file_offset']+first*self.rb,(last-first)*self.rb),self.emb['type_code'],self.e)

    def normalized(self, rows):
        return rows/np.sqrt(np.mean(rows*rows,axis=1,keepdims=True)+self.eps)*self.norm

    def project_ids(self, ids, kind='v'):
        x=np.vstack([self.rows(int(i),int(i)+1) for i in ids])
        return self.normalized(x) @ (self.wv if kind=='v' else self.wk).T

    def text(self, ids):
        b=b''.join(self.pieces[int(i)] for i in ids)
        return dict(utf8=b.decode('utf-8','replace'),bytes_hex=b.hex(),utf8_valid=_valid_utf8(b))


def _valid_utf8(b):
    try:b.decode('utf-8');return True
    except UnicodeDecodeError:return False
