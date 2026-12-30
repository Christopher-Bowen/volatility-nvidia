# NVIDIA AI allocation and tensor analysis

Optional offline analysis using core GPU maps, saved RAM/VRAM and an explicitly supplied GGUF model.
General allocation inventory, exact byte matching, runtime-object recognition, token-candidate
recovery and supplied-sequence replay are separate operations with different evidence requirements.

## Install

From the repository root in a Python 3.10+ virtual environment:

```sh
python -m pip install . ./extensions/ai
vol --offline -p "$(nvf-ai-paths)" -h
```

Core 1.0.2 or later supplies the shared helpers and dependencies. The published core-only v1.0.1
archive does not contain them. Adapters are `linux.nvidia_ai.inventory.Inventory`,
`linux.nvidia_ai.reference.Reference`, `linux.nvidia_ai.ggml.Ggml`,
`linux.nvidia_ai.kv.Membership`, `.Recover` and `.Replay`.

## Workflow

Use a restricted case directory outside the source tree and new output filenames. The manifest
must match the one recorded by the core map. For PCI-labelled input, use `--gpu-data gpu-data.json`
instead of `--vram-manifest manifest.json`. Paths below stand for your own captured evidence.

```sh
nvf-ai-inventory map.json.gz --output allocations.json
nvf-ai-match map.json.gz --gguf model.gguf --vram-manifest manifest.json --output matches.json
nvf-ai-ggml map.json.gz --ram ram.lime --kernel-isf kernel.json \
    --vram-manifest manifest.json --output tensors.json
nvf-ai-kv membership map.json.gz --ggml-report tensors.json --matches matches.json \
    --gguf model.gguf --ram ram.lime --kernel-isf kernel.json \
    --vram-manifest manifest.json --output membership.json
nvf-ai-kv recover map.json.gz --ggml-report tensors.json --matches matches.json \
    --gguf model.gguf --ram ram.lime --kernel-isf kernel.json \
    --vram-manifest manifest.json --output candidates.json
```

Inventory lists all reported allocations; it does not identify AI workloads by process name.
Matching requires full tensor-byte equality with the supplied GGUF, within copied allocation spans.
`nvf-ai-match --plan-only` validates inputs and reports scan scope without reading raw VRAM.
Matching a reference does not prove model execution or uniquely identify a model sharing those bytes.

GGML recognition requires an explicitly supported runtime build, captured ELF identity, mandatory
code fingerprints and agreement of every readable immutable page. Missing optional pages remain
reported. It walks context arenas and contiguous tensor objects and joins device pointers to one
unambiguous process-associated allocation. GPU reads at this stage are endpoint samples, not a full
tensor-content comparison. Unsupported builds/layouts remain unresolved.

The bundled application profiles target Ollama 0.18.2 Linux x86-64 builds identified by their exact
build IDs and hashes, not every installation with that version string. `--profile` and
`--owner-profile` select explicit JSON profiles. Host recognition currently requires four-level
x86-64 paging. These application profiles do not replace the separate NVIDIA driver profile.

KV membership revalidates the model/context/cache graph, layer roots, used-cell state, sequence
membership and positions. Recovery then searches the reference vocabulary and bounded rotary
positions independently of sequence metadata before reconciling the results. It supports a narrow
Llama layer-zero, single-stream, unshifted F16 cache with unscaled RoPE and compatible F32/F16/Q4_0
reference projections. Other layouts, transformations or owner builds are refused.

`--position-limit` bounds the search (default: reference context length). Error/margin thresholds
are experimental numerical acceptance rules, not statistical confidence. Zero/nonfinite cells,
ambiguous matches, position collisions and membership gaps remain explicit. Captured membership
does not prove an active request, allocator lifetime or a complete conversation. Structurally
intact stale graphs and non-atomic acquisition remain possible.

## Supplied-sequence consistency

Replay performs no independent token recovery. Its additional `--sequence sequence.json` input
has this form (substitute known values for your case):

```json
{"sequence": [{"cell": 0, "token_id": 1, "position": 0}]}
```

Run `nvf-ai-kv replay` with the same common inputs as recovery and that sequence. Its output is
forward-projection consistency, separately labelled from blind recovery and runtime membership.
Use each command's `--help` for read, item and work limits. Exceeding a limit is a refusal, not absence.

## Provenance and handling

Profiles record source hashes, ABI layouts and executable fingerprints. The GGML profile's original
probe-input hash for `ggml.h` includes one extra trailing newline; the canonical upstream source
hash is recorded separately. No runtime binaries, model weights or captures are distributed.
Source references and third-party terms are in [NOTICE](NOTICE); original work is covered by
[LICENSE](LICENSE). Keep reports, token candidates, file paths and memory bytes with the case.
