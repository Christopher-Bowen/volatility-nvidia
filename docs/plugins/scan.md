# linux.nvidia.scan — NVOC objects in physical memory, against the RM walk

RM's objects found in physical memory by their NVOC type information, compared with the RM walk (the pslist/psscan
pattern). The nvidia module's own symbol table names every NVOC class def; each class def's castinfo gives every
relative's RTTI; the ISF gives each class's `__nvoc_pbase_*` members. The scan reads the whole physical layer for
8-byte-aligned words equal to a class's own RTTI address, then checks each: `rtti k/n` (every relative's RTTI at its
offset) and `pbase k/m` (every ancestor pointer names the object). Each found object is listed by the walk or not;
each listed object found or not. Copies and `va-unmapped` objects are counted apart, never matched. Nothing here
feeds the map.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.scan.Scan \
    --nvidia-profile "$PROFILE" --base "$BASE" --json > "$OUT/scan.csv"
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.scan.Scan \
    --nvidia-profile "$PROFILE" --base "$BASE" --summary
```

Reads: RAM only. Refused before any read when the walk's or the scan's layout breaks
(`nvforensics.layout.READERS["scan"]`); refused when the module list has no nvidia module or no class reads.
`SCAN_DIRECT_MAP_UNKNOWN` when `page_offset_base` cannot be read; `SCAN_LISTED_NOT_FOUND` for each listed object not
found, with what is at its address.

Shared options: host, rm.

## Options

| option | what |
|---|---|
| `--summary` | one row per class instead of one per object |
| `--all` | also list anchor-only hits (not objects) |
| `--json` | also write `nvidia_scan.json` |

## Columns

| column | basis | meaning |
|---|---|---|
| `Object` | inferred | the object's kernel address (from its pbase pointers); `0x0` for an anchor-only hit |
| `Phys` | observed | where the anchor is, physical |
| `Class Name` | observed | the NVOC class whose RTTI the anchor equals |
| `ClassID` | observed | its class id |
| `Size` | observed | the class's size |
| `State` | inferred | `intact` (every RTTI and pbase checks), `damaged`, `rtti-only`, `anchor-only` |
| `Where` | inferred | `copy` (its address maps elsewhere), `va-unmapped` (maps nowhere), or `-` |
| `RTTI` | inferred | relatives' RTTIs found / expected |
| `PBase` | inferred | ancestor pointers naming the object / expected |
| `Listed` | inferred | `client`, `resource` (the walk lists it), `no`, or `-` (not comparable: scope other, or a copy) |
| `Handle` | observed | the object's own handle (resource ref or client) |
| `Client` | observed | its RsClient |
| `PID` | observed | a client's pid |
| `Name` | observed | a client's name |
| `Note` | inferred | for an unlisted object, a factual label (`ref back, client listed`, `client, not active`, …): never "freed" or "hidden" |

## Columns (--summary)

| column | basis | meaning |
|---|---|---|
| `Scope` | inferred | `client`, `resource` or `other` |
| `Found` | inferred | anchors that are objects |
| `Intact` | inferred | of those, intact |
| `Damaged` | inferred | damaged |
| `RttiOnly` | inferred | rtti-only |
| `Copies` | inferred | copies |
| `VaUnmapped` | inferred | va-unmapped |
| `AnchorOnly` | inferred | anchor-only hits |
| `ListedFound` | inferred | listed by the walk and found |
| `NotListed` | inferred | found, not listed |
| `ListedNotFound` | inferred | listed, not found |

(`Class Name` and `ClassID` as above.)

Unknown: an anchor-only hit has no object address (`0x0`) and its RTTI count is over the bytes read for it; a handle,
client, pid or name the object does not give is `0x0`, `0` or empty; `-` where Listed or Where does not apply.

## Files

| file | when | what |
|---|---|---|
| `nvidia_scan.json` | `--json` | `nvforensics-scan/0.2`: class-table notes and anomalies, scan stats, per-class comparison, every unlisted object with its facts (a Memory object's descriptor and where its pages lie), copies, `va-unmapped` objects, every listed object not found |
