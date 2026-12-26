# linux.nvidia.dump — a range out of the images into a file

Reads a range of a GPU VA space (through its page tables) or of the framebuffer out of the images, through the same
layers the other plugins use (`NvidiaGMMULayer` → `NvidiaFBLayer` / the kernel's physical layer), so every byte
written was acquired and mapped. A range that touches an unmapped VA, an untranslated SYS page or an unacquired FB
byte is refused with the reason; `--pad` writes zeros there and lists each padded piece, so a padded file is never
mistaken for content. A `--pdb` is refused when no VA space has that PDB, or when the space's record does not give its
big-page size. A numeric PDB shared by different apertures cannot select a space. If blocks naming
the same root disagree on the page size, Dump refuses the VA request before creating a file, even
with `--pad`. Raw framebuffer offsets do not depend on a PDB.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" linux.nvidia.dump.Dump \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0" \
    --pdb 0x1234000 --va 0x200000000 --size 0x100000
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" linux.nvidia.dump.Dump \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0" --fb 0x10000000 --size 0x200000
```

Shared options: host, rm, vram.

## Options

| option | what |
|---|---|
| `--pdb` | the VA space (its PDB, hex); needed for `--va` |
| `--va` | GPU virtual address (hex) to start at; exactly one of `--va` and `--fb` |
| `--fb` | framebuffer offset (hex) to start at |
| `--size` | bytes to read (hex or decimal; required, positive) |
| `--pad` | zero-fill what cannot be read instead of refusing; every padded piece is listed |

## Columns

| column | basis | meaning |
|---|---|---|
| `Item` | inferred | `file` (the file written), `from` (bytes read from one target layer), `padded` (a zero-filled piece) |
| `Detail` | inferred | the file name, the layer name, or "zeros (not mapped or not acquired)" |
| `Address` | inferred | the range start (`file`, `from`) or the padded piece's start |
| `Bytes` | inferred | bytes written, read from that layer, or padded |
| `SHA256` | inferred | the file's sha256 (`file` row) |

Unknown: nothing unread is written as content; without `--pad` the run refuses.

## Files

| file | when | what |
|---|---|---|
| `nvidia_dump_<pdb>_va<va>_<size>.bin` | `--va` | the VA range (hex, no `0x`) |
| `nvidia_dump_fb<offset>_<size>.bin` | `--fb` | the FB range |
