# linux.nvidia.clients — one row per RM client

Who each RM client is, what it holds and whose allocations it references.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.clients.Clients \
    --nvidia-profile "$PROFILE" --base "$BASE"
```

Reads: RAM (the RM walk, `nvforensics.vol.rmwalk`; names from the tag's generated tables).

Shared options: host, rm.

## Options

None of its own.

## Columns

| column | basis | meaning |
|---|---|---|
| `Client` | observed | the client handle (hClient) |
| `PID` | observed | `RmClient.ProcID` (the thread-group id) |
| `Process` | inferred | that TGID's current leader comm from Volatility's task list; `(exited)` when absent; no process-start-time/lifetime match |
| `Thread` | observed | `RmClient.name`: the comm of the thread that created the client |
| `Refs` | inferred | resource references the walk found under the client |
| `FBMEM` | inferred | FBMEM resource-reference byte sum, potentially including duplicates, suballocations and views; not unique physical capacity |
| `SYSMEM` | inferred | the same reference sum for SYSMEM |
| `VIRTUAL` | inferred | the same reference sum for VIRTUAL |
| `OtherBytes` | inferred | the same for every other address space |
| `AliasOf` | inferred | `client:n` for each client that owns (RM's `Memory.isMemDescOwner`) FB allocations this client holds by dup, with how many (`nvforensics.allocation.aliases`) |
| `RmClient` | observed | the RmClient object's kernel address |

Unknown: `(exited)` for a gone process; an aperture the walk could not read is counted in no column.

## Files

None.

Use the allocation records and the framebuffer partition/overlap checks for physical accounting. RM creation names
and current TGID labels can differ without proving PID reuse; neither carries process lifetime identity.
