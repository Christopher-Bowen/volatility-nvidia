# Check a synthetic GPU memory map

These files describe one fictional GPU client with no resources. All names, paths
and addresses are invented. The validator reads only the JSON, so you need no GPU
or memory images.

After installation, run each command from the source root.

```sh
nvf-map-check validate examples/synthetic/valid.json
```

The command prints `examples/synthetic/valid.json: valid` and exits with status 0.

```sh
nvf-map-check validate examples/synthetic/invalid.json
```

The second map omits only the top-level `version` field. Expect exit status 1
and the diagnostic `$: missing 'version'`. The version inside `producer`
identifies the tool and cannot supply the map's schema version.

Passing this check confirms the structure of a map. It cannot establish the
accuracy of a memory reconstruction or a process association.
