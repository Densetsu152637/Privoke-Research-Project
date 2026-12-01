# SR01 CURRENT config format repair

This package changes only the runtime retention preflight's JSON-content comparison.
The existing main64/guard16 requirement, authenticated reference, optimizer, gates,
fingerprints and publication behavior remain in place. There is no default filling
or type coercion. Both policy IDs use the same check.

The accepted diagnosis found that the updater's `indent=2` artifact write changed
config whitespace. Go's `json.RawMessage` retained it and the parameter server
returned it as `model_config`. The old preflight compared that string with compact
JSON. Sealed metadata has 362-byte compact and 580-byte pretty representations
with identical canonical JSON content. The repair parses string JSON objects,
rejects duplicate keys at every level, malformed/nonobject input and nonfinite
values, then compares canonical strings. JSON bool/int and int/float distinctions
remain strict. Errors retain the existing safe message.

Run the bounded source-contract regression from the repository root:

```powershell
C:/Python313/python.exe -B evaluation/results/iterative_fuzzer_20261011/train-sensitive-retention-config-repair/check_preflight.py
```

The stdlib harness extracts the exact production helper and entire training
preflight function, plus only the new five-test class. Release authentication,
capability probe, stream/cache and the immediate following stage are stubs.
Successful configs reach a sentinel before any model arithmetic; invalid configs
and row counts must fail before it. Heavy imports and thread starts are blocked.
This establishes source-contract behavior, not actual image/import compatibility,
model training, semantic execution, margin parity or benefit. Host grpc is absent;
the unrelated full runtime suite is not run. There are no dependency installs,
Docker operations, RPCs or image builds in this milestone.

Pilot04 remains HALTED: eleven attempts, ten whole audits (two accepted, eight
rejected) and one unknown. Its unknown fit is not replayed or reclassified. Prior
snapshots and evidence are immutable. The repaired numerical route remains
unvalidated and numerical release remains false. Root owns independent review and
any later packaging or fresh experiment authorization.

The maintained paper's SR01 methods passage does not assert config byte-format
identity or this transport detail; its objective/gate equations and historical
claims are not changed by this repair. The paper is inspected and left unchanged.
