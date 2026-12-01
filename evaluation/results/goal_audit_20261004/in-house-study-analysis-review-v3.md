# In-house study analysis independent review v3

Verdict: **CLEAR for pure structural-helper source** at `6afd97df5e9bb0e5852fde6bea99aadd69a71bbe`, parent `745495ed7ce6ba33a820d1fa49e36999bece8f15`, branch `codex/in-house-study-analysis`. Exact tip and clean worktree checked before and after validation. Full narrow two-file correction diff reviewed against immutable V2 BLOCK receipt `f9888101a8b835f796a379b22b57e828ed3cc26d7fe916d992e63fde90b8d40c`; V1/V2 receipts remain unchanged.

## Remaining finding closed

`evaluation/privoke_eval/in_house_study_analysis.py:477–480` now requires APPLIED/ABSENT observed semantic findings to commit to the exact empty-list digest, SHA256(b'[]') `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`. PRESENT still compares observed findings to raw trace/source findings; NOT_RUN still retains the precise regex-BLOCK shortcut and null loaded/numeric fields. Actual runtime `extension/client-runtime/src/pipeline.py:333–338` returns statusOK and empty tuple on ABSENT. `hosting/grpc_server.py:352–358` serializes execution results as a list, giving empty results[], while its trace retains raw semantic results separately. The existing contextual live verifier also requires raw-or-empty exact retained results. Canonical UTF8 JSON[] therefore matches this structural producer boundary. No status, probability, threshold or policy relaxation introduced. Unreachable post-verifier return removed.

## Validation actually performed

- `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_study_analysis.py -v`: **16 PASS,0 SKIP**,14.545s, Python3.13.2/NumPy2.4.1.
- Additional public full-size synthetic collection: all8 arms,32 checkpoints,2000 balanced validation rows per checkpoint; selected live input16,000 rows. Included genuine NOT_RUN regexBLOCK, inclusive threshold1.0 PRESENT at probability1.0, and ABSENT below threshold with canonical empty findings. Public verify_selected_live_validation returned projection_live_parityTrue,8verified arms,2000rows and test_authorizedFalse.
- Independently computed hashlib.sha256(b'[]') matched the module constant. Public verifier rejected four separately corrupted collections: ABSENT findings replaced by raw ordinary semantic hash; ABSENT findings replaced by unrelated hash; PRESENT observed findings replaced by empty hash; NOT_RUN fabricated probability0.0. Identity/row/threshold/error/summary checks remain exercised by the16-test suite. No actual model or RPC invoked.
- Two-file AST parse and corrective git diff --check PASS. AST comparison against745 confirmed nine unchanged functions: _select_joint_validation, _select_one_arm, _thresholds, _project, _paired_bootstrap, _analyze_paired_endpoint, _validate_trace, _validate_row and _validate_outcome. V2 independent256candidate/8rankings and2000draw/all12mixed-component interval proofs remain valid for these unchanged functions; no redundant full bootstrap replay was performed here.

## Source bindings and limits

Module raw/canonicalLF SHA256: `f0c8585d003540f0b16028a5a4e32444376ab0f8cabc4204174c32106ec0d61a`.
Tests raw/canonicalLF SHA256: `66d2242390d2c7bb865865a8be2fa92ac5bb02afe75a18857a0d0e04981a2bad`.
Handoff v3 rawSHA256: 36f14dde46da10544e0031c99ad06c4e3e1aa51317722c5afa4b6382364a4154.
Programme plan LF `2dcaa5f98e3f8075bc11c7a2025b7e6e853a860819b9123f8fd319851b3dacbd` and clean protocol LF `3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf` remain the V2-bound requirements. Only the two assigned source/test paths changed in this correction.

No remaining consequential source finding within this focused scope. Inputs remain preauthenticated structured claims: this clearance does not authenticate raw artifacts, datasets, model identities, source/label/protection receipts or operator trust, and does not authorize fitting/test access. Root owns integrated Linux/Docker validation, raw evidence consumers and all study gates. No actual data/keys/fixtures/models/final, Docker/network/live services or tracked-source/Git mutations accessed/performed. No performance, human-label agreement, deployment/default promotion or90/90 claim. Token telemetry unavailable; review writes stopped.
