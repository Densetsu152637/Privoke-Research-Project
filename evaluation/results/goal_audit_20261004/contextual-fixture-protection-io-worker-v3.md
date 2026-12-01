# Contextual fixture protection I/O worker v3

- Commit: `3c79d5ba18b5753a8d11a39ff19b575bb0e8e273` on `codex/contextual-fixture-protection`, parent `a55b31a0ab0ebe62492ac95867629f14247e002f`.
- Scope: only `evaluation/privoke_eval/contextual_fixture_protection_io.py` and `evaluation/tests/test_contextual_fixture_protection_io.py` changed.
- Source attestation now derives module-level function and class bindings from the bounded trusted source, then checks each corresponding live function, method, and property accessor against the compiled source. It rejects missing bindings and foreign callables/classes while leaving dataclass-generated methods outside the source-defined binding set.
- Synthetic regressions cover replacement by a foreign function, callable object, and class; deletion of a required function; replacement of a class method; and real capture/snapshot and descriptor-bound output substitution boundaries without mocking the attested builder or publication primitives.
- Validation: focused I/O plus pure-validator unittest run passed (25 tests; 10 POSIX/Windows-ACL gated cases skipped on this Windows host); AST syntax checks passed; `git diff --check` passed. Linux/Docker execution remains for root. No fixture, rubric, review, protected key, dataset, model, or final example was read.
- Tracked-file raw/canonical-LF SHA-256: adapter `c0321127e2b74733b1c5f4c582951fd3140ccc9fdbadf61880d8f61bbbaf12e5` / `dcef43068280a1467a142bf59de4f72b29290995bea8f6fc8baf949560dfee21`; tests `dafa8db53b709ed747d603e7518e5b9772c0488b5f828949cdeee7f5aff741c3` / `8b85e0ae82cfb1e648d10105b6086163bcb8bea57540658d0dd82bbcc934638a`.
- Worktree status after commit: clean.
