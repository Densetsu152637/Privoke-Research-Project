# Stable branch ancestry integration worker log

Starting HEAD: 16095e62d2b2f286977e87126a1c17ff468dc8e1
Starting tree: fdf050e41856a97eaf463dff792a585611b0c317
Target: integrate the 29 remaining stable refs in the previously reviewed order. Every merge must preserve this exact tree; stop on any substantive change or unclear conflict. Current root authorizes this serial integration; root owns final review.


### Order 9: refs/heads/codex/external-pii-fitting

- Tip: 1d2d5192d40eca42f498bd0dadc4ab07c64f1992; merge base: 945e1a4cb32e7311f828166792231199045e6edd.
- Result: aba20edcc844dcfe9d5542fa42046ebcde11c79d; parents: 16095e62d2b2f286977e87126a1c17ff468dc8e1 and 1d2d5192d40eca42f498bd0dadc4ab07c64f1992.
- Clean merge; no path changes or conflicts. git write-tree equaled the starting tree fdf050e41856a97eaf463dff792a585611b0c317.


### Order 10: refs/heads/codex/external-pii-preparation

- Tip: a071af33d1c69e988df5cda5031c8d24ca5d00b9; merge base: 945e1a4cb32e7311f828166792231199045e6edd; git cherry: +0 / −4.
- Result: 8a209e3fea8175df5101ba359c584e1b721e9897; two parents, previous root and exact tip.
- Clean tree-identical merge; no conflicts or changed paths. write-tree matched fdf050e41856a97eaf463dff792a585611b0c317.


### Order 11: refs/heads/codex/external-pii-summary

- Tip: 85f62965751d63f6ec46bd202c5ce143acb6e63d; merge base: fe515226c4a463e5f4ecedd26ac315cab66e4370; git cherry: +0 / −1.
- Result: 558c39044fbc1873d4457cdde1177c2e7afbbb41; two-parent normal merge.
- Clean tree-identical merge; no conflicts or changed paths. write-tree matched fdf050e41856a97eaf463dff792a585611b0c317.

### Order 12: refs/heads/codex/telemetry-scope-review

- Tip: b88e92506e6a8891d513e6bb657b62bec31f76e5; merge base: d1e7e3ca77eaef9101907e9082fee3bc0dcbf766; git cherry: +0 / −1.
- Result: 0cebfce7e765285fb4facb97ee4de7bc7bef3ba4; two-parent normal merge.
- Clean tree-identical merge; no conflicts or changed paths. write-tree matched fdf050e41856a97eaf463dff792a585611b0c317.

### Order 13: refs/heads/codex/advpii-structural-docs

- Tip: 07b2572670bdca4c75a39804d8594982d3656d20; merge base: 1f592a713caba4ae4d52e9a51af3c6c0be58f169; `git cherry`: +0 / −1.
- Result: b673b19edeb65bab2ae688b2de59811ed63e1790; parents: 0cebfce7e765285fb4facb97ee4de7bc7bef3ba4 and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 14: refs/heads/codex/clean-augmentation-docs

- Tip: 75b8be8a33e426585eaf8e35747f84982c1d98e3; merge base: e85c91017f4b3357ab8b4334720c5e27719bd676; `git cherry`: +0 / −2.
- Conflict: `docs/PII-dataset-analysis.md`. The incoming text described an earlier metadata-only/preflight stage. Current HEAD had later verified full structural/protection scan status and corrected scope. Retained the newer content after confirming no incoming unique changes; pre-merge HEAD blob and resolved index blob both `dc7fa4192bd2e88ec6150b58652afb70e8228f64`.
- Result: af6e45d2fb6296e359d35162588bedddad9322b2; parents: b673b19edeb65bab2ae688b2de59811ed63e1790 and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 15: refs/heads/codex/contextual-regression-fixtures

- Tip: 8c8697212962032a28697c6924de3bff36711792; merge base: b7dec18b0df97129f6b1e3d6447a09e40cec725c; `git cherry`: +0 / −1.
- Result: d41d5c56bf38dab9facd9886fc167c61a4e5f54b; parents: af6e45d2fb6296e359d35162588bedddad9322b2 and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 16: refs/heads/codex/external-pii-docs

- Tip: eadc78784a747fcda8b0f4baf7b23872a9d1ae05; merge base: b7dec18b0df97129f6b1e3d6447a09e40cec725c; `git cherry`: +0 / −1.
- The first no-commit merge stopped with conflicts in `docs/PII-dataset-analysis.md`, `docs/README.md`, and `evaluation/README.md`; it was not committed. Incoming content was the earlier pre-fit plan/status. Current root text contained completed source preparation, offline/runtime evidence, and current index entries, superseding that status. I reviewed each file and retained the current root blob exactly: `dc7fa4192bd2e88ec6150b58652afb70e8228f64`, `239c08ce851dd065befd61d8834c6e5c1d945dd4`, and `dc4c44d157ca910fe513834fbb9cfc22d3a35f73`, respectively. Each resolved index blob equaled its pre-merge HEAD blob; no unique incoming intent was lost.
- Result: b47b46624f0f11ba23026c6ba6ee90677df6dd88; parents: d41d5c56bf38dab9facd9886fc167c61a4e5f54b and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 17: refs/heads/codex/external-pii-rpc

- Tip: af4f18f6d80ce7ea52c222f4171b543f7e1cad9e; merge base: 8097b65f641df734128fd96f002d42e7b3b6d0df; `git cherry`: +0 / −2.
- Conflicts: `evaluation/evaluate-external-pii.py` and `evaluation/tests/test_external_pii_rpc.py`. Incoming files were older versions; HEAD contains later source-revision and prepared-fit binding, dynamic generated-stub loading/safe setup errors, fit preflight receipt support, and corresponding tests. Retained HEAD after reviewing both files; incoming unique intent was superseded. Pre-merge/resolved blobs match exactly: scorer `114526138c80d5f02f450216d5733bce64cb52e3`; test `64ba887d4d7023638b06472e9b75e598ae7b962e`. The protocol auto-merged with no tree change.
- Result: 8157a81b1e5e1c3345f4bb480fc0093cc950a139; parents: b47b46624f0f11ba23026c6ba6ee90677df6dd88 and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 18: refs/heads/codex/external-source-audit

- Tip: 0256b26c2a8260a5817dca94896a8e25aa0560df; merge base: 945e1a4cb32e7311f828166792231199045e6edd; `git cherry`: +0 / −2.
- Result: 1fa4c9e588cca01da1abfe7933d68d4a9ce8c0eb; parents: 8157a81b1e5e1c3345f4bb480fc0093cc950a139 and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.


### Order 19: refs/heads/codex/text-representation-control

- Tip: 113a9edf40e4c33e30b1568ec8a1f270b18e58da; merge base: ade0d6c7e10380f211f61d4df0137e653ee5bc32; git cherry +0 / -1.
- Result: bd2344d1482dca4cccb322a2bf18657b602d0489; parents: 1fa4c9e588cca01da1abfe7933d68d4a9ce8c0eb and exact tip.
- Clean tree-identical merge; no conflicts or changed paths. write-tree matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.


### Order 20: refs/heads/codex/external-pii-protocol-amendment

- Tip: 1b59be05c0155bfbea0f5e26d4546122e746da15; merge base: b67a9455747f9cf68dc82bb3537ca00138bf0e6a; `git cherry`: +0 / −1.
- The first merge stopped with conflicts in `docs/PII-dataset-analysis.md`, `docs/README.md`, and `evaluation/README.md`. The incoming branch recorded an earlier pre-fit/pending state; current HEAD contains later completed preparation, fit, and runtime evidence. Reviewed and retained current HEAD content in all three files, with exact blob equality (`dc7fa4192bd2e88ec6150b58652afb70e8228f64`, `239c08ce851dd065befd61d8834c6e5c1d945dd4`, `dc4c44d157ca910fe513834fbb9cfc22d3a35f73`). The protocol auto-merged without net tree change.
- Result: 8afb10370104e3dafda799309a2b17aa0d65140d; parents: bd2344d1482dca4cccb322a2bf18657b602d0489 and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 21: refs/heads/codex/external-pii-results

- Tip: 6e493262384b0256502f18b041fd1c3ae9884428; merge base: bb02e33053afab755a57c6b7c26b73636470ef72; `git cherry`: +0 / −1.
- Conflicts: `docs/PII-dataset-analysis.md`, `docs/README.md`, and `paper/research/data-expansion-ledger.md`. Incoming text described older interim preparation/pending status and omitted later AdvPIIBench scan evidence. Current HEAD held completed evidence and updated status. Reviewed and retained current HEAD blobs; pre-merge/resolved values match exactly: `dc7fa4192bd2e88ec6150b58652afb70e8228f64`, `239c08ce851dd065befd61d8834c6e5c1d945dd4`, `4f2de3aec34cbad939cfe4feff8c15f9bdb51728`. Evaluation README auto-merged without net changes.
- Result: a0aa48fbb47ede441910bdb93846e2c6b63db7c9; parents: 8afb10370104e3dafda799309a2b17aa0d65140d and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 22: refs/heads/codex/representation-probe

- Tip: 9c6cd47a73a937c89b879d98e08fa650d7bdb45f; merge base: f943dfc3a468b112dc92059f44c814012e133848; `git cherry`: +0 / −7.
- Result: bbc55ef3457fbc3f1a114ca846b9786ecda528ad; parents: a0aa48fbb47ede441910bdb93846e2c6b63db7c9 and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 23: refs/heads/codex/cascade-runtime-docs

- Tip: 29dbb92f242059b53511eda54d15e663049f5b6d; merge base: f9163b2210b6a28ff6201f2cc3c01bed69ade025; `git cherry`: +0 / −1.
- Result: e70131056e21e859abb44cac2eeba4fc950b7bb3; parents: bbc55ef3457fbc3f1a114ca846b9786ecda528ad and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 24: refs/heads/codex/clean-augmentation-native

- Tip: f5dd92521026f9b676d692377cc5533317d0019f; merge base: 3a33a7dcb95bab02b3abb21b5c6f33c0a4daf4ea; `git cherry`: +0 / −4.
- Result: 6291d39e43e37c6ef67430ce9bc2bfe82a28090a; parents: e70131056e21e859abb44cac2eeba4fc950b7bb3 and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 25: refs/heads/codex/clean-augmentation-protection

- Tip: 12755a093da4aa98622cac881842973adc287e54; merge base: 922505f47a7c03c48e743cc7eb631a3ea1e9e27a; `git cherry`: +0 / −4.
- Result: a06296ced9a17aaae57a7973d4a42cc2488157be; parents: 6291d39e43e37c6ef67430ce9bc2bfe82a28090a and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 26: refs/heads/codex/contextual-cascade-results

- Tip: ec6fc9e960ccb0048d523a00153ac553d7f343a6; merge base: 1fcfbd52573afe69771ffa82c218df9a1d5214fd; `git cherry`: +0 / −5.
- Conflicts: `docs/PII-dataset-analysis.md`, `docs/README.md`, `docs/contextual-cascade-results.md`, `evaluation/PROGRESS.md`, and `paper/research/claims.md`. The incoming documentation predates the residual bound, later completed AdvPII structural scan, and updated claims. Reviewed all five conflicts and retained the current root versions; incoming patches were already represented. Each resolved blob equals pre-merge HEAD: `dc7fa4192bd2e88ec6150b58652afb70e8228f64`, `239c08ce851dd065befd61d8834c6e5c1d945dd4`, `c2bcd76a714193995d27845d2de1b55c2e97bb9e`, `b66d1f69af6b164a2c57c6da3c2475ef108fd80b`, `79ffe5255fef8a5606f04939d8b2b0fafd24a6ba`.
- Result: 328f89b0bc6f91f7625424ea868b197a9a3c370b; parents: a06296ced9a17aaae57a7973d4a42cc2488157be and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 27: refs/heads/codex/contextual-cascade-study

- Tip: 1e16c7381afd4843dbbfdd6509775751e728129f; merge base: 9998e8986c7924223ea4598cb1ba683e32ade0ba; `git cherry`: +0 / −3.
- Conflicts: `evaluation/evaluate-contextual-cascade.py` and `evaluation/tests/test_contextual_cascade.py`. Incoming versions were older add/add files; current HEAD includes float32 transport identity, optional evidence handling, strict regex-shortcut and execution guards, selected-validation parity checks, and corresponding tests. Retained current files after review; exact pre-merge/resolved blobs are `5518fba8e53ab618fa76637586d4dda7f4ca9112` and `c96d1fd4a23daacf7a52d7393c857700f5192c5b`.
- Result: 60bdc9a7cca4b3671c54bf1f554f871400f6a995; parents: 328f89b0bc6f91f7625424ea868b197a9a3c370b and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 28: refs/heads/codex/external-pii-runner

- Tip: b9b7079370960fac871fde008f637696a706b13c; merge base: 1479acb4fb7c293c7c1bd898aefaab75d73b9aeb; `git cherry`: +0 / −7.
- Result: 14d41531c5e96499513c798cbd9103513a375d8c; parents: 60bdc9a7cca4b3671c54bf1f554f871400f6a995 and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 29: refs/heads/codex/presence-results-docs

- Tip: 4c79dd7d789ff1e6b7ed5d8fbf0bc52e0472a394; merge base: 4615019e5d00d28a48cb05c1ea8324e87b684829; `git cherry`: +0 / −2.
- Conflicts: `docs/README.md`, `docs/presence-model-improvements.md`, `evaluation/PROGRESS.md`, `evaluation/README.md`, and `paper/research/claims.md`. Incoming docs cover an earlier profile-results checkpoint, while current root includes later claims, AdvPII preflight, external archive manifest, and latest checkpoint. Retained current HEAD content after review; exact blob equality: `239c08ce851dd065befd61d8834c6e5c1d945dd4`, `4426616e0aa973a5ed6b7e2442428e0d31ebe7aa`, `b66d1f69af6b164a2c57c6da3c2475ef108fd80b`, `dc4c44d157ca910fe513834fbb9cfc22d3a35f73`, `79ffe5255fef8a5606f04939d8b2b0fafd24a6ba`.
- Result: f27c1bab780d884e8d924df8335a830b5febe24a; parents: 14d41531c5e96499513c798cbd9103513a375d8c and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 30: refs/heads/codex/residual-analysis-docs

- Tip: 64e93891e2bcba7e0ea04d3314666cca01db9bdd; merge base: af91493b39ec9004ee22fc28c46f187ed4286c22; `git cherry`: +0 / −3.
- Conflicts: `docs/PII-dataset-analysis.md` and `evaluation/PROGRESS.md`. Incoming clean-data text predates the completed structural scan and updated preflight status. Retained current HEAD after review; resolved blobs match pre-merge HEAD exactly: `dc7fa4192bd2e88ec6150b58652afb70e8228f64`, `b66d1f69af6b164a2c57c6da3c2475ef108fd80b`.
- Result: 76a3ff54c2da977903a8610c573956498da6f898; parents: f27c1bab780d884e8d924df8335a830b5febe24a and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 31: refs/heads/codex/presence-study-runner

- Tip: 5268a36d2c87eb62fac785fb6e59ba6acfe64cb5; merge base: c7ca20d9d029566bae7ec3b16e5e6766755305c7; `git cherry`: +0 / −4.
- Conflict: `evaluation/README.md`. Incoming generic host commands were superseded by current Compose-container invocation instructions and completed update-study status. Retained current file after review; pre-merge/resolved blob is `dc4c44d157ca910fe513834fbb9cfc22d3a35f73`.
- Result: 540197ea2214f5a1c4dd8e2e63ff6dee1338a56a; parents: 76a3ff54c2da977903a8610c573956498da6f898 and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 32: refs/heads/codex/semantic-presence-cascade

- Tip: 31f7540c0822a8a875cde7ce63d45f2dca204892; merge base: 9998e8986c7924223ea4598cb1ba683e32ade0ba; `git cherry`: +0 / −2.
- Result: 7c747be28551c31c9b729151baf54686d4855db3; parents: 540197ea2214f5a1c4dd8e2e63ff6dee1338a56a and exact tip.
- Clean merge; no path changes or conflicts. `write-tree` matched fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 33: refs/heads/codex/presence-runtime

- Tip: 95d5af2cf2d764ef39f801185fa8835b72aa2b58; merge base: 6f77710494691f7d8720ae5b6210e94487edc565; `git cherry`: +0 / −4.
- Conflicts: `docs/README.Client-runtime.md`, `docs/README.Semantic-classifiers.md`, `extension/client-runtime/src/LLM/privoke/streamed_model.py`, `extension/client-runtime/src/hosting/grpc_server.py`, `shared/proto/privoke/v1/runtime.proto`, and `shared/python/tests/test_presence.py`. Incoming branch predates the later semantic-gate implementation layered over the separate presence RPCs. Retained current HEAD versions after review; each resolved blob matched pre-merge HEAD exactly: `27525825b866b62aedf7b8c9b94a0ff077b283b6`, `954ec1337bdffe1b68825f1b23e9b86c26d0b060`, `0dc68a7f8dbe23189c64a25b262e6149fe7f717c`, `7b191c32ad703c9b1aac755e46f84bcc506cb26a`, `5435f9707cf076bf19dff82bd5ea4ac957a1e01b`, `77ac61c0e8da8558907c09eb20f5c106564dd36e`.
- Result: 6a21fce0365130cf28bd47455be463659e61123b; parents: 7c747be28551c31c9b729151baf54686d4855db3 and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 34: refs/heads/codex/sparse-presence-contracts

- Tip: 24f4095b0417b454f1fe759ae5fd36e4f5c6d535; merge base: 6f77710494691f7d8720ae5b6210e94487edc565; `git cherry`: +0 / −4.
- Conflicts: `docs/README.Model-artifacts.md`, `docs/README.Shared-contracts.md`, `services/model-streaming-service/cmd/server/artifact.go`, `services/model-streaming-service/cmd/server/artifact_test.go`, and `shared/proto/privoke/v1/runtime.proto`. Incoming initial sparse-presence contracts were patch-equivalent; current files include stricter JSON/config/trainability/Unicode validation and later opt-in semantic-gate documentation/proto. Retained current HEAD versions after review, with exact pre-merge/resolved blobs: `85e3b1d23209dbfb023807e2ca2665e13a118078`, `707e08ede8c9773c1425c10209f7898c56d2426d`, `dd1c15c775125db0d88356127f8550583dd35a2e`, `5153a90e60a524a4a91dc233c60e5d487c550b28`, `5435f9707cf076bf19dff82bd5ea4ac957a1e01b`.
- Result: 94fe111cbbc0d1d728d305aa90650007ed2c970a; parents: 6a21fce0365130cf28bd47455be463659e61123b and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 35: refs/heads/codex/presence-fuzzer

- Tip: d5293229d4a618b8f636fe61f2c31beffdbfa510; merge base: 6f77710494691f7d8720ae5b6210e94487edc565; `git cherry`: +0 / −4.
- Conflicts: `shared/proto/privoke/v1/runtime.proto` and `shared/python/tests/test_presence.py`. The incoming presence-fuzzer branch predates the semantic-gate proto additions and the current shared test includes a committed cross-language fixture not present in the incoming version. Retained current HEAD files after review; pre-merge/resolved blobs were `5435f9707cf076bf19dff82bd5ea4ac957a1e01b` and `77ac61c0e8da8558907c09eb20f5c106564dd36e`.
- Result: 91732d8af049174f022860742f7767af4fca81a0; parents: 94fe111cbbc0d1d728d305aa90650007ed2c970a and exact tip. No net path changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 36: refs/heads/codex/presence-evaluation

- Tip: 285e290e2ef5079f561b56cb1ff61113c4cb6015; merge base: 6f77710494691f7d8720ae5b6210e94487edc565; git cherry: +0 / −4.
- Conflicts: evaluation README, runtime.proto, and shared presence test. The incoming branch predates the current container-scoped workflow documentation and later semantic-gate protocol/test changes. Retained the current HEAD versions after inspecting the full conflict regions; exact blobs are recorded in the JSONL receipt.
- Result: 4a3344c4b15d1881b91725381930b44b466a2b2c; parents are the prior HEAD and exact tip. Tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.

### Order 37: refs/heads/codex/contextual-cascade-runner

- Tip: 1e3e222f63b35895823f714fb2f058090a437df8; merge base: 1fcfbd52573afe69771ffa82c218df9a1d5214fd; raw git cherry: +4 / −0. The four commits were already integrated by the reviewed squash commit 25713af6183f26b0da47e1d31b1d8dad75f6749b, which is an ancestor of pre-merge HEAD.
- Both add/add conflicts were reviewed individually. Incoming tip blobs: runner 676a9f086b41d963b01af086914f8360a01da480 and test 9c2e9cbf7107596b7f5ba63bf1d1ff71b90cd0fb. Those exactly match the same paths at prior squash ancestor 25713af6183f26b0da47e1d31b1d8dad75f6749b. Pre-merge HEAD instead had later blobs runner fd22fc027630e52eed047f8979f55ee327d0163b and test e180494c4bcf17cea6f65984d6f9a4bb758f3055. Retained current hardened files; later fixture-binding/hardening commits are in the current path history.
- Result: e6d27ea3f15145da93a7c59d2dccde0c7411cb93; parents are prior HEAD and exact tip. No net tree changes; tree remained fdf050e41856a97eaf463dff792a585611b0c317; clean status.
