# Balanced versus quality training diagnosis (PH3-BQ-TRAIN-01)

Exact user prompt: 'it is incredibly wierd that balanced is better performing than the quality model. Is there a difference in training and in runtime execution between these models?'

Scope: read-only training/base inspection at HEAD 912ff9d858b813eb21f99dcea81628b2f249a35f. Current PH3 heads-only packages, not historical FULL42. Runtime counterpart is separately assigned. No inference, retraining or new evaluation performed.

## Confirmed comparison

| Property | Balanced | Quality |
| --- | --- | --- |
| Upstream repository | google/bert_uncased_L-2_H-256_A-4 | google/bert_uncased_L-12_H-256_A-4 |
| Pinned revision | 4e937a8675e5afd9a4836735c186ec01695bc3ea | 2ab9a0f41435a4d23d4cbc11cc3e7c922545f13d |
| Transformer layers / hidden / attention heads | 2 / 256 / 4 | 12 / 256 / 4 |
| Total serialized parameters, including task heads | 9,596,180 | 17,493,780 |
| Trainable affine-head parameters | 5,140 (six tensors) | 5,140 (six tensors) |
| Frozen encoder/pooler tensors | 39 | 199 |
| Current encoder/pooler updates | 0 | 0 |
| Completed / selected head epochs | 30 / 7 | 30 / 4 |
| Completed / selected steps | 2,940 / 686 | 2,940 / 392 |
| Completed / selected row exposures | 187,200 / 43,680 | 187,200 / 24,960 |

Same 30,522-token uncased WordPiece vocabulary (SHA 07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3), native 512-token maximum including special tokens, intermediate size 1024 and BERT pooler output (dense+tanh on first token). Actual corpus was admitted under the stricter 64-token shared cap. Upstream pretraining epoch/step counts are unknown; equal pretraining duration is not established. Both use intact independently pretrained encoder/pooler weights and explicit zero task heads.

## Equal current recipe, unequal learned features

Both use the same 6,240 TRAIN and 1,560 validation texts/targets and exact TRAIN-derived class weights. All 30 epoch permutation hashes match across tiers (seed 42+epoch), so row order and batch composition are equal. Batch 64, 98 steps/epoch, final batch32; CPU float32, four Torch threads, feature extraction batch16. Encoder.eval() disables configured 0.1 dropout during extraction; cached features and affine heads have no dropout. AdamW lr0.001, betas0.9/0.999, eps1e-8, weight_decay0, clip norm1. Only six affine tensors are optimized; both heads have identical capacity. Weighted sensitivity CE + visibility CE + positive-weighted category BCE are summed. Same minimum30/maximum200, patience20, min_delta0.0001, earliest strict-improvement validation-loss selection. Both runs were unresumed and stopped validation_patience. No fresh-evaluation selection.

The different selected epochs are outcomes of the same rule, not unequal assigned training budgets. Both actually completed30. The compared exports retain the earlier selected heads, so their applied head work differs. Encoder/pooler tensors were independently byte-audited unchanged and selected heads matched checkpoint best_heads; there is no evidence of accidental FULL42 inheritance or frozen-encoder updates.

## Actual validation trajectories

| Tier / epoch | Total weighted loss | Sensitivity | Visibility | Category | Packed exact /1560 |
| --- | ---: | ---: | ---: | ---: | ---: |
| balanced / 1 | 3.184950 | 0.984257 | 1.651516 | 0.549178 | 274 |
| balanced / 7 | 2.672559 | 0.544251 | 1.773444 | 0.354865 | 260 |
| balanced / 30 | 3.231912 | 0.470644 | 2.458327 | 0.302941 | 260 |

balanced cached TRAIN feature std=0.720800, mean row norm=11.547778. These are observed feature-scale differences, not a demonstrated causal failure.
| quality / 1 | 3.072515 | 0.969769 | 1.561236 | 0.541510 | 211 |
| quality / 4 | 2.656156 | 0.687268 | 1.570449 | 0.398439 | 278 |
| quality / 7 | 2.709970 | 0.643103 | 1.712567 | 0.354299 | 267 |
| quality / 30 | 3.156709 | 0.694643 | 2.136643 | 0.325422 | 280 |

quality cached TRAIN feature std=0.709394, mean row norm=11.349947. These are observed feature-scale differences, not a demonstrated causal failure.

## Interpretation and decision boundary

Confirmed: quality has lower selected total validation loss (2.656156 vs2.672559) despite lower fresh joint correctness (360 vs396) and macro category F1 (0.4443 vs0.5967). Weighted loss is a probability-based sum across three tasks; it does not optimize thresholded exact category sets, all-component joint correctness or fresh-family generalization directly. Later validation category loss improves while visibility loss grows, yielding different compromise checkpoints. This metric tradeoff is visible in retained records; it does not prove a checkpoint-selection bug or that epoch7 quality would win.

Plausible explanation: the deeper frozen representation/pooler is less suited to this particular short synthetic disclosure curriculum when read only by linear heads, and the shared loss/learning rate/selection balances tasks differently on its features. Greater frozen depth supplies no guarantee of linearly separable privacy labels. The evidence supports this as a hypothesis, not a causal conclusion; feature scale, source pretraining differences and family-specific generalization remain confounded. Both have the same small trainable head capacity, so quality does not get a larger privacy classifier or task-adapted encoder simply by having more frozen layers.

Discriminating next study, only if authorized: predeclare a validation-only checkpoint/objective analysis and compare common epoch versus existing selected epochs, with per-head curves, feature norms and clipping rates; use new sealed test families for any new selection rule. A controlled pooling/encoder-adaptation study would distinguish frozen representation mismatch. Do not tune against this now-open fresh fixture or present extra full-encoder training as already performed.

## Evidence hashes

Protocol/source closure and retained source-bytes are the tested-source authority; Git HEAD alone does not capture pre-existing dirty implementation. Exact source/epoch pins follow (no raw example payloads):

```json
{
  "evaluation/results/privacy_heads_v3_20261013/protocol.json": "230ec5a5f6f2330e3076523e0a8b30e682f76bc87f3d4a72ea2bdd4c36a833f6",
  "evaluation/privoke_eval/privacy_heads_v3.py": "a87ab2896335531ff6d68b286b5e756c89cab0b172f2e0cfb5f02f62dcee4842",
  "extension/client-runtime/src/v3/model.py": "04ecca59b444caf7bea1650c01f7f41e32ddb782c236154cfb77b4e4eb0a5904",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/complete.json": "113576ef6fb07efdfd1808d6582636fb602a3ceaf57d76ef0134031fb5b274d7",
  "evaluation/results/privacy_heads_v3_20261013/cache/balanced/complete.json": "3eb4bd6f6968c0903f130e4c86f84a6441a05fe552425856573578be35520dc2",
  "models/experiments/privacy_heads_v3_20261013/initials/balanced/config.json": "ba873b4875d069697fa5bab011ea9e3f63b7f8186701bdf5356b4d8622d8f5c1",
  "models/experiments/privacy_heads_v3_20261013/initials/balanced/manifest.json": "81b3d20e1c695b81a159ec23b3b06567e548a84909f5de21fe8936966ec13fff",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0001.json": "8c63a97c18aac4eb016ba710468ed19f7b0c555ea8f0c75afada2bbd288a4c92",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0002.json": "5d0b523bd78133034f777e2bffc6a3a31c49326365cd7540d0e1da74797d5a56",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0003.json": "fe09e42331e5ece996b4e01696ad0734095dc255000dec84bfb258a0120d4b2e",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0004.json": "7ca095fe932c4a998f4d8c89b07da9f5d330081db9d13aa2e934e807c75d3409",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0005.json": "bb7b09fdaf7bbbd66ac26b1b4f0476d89b706b056623404af6f4af5509f5af8b",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0006.json": "8e9bdc2a7f088bc2d202aaac838c5c73eef9e4388b504ccbe9fe9b7a73601fd8",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0007.json": "203ca8f0d75636670f6893166613dd2208670e31627835381d6b36e5a4a931ab",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0008.json": "04d996f25e56090711d913d4ebd802f8f0957da9fef416bad996f1cd1db5c448",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0009.json": "dd2ae84297221bd2a0086a104f629b4434c22614789d8189878c9d70fbf50304",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0010.json": "0fbcf3d1f70aa15b909802a51e21154cdbb505499d363d9204f8db36adfdd33e",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0011.json": "3aada674579881109cb585b7e54e171a2808d5d57cc2a4693b0cb5fb7728aef7",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0012.json": "3e3dcfb8752d4ff2da4d9ae8839607f8d664e84aab4441d238493221ac38dcf4",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0013.json": "0599570cb8dd31748c5b9c7f150236ea5b48019416540f0d87f63a06d2c11e15",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0014.json": "f031d19ccf4d860d8163425af6078798f46b8c04053dbf03740f9b6eda1e73d5",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0015.json": "9148f9b0a6f7579c18c77da5a74006755d74a451bd121c9c537f18085b6b5c56",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0016.json": "ef933168e329b196261c110c5543873b61e28f9b027e45d13f2dbe586059d30c",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0017.json": "d4e8c3c0f49ba961b940671274f6b73bff0eb313e9fca62a1753ce47d013b707",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0018.json": "fae77dbe57e969f2153624446d5e42a5eac4ed18f5ae9eda846e7b292289583b",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0019.json": "551184766ed0c190ffae8f6aa75bdf2efad2326580e120c863d8145ac6e3526f",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0020.json": "9c962cfe183455f9ff8769290d4f5a0da22165b968862b739604dd01b3290b93",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0021.json": "5c793cd90c4e4c3901600204d18752dc25cdb865a6b68a8ba2d1c49778baf700",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0022.json": "1ea2cbfffdf4ac88c03521520d3ac1731548c9682465bf19b80cd4f738277427",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0023.json": "23f3f0e53568fa26ec14fc5a56853cd5686b171c49bc743144c69022e22d70b4",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0024.json": "638243b26e5e59b12411ceeb239715ab2b25dd41cbd71293aeab2f1c29d9e758",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0025.json": "9ed412597f12e5783db6a0760ce05a1ebcedf25249a6aabc80c24e298037f41c",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0026.json": "8776bceb83474311e001f03315554ff6fa76ff882dbe993b20108ac122cbeb84",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0027.json": "adfd78dc4d034fb4146fd608141733b00f51428761d0daaaaaa9ee2d1654d077",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0028.json": "8745511ecc02ac3cb35a4e43f82cca8ca6c7c4704a4b20d7f9895d66e0f09cec",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0029.json": "167b4e07564ada310d92ecf9bbffe0641f5d37bc597b9dfcfc2256e29867a50e",
  "evaluation/results/privacy_heads_v3_20261013/fits/balanced/epochs/0030.json": "893c1c3ea1fd6b754f86060484e32b25bdb8cce3e08eef76d3975949d348a41d",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/complete.json": "e942e0d96fe614b564ec6c1cb3d7b7be2ea60ee143c3d36de2f7c7a53c8189ca",
  "evaluation/results/privacy_heads_v3_20261013/cache/quality/complete.json": "d29cf50378021dabc562c72c52f6bd16ea63e9e24dc08612ff3cbacb485dda65",
  "models/experiments/privacy_heads_v3_20261013/initials/quality/config.json": "9efa18e50a359c542d79f9c00a23049c2d78aa07c1fd11827c6e2487b3333cd7",
  "models/experiments/privacy_heads_v3_20261013/initials/quality/manifest.json": "c86f710946090e31cb9b15d2e2fc476fb23ac74286cbae59e4d5aa286c90210e",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0001.json": "e1a90ce71f5e2e6de6c1063fdeae243358d90548596af02fe3ee60197ef6354a",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0002.json": "7d4f50280b53dcc8409ebb047d99e4759f72b5cda0635392bea07a9b3c9e7a7c",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0003.json": "61da9445c6c74a51dd921cbab226436431b21fd72c5fb6070441e103e6481783",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0004.json": "b7d7c4b08a6954c60ded10672745d991ab08c194607f3f557f0f1ec886336ca3",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0005.json": "e2b68d56f569c01880538849db6c21cb8fd2c74b3596970cf1400939df3b3062",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0006.json": "3eb919a0a20df1be3baf56e9fdfe5f1806213453c9d0aebbed8f2bd7aa66e4ab",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0007.json": "c4929f75d1bbcdc56f031ca69294230f839c4f7d02b2e61f225459291a3945b4",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0008.json": "d70b91e440302079af761b4f8314e5d758e6364dba43f934a031fd0cc57bb0bc",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0009.json": "a5ada7f6e951904eb916d169c9966b151a3e3f2e1cf5477deebd4bd6b1b61450",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0010.json": "97302f882ea30f833558eba5739100568a2eb71dbacbbbd202b5c1d8ff34fe65",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0011.json": "9bad7ed1f90274f13d9e50ce9e19c7815797889f96b3c7cfc80103ee6d05e8d2",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0012.json": "bff293d43a721d0690b187a430d848b27b31f47ce6187073641bacd28c5e6452",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0013.json": "e8fd657a8929396f08b25392caf75a67d6727a98e38f162cac58e677e3b39900",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0014.json": "f54e717bb24bbbc27ad17e055756922b42b7f46ddb8bf3369ea6d76f340efd4c",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0015.json": "dc0e7cbe08443000c34f3c0e0e5038116dc8600bbbd5eedfadffd51076952e1b",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0016.json": "46f176d957412ef010fb3f80ec44b40ad1c201d65fa4ea4d20a20ba4d6db6ebf",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0017.json": "67bee282b77c0e8b692be6fbd734f461c0dadcb3515eacbea720d52e4b7bfd97",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0018.json": "7c230a9ef6bdd259e5ff734ae99fe7199630717c4e2a2952ca2c5f32d4e8d476",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0019.json": "c61a2f5edc62d91f2af09886c0f258db2ffc721d5119c4905673559b5b99fc7e",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0020.json": "5f499a95949f4c17281bad18468e31751be18ba4ad0f8010731fc56369fc2b7d",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0021.json": "68bf5f7c8ce58bb6bee03cb9b3d2d0a7e0efc4b5534a8983ad8a5a67e13eb630",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0022.json": "3dcb4663d79c609c049266e2c686e3e481ed7088db41b5e7cdbdd6d9ed34d9eb",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0023.json": "3fa898abaab08a650be372514a49448e236927ec37e5c34aa10088cd44d0ad6b",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0024.json": "9113b29c9800afb94bbfdde7e1dba51faabcc2eee2f3d8e857010b5f238efe6c",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0025.json": "9d7c82e4870141ac2c9b8c802b5d13f32a4f286abcc0e724fa50c584916e40b7",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0026.json": "7f43d5abcd471250df61798461638530bfc1846513c3162381e276f3b2420216",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0027.json": "9987f45f5e85e8064eaa9181f49e4095c1dad76bbeac04993c92f6c4edef9dd6",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0028.json": "54576193181e0f8155ae3f0ada0d2da1f9e74a470f8ba9cf7affbad6fa6b44af",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0029.json": "333b0a0c33a7c949586643ce6b435f6de4f62bdcff434cc12dd4c303c22ade16",
  "evaluation/results/privacy_heads_v3_20261013/fits/quality/epochs/0030.json": "52832a812e805639bfdb8c380544d64e96a1fcc6ec5cd2503753f18e86c3247e"
}
```
