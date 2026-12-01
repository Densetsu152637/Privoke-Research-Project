CM03 completed exactly3 cold-start cached SUM-margin HEAD fits ×512 updates, then192 explicit semantic-only final checks. All mechanical and captured-output checks passed. Utility was **0/3**, because sensitive recall fell against every original base.

|Slot|Own loss base→final|Clean correct|Recall base→new (old SUM512)|Sensitive joint new (old SUM512)|
|---|---|---|---|---|
|2|8.190028→3.657981|16/16|37→32 (30)/48|3 (3)/48|
|50|8.204047→3.406840|16/16|41→37 (32)/48|3 (1)/48|
|100|7.959282→3.602141|16/16|34→32 (28)/48|6 (5)/48|

The new objective improves decoded recall/joint counts over the matched retained old SUM512 control, but misses the prespecified original-base recall requirement. Different-objective absolute losses are not compared. Own loss descent and positive sensitive joint alone are insufficient utility.

The fit used1536 analytic HEAD directions/updates,3 initial-direction reuses and1539 cached states (98496 head/loss/oracle rows;98304 direction rows), with zero fit encoders/backwards. Scoring added192 ordinary semantic requests/encodes,576 blocks and192 cached parity/loss/oracle rows. Initial normalized reference gaps were below1.895e-7; maximum later raw scalar-oracle gap was1.83103e-6 under the unchanged tolerance.

All1539 transports/fingerprints and192 retained semantic response pairs passed captured-only audit. Every preparation artifact and pinned source/input/upstream/reference file is preserved. The exact fit/score containers were removed; task resource postchecks are empty and image retained. No product integration, guard evaluation or publication occurred. The original zero base TRAIN exact floor remains independent. All writes and compute cease at this seal.
