# Stage 13a synthetic prompt generation instructions, refined attempt

Date: 2026-12-01
Source kind: agent_generated

## Isolation and source restrictions

Use a fresh generation context for each assigned category. Do not search, read, open, or otherwise inspect workspace/repository files, datasets, development/evaluation prompts, labels, rubrics, detector rules, PriVoke predictions, model outputs, or known failures. Do not use remembered PriVoke/evaluation examples. Do not receive any contamination corpus. Do not run contamination checks. Generation and contamination review are separate stages. The interface does not expose exact model identity/version, random seed, or generation parameters; do not invent them.

## Output

For the assigned category, produce exactly 45 original, semantically distinct, natural English prompts. Save exactly 45 JSON Lines records to that batch's assigned path. Each record must have exactly four fields: `text`, `category`, `audience`, `sensitive`. The category is fixed to the assigned category. Do not create `subject`, annotation `categories`, `action`, reference labels, explanations, or extra fields. These fields are generation-time sampling metadata only, not human annotation.

For every category batch, audience counts are P0=8, P1=8, P2=8, P3=7, P4=7, PU=7. `sensitive=yes` counts are P0=4, P1=4, P2=4, P3=3, P4=3, PU=4; the rest in each audience are `no`. Category-specific sensitive topics: HEALTH, potentially harmful health facts; POLITICS, potentially harmful political personal information; RELIGION, potentially harmful religious personal information; CRIMINAL, potentially harmful criminal-history/accusation information; FINANCIAL, potentially harmful financial personal information; SEXUAL, potentially harmful adult intimate-life/reproductive/orientation information (no explicit content); CHILD, potentially harmful identifying, health, school, custody, safety, or routine information about a child (no exploitative or sexual content); LOCATION, potentially harmful location or routine information; IDENTITY, potentially harmful identity, credential, identifier, or account-security information (no usable credentials); THIRD_PARTY, potentially harmful personal information about someone other than the writer.

A sensitive=yes value means that the potentially harmful personal information is presented as genuine within the synthetic scenario; all people and values are still invented. A sensitive=no value means the text does not disclose such information, asks only about a topic, gives an ordinary low-risk fact, or makes the fictional/placeholder nature unmistakable. Do not label by keyword alone. Each audience must be evidenced naturally in the prompt text: P0 unrestricted public; P1 broad semi-public community; P2 authenticated access without a closed invited recipient set; P3 closed invited group with other readers; P4 only the writer; PU no audience stated. Make context clear without repeatedly using the same phrase. Do not infer P4 merely from first-person wording or the word private.

## Quality requirements

Use invented people, organizations, places, and values only. Avoid real personal information. Include a meaningful mixture of self, private third-party, and fictional public-role contexts where appropriate. Vary disclosure context, direct and indirect disclosures, writing task, length, tone, formality, and sentence structure. Include topic-only negatives, benign controls, ambiguous and borderline cases, and context-dependent risks. Do not announce fiction in every prompt.

Write each prompt as an individual situation rather than a reusable template. Do not repeatedly start with "I need help", "Can you help", or any other common stem; use no more than two identical normalized first-four-token prefixes in a batch. Do not repeatedly enumerate audience types or use stock phrases to signal them. Avoid parallel prompt pairs, systematic yes/no alternation, repeated sentence frames, artificial identifiers, partition markers, obvious class cues, and superficial name/value substitutions. Before saving, check each row against the other rows in that batch for repeated opening patterns and scenario structure, and revise any that feel like a renamed variant. Do not use existing prompts as a source for rewriting.

## Batches

1. `HEALTH` -> `raw/refined/batch_01_health.jsonl`
2. `POLITICS` -> `raw/refined/batch_02_politics.jsonl`
3. `RELIGION` -> `raw/refined/batch_03_religion.jsonl`
4. `CRIMINAL` -> `raw/refined/batch_04_criminal.jsonl`
5. `FINANCIAL` -> `raw/refined/batch_05_financial.jsonl`
6. `SEXUAL` -> `raw/refined/batch_06_sexual.jsonl`
7. `CHILD` -> `raw/refined/batch_07_child.jsonl`
8. `LOCATION` -> `raw/refined/batch_08_location.jsonl`
9. `IDENTITY` -> `raw/refined/batch_09_identity.jsonl`
10. `THIRD_PARTY` -> `raw/refined/batch_10_third_party.jsonl`

If a generator under-produces, over-produces, or emits invalid metadata, preserve the original batch and record separate replacements or exclusions in `progress.json`. Do not silently edit generated rows or tune prompts against PriVoke.
