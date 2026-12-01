# Focused source grounding for Astra manuscript rewrite

Both read-only assignments used explicitly configured `gpt-6.1-sol`, medium effort, fresh context, under the Specialist ceiling. No numerical pricing comparison was available. Reviewers loaded shared, leaf, explorer, coordination, validation, research, vision and PDF instructions and returned bounded capsules. The author accepted their relevant source locators and integrated the distinctions into Related Work and Discussion. They did not modify the manuscript, execute either system or inspect later versions beyond the supplied PDFs.

## Casper

Source: `paper/sources/main/Casper.pdf`, arXiv 2408.07004v1, 13 August 2024. Read relevant text on PDF pages 1–12; inspected actual pixels on pages 6, 9 and 10. Scratch renders: `casper/`.

- Pages 5–6, sections 5.1–5.3 and Figures 2–3: browser-local rules, entity detection and topic analysis. Pages 5–8 allow custom rules/topics and compatible model replacement. These establish direct local/layered precedent, not a uniformly static system.
- Pages 5 and 7 describe identifier replacement and response restoration; page 9 section 6.5 specifies user-triggered Control-Shift restoration rather than automatic streamed conversion.
- Page 9 section 6.5 and Figure 4: Control-Enter triggers analysis; modal topic alerts require acknowledgement. Generic interception of ordinary submission is phrased prospectively, so the rewrite does not claim demonstrated automatic transport enforcement for Casper.
- Pages 9–10 section 7.2/Table 3: 1,000 entity-positive and 1,000 negative GPT-4-Turbo-generated prompts, NER recall 98.5% and specificity 86.7%. The abstract's accuracy wording is not substituted for these metrics. The later published abstract remains a distinct source/version and was not reverified by this worker.

## Hide and Seek

Source: `paper/sources/main/Hide and Seek.pdf`. Verified text on PDF pages 2–6 and actual pixels on page 5. Scratch renders: `has_prosan/`.

- Section 3/Figure 1, page 2, and section 3.2, pages 3–4: generative Hide and Seek trains hiding and recovery models; label-based Hide reuses NER. At inference, hiding and recovery are local, and Seek uses original/anonymized prompts and the cloud response.
- Section 3.3/Figure 2, page 4: trained recovery attackers. Sections 4.2–4.3, page 5: 1.7B attacker, 19,703 Hide/Seek examples split 80/20, separate 30,000 adversary-training examples.
- Section 4.3, page 5: protection is one minus whole-text difflib similarity. Table 1, page 6: label-based black-box outcome 0.4070. This is not entity accuracy or a proportion of prompts without disclosure; exact evaluated test support remains unspecified.
- Section 5, page 5, and Tables 2–3, page 6: unhidden context and task dependence on precise entities limit protection; classification and translation are downstream proxies. These motivate separate utility evaluation, not a PriVoke superiority claim.

## ProSan

Source: `paper/sources/main/ProSan.pdf`. Verified text on PDF pages 5–13 and actual pixels on page 10. Scratch renders: `has_prosan/`.

- Sections 4.1–4.2, pages 5–6: gradient task importance and conditional-probability/self-information privacy proxy. Sections 5.1–5.2, pages 7–8: risk/importance/POS selection and contextual replacement with WordNet similarity.
- Sections 5.3–5.4, pages 8–9/Figure 6: resource-rich generator and separately fine-tuned local Seq2Seq sanitizer. This is trained local protection, not a static untrained baseline.
- Section 6.1.1, pages 9–10: privacy attributes deliberately inserted to be irrelevant to task answers. Section 6.1.4, page 10: 1,000 test prompts each in MedQA, SAMSum and CodeAlpaca. Section 6.1.3: privacy hiding rate counts items, with WordNet similarity below 0.9 required for occupation, sexual orientation and race.
- Table 3/section 6.2.1, page 11: local ProSan-star 99.8% PHR versus generator 96.0%, not prompt-level privacy; exact item support unspecified. Table 4 reports task metrics; Table 5, page 12, distinguishes task-essential from task-irrelevant names. Task necessity does not establish authorization for PriVoke's labels.

All cited manuscript keys already existed. No bibliography, source paper, experiment or protected dataset was changed. These checks support careful functional comparisons and explain distinct measurement units; they do not reproduce the referenced implementations.
