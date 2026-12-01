# Closest-work and bibliography audit

Checked 4 October 2026 against the bibliography and manuscript at repository
revision `1fcfbd52573afe69771ffa82c218df9a1d5214fd`. Scope is limited to Casper,
HaS, ProSan, and PromptShield, the four items named in the completion plan. This
is not an exhaustive literature search. No model, evaluation result, or final
partition was accessed.

## Verified records and fit to PriVoke

| Work and verified record | Method and overlap | Task mismatch / comparison limit |
| --- | --- | --- |
| **Casper** — Chun Jie Chong, Chenxi Hou, Zhihao Yao, and Seyed Mohammadjavad Seyed Talebi. “Casper: Prompt Sanitization for Protecting User Privacy in Web-Based Large Language Models.” *2025 IEEE 12th International Conference on Cyber Security and Cloud Computing (CSCloud 2025)*, pp. 122–131. DOI [10.1109/CSCloud66326.2025.00027](https://doi.org/10.1109/CSCloud66326.2025.00027). The full arXiv v1 HTML, dated 13 August 2024, was read; the NJIT publication record confirms the 2025 proceedings citation and later published abstract. [arXiv full text, §§5–7](https://arxiv.org/html/2408.07004v1); [NJIT publication record](https://researchwith.njit.edu/en/publications/casper-prompt-sanitization-for-protecting-user-privacy-in-web-bas/). | The full preprint describes a client-side browser extension with rule filtering, ML-based NER, and a browser-local WebGPU LLM topic identifier. It pseudonymizes detected identifiers and restores them in returned answers; sensitive-topic detections instead prompt user review. The client-side layered architecture is direct prior art for PriVoke. | Casper performs text substitution/restoration and topic warning; PriVoke’s current detector warns or blocks the original request and does not rewrite it. The paper’s detection, sanitization, and response-similarity outcomes are different tasks from binary annotation-presence metrics and must not be compared as if matched. The published abstract reports a different sample description from arXiv v1, so any detailed comparison should use the published full text. IEEE’s DOI record was reachable only as sparse metadata in this check; full publisher text was not available. |
| **Hide and Seek (HaS)** — Yu Chen, Tingxin Li, Huiming Liu, and Yang Yu. “Hide and Seek (HaS): A Lightweight Framework for Prompt Privacy Protection.” arXiv:2309.03057, submitted 6 September 2023; arXiv v1 is the only version listed in its submission history. [arXiv v1 full text](https://arxiv.org/html/2309.03057v1), §§3–4; [arXiv history](https://arxiv.org/abs/2309.03057); [DBLP record](https://dblp.org/rec/journals/corr/abs-2309-03057.html). | HaS hides private entities in prompts using generative or label-based anonymization and uses a small local “Seek” model to recover hidden entities in the LLM response. It evaluates adversarial privacy protection and utility on translation/classification tasks. It overlaps in the goal of protecting prompt privacy before disclosure. | The central task is reversible anonymization plus response de-anonymization, not standalone prompt-level PII-presence detection or a request interception classifier. It is not a matched baseline for PriVoke’s binary detection results. The scoped search found no publisher venue record; describe it as an arXiv preprint unless a further primary record is found, rather than asserting no later publication exists. |
| **ProSan** — Zhili Shen, Zihang Xi, Ying He, Wei Tong, Jingyu Hua, and Sheng Zhong. “ProSan: Utility-Based Prompt Privacy Sanitizer.” *IEEE Transactions on Information Forensics and Security*, vol. 21, pp. 1198–1212 (2026), published 14 January 2026. DOI [10.1109/TIFS.2026.3654397](https://doi.org/10.1109/TIFS.2026.3654397). The related preprint is “The Fire Thief Is Also the Keeper: Balancing Usability and Privacy in Prompts,” arXiv:2406.14318 (20 June 2024). [IEEE Xplore published record](https://ieeexplore.ieee.org/document/11352994/); [arXiv v1 full text](https://arxiv.org/html/2406.14318v1), §§IV–VI. | ProSan estimates word-level task importance and contextual privacy risk, then selectively replaces words to balance privacy and utility. The preprint describes a higher-resource pipeline and a Seq2Seq anonymizer for ordinary users. It shares prompt-level privacy protection and pre-disclosure sanitization goals. | ProSan changes prompt text and evaluates anonymization/utility; it is not a binary PII-presence detector. Its privacy and downstream-task metrics do not match PriVoke’s detection/action measures. The 2026 journal title supersedes the 2024 preprint title for the current publication citation. IEEE’s indexed publisher metadata and arXiv full text were available; the Xplore page itself returned only sparse anti-robot content and Crossref’s API could not be verified through the available HTTP access. The published full text was not retrieved, so method detail here is attributed to the preprint. |
| **PromptShield — conference paper** — Ezgi Keles and Serif Bahtiyar. “Promptshield: Policy-Aware DLP Framework for Generative Al Prompts.” *2025 10th International Conference on Computer Science and Engineering (UBMK)*, pp. 1537–1542. DOI [10.1109/UBMK67458.2025.11206862](https://doi.org/10.1109/UBMK67458.2025.11206862). [Istanbul Technical University publication record](https://research.itu.edu.tr/en/publications/promptshield-policy-aware-dlp-framework-for-generative-al-prompts/), bibliographic note and abstract. | The university record describes contextual prompt classification, role-based policy enforcement, and optional human-in-the-loop redaction. Its pre-submission DLP framing and policy/action layer are relevant overlap. The record describes 900 labeled synthetic training prompts and an independent 435-prompt test set. | The enterprise-role policy classification and synthetic evaluation should be described specifically; the record does not establish equivalence to PriVoke’s detector, browser interception, or study protocol. The 2025 paper is a distinct publication record from the thesis listed below; whether the thesis is a substantially revised or expanded version was not established in this audit. |
| **PromptShield — master’s thesis** — Ezgi Durmazpınar Keleş. “PROMPTSHIELD: Policy-Aware Data Loss Prevention Framework for Generative AI Prompts.” Istanbul Technical University, 2026. The supervisor’s [completed MS theses page](https://web.itu.edu.tr/bahtiyars/SB-Students.html) lists this exact title, author, and year under “Completed MS Theses Guided by Şerif Bahtiyar”; the [ITU Akademi thesis search](https://akademi.itu.edu.tr/en/bahtiyars/Thesis) independently lists a completed 2026 postgraduate thesis. | This establishes that the existing thesis-type bibliography record is plausible and that a 2026 thesis exists in addition to the 2025 paper. | The exact completion month, repository handle, thesis full text, and degree metadata beyond the institutional “MS”/“Post Graduate” labels were not verified. Do not collapse this thesis and conference paper into one record or infer their content is identical. |

## Bibliography corrections to consider

These are replacement-entry suggestions, not edits to tracked files. If citation keys
change, update the corresponding `paper/main.tex` citations in the same future edit.

```bibtex
@inproceedings{Casper2025,
  author    = {Chong, Chun Jie and Hou, Chenxi and Yao, Zhihao and
               Talebi, Seyed Mohammadjavad Seyed},
  title     = {Casper: Prompt Sanitization for Protecting User Privacy in
               Web-Based Large Language Models},
  booktitle = {Proceedings of the 2025 IEEE 12th International Conference on
               Cyber Security and Cloud Computing (CSCloud 2025)},
  pages     = {122--131},
  year      = {2025},
  doi       = {10.1109/CSCloud66326.2025.00027}
}

@misc{HaS2023,
  author        = {Chen, Yu and Li, Tingxin and Liu, Huiming and Yu, Yang},
  title         = {Hide and Seek (HaS): A Lightweight Framework for Prompt
                   Privacy Protection},
  year          = {2023},
  eprint        = {2309.03057},
  archivePrefix = {arXiv},
  doi           = {10.48550/arXiv.2309.03057},
  url           = {https://arxiv.org/abs/2309.03057}
}

@article{ProSan2026,
  author  = {Shen, Zhili and Xi, Zihang and He, Ying and Tong, Wei and
             Hua, Jingyu and Zhong, Sheng},
  title   = {ProSan: Utility-Based Prompt Privacy Sanitizer},
  journal = {IEEE Transactions on Information Forensics and Security},
  volume  = {21},
  pages   = {1198--1212},
  year    = {2026},
  doi     = {10.1109/TIFS.2026.3654397}
}

@inproceedings{PromptShield2025,
  author    = {Keles, Ezgi and Bahtiyar, Serif},
  title     = {Promptshield: Policy-Aware DLP Framework for Generative AI
               Prompts},
  booktitle = {2025 10th International Conference on Computer Science and
               Engineering (UBMK)},
  pages     = {1537--1542},
  year      = {2025},
  doi       = {10.1109/UBMK67458.2025.11206862}
}

@mastersthesis{kelecspromptshield,
  author = {Kele{\v{s}}, Ezgi Durmazp{\i}nar},
  title  = {{PROMPTSHIELD}: Policy-Aware Data Loss Prevention Framework for
            Generative AI Prompts},
  school = {Istanbul Technical University},
  year   = {2026}
}
```

PromptShield should therefore have separate thesis and conference entries. The
supervisor’s thesis listing resolves the earlier apparent misclassification; it
does not establish the thesis’s exact month or whether its text materially differs
from the conference paper. Preserve the existing thesis citation key if desired and
add a second key for the 2025 paper when revising the bibliography.

For HaS, this check verified arXiv v1 and a DBLP CoRR record, but not a definitive
“never published” claim. For Casper and ProSan, primary full preprint HTML was read;
published records verify the current venue metadata, but their full publisher texts
were not accessible here. The DOI landing pages are the route to obtain those
versions through institutional access if detailed version-level comparison is
needed.

## Contribution implications

The strongest nearest-work overlap is Casper: client-side browser inspection with
rules, NER, and a semantic layer is already published. PromptShield also makes the
manuscript’s current broad claim that existing prompt-privacy systems are generally
static or lack adaptive controls too sweeping without a systematic search and
paper-specific evidence. HaS and ProSan are relevant privacy systems but principally
transform prompts and preserve output utility, unlike a detector-only metric.

The defensible distinction to test is narrower: whether PriVoke’s controlled updates
improve held-out detection under its declared task and split protocol, and whether
the browser actually prevents transmission under measured request/error conditions.
That remains a hypothesis, not a novelty or success finding. Report the systems’ own
published outcomes only to explain task differences; do not compare their rates with
PriVoke’s results across unlike datasets, labels, or metrics. The manuscript should
cite each system for its own method rather than attributing NER, local inference,
anonymization, and differential privacy collectively to every item in one sentence.
