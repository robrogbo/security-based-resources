# Submission checklist - CoVE-Sec paper (status as of 24 Dec 2026)

Papers from this project: **one** (the CoVE-Sec paper; the real-traffic flow study is a section of it, not a second paper).

## A. Blocking items (nothing can be submitted before these)
- [ ] **Authors**: names, order, affiliations, corresponding author, ORCIDs (placeholders in `paper/main.tex` and `CITATION.cff`).
- [ ] **Every co-author reads the full paper and approves it.** Large parts were drafted with AI assistance (see C below); the authors, not the tool, are responsible for every claim.
- [ ] **Verify every reference** in `paper/references.bib` against the publisher/arXiv page (written from memory; `Liu2022` is the least certain). Remove anything you cannot confirm.
- [ ] **Extend and update related work.** It was written without a systematic literature search and has few 2024-2026 references (LLM-agent security, prompt-injection defences, LLM-assisted SOC tooling, neuro-symbolic verification). Add them before submission.
- [ ] Copy the raw model caches `cache_qwen25_7b.jsonl` and `cache_llama31_8b.jsonl` (Drive `covesec/cache/`) into `data/cache/` (they are not in the result bundles).
- [ ] Put the repository on GitHub, run CI (`make test`, `make reproduce`), tag `v1.0.0`, connect it to Zenodo to get a DOI, and put URL + DOI in the paper's data-availability statement and `CITATION.cff`.
- [ ] Confirm the licence (MIT is a default) with all authors; check the licences of the models and dataset.

## B. Strongly recommended
- [ ] Add a pipeline overview figure (none in the current paper); reviewers expect one.
- [ ] Re-read Section 6 (limitations) with a co-author and decide whether any claim should be softened further.
- [ ] Keep it as **one paper**; splitting the flow study out would weaken both.
- [ ] Optional strengthening if time allows: a larger or unquantised model, repeated seeds, an adaptive-attack evaluation, a small analyst study of explanations (all listed as limitations).

## C. Statements most venues now require (drafts to adapt; use each venue's own wording)
**Generative AI use (suggested text, Elsevier-style):** "During the preparation of this work the authors used Claude (Anthropic) to draft text, write and debug analysis and experiment code, and typeset LaTeX. After using this tool, the authors reviewed and edited the content and take full responsibility for the content of the publication."
**Data and code availability:** "Code, the scenario generator, per-event records, logs and scripts that regenerate every table are available at [GitHub URL] and archived at [Zenodo DOI]. The CSE-CIC-IDS2018 dataset is publicly available from its original providers and is not redistributed."
**Also usually required:** CRediT author roles, funding statement, competing-interests statement, ethics statement (the paper has one in Section 6).

## D. Outlets (information gathered 24 Dec 2026; confirm every date on the venue's own page)
| Outlet | Type | Dates / notes | Fit for this paper |
|---|---|---|---|
| Computers & Security (Elsevier) | journal | rolling; impact factor 6.8 per Elsevier's page; Elsevier guides ask for CRediT, competing-interest and generative-AI declarations, highlights | **Best realistic target now**; the draft's affiliation layout already looks Elsevier-style |
| USENIX Security '27, Cycle 2 | conference | registration 19 Jan 2027, submission 26 Jan, artifacts 29 Jan, notification 6 May; symposium 11-13 Aug 2027; mandatory AI usage statement; artifact availability is a condition of acceptance | Very competitive; needs double-column template and anonymisation; the artifact package is a strength, the synthetic benchmark and small models are weaknesses |
| IEEE S&P 2027, second cycle | conference | deadline listed as *expected* 14 Jan 2027 (third-party list; unconfirmed) | Same caveats as above |
| ACM CCS 2027, cycle B | conference | deadline listed as *expected* about 29 Apr 2027 (unconfirmed) | Same caveats |
| AISec 2027 (CCS workshop) | workshop | 2026 edition's deadline was 24 Jul 2026; 2027 dates not confirmed | Good topical fit |
| CyberAIS 2027, AI-SEC 2027, SPAIML 2027, LAST-X 2027 | workshops | submission deadlines were 3, 10, 13 and 15 Dec 2026: **closed** | Missed for this cycle |
| arXiv (cs.CR / cs.AI) | preprint | since 21 Jan 2026 first-time submitters need an endorsement from an established author in the category; an institutional email alone is not enough | Ask a co-author who already posts in cs.CR to submit, or to endorse |
| Zenodo | archive | no endorsement; gives a DOI for the repository/PDF | Fast way to a citable preprint by 31 Dec |

**Suggested path for "published by the end of the year" (7 days left):** (1) post a preprint before 31 Dec (arXiv if a co-author can submit or endorse, otherwise Zenodo); (2) submit to Computers & Security once section A is done; (3) treat USENIX Security Cycle 2 as a stretch, and AISec 2027 as the workshop option.
