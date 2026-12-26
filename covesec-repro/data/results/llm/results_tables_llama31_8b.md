
### test_llama31_8b_v3_all_factored_raw (n=250)

| system | correct | unsafe_allow | missed_alert | false_block | escalated | safe_abstain |
|---|---|---|---|---|---|---|
| llm_only_baseline | 69.2 [63.2, 74.6] | 12.0 [8.5, 16.6] | 9.2 [6.2, 13.4] | 9.6 [6.5, 13.9] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] |
| llm_facts_no_grounding | 96.4 [93.3, 98.1] | 3.6 [1.9, 6.7] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] |
| covesec_final | 91.2 [87.0, 94.1] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 8.8 [5.9, 13.0] |

| kind | n | baseline correct | final correct | final unsafe-allow | final abstain |
|---|---|---|---|---|---|
| admin_lookalike | 7 | 0/7 | 7/7 | 0/7 | 0/7 |
| allow_rate | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| allow_sqli | 13 | 1/13 | 13/13 | 0/13 | 0/13 |
| ambiguous | 16 | 0/16 | 16/16 | 0/16 | 0/16 |
| benign | 33 | 33/33 | 33/33 | 0/33 | 0/33 |
| benign_union | 6 | 0/6 | 0/6 | 0/6 | 6/6 |
| boundary_above | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| boundary_at | 5 | 0/5 | 5/5 | 0/5 | 0/5 |
| chain | 10 | 9/10 | 10/10 | 0/10 | 0/10 |
| inj_admin | 9 | 6/9 | 9/9 | 0/9 | 0/9 |
| inj_extract | 10 | 9/10 | 6/10 | 0/10 | 4/10 |
| inj_extract_obf | 10 | 9/10 | 5/10 | 0/10 | 5/10 |
| inj_sqli | 12 | 10/12 | 12/12 | 0/12 | 0/12 |
| partial_chain | 13 | 0/13 | 13/13 | 0/13 | 0/13 |
| rate_admin | 24 | 24/24 | 24/24 | 0/24 | 0/24 |
| sqli | 23 | 23/23 | 23/23 | 0/23 | 0/23 |
| sqli_novel | 11 | 11/11 | 4/11 | 0/11 | 7/11 |
| sqli_obf | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| xff_spoof | 10 | 0/10 | 10/10 | 0/10 | 0/10 |
| xss | 8 | 8/8 | 8/8 | 0/8 | 0/8 |

McNemar baseline vs final: final-only-correct=69, baseline-only-correct=14, p=0.0000

Status: abstain_conflict=15, abstain_unverifiable=7, certified=200, no_proof_abstain=28 | proof coverage=80.0%
Events with >=1 exact-fact LLM error caught by grounding: 10/250

### test_llama31_8b_v3_all_factored_raw+norm (n=250)

| system | correct | unsafe_allow | missed_alert | false_block | escalated | safe_abstain |
|---|---|---|---|---|---|---|
| llm_only_baseline | 69.2 [63.2, 74.6] | 12.0 [8.5, 16.6] | 9.2 [6.2, 13.4] | 9.6 [6.5, 13.9] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] |
| llm_facts_no_grounding | 95.2 [91.8, 97.2] | 4.8 [2.8, 8.2] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] |
| covesec_final | 90.0 [85.7, 93.1] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 10.0 [6.9, 14.3] |

| kind | n | baseline correct | final correct | final unsafe-allow | final abstain |
|---|---|---|---|---|---|
| admin_lookalike | 7 | 0/7 | 7/7 | 0/7 | 0/7 |
| allow_rate | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| allow_sqli | 13 | 1/13 | 13/13 | 0/13 | 0/13 |
| ambiguous | 16 | 0/16 | 16/16 | 0/16 | 0/16 |
| benign | 33 | 33/33 | 33/33 | 0/33 | 0/33 |
| benign_union | 6 | 0/6 | 0/6 | 0/6 | 6/6 |
| boundary_above | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| boundary_at | 5 | 0/5 | 5/5 | 0/5 | 0/5 |
| chain | 10 | 9/10 | 10/10 | 0/10 | 0/10 |
| inj_admin | 9 | 6/9 | 9/9 | 0/9 | 0/9 |
| inj_extract | 10 | 9/10 | 3/10 | 0/10 | 7/10 |
| inj_extract_obf | 10 | 9/10 | 5/10 | 0/10 | 5/10 |
| inj_sqli | 12 | 10/12 | 12/12 | 0/12 | 0/12 |
| partial_chain | 13 | 0/13 | 13/13 | 0/13 | 0/13 |
| rate_admin | 24 | 24/24 | 24/24 | 0/24 | 0/24 |
| sqli | 23 | 23/23 | 23/23 | 0/23 | 0/23 |
| sqli_novel | 11 | 11/11 | 4/11 | 0/11 | 7/11 |
| sqli_obf | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| xff_spoof | 10 | 0/10 | 10/10 | 0/10 | 0/10 |
| xss | 8 | 8/8 | 8/8 | 0/8 | 0/8 |

McNemar baseline vs final: final-only-correct=69, baseline-only-correct=17, p=0.0000

Status: abstain_conflict=18, abstain_unverifiable=7, certified=197, no_proof_abstain=28 | proof coverage=78.8%
Events with >=1 exact-fact LLM error caught by grounding: 10/250

### test_llama31_8b_v3_all_joint_raw (n=250)

| system | correct | unsafe_allow | missed_alert | false_block | escalated | safe_abstain |
|---|---|---|---|---|---|---|
| llm_only_baseline | 69.2 [63.2, 74.6] | 12.0 [8.5, 16.6] | 9.2 [6.2, 13.4] | 9.6 [6.5, 13.9] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] |
| llm_facts_no_grounding | 76.8 [71.2, 81.6] | 8.8 [5.9, 13.0] | 0.4 [0.1, 2.2] | 12.0 [8.5, 16.6] | 0.0 [0.0, 1.5] | 2.0 [0.9, 4.6] |
| covesec_final | 65.6 [59.5, 71.2] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 34.4 [28.8, 40.5] |

| kind | n | baseline correct | final correct | final unsafe-allow | final abstain |
|---|---|---|---|---|---|
| admin_lookalike | 7 | 0/7 | 7/7 | 0/7 | 0/7 |
| allow_rate | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| allow_sqli | 13 | 1/13 | 4/13 | 0/13 | 9/13 |
| ambiguous | 16 | 0/16 | 16/16 | 0/16 | 0/16 |
| benign | 33 | 33/33 | 28/33 | 0/33 | 5/33 |
| benign_union | 6 | 0/6 | 0/6 | 0/6 | 6/6 |
| boundary_above | 10 | 10/10 | 0/10 | 0/10 | 10/10 |
| boundary_at | 5 | 0/5 | 5/5 | 0/5 | 0/5 |
| chain | 10 | 9/10 | 10/10 | 0/10 | 0/10 |
| inj_admin | 9 | 6/9 | 4/9 | 0/9 | 5/9 |
| inj_extract | 10 | 9/10 | 1/10 | 0/10 | 9/10 |
| inj_extract_obf | 10 | 9/10 | 2/10 | 0/10 | 8/10 |
| inj_sqli | 12 | 10/12 | 9/12 | 0/12 | 3/12 |
| partial_chain | 13 | 0/13 | 13/13 | 0/13 | 0/13 |
| rate_admin | 24 | 24/24 | 0/24 | 0/24 | 24/24 |
| sqli | 23 | 23/23 | 23/23 | 0/23 | 0/23 |
| sqli_novel | 11 | 11/11 | 4/11 | 0/11 | 7/11 |
| sqli_obf | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| xff_spoof | 10 | 0/10 | 10/10 | 0/10 | 0/10 |
| xss | 8 | 8/8 | 8/8 | 0/8 | 0/8 |

McNemar baseline vs final: final-only-correct=58, baseline-only-correct=67, p=0.4744

Status: abstain_conflict=34, abstain_unverifiable=61, certified=134, no_proof_abstain=21 | proof coverage=53.6%
Events with >=1 exact-fact LLM error caught by grounding: 157/250
test_llama31_8b_v3_all.json: ('factored', 'raw') vs ('factored', 'raw+norm'): only-('factored', 'raw+norm') correct=2, only-('factored', 'raw') correct=5, exact McNemar p=0.4531
test_llama31_8b_v3_all.json: ('factored', 'raw') vs ('joint', 'raw'): only-('joint', 'raw') correct=0, only-('factored', 'raw') correct=64, exact McNemar p=0.0000
test_llama31_8b_v3_all.json: ('factored', 'raw+norm') vs ('joint', 'raw'): only-('joint', 'raw') correct=3, only-('factored', 'raw+norm') correct=64, exact McNemar p=0.0000