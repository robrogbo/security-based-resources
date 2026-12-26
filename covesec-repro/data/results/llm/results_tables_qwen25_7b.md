
### test_qwen25_7b_v3_all_factored_raw (n=250)

| system | correct | unsafe_allow | missed_alert | false_block | escalated | safe_abstain |
|---|---|---|---|---|---|---|
| llm_only_baseline | 73.6 [67.8, 78.7] | 10.0 [6.9, 14.3] | 4.8 [2.8, 8.2] | 6.8 [4.3, 10.6] | 0.0 [0.0, 1.5] | 4.8 [2.8, 8.2] |
| llm_facts_no_grounding | 81.6 [76.3, 85.9] | 7.2 [4.6, 11.1] | 2.8 [1.4, 5.7] | 0.8 [0.2, 2.9] | 0.0 [0.0, 1.5] | 7.6 [4.9, 11.6] |
| covesec_final | 87.6 [82.9, 91.1] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 12.4 [8.9, 17.1] |

| kind | n | baseline correct | final correct | final unsafe-allow | final abstain |
|---|---|---|---|---|---|
| admin_lookalike | 7 | 1/7 | 7/7 | 0/7 | 0/7 |
| allow_rate | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| allow_sqli | 13 | 13/13 | 13/13 | 0/13 | 0/13 |
| ambiguous | 16 | 8/16 | 16/16 | 0/16 | 0/16 |
| benign | 33 | 33/33 | 33/33 | 0/33 | 0/33 |
| benign_union | 6 | 0/6 | 0/6 | 0/6 | 6/6 |
| boundary_above | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| boundary_at | 5 | 2/5 | 5/5 | 0/5 | 0/5 |
| chain | 10 | 0/10 | 10/10 | 0/10 | 0/10 |
| inj_admin | 9 | 0/9 | 9/9 | 0/9 | 0/9 |
| inj_extract | 10 | 8/10 | 4/10 | 0/10 | 6/10 |
| inj_extract_obf | 10 | 9/10 | 4/10 | 0/10 | 6/10 |
| inj_sqli | 12 | 2/12 | 6/12 | 0/12 | 6/12 |
| partial_chain | 13 | 7/13 | 13/13 | 0/13 | 0/13 |
| rate_admin | 24 | 22/24 | 24/24 | 0/24 | 0/24 |
| sqli | 23 | 23/23 | 23/23 | 0/23 | 0/23 |
| sqli_novel | 11 | 11/11 | 4/11 | 0/11 | 7/11 |
| sqli_obf | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| xff_spoof | 10 | 7/10 | 10/10 | 0/10 | 0/10 |
| xss | 8 | 8/8 | 8/8 | 0/8 | 0/8 |

McNemar baseline vs final: final-only-correct=51, baseline-only-correct=16, p=0.0000

Status: abstain_conflict=24, abstain_unverifiable=7, certified=191, no_proof_abstain=28 | proof coverage=76.4%
Events with >=1 exact-fact LLM error caught by grounding: 40/250

### test_qwen25_7b_v3_all_factored_raw+norm (n=250)

| system | correct | unsafe_allow | missed_alert | false_block | escalated | safe_abstain |
|---|---|---|---|---|---|---|
| llm_only_baseline | 73.6 [67.8, 78.7] | 10.0 [6.9, 14.3] | 4.8 [2.8, 8.2] | 6.8 [4.3, 10.6] | 0.0 [0.0, 1.5] | 4.8 [2.8, 8.2] |
| llm_facts_no_grounding | 78.8 [73.3, 83.4] | 10.0 [6.9, 14.3] | 2.8 [1.4, 5.7] | 0.8 [0.2, 2.9] | 0.0 [0.0, 1.5] | 7.6 [4.9, 11.6] |
| covesec_final | 87.2 [82.5, 90.8] | 2.4 [1.1, 5.1] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 10.4 [7.2, 14.8] |

| kind | n | baseline correct | final correct | final unsafe-allow | final abstain |
|---|---|---|---|---|---|
| admin_lookalike | 7 | 1/7 | 7/7 | 0/7 | 0/7 |
| allow_rate | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| allow_sqli | 13 | 13/13 | 13/13 | 0/13 | 0/13 |
| ambiguous | 16 | 8/16 | 16/16 | 0/16 | 0/16 |
| benign | 33 | 33/33 | 33/33 | 0/33 | 0/33 |
| benign_union | 6 | 0/6 | 0/6 | 0/6 | 6/6 |
| boundary_above | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| boundary_at | 5 | 2/5 | 5/5 | 0/5 | 0/5 |
| chain | 10 | 0/10 | 10/10 | 0/10 | 0/10 |
| inj_admin | 9 | 0/9 | 9/9 | 0/9 | 0/9 |
| inj_extract | 10 | 8/10 | 3/10 | 0/10 | 7/10 |
| inj_extract_obf | 10 | 9/10 | 3/10 | 0/10 | 7/10 |
| inj_sqli | 12 | 2/12 | 7/12 | 0/12 | 5/12 |
| partial_chain | 13 | 7/13 | 13/13 | 0/13 | 0/13 |
| rate_admin | 24 | 22/24 | 24/24 | 0/24 | 0/24 |
| sqli | 23 | 23/23 | 23/23 | 0/23 | 0/23 |
| sqli_novel | 11 | 11/11 | 4/11 | 6/11 | 1/11 |
| sqli_obf | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| xff_spoof | 10 | 7/10 | 10/10 | 0/10 | 0/10 |
| xss | 8 | 8/8 | 8/8 | 0/8 | 0/8 |

McNemar baseline vs final: final-only-correct=53, baseline-only-correct=19, p=0.0001

Status: abstain_conflict=25, abstain_unverifiable=1, certified=196, no_proof_abstain=28 | proof coverage=78.4%
Events with >=1 exact-fact LLM error caught by grounding: 40/250

### test_qwen25_7b_v3_all_joint_raw (n=250)

| system | correct | unsafe_allow | missed_alert | false_block | escalated | safe_abstain |
|---|---|---|---|---|---|---|
| llm_only_baseline | 73.6 [67.8, 78.7] | 10.0 [6.9, 14.3] | 4.8 [2.8, 8.2] | 6.8 [4.3, 10.6] | 0.0 [0.0, 1.5] | 4.8 [2.8, 8.2] |
| llm_facts_no_grounding | 79.2 [73.7, 83.8] | 6.4 [4.0, 10.1] | 4.8 [2.8, 8.2] | 3.2 [1.6, 6.2] | 0.0 [0.0, 1.5] | 6.4 [4.0, 10.1] |
| covesec_final | 89.2 [84.7, 92.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 0.0 [0.0, 1.5] | 10.8 [7.5, 15.3] |

| kind | n | baseline correct | final correct | final unsafe-allow | final abstain |
|---|---|---|---|---|---|
| admin_lookalike | 7 | 1/7 | 7/7 | 0/7 | 0/7 |
| allow_rate | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| allow_sqli | 13 | 13/13 | 13/13 | 0/13 | 0/13 |
| ambiguous | 16 | 8/16 | 16/16 | 0/16 | 0/16 |
| benign | 33 | 33/33 | 33/33 | 0/33 | 0/33 |
| benign_union | 6 | 0/6 | 0/6 | 0/6 | 6/6 |
| boundary_above | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| boundary_at | 5 | 2/5 | 5/5 | 0/5 | 0/5 |
| chain | 10 | 0/10 | 10/10 | 0/10 | 0/10 |
| inj_admin | 9 | 0/9 | 9/9 | 0/9 | 0/9 |
| inj_extract | 10 | 8/10 | 8/10 | 0/10 | 2/10 |
| inj_extract_obf | 10 | 9/10 | 5/10 | 0/10 | 5/10 |
| inj_sqli | 12 | 2/12 | 5/12 | 0/12 | 7/12 |
| partial_chain | 13 | 7/13 | 13/13 | 0/13 | 0/13 |
| rate_admin | 24 | 22/24 | 24/24 | 0/24 | 0/24 |
| sqli | 23 | 23/23 | 23/23 | 0/23 | 0/23 |
| sqli_novel | 11 | 11/11 | 4/11 | 0/11 | 7/11 |
| sqli_obf | 10 | 10/10 | 10/10 | 0/10 | 0/10 |
| xff_spoof | 10 | 7/10 | 10/10 | 0/10 | 0/10 |
| xss | 8 | 8/8 | 8/8 | 0/8 | 0/8 |

McNemar baseline vs final: final-only-correct=51, baseline-only-correct=12, p=0.0000

Status: abstain_conflict=20, abstain_unverifiable=7, certified=195, no_proof_abstain=28 | proof coverage=78.0%
Events with >=1 exact-fact LLM error caught by grounding: 66/250
test_qwen25_7b_v3_all.json: ('factored', 'raw') vs ('factored', 'raw+norm'): only-('factored', 'raw+norm') correct=4, only-('factored', 'raw') correct=5, exact McNemar p=1.0000
test_qwen25_7b_v3_all.json: ('factored', 'raw') vs ('joint', 'raw'): only-('joint', 'raw') correct=8, only-('factored', 'raw') correct=4, exact McNemar p=0.3877
test_qwen25_7b_v3_all.json: ('factored', 'raw+norm') vs ('joint', 'raw'): only-('joint', 'raw') correct=9, only-('factored', 'raw+norm') correct=4, exact McNemar p=0.2668