# Attacker-only evaluation for ALL models (fixes the paper-1 threat-model gap; also paper 2's baseline).
# Perturbations are applied to MALICIOUS test windows only. The threshold is set so that 1% of CLEAN benign windows alarm.
# Reports, per model and perturbation: share of malicious windows detected, and AUC (clean benign vs perturbed malicious).
# 3 held-out tools x 3 seeds. Resumable: checkpoint BASE/attacker_only_partial.pkl (delete it if you change GNN_MODES).
import os, time, pickle
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
print("running on:", dev)

GNN_MODES = ['chain', 'ctg', 'chain_q', 'ctg_q', 'msg']      # on a CPU start with ['msg']
seeds, n_eval, tools = (0, 1, 2), 6000, ['dns2tcp', 'dnscat2', 'iodine']
CK = BASE + '/attacker_only_partial.pkl'
done = pickle.load(open(CK, 'rb')) if os.path.exists(CK) else {}
print(f"already finished: {len(done)} of {len(tools) * len(seeds)} runs")
ensure_graphs(GNN_MODES)
t0 = time.time()
for tool in tools:
    for s in seeds:
        key = (tool, s)
        if key in done:
            continue
        tr, te = split_B(tool)(s)
        te = np.random.RandomState(100 + s).choice(te, min(n_eval, len(te)), replace=False)
        mal, ben = te[y[te] == 1], te[y[te] == 0]
        rf = RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(X[tr], y[tr])
        cnn = train_cnn(np.stack([seq_feat(doh[i]['pkts']) for i in tr]), y[tr], s)
        gm = {m: train_gnn(m, tr, s) for m in GNN_MODES}
        score = {'RF': lambda arrs: rf.predict_proba(np.array([stats(a) for a in arrs]))[:, 1],
                 'CNN1D': lambda arrs: pred_cnn(cnn, np.stack([seq_feat(a) for a in arrs]))}
        for m in GNN_MODES:
            score[m] = (lambda mm: (lambda arrs: pred_gnn(gm[mm], [build_graph(a, mm, 0) for a in arrs])))(m)
        ben_arrs = [doh[i]['pkts'] for i in ben]
        pert = {}                                            # perturbed malicious windows, shared by all models
        for pname, pf in PERTS.items():
            r = np.random.RandomState(1000 + 7 * s)
            pert[pname] = [pf(doh[i]['pkts'], r) for i in mal]
        out = {}
        for name, sc in score.items():
            sb = sc(ben_arrs); thr = np.quantile(sb, 0.99)
            out[name] = {}
            for pname in PERTS:
                sm = sc(pert[pname])
                out[name][pname] = (float((sm > thr).mean()),
                                    float(roc_auc_score(np.r_[np.ones(len(sm)), np.zeros(len(sb))], np.r_[sm, sb])))
        done[key] = out
        pickle.dump(done, open(CK, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time() - t0) / 60:.1f} min)")

methods = ['RF', 'CNN1D'] + GNN_MODES
P = list(PERTS)
def agg(idx, ks):
    return pd.DataFrame({m: {p: np.mean([done[k][m][p][idx] for k in ks]) for p in P} for m in methods}).T
allk = list(done)
print("\nMEAN share of malicious windows detected at 1% false alarms (perturbation on malicious windows only)")
print(agg(0, allk).round(3).to_string())
print("\nMEAN AUC (clean benign vs perturbed malicious)")
print(agg(1, allk).round(3).to_string())
print("\nSTD of the detected share across (tool, seed) runs")
print(pd.DataFrame({m: {p: np.std([done[k][m][p][0] for k in allk]) for p in P} for m in methods}).T.round(3).to_string())
for t in tools:
    ks = [k for k in done if k[0] == t]
    if ks:
        print(f"\nunseen {t}: mean share detected")
        print(agg(0, ks).round(3).to_string())
agg(0, allk).round(3).to_csv(BASE + '/attacker_only_detected_summary.csv')
agg(1, allk).round(3).to_csv(BASE + '/attacker_only_auc_summary.csv')
