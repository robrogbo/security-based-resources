# PAPER 2 extension: adversarial training that also perturbs BENIGN training windows ("+ATb").
# Motivation: in script 15, training on perturbed MALICIOUS windows only (+AT) let the 1D-CNN learn "perturbation = malicious"
# (52% of perturbed benign windows raised an alarm). Here each training set also contains one perturbed copy of every benign window.
# The attack material (candidates, seeds, test windows) is identical to script 15, so results join directly with paper2_main_partial.pkl.
# Resumable: BASE/paper2_atb_partial.pkl. Needs 15_paper2_main.py in the same folder (its function definitions are reused).
import os, time, pickle
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
print("running on:", dev)
src15 = open(os.path.join(HERE, '15_paper2_main.py')).read()
exec(src15[src15.index("def seq_feat_q"):src15.index("TOOLS, SEEDS =")], globals())

TOOLS, SEEDS = ['dns2tcp', 'dnscat2', 'iodine'], (0, 1, 2)
NW, NEVAL, QA, QB = 300, 6000, 100, 50
QS_A, QS_B = [0, 1, 5, 10, 25, 50, 100], [0, 10, 25, 50]
CK = BASE + '/paper2_atb_partial.pkl'
done = pickle.load(open(CK, 'rb')) if os.path.exists(CK) else {}
print(f"already finished: {len(done)} of {len(TOOLS) * len(SEEDS)} runs")
ensure_graphs(['ctg_q', 'msg'])
t0 = time.time()
for tool in TOOLS:
    for s in SEEDS:
        key = (tool, s)
        if key in done:
            continue
        tr, te = split_B(tool)(s)
        te = np.random.RandomState(100 + s).choice(te, min(NEVAL, len(te)), replace=False)
        mal, ben = te[y[te] == 1], te[y[te] == 0]
        mal_s = np.random.RandomState(1 + s).choice(mal, min(NW, len(mal)), replace=False)
        mal_arrs = [doh[i]['pkts'] for i in mal_s]; ben_arrs = [doh[i]['pkts'] for i in ben]

        rs = np.random.RandomState(500 + s)
        def perturb_train(a):
            for _ in range(3):
                b = candidate(a, rs, 'A')
                if within_budget(a, b):
                    return b
            return a
        aug_m = [perturb_train(doh[i]['pkts']) for i in tr[y[tr] == 1]]     # identical to script 15
        aug_b = [perturb_train(doh[i]['pkts']) for i in tr[y[tr] == 0]]     # NEW: perturbed benign copies
        ya = np.r_[y[tr], np.ones(len(aug_m), dtype=y.dtype), np.zeros(len(aug_b), dtype=y.dtype)]
        aug = aug_m + aug_b

        sc = {}
        sc['RF+ATb'] = rf_scorer(RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(
            np.vstack([X[tr], np.array([stats(a) for a in aug])]), ya))
        for name, f in [('CNN1D', seq_feat), ('CNN1D_q', seq_feat_q)]:
            Xc = np.concatenate([np.stack([f(doh[i]['pkts']) for i in tr]), np.stack([f(a) for a in aug])])
            sc[name + '+ATb'] = cnn_scorer(train_cnn(Xc, ya, s), f)
        for mode in ['ctg_q', 'msg']:
            graphs = ([G[mode][i] for i in tr] + [build_graph(a, mode, 1) for a in aug_m] + [build_graph(a, mode, 0) for a in aug_b])
            sc[mode + '+ATb'] = gnn_scorer(train_gnn_graphs(graphs, s), mode)

        flatA, ownA, qA = make_candidates(mal_arrs, QA, np.random.RandomState(7 + s), 'A')
        flatB, ownB, qB = make_candidates(mal_arrs, QB, np.random.RandomState(9 + s), 'B')
        rb = np.random.RandomState(2000 + 7 * s)
        ben_pert = [PERTS['all three'](a, rb) for a in ben_arrs]
        out = {}
        for name, fn in sc.items():
            thr = np.quantile(chunked(fn, ben_arrs), 0.99)
            out[name] = {'clean': float((chunked(fn, mal_arrs) > thr).mean()),
                         'fpr_perturbed_benign': float((chunked(fn, ben_pert) > thr).mean()),
                         'adaptA': detected_at(chunked(fn, flatA), ownA, qA, thr, len(mal_arrs), QS_A),
                         'adaptB': detected_at(chunked(fn, flatB), ownB, qB, thr, len(mal_arrs), QS_B)}
        done[key] = out
        pickle.dump(done, open(CK, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time() - t0) / 60:.1f} min)")

# ---------------- summary, joined with script 15's results ----------------
old = pickle.load(open(BASE + '/paper2_main_partial.pkl', 'rb'))
keys = [k for k in done if k in old]
fam = [('RF', 'RF+AT', 'RF+ATb'), ('CNN1D', 'CNN1D+AT', 'CNN1D+ATb'), ('CNN1D_q', 'CNN1D_q+AT', 'CNN1D_q+ATb'),
       ('ctg_q', 'ctg_q+AT', 'ctg_q+ATb'), ('msg', 'msg+AT', 'msg+ATb')]
def get(n, k):
    return done[k][n] if n.endswith('ATb') else old[k][n]
def mean(n, f): return float(np.mean([f(get(n, k)) for k in keys]))
rows = []
for base, at, atb in fam:
    for n in (base, at, atb):
        rows.append({'model': n, 'clean': mean(n, lambda r: r['clean']), 'adaptive q=10': mean(n, lambda r: r['adaptA'][10]),
                     'adaptive q=100': mean(n, lambda r: r['adaptA'][100]), 'family B q=50': mean(n, lambda r: r['adaptB'][50]),
                     'false alarms, perturbed benign': mean(n, lambda r: r['fpr_perturbed_benign'])})
tab = pd.DataFrame(rows).set_index('model')
print("\nMEAN share detected at 1% false alarms (", len(keys), "runs ): base / +AT (malicious only) / +ATb (malicious and benign)")
print(tab.round(3).to_string())
tab.round(3).to_csv(BASE + '/paper2_atb_summary.csv')
