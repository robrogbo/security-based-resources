# CNN with raw vs binned timing under perturbation (paper Table 4). Was run on CPU, 3 seeds.
# Resumable: progress is checkpointed to BASE/robustness_cnn_q_partial.pkl
import os
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
exec(open(os.path.join(HERE, 'fewshot_lib.py')).read(), globals())

variants = {'CNN1D': seq_feat, 'CNN1D_q': seq_feat_q}
tools, seeds, n_eval = ('dns2tcp', 'dnscat2', 'iodine'), (0, 1, 2), 6000
CK = BASE + '/robustness_cnn_q_partial.pkl'
done = pickle.load(open(CK, 'rb')) if os.path.exists(CK) else {}
print(f"already finished: {len(done)} of {len(tools)*len(seeds)} runs")
t0 = time.time()
for tool in tools:
    mk = split_B(tool)
    for s in seeds:
        if (tool, s) in done:
            continue
        tr, te = mk(s)
        te = np.random.RandomState(100 + s).choice(te, min(n_eval, len(te)), replace=False)
        yt = y[te]
        models = {v: train_cnn(np.stack([f(doh[i]['pkts']) for i in tr]), y[tr], s) for v, f in variants.items()}
        out = {v: {} for v in variants}
        for pname, pf in PERTS.items():
            r = np.random.RandomState(1000 + 7 * s)
            arrs = [pf(doh[i]['pkts'], r) for i in te]
            for v, f in variants.items():
                p = pred_cnn(models[v], np.stack([f(a) for a in arrs]))
                out[v][pname] = metrics(p, yt, s)
        done[(tool, s)] = out
        pickle.dump(done, open(CK, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time()-t0)/60:.1f} min)")

def tool_mean(tool, v, p, idx=0):
    return np.mean([done[(tool, s)][v][p][idx] for s in (0, 1, 2) if (tool, s) in done])
have = [t for t in tools if any((t, s) in done for s in (0, 1, 2))]
avg = {v: {p: np.mean([tool_mean(t, v, p) for t in have]) for p in PERTS} for v in variants}
print("\nAVERAGE AUC over folds")
print(pd.DataFrame(avg).T.round(3).to_string())
print("\nAUC drop vs clean (smaller = more robust)")
print(pd.DataFrame({v: {p: f"{avg[v]['clean'] - avg[v][p]:+.3f}" for p in PERTS if p != 'clean'}
                    for v in variants}).T.to_string())
