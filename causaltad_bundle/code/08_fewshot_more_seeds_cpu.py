# Seeds 3-7 for the two methods that matter (SSL+supervised vs 14-epoch supervised), K in {1,5,20}, 3 draws.
# Then combines all 24 (tool, seed) folds with seeds 0-2 from scripts 06/07 (paper Table 6).
# Checkpoint: BASE/fewshot_moreseeds_partial.pkl
import os, copy
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
exec(open(os.path.join(HERE, 'fewshot_lib.py')).read(), globals())
Xq = np.stack([seq_feat_q(d['pkts']) for d in doh])

tools, seeds, Ks, R = ('dns2tcp', 'dnscat2', 'iodine'), (3, 4, 5, 6, 7), (1, 5, 20), 3
CK3 = BASE + '/fewshot_moreseeds_partial.pkl'
done3 = pickle.load(open(CK3, 'rb')) if os.path.exists(CK3) else {}
t0 = time.time()
for tool in tools:
    for s in seeds:
        if (tool, s) in done3:
            continue
        tr, pool = split_B(tool)(s)
        mae = pretrain_mae(Xq[tr], s)
        ssl = fit(copy.deepcopy(mae), Xq[tr], y[tr], 6, s)
        sup = fit(CNN(), Xq[tr], y[tr], 14, s)
        Z = {'SSL + supervised': embed(ssl, Xq[pool]), 'supervised, 14 epochs': embed(sup, Xq[pool])}
        yp, gp = y[pool], grp[pool]
        rows = []
        for K in Ks:
            for r in range(R):
                rr = np.random.RandomState(10000 * s + 100 * K + r)
                sup_idx, test = draw_support(yp, gp, K, rr)
                for n in Z:
                    sc = proto_scores(Z[n][sup_idx], yp[sup_idx], Z[n][test])
                    rows.append((tool, s, K, r, n, roc_auc_score(yp[test], sc), f1_score(yp[test], sc > 0)))
        done3[(tool, s)] = rows
        pickle.dump(done3, open(CK3, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time()-t0)/60:.1f} min)")

old  = pickle.load(open(BASE + '/fewshot_cnn_partial.pkl', 'rb'))
ctrl = pickle.load(open(BASE + '/fewshot_control_partial.pkl', 'rb'))
df = pd.concat([mk_df(old), mk_df(ctrl), mk_df(done3)])
df = df[df.method.isin(['SSL + supervised', 'supervised, 14 epochs']) & df.K.isin([1, 5, 20])]
rng = np.random.RandomState(0)
for metric in ['AUC', 'F1']:
    piv = df.pivot_table(index=['tool', 'seed', 'K'], columns='method', values=metric, aggfunc='mean')
    fold = (piv['SSL + supervised'] - piv['supervised, 14 epochs']).reset_index(name='diff')
    print("\n" + "=" * 70 + f"\n{metric}: SSL + supervised minus supervised (14 epochs), one number per (tool, seed) fold")
    rows = []
    for K in (1, 5, 20):
        v = fold[fold.K == K]['diff'].values
        boot = [rng.choice(v, len(v)).mean() for _ in range(10000)]
        lo, hi = np.percentile(boot, [2.5, 97.5])
        rows.append({'K': K, 'folds': len(v), 'mean': v.mean(), 'median': np.median(v),
                     '95% CI': f"[{lo:+.3f}, {hi:+.3f}]", 'SSL better': f"{(v > 0).sum()} of {len(v)}",
                     'mean w/o largest fold': np.sort(v)[:-1].mean()})
    print(pd.DataFrame(rows).round(3).to_string(index=False))
    print("\nmean difference per unseen tool")
    print(fold.pivot_table(index='tool', columns='K', values='diff', aggfunc='mean').round(3).to_string())
