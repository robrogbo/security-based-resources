# Few-shot comparison: random encoder / SSL / supervised / SSL+supervised / RF on support (paper Table 5).
# CPU, seeds 0-2, K in {1,5,10,20}, 5 support draws. Checkpoint: BASE/fewshot_cnn_partial.pkl
import os, copy
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
exec(open(os.path.join(HERE, 'fewshot_lib.py')).read(), globals())
Xq = np.stack([seq_feat_q(d['pkts']) for d in doh])

tools, seeds, Ks, R = ('dns2tcp', 'dnscat2', 'iodine'), (0, 1, 2), (1, 5, 10, 20), 5
CK = BASE + '/fewshot_cnn_partial.pkl'
done = pickle.load(open(CK, 'rb')) if os.path.exists(CK) else {}
t0 = time.time()
for tool in tools:
    for s in seeds:
        if (tool, s) in done:
            continue
        tr, pool = split_B(tool)(s)
        enc = {}
        torch.manual_seed(s);  enc['random encoder'] = CNN().to(dev)
        mae = pretrain_mae(Xq[tr], s);  enc['SSL pretrained'] = mae
        enc['supervised'] = fit(CNN(), Xq[tr], y[tr], 6, s)
        enc['SSL + supervised'] = fit(copy.deepcopy(mae), Xq[tr], y[tr], 6, s)
        Zp = {n: embed(m, Xq[pool]) for n, m in enc.items()}
        yp, gp = y[pool], grp[pool]
        rows = []
        for K in Ks:
            for r in range(R):
                rr = np.random.RandomState(10000 * s + 100 * K + r)
                sup, test = draw_support(yp, gp, K, rr)
                for n in enc:
                    sc = proto_scores(Zp[n][sup], yp[sup], Zp[n][test])
                    rows.append((tool, s, K, r, n, roc_auc_score(yp[test], sc), f1_score(yp[test], sc > 0)))
                rf = RandomForestClassifier(100, random_state=r, n_jobs=-1).fit(X[pool[sup]], yp[sup])
                pr = rf.predict_proba(X[pool[test]])[:, 1]
                rows.append((tool, s, K, r, 'RF on support', roc_auc_score(yp[test], pr), f1_score(yp[test], pr > 0.5)))
        done[(tool, s)] = rows
        pickle.dump(done, open(CK, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time()-t0)/60:.1f} min)")

df = mk_df(done)
order = ['random encoder', 'SSL pretrained', 'supervised', 'SSL + supervised', 'RF on support']
for metric in ['AUC', 'F1']:
    print(f"\n{metric}")
    print(df.pivot_table(index='method', columns='K', values=metric, aggfunc='mean').loc[order].round(3).to_string())
