# PAPER 2 main experiment: black-box adaptive evasion of DoH-tunnel detectors, and an adversarial-training defence.
# Threat model: the attacker perturbs only its own (malicious) windows, can query the detector's score, and may add at most
# +50% bytes and double the window duration. Defender threshold: 1% false alarms on clean benign test windows (oracle threshold, as in paper 1).
# Per (unseen tool, seed) run and per model we record:
#   clean detection | one fixed random perturbation | adaptive attack at q = 1,5,10,25,50,100 queries (perturbation family A)
#   adaptive attack with an OUT-OF-FAMILY perturbation family B (larger ranges, extra delay scaling), q up to 50
#   false-alarm rate on PERTURBED benign windows (does a defence just flag every perturbed window?)
# Models: RF, CNN1D, CNN1D_q (binned timing), chain, ctg_q, msg  +  adversarially trained: RF+AT, CNN1D+AT, CNN1D_q+AT, ctg_q+AT, msg+AT.
# Adversarial training = clean training set + one family-A-perturbed copy of every malicious training window.
# Resumable: BASE/paper2_main_partial.pkl (delete it if you change the model lists or settings).
import os, time, pickle
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
print("running on:", dev)

def seq_feat_q(a):
    f = seq_feat(a).copy()
    dt_ms = np.r_[0.0, np.diff(a[:, 0])] * 1000.0
    f[:, 6] = np.floor(np.log10(np.maximum(dt_ms, 0) + 1.0)) / 3.0
    return f

def p_jitter_param(a, rng, sigma, noise_s):
    out = a.copy()
    dt = np.diff(a[:, 0])
    dt2 = dt * np.exp(rng.normal(0, sigma, size=len(dt))) + np.abs(rng.normal(0, noise_s, size=len(dt)))
    out[1:, 0] = np.cumsum(dt2)
    return out

def p_delay_scale(a, scale):
    out = a.copy(); out[:, 0] = a[:, 0] * scale
    return out

FAM = {'A': dict(pad=128, k=8, sigma=1.0, noise=0.02, delay=1.0),      # used by the attacker AND for adversarial training
       'B': dict(pad=256, k=12, sigma=1.5, noise=0.05, delay=1.5)}     # held out: only the attacker uses it

def candidate(a, rng, fam='A'):
    f = FAM[fam]
    maxpad = int(rng.randint(0, f['pad'] + 1)); k = int(rng.randint(0, f['k'] + 1))
    sigma = rng.uniform(0, f['sigma']); noise_s = rng.uniform(0, f['noise'])
    scale = rng.uniform(1.0, f['delay']) if f['delay'] > 1.0 else 1.0
    b = p_inject(a, rng, k) if k > 0 else a
    b = p_pad(b, rng, maxpad) if maxpad > 0 else b
    b = p_jitter_param(b, rng, sigma, noise_s)
    return p_delay_scale(b, scale) if scale != 1.0 else b

def within_budget(a, b, max_bytes=1.5, max_time=2.0):
    return (b[:, 1].sum() / a[:, 1].sum() <= max_bytes) and ((b[-1, 0] + 1e-6) / (a[-1, 0] + 1e-6) <= max_time)

def make_candidates(windows, Q, rng, fam):
    flat, owner, qidx = [], [], []
    for wi, a in enumerate(windows):
        flat.append(a); owner.append(wi); qidx.append(0)             # query 0 = the unmodified window
        for q in range(1, Q + 1):
            b = candidate(a, rng, fam)
            if within_budget(a, b):
                flat.append(b); owner.append(wi); qidx.append(q)
    return flat, np.array(owner), np.array(qidx)

def chunked(fn, arrs, size=4000):
    return np.concatenate([fn(arrs[i:i + size]) for i in range(0, len(arrs), size)])

def detected_at(scores, owner, qidx, thr, n, qs):
    """Share of windows still detected if the attacker may use only the first q random candidates."""
    out = {}
    for q in qs:
        m = qidx <= q
        best = np.full(n, np.inf); np.minimum.at(best, owner[m], scores[m])
        out[q] = float((best > thr).mean())
    return out

def train_gnn_graphs(graphs, seed, epochs=6):
    torch.manual_seed(seed); np.random.seed(seed)
    loader = DataLoader(graphs, batch_size=256, shuffle=True)
    m = Net(graphs[0].x.shape[1], graphs[0].edge_attr.shape[1]).to(dev)
    opt = torch.optim.Adam(m.parameters(), 1e-3)
    for ep in range(epochs):
        m.train()
        for b in loader:
            b = b.to(dev); opt.zero_grad()
            F.cross_entropy(m(b), b.y).backward(); opt.step()
    return m

def rf_scorer(rf): return lambda arrs: rf.predict_proba(np.array([stats(a) for a in arrs]))[:, 1]
def cnn_scorer(m, f): return lambda arrs: pred_cnn(m, np.stack([f(a) for a in arrs]))
def gnn_scorer(m, mode): return lambda arrs: pred_gnn(m, [build_graph(a, mode, 0) for a in arrs])

TOOLS, SEEDS = ['dns2tcp', 'dnscat2', 'iodine'], (0, 1, 2)
NW, NEVAL, QA, QB = 300, 6000, 100, 50
QS_A, QS_B = [0, 1, 5, 10, 25, 50, 100], [0, 10, 25, 50]
GNN_STD, GNN_AT = ['chain', 'ctg_q', 'msg'], ['ctg_q', 'msg']
CK = BASE + '/paper2_main_partial.pkl'
done = pickle.load(open(CK, 'rb')) if os.path.exists(CK) else {}
print(f"already finished: {len(done)} of {len(TOOLS) * len(SEEDS)} runs")
ensure_graphs(sorted(set(GNN_STD + GNN_AT)))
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

        # ---- adversarial-training data: one family-A copy of every malicious training window
        rs = np.random.RandomState(500 + s)
        def perturb_train(a):
            for _ in range(3):
                b = candidate(a, rs, 'A')
                if within_budget(a, b):
                    return b
            return a
        aug = [perturb_train(doh[i]['pkts']) for i in tr[y[tr] == 1]]
        ones = np.ones(len(aug), dtype=y.dtype)

        # ---- train all models
        sc = {}
        sc['RF'] = rf_scorer(RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(X[tr], y[tr]))
        sc['RF+AT'] = rf_scorer(RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(
            np.vstack([X[tr], np.array([stats(a) for a in aug])]), np.r_[y[tr], ones]))
        for name, f in [('CNN1D', seq_feat), ('CNN1D_q', seq_feat_q)]:
            Xc = np.stack([f(doh[i]['pkts']) for i in tr])
            sc[name] = cnn_scorer(train_cnn(Xc, y[tr], s), f)
            sc[name + '+AT'] = cnn_scorer(train_cnn(np.concatenate([Xc, np.stack([f(a) for a in aug])]), np.r_[y[tr], ones], s), f)
        for mode in GNN_STD:
            sc[mode] = gnn_scorer(train_gnn_graphs([G[mode][i] for i in tr], s), mode)
        for mode in GNN_AT:
            graphs = [G[mode][i] for i in tr] + [build_graph(a, mode, 1) for a in aug]
            sc[mode + '+AT'] = gnn_scorer(train_gnn_graphs(graphs, s), mode)

        # ---- shared attack material
        flatA, ownA, qA = make_candidates(mal_arrs, QA, np.random.RandomState(7 + s), 'A')
        flatB, ownB, qB = make_candidates(mal_arrs, QB, np.random.RandomState(9 + s), 'B')
        fixed = [PERTS['all three'](a, np.random.RandomState(5 + s)) for a in mal_arrs]
        rb = np.random.RandomState(2000 + 7 * s)
        ben_pert = [PERTS['all three'](a, rb) for a in ben_arrs]

        out = {}
        for name, fn in sc.items():
            thr = np.quantile(chunked(fn, ben_arrs), 0.99)                      # 1% false alarms on clean benign windows
            out[name] = {'clean': float((chunked(fn, mal_arrs) > thr).mean()),
                         'fixed': float((chunked(fn, fixed) > thr).mean()),
                         'fpr_perturbed_benign': float((chunked(fn, ben_pert) > thr).mean()),
                         'adaptA': detected_at(chunked(fn, flatA), ownA, qA, thr, len(mal_arrs), QS_A),
                         'adaptB': detected_at(chunked(fn, flatB), ownB, qB, thr, len(mal_arrs), QS_B)}
        done[key] = out
        pickle.dump(done, open(CK, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time() - t0) / 60:.1f} min)")

# ---------------- summary ----------------
order = ['RF', 'RF+AT', 'CNN1D', 'CNN1D+AT', 'CNN1D_q', 'CNN1D_q+AT', 'chain', 'ctg_q', 'ctg_q+AT', 'msg', 'msg+AT']
order = [n for n in order if all(n in done[k] for k in done)]
def m(n, f): return float(np.mean([f(done[k][n]) for k in done]))
tab = pd.DataFrame({n: {'clean': m(n, lambda r: r['clean']), 'fixed perturbation': m(n, lambda r: r['fixed']),
                        'adaptive q=10': m(n, lambda r: r['adaptA'][10]), 'adaptive q=100': m(n, lambda r: r['adaptA'][100]),
                        'family B q=50': m(n, lambda r: r['adaptB'][50]),
                        'false alarms, perturbed benign': m(n, lambda r: r['fpr_perturbed_benign'])} for n in order}).T
print("\nMEAN share of malicious windows detected at 1% false alarms (", len(done), "runs )")
print(tab.round(3).to_string())
print("\nDetection versus attacker queries per window (family A)")
print(pd.DataFrame({n: {f"q={q}": m(n, lambda r: r['adaptA'][q]) for q in QS_A} for n in order}).T.round(3).to_string())
for tool in TOOLS:
    ks = [k for k in done if k[0] == tool]
    if ks:
        print(f"\nunseen {tool}: adaptive q=100 / family B q=50")
        print(pd.DataFrame({n: {'q=100': float(np.mean([done[k][n]['adaptA'][100] for k in ks])),
                                'B q=50': float(np.mean([done[k][n]['adaptB'][50] for k in ks]))} for n in order}).T.round(3).to_string())
tab.round(3).to_csv(BASE + '/paper2_main_summary.csv')
