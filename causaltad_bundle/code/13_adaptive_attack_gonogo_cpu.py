# PAPER 2, STEP 0 (go / no-go): does an ADAPTIVE attacker break detection of an unseen tunnelling tool?
# Compares, at a fixed 1% false-alarm rate on clean benign windows, the share of malicious windows still detected:
#   clean | one fixed random perturbation (paper 1's "all three") | best of Q random in-budget perturbations per window.
# The attacker sees the detector's score (black box) and may add at most +50% bytes and 2x window duration.
# Single seed, 300 malicious windows per tool: a feasibility check only, NOT a result to publish.
# Assumption: padding/dummy packets/jitter are TCP-consistent here; whether a real tunnel can still work with them is NOT tested.
import os, time, pickle
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
dev = 'cpu'

def p_jitter_param(a, rng, sigma, noise_s):
    out = a.copy()
    dt = np.diff(a[:, 0])
    dt2 = dt * np.exp(rng.normal(0, sigma, size=len(dt))) + np.abs(rng.normal(0, noise_s, size=len(dt)))
    out[1:, 0] = np.cumsum(dt2)
    return out

def candidate(a, rng):
    """One random perturbation: dummy packets, then padding, then timing noise (all TCP-consistent)."""
    maxpad = int(rng.randint(0, 129)); k = int(rng.randint(0, 9))
    sigma = rng.uniform(0, 1.0); noise_s = rng.uniform(0, 0.02)
    b = p_inject(a, rng, k) if k > 0 else a
    b = p_pad(b, rng, maxpad) if maxpad > 0 else b
    return p_jitter_param(b, rng, sigma, noise_s)

def within_budget(a, b, max_bytes=1.5, max_time=2.0):
    """The attacker may add at most 50% bytes and double the window duration."""
    return (b[:, 1].sum() / a[:, 1].sum() <= max_bytes) and ((b[-1, 0] + 1e-6) / (a[-1, 0] + 1e-6) <= max_time)

def make_candidates(windows, Q, rng):
    flat, owner = [], []
    for wi, a in enumerate(windows):
        flat.append(a); owner.append(wi)                  # the unmodified window is always an option
        for _ in range(Q):
            b = candidate(a, rng)
            if within_budget(a, b):
                flat.append(b); owner.append(wi)
    return flat, np.array(owner)

def best_scores(flat, owner, scorer, n):
    """Lowest detector score the attacker can reach per window (black-box score access)."""
    s = scorer(flat)
    best = np.full(n, np.inf)
    np.minimum.at(best, owner, s)
    return best

tools, Q, NW, NB = ['dns2tcp', 'dnscat2', 'iodine'], 40, 300, 2000
rows, t0 = [], time.time()
for tool in tools:
    tr, te = split_B(tool)(0)
    rs = np.random.RandomState(1)
    mal_s = rs.choice(te[y[te] == 1], min(NW, int((y[te] == 1).sum())), replace=False)
    ben_s = rs.choice(te[y[te] == 0], min(NB, int((y[te] == 0).sum())), replace=False)
    mal = [doh[i]['pkts'] for i in mal_s]; ben = [doh[i]['pkts'] for i in ben_s]
    rf = RandomForestClassifier(200, random_state=0, n_jobs=-1).fit(X[tr], y[tr])
    cnn = train_cnn(np.stack([seq_feat(doh[i]['pkts']) for i in tr]), y[tr], 0)
    scorers = {'RF': lambda arrs: rf.predict_proba(np.array([stats(a) for a in arrs]))[:, 1],
               'CNN1D': lambda arrs: pred_cnn(cnn, np.stack([seq_feat(a) for a in arrs]))}
    flat, owner = make_candidates(mal, Q, np.random.RandomState(7))          # same candidates for every model
    r = np.random.RandomState(5)
    fixed = [PERTS['all three'](a, r) for a in mal]
    for name, sc in scorers.items():
        thr = np.quantile(sc(ben), 0.99)                                      # 1% false alarms on clean benign windows
        tpr_clean = float((sc(mal) > thr).mean())
        tpr_fixed = float((sc(fixed) > thr).mean())
        tpr_adapt = float((best_scores(flat, owner, sc, len(mal)) > thr).mean())
        rows.append((tool, name, tpr_clean, tpr_fixed, tpr_adapt))
        print(f"unseen {tool:8s} {name:6s} detected: clean {tpr_clean:.2f} | fixed perturbation {tpr_fixed:.2f} | "
              f"adaptive {tpr_adapt:.2f}   ({(time.time()-t0)/60:.1f} min)")
df = pd.DataFrame(rows, columns=['unseen tool', 'model', 'detected clean', 'detected, fixed perturbation', 'detected, adaptive'])
print("\n", df.round(3).to_string(index=False))
print("\nmean over tools:\n", df.groupby('model')[['detected clean', 'detected, fixed perturbation', 'detected, adaptive']].mean().round(3).to_string())
df.to_csv(BASE + '/paper2_adaptive_gonogo.csv', index=False)
