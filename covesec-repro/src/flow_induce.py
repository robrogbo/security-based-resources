"""
flow_induce.py - rule INDUCTION for the real-traffic tier.

Idea
  The certification layer does not care where rules come from. Here the rule library is induced
  offline from labelled flows and then frozen:
    1. fit a shallow decision tree on TRAIN flows (multiclass on raw labels, integer features);
    2. every leaf is a conjunction of integer threshold tests (exactly the guard form the verifier
       already encodes in Z3);
    3. a leaf becomes a rule ONLY if, on held-out CALIBRATION flows, the Wilson lower bound of its
       action-purity is >= tau and its support is large enough. Leaves that fail are simply not
       rules, so the system abstains there (ALERT, no proof): safe-fail by construction;
    4. VALIDATION flows choose (max_depth, min_leaf, tau_allow, tau_block) by a rule fixed in advance
       and evaluated at the DATASET PREVALENCE (design flows are re-weighted by true label counts):
       smallest abstention subject to unsafe_allow + missed_alert <= 1% AND false_block <= 1%.
       (v1 had no false-block constraint, which let an "always BLOCK" library win; changed after the
       first validation run, before any test data was touched.)
    5. the frozen library is evaluated once on fresh TEST samples (balanced and realistic).
  Each decision still carries the same three-stage proof package; thresholds live in the trusted
  parameter table, so tampering is caught by the rule-library stage.

Limits to state in the paper
  * Rules are induced from this dataset; generalisation to other networks is not claimed.
  * The tree uses CICFlowMeter features of a single flow; no multi-flow context.
  * Leaf purity is measured on a calibration split of the same distribution; it is not a guarantee
    on new traffic. The Z3 proof certifies derivation from the frozen rules, not that they are correct.

The Z3 path is untested in the authoring sandbox; the Python reference is tested.
"""
import math
import random
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from covesec import OUTCOMES, outcome
from flows import FRule, flow_metrics


__version__ = "flow_induce-v3"


# ----------------------------------------------------------------------------
# Utilities
# ----------------------------------------------------------------------------
def wilson_lb(k, n, z=1.96):
    if n == 0:
        return 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h)


def prevalence_weights(events, prevalence):
    """raw_label -> weight so that the design sample reproduces the TRUE label mix of the dataset."""
    cnt = Counter(e["raw_label"] for e in events)
    n = len(events)
    tot = sum(prevalence.get(l, 0) for l in cnt)
    if not tot:
        return {l: 1.0 for l in cnt}
    return {l: (prevalence.get(l, 0) / tot) / (cnt[l] / n) for l in cnt}


def _w(e, wmap):
    return 1.0 if wmap is None else wmap.get(e["raw_label"], 1.0)


def class_priors(events, wmap=None):
    """Share of each TRUE action: the accuracy of a trivial 'always X' policy. Report next to results."""
    tot = sum(_w(e, wmap) for e in events)
    out = Counter()
    for e in events:
        out[e["gt"]] += _w(e, wmap)
    return {a: round(v / tot, 3) for a, v in out.items()}


def split3(events, fractions=(0.5, 0.25, 0.25), seed=7):
    """Stratified by raw label so every split contains every family."""
    rng = random.Random(seed)
    by = defaultdict(list)
    for e in events:
        by[e["raw_label"]].append(e)
    tr, ca, va = [], [], []
    for evs in by.values():
        rng.shuffle(evs)
        n = len(evs)
        a, b = int(n * fractions[0]), int(n * (fractions[0] + fractions[1]))
        tr += evs[:a]
        ca += evs[a:b]
        va += evs[b:]
    for part in (tr, ca, va):
        rng.shuffle(part)
    return tr, ca, va


def available_features(events, exclude=("dst_port",)):
    """Integer features present on every event (dst_port excluded: auth_port/web_port carry the
    port semantics without letting the tree memorise port numbers)."""
    keys = set(events[0]["x"])
    for e in events[1:200]:
        keys &= set(e["x"])
    return sorted(k for k in keys if k not in exclude)


@dataclass
class Library:
    rules: list
    params: dict
    features: list
    meta: dict = field(default_factory=dict)   # rid -> {"n","k","lb","path"}
    config: dict = field(default_factory=dict)

    def extract(self, ev):
        return {f: int(ev["x"].get(f, 0)) for f in self.features}


def make_cond(path):
    """path: list of (feature, op, param_key). Written once; evaluated by Python and by Z3."""
    def cond(f, p):
        c = None
        for feat, op, key in path:
            t = (f[feat] <= p[key]) if op == "<=" else (f[feat] > p[key])
            c = t if c is None else (c & t)
        return c
    return cond


# ----------------------------------------------------------------------------
# Tree -> leaf paths
# ----------------------------------------------------------------------------
@dataclass
class TreeInfo:
    tree: object
    features: list
    leaves: dict   # node_id -> [(feature, op, int_threshold)]


def fit_tree(train, features, max_depth=6, min_leaf=20, seed=0, wmap=None):
    from sklearn.tree import DecisionTreeClassifier
    X = [[int(e["x"].get(f, 0)) for f in features] for e in train]
    y = [e["raw_label"] for e in train]
    clf = DecisionTreeClassifier(max_depth=max_depth, min_samples_leaf=min_leaf, random_state=seed)
    clf.fit(X, y, sample_weight=[_w(e, wmap) for e in train])
    t = clf.tree_
    leaves = {}

    def walk(node, path):
        if t.children_left[node] == -1:
            leaves[node] = path
            return
        feat = features[t.feature[node]]
        k = int(math.floor(t.threshold[node]))      # integer features: x <= t  <=>  x <= floor(t)
        walk(t.children_left[node], path + [(feat, "<=", k)])
        walk(t.children_right[node], path + [(feat, ">", k)])

    walk(0, [])
    return TreeInfo(clf, features, leaves)


def build_library(info, calib, tau_allow=0.95, tau_block=0.90, tau_alert=0.90, min_support=30, wmap=None):
    """Leaves become rules only if their (prevalence-weighted) calibration purity lower bound passes the
    action's tau. The Wilson bound uses the Kish effective sample size, so weighting cannot fake support."""
    X = [[int(e["x"].get(f, 0)) for f in info.features] for e in calib]
    leaf_of = info.tree.apply(X)
    W, W2, N = defaultdict(float), defaultdict(float), Counter()
    WA, RA = defaultdict(lambda: defaultdict(float)), defaultdict(Counter)
    for e, lf in zip(calib, leaf_of):
        w, lf = _w(e, wmap), int(lf)
        W[lf] += w
        W2[lf] += w * w
        N[lf] += 1
        WA[lf][e["gt"]] += w
        RA[lf][e["gt"]] += 1
    tau = {"ALLOW": tau_allow, "BLOCK": tau_block, "ALERT": tau_alert}
    rules, params, meta = [], {}, {}
    for node, path in sorted(info.leaves.items()):
        if N[node] == 0:
            continue
        act = max(WA[node], key=WA[node].get)
        p = WA[node][act] / W[node]
        n_eff = W[node] ** 2 / W2[node]
        lb = wilson_lb(p * n_eff, n_eff)
        if N[node] < min_support or lb < tau[act]:
            continue
        rid = f"LEAF{node}_{act}"
        keyed = [(feat, op, f"t{i}") for i, (feat, op, _) in enumerate(path)]
        params[rid] = {f"t{i}": thr for i, (_, _, thr) in enumerate(path)}
        rules.append(FRule(rid, len(rules) + 1, act, make_cond(keyed), dict(params[rid])))
        meta[rid] = {"n": N[node], "k": RA[node][act], "p": round(p, 3), "n_eff": round(n_eff, 1),
                     "lb": round(lb, 3), "path": path}
    return Library(rules, params, info.features, meta,
                   {"tau": (tau_allow, tau_block, tau_alert), "min_support": min_support,
                    "weighted": wmap is not None})


def library_to_json(lib):
    return {"params": lib.params, "features": lib.features, "config": lib.config,
            "meta": {k: {**v, "path": [list(p) for p in v["path"]]} for k, v in lib.meta.items()},
            "actions": {r.rid: r.action for r in lib.rules}}


def library_from_json(d):
    rules, meta = [], {}
    for i, (rid, m) in enumerate(d["meta"].items()):
        path = [tuple(p) for p in m["path"]]
        keyed = [(feat, op, f"t{j}") for j, (feat, op, _) in enumerate(path)]
        rules.append(FRule(rid, i + 1, d["actions"][rid], make_cond(keyed), dict(d["params"][rid])))
        meta[rid] = {**m, "path": path}
    return Library(rules, d["params"], d["features"], meta, d["config"])


def evaluate_library(events, lib, verify=True):
    return flow_metrics(events, lib.params, lib.rules, lib.extract, verify=verify)


def summarize(m):
    n = m["n"]
    oc = m["oc"]
    unsafe = (oc["unsafe_allow"] + oc["missed_alert"]) / n
    abst = (oc["escalated"] + oc["safe_abstain"]) / n
    bflag = m["benign_flag"] / m["benign_n"] if m["benign_n"] else float("nan")
    return {"correct": oc["correct"] / n, "unsafe": unsafe, "false_block": oc["false_block"] / n,
            "abstain": abst, "benign_flag": bflag}


def weighted_summary_gen(events, params, rules=None, extract=None, wmap=None):
    """Outcome fractions for ANY rule library (hand-written if rules/extract are None), optionally at the
    dataset prevalence (wmap from prevalence_weights)."""
    from flows import build_flow_package
    tot, acc, btot, bflag = 0.0, Counter(), 0.0, 0.0
    for e in events:
        w = _w(e, wmap)
        pkg = build_flow_package(e, params, rules, extract)
        o = outcome(pkg["claimed_action"], e["gt"], pkg["claimed_rule"] is not None)
        acc[o] += w
        tot += w
        if e["group"] == "benign":
            btot += w
            bflag += w * (pkg["claimed_action"] != "ALLOW")
    return {"correct": acc["correct"] / tot, "unsafe": (acc["unsafe_allow"] + acc["missed_alert"]) / tot,
            "false_block": acc["false_block"] / tot, "abstain": (acc["escalated"] + acc["safe_abstain"]) / tot,
            "benign_flag": bflag / btot if btot else float("nan")}


def wilson_ci(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def flow_report(events, name, params, rules=None, extract=None):
    """Security-oriented summary with Wilson 95% intervals: what happens to attacks, infiltration, benign."""
    from flows import build_flow_package
    c = Counter()
    for e in events:
        pkg = build_flow_package(e, params, rules, extract)
        a, gt = pkg["claimed_action"], e["gt"]
        c["n"] += 1
        c["certified"] += pkg["claimed_rule"] is not None
        c["correct"] += a == gt
        if gt == "BLOCK":
            c["blk_n"] += 1
            c["blk_pass"] += a == "ALLOW"
            c["blk_blocked"] += a == "BLOCK"
            c["blk_alert"] += a == "ALERT"
        elif gt == "ALERT":
            c["alr_n"] += 1
            c["alr_pass"] += a == "ALLOW"
        else:
            c["ben_n"] += 1
            c["ben_allowed"] += a == "ALLOW"
            c["ben_blocked"] += a == "BLOCK"

    def line(label, k, n):
        lo, hi = wilson_ci(k, n)
        return f"    {label:<46}{k:>6}/{n:<6} {100 * k / n if n else float('nan'):6.1f}%  [{100 * lo:.1f}, {100 * hi:.1f}]"

    print(f"\n  --- {name} (n={c['n']}) ---")
    print(line("attacks (truth BLOCK) let through as ALLOW", c["blk_pass"], c["blk_n"]))
    print(line("attacks blocked (with proof)", c["blk_blocked"], c["blk_n"]))
    print(line("attacks escalated as ALERT (abstain)", c["blk_alert"], c["blk_n"]))
    print(line("infiltration (truth ALERT) let through as ALLOW", c["alr_pass"], c["alr_n"]))
    print(line("benign allowed", c["ben_allowed"], c["ben_n"]))
    print(line("benign falsely BLOCKED", c["ben_blocked"], c["ben_n"]))
    print(line("benign escalated (alert burden)", c["ben_n"] - c["ben_allowed"] - c["ben_blocked"], c["ben_n"]))
    print(line("decisions carrying a proof (coverage)", c["certified"], c["n"]))
    return dict(c)


def weighted_summary(events, lib, wmap=None):
    return weighted_summary_gen(events, lib.params, lib.rules, lib.extract, wmap)


# ----------------------------------------------------------------------------
# Selection on VALIDATION by a pre-specified rule
# ----------------------------------------------------------------------------
def select_library(train, calib, val, features=None, prevalence=None,
                   depths=(4, 6, 8, 10), min_leaves=(10, 30),
                   tau_allows=(0.9, 0.95, 0.99), tau_blocks=(0.7, 0.8, 0.9, 0.95),
                   max_unsafe=0.01, max_false_block=0.01, verbose=True):
    """Pre-specified criterion, evaluated on VALIDATION at the dataset prevalence (if `prevalence` given):
    among all candidates with (unsafe_allow+missed_alert) <= max_unsafe AND false_block <= max_false_block,
    pick the smallest abstention (ties: more correct). If none qualifies, minimise unsafe+false_block.
    ALLOW leaves need a stricter purity bound (tau_allow) than BLOCK/ALERT leaves (tau_block).
    Returns (best_library, rows, wmap)."""
    features = features or available_features(train)
    wmap = prevalence_weights(train + calib + val, prevalence) if prevalence else None
    rows = []
    for d in depths:
        for ml in min_leaves:
            info = fit_tree(train, features, d, ml, wmap=wmap)
            for ta in tau_allows:
                for tb in tau_blocks:
                    lib = build_library(info, calib, ta, tb, tb, wmap=wmap)
                    lib.config.update({"max_depth": d, "min_leaf": ml, "tau_allow": ta, "tau_block": tb})
                    s = weighted_summary(val, lib, wmap)
                    u = weighted_summary(val, lib, None)
                    rows.append({"depth": d, "min_leaf": ml, "tau_allow": ta, "tau_block": tb,
                                 "rules": len(lib.rules), "n_allow": sum(r.action == "ALLOW" for r in lib.rules),
                                 **s, "balanced_correct": u["correct"], "balanced_unsafe": u["unsafe"],
                                 "balanced_false_block": u["false_block"], "lib": lib})
    ok = [r for r in rows if r["unsafe"] <= max_unsafe and r["false_block"] <= max_false_block]
    best = (min(ok, key=lambda r: (r["abstain"], -r["correct"])) if ok
            else min(rows, key=lambda r: (r["unsafe"] + r["false_block"], r["abstain"])))
    if verbose:
        print("Class priors on validation (accuracy of an 'always X' policy):")
        print("  balanced mix :", class_priors(val))
        if wmap:
            print("  dataset mix  :", class_priors(val, wmap))
        print(f"\n  {'dep':>3}{'leaf':>5}{'t_alw':>6}{'t_blk':>6}{'rules':>6}{'allow':>6} | dataset-mix: {'correct':>8}{'unsafe':>8}"
              f"{'fblock':>8}{'abstain':>8}{'benign_flag':>12} | balanced: {'correct':>8}{'unsafe':>8}{'fblock':>8}")
        for r in rows:
            mark = "  <== selected" if r is best else ""
            print(f"  {r['depth']:>3}{r['min_leaf']:>5}{r['tau_allow']:>6}{r['tau_block']:>6}{r['rules']:>6}{r['n_allow']:>6} | "
                  f"{'':>13}{r['correct']:>8.3f}{r['unsafe']:>8.3f}{r['false_block']:>8.3f}{r['abstain']:>8.3f}"
                  f"{r['benign_flag']:>12.2f} | {'':>9}{r['balanced_correct']:>8.3f}{r['balanced_unsafe']:>8.3f}"
                  f"{r['balanced_false_block']:>8.3f}{mark}")
        print(f"Selection rule (fixed in advance): smallest abstention s.t. unsafe+missed <= {max_unsafe:.0%} "
              f"and false_block <= {max_false_block:.0%} at the dataset mix. Feasible candidates: {len(ok)} of {len(rows)}.")
    return best["lib"], rows, wmap


def render_induced(pkg, lib):
    rid = pkg["claimed_rule"]
    if rid is None:
        return "ALERT (no formal proof): no calibrated rule applies; escalated for human review."
    m = lib.meta[rid]
    tests = " and ".join(f"{f} {op} {pkg['params'][rid]['t' + str(i)]}"
                         for i, (f, op, _) in enumerate(m["path"]))
    return (f"{pkg['claimed_action']}: {tests} (rule {rid}; on held-out calibration flows "
            f"{m['k']}/{m['n']} matched this action, 95% lower bound on purity {m['lb']}).")


# ----------------------------------------------------------------------------
# Self-test on MOCK events (plumbing only)
# ----------------------------------------------------------------------------
def _mock_events(n=2200, seed=0):
    rng = random.Random(seed)
    prof = {"Benign": ("ALLOW", "benign", lambda: rng.choice([30, 80, 200, 15000]), lambda: rng.randint(2, 12),
                       lambda: rng.choice([0, 70, 500, 30000]), lambda: rng.choice([80, 443, 53, 22])),
            "Bot": ("BLOCK", "botnet", lambda: rng.randint(2000, 4200), lambda: 2, lambda: 0, lambda: 8080),
            "DoS-slow": ("BLOCK", "dos", lambda: 0, lambda: rng.randint(10, 20), lambda: rng.randint(7, 107) * 10**6, lambda: 80),
            "FTP-Brute": ("BLOCK", "bruteforce", lambda: 10**6, lambda: 2, lambda: 0, lambda: 21),
            "Infilt": ("ALERT", "infiltration", lambda: rng.randint(100, 10**5), lambda: 2, lambda: 0, lambda: rng.choice([80, 443]))}
    evs = []
    for lab, (gt, gr, rf, pf, df_, portf) in prof.items():
        for _ in range(n // len(prof)):
            pk, port = pf(), portf()
            ev = {"dst_port": port, "protocol": 6, "rate": int(rf()), "fwd_pkts": pk // 2, "bwd_pkts": pk - pk // 2,
                  "duration_us": int(df_()), "raw_label": lab, "group": gr, "gt": gt}
            ev["x"] = {"rate": ev["rate"], "duration_us": ev["duration_us"], "fwd_pkts": ev["fwd_pkts"],
                       "bwd_pkts": ev["bwd_pkts"], "total_pkts": pk, "auth_port": int(port in (21, 22, 23, 3389)),
                       "web_port": int(port in (80, 443, 8080, 8000)), "protocol": 6}
            evs.append(ev)
    rng.shuffle(evs)
    return evs


if __name__ == "__main__":
    print("*** MOCK EVENTS: plumbing self-test only, not real traffic ***")
    from covesec import HAVE_Z3
    ev = _mock_events()
    tr, ca, va = split3(ev[:1600])
    test = ev[1600:]
    prev = {"Benign": 60000, "Bot": 5000, "DoS-slow": 8000, "FTP-Brute": 9000, "Infilt": 2000}
    lib, rows, wmap = select_library(tr, ca, va, prevalence=prev, depths=(3, 5), min_leaves=(10,),
                                     tau_allows=(0.9,), tau_blocks=(0.7, 0.9))
    print("\nLibrary:", len(lib.rules), "rules; Z3 backend:", HAVE_Z3)
    from flows import build_flow_package, evaluate_flows
    evaluate_flows(test, lib.params, rules=lib.rules, extract=lib.extract, name="induced_rules")
    pkg = build_flow_package(test[0], lib.params, lib.rules, lib.extract)
    print("example:", render_induced(pkg, lib))
