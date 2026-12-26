# Few-shot helpers (masked-packet pretraining, supervised fitting, prototypical scoring).
# Requires ctad_lib.py to have been exec'd first (uses CNN, dev, doh, y, grp, etc.).
def seq_feat_q(a):
    """Same as seq_feat but the inter-arrival channel is replaced by a coarse log10 bin."""
    f = seq_feat(a).copy()
    dt_ms = np.r_[0.0, np.diff(a[:, 0])] * 1000.0
    f[:, 6] = np.floor(np.log10(np.maximum(dt_ms, 0) + 1.0)) / 3.0
    return f

class MAE(nn.Module):
    """Hide random packets, reconstruct them: self-supervised, uses no labels."""
    def __init__(s):
        super().__init__()
        s.enc = CNN()
        s.dec = nn.Conv1d(64, 15, 1)
    def forward(s, x, mask):
        xin = x.masked_fill(mask.unsqueeze(-1), 0.0)
        h = s.enc.net(xin.transpose(1, 2))
        rec = s.dec(h).transpose(1, 2)
        return ((rec - x) ** 2).mean(-1)[mask].mean()

def pretrain_mae(Xs, seed, epochs=8):
    torch.manual_seed(seed)
    m = MAE().to(dev); opt = torch.optim.Adam(m.parameters(), 1e-3)
    Xt = torch.tensor(Xs)
    for ep in range(epochs):
        m.train(); perm = torch.randperm(len(Xt))
        for i in range(0, len(Xt), 256):
            xb = Xt[perm[i:i + 256]].to(dev)
            mask = torch.rand(xb.shape[0], xb.shape[1], device=dev) < 0.25
            opt.zero_grad(); m(xb, mask).backward(); opt.step()
    return m.enc

def fit(m, Xs, ys, epochs=6, seed=0):
    torch.manual_seed(seed)
    m = m.to(dev); opt = torch.optim.Adam(m.parameters(), 1e-3)
    Xt, yt = torch.tensor(Xs), torch.tensor(ys)
    for ep in range(epochs):
        m.train(); perm = torch.randperm(len(Xt))
        for i in range(0, len(Xt), 256):
            idx = perm[i:i + 256]
            opt.zero_grad()
            F.cross_entropy(m(Xt[idx].to(dev)), yt[idx].to(dev)).backward(); opt.step()
    return m

def embed(m, Xs):
    m.eval(); out = []
    with torch.no_grad():
        for i in range(0, len(Xs), 1024):
            z = m.net(torch.tensor(Xs[i:i + 1024]).to(dev).transpose(1, 2))
            out.append(torch.cat([z.mean(2), z.max(2).values], 1).cpu())
    return torch.cat(out).numpy()

def proto_scores(Zs, ys, Zt):
    nrm = lambda a: a / (np.linalg.norm(a, axis=1, keepdims=True) + 1e-8)
    Zs, Zt = nrm(Zs), nrm(Zt)
    p0, p1 = Zs[ys == 0].mean(0), Zs[ys == 1].mean(0)
    return ((Zt - p0) ** 2).sum(1) - ((Zt - p1) ** 2).sum(1)      # >0 means closer to the malicious prototype

def draw_support(yp, gp, K, rr):
    """K windows per class, each from a different connection; test = all windows of other connections."""
    sup = []
    for lab in (0, 1):
        cand = np.where(yp == lab)[0]
        chosen = rr.choice(np.unique(gp[cand]), K, replace=False)
        sup += [rr.choice(cand[gp[cand] == g]) for g in chosen]
    sup = np.array(sup)
    test = np.where(~np.isin(gp, np.unique(gp[sup])))[0]
    return sup, test

COLS = ['tool', 'seed', 'K', 'rep', 'method', 'AUC', 'F1']
mk_df = lambda d: pd.DataFrame([r for rows in d.values() for r in rows], columns=COLS)
