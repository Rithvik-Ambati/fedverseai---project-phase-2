"""Federation layouts for the Aegis experiments.

`make_clients(n, ...)` is the existing sub-client split (each natural UCI silo is cut into n/4 random sub-clients,
so the cross-silo non-IID structure is kept).  `dirichlet_alpha` adds an optional label-skew on top: inside each
silo the sub-clients receive label proportions drawn from Dirichlet(alpha) (small alpha = strong skew).
Every layout keeps the same public validation carve-out so all systems compared in one table see the same data.
"""
import numpy as np

from fedsec.data import ClientData, SILOS, load_silos


def make_clients(n_clients=8, seed=0, val_frac=0.08, dataset="heart", dirichlet_alpha=None):
    assert n_clients >= 4
    silos = load_silos(seed, val_frac=val_frac, dataset=dataset)
    counts = [n_clients // 4 + (1 if i < n_clients % 4 else 0) for i in range(4)]
    rng = np.random.RandomState(seed + 1)
    clients, cid = [], 0
    for (name, (Xtr, ytr, Xte, yte, Xva, yva)), k in zip(silos.items(), counts):
        if dirichlet_alpha is None or k == 1:
            idx = rng.permutation(len(ytr))
            parts = np.array_split(idx, k)
        else:
            parts = _dirichlet_split(ytr, k, dirichlet_alpha, rng)
        for part in parts:
            clients.append(ClientData(cid, name if k == 1 else f"{name}-{cid}", Xtr[part], ytr[part], Xte, yte, Xva, yva))
            cid += 1
    return clients


def _dirichlet_split(y, k, alpha, rng, min_size=6):
    """Split indices into k parts with Dirichlet label skew; retry until every part has >= min_size samples."""
    for _ in range(200):
        parts = [[] for _ in range(k)]
        for lab in (0.0, 1.0):
            idx = rng.permutation(np.where(y == lab)[0])
            p = rng.dirichlet([alpha] * k)
            cuts = (np.cumsum(p) * len(idx)).astype(int)[:-1]
            for j, chunk in enumerate(np.split(idx, cuts)):
                parts[j] += chunk.tolist()
        if min(len(p) for p in parts) >= min_size:
            return [np.array(rng.permutation(p)) for p in parts]
    return np.array_split(rng.permutation(len(y)), k)
