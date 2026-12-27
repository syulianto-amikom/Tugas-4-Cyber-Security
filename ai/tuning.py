"""Bandingkan lebar jendela 10/30/60 detik pada data yang sama. Model utama tidak diubah."""
import json, os
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_score, recall_score, f1_score
from sklearn.model_selection import GroupKFold, cross_val_predict
import features

DATA = os.environ.get("DATA", "/data")
LABEL = {"172.28.0.20": 1, "172.28.0.30": 0}
fase = [(float(t), n, int(r)) for t, n, r in (l.split() for l in open(f"{DATA}/fase.txt"))]
flows = list(features.baca_flow(f"{DATA}/eve_latih.json"))

def metrik(y, p):
    fp, tn = int(((p == 1) & (y == 0)).sum()), int(((p == 0) & (y == 0)).sum())
    return {"sampel": len(y), "serangan": int(y.sum()),
            "precision": round(precision_score(y, p, zero_division=0), 4),
            "recall": round(recall_score(y, p, zero_division=0), 4),
            "f1": round(f1_score(y, p, zero_division=0), 4),
            "fpr": round(fp / (fp + tn), 4) if fp + tn else None}

hasil = {}
for w in (10, 30, 60):
    features.WINDOW = w
    data = {"latih": [], "lambat": []}
    for src, _, g, x in features.jendela(flows):
        mulai = min(f["start"] for f in g)
        cocok = [(n, r) for t, n, r in fase if t <= mulai]
        if cocok and src in LABEL:
            data[cocok[-1][0]].append((x, LABEL[src], cocok[-1][1]))
    X, y, grup = map(np.array, zip(*data["latih"]))
    Xs, ys, _ = map(np.array, zip(*data["lambat"]))
    model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced")
    cv = metrik(y, cross_val_predict(model, X, y, groups=grup, cv=GroupKFold(5)))
    hasil[f"jendela_{w}s"] = {"validasi": cv, "evasion_lambat": metrik(ys, model.fit(X, y).predict(Xs))}
json.dump(hasil, open(os.environ.get("OUT", "hasil_tuning.json"), "w"), indent=2)
for k, v in hasil.items():
    for n, m in v.items():
        print(k, n, m)
