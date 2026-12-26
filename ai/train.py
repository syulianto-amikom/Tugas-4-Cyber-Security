import json, joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import GroupKFold, cross_val_predict
from features import FEATURES, baca_flow, jendela

LABEL = {"172.28.0.20": 1, "172.28.0.30": 0}   # penyerang, klien normal
fase = [l.split() for l in open("/data/fase.txt")]      # waktu nama ronde
fase = [(float(t), n, int(r)) for t, n, r in fase]

def cari_fase(t):
    cocok = [(n, r) for mulai, n, r in fase if mulai <= t]
    return cocok[-1] if cocok else (None, None)

data = {"latih": [], "lambat": []}
for src, _, g, x in jendela(baca_flow("/logs/eve.json")):
    nama, ronde = cari_fase(min(f["start"] for f in g))
    if nama in data and src in LABEL:
        data[nama].append((x, LABEL[src], ronde))

def metrik(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"jumlah_sampel": int(len(y)), "TP": int(tp), "FP": int(fp), "FN": int(fn), "TN": int(tn),
            "precision": round(precision_score(y, p, zero_division=0), 4),
            "recall": round(recall_score(y, p, zero_division=0), 4),
            "f1": round(f1_score(y, p, zero_division=0), 4),
            "fpr": round(fp / (fp + tn), 4) if fp + tn else None}

X, y, grup = map(np.array, zip(*data["latih"]))
model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced")
pred = cross_val_predict(model, X, y, groups=grup, cv=GroupKFold(5))
hasil = {"validasi_silang_per_ronde": metrik(y, pred)}
model.fit(X, y)
if data["lambat"]:
    Xs, ys, _ = map(np.array, zip(*data["lambat"]))
    hasil["uji_evasion_lambat"] = metrik(ys, model.predict(Xs))
hasil["feature_importance"] = dict(zip(FEATURES, model.feature_importances_.round(4).tolist()))
joblib.dump({"model": model, "median_normal": np.median(X[y == 0], axis=0)}, "model.joblib")
json.dump(hasil, open("hasil.json", "w"), indent=2)
print(json.dumps(hasil, indent=2))
