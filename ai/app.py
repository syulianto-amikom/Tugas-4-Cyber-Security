import os, joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from features import FEATURES

app = FastAPI()

@app.post("/predict")
def predict(fitur: dict[str, float]):
    if not os.path.exists("model.joblib"):
        raise HTTPException(503, "model belum dilatih")
    if any(k not in fitur for k in FEATURES):
        raise HTTPException(422, f"fitur wajib: {FEATURES}")
    b = joblib.load("model.joblib")
    x = np.array([fitur[k] for k in FEATURES])
    # XAI: seberapa turun skor bila satu fitur diganti nilai normalnya
    variasi = [x]
    for i in range(len(x)):
        v = x.copy(); v[i] = b["median_normal"][i]; variasi.append(v)
    p = b["model"].predict_proba(np.array(variasi))[:, 1]
    andil = sorted(zip(FEATURES, (p[0] - p[1:]).round(4).tolist()), key=lambda a: -a[1])
    return {"threat_score": round(float(p[0]), 4), "fitur_utama": dict(andil[:3])}
