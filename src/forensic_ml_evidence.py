"""
forensic_ml_evidence.py
-------------------------
ML side of the ICECC 2027 digital-forensics paper, on the real Edge-IIoTset.
Three questions an investigator (and a court) would ask about AI-produced
evidence:

E1  Recovery of evaded evidence. An attacker evaded the gateway's model
    (anti-forensics: the malicious traffic was ALLOWed and looks benign).
    Because the ledger keeps the full feature vector of every request, the
    investigator can re-examine old evidence later with a hardened model.
    How much of the evaded evidence does re-analysis recover, and is the
    attack type still identified correctly?
      - 200 held-out attacks (the shared held_out_attack_sample), evaded
        against the ORIGINAL binary model under the permissive and the
        strict threat model, seeds 42/43/44 (same search as Track 1.5)
      - every successful evasion is re-scored by the adversarially trained
        model (trained exactly as in adversarial_training_defense.py) and
        attributed by the 15-class model.
      Caveat to state: the evasions were crafted against the original
      model; an attacker who anticipates re-analysis could target both.

E2  Reproducibility of explanations. Is the SHAP explanation attached to a
    piece of evidence stable, or would a re-trained model tell a different
    story? Five multiclass XGBoost models (seeds 0-4, row/column
    subsampling 0.8) explain the same 300 held-out attacks; we report the
    pairwise Jaccard overlap of the top-5 features and the agreement of the
    top-1 feature.

E3  Faithfulness of explanations (deletion test). Replacing the top-k SHAP
    features of a sample with the Normal-class median should destroy the
    model's confidence much faster than replacing k random features, if
    the explanation names the evidence the model really used.

Writes results/forensic_ml_evidence.json.
"""

import json
import time
from itertools import combinations
from pathlib import Path

import numpy as np
import pandas as pd
import shap
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from adversarial_evasion import (compute_feature_bounds, evasion_search, held_out_attack_sample,
                                 predict_p_malicious)
from adversarial_evasion_constrained import SEARCH_SEEDS, TIERS, split_features
from adversarial_training_defense import N_ADV_TRAIN_SAMPLES, train_xgb
from policy_engine import decide
from train_trust_model import DATA_PATH, load_and_encode

RESULTS_PATH = "./results/forensic_ml_evidence.json"
N_EXPLAIN = 300
TOPK = 5
STABILITY_SEEDS = [0, 1, 2, 3, 4]
DELETION_K = [1, 2, 3, 4, 5, 6, 8, 10]


def multiclass_model(X, y, n_classes, seed, subsample=0.8):
    return XGBClassifier(n_estimators=150, max_depth=8, learning_rate=0.1, objective="multi:softprob",
                         num_class=n_classes, eval_metric="mlogloss", subsample=subsample,
                         colsample_bytree=subsample, random_state=seed, n_jobs=-1).fit(X, y)


def class_shap(explainer, X, cls_idx):
    """|SHAP| of the given class per sample, shape (n, n_features)."""
    sv = explainer.shap_values(X)
    if isinstance(sv, list):                         # older shap: list per class
        sv = np.stack(sv, axis=-1)
    sv = np.asarray(sv)
    return np.abs(sv[np.arange(len(X)), :, cls_idx])


def main():
    out = {}
    df, feature_cols, _ = load_and_encode(DATA_PATH)
    X, yb = df[feature_cols], df["label_binary"]
    X_train, X_test, y_train, y_test, idx_train, idx_test = train_test_split(
        X, yb, df.index, test_size=0.25, random_state=42, stratify=yb)
    bounds = compute_feature_bounds(df, feature_cols)
    le = LabelEncoder().fit(df["label_attack_type"])
    ym = pd.Series(le.transform(df["label_attack_type"]), index=df.index)
    n_cls = len(le.classes_)

    # ---------------- E1: recovery of evaded evidence -----------------------
    import os, sys
    if "--reuse-e1" in sys.argv and os.path.exists(RESULTS_PATH + ".e1"):
        out = json.load(open(RESULTS_PATH + ".e1"))
        print("E1: reusing checkpoint")
    else:
        print("E1: training original and adversarially trained binary models...")
        clf_orig = train_xgb(X_train, y_train)
        train_attack_idx = idx_train[y_train == 1]
        adv_idx = np.random.RandomState(1).choice(train_attack_idx, size=min(N_ADV_TRAIN_SAMPLES, len(train_attack_idx)),
                                                  replace=False)
        rng = np.random.default_rng(7)
        adv_rows = [evasion_search(clf_orig, feature_cols, bounds, df.loc[i, feature_cols].to_dict(), rng,
                                   max_iters=60)[0] for i in adv_idx]
        adv_df = pd.DataFrame(adv_rows)[feature_cols]
        clf_def = train_xgb(pd.concat([X_train, adv_df], ignore_index=True),
                            pd.concat([y_train.reset_index(drop=True), pd.Series([1] * len(adv_df))], ignore_index=True))
        print("E1: multiclass attribution model...")
        clf_mc = multiclass_model(X.loc[idx_train], ym.loc[idx_train], n_cls, seed=42, subsample=1.0)

        attacks = held_out_attack_sample(df, feature_cols)
        rows = [r[feature_cols].to_dict() for _, r in attacks.iterrows()]
        true_type = le.transform(attacks["label_attack_type"])
        e1 = {}
        for tier in ["permissive", "strict"]:
            mutable, _ = split_features(feature_cols, TIERS[tier])
            evaded, recovered, attributed, attributed_orig = 0, 0, 0, 0
            per_seed = []
            for seed in SEARCH_SEEDS:
                g = np.random.default_rng(seed)
                ev = rec = 0
                for i, orig in enumerate(rows):
                    if decide(1 - predict_p_malicious(clf_orig, feature_cols, orig)) == "ALLOW":
                        continue
                    adv, p, _ = evasion_search(clf_orig, feature_cols, bounds, orig, g, mutable_cols=mutable)
                    if decide(1 - p) != "ALLOW":
                        continue
                    ev += 1
                    if decide(1 - predict_p_malicious(clf_def, feature_cols, adv)) != "ALLOW":
                        rec += 1
                        xa = pd.DataFrame([adv])[feature_cols]
                        attributed += int(clf_mc.predict(xa)[0] == true_type[i])
                    attributed_orig += int(clf_mc.predict(pd.DataFrame([adv])[feature_cols])[0] == true_type[i])
                per_seed.append({"seed": seed, "evaded": ev, "recovered": rec})
                evaded += ev; recovered += rec
                print(f"  {tier} seed {seed}: evaded {ev}, recovered by re-analysis {rec}")
            e1[tier] = {"evaded_total": evaded, "recovered_total": recovered,
                        "recovery_rate": recovered / evaded if evaded else None,
                        "attribution_accuracy_of_recovered": attributed / recovered if recovered else None,
                        "attribution_accuracy_of_all_evaded": attributed_orig / evaded if evaded else None,
                        "per_seed": per_seed}
        out["E1_recovery_of_evaded_evidence"] = e1
        json.dump(out, open(RESULTS_PATH + ".e1", "w"), indent=2)      # checkpoint: E1 is the slow part

    # ---------------- E2: explanation stability -----------------------------
    print("E2: explanation stability across re-trained models...")
    test_att = [i for i in idx_test if yb.loc[i] == 1]
    explain_idx = pd.Index(test_att).to_series().sample(n=N_EXPLAIN, random_state=3).index
    Xe = X.loc[explain_idx]
    cls_e = ym.loc[explain_idx].values
    tops, top1, t_shap = [], [], []
    models = []
    for s in STABILITY_SEEDS:
        m = multiclass_model(X.loc[idx_train], ym.loc[idx_train], n_cls, seed=s)
        models.append(m)
        ex = shap.TreeExplainer(m)
        t0 = time.perf_counter()
        A = class_shap(ex, Xe, cls_e)
        t_shap.append((time.perf_counter() - t0) / len(Xe) * 1000)
        tops.append([set(np.argsort(-a)[:TOPK]) for a in A])
        top1.append(np.argmax(A, axis=1))
        print(f"  seed {s}: SHAP {t_shap[-1]:.2f} ms/sample")
    jacc, agree1 = [], []
    for a, b in combinations(range(len(STABILITY_SEEDS)), 2):
        jacc += [len(tops[a][i] & tops[b][i]) / len(tops[a][i] | tops[b][i]) for i in range(N_EXPLAIN)]
        agree1.append(float(np.mean(top1[a] == top1[b])))
    out["E2_explanation_stability"] = {
        "n_samples": N_EXPLAIN, "models": len(STABILITY_SEEDS), "top_k": TOPK,
        "top5_jaccard_mean": float(np.mean(jacc)), "top5_jaccard_std": float(np.std(jacc)),
        "top5_jaccard_p10": float(np.percentile(jacc, 10)),
        "top1_agreement_mean": float(np.mean(agree1)),
        "shap_ms_per_sample_multiclass": float(np.mean(t_shap)),
        "jaccard_hist": np.histogram(jacc, bins=10, range=(0, 1))[0].tolist(),
    }

    # ---------------- E3: deletion faithfulness -----------------------------
    print("E3: deletion test...")
    m = models[0]
    ex = shap.TreeExplainer(m)
    A = class_shap(ex, Xe, cls_e)
    normal_cls = list(le.classes_).index("Normal") if "Normal" in le.classes_ else None
    ref = (X.loc[idx_train][ym.loc[idx_train] == normal_cls] if normal_cls is not None
           else X.loc[idx_train]).median()
    base_p = m.predict_proba(Xe)[np.arange(N_EXPLAIN), cls_e]
    r = np.random.default_rng(0)
    curve_shap, curve_rand = [], []
    Xa = Xe.values.astype(float)
    for k in DELETION_K:
        Xs = Xa.copy()
        order = np.argsort(-A, axis=1)[:, :k]
        for i in range(N_EXPLAIN):
            Xs[i, order[i]] = ref.values[order[i]]
        ps = m.predict_proba(pd.DataFrame(Xs, columns=feature_cols))[np.arange(N_EXPLAIN), cls_e]
        rand_drops = []
        for _ in range(5):
            Xr = Xa.copy()
            for i in range(N_EXPLAIN):
                cols = r.choice(len(feature_cols), size=k, replace=False)
                Xr[i, cols] = ref.values[cols]
            pr = m.predict_proba(pd.DataFrame(Xr, columns=feature_cols))[np.arange(N_EXPLAIN), cls_e]
            rand_drops.append(float(np.mean(base_p - pr)))
        curve_shap.append(float(np.mean(base_p - ps)))
        curve_rand.append(float(np.mean(rand_drops)))
        print(f"  k={k}: confidence drop SHAP-top {curve_shap[-1]:.3f} vs random {curve_rand[-1]:.3f}")
    out["E3_deletion_faithfulness"] = {"k": DELETION_K, "mean_conf_drop_shap_topk": curve_shap,
                                       "mean_conf_drop_random_k": curve_rand,
                                       "base_confidence_mean": float(np.mean(base_p)),
                                       "reference": "Normal-class median" if normal_cls is not None else "train median"}
    out["setup"] = {"dataset_rows": len(df), "features": len(feature_cols), "classes": le.classes_.tolist(),
                    "held_out_attacks": 200, "search_seeds": SEARCH_SEEDS}
    json.dump(out, open(RESULTS_PATH, "w"), indent=2)
    print(json.dumps({k: v for k, v in out.items() if k != "setup"}, indent=1)[:3000])


if __name__ == "__main__":
    main()
