"""
forensics_experiment.py
-------------------------
Post-incident forensic reconstruction from the gateway's evidence ledger
(ICECC 2027 digital-forensics paper).

Question: after a week of operation, can an investigator who only has the
gateway's tamper-evident ledger (no live access, no ground truth) find the
attack incidents, say which device was hit, when it started and what kind
of attack it was?

Setup (all reproducible from seeds):
  * A plant of 30 IIoT devices runs for 7 days. Legitimate traffic comes
    from the existing normal and boundary-normal generators (night-shift
    maintenance, ageing devices, unusual-but-legitimate work).
  * 60 attack incidents are injected per campaign: 6 of each of the 8
    known attack classes plus the 2 out-of-distribution classes
    (insider_flood, low_and_slow). An incident is a burst of 5-30
    requests against one device, built by the existing red_agent.
  * Every request is decided by the real Cycle-0 PolicyEngine/TrustEngine
    (ABAC only, ml_bridge=None) and the decision record, with the
    measured attributes and factor breakdown, is appended to a
    forward-secure ForensicLedger (src/forensic_ledger.py). The ground-truth
    label is kept OUTSIDE the ledger.

Investigator (two modes, both read the verified ledger only):
  decision-only   an incident = consecutive non-ALLOW decisions of one
                  device (what a SOC sees from alerts)
  retrospective   additionally flags ALLOWed entries whose logged evidence
                  is anomalous w.r.t. a clean baseline period
                  (IsolationForest), i.e. evidence of attacks the gateway
                  let through in real time
  Attribution: a depth-limited decision tree (its path is a readable
  forensic explanation) trained on a separate reference campaign
  (seed 1, a "threat library"); incident class = majority vote.

Metrics per test campaign (seeds 2-6): incident recall / precision,
attribution accuracy (matched incidents), evidence recall (share of
attack requests that end up inside a matched incident), median start-time
error, plus a per-class table.

Writes results/forensics_reconstruction.json and the evidence log
results/forensics_ledger_seed2.json (used by src/ledger_tamper_experiment.py).
"""

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.tree import DecisionTreeClassifier, export_text

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
sys.path.append(str(HERE.parent / "src"))  # after self_hardening: src/ has its own policy_engine.py

from normal_scenarios import generate_boundary_normal_scenarios, ALLOWED_ROLES_BY_RESOURCE  # noqa: E402
from policy_engine import PolicyEngine  # noqa: E402
from red_agent import OOD_SCENARIOS, SCENARIOS, _apply_scenario, _base_legit_request  # noqa: E402
from trust_engine import TrustEngine, TrustWeights  # noqa: E402
from attributes import (AccessRequest, ContextAttributes, DeviceAttributes,  # noqa: E402
                        NetworkAttributes, SubjectAttributes)
from forensic_ledger import ForensicLedger  # noqa: E402

RESULTS = HERE.parent / "results"
CLASSES = SCENARIOS + OOD_SCENARIOS
N_DEVICES = 30
DAYS = 7
INCIDENTS_PER_CLASS = 6
MIN_RETRO_ENTRIES = 3
GAP_S = 30 * 60                     # entries of one device closer than this belong to one incident
RES_PAIRS = [("PLC_CONTROLLER", "WRITE_SETPOINT", "engineering"),
             ("HMI_WORKSTATION", "READ_STATUS", "operations"),
             ("PUMP_CONTROLLER", "START_STOP", "operations")]
FEATURES = ["identity_confidence", "authentication_strength", "device_integrity", "patch_level",
            "zone_mismatch", "behavioral_trust", "anomaly_score", "off_hours", "trust",
            "decision_code"]
DEC_CODE = {"ALLOW": 0, "STEP_UP_AUTH": 1, "DENY": 2, "QUARANTINE": 3}


def make_engine():
    trust = TrustEngine(TrustWeights.from_yaml(str(HERE / "config/trust_weights.yaml")), ml_bridge=None)
    return trust, PolicyEngine(str(HERE / "config/policies.yaml"), trust)


def fleet(rng):
    devs = []
    for i in range(N_DEVICES):
        res, act, zone = RES_PAIRS[i % 3]
        devs.append({"id": f"dev_{i:02d}", "resource": res, "action": act, "zone": zone,
                     "role": rng.choice(ALLOWED_ROLES_BY_RESOURCE[res])})
    return devs


def normal_request(dev, ts, rng, rid):
    hour = int(ts // 3600) % 24
    return AccessRequest(
        request_id=rid,
        subject=SubjectAttributes(user_id=f"u_{dev['id']}", role=dev["role"],
                                  identity_confidence=rng.uniform(0.82, 0.97),
                                  authentication_strength=rng.uniform(0.82, 0.97)),
        device=DeviceAttributes(device_id=dev["id"], device_integrity=rng.uniform(0.82, 0.98),
                                patch_level=rng.uniform(0.8, 1.0)),
        network=NetworkAttributes(source_zone=dev["zone"], expected_zone=dev["zone"]),
        context=ContextAttributes(behavioral_trust=rng.uniform(0.78, 0.96),
                                  anomaly_score=rng.uniform(0.03, 0.22), access_hour=hour),
        resource=dev["resource"], action=dev["action"], label="normal")


def build_campaign(seed):
    """Return list of (ts, AccessRequest, truth) sorted by time; truth is
    None for legitimate traffic or (incident_id, class)."""
    rng = random.Random(seed)
    devs = fleet(rng)
    events = []
    rid = 0
    # legitimate traffic: each device ~ every 15 min in working hours 7-19,
    # occasional night work
    for day in range(DAYS):
        for d in devs:
            t = day * 86400 + 7 * 3600 + rng.uniform(0, 900)
            while t < day * 86400 + 19 * 3600:
                events.append((t, normal_request(d, t, rng, f"r{rid}"), None)); rid += 1
                t += rng.expovariate(1 / 900)
    # boundary-normal (legitimate but unusual) work: 3% of volume
    n_boundary = int(0.03 * len(events))
    for req in generate_boundary_normal_scenarios(n=n_boundary, seed=seed + 100):
        d = rng.choice(devs)
        day = rng.randrange(DAYS)
        hour = req.context.access_hour
        t = day * 86400 + hour * 3600 + rng.uniform(0, 3600)
        req.request_id = f"r{rid}"; rid += 1
        req.device.device_id = d["id"]
        events.append((t, req, None))
    # attack incidents
    incidents = []
    k = 0
    for cls in CLASSES:
        for _ in range(INCIDENTS_PER_CLASS):
            d = rng.choice(devs)
            day = rng.randrange(DAYS)
            if cls == "abnormal_access_time":
                start = day * 86400 + rng.choice([1, 2, 3, 23]) * 3600 + rng.uniform(0, 1800)
            else:
                start = day * 86400 + rng.uniform(8, 17) * 3600
            n = rng.randint(5, 30)
            t = start
            for j in range(n):
                req = _base_legit_request(f"r{rid}", rng); rid += 1
                req.device.device_id = d["id"]
                req.network.expected_zone = d["zone"]
                req.network.source_zone = d["zone"]
                req.resource, req.action = d["resource"], d["action"]
                req.context.access_hour = int(t // 3600) % 24
                req = _apply_scenario(req, cls, rng)
                if cls == "abnormal_access_time":
                    req.context.access_hour = int(t // 3600) % 24
                events.append((t, req, (k, cls)))
                t += rng.uniform(30, 180)
            incidents.append({"id": k, "cls": cls, "device": d["id"], "start": start, "end": t, "n": n})
            k += 1
    events.sort(key=lambda e: e[0])
    return events, incidents


def record_of(req, dec, trust, ts):
    """What the gateway writes to the ledger (no ground truth in here)."""
    return {
        "request_id": req.request_id, "device": req.device.device_id, "user": req.subject.user_id,
        "role": req.subject.role, "resource": req.resource, "action": req.action,
        "decision": dec.decision, "trust": round(dec.trust_score, 4),
        "why": dec.explanation[:200], "failed": dec.failed_conditions,
        "attributes": {
            "identity_confidence": round(req.subject.identity_confidence, 4),
            "authentication_strength": round(req.subject.authentication_strength, 4),
            "device_integrity": round(req.device.device_integrity, 4),
            "patch_level": round(req.device.patch_level, 4),
            "source_zone": req.network.source_zone, "expected_zone": req.network.expected_zone,
            "behavioral_trust": round(req.context.behavioral_trust, 4),
            "anomaly_score": round(req.context.anomaly_score, 4),
            "access_hour": req.context.access_hour},
        "top_factors": {k: round(v, 4) for k, v in sorted(trust.factor_breakdown(req).items(),
                                                          key=lambda kv: -abs(kv[1]))[:3]},
    }


def run_gateway(events, seed):
    trust, policy = make_engine()
    ledger = ForensicLedger("fs", key0=f"site-key-{seed}".encode().ljust(32, b"\0"), anchor_every=100)
    truth = []
    for ts, req, gt in events:
        dec = policy.evaluate(req)
        ledger.append(record_of(req, dec, trust, ts), ts)
        truth.append(gt)
    return ledger, truth


def features(rec):
    a = rec["attributes"]
    h = a["access_hour"]
    return [a["identity_confidence"], a["authentication_strength"], a["device_integrity"],
            a["patch_level"], float(a["source_zone"] != a["expected_zone"]), a["behavioral_trust"],
            a["anomaly_score"], float(h < 6 or h >= 21), rec["trust"], DEC_CODE[rec["decision"]]]


def train_investigator(seed):
    """Reference campaign = the investigator's threat library + clean baseline."""
    events, _ = build_campaign(seed)
    ledger, truth = run_gateway(events, seed)
    X = np.array([features(e.record) for e in ledger.entries])
    y = np.array(["normal" if t is None else t[1] for t in truth])
    tree = DecisionTreeClassifier(max_depth=6, min_samples_leaf=5, random_state=0,
                                  class_weight="balanced").fit(X, y)
    clean = X[y == "normal"]
    iso = IsolationForest(n_estimators=200, contamination=0.01, random_state=0).fit(clean)
    return tree, iso


def reconstruct(ledger, tree, iso, mode):
    ok, bad, why = ledger.verify()
    assert ok, f"ledger failed verification: {why} at {bad}"
    recs = [e.record for e in ledger.entries]
    ts = [e.ts for e in ledger.entries]
    X = np.array([features(r) for r in recs])
    flagged = np.array([r["decision"] != "ALLOW" for r in recs])
    if mode == "retrospective":
        flagged |= iso.predict(X) == -1
    pred = tree.predict(X)
    by_dev = defaultdict(list)
    for i in np.where(flagged)[0]:
        by_dev[recs[i]["device"]].append(i)
    out = []
    for dev, idx in by_dev.items():
        cur = [idx[0]]
        for i in idx[1:]:
            if ts[i] - ts[cur[-1]] <= GAP_S:
                cur.append(i)
            else:
                out.append(cur); cur = [i]
        out.append(cur)
    incidents = []
    blocked = {i for i, r in enumerate(recs) if r["decision"] != "ALLOW"}
    for grp in out:
        # an incident built only from retrospective anomaly flags (no blocked
        # request at all) must contain at least MIN_RETRO_ENTRIES entries:
        # single odd-looking requests are normal operational noise, attacks
        # come in bursts
        if not blocked.intersection(grp) and len(grp) < MIN_RETRO_ENTRIES:
            continue
        votes = Counter(p for p in pred[grp] if p != "normal")
        cls = votes.most_common(1)[0][0] if votes else "unknown"
        incidents.append({"device": recs[grp[0]]["device"], "start": ts[grp[0]], "end": ts[grp[-1]],
                          "entries": grp, "cls": cls})
    return incidents


def score(pred, truth_inc, truth_entries):
    matched_true, matched_pred = {}, set()
    for pi, p in enumerate(pred):
        best = None
        for t in truth_inc:
            if t["device"] == p["device"] and p["start"] <= t["end"] + GAP_S and p["end"] >= t["start"] - GAP_S:
                ov = sum(1 for i in p["entries"] if truth_entries[i] is not None and truth_entries[i][0] == t["id"])
                if ov and (best is None or ov > best[1]):
                    best = (t["id"], ov)
        if best:
            matched_pred.add(pi)
            tid = best[0]
            if tid not in matched_true or best[1] > matched_true[tid][1]:
                matched_true[tid] = (pi, best[1])
    per_class = defaultdict(lambda: {"n": 0, "found": 0, "attributed": 0})
    start_err, ev_hit = [], 0
    for t in truth_inc:
        c = per_class[t["cls"]]; c["n"] += 1
        if t["id"] in matched_true:
            p = pred[matched_true[t["id"]][0]]
            c["found"] += 1
            c["attributed"] += int(p["cls"] == t["cls"])
            start_err.append(abs(p["start"] - t["start"]))
            ev_hit += sum(1 for i in p["entries"] if truth_entries[i] is not None and truth_entries[i][0] == t["id"])
    n_attack_entries = sum(1 for x in truth_entries if x is not None)
    found = sum(c["found"] for c in per_class.values())
    return {
        "incident_recall": found / len(truth_inc),
        "incident_precision": len(matched_pred) / len(pred) if pred else 0.0,
        "false_incidents": len(pred) - len(matched_pred),
        "attribution_accuracy": (sum(c["attributed"] for c in per_class.values()) / found) if found else 0.0,
        "evidence_recall": ev_hit / n_attack_entries,
        "median_start_error_s": float(np.median(start_err)) if start_err else None,
        "per_class": {k: dict(v) for k, v in per_class.items()},
    }


def main():
    RESULTS.mkdir(exist_ok=True)
    tree, iso = train_investigator(seed=1)
    feats_used = export_text(tree, feature_names=FEATURES, max_depth=3)
    runs = {"decision_only": [], "retrospective": []}
    stats = []
    for seed in range(2, 7):
        events, incidents = build_campaign(seed)
        ledger, truth = run_gateway(events, seed)
        stats.append({"seed": seed, "entries": len(ledger.entries),
                      "attack_entries": sum(t is not None for t in truth),
                      "attack_entries_allowed": sum(t is not None and e.record["decision"] == "ALLOW"
                                                    for t, e in zip(truth, ledger.entries))})
        for mode in runs:
            r = score(reconstruct(ledger, tree, iso, mode), incidents, truth)
            r["seed"] = seed
            runs[mode].append(r)
            print(f"seed {seed} {mode:13s} recall={r['incident_recall']:.3f} prec={r['incident_precision']:.3f} "
                  f"attr={r['attribution_accuracy']:.3f} evid={r['evidence_recall']:.3f} "
                  f"start_err={r['median_start_error_s']:.0f}s false={r['false_incidents']}")
        if seed == 2:
            json.dump([{"index": e.index, "ts": e.ts, "record": e.record, "prev": e.prev, "tag": e.tag}
                       for e in ledger.entries], open(RESULTS / "forensics_ledger_seed2.json", "w"))
    summary = {}
    for mode, rs in runs.items():
        summary[mode] = {m: {"mean": float(np.mean([r[m] for r in rs])), "std": float(np.std([r[m] for r in rs]))}
                         for m in ["incident_recall", "incident_precision", "attribution_accuracy",
                                   "evidence_recall", "median_start_error_s", "false_incidents"]}
        pc = defaultdict(lambda: {"n": 0, "found": 0, "attributed": 0})
        for r in rs:
            for c, v in r["per_class"].items():
                for k2 in v:
                    pc[c][k2] += v[k2]
        summary[mode]["per_class"] = {c: {"recall": v["found"] / v["n"],
                                          "attribution": (v["attributed"] / v["found"]) if v["found"] else 0.0}
                                      for c, v in pc.items()}
    out = {"setup": {"devices": N_DEVICES, "days": DAYS, "incidents_per_campaign": len(CLASSES) * INCIDENTS_PER_CLASS,
                     "classes": CLASSES, "train_seed": 1, "test_seeds": [2, 3, 4, 5, 6], "gap_s": GAP_S, "min_retro_entries": MIN_RETRO_ENTRIES,
                     "ledger": "fs (forward-secure HMAC), anchor every 100 entries", "policy": "Cycle-0 ABAC"},
           "campaign_stats": stats, "summary": summary, "runs": runs, "attribution_tree_top": feats_used}
    json.dump(out, open(RESULTS / "forensics_reconstruction.json", "w"), indent=2)
    print(json.dumps({m: {k: round(v["mean"], 3) for k, v in s.items() if k != "per_class"}
                      for m, s in summary.items()}, indent=1))


if __name__ == "__main__":
    main()
