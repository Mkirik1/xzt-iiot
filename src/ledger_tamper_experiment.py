"""
ledger_tamper_experiment.py
-----------------------------
Anti-forensics experiment for the evidence ledger (ICECC 2027 paper).

Input: the 7-day evidence log produced by
self_hardening/forensics_experiment.py (results/forensics_ledger_seed2.json,
~11.5k real gateway decision records with 60 attack incidents).

The log is rebuilt under five ledger configurations and attacked by
eight tampering strategies of increasing strength, 100 random trials each:

  configurations   chain, chain+anchors, hmac, fs, fs+anchors (anchor every 100)
  attacks
    A1 edit          flip one decision (e.g. DENY -> ALLOW) in place
    A2 delete        remove one entry
    A3 insert        insert one forged entry, correctly hashed itself
    A4 reorder       swap two neighbouring entries
    A5 truncate      cut the last 1-500 entries (the newest evidence)
    A6 edit+rechain  edit one entry, recompute every later link/tag
                     (attacker knows the algorithm, not the key)
    A7 erase incident+rechain   delete every entry of one attack incident,
                     renumber and recompute the rest
    A8 key theft     attacker steals the gateway's CURRENT key at time t,
                     then edits an entry before t and recomputes from there

Measured: detection rate, localisation error (|reported first bad index -
true tampered index|), append cost, verification throughput, and the
anchor-interval trade-off for truncation.

Writes results/ledger_tamper.json.
"""

import copy
import json
import random
import statistics
import time
from pathlib import Path

from forensic_ledger import Entry, ForensicLedger, GENESIS_PREV, _payload, evolve, rechain, tag_of

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
TRIALS = 100
WITNESS_BEFORE = None      # set by A8: only anchors before the theft are trustworthy
ANCHOR = 100
CONFIGS = [("chain", None), ("chain", ANCHOR), ("hmac", None), ("fs", None), ("fs", ANCHOR)]
ATTACKS = ["A1_edit", "A2_delete", "A3_insert", "A4_reorder", "A5_truncate",
           "A6_edit_rechain", "A7_erase_incident_rechain", "A8_key_theft"]
KEY0 = b"site-key-ICECC".ljust(32, b"\0")


def label(scheme, anchor):
    return scheme + ("+anchors" if anchor else "")


def build(records, scheme, anchor):
    L = ForensicLedger(scheme, key0=KEY0, anchor_every=anchor)
    for r in records:
        L.append(r["record"], r["ts"])
    return L


def snapshot_keys(scheme, n):
    """Gateway key held at each step (what a thief gets at time t)."""
    keys, k = [], KEY0
    for _ in range(n + 1):
        keys.append(k)
        if scheme == "fs":
            k = evolve(k)
    return keys


def clone(entries):
    return [Entry(e.index, e.ts, e.record, e.prev, e.tag) for e in entries]   # records shared; copy before editing


def flip(e):
    """Change the decision of one entry (a real edit, whatever it was)."""
    e.record = dict(e.record)
    e.record["decision"] = "ALLOW" if e.record["decision"] != "ALLOW" else "DENY"


def attack(name, L, rng, incidents, keys):
    """Return (forged entries, true first tampered position or None)."""
    E = clone(L.entries)
    n = len(E)
    j = rng.randrange(1, n - 2)
    if name == "A1_edit":
        E[j].record = dict(E[j].record)
        E[j].record["decision"] = "ALLOW" if E[j].record["decision"] != "ALLOW" else "DENY"
        return E, j
    if name == "A2_delete":
        del E[j]
        return E, j
    if name == "A3_insert":
        rec = copy.deepcopy(E[j].record); rec["decision"] = "ALLOW"; rec["request_id"] += "-forged"
        prev = E[j - 1].tag
        t = tag_of(L.scheme, b"attacker-guess-key".ljust(32, b"\0"), _payload(j, E[j].ts - 1, rec, prev))
        if L.scheme == "chain":
            t = tag_of("chain", None, _payload(j, E[j].ts - 1, rec, prev))
        E.insert(j, Entry(j, E[j].ts - 1, rec, prev, t))
        return E, j
    if name == "A4_reorder":
        E[j], E[j + 1] = E[j + 1], E[j]
        return E, j
    if name == "A5_truncate":
        k = rng.randint(1, 500)
        return E[:n - k], n - k
    if name == "A6_edit_rechain":
        flip(E[j])
        return rechain(L.scheme, E, j, None), j
    if name == "A7_erase_incident_rechain":
        inc = rng.choice(incidents)
        keep = [e for e in E if e.index not in inc]
        first = min(inc)
        return rechain(L.scheme, keep, first, None), first
    if name == "A8_key_theft":
        t = rng.randrange(n // 2, n)            # compromise in the second half of the week
        j = rng.randrange(1, t)                 # rewrite evidence from before the theft
        flip(E[j])
        stolen = keys[t]
        # hmac: the stolen key IS the key of every entry. fs: the thief only
        # has K_t; the best they can do is use it from j on. From t on the
        # thief owns the gateway, so the log is judged only up to t and only
        # anchors published BEFORE t are trusted (later ones the thief forged).
        global WITNESS_BEFORE
        WITNESS_BEFORE = t
        return rechain(L.scheme, E[:t], j, stolen), j
    raise ValueError(name)


def incidents_from(records):
    """Group blocked entries by device and 30-min gap (attacker's view of
    'the evidence of my attack')."""
    by_dev = {}
    for r in records:
        rec = r["record"]
        if rec["decision"] != "ALLOW":
            by_dev.setdefault(rec["device"], []).append((r["ts"], r["index"]))
    out = []
    for lst in by_dev.values():
        cur = [lst[0]]
        for ts, i in lst[1:]:
            if ts - cur[-1][0] <= 1800:
                cur.append((ts, i))
            else:
                out.append({i for _, i in cur}); cur = [(ts, i)]
        out.append({i for _, i in cur})
    return [s for s in out if len(s) >= 3]


def main():
    records = json.load(open(RESULTS / "forensics_ledger_seed2.json"))
    incidents = incidents_from(records)
    rng = random.Random(2027)
    out = {"n_entries": len(records), "trials": TRIALS, "anchor_every": ANCHOR,
           "n_incidents_attackable": len(incidents), "detection": {}, "localisation": {}, "cost": {}}
    for scheme, anchor in CONFIGS:
        name = label(scheme, anchor)
        t0 = time.perf_counter()
        L = build(records, scheme, anchor)
        append_us = (time.perf_counter() - t0) / len(records) * 1e6
        t0 = time.perf_counter()
        assert L.verify()[0]
        verify_s = time.perf_counter() - t0
        bytes_per_entry = statistics.mean(len(e.tag) // 2 for e in L.entries)   # 32-byte tag
        out["cost"][name] = {"append_us_per_entry": append_us, "verify_s_full_log": verify_s,
                             "verify_entries_per_s": len(records) / verify_s,
                             "tag_bytes_per_entry": bytes_per_entry,
                             "witness_messages": len(L.witness),
                             "witness_messages_per_day": len(L.witness) / 7}
        keys = snapshot_keys(scheme, len(records))
        out["detection"][name], out["localisation"][name] = {}, {}
        for a in ATTACKS:
            det, loc = 0, []
            for _ in range(TRIALS):
                global WITNESS_BEFORE
                WITNESS_BEFORE = None
                forged, j = attack(a, L, rng, incidents, keys)
                full_witness = L.witness
                if WITNESS_BEFORE is not None:
                    L.witness = [w for w in full_witness if w[0] < WITNESS_BEFORE]
                ok, bad, _ = L.verify(forged)
                L.witness = full_witness
                if not ok:
                    det += 1
                    if j is not None and bad is not None:
                        loc.append(abs(bad - j))
            out["detection"][name][a] = det / TRIALS
            out["localisation"][name][a] = {"median_abs_error": statistics.median(loc) if loc else None,
                                            "exact_rate": (sum(1 for x in loc if x == 0) / len(loc)) if loc else None}
        print(f"{name:14s} " + " ".join(f"{a.split('_')[0]}={out['detection'][name][a]:.2f}" for a in ATTACKS)
              + f"  append={append_us:.1f}us verify={len(records)/verify_s:,.0f}/s")
    out["anchor_tradeoff"] = anchor_tradeoff_expected(records)
    json.dump(out, open(RESULTS / "ledger_tamper.json", "w"), indent=2)
    return
    trade = []
    for k in [10, 25, 50, 100, 250, 500, 1000]:
        L = build(records, "fs", k)
        det = 0
        sizes = list(range(1, 501, 5))
        for s in sizes:
            ok, _, _ = L.verify(L.entries[:len(L.entries) - s])
            det += not ok
        last_anchor = L.witness[-1][0] if L.witness else -1
        trade.append({"anchor_every": k, "truncation_detection_rate_1to500": det / len(sizes),
                      "max_undetectable_truncation": len(L.entries) - 1 - last_anchor,
                      "worst_case_exposure_entries": k - 1,
                      "witness_messages_per_day": len(L.witness) / 7})
        print(f"anchor every {k:5d}: truncation detected {det/len(sizes):.3f}, msgs/day {len(L.witness)/7:.0f}")
    out["anchor_tradeoff"] = trade
    json.dump(out, open(RESULTS / "ledger_tamper.json", "w"), indent=2)


def anchor_tradeoff_expected(records, n_checks=60):
    """Truncation detection averaged over where the log happens to end
    (prefixes of the real log ending anywhere in its last 1000 entries),
    so the result does not depend on one lucky/unlucky end position.
    Detection is decided by the verifier; a random subset is re-checked
    with a full L.verify() call to make sure the shortcut agrees."""
    rng = random.Random(7)
    out = []
    n_total = len(records)
    for k in [10, 25, 50, 100, 250, 500, 1000]:
        L = build(records, "fs", k)
        det = tot = 0
        checks = 0
        for n in range(n_total - 1000, n_total, 7):
            anchors = [w for w in L.witness if w[0] < n]
            last = anchors[-1][0] if anchors else -1
            for s in range(1, 501, 25):
                if s >= n:
                    continue
                detected = (n - s) <= last            # an anchored entry was cut off
                if checks < n_checks and rng.random() < 0.02:
                    saved = L.witness
                    L.witness = anchors
                    assert (not L.verify(L.entries[:n - s])[0]) == detected
                    L.witness = saved
                    checks += 1
                det += detected; tot += 1
        out.append({"anchor_every": k, "truncation_detection_rate_1to500": det / tot,
                    "worst_case_exposure_entries": k - 1,
                    "witness_messages_per_day": len(L.witness) / 7})
        print(f"anchor every {k:5d}: expected truncation detection {det/tot:.3f}, msgs/day {len(L.witness)/7:.1f}")
    return out


if __name__ == "__main__":
    import sys
    if "--tradeoff-only" in sys.argv:
        res = json.load(open(RESULTS / "ledger_tamper.json"))
        res["anchor_tradeoff"] = anchor_tradeoff_expected(json.load(open(RESULTS / "forensics_ledger_seed2.json")))
        json.dump(res, open(RESULTS / "ledger_tamper.json", "w"), indent=2)
    else:
        main()
