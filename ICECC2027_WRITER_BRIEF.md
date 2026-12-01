# Writing brief: ICECC 2027 paper (AI for digital forensics in IIoT)

You are writing a full research paper in English from the experiments below.
Every number in this brief comes from a result file in the repository
(https://github.com/Mkirik1/xzt-iiot). Use the numbers exactly as given. Do not
round them differently, do not invent new ones, and do not describe experiments
that are not listed here.

## 1. Venue and hard requirements

- **Conference:** ICECC 2027, the 10th International Conference on Electronics,
  Communications and Control Engineering. 18–21 March 2027, Waseda University,
  Tokyo.
- **Session:** the special session on AI in digital forensics and data recovery
  (topics: AI and cybersecurity, digital investigations, IoT, ...).
  **Open question:** on icecc.org, "Special Session 6" is currently listed as
  *Underwater Technologies and Marine IoT*. Before submitting, confirm with the
  session organiser which number to choose in the submission system.
- **Publication:** Lecture Notes in Electrical Engineering (LNEE, Scopus). The
  invitation names Springer.
- **Length:** at least 10 pages. The fee covers up to 12 pages; each extra page
  costs 70 USD. Target 11–12 pages.
- **Template:** https://www.icecc.org/files/template.doc
- **Submission:** http://confsys.iconf.org/submission/icecc2027
- **Deadline:** 5 December 2026 (iconf.org). Check whether the special session
  has its own deadline.
- **Originality:** an earlier, differently focused version of this work
  (zero-trust self-hardening, BSS 2026 workshop) was rejected and is
  unpublished. This paper is a new manuscript with a new focus, new
  experiments and new text. Do not reuse paragraphs from that draft. Do not
  submit it anywhere else in parallel.

## 2. The story in one paragraph

Attacks on Industrial IoT often pass real-time controls. Afterwards the
investigator has only logs. Those logs can be edited, truncated or rewritten
by an attacker who controls the gateway, and the AI verdicts inside them must
be explainable and reproducible to count as evidence. We turn an explainable
zero-trust access gateway into a **forensic-ready evidence source**. It
records every access decision, with its measured attributes and its
explanation, in a forward-secure, externally anchored ledger. We show three
things. First, a simple hash chain (the usual "blockchain-style" log) misses
truncation and re-chaining attacks, while forward-secure tagging plus anchors
detects all eight tampering strategies we tested. Second, an investigator who
re-analyses the ledger after the fact finds far more incidents and attack
evidence than real-time alerts did. Third, on the real Edge-IIoTset, attacks
that evaded the live ML model can be re-detected from the stored evidence, and
the SHAP explanations attached to evidence are reproducible and faithful.

## 3. Title options

1. *Forensic-Ready Zero-Trust Gateways for Industrial IoT: Tamper-Evident Evidence and Explainable AI Attribution*
2. *From Access Decisions to Admissible Evidence: An Explainable, Tamper-Evident Forensic Layer for IIoT Gateways*
3. *Anti-Forensics-Resistant Evidence Ledgers and Retrospective AI Analysis for IIoT Incident Investigation*

## 4. Contributions (use as the bullet list in the Introduction)

1. **Forensic evidence ledger for IIoT gateways.** Every decision record holds
   the device, the measured attributes, the decision, the trust score and the
   explanation. Records are HMAC-tagged under a forward-secure evolving key
   (K_{i+1} = SHA-256("evolve" || K_i), and the old key is erased) and anchored
   every *k* entries to an external append-only witness. The ledger is
   implemented in `src/forensic_ledger.py` and used by the hardware gateway.
2. **Anti-forensics evaluation.** Eight tampering strategies against five
   ledger configurations, on a real 11,532-entry evidence log.
3. **Retrospective incident reconstruction.** An investigator works only from
   the verified ledger: anomaly detection on the logged evidence plus an
   interpretable decision tree for attribution. This is evaluated on 5
   simulated week-long plant campaigns with 60 incidents each.
4. **Reliability of AI evidence on real data (Edge-IIoTset).** We measure
   (a) re-detection of evaded attacks by re-analysing stored evidence,
   (b) reproducibility of SHAP explanations across retrained models, and
   (c) explanation faithfulness with a deletion test.
5. **Physical prototype (in progress).** NodeMCU (ESP8266) devices (sensor,
   pump actuator, attacker) and a laptop gateway over MQTT. The firmware and
   the gateway are implemented and run, but no hardware measurements exist
   yet: describe it as an implementation and demonstrator only (see §9).

## 5. System description (Method section)

- **Gateway decision.** ABAC policies over measured attributes plus a weighted
  trust score:
  T = (0.25·identity + 0.20·integrity + 0.20·behaviour + 0.15·network
  + 0.20·auth − 0.35·anomaly − 0.30·ml_risk) / 1.0,
  clipped to [0, 1]. Decisions: ALLOW, STEP_UP_AUTH, DENY, QUARANTINE
  (QUARANTINE when device integrity < 0.30). Every decision comes with a text
  reason and the top-3 contributing factors.
- **ML model.** XGBoost on Edge-IIoTset (153,180 rows, 43 features) for
  P(malicious), and a 15-class model for attack type. SHAP TreeExplainer
  provides explanations.
- **Ledger configurations compared.**
  - `chain`: plain SHA-256 hash chain (baseline).
  - `chain+anchors`: hash chain plus external anchors.
  - `hmac`: HMAC chain with one static key.
  - `fs`: forward-secure HMAC.
  - `fs+anchors`: forward-secure HMAC plus anchors (the proposed design).

  Anchors: (index, tag) sent every 100 entries to a witness outside the
  attacker's reach. The investigator holds the initial key K_0 and the
  witness.
- **Investigator.** First verifies the ledger. Then:
  - **Alert-only mode:** incidents are runs of non-ALLOW decisions of one
    device, with gap ≤ 30 min.
  - **Retrospective mode:** additionally, an IsolationForest (trained on a
    clean baseline period) flags ALLOWed entries whose logged evidence is
    anomalous. Incidents built only from such flags need at least 3 entries.
  - **Attribution:** a depth-6 decision tree trained on a separate reference
    campaign (a "threat library"). The incident class is the majority vote,
    and the tree path is a human-readable justification.

## 6. Experiments and results (exact numbers)

### 6.1 Anti-forensic tampering (Fig. 14, Fig. 15) — `results/ledger_tamper.json`

**Setup:** the evidence log of campaign seed 2 (11,532 entries), rebuilt under
each configuration. There are 100 random trials per (configuration, attack)
cell.

**Attacks:**
- A1: edit one decision in place.
- A2: delete one entry.
- A3: insert a forged, self-consistently hashed entry.
- A4: swap two adjacent entries.
- A5: truncate the newest 1–500 entries.
- A6: edit one entry and recompute all later links (attacker knows the
  algorithm, not the key).
- A7: erase all entries of one attack incident and re-chain.
- A8: steal the gateway's current key at time t (second half of the week),
  rewrite an entry from before t and re-chain. Only anchors published before
  t are trusted.

**Detection rate (%):**

| Configuration | A1 | A2 | A3 | A4 | A5 | A6 | A7 | A8 |
|---|---|---|---|---|---|---|---|---|
| SHA-256 chain | 100 | 100 | 100 | 100 | **0** | **0** | **0** | **0** |
| chain + anchors | 100 | 100 | 100 | 100 | 99 | 100 | 100 | 100 |
| HMAC chain | 100 | 100 | 100 | 100 | **0** | 100 | 100 | **0** |
| forward-secure HMAC | 100 | 100 | 100 | 100 | **0** | 100 | 100 | 100 |
| forward-secure + anchors | 100 | 100 | 100 | 100 | 91 | 100 | 100 | 100 |

**Key messages:**
- The "blockchain-style" hash chain used by many IoT audit proposals stops
  only naive edits. An attacker who re-chains, or who simply cuts off the
  newest entries, leaves no trace.
- A secret key stops re-chaining. Only key evolution (forward security)
  protects the past against a key thief (A8: HMAC 0% vs forward-secure 100%).
- Only external anchors expose truncation. The residual misses (1–9%) are
  truncations shorter than the distance to the last anchor.

**Localisation** (median |reported − true tampered index|):
- 0 entries for A1, A2, A4, A6, A7 and A8 under keyed schemes.
- A3 insert is located within 1 entry under the plain chain.
- With chain + anchors only, re-chaining is located to within about one
  anchor interval (median 51–59 entries).

**Cost** (Python 3, shared cloud CPU, noisy; say "tens of microseconds"):
- Append: 12–24 µs per entry.
- Verification: 44,000–90,000 entries/s (the full 7-day log in 0.15–0.26 s).
- Storage: 32-byte tag per entry.
- Anchors: 16.4 witness messages per day at k = 100.

**Anchor trade-off (Fig. 15)** — expected detection of a 1–500-entry
truncation, averaged over where the log ends:

| k | Detected | Witness messages/day |
|---|---|---|
| 10 | 95.5% | 164.7 |
| 25 | 95.2% | 65.9 |
| 50 | 92.7% | 32.9 |
| 100 | 87.7% | 16.4 |
| 250 | 72.6% | 6.6 |
| 500 | 47.7% | 3.3 |
| 1000 | 24.0% | 1.6 |

Worst-case undetectable truncation is k − 1 entries.

### 6.2 Incident reconstruction from the ledger (Fig. 13) — `results/forensics_reconstruction.json`

**Setup:**
- A plant of 30 devices runs for 7 days, with legitimate traffic roughly every
  15 minutes per device during working hours.
- 3% of traffic is boundary-normal work (night-shift maintenance, ageing
  devices, unusual but authorised tasks).
- 60 attack incidents per campaign: 6 each of 10 classes, of which 2 classes
  (insider_flood, low_and_slow) are outside the gateway policy's design. Each
  incident is a burst of 5–30 requests on one device.
- Decisions come from the Cycle-0 ABAC policy, with no ML (ml_bridge = None).
- Each campaign has about 11.4–11.6k ledger entries and about 1,000 attack
  requests, of which 32–47% were ALLOWed in real time.
- The investigator is trained on seed 1 and tested on seeds 2–6
  (mean ± std over 5 campaigns).

| Metric | Alert-only | Retrospective |
|---|---|---|
| Incidents found (recall) | 83.3 ± 6.1% | **95.3 ± 1.9%** |
| Incident precision (false incidents) | 100% (0) | 100% (0) |
| Attack type correct (found incidents) | 97.2 ± 2.1% | 92.3 ± 3.2% |
| Attack requests recovered (evidence recall) | 59.2 ± 5.3% | **90.8 ± 1.7%** |
| Median start-time error | 0 s | 0 s |

**Per class:**
- Retrospective analysis finds 100% of incidents for 7 of the 10 classes.
- behavioral_anomaly: 97% found, but only 55% correctly typed.
- privilege_escalation: 90% found, 70% correctly typed. These two classes
  have overlapping attribute ranges by design.
- insider_flood: 67% found in both modes. Its attributes look legitimate; only
  traffic-level ML could reveal it, and ML is off in this experiment.

**Message:** the ledger lets an investigator recover about 31 percentage
points more attack evidence than the alerts the gateway raised in real time,
without false incidents.

### 6.3 Reliability of AI evidence on real Edge-IIoTset (Fig. 16) — `results/forensic_ml_evidence.json`

**Data:** 153,180 rows, 43 features, 15 classes. Split 75/25, stratified, seed
42.

**(a) Re-analysis of evaded evidence.**
- Setup: the same 200 held-out attacks as in the earlier adversarial study.
  Black-box hill-climbing evasion against the original binary model, 3 search
  seeds, under two threat models: permissive (any feature) and strict (14 of
  43 protocol fields frozen).
- Each successful evasion is re-scored by the adversarially trained model
  (300 evasive training examples) and attributed by the 15-class model.
- Permissive: 542 evasions; **540 re-detected (99.6%)**; attack type correct
  for 15.4% of them.
- Strict: 500 evasions; **500 re-detected (100%)**; attack type correct for
  34.0%.
- **Message:** evidence that fooled the live model is still in the ledger and
  is recognised as malicious on re-analysis, but the perturbation destroys
  the attack-type signature. Detection is recovered; attribution is not.
- **Mandatory caveat:** these evasions were crafted against the original
  model only. An attacker who anticipates re-analysis and attacks the hardened
  model directly still evades it in 26.5% (strict) to 55.0% (permissive) of
  cases with 3 restarts (from the earlier adversarial-training study).
  Re-analysis is not a complete defence.

**(b) Explanation reproducibility.**
- 5 multiclass XGBoost models (seeds 0–4, row/column subsampling 0.8) explain
  the same 300 held-out attacks.
- Top-5 SHAP feature overlap (Jaccard): **0.84 ± 0.19**; 10th percentile
  0.67.
- Top-1 feature agreement: **91.2%**.
- SHAP cost: 2.9 ms per sample (15-class model).

**(c) Faithfulness (deletion test).**
- Replace the top-k SHAP features of a sample with the Normal-traffic median
  and measure the drop in confidence for the true attack type (base
  confidence 0.873).

| k | Top-k SHAP | Random |
|---|---|---|
| 1 | 0.624 | 0.028 |
| 2 | 0.806 | 0.057 |
| 3 | 0.860 | 0.078 |
| 5 | 0.869 | 0.141 |
| 10 | 0.873 | 0.287 |

- **Message:** three SHAP-named features carry almost all of the model's
  confidence, so the explanation names the evidence the model actually used.

### 6.4 Baseline model numbers (reuse; earlier experiments, same data)

- Binary XGBoost: F1 = 0.985, ROC-AUC = 0.993.
- 15-class: accuracy 88.7%, macro-F1 0.883.
- SHAP for the binary model: 0.17 ms/sample vs 0.038 ms plain inference.
  This is machine-dependent, so name the machine.
- Undefended model evaded in 100% of blocked held-out attacks (best of 3
  restarts), even by the strict attacker. With adversarial training: 26.5%
  (strict) / 55.0% (permissive).

These can appear in one short "Detector" paragraph or table. They are not the
contribution of this paper.

## 7. Figures to use (all in `figures/`)

| Fig | File | Caption idea |
|---|---|---|
| 1 | `fig7_security_architecture.png` (or redraw) | Forensic-ready gateway: devices → gateway (ABAC + ML + SHAP) → evidence ledger (forward-secure, anchored) → investigator |
| 2 | `fig14_ledger_tamper.png` | Detection of eight anti-forensic tampering strategies |
| 3 | `fig15_anchor_tradeoff.png` | Anchor interval vs truncation detection and witness traffic |
| 4 | `fig13_forensic_reconstruction.png` | Alert-only vs retrospective reconstruction |
| 5 | `fig16_ml_evidence.png` | Re-analysis of evaded evidence, explanation reproducibility, faithfulness |
| (opt.) | `fig2_shap_global_importance.png` | Global SHAP importance of the detector |

Redraw Fig. 1 to show the ledger and the investigator. The old diagram does
not show them.

## 8. Suggested structure (about 11–12 LNEE pages)

1. **Introduction** (1.2 p): IIoT incidents, forensic readiness, the three
   gaps (tamperable logs, unexplained AI verdicts, attacks missed in real
   time), contributions.
2. **Related work** (1.3 p): IoT/IIoT forensics and readiness; secure and
   tamper-evident logging; blockchain-based logs and their limits; XAI for
   intrusion detection and the evaluation of explanations; adversarial ML
   and anti-forensics.
3. **Threat model** (0.6 p): the attacker can evade the detector and, after
   compromise, read and modify the gateway's storage and steal its current
   key. The attacker cannot reach the external witness or K_0.
4. **Forensic-ready gateway design** (1.8 p): §5 above, with the ledger
   algorithm as pseudocode and the investigator pipeline.
5. **Experimental setup** (1 p): data, campaigns, seeds, metrics.
6. **Results** (3 p): §6.1, §6.2, §6.3, plus one detector paragraph (§6.4).
7. **Discussion and limitations** (1 p): §9.
8. **Conclusion and future work** (0.4 p).
9. **References** (about 1 p, 20–30 entries).

## 9. Limitations (must be stated)

1. The incident-reconstruction campaigns are simulated: synthetic attribute
   generators, not a real plant. Only the ML results (§6.3) use real data.
2. In §6.2 the attribution tree knows all 10 classes from the reference
   campaign. "Out-of-distribution" means unknown to the gateway policy, not
   to the investigator.
3. Re-analysis results assume a non-adaptive attacker (see the §6.3 caveat).
4. The firmware hash reported by devices is self-reported. Real attestation
   needs secure boot.
5. Forward security protects only entries written before a key theft. After
   compromise the attacker can append forged entries, and the newest
   (< k) entries before the last anchor can be truncated.
6. Anchors need a trusted external witness. Its availability is assumed, not
   evaluated.
7. Timing numbers come from a Python prototype on shared hardware.
8. The physical testbed is built but has not yet been measured. No hardware
   numbers.

## 10. References to start from (verify every entry before citing)

- B. Schneier, J. Kelsey, "Secure audit logs to support computer forensics", ACM TISSEC, 1999.
- M. Bellare, B. Yee, "Forward integrity for secure audit logs", Tech. report, UCSD, 1997.
- D. Ma, G. Tsudik, "A new approach to secure logging", ACM Trans. on Storage, 2009.
- S. A. Crosby, D. S. Wallach, "Efficient data structures for tamper-evident logging", USENIX Security, 2009.
- S. Zawoad, R. Hasan, "FAIoT: Towards building a forensics aware eco system for the Internet of Things", IEEE SCC, 2015.
- V. R. Kebande, I. Ray, "A generic digital forensic investigation framework for Internet of Things (IoT)", IEEE FiCloud, 2016.
- M. Stoyanova et al., "A survey on the Internet of Things (IoT) forensics: challenges, approaches, and open issues", IEEE Communications Surveys & Tutorials, 2020.
- R. Rowlingson, "A ten step process for forensic readiness", International Journal of Digital Evidence, 2004.
- K. Kent et al., NIST SP 800-86, "Guide to integrating forensic techniques into incident response", 2006.
- S. Rose et al., NIST SP 800-207, "Zero Trust Architecture", 2020.
- M. A. Ferrag et al., "Edge-IIoTset: a new comprehensive realistic cyber security dataset of IoT and IIoT applications", IEEE Access, 2022.
- T. Chen, C. Guestrin, "XGBoost: a scalable tree boosting system", KDD, 2016.
- S. M. Lundberg, S.-I. Lee, "A unified approach to interpreting model predictions", NeurIPS, 2017.
- A. Warnecke et al., "Evaluating explanation methods for deep learning in security", IEEE EuroS&P, 2020.
- B. Biggio, F. Roli, "Wild patterns: ten years after the rise of adversarial machine learning", Pattern Recognition, 2018.
- F. T. Liu, K. M. Ting, Z.-H. Zhou, "Isolation forest", IEEE ICDM, 2008.

Add 5–10 recent (2023–2026) papers on IoT forensics, blockchain logging for
IoT, and XAI-based IDS. Check each one on Google Scholar. Do not cite anything
you have not opened.

## 11. Style rules

- Report mean ± std where given. Name the seeds and the number of trials.
- No "proves", "guarantees" or "fully secure". Say "in our experiments" and
  "under this threat model".
- Every number in the text must match this brief. If you need a number that
  is not here, ask; do not estimate.
- Write simply and clearly. One idea per paragraph.
- Reproducibility statement: code and scripts are at the GitHub repository
  above; `python run_all.py` reproduces everything. Edge-IIoTset must be
  downloaded separately (licence).
