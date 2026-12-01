"""Figures for the ICECC 2027 digital-forensics paper.

  fig13_forensic_reconstruction.png  incident reconstruction from the ledger:
      alert-only vs retrospective investigator (forensics_experiment.py)
  fig14_ledger_tamper.png            detection of 8 anti-forensic tampering
      attacks under 5 ledger configurations (ledger_tamper_experiment.py)
  fig15_anchor_tradeoff.png          witness anchor interval vs truncation
      detection and witness traffic
  fig16_ml_evidence.png              recovery of evaded evidence, explanation
      reproducibility and faithfulness (forensic_ml_evidence.py, real data)
"""

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

plt.rcParams.update({"font.size": 10, "figure.dpi": 150, "savefig.dpi": 300})
ROOT = Path(__file__).resolve().parent.parent
R, F = ROOT / "results", ROOT / "figures"
GRAY, BLUE, ORANGE = "#9ca3af", "#2a78d6", "#eb6834"


def style(ax):
    ax.spines[["top", "right"]].set_visible(False)
    ax.yaxis.grid(True, color="#e5e7eb", linewidth=0.8)
    ax.set_axisbelow(True)


def fig13():
    d = json.load(open(R / "forensics_reconstruction.json"))
    S = d["summary"]
    modes = [("decision_only", "Alert-only (blocked requests)", GRAY),
             ("retrospective", "Retrospective (ledger evidence + anomaly)", BLUE)]
    metrics = [("incident_recall", "Incidents\nfound"), ("incident_precision", "Incident\nprecision"),
               ("attribution_accuracy", "Attack type\ncorrect"), ("evidence_recall", "Attack requests\nrecovered")]
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.6), gridspec_kw={"width_ratios": [1, 1.5]})
    ax = axes[0]
    x, w = np.arange(len(metrics)), 0.36
    for j, (k, lab, c) in enumerate(modes):
        m = [S[k][key]["mean"] * 100 for key, _ in metrics]
        sd = [S[k][key]["std"] * 100 for key, _ in metrics]
        bars = ax.bar(x + (j - 0.5) * (w + 0.02), m, w, color=c, label=lab, yerr=sd, capsize=3,
                      error_kw={"elinewidth": 1, "ecolor": "#374151"})
        for b, v, s in zip(bars, m, sd):
            ax.text(b.get_x() + b.get_width() / 2, v + s + 1.5, f"{v:.0f}", ha="center", fontsize=7.5,
                    color="#374151")
    ax.set_xticks(x, [l for _, l in metrics]); ax.set_ylim(0, 115); ax.set_ylabel("%")
    ax.set_title("(a) Reconstruction quality (mean ± std, 5 campaigns)", fontsize=10); style(ax)
    ax = axes[1]
    classes = d["setup"]["classes"]
    nice = [c.replace("_attempt", "").replace("_simulation", "").replace("_", " ") for c in classes]
    x = np.arange(len(classes))
    for j, (k, lab, c) in enumerate(modes):
        v = [S[k]["per_class"][cl]["recall"] * 100 for cl in classes]
        ax.bar(x + (j - 0.5) * (w + 0.02), v, w, color=c, zorder=3)
    ax.axvspan(7.5, 9.5, color="#fef3c7", lw=0, zorder=0)
    ax.text(8.5, 108, "unknown to the\ngateway policy", ha="center", fontsize=7.5, color="#92400e")
    ax.set_xticks(x, nice, rotation=35, ha="right"); ax.set_ylim(0, 118); ax.set_ylabel("Incidents found (%)")
    ax.set_title("(b) Incidents found per attack class", fontsize=10); style(ax)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=2, frameon=False, fontsize=9, bbox_to_anchor=(0.5, -0.03))
    st = d["setup"]
    fig.suptitle(f"Post-incident reconstruction from the evidence ledger ({st['devices']} devices, "
                 f"{st['days']} days, {st['incidents_per_campaign']} incidents per campaign)", fontsize=11)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.savefig(F / "fig13_forensic_reconstruction.png", bbox_inches="tight"); plt.close(fig)


def fig14():
    d = json.load(open(R / "ledger_tamper.json"))
    cfgs = list(d["detection"].keys())
    atks = list(next(iter(d["detection"].values())).keys())
    M = np.array([[d["detection"][c][a] * 100 for a in atks] for c in cfgs])
    fig, ax = plt.subplots(figsize=(11, 3.9))
    im = ax.imshow(M, cmap="RdYlGn", vmin=0, vmax=100, aspect="auto")
    for i in range(len(cfgs)):
        for j in range(len(atks)):
            ax.text(j, i, f"{M[i, j]:.0f}", ha="center", va="center", fontsize=9,
                    color="black" if 25 < M[i, j] < 85 else "white")
    names = {"A1_edit": "A1 edit", "A2_delete": "A2 delete", "A3_insert": "A3 insert",
             "A4_reorder": "A4 reorder", "A5_truncate": "A5 truncate tail",
             "A6_edit_rechain": "A6 edit +\nre-chain", "A7_erase_incident_rechain": "A7 erase incident\n+ re-chain",
             "A8_key_theft": "A8 key theft,\nrewrite past"}
    cn = {"chain": "SHA-256 chain", "chain+anchors": "chain + anchors", "hmac": "HMAC chain",
          "fs": "forward-secure HMAC", "fs+anchors": "forward-secure + anchors"}
    ax.set_xticks(range(len(atks)), [names[a] for a in atks], fontsize=8.5)
    ax.set_yticks(range(len(cfgs)), [cn[c] for c in cfgs])
    cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.02); cb.set_label("Tampering detected (%)")
    ax.set_title(f"Detection of anti-forensic tampering ({d['trials']} trials per cell, "
                 f"{d['n_entries']:,}-entry evidence log, anchor every {d['anchor_every']})", fontsize=10.5)
    fig.tight_layout()
    fig.savefig(F / "fig14_ledger_tamper.png", bbox_inches="tight"); plt.close(fig)


def fig15():
    d = json.load(open(R / "ledger_tamper.json"))["anchor_tradeoff"]
    k = [r["anchor_every"] for r in d]
    fig, ax = plt.subplots(figsize=(6.4, 4))
    ax.plot(k, [r["truncation_detection_rate_1to500"] * 100 for r in d], "o-", color=BLUE,
            label="Truncation (1-500 newest entries) detected")
    ax.set_xscale("log"); ax.set_xlabel("Anchor interval (entries between witness messages)")
    ax.set_ylabel("Truncation detected (%)", color=BLUE); ax.set_ylim(0, 105); style(ax)
    ax2 = ax.twinx()
    ax2.plot(k, [r["witness_messages_per_day"] for r in d], "s--", color=ORANGE, label="Witness messages / day")
    ax2.set_yscale("log"); ax2.set_ylabel("Witness messages per day", color=ORANGE)
    ax2.spines[["top"]].set_visible(False)
    h1, l1 = ax.get_legend_handles_labels(); h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, loc="lower left", frameon=False, fontsize=8.5)
    ax.set_title("Anchor interval trade-off (forward-secure ledger)", fontsize=10.5)
    fig.tight_layout()
    fig.savefig(F / "fig15_anchor_tradeoff.png", bbox_inches="tight"); plt.close(fig)


def fig16():
    d = json.load(open(R / "forensic_ml_evidence.json"))
    e1, e2, e3 = d["E1_recovery_of_evaded_evidence"], d["E2_explanation_stability"], d["E3_deletion_faithfulness"]
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.2))
    ax = axes[0]
    tiers = ["permissive", "strict"]
    ev = [e1[t]["evaded_total"] for t in tiers]
    rc = [e1[t]["recovered_total"] for t in tiers]
    at = [round(e1[t]["attribution_accuracy_of_recovered"] * e1[t]["recovered_total"]) for t in tiers]
    x, w = np.arange(2), 0.26
    ax.bar(x - w, ev, w, color=GRAY, label="Evaded the live model (ALLOWed)")
    ax.bar(x, rc, w, color=BLUE, label="Flagged as malicious on re-analysis")
    ax.bar(x + w, at, w, color=ORANGE, label="... and attack type identified")
    for i, t in enumerate(tiers):
        r, a = e1[t]["recovery_rate"], e1[t]["attribution_accuracy_of_recovered"]
        ax.text(i, rc[i] + 8, f"{r*100:.1f}%", ha="center", fontsize=8.5, color="#1e3a8a")
        ax.text(i + w, at[i] + 8, f"{a*100:.0f}%", ha="center", fontsize=8.5, color="#9a3412")
    ax.set_xticks(x, ["Permissive attacker", "Strict attacker\n(protocol-valid fields only)"])
    ax.set_ylabel("Evasions (3 search seeds pooled)"); ax.set_ylim(0, max(ev) * 1.12)
    ax.set_title("(a) Re-analysing evaded evidence from the ledger", fontsize=10)
    ax.legend(frameon=False, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=1); style(ax)
    ax = axes[1]
    h = e2["jaccard_hist"]
    ax.bar(np.arange(10) / 10 + 0.05, np.array(h) / sum(h) * 100, 0.09, color=BLUE)
    ax.axvline(e2["top5_jaccard_mean"], color=ORANGE, ls="--", lw=1.2)
    ax.text(e2["top5_jaccard_mean"] - 0.02, ax.get_ylim()[1] * 0.75, f"mean {e2['top5_jaccard_mean']:.2f}\n"
            f"top-1 agree {e2['top1_agreement_mean']*100:.0f}%", color=ORANGE, fontsize=8.5, ha="right")
    ax.set_xlabel(f"Top-{e2['top_k']} feature overlap (Jaccard) between re-trained models")
    ax.set_ylabel("% of sample pairs")
    ax.set_title(f"(b) Explanation reproducibility ({e2['models']} models, {e2['n_samples']} attacks)",
                 fontsize=10); style(ax)
    ax = axes[2]
    ax.plot(e3["k"], e3["mean_conf_drop_shap_topk"], "o-", color=BLUE, label="Remove SHAP top-k features")
    ax.plot(e3["k"], e3["mean_conf_drop_random_k"], "s--", color=GRAY, label="Remove k random features")
    ax.set_xlabel("k features replaced by Normal-traffic median")
    ax.set_ylabel("Drop in confidence for the true attack type")
    ax.set_title("(c) Explanation faithfulness (deletion test)", fontsize=10)
    ax.legend(frameon=False, fontsize=8); style(ax)
    fig.tight_layout()
    fig.savefig(F / "fig16_ml_evidence.png", bbox_inches="tight"); plt.close(fig)


if __name__ == "__main__":
    F.mkdir(exist_ok=True)
    fig13()
    if (R / "ledger_tamper.json").exists():
        fig14(); fig15()
    if (R / "forensic_ml_evidence.json").exists():
        fig16()
    print("forensics figures written")
