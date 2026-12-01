"""
verify_evidence.py -- the investigator's side of the testbed.

Checks the gateway's evidence ledger with the initial key K_0 and the
witness anchors, and prints the incidents it contains.

  python verify_evidence.py                      verify audit_chain.json
  python verify_evidence.py --tamper 5           demo: flip entry 5, show it is caught
"""

import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).parent
_spec = importlib.util.spec_from_file_location("fl", HERE.parent.parent / "src" / "forensic_ledger.py")
fl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fl)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=str(HERE / "audit_chain.json"))
    ap.add_argument("--tamper", type=int, default=None, help="demo: change this entry before verifying")
    args = ap.parse_args()
    log = json.load(open(args.log))
    witness = json.load(open(Path(args.log).with_name(Path(args.log).stem + "_witness.json")))
    key0 = (HERE / "ledger_key0.bin").read_bytes()
    L = fl.ForensicLedger(log["scheme"], key0=key0, anchor_every=log["anchor_every"])
    L.witness = [tuple(w) for w in witness]
    entries = [fl.Entry(**e) for e in log["entries"]]
    if args.tamper is not None:
        e = entries[args.tamper]
        e.record["decision"] = "ALLOW" if e.record["decision"] != "ALLOW" else "DENY"
        print(f"[demo] entry {args.tamper} changed to {e.record['decision']}")
    ok, bad, why = L.verify(entries)
    print(f"{len(entries)} entries, {len(L.witness)} anchors -> "
          + ("INTACT: the log is admissible evidence" if ok else f"TAMPERED at entry {bad}: {why}"))
    upto = len(entries) if ok else bad
    for e in entries[:upto]:
        r = e.record
        if r["decision"] != "ALLOW":
            print(f"  #{e.index:4d} {r['device']:16s} {r['decision']:12s} {r['why'][:70]}")


if __name__ == "__main__":
    main()
