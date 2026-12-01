"""
forensic_ledger.py
--------------------
Evidence ledger for the XZT-IIoT gateway: every access decision (with its
measured attributes and explanation) is appended as one entry, so that an
investigator can later prove WHAT the gateway saw and decided, and WHEN.

audit_chain.py (the original ledger) is a plain SHA-256 hash chain. That
catches a naive edit, but an attacker who knows the algorithm can edit a
record and simply recompute every later hash, and can silently cut off
the end of the log (where the evidence of the latest attack sits). For
forensic use those two gaps matter, so this module adds the standard
secure-logging defences (Schneier & Kelsey 1999; Bellare & Yee 1997;
Ma & Tsudik 2009) and lets the experiment switch each one on or off:

  scheme="chain"   plain SHA-256 chain (the original audit_chain.py)
  scheme="hmac"    HMAC-SHA256 chain under one secret key K held by the gateway
  scheme="fs"      forward-secure HMAC chain: entry i is tagged with key K_i,
                   then K_{i+1} = SHA256("evolve" || K_i) and K_i is erased.
                   A thief who steals the gateway's key at step t holds only
                   K_t and cannot recompute the tags of earlier entries.
  anchor_every=k   every k entries the gateway sends (index, tag) to an
                   external append-only witness (another host, a printed
                   QR code, a public timestamping service). The witness is
                   outside the attacker's reach. It exposes truncation and
                   whole-log rewrites, at the cost of one tiny message per k
                   entries.

The verifier (the investigator) holds the initial key K_0 (given to the
auditor at deployment) and the witness list.
"""

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

SCHEMES = ("chain", "hmac", "fs")
GENESIS_PREV = "0" * 64


def _payload(index: int, ts: float, record: Dict[str, Any], prev: str) -> bytes:
    return json.dumps({"i": index, "ts": ts, "r": record, "p": prev},
                      sort_keys=True, separators=(",", ":")).encode()


def evolve(key: bytes) -> bytes:
    return hashlib.sha256(b"evolve" + key).digest()


def tag_of(scheme: str, key: Optional[bytes], payload: bytes) -> str:
    if scheme == "chain":
        return hashlib.sha256(payload).hexdigest()
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


@dataclass
class Entry:
    index: int
    ts: float
    record: Dict[str, Any]
    prev: str
    tag: str


class ForensicLedger:
    def __init__(self, scheme: str = "fs", key0: bytes = b"\x00" * 32,
                 anchor_every: Optional[int] = None):
        assert scheme in SCHEMES
        self.scheme = scheme
        self.key0 = key0
        self._key = key0            # gateway's CURRENT key (fs: evolves and forgets)
        self.anchor_every = anchor_every
        self.entries: List[Entry] = []
        self.witness: List[Tuple[int, str]] = []   # external, append-only

    # ---- gateway side -------------------------------------------------------
    def append(self, record: Dict[str, Any], ts: float) -> Entry:
        i = len(self.entries)
        prev = self.entries[-1].tag if self.entries else GENESIS_PREV
        e = Entry(i, ts, record, prev, tag_of(self.scheme, self._key, _payload(i, ts, record, prev)))
        self.entries.append(e)
        if self.scheme == "fs":
            self._key = evolve(self._key)          # old key is gone
        if self.anchor_every and (i + 1) % self.anchor_every == 0:
            self.witness.append((i, e.tag))
        return e

    def current_key(self) -> bytes:
        """What an attacker obtains by compromising the gateway right now."""
        return self._key

    # ---- investigator side --------------------------------------------------
    def verify(self, entries: Optional[List[Entry]] = None) -> Tuple[bool, Optional[int], str]:
        """Return (ok, first_bad_index, reason). first_bad_index is the
        position in the presented log where the evidence stops being
        trustworthy (None when the log is intact)."""
        entries = self.entries if entries is None else entries
        key = self.key0
        prev = GENESIS_PREV
        for pos, e in enumerate(entries):
            if e.index != pos:
                return False, pos, "index gap/reorder"
            if e.prev != prev:
                return False, pos, "broken link"
            if e.tag != tag_of(self.scheme, key, _payload(e.index, e.ts, e.record, e.prev)):
                return False, pos, "bad tag"
            prev = e.tag
            if self.scheme == "fs":
                key = evolve(key)
        # witness check: every anchored entry must still be there, unchanged
        for idx, t in self.witness:
            if idx >= len(entries):
                return False, len(entries), "truncated below anchor"
            if entries[idx].tag != t:
                return False, idx, "anchor mismatch"
        return True, None, "ok"

    def save(self, path: str, witness_path: str = None):
        """Write the log; the witness (anchors) goes to a SEPARATE file,
        which in a deployment lives on another host the gateway cannot rewrite."""
        with open(path, "w") as f:
            json.dump({"scheme": self.scheme, "anchor_every": self.anchor_every,
                       "entries": [e.__dict__ for e in self.entries]}, f, indent=1)
        if witness_path:
            with open(witness_path, "w") as f:
                json.dump(self.witness, f)


def rechain(scheme: str, entries: List[Entry], start: int, key_at_start: Optional[bytes]) -> List[Entry]:
    """Attacker helper: recompute links and tags from position `start` on,
    using whatever key material the attacker has (None = no key). Indices
    are renumbered so the forged log looks contiguous."""
    out = [Entry(e.index, e.ts, e.record, e.prev, e.tag) for e in entries]
    key = key_at_start
    for pos in range(start, len(out)):
        e = out[pos]
        e.index = pos
        e.prev = out[pos - 1].tag if pos > 0 else GENESIS_PREV
        if scheme == "chain":
            e.tag = tag_of("chain", None, _payload(e.index, e.ts, e.record, e.prev))
        else:
            k = key if key is not None else b"attacker-guess-key-000000000000"
            e.tag = tag_of(scheme, k, _payload(e.index, e.ts, e.record, e.prev))
            if scheme == "fs" and key is not None:
                key = evolve(key)
    return out


if __name__ == "__main__":
    for s in SCHEMES:
        L = ForensicLedger(s, anchor_every=10)
        for i in range(50):
            L.append({"device": f"d{i % 5}", "decision": "ALLOW"}, float(i))
        assert L.verify()[0]
        forged = [Entry(e.index, e.ts, dict(e.record), e.prev, e.tag) for e in L.entries]
        forged[7].record["decision"] = "DENY"
        assert L.verify(forged)[:2] == (False, 7)
    print("forensic_ledger self-test passed")
