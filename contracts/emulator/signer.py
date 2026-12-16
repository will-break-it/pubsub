"""Test signer for the emulator suite. PUBLIC, deterministic test keys only.

Reads one JSON request on stdin and writes one JSON answer on stdout:

  {"action": "key", "label": L}
      -> {"key": hex(PK.seed || PK.root)}
  {"action": "sign", "label": L, "message": hex, "min_steps": n, "max_steps": m, "seed": s}
      -> {"signature": hex, "steps": k, "tries": t}

Signing is SLH-DSA-SHA2-128s, pure, empty context, hedged: each try draws
fresh randomness (from a PRNG seeded by `seed`, so runs repeat), and the
signer re-signs until the verifier's WOTS+ chain steps lie in
[min_steps, max_steps]. That is the hedged re-signing DESIGN describes for
a signature that costs too much, used here to pick a signature at a chosen
percentile of on-chain cost.
"""
import hashlib
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import slhdsa  # noqa: E402


def keys(label):
    def seed(part):
        text = b"PUBLIC pubsub emulator test key: " + label.encode() + b"/" + part
        return hashlib.sha256(text).digest()[:16]

    sk_seed, sk_prf, pk_seed = seed(b"sk.seed"), seed(b"sk.prf"), seed(b"pk.seed")
    return sk_seed, sk_prf, pk_seed, slhdsa.keygen_root(sk_seed, pk_seed)


request = json.load(sys.stdin)
sk_seed, sk_prf, pk_seed, pk_root = keys(request["label"])
if request["action"] == "key":
    print(json.dumps({"key": (pk_seed + pk_root).hex()}))
elif request["action"] == "sign":
    m = slhdsa.pure_m(bytes.fromhex(request["message"]), b"")
    lo = request.get("min_steps", 0)
    hi = request.get("max_steps", 10_000)
    rng = random.Random(request.get("seed", 0))
    for tries in range(1, 500):
        sig = slhdsa.sign_internal(m, sk_seed, sk_prf, pk_seed, pk_root, rng.randbytes(16))
        steps = slhdsa.chain_steps(m, sig, pk_seed, pk_root)
        if lo <= steps <= hi:
            assert slhdsa.verify_internal(m, sig, pk_seed, pk_root)
            print(json.dumps({"signature": sig.hex(), "steps": steps, "tries": tries}))
            break
    else:
        raise SystemExit("no signature in the requested step range")
else:
    raise SystemExit("unknown action")
