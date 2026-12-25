"""Check the reference model against the stored test vectors: python3 check_vectors.py"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hybrid_kem_ref import x25519, tls_server, xwing_encaps

V = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hybrid_kem_vectors.json")))
h = bytes.fromhex
fails = 0
for v in V["x25519"]:
    fails += x25519(h(v["k"]), h(v["u"])) != h(v["out"])
for v in V["tls_server"]:
    ss, share = tls_server(h(v["client_share"]), h(v["m"]), h(v["server_x25519_sk"]))
    fails += (ss != h(v["secret"])) or (share != h(v["server_share"]))
for v in V["xwing"]:
    ss, ct = xwing_encaps(h(v["pk"]), h(v["eseed"]))
    fails += (ss != h(v["ss"])) or (ct != h(v["ct"]))
n = sum(len(V[k]) for k in V)
print(f"{n - fails}/{n} vectors match")
sys.exit(1 if fails else 0)
