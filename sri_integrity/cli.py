"""Offline verifier command line.

  python -m sri_integrity.cli verify <bundle_folder>
  python -m sri_integrity.cli verify bundle --dir <bundle_folder>
  python -m sri_integrity.cli verify proof --leaf <id> --proof <proof.json> --root <hex>

Prints PASS or FAIL plus a reason code. Exit code 0 on pass, 1 on fail.
Uses public keys only; makes no network connections.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .bundle import verify_bundle
from .merkle import MerkleTree


def _verify_proof(args) -> int:
    try:
        proof = json.loads(Path(args.proof).read_text(encoding="utf-8"))
    except Exception:
        print("FAIL MERKLE_PROOF_UNREADABLE")
        return 1
    if isinstance(proof, dict) and "proof" in proof:
        proof = proof["proof"]
    if MerkleTree.verify_proof(args.leaf, proof, args.root):
        print("PASS")
        return 0
    print("FAIL MERKLE_PROOF_INVALID")
    return 1


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:2] == ["verify", "bundle"]:
        argv = ["verify"] + argv[2:]
    parser = argparse.ArgumentParser(prog="sri-integrity")
    sub = parser.add_subparsers(dest="cmd")
    v = sub.add_parser("verify", help="verify a proof bundle offline")
    v.add_argument("bundle", nargs="?")
    v.add_argument("--dir")
    p = sub.add_parser("proof", help="verify one Merkle inclusion proof")
    p.add_argument("--leaf", required=True)
    p.add_argument("--proof", required=True)
    p.add_argument("--root", required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        print("FAIL BAD_ARGUMENTS")
        return 1
    if args.cmd == "proof":
        return _verify_proof(args)
    if args.cmd != "verify":
        print("FAIL BAD_ARGUMENTS")
        return 1
    target = args.dir or args.bundle
    if not target:
        print("FAIL BAD_ARGUMENTS")
        return 1
    ok, reason, checks = verify_bundle(target)
    for c in checks:
        print(f"  ok: {c}")
    if ok:
        print("PASS")
        return 0
    print(f"FAIL {reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
