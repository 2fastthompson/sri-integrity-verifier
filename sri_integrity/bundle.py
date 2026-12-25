"""Offline verification of a proof bundle.

A bundle is a folder holding only public data:
  manifest.json    format, issuer public key, approval policy (public keys), key revocation list
  commits.json     the commits behind each decision, with specs
  audit_log.json   the signed, hash-chained decision log
  merkle.json      leaf ids, root, signed batch roots, inclusion proof for every leaf

Verification needs no private keys and no network.
"""
from __future__ import annotations

import json
from pathlib import Path

from .approval import ApprovalPolicy
from .audit_log import check_entries
from .events import EVENT_FIELDS, verify_event
from .gate import DEFAULT_HIGH_RISK_ACTION_TYPES, supported
from .hashutil import canonical_bytes, sha256_hex
from .keys import fingerprint_of, public_from_hex, signed_payload, verify_signature
from .merkle import MerkleTree, signed_root_payload
from .models import Commit, Spec
from .revocation import KeyRevocationList

BUNDLE_FORMAT = "sri-integrity-bundle/1"
REQUIRED_FILES = ("manifest.json", "commits.json", "audit_log.json", "merkle.json")

_COMMIT_BOUND_EVENT_FIELDS = (
    "commit_id", "principal_id", "actor_id", "action_type", "resource_id", "amount",
    "destination", "payment_identity", "nonce", "authority_hash", "request_hash",
)


class BundleError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _load(path: Path):
    if not path.is_file():
        raise BundleError(f"MISSING_FILE:{path.name}")
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise BundleError(f"BOM_NOT_ALLOWED:{path.name}")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BundleError(f"BAD_JSON:{path.name}")


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def verify_bundle(bundle_dir) -> tuple[bool, str, list[str]]:
    """Returns (ok, reason, checks_passed)."""
    checks: list[str] = []
    try:
        d = Path(bundle_dir)
        if not d.is_dir():
            raise BundleError("BUNDLE_NOT_A_FOLDER")
        manifest = _load(d / "manifest.json")
        commits_doc = _load(d / "commits.json")
        log_doc = _load(d / "audit_log.json")
        merkle = _load(d / "merkle.json")
        if not all(isinstance(x, dict) for x in (manifest, commits_doc, log_doc, merkle)):
            raise BundleError("BAD_SCHEMA")
        if manifest.get("format") != BUNDLE_FORMAT:
            raise BundleError("UNKNOWN_BUNDLE_FORMAT")

        try:
            issuer_pub = public_from_hex(manifest.get("issuer_public_key"))
        except ValueError:
            raise BundleError("BAD_ISSUER_PUBLIC_KEY")
        issuer_fp = fingerprint_of(issuer_pub)
        try:
            krl = KeyRevocationList.from_dict(manifest.get("key_revocation_list"))
        except ValueError:
            raise BundleError("BAD_KEY_REVOCATION_LIST")
        policy = None
        if manifest.get("approval_policy") is not None:
            try:
                policy = ApprovalPolicy.from_public_dict(manifest["approval_policy"], krl)
            except (ValueError, TypeError):
                raise BundleError("BAD_APPROVAL_POLICY")
        high_risk = frozenset(manifest.get("high_risk_action_types") or DEFAULT_HIGH_RISK_ACTION_TYPES)
        checks.append("manifest loaded (public keys only)")

        # 1. Audit log: every event signature, hash link and sequence number.
        entries = log_doc.get("entries")
        ok, reason = check_entries(entries, issuer_pub)
        if not ok:
            raise BundleError(reason)
        if not entries:
            raise BundleError("AUDIT_LOG_EMPTY")
        checks.append(f"audit log: {len(entries)} entries, signatures and hash chain valid")

        # 2. Commits.
        commits = commits_doc.get("commits")
        if not isinstance(commits, dict):
            raise BundleError("BAD_SCHEMA:commits")

        executed_ids: list[str] = []
        for e in entries:
            ev = e["event"]
            cid = ev.get("commit_id")
            rec = commits.get(cid) if isinstance(cid, str) else None
            if not isinstance(rec, dict) or not isinstance(rec.get("commit"), dict):
                raise BundleError(f"COMMIT_MISSING:{cid}")
            commit = Commit.from_dict(rec["commit"])
            if commit.absent:
                raise BundleError("ABSENT_COMMIT")
            for f in _COMMIT_BOUND_EVENT_FIELDS:
                if ev.get(f) != getattr(commit, f):
                    raise BundleError(f"EVENT_COMMIT_MISMATCH:{f}")
            if ev.get("commit_envelope_hash") != sha256_hex(signed_payload(commit)):
                raise BundleError("COMMIT_ENVELOPE_HASH_MISMATCH")
            if ev.get("issuer_key_fingerprint") != issuer_fp:
                raise BundleError("ISSUER_FINGERPRINT_MISMATCH")
            if not isinstance(ev.get("executed"), bool) or \
                    ev.get("decision") != ("EXECUTED" if ev["executed"] else "DENIED"):
                raise BundleError("DECISION_INCONSISTENT")
            if not ev["executed"]:
                continue

            # Executed decisions must be backed by a valid authorization.
            if ev.get("reason") != "ALLOW":
                raise BundleError("EXECUTED_WITHOUT_ALLOW")
            if not supported(ev.get("gate_version")) or commit.gate_version != ev.get("gate_version"):
                raise BundleError("UNSUPPORTED_GATE_VERSION")
            if not verify_signature(issuer_pub, signed_payload(commit), ev.get("commit_signature")):
                raise BundleError("BAD_COMMIT_SIGNATURE")
            if krl.is_revoked(issuer_fp):
                raise BundleError("ISSUER_KEY_REVOKED")
            try:
                spec = Spec.from_dict(rec.get("spec"))
            except ValueError:
                raise BundleError("BAD_SPEC")
            if spec.absent or spec.authority_id is None or commit.authority_hash != spec.authority_hash():
                raise BundleError("AUTHORITY_MISMATCH")
            if spec.authorized_destination is not None and commit.destination != spec.authorized_destination:
                raise BundleError("AUTHORITY_MISMATCH")
            if spec.authorized_payment_identity is not None and \
                    commit.payment_identity != spec.authorized_payment_identity:
                raise BundleError("AUTHORITY_MISMATCH")
            if spec.spec_expires_at is not None and (
                    not _num(spec.spec_expires_at) or not _num(ev.get("execution_ts"))
                    or ev["execution_ts"] > spec.spec_expires_at):
                raise BundleError("SPEC_EXPIRED")
            if not _num(commit.amount) or not _num(spec.authorized_amount_or_ceiling) \
                    or commit.amount < 0 or commit.amount > spec.authorized_amount_or_ceiling:
                raise BundleError("AMOUNT_EXCEEDS_CEILING")
            if ev.get("revocation_status") not in ("LIVE", "ACTIVE"):
                raise BundleError("REVOKED")
            if str(ev.get("revocation_version")) != str(commit.revocation_version):
                raise BundleError("STALE_REVOCATION_VERSION")
            approvals = ev.get("approvals")
            if commit.action_type in high_risk or approvals:
                if policy is None:
                    raise BundleError("INSUFFICIENT_APPROVALS")
                if ev.get("policy_id") != policy.policy_id:
                    raise BundleError("POLICY_MISMATCH")
                a_ok, a_reason = policy.verify(commit, approvals)
                if not a_ok:
                    raise BundleError(a_reason)
            if cid in executed_ids:
                raise BundleError(f"COMMIT_EXECUTED_TWICE:{cid}")
            executed_ids.append(cid)
        checks.append(f"decisions: {len(executed_ids)} executed commits re-checked "
                      "(signature, authority, amount, revocation, approvals)")

        # 3. Merkle tree, signed roots, inclusion proofs.
        leaf_ids = merkle.get("leaf_ids")
        if not isinstance(leaf_ids, list) or any(not isinstance(x, str) or not x for x in leaf_ids):
            raise BundleError("MERKLE_SCHEMA_INVALID")
        if len(set(leaf_ids)) != len(leaf_ids):
            raise BundleError("MERKLE_DUPLICATE_LEAF")
        tree = MerkleTree(leaf_ids)
        root = tree.root()
        if merkle.get("root") != root:
            raise BundleError("MERKLE_ROOT_MISMATCH")
        if sorted(leaf_ids) != sorted(executed_ids):
            raise BundleError("MERKLE_LEAVES_DO_NOT_MATCH_EXECUTED_COMMITS")
        batches = merkle.get("batches")
        if not isinstance(batches, list) or not batches:
            raise BundleError("MERKLE_BATCHES_MISSING")
        seen: list[str] = []
        for b in batches:
            if not isinstance(b, dict) or not isinstance(b.get("commit_ids"), list):
                raise BundleError("MERKLE_BATCHES_MISSING")
            seen.extend(b["commit_ids"])
            count = len(seen)
            if b.get("leaf_count") != count:
                raise BundleError("MERKLE_BATCH_COUNT_MISMATCH")
            b_root = MerkleTree(seen).root()
            if b.get("root") != b_root:
                raise BundleError("MERKLE_BATCH_ROOT_MISMATCH")
            if not verify_signature(issuer_pub, signed_root_payload(b_root, count), b.get("root_signature")):
                raise BundleError("MERKLE_ROOT_SIGNATURE_INVALID")
        if seen != leaf_ids:
            raise BundleError("MERKLE_BATCHES_DO_NOT_MATCH_LEAVES")
        if merkle.get("root_signature") != batches[-1].get("root_signature"):
            raise BundleError("MERKLE_ROOT_SIGNATURE_INVALID")
        proofs = merkle.get("proofs")
        if not isinstance(proofs, dict):
            raise BundleError("MERKLE_PROOFS_MISSING")
        for lid in leaf_ids:
            if lid not in proofs:
                raise BundleError(f"MERKLE_PROOF_MISSING:{lid}")
            if not MerkleTree.verify_proof(lid, proofs[lid], root):
                raise BundleError(f"MERKLE_PROOF_INVALID:{lid}")
        if set(proofs) - set(leaf_ids):
            raise BundleError("MERKLE_PROOF_FOR_UNKNOWN_LEAF")
        checks.append(f"merkle: root {root[:16]}... signed, {len(leaf_ids)} inclusion proofs valid")
        return True, "OK", checks
    except BundleError as e:
        return False, e.reason, checks
    except Exception as e:  # fail closed on anything unexpected
        return False, f"VERIFY_ERROR:{type(e).__name__}", checks
