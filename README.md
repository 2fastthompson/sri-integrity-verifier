# SRI Gate Integrity Package

[![tests](https://github.com/2fastthompson/sri-integrity-verifier/actions/workflows/tests.yml/badge.svg)](https://github.com/2fastthompson/sri-integrity-verifier/actions/workflows/tests.yml)

Sentinel Risk Intelligence LLC. Built December 25, 2026.

This package lets anyone check, on their own computer, that an approved action ran **only once**, that a high-risk action had **enough real approvals from separate approvers**, and that the **record of decisions was not edited afterward**. The checker needs no private keys and no internet connection.

![SRI Integrity Verifier: how an action is checked, recorded, and verified offline](docs/sri-integrity-diagram.png)

![Animated illustration of detecting a changed record](docs/sri-integrity-demo.gif)

## What it proves

| Guarantee | How it is enforced |
|---|---|
| **One-time use** | An approved action ID is consumed once in a locked, atomically written ledger. A replay, a restart, or several requests at the same moment cannot make it run twice. |
| **Deny by default** | A request is refused unless every check passes: supported gate version, commit present, Ed25519 commit signature valid, issuer key not revoked, authority and destination match the spec, spec not expired, amount within the ceiling, resource not revoked and revocation version current, and for high-risk actions enough valid approvals. A missing input or any internal error is a refusal. |
| **Coordinated execution** | Execution refuses to touch the ledger if the coordinator is missing or the registry/store is bound to a different coordinator. A refused commit is not used up. |
| **Real N-of-M approval** | The approval policy holds approver **public keys only** and has no way to sign. Each approval must be an Ed25519 signature made by a registered, unrevoked approver over the exact action. Fewer than N distinct valid approvers is refused. All collected approvals are kept in the signed record. |
| **Instant revocation** | Revoking a resource marks it REVOKED. Revoking or retiring a key adds it to the key revocation list. A retired key record holds public information only and cannot sign. The approval history check scans every record, so a later clean record cannot hide an earlier challenge unless a signed resolution clears it. |
| **Tamper-evident audit proof** | Every decision (allowed or denied) is signed, hash-chained to the one before it, and the executed action IDs are folded into a Merkle root that is itself signed. Each executed ID has an inclusion proof. Editing, deleting, or reordering any record makes verification fail. |
| **All-or-nothing batches** | A batch is checked in full first. If any ID is already used, duplicated, or refused, nothing changes. Ledger and tree state live in one atomically replaced file, so a crash cannot leave half a batch. |

## Try it in one command

Requires Python 3.10+ and the `cryptography` package (`pip install cryptography==43.0.0`).

```
python -m sri_integrity.cli verify examples/sample_bundle
```

Expected output ends with `PASS`.

To see tamper detection, copy the sample somewhere writable, change one character inside `audit_log.json`, and run `verify` on the copy. It ends with `FAIL` and a reason code, and exits with code 1.

The sample bundle holds six signed decisions: three executed actions (one of them high-risk with 2-of-3 approvals), and three refusals (a replay, a high-risk action with only 1 approval, and a forged signature). It contains public keys only.

Other forms:

```
python -m sri_integrity.cli verify bundle --dir examples/sample_bundle
python -m sri_integrity.cli verify proof --leaf commit-0001 --proof proof.json --root <root hex>
```

## Run the tests

```
python -m pytest -v
```

The tests cover replay (including threads and separate processes), forged and altered signatures, revoked keys and resources, too few approvals, partial batch failure and a simulated crash, corrupt ledger files, edited/deleted/reordered audit logs, Merkle proofs, deny-by-default, missing or mismatched coordinators, and a hygiene check of the whole folder.

## What this package does not claim

- **Benchmark status.** The Sentinel Gate's AgentDojo result, 0 of 97 attack cases succeeded with the gate versus 26 of 97 without it on `qwen3-coder:30b`, is a **founder-run result and has not yet been independently verified by a third party**. The prompt-injection decision layer itself is not part of this package; this package covers what happens to an action after it is allowed: authorization, one-time use, approval, and the signed record.
- **No hardware attestation.** No trusted-hardware device or simulated device is included, and nothing here should be read as hardware attestation.
- **Private-key compromise is outside this proof.** If a signing key is stolen and not revoked, signatures made with it verify.
- **Not a decision engine.** No scoring, detection, or policy internals are included.

## Layout

```
sri_integrity/        the package (library + offline verify CLI)
tests/                pytest suite; all keys are generated per run and are test-only
examples/sample_bundle/   public sample proof bundle
ORIGIN_MAP.md         where each piece came from
LICENSE               Apache License 2.0
```

## Proof bundle format (`sri-integrity-bundle/1`)

| File | Contents |
|---|---|
| `manifest.json` | format name, issuer public key (hex), approval policy (approver public keys and threshold), key revocation list |
| `commits.json` | each commit and the spec it was checked against |
| `audit_log.json` | `entries`: `seq`, `prev_entry_hash`, the signed `event`, `entry_hash` |
| `merkle.json` | `leaf_ids`, `root`, `root_signature`, signed `batches`, and `proofs` for every leaf |

Canonical JSON sorts keys recursively and uses compact separators, so signatures are repeatable. Merkle rule: leaf = SHA-256 of `{"leaf_id": id}`; pair = SHA-256 of `{"left": L, "right": R}`; an odd last node = SHA-256 of `{"node": L}`. A batch root is signed over `{"merkle_root": root, "leaf_count": n}`.

## Links

- Website: [Sentinel Risk Intelligence](https://www.sentinelriskintelligence.com)
- Related public kit: [The-Discovery](https://github.com/2fastthompson/The-Discovery)
- Related tool wrapper, with Python and MCP-style examples: [sri-toolguard](https://github.com/2fastthompson/sri-toolguard)

Want to try connecting your own Python or MCP-style tools to fixed rules? See the [ToolGuard examples](https://github.com/2fastthompson/sri-toolguard#drop-it-in-about-10-lines). ToolGuard is a separate project.

## License

This public verifier and its test harness are released under the Apache License 2.0 (see LICENSE). That license covers only this public verifier and test harness. Sentinel Risk Intelligence LLC's core detection engine, weights, and commercial products are not part of this repository and remain proprietary.
