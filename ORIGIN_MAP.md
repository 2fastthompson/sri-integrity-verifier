# Origin map (2026-12-25)

Each piece below was rewritten into this package from the reusable integrity parts of Shawn's attached source files. The originals were only read, never run or changed. Project-specific parts of those files were left out entirely.

| Package module | Source attachment (SHA-256) | What was carried over | What changed |
|---|---|---|---|
| `hashutil.py` | `39fd08ae590172da7b6a86012f79b3477d177a42c991b6c0c4bf25d9873071d1` | canonical JSON, SHA-256 hex | wording only |
| `keys.py` | `75aeb5cd55a49963e286b8c966b09d3e1792ce53de88ce13054e271acfd59921` | Issuer, signed commit payload, signature verification | retired key keeps public data only and cannot sign; rotation revokes the old fingerprint; the SHA-256 "combined signature" was removed |
| `models.py` | `ab9d11b318bad8f5e055bdcc8fbe5b9af9ae36ee0b032b90f200b7e5dd4e6fd1` | Commit, Spec, DenialReceipt, ExecutionEvidence | project-specific record types left out; Spec gained an authority hash |
| `ledger.py` | `60cd4c0fad5a8becc668e84fb46395c55a47c7d3e5f7c55ab3c1118394036670` | one-time-use ledger: lock, reload, check, persist, fail closed on corrupt files | missing predicate now denies |
| `coordinator.py` | `947478a4368ec8682e86ed204cdc451b45c498559eaeb288cd279516ee336773` | shared coordinator lock | added a small coordinator-bound holder |
| `executor.py` | `66d8680153c6209844cce3682e5b5dd85224d26a2cc24caa7d15e5a3d014952b` | fail-closed coordinator checks | unchanged behavior |
| `factory.py` | `6485bc5828210304e93546b169b628407b35be288e24fb47d2f4f30ea38957be` | runtime wiring | missing registry/store are bound to the same coordinator instead of denying every call |
| `gate.py` | `7c46c62a61101b56371a947a1ef27cab7e52fb9452e21cd66ca67e943d56f3f8` | versioned predicate factory | deny by default; checks signature, issuer, authority, amount, revocation, approvals |
| `actions.py` | `69e147108defc3cf30496e2b1010474432ccdb8ee9798350f50f1a3330f5b03d` | authorize-and-record path | leading BOM byte not carried over; gate version passed through and recorded; binding hashes filled; all approvals kept |
| `revocation.py` | `463155b9c75a40251f519b83dfb6fb65af53c9e2ceee35bdcc480ab08e5f1ff6` | revocation version/status | bump and sensor trigger now set REVOKED; key revocation list added |
| `approval.py` | `c24a979d8178524d6fa8c3d6486e3f5a2324ec5d753e5921b1f49e05f0961300` | N-of-M approval structure, versioned history structure | verifies outside approvals with public keys only; history check scans all records; duplicate versions refused; project-specific features and the simulated device left out |
| `events.py` | `991c796cb3c9b0582dc9ea6b2d29889dfb087f9788ac4be7eb0c3f91f4b250c6` | signed event fields and signing | added event verification and fields for gate version, approvals, and signatures |
| `merkle.py` | `60cd4c0fad5a8becc668e84fb46395c55a47c7d3e5f7c55ab3c1118394036670` | Merkle tree and batch ledger | persisted state, proofs for every ID, proof verification, signed roots, all-or-nothing batches |
| `audit_log.py` | `60cd4c0fad5a8becc668e84fb46395c55a47c7d3e5f7c55ab3c1118394036670` | lock and atomic-write pattern only | new signature-verifying, hash-chained log |
| `clock.py` | `6d94e6a56829e779efe0c84ee920926112f9d62a1e44deca93412f2f00be8b6e` | test clock | unchanged |
| `bundle.py`, `cli.py` | new | offline bundle verifier and command line | new |
