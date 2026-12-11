# Phase 2G.6 event-to-waveform correlation

Host-orchestrated validation using actual signer libraries and the official Baochip BIO RTL. No hardware, Keystore IPC, signing, key generation, or app-key operation was performed.

| Case | Actual host result | Event codes | PC0 pulses | PC2 gate bursts | FST |
|---|---|---|---:|---:|---|
| `valid_request` | ok: decode_sign_request=Ok; Policy::new(host test allowlist).validate=Ok; signing_hash computed; no signature produced | [1] | 1/1 | 1/1 | `valid_request.fst` |
| `malformed_cbor` | error: decode_sign_request=CBOR decode error: invalid CBOR: Semantic(None, "invalid type: break, expected non-break") | [2] | 2/2 | 1/1 | `malformed_cbor.fst` |
| `noncanonical_tx` | error: decode_sign_data=invalid transaction encoding: non-canonical transaction encoding | [2] | 2/2 | 1/1 | `noncanonical_tx.fst` |
| `policy_rejection` | error: Policy::from_config(TRUSTED_POLICY_CONFIG).validate=RecipientNotAllowlisted | [2] | 2/2 | 1/1 | `policy_rejection.fst` |
| `challenge_replay_rejection` | ok: issue_challenge=Ok; first consume=Ok; replay consume=Err(NoPendingChallenge) | [3, 4] | 7/7 | 2/2 | `challenge_replay_rejection.fst` |
| `signing_blocked` | source-inspection-only: OPEN_SILICON_SIGNING_ENABLED is a private const bool = false in the Xous Keystore server; there is no host-callable runtime function for this gate | [5] | 5/5 | 1/1 | `signing_blocked.fst` |
| `invalid_event_code` | harness validation | [9] | 0/0 | 0/0 | `invalid_event_code.fst` |
| `event_sequence` | harness validation | [1, 2, 3, 4, 5, 9] | 15/15 | 5/5 | `event_sequence.fst` |

## Evidence files

- `artifacts/logs/<case>.log` - live bio-sim logs
- `bio-run/waveform/<case>.fst` - live FST waveforms
- `bio-run/configs/<case>.jsonc` - generated deterministic inputs
- `artifacts/correlation.tsv` and `artifacts/correlation.json` - machine-readable correlation
- `artifacts/manifest.sha256` - SHA-256 of inputs, binary, configs, logs, and FSTs

## Accuracy notes

- No Xous Keystore runtime execution, Keystore IPC, hardware TRNG runtime, physical Dabao execution, physical approval, or transaction signing is claimed.
- The valid-request scenario uses a host test allowlist via Policy::new; the production TRUSTED_POLICY_CONFIG remains empty and fail-closed.
- The challenge/replay scenario uses a deterministic host EntropySource; the ReplayState state machine is the real source implementation.
- The signing-blocked scenario is source-inspection only because OPEN_SILICON_SIGNING_ENABLED is private to the Xous Keystore server and not host-callable.
- The BIO component is an informational standalone diagnostic, not a Keystore-to-BIO event feed or authorization channel.
