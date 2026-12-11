# Release provenance

This is the Open Silicon Trust Phase 2G.6 competition-release candidate. It is
derived from the earlier public-release candidate and the isolated Phase 2G.5
cross-layer demonstration.

## Source revisions

| Component | Revision |
|---|---|
| xous-core | `d1d4b9bca6300468f9c1392ec8696820c2778da8` |
| ethereum-app | `9a9795e3b0904d1cfceb7b0b50b982ec540d7807` |
| bio-sim | `7e9c9615e1c900c7ddae1c4645a87078b217abc3` |
| installed boot1 reference | `5397e1b48` |

The `bio-sim` simulator is not vendored. The demonstration builds an image from
the official upstream source at the pinned revision. The image carries the
label:

```text
org.opencontainers.image.revision=7e9c9615e1c900c7ddae1c4645a87078b217abc3
```

## Historical verified archives

The following hashes identify the earlier verified source archives. They are
preserved outside this candidate and are not dependencies of the demonstration.

```text
c1354a83975e82d7d312fc71db52473fc483653dbcb26139da23b01ee3607f9f  open-silicon-trust.tar.gz
c7914d69f3163955f58eac8c29c09d1f77ca341acfa9cbcd4ca120a6e6282a93  open-silicon-trust-final.tar.gz
```

## Demonstration evidence

The evidence under `demo/` is generated fresh in this candidate by:

```sh
python3 demo/run_demo.py
```

It is not copied from the earlier development workspace as a substitute for a
live run. The runner executes the official BIO RTL simulator and reads the
actual scenario results and waveform transitions.

Evidence categories:

- **Runtime host APIs:** valid request, malformed CBOR, non-canonical
  transaction, policy rejection, challenge/replay rejection.
- **Source inspection only:** the Keystore signing-disabled gate. There is no
  host-callable Keystore runtime for that gate in this demonstration.
- **BIO RTL harness checks:** invalid event code and FIFO0 event sequence.

The inner evidence manifest is:

```text
demo/artifacts/manifest.sha256
```

The repository-wide manifest is:

```text
MANIFEST.sha256
```

## Non-claims

- No Xous Keystore runtime execution or Keystore IPC is demonstrated.
- BIO-sim models BIO RTL, not the complete Xous system.
- No hardware TRNG runtime operation is demonstrated.
- No physical Dabao boot, execution, or recovery is claimed.
- No physical approval or transaction signing is claimed.
- No key generation, key derivation, ECDSA signing, firmware signing, flashing,
  app-key operation, BIO upload, reset, or serial command is performed.
- Ethereum signing remains disabled in the source tree.

## Local Git history

This candidate uses a fresh local Git history created for the competition
release. The earlier public candidate's `.git` history is not copied. No remote
is configured and nothing is pushed.
