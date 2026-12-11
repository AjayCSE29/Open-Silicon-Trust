# OST BIO FIFO0 event monitor source

This directory contains the Open Silicon Trust BIO diagnostic source used by the
Phase 2G.6 demonstration.

## Files

- `ost_event_fifo0/main.c` — FIFO0-driven event monitor.
- `include/ost_events.h` — OST event map, pulse/gate timing, and output helpers.
- `include/bio.h` — upstream BIO helper header copied from the official
  `baochip/bio-sim` checkout at the pinned revision.
- `LICENSE.bio-sim` — upstream Apache-2.0 license text.

The OST source is licensed under Apache-2.0 under this repository's root
`LICENSE`. The `bio.h` header is upstream `baochip/bio-sim` code and retains its
upstream Apache-2.0 terms.

## Pinned simulator source

The simulator is not vendored in this repository. Use:

```sh
git clone https://github.com/baochip/bio-sim.git /tmp/bio-sim
git -C /tmp/bio-sim checkout 7e9c9615e1c900c7ddae1c4645a87078b217abc3
```

## Rebuild `ost_event_fifo0.bin`

The official bio-sim software build system expects modules under `bio-sim/sw/`.
Use a temporary copy so the pinned checkout remains unchanged:

```sh
rm -rf /tmp/bio-sim-build
cp -a /tmp/bio-sim /tmp/bio-sim-build
mkdir -p /tmp/bio-sim-build/sw/include
cp demo/bio/ost_event_fifo0/main.c /tmp/bio-sim-build/sw/ost_event_fifo0/main.c
cp demo/bio/include/ost_events.h /tmp/bio-sim-build/sw/include/ost_events.h
cd /tmp/bio-sim-build/sw
python3 -m ziglang build "-Dmodule=ost_event_fifo0" -Demit-listing=false
```

The resulting binary is:

```text
/tmp/bio-sim-build/sw/ost_event_fifo0/ost_event_fifo0.bin
```

Copy it to:

```text
demo/bio-run/bin/ost_event_fifo0.bin
```

The expected SHA-256 and source hashes are in `SHA256SUMS`.

Alternatively, use the official `bio-sim/sw/Dockerfile.build` container as
documented by the pinned upstream `bio-sim/sw/README.md`. Do not modify the
pinned upstream checkout in place.

## Wiring

- PC0 / BIO16: pulse output.
- PC2 / BIO18: gate output.
- FIFO0: event-code input.

The monitor is informational only. It does not access keys, approve
transactions, or communicate with Keystore.
