# Ethereum burner for dabao

`eth-burner` is an Ethereum signer for a bare [dabao](../../xous-core/apps-dabao/README.md) (Xous on a
bao1x, no screen): a burner wallet with no PIN, no recovery phrase and no review.

The host talks to it over a single vendor-defined USB HID interface (xous-core's
`--feature usb-bao1x/generic-hid`, in the matching xous-core working tree) or, in the emulator, over a TCP socket.
Messages are `length (u32 BE) || type || CBOR`; see [`protocol.cddl`](protocol.cddl).

* On hardware, the Ethereum account is derived inside Keystore PID 3 from its hardware-derived master
  key at the fixed path `m/44'/60'/0'/0/0`. The burner process never receives the seed, private key,
  extended private key, or chain code.
* The public address and uncompressed public key are requested through Keystore's
  `OpenSiliconGetAddress` IPC operation. Other derivation paths are rejected.
* The loader provisions a per-boot signing capability only to Keystore and the Burner process.
  Signing requests must present it; Keystore rejects missing or wrong capabilities before decoding or
  deriving keys. Transaction signing is still disabled and returns NotReady after a valid capability.
* Every request is answered at once: get-version, get-address, and (later phases only) transactions,
  EIP-712 typed data and EIP-191 messages. On-device signing returns `NotReady` after a valid
  capability and challenge, before CBOR decoding or policy evaluation. **Anyone who can reach the USB
  port can use the device's fixed account: test networks and small amounts only.**
* The address at `m/44'/60'/0'/0/0` is logged at boot (serial console).
* In the emulator only, a test seed lives in a host file, `target/eth-burner-seed.bin` in this crate or
  `$ETH_BURNER_SEED`; delete it for a new emulator wallet. This is not evidence of hardware isolation.

## Current submission status

- On-device transaction signing is deliberately disabled by
  `OPEN_SILICON_SIGNING_ENABLED = false` in Keystore. Valid signing requests still return `NotReady`.
- The host/emulator burner contains a separate native signing path, but it is currently fail-closed by
  the empty policy allowlist: every recipient, contract creation, calldata and non-Sepolia transaction
  is rejected. Do not use the emulator `sign-*` commands as evidence of hardware signing.
- The `signer-policy` crate is fail-closed by default: empty allowlist, no aggregate budget, Sepolia
  only, fixed path `m/44'/60'/0'/0/0`, exactly 21,000 gas, no calldata/access list/EIP-7702.
- There is no trusted display or trusted human confirmation on bare Dabao.
- No physical hardware validation has been performed for the current tree. Target compilation and host
  unit tests are the current evidence, not runtime hardware behaviour.
- The current working tree has not been rebuilt or re-hashed; build records predate Phase 2A/2B.

## Upgrading from a pre-Phase-1 Burner

Older Burner firmware stored its own seed in Keystore application slots **132** (32 bytes of
BIP-39 entropy) and **133** (the `ETHBURN1` header plus a SHA-256 check), which map to
physical data slots **516** and **517**. Removing that code does not erase those slots, and the
old account was derived from that entropy rather than the new hardware-master-key HKDF domain.
The new account address will therefore be different.

Do not erase slots 132/133 automatically. Before overwriting them, use a controlled,
user-authorized migration to derive the old account from the legacy entropy, move any funds,
and only then erase the legacy slots with explicit user consent. Without the old entropy, the
old burner funds cannot be recovered from the new Keystore account.

## Build and run

With the matching xous-core working tree checked out next to `ethereum-app`, and the Xous toolchain
installed (`cargo xtask install-toolkit` in xous-core):

```sh
./build.sh               # host and device binaries (or ./build.sh emu / ./build.sh device)

# emulator: only the base services (ticktimer, log, names)
cd ../../xous-core
cargo xtask dabao-emu ../ethereum-app/dabao-app-eth-burner/target/release/eth-burner
# in another terminal, from this directory
tools/eth_client.py get-version
tools/eth_client.py get-address "m/44'/60'/0'/0/0"
# sign-tx / sign-typed-data / sign-message exist in the client, but currently
# fail closed: on-device signing is disabled and the emulator policy has an
# empty allowlist. Do not present them as working signing demos.

# device image: the app path must come before the flags
cargo xtask dabao ../ethereum-app/dabao-app-eth-burner/target/riscv32imac-unknown-xous-elf/release/eth-burner \
    --feature usb-bao1x/generic-hid
tools/eth_client.py --hid get-address    # needs `pip install hidapi`
```

`tools/eth_client.py` has no dependencies for TCP (minimal CBOR, RLP, Keccak-256 and secp256k1 recovery in
`tools/ethlib.py`, which also implements EIP-191 and EIP-712 hashing: the sign commands print the expected
hashes and recover the signer from the returned signature); `--hid` uses `hidapi` and opens
VID 0x1d50 / PID 0x6197. `ETH_BURNER_PORT` changes the emulator's TCP port (default 7600).

## Hardware tests

So far the burner has only run in the emulator. **No physical hardware validation has been performed
for the current working tree.** The checks to run on a real board are in xous-core's
[apps-dabao/HARDWARE-TESTS.md](../../xous-core/apps-dabao/HARDWARE-TESTS.md).

For submission evidence, prefer host-only tests (protocol/CBOR strictness, transaction decoding,
signing-hash binding, policy rejection, challenge/replay, approval binding) plus target compilation.
Do not claim hardware-backed signing, trusted confirmation, or reproducible current firmware artifacts.

## Layout

| Path | Role |
|---|---|
| `src/main.rs` | hardware Keystore address/signing client; emulator-only host seed file |
| `src/protocol.rs` | framing, custom CBOR, HID chunking (unit tested) |
| `src/transport.rs` | HID (device) and TCP (emulator) transports; answers get-version |
| `protocol.cddl` | protocol definition |
| `tools/eth_client.py`, `tools/ethlib.py` | host client and its Ethereum helpers |
