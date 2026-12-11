# Ethereum Burner Source Audit

Date: 2026-11-10

## Source revisions

ethereum-app:
9a9795e3b0904d1cfceb7b0b50b982ec540d7807

xous-core:
d1d4b9bca6300468f9c1392ec8696820c2778da8

## 1. Entropy generation

On the physical Dabao target, the application obtains random
bytes through getrandom and the Xous TRNG manager.

The Dabao TRNG implementation obtains hardware entropy from
the on-chip ring-oscillator-based source and uses it to seed
and periodically reseed a ChaCha8 generator.

The application additionally mixes two Xous-generated
server IDs into its entropy pool and hashes the pool using
SHA-256 to produce its 32-byte entropy.

This is a hardware-entropy-backed generation path. The
application does not receive a raw stream of TRNG samples.

## 2. Persistent entropy storage

The application stores entropy using Xous AppKeyOp.

- Slot 132: entropy
- Slot 133: application header and checksum-derived data

The application reads the stored entropy back through
the Keystore service.

The pinned Xous source does not demonstrate per-caller
authorization for AppKeyOp. The APPKEY_GUARD constant is
not cryptographic authentication.

Further Keystore authorization analysis is required before
claiming application-exclusive key access.

## 3. Ethereum key derivation and signing

The application derives a BIP39 seed and BIP32 child keys.

The signing implementation uses k256 ECDSA in software.

No Baochip secp256k1 hardware-accelerator call was identified
in the current Ethereum signing path.

The derived seed and signing key are handled in the
application process. The current implementation does not
establish a non-exportable hardware Ethereum private key.

## 4. Request and approval model

The device communicates through USB HID.

The current burner has no display, PIN, or physical transaction
approval mechanism. It processes signing requests immediately.

The implementation includes chain-binding validation and
an optional expected-address comparison, but these do not
provide user authorization of transaction intent.

## 5. Emulator limitations

The emulator uses a host-side seed file, which the source
explicitly identifies as not secret.

Successful emulator signing demonstrates functional
application behavior, not physical hardware security.

## 6. Proposed competition improvements

1. Add device-side transaction policy enforcement.
2. Add trusted transaction display and physical approval.
3. Investigate and harden the Keystore AppKeyOp access boundary.
4. Demonstrate hardware-entropy-backed generation on physical Dabao.
5. Independently verify signatures and policy decisions.
6. Publish reproducible builds, hashes, tests and threat model.

## 7. Current limitations

No physical-device signing demonstration has been completed.

No claim is made that the current Ethereum signing operation
uses a dedicated Baochip secp256k1 accelerator.

No firmware was flashed and no developer-mode transition
was performed during this audit.
