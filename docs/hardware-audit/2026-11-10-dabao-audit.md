# Dabao Hardware Security Audit

Date: 2026-11-10
Board: Dabao
SoC: Baochip-1x
Stepping: A0
Bootloader: v0.10.0-61-g5397e1b48
Boot partition: PrimaryPartition (OK)

## Security observations

- Paranoid mode: 0/0
- Possible attack attempts: 0
- CM7 and debug: confirmed fused off
- In-system keys: generated
- Collateral: erased
- Boot1 receipts: OK
- Boot1 anti-rollback: OK
- Erase proof: uninit or access denied

## Signing key configuration

| Stage | Key | Status |
|---|---|---|
| Boot0 | 0/0 (bao1) | Enabled |
| Boot1 | 0/0 (bao1) | Enabled |
| Next stage | 2/2 (beta) | Enabled |

## Firmware measurements

Boot0 code only (SHA-512):

563802e7f10fd0ca0a1c700c6313eff624aa57d9cd88d3c33af4b720eff5480432e01c116925a324a96e12d92953d7cb6076ea4557a22058e1a61be4c2b4dee2

Boot1 code only (SHA-512):

e42b5aba61d98990ca24f5fc3b6cf012b14ea4d121f9bbe494baf4d9ae854d3ba88cdf26a288b88778826f816dc960c3ffe24b7c919108a3aca90f2dc4551a55

Baobit toolchain commit: 441559d7e1984623ec0a52f60f90240c740b6c41

## Initial assessment

The reported Boot0 and Boot1 measurements match the published
Baochip Dabao verification example.

This is not yet an independent reproducible-build verification.

The A0 stepping requires particular care: Boot0 write protection
must not be assumed without additional confirmation.

No developer-mode transition or custom firmware installation
has been intentionally performed during this audit.

## Next steps

1. Rebuild Boot0 and Boot1 with the matching Baobit toolchain.
2. Compare SHA-512 measurements.
3. Investigate remaining hardware trust assumptions.
4. Preserve factory state until the audit is complete.

## Reproducible Boot0 and Boot1 measurement verification

Date: 2026-11-10

Build environment:
- Guix: 1.5.0
- Guix channel commit: 4ad3747669d7fbda177850cff1d4a9d6478adb84
- Baobit commit: 441559d7e1984623ec0a52f60f90240c740b6c41
- Xous source version: v0.10.0-61-g5397e1b48

Rebuilt artifacts:
- boot0/bao1x-boot0-presign.img
- boot1/bao1x-boot1-presign.img

Boot0 SHA-512:
563802e7f10fd0ca0a1c700c6313eff624aa57d9cd88d3c33af4b720eff5480432e01c116925a324a96e12d92953d7cb6076ea4557a22058e1a61be4c2b4dee2

Boot1 SHA-512:
e42b5aba61d98990ca24f5fc3b6cf012b14ea4d121f9bbe494baf4d9ae854d3ba88cdf26a288b88778826f816dc960c3ffe24b7c919108a3aca90f2dc4551a55

Result:
Both rebuilt code-image SHA-512 measurements exactly match
the corresponding code-only measurements reported by the
physical board audit.

This verifies correspondence of the rebuilt code images
with the board-reported measurements. It does not independently
establish Boot0 write protection, signing-key provenance, or
the complete hardware root-of-trust security properties.

No firmware was flashed and no developer-mode transition
was performed as part of this verification.
