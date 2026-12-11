#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Phase 2G.6 host-only competition signer -> BIO RTL demonstration runner.

This runner:
  1. builds and runs the Rust host adapter (real signer/replay/Keystore API logic);
  2. generates deterministic bio-sim JSONC configs from the adapter results;
  3. executes the official bio-sim Verilator harness with the existing
     ost_event_fifo0.bin;
  4. validates PC0 pulse counts, PC2 gate bursts, event order, invalid-code
     silence, and final idle state;
  5. writes per-scenario logs, FSTs, correlation data, and SHA-256 manifests.

No hardware, serial, boot, BIO upload, app-key, firmware, key, or signing
operations are performed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "evidence"
ARTIFACTS = ROOT / "artifacts"
BIO_RUN = ROOT / "bio-run"
BIN = BIO_RUN / "bin" / "ost_event_fifo0.bin"
PINNED_REVISION_FILE = ROOT / "bio-sim.revision"
PINNED_REVISION = PINNED_REVISION_FILE.read_text(encoding="utf-8").strip()
BIO_SIM_IMAGE = os.environ.get("BIO_SIM_IMAGE", f"bio-sim:{PINNED_REVISION[:7]}")
CONFIGS = BIO_RUN / "configs"
WAVES = BIO_RUN / "waveform"
LOGS = ARTIFACTS / "logs"
MON_RE = re.compile(r"\[mon\] cyc=(\d+) \(([\d.]+) ps\)\s+gpio_out\[(\d+)\]: (\d) -> (\d)")

VALID_STATUS = {
    "valid_request": "ok",
    "malformed_cbor": "error",
    "noncanonical_tx": "error",
    "policy_rejection": "error",
    "challenge_replay_rejection": "ok",
    "signing_blocked": "source-inspection-only",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_prerequisites() -> None:
    if not BIN.exists():
        raise SystemExit(f"missing BIO binary: {BIN}")
    if not PINNED_REVISION_FILE.exists():
        raise SystemExit(f"missing pinned bio-sim revision file: {PINNED_REVISION_FILE}")
    if not shutil_which("podman"):
        raise SystemExit("podman is required")
    probe = subprocess.run(
        ["podman", "image", "exists", BIO_SIM_IMAGE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if probe.returncode != 0:
        raise SystemExit(
            f"bio-sim image is missing: {BIO_SIM_IMAGE}\n"
            "Build the pinned image with:\n"
            "  BIO_SIM_SRC=/path/to/baochip/bio-sim demo/bio-sim/build-image.sh"
        )
    inspect = subprocess.run(
        [
            "podman",
            "image",
            "inspect",
            BIO_SIM_IMAGE,
            "--format",
            '{{ index .Labels "org.opencontainers.image.revision" }}',
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    actual = inspect.stdout.strip() if inspect.returncode == 0 else inspect.stdout.strip()
    if actual != PINNED_REVISION:
        raise SystemExit(
            "bio-sim image revision mismatch:\n"
            f"  image:    {BIO_SIM_IMAGE}\n"
            f"  expected: {PINNED_REVISION}\n"
            f"  actual:   {actual or '<missing label>'}\n"
            "Build the pinned image with:\n"
            "  BIO_SIM_SRC=/path/to/baochip/bio-sim demo/bio-sim/build-image.sh"
        )
    print(f"bio-sim image verified: {BIO_SIM_IMAGE} @ {PINNED_REVISION}")


def shutil_which(name: str) -> str | None:
    from shutil import which

    return which(name)


def run_adapter() -> dict:
    build = subprocess.run(["cargo", "build", "--release"], cwd=ROOT)
    if build.returncode != 0:
        raise SystemExit("Rust adapter build failed")
    adapter = ROOT / "target" / "release" / "ost-integrated-demo"
    if not adapter.exists():
        raise SystemExit(f"adapter binary not found: {adapter}")
    run = subprocess.run([adapter.as_posix(), "--out", EVIDENCE.as_posix()], cwd=ROOT)
    if run.returncode != 0:
        raise SystemExit("Rust adapter failed")
    with (EVIDENCE / "scenarios.json").open("r", encoding="utf-8") as f:
        return json.load(f)


def validate_adapter_results(doc: dict) -> None:
    scenarios = {s["id"]: s for s in doc["scenarios"]}
    missing = set(VALID_STATUS) - set(scenarios)
    if missing:
        raise SystemExit(f"adapter is missing scenarios: {sorted(missing)}")
    for scenario_id, expected in VALID_STATUS.items():
        actual = scenarios[scenario_id]["actual_result"].get("status")
        if actual != expected:
            raise SystemExit(
                f"{scenario_id}: expected adapter status {expected!r}, got {actual!r}"
            )
    if scenarios["signing_blocked"]["evidence_kind"] != "source-inspection":
        raise SystemExit("signing_blocked must be marked source-inspection")
    if scenarios["valid_request"]["actual_result"].get("signature_produced") is not False:
        raise SystemExit("valid_request must explicitly record signature_produced=false")
    envelope = scenarios["valid_request"]["actual_result"].get("keystore_envelope", {})
    if envelope.get("status") != "ok" or not envelope.get("capability_match") or not envelope.get("payload_match"):
        raise SystemExit("valid_request Keystore envelope check did not pass")


def write_config(case_id: str, events: list[dict], max_cycles: int) -> Path:
    CONFIGS.mkdir(parents=True, exist_ok=True)
    WAVES.mkdir(parents=True, exist_ok=True)
    codes = [int(e["code"]) for e in events]
    commands = [
        {"cmd": "load", "core": 0, "bin": "bin/ost_event_fifo0.bin"},
        {"cmd": "clock", "core": 0, "style": "frac", "freq_hz": 10_000_000},
        {"cmd": "monitor", "signal": "gpio_out", "bit": 16},
        {"cmd": "monitor", "signal": "gpio_out", "bit": 18},
        {"cmd": "start", "cores": [0], "restart": True},
    ]
    if len(codes) == 1:
        commands.append({"cmd": "fifo_write", "bank": 0, "value": codes[0]})
    else:
        commands.append({"cmd": "fifo_write", "bank": 0, "data": codes})
    commands.append({"cmd": "run", "max_cycles": max_cycles, "stop_on_trap": True})
    config = {
        "fclk_mhz": 350,
        "commands": commands,
        "trace": {"file": f"waveform/{case_id}.fst"},
    }
    path = CONFIGS / f"{case_id}.jsonc"
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return path


def run_biosim(case_id: str, config: Path) -> tuple[int, str]:
    LOGS.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["podman", "run", "--rm", "-v", f"{BIO_RUN}:/work:Z", BIO_SIM_IMAGE, f"configs/{config.name}"],
        cwd=BIO_RUN,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=300,
    )
    log = LOGS / f"{case_id}.log"
    log.write_text(proc.stdout, encoding="utf-8")
    return proc.returncode, proc.stdout


def parse_transitions(text: str):
    transitions = []
    for m in MON_RE.finditer(text):
        cyc, ps, bit, old, new = m.groups()
        transitions.append(
            {
                "cycle": int(cyc),
                "ps": float(ps),
                "bit": int(bit),
                "old": int(old),
                "new": int(new),
            }
        )
    return transitions


def analyze(transitions: list[dict]) -> dict:
    pc0 = 0
    pc2 = 0
    gate_open = False
    current_pulses = 0
    bursts: list[int] = []
    anomalies: list[str] = []

    # The BIO setup and first event can start in the same simulation cycle.
    # Process gate transitions before pulse transitions at the same cycle so a
    # pulse on the gate-opening cycle is not misclassified as outside a burst.
    ordered = sorted(transitions, key=lambda t: (t["cycle"], 0 if t["bit"] == 18 else 1))
    for t in ordered:
        if t["bit"] == 16:
            pc0 = t["new"]
            if t["old"] == 0 and t["new"] == 1:
                if not gate_open:
                    anomalies.append(f"PC0 pulse at cycle {t['cycle']} outside gate")
                current_pulses += 1
        elif t["bit"] == 18:
            pc2 = t["new"]
            if t["old"] == 0 and t["new"] == 1:
                if gate_open:
                    anomalies.append(f"double gate rise at cycle {t['cycle']}")
                gate_open = True
                current_pulses = 0
            elif t["old"] == 1 and t["new"] == 0:
                if not gate_open:
                    anomalies.append(f"gate fall without rise at cycle {t['cycle']}")
                bursts.append(current_pulses)
                current_pulses = 0
                gate_open = False

    if gate_open:
        anomalies.append("gate left high at end of run")
    if pc0 != 0 or pc2 != 0:
        anomalies.append(f"final state not idle: pc0={pc0} pc2={pc2}")

    return {
        "bursts": bursts,
        "final_pc0": pc0,
        "final_pc2": pc2,
        "anomalies": anomalies,
    }


def expected_bursts(events: list[dict]) -> list[int]:
    return [int(e["expected_pulses"]) for e in events if int(e["expected_gate_bursts"]) > 0]


def run_case(case: dict, kind: str) -> dict:
    case_id = case["id"]
    events = case["events"]
    max_cycles = int(case.get("max_cycles", 1_000_000))
    config = write_config(case_id, events, max_cycles)
    fst = WAVES / f"{case_id}.fst"
    if fst.exists():
        fst.unlink()

    rc, text = run_biosim(case_id, config)
    if rc != 0:
        raise SystemExit(f"{case_id}: bio-sim exited {rc}; see artifacts/logs/{case_id}.log")
    if "[selftest]" not in text or "PASS" not in text or "FAIL" in text:
        raise SystemExit(f"{case_id}: bio-sim self-test line missing or failed")
    if not fst.exists():
        raise SystemExit(f"{case_id}: expected FST not produced: {fst}")

    transitions = parse_transitions(text)
    analysis = analyze(transitions)
    expected = expected_bursts(events)
    if analysis["anomalies"]:
        raise SystemExit(f"{case_id}: waveform anomalies: {analysis['anomalies']}")
    if analysis["bursts"] != expected:
        raise SystemExit(
            f"{case_id}: burst mismatch: expected {expected}, got {analysis['bursts']}"
        )

    log = LOGS / f"{case_id}.log"
    expected_pulses = sum(int(e["expected_pulses"]) for e in events)
    expected_gates = sum(int(e["expected_gate_bursts"]) for e in events)
    observed_pulses = sum(analysis["bursts"])
    observed_gates = len(analysis["bursts"])

    return {
        "id": case_id,
        "kind": kind,
        "event_codes": [int(e["code"]) for e in events],
        "event_names": [e["name"] for e in events],
        "expected_pulses": expected_pulses,
        "observed_pulses": observed_pulses,
        "expected_gate_bursts": expected_gates,
        "observed_gate_bursts": observed_gates,
        "bursts": analysis["bursts"],
        "final_pc0": analysis["final_pc0"],
        "final_pc2": analysis["final_pc2"],
        "exit_code": rc,
        "fst": str(fst.relative_to(ROOT)),
        "fst_sha256": sha256_file(fst),
        "log": str(log.relative_to(ROOT)),
        "log_sha256": sha256_file(log),
        "config": str(config.relative_to(ROOT)),
        "config_sha256": sha256_file(config),
    }


def write_markdown_report(doc: dict, results: list[dict]) -> None:
    by_id = {s["id"]: s for s in doc["scenarios"]}
    lines = [
        "# Phase 2G.6 event-to-waveform correlation\n",
        "Host-orchestrated validation using actual signer libraries and the official Baochip BIO RTL. No hardware, Keystore IPC, signing, key generation, or app-key operation was performed.\n",
        "| Case | Actual host result | Event codes | PC0 pulses | PC2 gate bursts | FST |",
        "|---|---|---|---:|---:|---|",
    ]
    for row in results:
        case_id = row["id"]
        if case_id in by_id:
            actual = by_id[case_id]["actual_result"]
            result_text = f"{actual.get('status','?')}: {actual.get('detail','')}"
        else:
            result_text = "harness validation"
        result_text = result_text.replace("|", "\\|")
        lines.append(
            f"| `{case_id}` | {result_text} | {row['event_codes']} | "
            f"{row['observed_pulses']}/{row['expected_pulses']} | "
            f"{row['observed_gate_bursts']}/{row['expected_gate_bursts']} | "
            f"`{Path(row['fst']).name}` |"
        )
    lines.extend([
        "",
        "## Evidence files",
        "",
        "- `artifacts/logs/<case>.log` - live bio-sim logs",
        "- `bio-run/waveform/<case>.fst` - live FST waveforms",
        "- `bio-run/configs/<case>.jsonc` - generated deterministic inputs",
        "- `artifacts/correlation.tsv` and `artifacts/correlation.json` - machine-readable correlation",
        "- `artifacts/manifest.sha256` - SHA-256 of inputs, binary, configs, logs, and FSTs",
        "",
        "## Accuracy notes",
        "",
    ])
    for limitation in doc.get("limitations", []):
        lines.append(f"- {limitation}")
    lines.append("")
    (ARTIFACTS / "correlation.md").write_text("\n".join(lines), encoding="utf-8")


def write_manifest(doc: dict) -> None:
    paths = [
        ROOT / "Cargo.toml",
        ROOT / "Cargo.lock",
        ROOT / "src" / "main.rs",
        ROOT / "run_demo.py",
        ROOT / "README.md",
        ROOT / "EXPECTED_EVENTS.md",
        ROOT / "bio-sim.revision",
        ROOT / "bio-sim" / "build-image.sh",
        ROOT / "bio" / "README.md",
        ROOT / "bio" / "SHA256SUMS",
        ROOT / "bio" / "LICENSE.bio-sim",
        ROOT / "bio" / "ost_event_fifo0" / "main.c",
        ROOT / "bio" / "include" / "ost_events.h",
        ROOT / "bio" / "include" / "bio.h",
        EVIDENCE / "scenarios.json",
        BIN,
    ]
    paths.extend(sorted((EVIDENCE / "inputs").glob("*")))
    paths.extend(sorted(CONFIGS.glob("*.jsonc")))
    paths.extend(sorted(LOGS.glob("*.log")))
    paths.extend(sorted(WAVES.glob("*.fst")))
    paths.extend([
        ARTIFACTS / "correlation.tsv",
        ARTIFACTS / "correlation.json",
        ARTIFACTS / "correlation.md",
        ARTIFACTS / "archive-manifest-before.sha256",
        ARTIFACTS / "archive-manifest-after.sha256",
        ARTIFACTS / "xous-core-status-before.txt",
        ARTIFACTS / "xous-core-status-after.txt",
        ARTIFACTS / "ethereum-app-status-before.txt",
        ARTIFACTS / "ethereum-app-status-after.txt",
        ARTIFACTS / "readonly-inputs-before.sha256",
        ARTIFACTS / "readonly-inputs-after.sha256",
    ])
    with (ARTIFACTS / "manifest.sha256").open("w", encoding="utf-8") as f:
        for path in sorted(set(paths)):
            if path.exists():
                f.write(f"{sha256_file(path)}  {path.relative_to(ROOT)}\n")


def main() -> int:
    check_prerequisites()
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)

    doc = run_adapter()
    validate_adapter_results(doc)

    results = []
    print("\nPhase 2G.6 host-only competition demonstration\n")
    print("scenario | actual result | event codes | PC0 pulses | PC2 gates | FST")
    print("-" * 92)

    for scenario in doc["scenarios"]:
        result = run_case(scenario, "scenario")
        results.append(result)
        actual = scenario["actual_result"]
        actual_status = actual.get("status", "?")
        detail = actual.get("detail", "")
        print(
            f"{scenario['id']} | {actual_status}: {detail[:52]} | "
            f"{result['event_codes']} | {result['observed_pulses']}/{result['expected_pulses']} | "
            f"{result['observed_gate_bursts']}/{result['expected_gate_bursts']} | "
            f"{Path(result['fst']).name}"
        )
        print()

    for check in doc["extra_checks"]:
        result = run_case(check, "extra_check")
        results.append(result)
        print(
            f"{check['id']} | harness validation | {result['event_codes']} | "
            f"{result['observed_pulses']}/{result['expected_pulses']} | "
            f"{result['observed_gate_bursts']}/{result['expected_gate_bursts']} | "
            f"{Path(result['fst']).name}"
        )

    with (ARTIFACTS / "correlation.json").open("w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
        f.write("\n")

    cols = [
        "id",
        "kind",
        "event_codes",
        "event_names",
        "expected_pulses",
        "observed_pulses",
        "expected_gate_bursts",
        "observed_gate_bursts",
        "bursts",
        "final_pc0",
        "final_pc2",
        "exit_code",
        "fst",
        "fst_sha256",
        "log",
        "log_sha256",
        "config",
        "config_sha256",
    ]
    with (ARTIFACTS / "correlation.tsv").open("w", encoding="utf-8") as f:
        f.write("\t".join(cols) + "\n")
        for row in results:
            f.write("\t".join(str(row[c]) for c in cols) + "\n")

    write_markdown_report(doc, results)
    write_manifest(doc)
    print("\nAll scenarios and extra checks passed.")
    print(f"Evidence: {EVIDENCE}")
    print(f"Correlation: {ARTIFACTS / 'correlation.tsv'}")
    print(f"Manifest: {ARTIFACTS / 'manifest.sha256'}")
    print(f"Waveforms: {WAVES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
