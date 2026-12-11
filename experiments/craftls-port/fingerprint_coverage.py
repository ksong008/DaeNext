"""Join the product fingerprint registry with the recorded 187 TCP captures."""

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path


def matrix(path):
    for line in path.read_text().splitlines():
        start = line.find('{"label"')
        if start >= 0:
            yield json.loads(line[start:])


def alpn_protocols(wire):
    if not wire:
        return "-"
    data = bytes.fromhex(wire)
    if int.from_bytes(data[:2], "big") != len(data) - 2:
        raise ValueError("invalid ALPN vector length")
    protocols = []
    cursor = 2
    while cursor < len(data):
        length = data[cursor]
        cursor += 1
        if length == 0 or cursor + length > len(data):
            raise ValueError("invalid ALPN protocol length")
        protocols.append(data[cursor:cursor + length].decode("ascii"))
        cursor += length
    return ",".join(protocols)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    evidence = parser.parse_args().evidence
    contract = json.loads((evidence / "service-contract.json").read_text())
    report = contract["outbound_fingerprint_underlay_typed_report"]
    registry = report["template_modes"]
    counts = Counter(row["mode"] for row in registry)
    expected = report["template_coverage"]
    if dict(counts) != {
        "ExactFixture": expected["exact_fixtures"],
        "FamilyApproximation": expected["family_approximations"],
        "Randomized": expected["randomized"],
    }:
        raise ValueError("template mode counts disagree with the product contract")
    names = {row["name"] for row in registry}
    if len(names) != len(registry) or len(names) != expected["supported_fingerprints"]:
        raise ValueError("incomplete or duplicate fingerprint registry")

    baseline = json.loads((evidence / "baseline-hellos.json").read_text())
    candidates = json.loads((evidence / "classical-hellos.json").read_text())
    explicit_alpn = json.loads((evidence / "fingerprint-explicit-alpn.json").read_text())
    if explicit_alpn.keys() != names:
        raise ValueError("explicit ALPN captures do not match the fingerprint registry")
    tls13 = {row["case"]: row for row in matrix(evidence / "fingerprint-matrix.log")}
    tls12 = {row["case"]: row for row in matrix(evidence / "fingerprint-tls12.log")}
    candidate_rows = {row["case"]: row for row in matrix(evidence / "classical-matrix.log")}
    for capture_name, matrix_name, product in (
        ("firefox-alias-hellos.json", "craftls-firefox-alias-matrix.log", "dae-craftls-fp"),
        ("craftls-browser-187-hellos.json", "craftls-browser-187-verified-matrix.log", "dae-craftls-browser"),
        ("craftls-padded-187-hellos.json", "craftls-padded-187-matrix.log", "dae-craftls-padded"),
        ("craftls-chrome132-187-hellos.json", "craftls-chrome132-187-matrix.log", "dae-craftls-hybrid-tcp"),
    ):
        capture = evidence / capture_name
        if capture.exists():
            candidates.update(json.loads(capture.read_text()))
            candidate_rows.update({
                row["case"]: row
                for row in matrix(evidence / matrix_name)
                if row["product"] == product
            })
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow([
        "name", "canonical", "alias", "family", "template_mode", "effective_tcp_template",
        "xhttp_h3_profile", "baseline_min_tls", "baseline_capture",
        "baseline_default_alpn_on_wire", "baseline_explicit_alpn_on_wire", "explicit_alpn_capture",
        "craftls_status", "craftls_capture",
    ])
    for entry in registry:
        name = entry["name"]
        mode = entry["mode"]
        if mode == "ExactFixture" or name in {
            "chrome_132", "chrome_152", "firefox_150", "safari_27_2",
        }:
            template = name
        elif mode == "Randomized":
            template = entry["canonical"]
        else:
            template = entry["family"]
        case = "tls-fp-" + name.replace("_", "-")
        row = tls13[case]
        minimum = "1.3"
        if row["status"] != "pass":
            row = tls12[case]
            minimum = "1.2"
        capture = row["label"]
        if row["status"] != "pass" or not baseline.get(capture):
            raise ValueError(f"missing successful baseline capture for {name}")
        explicit = explicit_alpn[name]
        if explicit["profile"] != entry["canonical"] or not explicit["clientHelloHex"]:
            raise ValueError(f"missing or incorrect explicit ALPN capture for {name}")
        candidate = candidate_rows.get(case)
        candidate_capture = candidate["label"] if candidate else ""
        status = "pending"
        if candidate:
            if candidate["status"] != "pass" or not candidates.get(candidate_capture):
                raise ValueError(f"missing successful candidate capture for {name}")
            # Successful TCP echo alone never qualifies a template as exact.
            status = "partial"
        h3_profile = {
            "chrome": "Chrome",
            "chrome_auto": "Chrome",
            "chrome_132": "Chrome Hybrid",
            "chrome_152": "Chrome 152",
        }.get(name, "-")
        writer.writerow([
            name, entry["canonical"], name != entry["canonical"], entry["family"],
            mode, template, h3_profile, minimum, capture,
            alpn_protocols(baseline[capture]["alpn_wire"]), ",".join(explicit["alpn"]) or "-", name,
            status, candidate_capture,
        ])


if __name__ == "__main__":
    main()
