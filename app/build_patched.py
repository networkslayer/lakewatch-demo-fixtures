#!/usr/bin/env python3
"""Build only a patched Java image, scan real artifacts and import it into K3s.

Operator/install script, not an MCP command executor. Baseline POM stays inert;
its version is changed only inside the private build directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import Request, urlopen

METADATA = (
    "https://repo.maven.apache.org/maven2/org/apache/logging/log4j/log4j-core/maven-metadata.xml"
)


def stable_compatible(metadata: bytes) -> str:
    root = ET.fromstring(metadata)
    versions = [
        item.text
        for item in root.findall("./versioning/versions/version")
        if item.text and re.fullmatch(r"2\.\d+\.\d+", item.text)
    ]
    if not versions:
        raise ValueError("No stable compatible version in official metadata")
    return max(versions, key=lambda value: tuple(map(int, value.split("."))))


def command(argv: list[str], log_path: Path, timeout: int = 900) -> str:
    print("STEP " + argv[0] + " " + argv[1], flush=True)
    with log_path.open("w") as log:
        process = subprocess.run(
            argv, stdout=log, stderr=subprocess.STDOUT, text=True, timeout=timeout, check=False
        )
    if process.returncode:
        raise RuntimeError("Configured build/scan command failed; inspect " + str(log_path))
    return log_path.read_text()


def log4j_versions(sbom: dict) -> set[str]:
    return {
        item["version"]
        for item in sbom.get("components", [])
        if item.get("group") == "org.apache.logging.log4j"
        and item.get("name") == "log4j-core"
        or item.get("name") == "log4j-core"
        and "pkg:maven/org.apache.logging.log4j/" in item.get("purl", "")
    }


def vulnerabilities(report: dict, cve: str | None = None) -> list[dict]:
    rows = [
        item for result in report.get("Results", []) for item in result.get("Vulnerabilities", [])
    ]
    return [item for item in rows if item.get("VulnerabilityID") == cve] if cve else rows


def build(source: Path, output: Path, requested_version: str | None = None) -> dict:
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = urlopen(
        Request(METADATA, headers={"User-Agent": "lakewatch-sandbox-build"}), timeout=30
    ).read()
    latest = stable_compatible(metadata)
    version = requested_version or latest
    if (
        not re.fullmatch(r"2\.\d+\.\d+", version)
        or f"<version>{version}</version>".encode() not in metadata
    ):
        raise ValueError("Requested version is not a published stable compatible Maven version")
    original_pom = (source / "pom.xml").read_text()
    old = re.search(r"<log4j.version>([^<]+)</log4j.version>", original_pom)
    if not old or original_pom.count("<log4j.version>") != 1:
        raise ValueError("Expected one controlled Log4j version property")
    before = old.group(1)
    if before != "2.14.1" or version == before:
        raise ValueError("Build expects the inert baseline and a different published update")
    build_dir = output / "patched-source"
    if build_dir.exists():
        shutil.rmtree(build_dir)
    shutil.copytree(
        source, build_dir, ignore=shutil.ignore_patterns("target", "__pycache__", ".git")
    )
    (build_dir / "pom.xml").write_text(
        original_pom.replace(
            f"<log4j.version>{before}</log4j.version>",
            f"<log4j.version>{version}</log4j.version>",
            1,
        )
    )
    tag = "lakewatch-document-preview:patched-" + version
    command(
        ["docker", "build", "--pull=false", "--progress=plain", "--tag", tag, str(build_dir)],
        output / "build.log",
    )
    image = json.loads(command(["docker", "image", "inspect", tag], output / "image-inspect.json"))[
        0
    ]
    baseline_path = output / "baseline.trivy.json"
    patched_path = output / "patched.trivy.json"
    sbom_path = output / "patched.sbom.cdx.json"
    command(
        [
            "trivy",
            "sbom",
            "--format",
            "json",
            "--output",
            str(baseline_path),
            str(source / "baseline-sbom.cdx.json"),
        ],
        output / "baseline-scan.log",
        timeout=600,
    )
    command(
        [
            "trivy",
            "image",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--output",
            str(patched_path),
            tag,
        ],
        output / "patched-scan.log",
        timeout=600,
    )
    command(
        [
            "trivy",
            "image",
            "--scanners",
            "vuln",
            "--format",
            "cyclonedx",
            "--output",
            str(sbom_path),
            tag,
        ],
        output / "patched-sbom.log",
        timeout=600,
    )
    baseline = json.loads(baseline_path.read_text())
    patched = json.loads(patched_path.read_text())
    sbom = json.loads(sbom_path.read_text())
    present = log4j_versions(sbom)
    baseline_cve = vulnerabilities(baseline, "CVE-2021-44228")
    patched_cve = vulnerabilities(patched, "CVE-2021-44228")
    if not baseline_cve or version not in present or before in present or patched_cve:
        raise RuntimeError("Patch evidence did not meet the explicit package/CVE checks")
    tar_path = output / "patched-image.tar"
    command(
        ["docker", "save", "--output", str(tar_path), tag], output / "image-save.log", timeout=180
    )
    command(
        ["k3s", "ctr", "--namespace", "k8s.io", "images", "import", str(tar_path)],
        output / "containerd-import.log",
        timeout=180,
    )
    listing = command(
        ["k3s", "ctr", "--namespace", "k8s.io", "images", "list"], output / "containerd-images.log"
    )
    full_tag = "docker.io/library/" + tag
    row = next(line.split() for line in listing.splitlines() if line.startswith(full_tag + " "))
    artifact_digest = row[2]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_digest):
        raise RuntimeError("Containerd did not report an immutable image manifest digest")
    immutable_ref = "docker.io/library/lakewatch-document-preview@" + artifact_digest
    command(
        ["k3s", "ctr", "--namespace", "k8s.io", "images", "tag", full_tag, immutable_ref],
        output / "containerd-tag.log",
    )
    scanner = command(["trivy", "--version"], output / "trivy-version.log", timeout=30).strip()
    receipt = {
        "artifact_id": "java-patched",
        "created_at": datetime.now(UTC).isoformat(),
        "source_kind": "maven-central-build-candidate",
        "renovate_verified": False,
        "metadata_url": METADATA,
        "metadata_sha256": hashlib.sha256(metadata).hexdigest(),
        "latest_stable_compatible_at_lookup": latest,
        "baseline_version": before,
        "patched_version": version,
        "baseline_source_sha256": hashlib.sha256(original_pom.encode()).hexdigest(),
        "patched_pom_sha256": hashlib.sha256((build_dir / "pom.xml").read_bytes()).hexdigest(),
        "image_tag": full_tag,
        "image_config_digest": image["Id"],
        "artifact_digest": artifact_digest,
        "immutable_image": immutable_ref,
        "baseline_cve_2021_44228_findings": len(baseline_cve),
        "patched_cve_2021_44228_findings": len(patched_cve),
        "baseline_version_absent": before not in present,
        "patched_version_present": version in present,
        "patched_all_vulnerability_findings": len(vulnerabilities(patched)),
        "scanner": scanner,
        "baseline_sbom_sha256": hashlib.sha256(
            (source / "baseline-sbom.cdx.json").read_bytes()
        ).hexdigest(),
        "patched_sbom_sha256": hashlib.sha256(sbom_path.read_bytes()).hexdigest(),
        "image_tar_sha256": hashlib.sha256(tar_path.read_bytes()).hexdigest(),
        "imported_to_k3s": True,
        "deployed": False,
        "baseline_runtime_built_or_run": False,
        "reports": {
            "baseline": str(baseline_path),
            "patched": str(patched_path),
            "patched_sbom": str(sbom_path),
        },
        "limitations": [
            "Build candidate came from official Maven metadata; Renovate lookup has not been demonstrated",
            "Artifact imported locally; no Argo rollout or real GitHub checks have been claimed",
            "Unrelated OS/runtime image vulnerability findings are retained in the scan report",
        ],
    }
    (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument(
        "--output-dir", type=Path, default=Path("/var/lib/lakewatch-demo/artifacts/java-patched")
    )
    parser.add_argument("--version")
    args = parser.parse_args()
    started = time.monotonic()
    receipt = build(args.source.resolve(strict=True), args.output_dir.resolve(), args.version)
    print(json.dumps({"elapsed_seconds": round(time.monotonic() - started), **receipt}), flush=True)


if __name__ == "__main__":
    main()
