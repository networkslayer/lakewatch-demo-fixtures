#!/usr/bin/env python3
"""Credential-free operator proof: real Renovate on the local baseline POM."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

IMAGE = "ghcr.io/renovatebot/renovate@sha256:0ba18ea7fc86cbf18f5fbebc44bf879aeea675635b4e136ce352d4bf74c67080"
PACKAGE = "org.apache.logging.log4j:log4j-core"


def new_version(logs: str, current_version: str) -> str:
    versions = []
    for line in logs.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if entry.get("msg") != "packageFiles with updates":
            continue
        for package_file in entry.get("config", {}).get("maven", []):
            if package_file.get("packageFile") != "pom.xml":
                continue
            for dependency in package_file.get("deps", []):
                if (
                    dependency.get("depName") != PACKAGE
                    or dependency.get("currentValue") != current_version
                ):
                    continue
                for update in dependency.get("updates", []):
                    version = update.get("newVersion", "")
                    if re.fullmatch(r"2\.\d+\.\d+", version):
                        versions.append(version)
    if not versions:
        raise ValueError("Real Renovate output contained no exact compatible update")
    return max(versions, key=lambda value: tuple(map(int, value.split("."))))


def lookup(source: Path, output: Path) -> dict[str, Any]:
    raw = source.read_bytes()
    text = raw.decode()
    match = re.search(r"<log4j.version>([^<]+)</log4j.version>", text)
    if len(raw) > 256000 or not match:
        raise ValueError("Expected bounded local Maven fixture")
    current = match.group(1)
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    version_process = subprocess.run(
        ["docker", "run", "--rm", "--network=none", "--memory=512m", IMAGE, "--version"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    actual_version = version_process.stdout.strip()
    with tempfile.TemporaryDirectory(prefix="renovate-local-", dir=output.parent) as directory:
        root = Path(directory)
        (root / "pom.xml").write_bytes(raw)
        config = {
            "onboarding": False,
            "requireConfig": "ignored",
            "enabledManagers": ["maven"],
            "packageRules": [{"matchPackageNames": [PACKAGE], "allowedVersions": "<3"}],
            "dependencyDashboard": False,
        }
        (root / "renovate.json").write_text(json.dumps(config))
        argv = [
            "docker",
            "run",
            "--rm",
            "--cpus=1",
            "--memory=2g",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--volume",
            f"{root.resolve()}:/repo",
            "--workdir",
            "/repo",
            "--env",
            "LOG_LEVEL=debug",
            "--env",
            "LOG_FORMAT=json",
            "--env",
            "RENOVATE_BASE_DIR=/tmp/renovate",
            "--env",
            "RENOVATE_CONFIG_FILE=/repo/renovate.json",
            IMAGE,
            "--platform=local",
            "--dry-run=lookup",
        ]
        process = subprocess.run(argv, capture_output=True, text=True, timeout=240, check=False)
        logs = process.stdout + "\n" + process.stderr
        log_path = output.with_suffix(".logs.jsonl")
        log_path.write_text(logs)
        log_path.chmod(0o600)
        if process.returncode:
            raise RuntimeError("Real Renovate local lookup failed; inspect local log")
        resolved = new_version(logs, current)
    receipt = {
        "source": "renovate-local",
        "renovate_version": actual_version,
        "renovate_image": IMAGE,
        "source_path": str(source),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "current_version": current,
        "new_version": resolved,
        "package": PACKAGE,
        "retrieved_at": datetime.now(UTC).isoformat(),
        "credentials_supplied_to_container": False,
        "private_repository_access_tested": False,
        "raw_log_sha256": hashlib.sha256(logs.encode()).hexdigest(),
        "raw_log_path": str(log_path),
        "limitations": ["Operator local-source lookup, not the GitHub-backed MCP repository fetch"],
    }
    output.write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent / "pom.xml")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(lookup(args.source.resolve(strict=True), args.output)))


if __name__ == "__main__":
    main()
