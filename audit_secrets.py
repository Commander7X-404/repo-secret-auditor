#!/usr/bin/env python3
"""
Pre-commit static scanner for catching hardcoded secrets and credentials
in local repositories before they reach remote version control.
"""

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Set

SECRET_PATTERNS: Dict[str, re.Pattern] = {
    "AWS Access Key ID": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Private Key Header": re.compile(r"-----BEGIN (?:RSA|EC|OPENSSH|PGP|DSA) PRIVATE KEY-----"),
    "Generic API or Auth Secret": re.compile(
        r"(?i)(?:api_key|apikey|secret_key|auth_token|access_token)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{20,64})['\"]"
    ),
    "Database Connection URI": re.compile(
        r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s'\"]+"
    ),
    "GitHub Personal Access Token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b"),
}

DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".idea",
    ".vscode",
}

DEFAULT_IGNORED_EXTENSIONS: Set[str] = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".exe",
    ".dll",
    ".so",
    ".bin",
    ".woff",
    ".woff2",
    ".lock",
}

MAX_LINE_LENGTH = 4096
SUPPRESSION_COMMENT = "nosec"


@dataclass(frozen=True)
class Finding:
    file_path: str
    line_number: int
    rule_name: str
    snippet: str


def is_binary_file(file_path: Path) -> bool:
    """Reads the first 1024 bytes to check for null bytes indicating binary content."""
    try:
        with open(file_path, "rb") as raw_handle:
            return b"\x00" in raw_handle.read(1024)
    except OSError:
        return True


def redact_match(line: str, match: re.Match) -> str:
    """Masks matched secret values in stdout so CI logs do not leak credentials."""
    matched_text = match.group(0)
    if len(matched_text) <= 8:
        masked = "*" * len(matched_text)
    else:
        masked = f"{matched_text[:4]}...{matched_text[-4:]}"
    return line.replace(matched_text, masked).strip()


def scan_file(file_path: Path, base_path: Path) -> List[Finding]:
    findings: List[Finding] = []
    if is_binary_file(file_path):
        return findings

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as text_handle:
            for line_number, line_content in enumerate(text_handle, start=1):
                if len(line_content) > MAX_LINE_LENGTH:
                    continue

                if SUPPRESSION_COMMENT in line_content:
                    continue

                for rule_name, pattern in SECRET_PATTERNS.items():
                    match = pattern.search(line_content)
                    if match:
                        findings.append(
                            Finding(
                                file_path=str(file_path.relative_to(base_path)),
                                line_number=line_number,
                                rule_name=rule_name,
                                snippet=redact_match(line_content, match),
                            )
                        )
    except (PermissionError, OSError):
        pass

    return findings


def scan_directory(target_dir: Path) -> List[Finding]:
    all_findings: List[Finding] = []
    base_path = target_dir.resolve()

    if not base_path.exists() or not base_path.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {base_path}")

    for current_root, dirs, files in os.walk(base_path):
        dirs[:] = [d for d in dirs if d not in DEFAULT_IGNORED_DIRS]

        for filename in files:
            file_path = Path(current_root) / filename
            if file_path.suffix.lower() in DEFAULT_IGNORED_EXTENSIONS:
                continue

            all_findings.extend(scan_file(file_path, base_path))

    return all_findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan a local directory for hardcoded secrets before committing."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target directory to audit (defaults to current working directory).",
    )
    args = parser.parse_args()

    try:
        results = scan_directory(Path(args.path))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if results:
        print(f"Audit failed: {len(results)} potential secret(s) detected.\n")
        for item in results:
            print(f"[{item.rule_name}] {item.file_path}:{item.line_number}")
            print(f"    Context: {item.snippet}\n")
        return 1

    print("Audit passed: No hardcoded secrets matched.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
