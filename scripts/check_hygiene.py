#!/usr/bin/env python3
"""Repository hygiene gate: no secrets, real network identities or private host data.

Every tracked file is read line by line and checked for material that must never
enter this repository: private keys, real MAC addresses, private LAN and tailnet
addresses, the owner's host names and local paths, firmware upload commands in
CI and scripts, and hardcoded lab runtime paths in shipped code.

RFC 1918 addresses are checked in documentation, examples and shipped code only:
the tests deliberately construct synthetic private addresses such as 10.0.0.255,
while the owner's own 192.168.0. prefix is checked in every file.

Usage:
    python3 scripts/check_hygiene.py          # tracked files, what CI sees
    python3 scripts/check_hygiene.py --all    # tracked and untracked files

Exit code 0 means clean, 1 means at least one finding. This file is skipped
during the scan because it contains the patterns it searches for.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SELF = Path(__file__).resolve()

EXCLUDED_DIRS = frozenset({
    ".git",
    ".venv",
    ".esphome",
    ".runtime",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "node_modules",
})
MAX_BYTES = 4 * 1024 * 1024
MAX_REPORTED = 100

# Documentation and test MACs only: unspecified, broadcast, locally administered
# (02:00:00/8) and the RFC 7042 documentation prefix (00:00:5E:00:53/8). The
# lookarounds keep 8-group IPv6 addresses and long hex blobs from matching.
MAC_ADDRESS = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
MAC_DOCUMENTATION = re.compile(
    r"\A(?:"
    r"00:00:00:00:00:00"
    r"|ff:ff:ff:ff:ff:ff"
    r"|02:00:00(?::[0-9a-f]{2}){3}"
    r"|00:00:5e:00:53(?::[0-9a-f]{2}){1}"
    r")\Z",
    re.IGNORECASE,
)

# The owner's own LAN prefix; checked everywhere, not only in docs and shipped
# code, because a real address here is a leak in any file.
HOME_LAN = re.compile(r"\b192\.168\.0\.\d{1,3}\b")

# Any RFC 1918 address is private. This rule is limited to documentation,
# examples and shipped code: tests deliberately build synthetic RFC 1918
# addresses (for example 10.0.0.255 in tests/net_rx_adapter.cpp) and are not
# leaks. Loopback (127/8) and the RFC 5737 documentation ranges (192.0.2/24,
# 198.51.100/24, 203.0.113/24) are intentionally not matched.
RFC1918_ADDRESS = re.compile(
    r"\b(?:"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r")\b"
)

# Real firmware flashing only. `esphome compile` stays allowed: CI compiles but
# never touches a device.
UPLOAD_COMMAND = re.compile(
    r"\besphome\s+(?:run|upload)\b"
    r"|\besptool(?:\.py)?\b[^\n]*write_flash"
    r"|\b(?:pio|platformio)\s+run\b[^\n]*upload"
)

# The owner's private infrastructure: domains, host names, add-on and paths.
HOST_TOKENS = (
    ("private-domain", r"sefu\.dev", "private domain"),
    ("private-host", r"\bChime\b", "production Home Assistant host name"),
    ("private-os", r"haos-16\.3", "private Home Assistant OS version"),
    ("private-addon", r"npmplus", "private reverse proxy"),
    ("private-path", r"(?:/home|/Users)/shaggi\b", "local user path"),
    ("private-mail", r"shaggi\.rst@", "private e-mail address"),
)


@dataclass(frozen=True)
class Rule:
    """One forbidden pattern, optionally limited to a set of path prefixes."""

    name: str
    message: str
    pattern: re.Pattern[str]
    directories: tuple[str, ...] | None = None
    allow: re.Pattern[str] | None = None

    def applies_to(self, relative: str) -> bool:
        return self.directories is None or relative.startswith(self.directories)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    message: str
    text: str


def rules() -> tuple[Rule, ...]:
    found = [
        Rule("private-key", "private key material", re.compile(r"BEGIN .*PRIVATE KEY")),
        Rule("mac-address", "real MAC address", MAC_ADDRESS, allow=MAC_DOCUMENTATION),
        Rule("lan-address", "private LAN address", HOME_LAN),
        Rule("tailnet-address", "Tailscale tailnet address",
             re.compile(r"\b100\.116\.\d{1,3}\.\d{1,3}\b")),
    ]
    found.extend(Rule(name, message, re.compile(pattern)) for name, pattern, message in HOST_TOKENS)
    found.append(Rule(
        "lan-address", "private LAN address", RFC1918_ADDRESS,
        directories=("docs/", "README.md", "examples/", "custom_components/", "components/"),
        # The home prefix has its own repository-wide rule above; skipping it
        # here avoids reporting the same match twice.
        allow=HOME_LAN,
    ))
    found.append(Rule(
        "upload-command", "real firmware upload command",
        UPLOAD_COMMAND, directories=(".github/", "scripts/"),
    ))
    found.append(Rule(
        "runtime-path", "hardcoded lab runtime path",
        re.compile(r"""["']\.runtime["']|\.runtime/"""),
        directories=("tests/", "custom_components/", "components/"),
    ))
    return tuple(found)


def git_files(include_untracked: bool) -> list[str] | None:
    """Tracked files, or tracked plus untracked ones; None without a usable git."""
    command = ["git", "-C", str(ROOT), "ls-files", "-z", "--deduplicate"]
    if include_untracked:
        command += ["--cached", "--others", "--exclude-standard"]
    try:
        result = subprocess.run(command, capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return [name for name in result.stdout.decode("utf-8", "surrogateescape").split("\0") if name]


def walk_files() -> list[str]:
    """Fallback for a checkout without git: walk the tree, skipping generated dirs."""
    names = []
    for directory, children, files in os.walk(ROOT):
        children[:] = sorted(child for child in children if child not in EXCLUDED_DIRS)
        for name in sorted(files):
            names.append((Path(directory) / name).relative_to(ROOT).as_posix())
    return names


def scan(relative: str, text: str, active: tuple[Rule, ...]) -> list[Finding]:
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        for rule in active:
            for match in rule.pattern.finditer(line):
                if rule.allow is not None and rule.allow.match(match.group(0)):
                    continue
                findings.append(Finding(relative, number, rule.name, rule.message, match.group(0)))
    return findings


def collect(names: list[str]) -> tuple[list[Finding], int]:
    active_rules = rules()
    findings: list[Finding] = []
    scanned = 0
    for name in names:
        path = ROOT / name
        try:
            if not path.is_file() or path.is_symlink() or path.resolve() == SELF:
                continue
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_BYTES:
            print(f"note: skipped oversized file {name} ({size} bytes)", file=sys.stderr)
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            print(f"note: cannot read {name}: {error}", file=sys.stderr)
            continue
        scanned += 1
        findings.extend(scan(name, text, tuple(rule for rule in active_rules if rule.applies_to(name))))
    return findings, scanned


def report(findings: list[Finding], scanned: int, origin: str) -> int:
    if findings:
        for finding in findings[:MAX_REPORTED]:
            print(f"{finding.path}:{finding.line}: [{finding.rule}] {finding.message}: "
                  f"{finding.text}")
        if len(findings) > MAX_REPORTED:
            print(f"... {len(findings) - MAX_REPORTED} further finding(s) not shown")
        counts: dict[str, int] = {}
        for finding in findings:
            counts[finding.rule] = counts.get(finding.rule, 0) + 1
        summary = ", ".join(f"{rule}={count}" for rule, count in sorted(counts.items()))
        print(f"\nHygiene check failed: {len(findings)} finding(s) in {scanned} scanned "
              f"file(s) ({origin}): {summary}", file=sys.stderr)
        print("Replace real identities with documentation values (for example a MAC from the "
              "02:00:00/8 local range) or remove the material.", file=sys.stderr)
        return 1
    print(f"Hygiene check passed: {scanned} file(s) scanned ({origin}).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Repository hygiene gate.")
    parser.add_argument("--all", action="store_true",
                        help="also scan untracked files (use before the first commit)")
    arguments = parser.parse_args(argv)

    names = git_files(arguments.all)
    origin = "git index" if not arguments.all else "git index and untracked files"
    if names is None:
        names, origin = walk_files(), "directory walk"
    elif not names:
        # Before the first commit nothing is tracked yet; scan the working tree.
        names, origin = git_files(True) or [], "git working tree (nothing committed yet)"
    if not names:
        print("error: no files to scan; run this from the repository root", file=sys.stderr)
        return 1

    findings, scanned = collect(names)
    if not scanned:
        print("error: no readable files to scan", file=sys.stderr)
        return 1
    return report(findings, scanned, origin)


if __name__ == "__main__":
    sys.exit(main())
