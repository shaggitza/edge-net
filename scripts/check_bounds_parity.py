#!/usr/bin/env python3
"""Fail when the firmware bounds and the HA mesh model disagree.

The firmware headers (C++) and the Home Assistant model (Python) both bound the
same mesh structures. A silent drift between them corrupts bundles or truncates
rules, so every bound that both sides define must have exactly the same numeric
value. A bound that only one side defines is reported for review but does not
fail, and a bound that both sides define with contradictory values inside the
firmware itself is an error too.

Both sides are parsed statically: `components/edge_net_core/net_types.h` plus
the other headers of that component, and `custom_components/edge_net/net_model.py`
with `const.py`. The packet version and the component version string are checked
separately; the component version must also match `manifest.json`.

A bound that appears twice on one side with contradictory values is an error
rather than a silent win for whichever file was parsed first.

    python3 scripts/check_bounds_parity.py [--quiet]

Exit code 0 means parity, 1 means a mismatch or a missing source file.
"""

from __future__ import annotations

import argparse
import ast
import json
import operator
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CPP_SOURCES = (
    "components/edge_net_core/net_types.h",
    "esphome/components/edge_net_core/net_types.h",
)
PY_SOURCES = (
    "custom_components/edge_net/net_model.py",
    "custom_components/edge_rules/net_model.py",
)
CONST_SOURCES = (
    "custom_components/edge_net/const.py",
    "custom_components/edge_rules/const.py",
)
VERSION_SOURCES = (
    "components/edge_net_core/net_node.h",
    "esphome/components/edge_net_core/net_node.h",
    *CPP_SOURCES,
)

# Every bound that must exist on both sides. These are the values a bundle, a
# rule or a node table is sized by; a mismatch here is a wire incompatibility.
REQUIRED = (
    "MAX_NODE_ID",
    "MAX_NODES",
    "MAX_TOPICS",
    "MAX_VALUE",
    "MAX_BINDINGS",
    "MAX_MESH_RULES",
    "MAX_RULE_BYTES",
    "MAX_RULE_MEMORY",
    "MAX_CANDIDATES",
    "MAX_KEY",
    "MAX_PACKET",
    "MAX_BUNDLE",
    "MAX_EPOCH",
)

# Compared by the dedicated version check, not as a numeric bound.
VERSION_NAMES = frozenset({"VERSION", "PROTOCOL_VERSION", "PACKET_VERSION"})

# The release identity of the component, not a bound: a plain string on each
# side that must agree with the HACS manifest version.
COMPONENT_VERSION_NAME = "COMPONENT_VERSION"

CPP_DEFINITION = re.compile(
    r"\bconstexpr\s+[A-Za-z_][\w:<>]*\s+([A-Z][A-Z0-9_]*)\s*=\s*([^;]+);"
)
PY_DEFINITION = re.compile(r"\A([A-Z][A-Z0-9_]*)\s*=\s*(.+)\Z")
CPP_VERSION = re.compile(r"\bconstexpr\s+uint8_t\s+([A-Z][A-Z0-9_]*)\s*=\s*(\d+)\s*;")
CPP_COMPONENT_VERSION = re.compile(
    r'\b' + COMPONENT_VERSION_NAME + r'\s*=\s*"([^"]*)"'
)

BINARY_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Div: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
    ast.BitAnd: operator.and_,
}
UNARY_OPERATORS = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}


class Unevaluable(ValueError):
    """The constant is a string, a call or another non-numeric expression."""


def evaluate(expression: str, known: dict[str, int]) -> int:
    """Evaluate a constant expression without executing arbitrary code."""
    tree = ast.parse(expression, mode="eval")
    return _evaluate_node(tree.body, known)


def _evaluate_node(node: ast.AST, known: dict[str, int]) -> int:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, int):
            raise Unevaluable("not an integer")
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in known:
            raise Unevaluable(f"unknown name {node.id}")
        return known[node.id]
    if isinstance(node, ast.UnaryOp) and type(node.op) in UNARY_OPERATORS:
        return UNARY_OPERATORS[type(node.op)](_evaluate_node(node.operand, known))
    if isinstance(node, ast.BinOp) and type(node.op) in BINARY_OPERATORS:
        left = _evaluate_node(node.left, known)
        right = _evaluate_node(node.right, known)
        if isinstance(node.op, ast.Pow) and abs(right) > 64:
            raise Unevaluable("exponent out of range")
        return BINARY_OPERATORS[type(node.op)](left, right)
    raise Unevaluable(f"unsupported expression {type(node).__name__}")


def locate(candidates: tuple[str, ...], description: str) -> Path:
    for candidate in candidates:
        path = ROOT / candidate
        if path.is_file():
            return path
    looked_for = ", ".join(candidates)
    print(f"error: {description} not found; looked for: {looked_for}", file=sys.stderr)
    raise SystemExit(1)


def strip_cpp(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def normalise_cpp(expression: str) -> str:
    # Drop integer suffixes (4096u, 4UL) and casts such as uint8_t(16).
    expression = re.sub(r"\b(0[xX][0-9A-Fa-f]+|\d+)(?:[uUlL]+)\b", r"\1", expression)
    return re.sub(
        r"\b(?:std::)?(?:size_t|uint8_t|uint16_t|uint32_t|uint64_t|int|unsigned)\s*\(", "(",
        expression,
    )


def firmware_bounds(primary: Path) -> tuple[dict[str, int], list[str]]:
    """Every numeric constexpr of the bounds component, resolved across headers.

    Constants may refer to each other in any file order, so resolution repeats
    until nothing new resolves. A constant defined twice with different values
    is a firmware bug and reported.
    """
    sources = [primary, *sorted(path for path in primary.parent.glob("*.h") if path != primary)]
    definitions: dict[str, list[tuple[str, str]]] = {}
    for path in sources:
        for name, expression in CPP_DEFINITION.findall(strip_cpp(path.read_text())):
            if not name.startswith("MAX_"):
                continue
            definitions.setdefault(name, []).append((path.name, normalise_cpp(expression)))

    bounds: dict[str, int] = {}
    problems: list[str] = []
    waiting = dict(definitions)
    resolved_any = True
    while resolved_any and waiting:
        resolved_any = False
        for name in list(waiting):
            values = []
            for _origin, expression in waiting[name]:
                try:
                    values.append(evaluate(expression, bounds))
                except (Unevaluable, SyntaxError):
                    values = []
                    break
            if not values:
                continue
            if len(set(values)) > 1:
                origins = ", ".join(origin for origin, _ in waiting[name])
                problems.append(f"{name} is defined with conflicting values in {origins}")
            bounds[name] = values[0]
            del waiting[name]
            resolved_any = True
    return bounds, problems


def python_bounds(model: Path, constants: Path | None) -> tuple[dict[str, int], list[str]]:
    """Numeric MAX_* constants of the model, plus any that moved into const.py.

    Both files are collected first and resolved like the firmware headers, so a
    later definition may refer to an earlier one. A constant defined twice with
    contradictory values (net_model.py and const.py disagreeing) is an error
    instead of the first file winning silently.
    """
    definitions: dict[str, list[tuple[str, str]]] = {}
    for path in (model, constants):
        if path is None:
            continue
        label = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name
        for raw in path.read_text().splitlines():
            match = PY_DEFINITION.match(raw.split("#", 1)[0].strip())
            if match is None:
                continue
            name, expression = match.groups()
            if name.startswith("MAX_"):
                definitions.setdefault(name, []).append((label, expression))

    bounds: dict[str, int] = {}
    problems: list[str] = []
    waiting = dict(definitions)
    resolved_any = True
    while resolved_any and waiting:
        resolved_any = False
        for name in list(waiting):
            values = []
            for _origin, expression in waiting[name]:
                try:
                    values.append(evaluate(expression, bounds))
                except (Unevaluable, SyntaxError):
                    values = []
                    break
            if not values:
                continue
            if len(set(values)) > 1:
                origins = ", ".join(origin for origin, _ in waiting[name])
                problems.append(f"{name} is defined with conflicting values in {origins}")
            bounds[name] = values[0]
            del waiting[name]
            resolved_any = True
    return bounds, problems


def cpp_version(paths: tuple[str, ...]) -> tuple[str, int] | None:
    for candidate in paths:
        path = ROOT / candidate
        if not path.is_file():
            continue
        for name, value in CPP_VERSION.findall(strip_cpp(path.read_text())):
            if name in VERSION_NAMES:
                return f"{candidate}::{name}", int(value)
    return None


def py_version(path: Path) -> tuple[str, int] | None:
    for raw in path.read_text().splitlines():
        match = PY_DEFINITION.match(raw.split("#", 1)[0].strip())
        if match is None:
            continue
        name, expression = match.groups()
        if name not in VERSION_NAMES:
            continue
        try:
            return f"{path.relative_to(ROOT).as_posix()}::{name}", evaluate(expression, {})
        except (Unevaluable, SyntaxError):
            continue
    return None


def cpp_component_version(paths: tuple[str, ...]) -> tuple[str, str] | None:
    """The component version string advertised by the firmware header."""
    for candidate in paths:
        path = ROOT / candidate
        if not path.is_file():
            continue
        match = CPP_COMPONENT_VERSION.search(strip_cpp(path.read_text()))
        if match is not None:
            return f"{candidate}::{COMPONENT_VERSION_NAME}", match.group(1)
    return None


def python_component_version(path: Path) -> tuple[str, str] | None:
    """The component version string in const.py, read without importing it."""
    try:
        tree = ast.parse(path.read_text())
    except (OSError, SyntaxError):
        return None
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        targets = {target.id for target in node.targets if isinstance(target, ast.Name)}
        if COMPONENT_VERSION_NAME not in targets:
            continue
        value = node.value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return f"{path.relative_to(ROOT).as_posix()}::{COMPONENT_VERSION_NAME}", value.value
    return None


def manifest_component_version(path: Path) -> tuple[str, str] | None:
    """The `version` field of the HACS manifest."""
    try:
        manifest = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    version = manifest.get("version") if isinstance(manifest, dict) else None
    if not isinstance(version, str):
        return None
    return f"{path.relative_to(ROOT).as_posix()}::version", version


def component_versions(
    cpp_paths: tuple[str, ...], constants: Path | None
) -> tuple[list[tuple[str, str]], list[str]]:
    """Firmware, integration and manifest release strings, all of which must match."""
    entries: list[tuple[str, str]] = []
    problems: list[str] = []

    cpp = cpp_component_version(cpp_paths)
    if cpp is None:
        problems.append(f"{COMPONENT_VERSION_NAME} is not defined as a string in "
                        f"{', '.join(cpp_paths)}")
    else:
        entries.append(cpp)

    python = python_component_version(constants) if constants is not None else None
    if python is None:
        problems.append(f"{COMPONENT_VERSION_NAME} is not defined as a string in "
                        f"custom_components/edge_net/const.py")
    else:
        entries.append(python)

    manifest_path = (constants.parent if constants is not None else ROOT) / "manifest.json"
    manifest = manifest_component_version(manifest_path)
    if manifest is None:
        problems.append(f"version is not defined in {manifest_path.relative_to(ROOT).as_posix()}")
    else:
        entries.append(manifest)

    if len({value for _source, value in entries}) > 1:
        detail = ", ".join(f"{source} {value}" for source, value in entries)
        problems.append(f"component version: {detail}")
    return entries, problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare firmware and HA mesh bounds.")
    parser.add_argument("--quiet", action="store_true", help="print only mismatches and the result")
    arguments = parser.parse_args(argv)

    cpp_path = locate(CPP_SOURCES, "firmware bounds header (net_types.h)")
    py_path = locate(PY_SOURCES, "HA mesh model (net_model.py)")
    const_path = next((ROOT / candidate for candidate in CONST_SOURCES if (ROOT / candidate).is_file()), None)
    cpp, errors = firmware_bounds(cpp_path)
    python, python_errors = python_bounds(py_path, const_path)
    errors.extend(python_errors)

    for name in REQUIRED:
        missing = [label for label, table in (("C++", cpp), ("Python", python)) if name not in table]
        if missing:
            errors.append(f"{name} is not defined in {', '.join(missing)}")
            continue
        if cpp[name] != python[name]:
            errors.append(f"{name}: C++ {cpp[name]} != Python {python[name]}")

    shared = sorted((set(cpp) & set(python)) - set(REQUIRED))
    for name in shared:
        if cpp[name] != python[name]:
            errors.append(f"{name}: C++ {cpp[name]} != Python {python[name]}")

    cpp_pair = cpp_version(VERSION_SOURCES)
    python_pair = py_version(const_path) if const_path is not None else None
    if cpp_pair and python_pair and cpp_pair[1] != python_pair[1]:
        errors.append(f"protocol version: {cpp_pair[0]} {cpp_pair[1]} != {python_pair[0]} {python_pair[1]}")

    component, version_errors = component_versions(CPP_SOURCES, const_path)
    errors.extend(version_errors)

    verified = [(name, cpp[name]) for name in REQUIRED if name in cpp and name in python]
    verified += [(name, cpp[name]) for name in shared]
    if not arguments.quiet:
        for name, value in verified:
            print(f"  {name:<20} C++ {value:<10} Python {value}")
        if cpp_pair and python_pair:
            print(f"  {'protocol version':<20} C++ {cpp_pair[1]:<10} Python {python_pair[1]}")
        elif cpp_pair:
            print(f"  protocol version: {cpp_pair[0]} = {cpp_pair[1]} "
                  f"(no Python const.py counterpart to compare)")
        for source, value in component:
            print(f"  {'component version':<20} {value:<16} {source}")
        only_cpp = sorted(set(cpp) - set(python))
        only_python = sorted(set(python) - set(cpp))
        if only_cpp:
            print(f"  firmware-only bounds: {', '.join(only_cpp)}")
        if only_python:
            print(f"  Python-only bounds:   {', '.join(only_python)}")

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(f"Bounds parity failed: {len(errors)} problem(s) between "
              f"{cpp_path.relative_to(ROOT).as_posix()} and {py_path.relative_to(ROOT).as_posix()}.",
              file=sys.stderr)
        return 1

    print(f"Bounds parity holds: {len(verified)} shared bound(s) "
          f"between {cpp_path.relative_to(ROOT).as_posix()} and {py_path.relative_to(ROOT).as_posix()}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
