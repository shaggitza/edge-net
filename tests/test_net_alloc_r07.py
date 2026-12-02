"""R07 bounded rule/program decode and checked allocation (design §4c).

Host-only C++ probe (tests/net_alloc_r07.cpp); no hardware or production device.
The 851a81e baseline materializes every decoded rule and program before
admission.  These tests record the peak operator-new bytes and require a clean,
non-aborting failure when an allocation is refused during decode+install.
"""

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# protocol-safety-design.md §4c "Allocation gate": two MAX_BUNDLE backings, two
# 48-entry descriptor tables, evaluator scratch, frames and holds reserve
# 136,192 bytes together.
R07_ENVELOPE = 136_192
MAX_RULE_BYTES = 4_096
# 48 rules of 32 x 683 + 16 x 682 payload bytes, plus ENU1/ENM1 framing.
WORST_BUNDLE_BYTES = 33_712
# Retained decoded state for one right-sized 4,096-byte rule: one backing plus
# its descriptor/index and bounded metadata.  Staging is covered by the envelope.
SINGLE_RETAINED_BUDGET = 12_288

MEASURE = re.compile(r'^R07 (\w+) (.*)$')
OOM_SUMMARY = re.compile(
    r'^R07 oom cutoffs=(\d+) injected=(\d+) clean=(\d+) preserved=(\d+) '
    r'thrown=(\d+) no_failure=(\d+) bad_result=(\d+)$',
    re.MULTILINE,
)


@pytest.fixture(scope='module')
def r07_binary(tmp_path_factory, component_include_dir):
    binary = tmp_path_factory.mktemp('net-alloc-r07') / 'net_alloc_r07'
    result = subprocess.run(
        ['g++', '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
         '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-pie', '-no-pie',
         '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN', '-I', str(ROOT),
         '-I', str(component_include_dir), str(ROOT / 'tests/net_alloc_r07.cpp'),
         '-o', str(binary), '-lsodium'],
        capture_output=True, text=True, timeout=180, check=False,
    )
    assert result.returncode == 0, result.stderr[-8000:]
    return binary


def run(binary, mode):
    result = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=600,
                            check=False)
    return result.returncode, result.stdout + result.stderr


def measurements(output, mode):
    values = {}
    for line in output.splitlines():
        match = MEASURE.match(line)
        if match and match.group(1) == mode:
            for key, value in re.findall(r'(\w+)=(\d+)', match.group(2)):
                values[key] = int(value)
    return values


def test_r07_worst_case_48_rules_stays_within_envelope(r07_binary):
    code, output = run(r07_binary, 'worst')
    assert code == 0, output
    values = measurements(output, 'worst')
    assert values.get('rules') == 48, output
    assert values.get('bundle_bytes') == WORST_BUNDLE_BYTES, output
    peak = values['peak_bytes']
    retained = values['retained_bytes']
    assert peak <= R07_ENVELOPE, (
        f'R07 worst-case decode+install peak {peak:,} B exceeds the {R07_ENVELOPE:,} B '
        f'envelope (retained {retained:,} B)'
    )


def test_r07_single_max_rule_expansion_is_bounded(r07_binary):
    code, output = run(r07_binary, 'single')
    assert code == 0, output
    values = measurements(output, 'single')
    assert values.get('rule_bytes') == MAX_RULE_BYTES, output
    peak = values['peak_bytes']
    retained = values['retained_bytes']
    assert peak <= R07_ENVELOPE, (
        f'R07 single 4,096-byte rule decode+install peak {peak:,} B exceeds the '
        f'{R07_ENVELOPE:,} B envelope (retained {retained:,} B)'
    )
    assert retained <= SINGLE_RETAINED_BUDGET, (
        f'R07 single 4,096-byte rule retains {retained:,} B after install, exceeding the '
        f'{SINGLE_RETAINED_BUDGET:,} B bounded decoded-expansion budget (peak {peak:,} B)'
    )


def test_r07_allocation_failure_is_clean_and_preserves_active_bundle(r07_binary):
    code, output = run(r07_binary, 'oom')
    assert code == 0, (
        'R07 failure-before-admission probe failed: a refused allocation during decode+install '
        'must return a clean Install error, leave the previously active bundle intact, and never '
        'throw or abort\n' + output
    )
    summary = OOM_SUMMARY.search(output)
    assert summary, output
    cutoffs, injected, clean, preserved, thrown, no_failure, bad_result = map(int, summary.groups())
    assert cutoffs == 16
    assert injected > 0
    assert thrown == 0, output
    assert bad_result == 0, output
    assert clean == injected == preserved, output
    assert injected + no_failure == cutoffs, output
