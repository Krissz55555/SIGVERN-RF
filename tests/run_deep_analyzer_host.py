#!/usr/bin/env python3
"""Run the production collector with host mutex/clock/PSRAM substitutes."""
from pathlib import Path
import subprocess
import os
root = Path(__file__).resolve().parents[1]
build = root / 'tests/.build_deep_analyzer'
build.mkdir(exist_ok=True)
binary = build / 'deep_analyzer_test'
flags = ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
if os.environ.get('DEEP_ANALYZER_TSAN') == '1':
    flags = ['-fsanitize=thread']
subprocess.run(['g++', '-std=c++17', '-g', '-Wall', '-Wextra', '-Werror', '-pthread',
                *flags, '-I', str(root/'include'), str(root/'src/deep_analyzer.cpp'),
                str(root/'tests/deep_analyzer_test.cpp'), '-o', str(binary)], check=True)
subprocess.run([str(binary)], check=True, timeout=30)
print('PASS: disabled, allocation failure, classification/validity, full RAW copy, metadata,')
print('bounds, stop/clear/restart, expiry/wrap, contention, concurrent read/control/producer')
# Ensure the observer remains a one-way tap before existing monitor/action routing.
radio = (root/'src/radio.cpp').read_text()
start = radio.index('void RadioManager::finalizeFrame(')
body = radio[start:]
assert body.index('protocolEngineObserve(rawCapture)') < body.index('deepAnalyzerObserve(')
assert body.index('validateFrame(lastRaw, count, totalDuration, rejectReason)') < body.index('deepAnalyzerObserve(')
assert body.index('deepAnalyzerObserve(') < body.index('shortRawMatchCandidateEligible(')
assert 'finalizeReason == "edge_gap" || finalizeReason == "timeout_gap"' in body
collector = (root/'src/deep_analyzer.cpp').read_text()
for forbidden in ['mqtt', 'rfEventPublish', 'configSave', 'LittleFS', 'sendRaw', 'rxSlots']:
    assert forbidden not in collector
print('PASS: passive tap integration and no action/storage dependencies')
