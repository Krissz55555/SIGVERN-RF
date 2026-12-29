"""Synthetic-only engine test; no capture files or device access."""
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
out = root / 'tests' / '.build_quick_shadow_synthetic'
out.mkdir(exist_ok=True)
binary = out / 'quick-shadow-test'
subprocess.run([
    'g++', '-std=c++17', '-Wall', '-Wextra', '-Werror', '-O1', '-g',
    '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-pie', '-no-pie',
    '-pthread', '-DSIGVERN_QUICK_SHADOW_ENABLE=1', '-Iinclude',
    'src/quick_shadow.cpp', 'src/quick_shadow_match.cpp', 'src/raw_match.cpp',
    'tests/quick_shadow_test.cpp', '-o', str(binary),
], cwd=root, check=True)
subprocess.run([str(binary)], cwd=root, check=True)
