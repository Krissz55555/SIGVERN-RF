#!/usr/bin/env python3
from pathlib import Path
import os
import re
import subprocess
root = Path(__file__).resolve().parents[1]
build = root / 'tests/.build_press'
build.mkdir(exist_ok=True)
mode = os.environ.get('PRESS_SANITIZER', 'address,undefined')
flags = [] if mode == 'none' else ['-fsanitize=' + mode, '-fno-omit-frame-pointer']
if os.name == 'posix':
    flags += ['-fno-pie', '-no-pie']  # stable ASan shadow mapping in Docker/WSL
sources = ['src/deep_analyzer.cpp', 'src/press_capture.cpp', 'src/deep_evidence.cpp',
           'src/press_capture_json.cpp', 'src/press_capture_web.cpp', 'tests/deep_evidence_test.cpp']
subprocess.run(['g++', '-std=c++11', '-Wall', '-Wextra', '-Werror', '-O1', '-g', '-pthread',
                *flags, '-Iinclude', '-Itests/host/press_api', *sources, '-o', str(build/'evidence')], cwd=root, check=True)
normal = subprocess.run([str(build/'evidence')], cwd=root, check=True, timeout=60,
                        capture_output=True, text=True)
paused = subprocess.run([str(build/'evidence')], cwd=root, check=True, timeout=60,
                        capture_output=True, text=True, env={**os.environ, 'EVIDENCE_PAUSE': '1'})
def deterministic_output(output):
    # The concurrent collector fixture has a scheduling-dependent allocation
    # high-water mark. Keep all other output (including the digest) exact.
    return re.sub(r'(?m)^(PASS PressCapture: [^\n]*; peak=)\d+( bytes)$',
                  r'\1<measured>\2', output)

assert deterministic_output(normal.stdout) == deterministic_output(paused.stdout), \
    'Scheduling changed the deterministic result'
print(normal.stdout, end='')
print('PASS deterministic output and SHA-256 with interleaved owner reads')
