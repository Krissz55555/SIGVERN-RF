#!/usr/bin/env python3
"""Production 3A controller + collector + JSON + HTTP, with host platform seams."""
from pathlib import Path
import json
import os
import subprocess
root = Path(__file__).resolve().parents[1]
build = root / 'tests/.build_press'
build.mkdir(exist_ok=True)
mode = os.environ.get('PRESS_SANITIZER', 'address,undefined')
flags = [] if mode == 'none' else ['-fsanitize=' + mode, '-fno-omit-frame-pointer']
if os.name == 'posix':
    flags += ['-fno-pie', '-no-pie']  # stable ASan shadow mapping in Docker/WSL
sources = ['src/deep_analyzer.cpp', 'src/press_capture.cpp', 'src/deep_evidence.cpp',
           'src/press_capture_json.cpp', 'src/press_capture_web.cpp', 'tests/press_capture_test.cpp']
subprocess.run(['g++', '-std=c++11', '-Wall', '-Wextra', '-Werror', '-O1', '-g', '-pthread',
                *flags, '-Iinclude', '-Itests/host/press_api', *sources, '-o', str(build/'test')], cwd=root, check=True)
subprocess.run(['g++', '-std=c++11', '-DINPUT=1', '-DDISABLED=0', '-DOUTPUT=3', '-Iinclude',
                '-fsyntax-only', '-x', 'c++', '-'], input='#include "press_capture.h"\n', text=True, cwd=root, check=True)
subprocess.run([str(build/'test')], cwd=root, check=True, timeout=60)
for language in ['hu', 'en']:
    report = json.loads((build/f'press-{language}.json').read_text())
    assert report['approved_presses'] == 5 and report['state'] == 'captured_five'
    assert report['can_save'] is False and report['learnability'] == 'not_evaluated'
    assert report['language'] == language and len(report['presses']) == 5
    assert all(p['approved'] and p['packet_count'] == 15 for p in report['presses'])
    assert all('pulses' not in packet for p in report['presses'] for packet in p['packets'])
print('PASS production JSON: five separately approved presses, 75 packet descriptors, HU/EN, no implicit save')
