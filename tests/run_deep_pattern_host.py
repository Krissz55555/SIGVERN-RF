#!/usr/bin/env python3
"""Compile/run actual collector, discovery service, engine and JSON serializer."""
from pathlib import Path
import json, os, subprocess
root=Path(__file__).resolve().parents[1]
build=root/'tests/.build_deep_pattern';build.mkdir(exist_ok=True)
mode=os.environ.get('DEEP_PATTERN_SANITIZER','address,undefined')
flags=[] if mode=='none' else ['-fsanitize='+mode,'-fno-omit-frame-pointer']
if os.name == 'posix':
    flags += ['-fno-pie', '-no-pie']  # stable ASan shadow mapping in Docker/WSL
# Arduino ESP32 declares short global macros such as INPUT and DISABLED.
# Compile the real header with those macros visible before ordinary host tests.
subprocess.run(['g++', '-std=c++11', '-Wall', '-Wextra', '-Werror', '-fsyntax-only',
                '-DINPUT=0x01', '-DDISABLED=0x00', '-DOUTPUT=0x03',
                '-I', str(root/'include'), '-x', 'c++', '-'],
               input='#include "deep_pattern.h"\nint main() { return 0; }\n',
               text=True, check=True)
print('PASS: Arduino ESP32 INPUT/DISABLED/OUTPUT macro collision regression')
binary=build/'deep_pattern_test'
sources=['src/deep_analyzer.cpp','src/deep_pattern.cpp','src/deep_discovery.cpp','src/deep_discovery_json.cpp','src/deep_discovery_web.cpp','tests/deep_pattern_test.cpp']
subprocess.run(['g++','-std=c++11','-O1','-g','-Wall','-Wextra','-Werror','-pthread',*flags,'-I',str(root/'tests/host/deep_api'),'-I',str(root/'include'),*[str(root/p) for p in sources],'-o',str(binary)],check=True)
subprocess.run([str(binary)],cwd=root,check=True,timeout=180)
r=json.loads((build/'report.json').read_text())
assert r['schema_version']==1 and r['state']=='ready'
assert r['score_meaning']=='structural_similarity_not_protocol_confidence'
assert r['report']['processed_samples']==16 and len(r['report']['comparisons'])==120
assert len(r['report']['candidate_groups'][0]['members'])==16
assert 'pulses' not in r['report']['samples'][0]
print('PASS: parseable compact JSON schema, all 16 full-length samples, no RAW arrays')

api=json.loads((build/'api-report.json').read_text())
assert api['state']=='ready' and api['report']['processed_samples']==1
assert api['report']['insufficient_samples'] is True
print('PASS: production HTTP handlers, methods/status codes, asynchronous start, report, stale and memory errors')
