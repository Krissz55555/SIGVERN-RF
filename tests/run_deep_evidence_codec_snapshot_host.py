#!/usr/bin/env python3
"""Production B0.1 -> encoder; independently reconstruct original B0.1 digest."""
from pathlib import Path
import hashlib
import os
import struct
import subprocess
from run_deep_evidence_codec_host import check_file

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'tests/.build_codec_snapshot'


def check_snapshot(path, maximum=False):
    root = check_file(path)
    assert root[0] == 1 and len(root) == 6
    assert root[1][0] == 0x0123456789abcdef and root[1][1] > 0 and root[1][2] > 0
    presses = root[5]
    assert len(presses) == 5
    sha = hashlib.sha256(b'SIGVERN-B0.1-evidence-v1\0')
    # Original B0.1 hashes every Press descriptor first, then all packet data.
    for p in presses:
        assert len(p) == 18 and p[16] is True and p[9] == len(p[17])
        sha.update(struct.pack('<9I3H4IB', *p[:17]))
    packet_count = pulse_count = 0
    base_frequency = struct.unpack('<f', struct.pack('<f', 433.92))[0]
    for i, p in enumerate(presses):
        assert p[9] == (16 if maximum else i+1)
        offset = 0
        for j, q in enumerate(p[17]):
            assert len(q) == 16 and q[14] == 0 and q[0] == offset
            assert len(q[4]) == len(q[5]) == 4 and len(q[11]) == 40 and len(q[12]) == 24
            assert q[4] == struct.pack('<f', base_frequency+i)
            assert q[5] == struct.pack('<f', -45.0-i)
            assert q[7] == i % 2 + 1 and q[8] == (2 if j % 2 else 0)
            complete = not maximum and j != 0
            assert q[9] is complete and q[10] is complete
            assert q[11].split(b'\0')[0] == (b'accepted' if complete else b'codec_partial')
            assert q[12].split(b'\0')[0] == (b'edge_gap' if complete else b'stale_partial')
            count = 512 if maximum else 16+i*3+j
            raw = [(-1 if k % 2 else 1) * (320 if (k+j) % 3 else 960) for k in range(count)]
            if not maximum and j == 0:
                raw[0] = 0
            if not maximum and i == 4 and j == 4:
                raw[0:2] = [-32768, 32767]
            assert q[6] == len(q[15]) == count and q[15] == raw
            # Bit-preserving original Packet metadata order, without padding.
            sha.update(struct.pack('<H3I', *q[:4]))
            sha.update(q[4] + q[5])
            sha.update(struct.pack('<H4B', *q[6:11]))
            sha.update(q[11] + q[12] + struct.pack('<I', q[13]))
            sha.update(struct.pack('<' + 'h'*count, *q[15]))
            offset += count
            packet_count += 1
            pulse_count += count
        assert offset == p[10]
    assert root[3] == packet_count and root[4] == pulse_count
    assert sha.digest() == root[2], 'Serialized data differs from original B0.1 contentHash'
    if maximum:
        assert (packet_count, pulse_count) == (80, 40960)
    else:
        assert packet_count == 15


def main():
    BUILD.mkdir(exist_ok=True)
    sanitizer = os.environ.get('PRESS_SANITIZER', 'address,undefined')
    flags = [] if sanitizer == 'none' else ['-fsanitize=' + sanitizer, '-fno-omit-frame-pointer']
    if os.name == 'posix':
        flags += ['-fno-pie', '-no-pie']
    sources = ['src/deep_analyzer.cpp', 'src/press_capture.cpp', 'src/deep_evidence.cpp',
               'src/press_capture_json.cpp', 'src/press_capture_web.cpp',
               'src/deep_evidence_codec.cpp', 'src/deep_evidence_codec_snapshot.cpp',
               'tests/deep_evidence_codec_snapshot_test.cpp']
    subprocess.run(['g++', '-std=c++11', '-Wall', '-Wextra', '-Werror', '-O1', '-g', '-pthread',
                    *flags, '-Iinclude', '-Itests/host/press_api', *sources,
                    '-o', str(BUILD/'snapshot')], cwd=ROOT, check=True)
    subprocess.run([str(BUILD/'snapshot')], cwd=BUILD, check=True, timeout=60)
    check_snapshot(BUILD/'snapshot.sgr')
    check_snapshot(BUILD/'snapshot-max.sgr', maximum=True)
    for name in ['snapshot.sgr', 'snapshot-max.sgr']:
        assert (BUILD/name).read_bytes() == (ROOT/'tests/fixtures/evidence_v1'/name).read_bytes(), name
    print('PASS independent Python container/CBOR checks and original B0.1 contentHash reconstructed from every serialized field')


if __name__ == '__main__':
    main()
