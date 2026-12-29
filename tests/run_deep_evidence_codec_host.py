#!/usr/bin/env python3
"""Focused encoder tests; the strict CBOR reader below is test-only, not B0.2b."""
from pathlib import Path
import hashlib
import os
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'tests/.build_codec'


def decode(payload):
    """Read the encoder's small CBOR subset, rejecting nonminimal encodings."""
    pos = 0

    def read():
        nonlocal pos
        assert pos < len(payload), 'truncated CBOR'
        first = payload[pos]
        pos += 1
        major, argument = first >> 5, first & 31
        if major == 7:
            assert argument in (20, 21), 'only booleans allowed'
            return argument == 21
        assert major in (0, 1, 2, 4), 'unexpected CBOR type'
        if argument >= 24:
            assert argument in (24, 25, 26, 27), 'indefinite/reserved CBOR'
            width = 1 << (argument - 24)
            assert pos + width <= len(payload)
            value = int.from_bytes(payload[pos:pos + width], 'big')
            pos += width
            assert value >= {1: 24, 2: 256, 4: 65536, 8: 4294967296}[width], 'nonminimal CBOR'
        else:
            value = argument
        if major == 0:
            return value
        if major == 1:
            return -1 - value
        if major == 2:
            assert pos + value <= len(payload)
            result = payload[pos:pos + value]
            pos += value
            return result
        return [read() for _ in range(value)]

    result = read()
    assert pos == len(payload), 'trailing CBOR'
    return result


def check_file(path):
    data = Path(path).read_bytes()
    assert 64 <= len(data) <= 192 * 1024
    assert data[:8] == b'SGREVID\0'
    major, minor, header, length, flags = struct.unpack_from('<HHIII', data, 8)
    assert (major, minor, header, length, flags) == (1, 0, 64, len(data) - 64, 0)
    assert data[24:32] == bytes(8)
    assert hashlib.sha256(data[:32] + data[64:]).digest() == data[32:64]
    return decode(data[64:])


def expected(mode):
    packets = 16 if mode == 2 else 4 if mode == 3 else 1
    pulses = [1, 16, 512, 2048][mode]
    rich_raw = [-32768, 32767, -257, -256, -25, -24, -1, 0, 1, 23, 24, 255, 256, 32766, -32767, 42]
    frequency = [0x80000000, 0x7fc12345, 0x7f800000, 0xff800000, 0x3f800000]
    rssi = [0x7fc54321, 0x80000000, 0xffc12345, 0xbf800000, 1]
    presses = []
    for i in range(5):
        if mode:
            p = [24+i, 256+i, 65536+i, 0xffffffff-i, 0x80000000 | i,
                 23+i, 255+i, 65535+i, i, packets, packets*pulses, packets,
                 0x01020304+i, 0xffffff00+i, 1024+i, 123456+i, True]
        else:
            p = [0]*9 + [1, 1, 1] + [0]*4 + [True]
        descriptions = []
        for j in range(packets):
            raw = rich_raw if mode == 1 else [(-32768 if k % 2 == 0 else 32767) for k in range(pulses)] if mode else [0]
            if mode:
                q = [j*pulses, 0xffffffff-j, 1234567+i*16+j, 0xffffffff,
                     struct.pack('<I', frequency[i]), struct.pack('<I', rssi[i]),
                     pulses, i+1, i % 3, i % 2 == 0, i % 2 != 0,
                     bytes((k+i+j) & 255 for k in range(40)),
                     bytes(255-k-i-j for k in range(24)), 0x80000000+i*16+j, 0, raw]
            else:
                q = [0, 0, 0, 0, bytes(4), bytes(4), 1, 0, 0, False, False, bytes(40), bytes(24), 0, 0, raw]
            descriptions.append(q)
        presses.append(p + [descriptions])
    key = [0xffffffffffffffff, 0xffffffff, 0x0102030405060708] if mode else [0, 0, 0]
    content_hash = bytes(i*7 for i in range(32)) if mode else bytes(32)
    return [1, key, content_hash, 5*packets, 5*packets*pulses, presses]


def main():
    BUILD.mkdir(exist_ok=True)
    sanitizer = os.environ.get('PRESS_SANITIZER', 'address,undefined')
    flags = [] if sanitizer == 'none' else ['-fsanitize=' + sanitizer, '-fno-omit-frame-pointer']
    if os.name == 'posix':
        flags += ['-fno-pie', '-no-pie']
    subprocess.run(['g++', '-std=c++11', '-Wall', '-Wextra', '-Werror', '-O1', '-g',
                    *flags, '-Iinclude', '-Itests/host/press_api', 'src/deep_evidence_codec.cpp',
                    'tests/deep_evidence_codec_test.cpp', '-o', str(BUILD / 'codec')], cwd=ROOT, check=True)
    subprocess.run([str(BUILD / 'codec')], cwd=BUILD, check=True, timeout=60)
    names = ['minimal.sgr', 'rich.sgr', 'max-packets.sgr', 'max-packet-pulses.sgr']
    for mode, name in enumerate(names):
        assert check_file(BUILD / name) == expected(mode), name
        assert (BUILD / name).read_bytes() == (ROOT / 'tests/fixtures/evidence_v1' / name).read_bytes(), name
    # Stable byte-level fixture anchor, including the exact 64-byte header.
    digest = hashlib.sha256((BUILD / names[0]).read_bytes()).hexdigest()
    assert digest == '8502038581e986adc3a80293d91dbb27dd41b0a76f9fe40b9aeea27d1897995c'
    print('minimal fixture SHA-256:', digest)
    print('PASS independent Python hashlib, shortest deterministic CBOR, every metadata field and signed RAW')


if __name__ == '__main__':
    main()
