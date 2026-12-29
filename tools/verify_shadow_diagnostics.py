"""Verify saved diagnostic response bodies, one complete JSON envelope per line."""
import argparse
import hashlib
import json
from pathlib import Path


def verify(path):
    packets = {}
    records = 0
    for line in path.read_text(encoding='utf-8').splitlines():
        if not line:
            continue
        assert len(line.encode('utf-8')) < 4096, 'Response exceeds protocol bound'
        envelope = json.loads(line)
        assert line.startswith('{"payload":'), 'Expected canonical envelope'
        payload_bytes = line[len('{"payload":'):line.rindex(',"sha256":')].encode('utf-8')
        assert hashlib.sha256(payload_bytes).hexdigest() == envelope['sha256'], 'SHA256 mismatch'
        payload = envelope['payload']
        assert payload['schema'] == 'SIGVERN-SHADOW-DIAGNOSTIC-1'
        assert payload['producer_quiescence_proven'] is False
        records += 1
        packet = payload.get('packet')
        if packet is None:
            continue
        identity = (payload['boot_id'], payload['session_id'], payload['revision'], packet['press'], packet['index'])
        metadata = {k: v for k, v in packet.items() if k not in ['offset', 'copied', 'raw']}
        diagnostics = (payload['press'], payload['contention_drops'])
        stored = packets.setdefault(identity, dict(metadata=metadata, diagnostics=diagnostics, pulses={}))
        assert stored['metadata'] == metadata and stored['diagnostics'] == diagnostics, 'Changed snapshot'
        assert 0 <= packet['count'] <= 2048 and 0 <= packet['press'] < 2 and 0 <= packet['index'] < 8
        assert packet['copied'] == len(packet['raw']) and packet['copied'] <= 64
        assert 0 <= packet['offset'] <= packet['count']
        assert packet['offset'] + packet['copied'] <= packet['count']
        for position, pulse in enumerate(packet['raw'], packet['offset']):
            assert isinstance(pulse, int) and -32768 <= pulse <= 32767
            previous = stored['pulses'].setdefault(position, pulse)
            assert previous == pulse, 'Conflicting RAW chunk'
    for packet in packets.values():
        assert len(packet['pulses']) == packet['metadata']['count'], 'Incomplete RAW packet'
    return dict(status='PASS', envelopes=records, complete_packets=len(packets))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    print(json.dumps(verify(parser.parse_args().input), indent=2))
