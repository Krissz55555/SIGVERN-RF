from pathlib import Path
import subprocess,json,os
root=Path(__file__).resolve().parents[1];out=root/'host-logs';out.mkdir(exist_ok=True)
flags=['-fsanitize=address,undefined','-fno-omit-frame-pointer','-fno-pie','-no-pie']
exe=out/'deep-structure'
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g',*flags,'-Iinclude','src/deep_structure.cpp','tests/deep_structure_driver.cpp','-o',str(exe)],cwd=root,check=True)
def run(name,chunk=512):
    r=subprocess.run([str(exe),str(root/'reference'/f'{name}.txt'),str(chunk)],capture_output=True,text=True,check=True,timeout=90)
    return json.loads(r.stdout)
physical=run('physical');assert physical==run('physical',1), 'Slice-dependent result'
assert physical['state']=='complete' and physical['packets']==16 and physical['pulses']==6060
assert not physical['strict'], 'Invalid first two presses cannot support strict evidence'
original=run('original');ref=json.loads((root/'reference/original-reference.json').read_text())
assert original['state']=='complete' and original['verdict']==ref['verdict']
assert len(original['clusters'])==len(ref['clusters'])
for c,r in zip(original['clusters'],ref['clusters']):
    assert c['sign']==r['sign'] and c['support']==r['support'] and abs(c['center']-r['seed_center_us'])<.01
assert [m['length'] for m in original['motifs']]==[m['length'] for m in ref['motifs']]
for m,r in zip(original['motifs'],ref['motifs']):
    assert m['labels']==r['labels'] and m['qualified']==r['qualified'] and m['comparisons']==r['comparison_count'] and m['deviations']==len(r['timing_deviations'])
    assert [{'sample':o['press'],'begin':o['begin'],'end':o['end']} for o in m['occurrences']]==r['occurrences']
def fixture(name,presses,valid=True):
    lines=[str(sum(len(p) for p in presses))]
    for p,packets in enumerate(presses):
        for i,raw in enumerate(packets):
            lines += [f'{p} {i} {len(raw)} {sum(abs(x) for x in raw)} {int(valid)} {int(valid)} 0 {0 if valid else 3}', ' '.join(map(str,raw))]
    lines += [' '.join(['1' if valid else '0']*5)]
    (root/'reference'/f'{name}.txt').write_text('\n'.join(lines)+'\n')
    return run(name)
# Source completeness and resource failures must not publish a positive result.
short=fixture('short',[[[320,-960]*5] for _ in range(5)])
assert short['state']=='complete' and not short['strict'] and not short['motifs']
zero=fixture('zero',[[[320,0]*32] for _ in range(5)])
assert zero['state']=='incomplete' and zero['error']=='INVALID_PULSE' and not zero['motifs']
missing=fixture('missing',[[[320,-960]*32] for _ in range(4)]+[[]])
assert missing['state']=='incomplete' and missing['error']=='FIVE_PRESSES_REQUIRED'
limits=fixture('limits',[[[320,-960]*256 for _ in range(16)] for _ in range(5)])
assert limits['state']=='incomplete' and limits['error']=='WORK_LIMIT' and not limits['motifs'] and not limits['strict']
cluster=fixture('clusters',[[[(-1 if k%2 else 1)*(200+k*400) for k in range(80)]] for _ in range(5)])
assert cluster['state']=='incomplete' and cluster['error']=='CLUSTER_LIMIT'
assert physical['verdict']=='COMMON_PARTIAL_MOTIF_OBSERVED' and all(m['length']==53 for m in physical['motifs'])
shifted=run('shifted');shiftref=json.loads((root/'reference/shifted-reference.json').read_text())
assert shifted['state']=='complete' and shifted['verdict']==shiftref['verdict']
assert [m['labels'] for m in shifted['motifs']]==[m['labels'] for m in shiftref['motifs']]
for m,r in zip(shifted['motifs'],shiftref['motifs']):
    assert [{'sample':o['press'],'begin':o['begin'],'end':o['end']} for o in m['occurrences']]==r['occurrences']
lines=(root/'reference/original.txt').read_text().splitlines()
for n in range(1,11,2):
    fields=lines[n].split();fields[4:8]=['1','1','0','0'];lines[n]=' '.join(fields)
lines[-1]='1 1 1 1 1';(root/'reference/strict.txt').write_text('\n'.join(lines)+'\n')
assert run('strict')['strict'], 'Strict positive gate must remain reachable with qualified input'
for n in range(1,11,2):
    fields=lines[n].split();fields[6]='2';lines[n]=' '.join(fields)
(root/'reference/ambiguous.txt').write_text('\n'.join(lines)+'\n')
assert not run('ambiguous')['strict'], 'AMBIGUOUS must never become strict evidence'
(out/'STRUCTURE_NEGATIVE_RESULTS.json').write_text(json.dumps({'short':short,'zero':zero,'missing':missing,'work_limit':limits,'cluster_limit':cluster},indent=2)+'\n')
(out/'STRUCTURE_RESULTS.json').write_text(json.dumps({'physical':physical,'original':original,'unchanged_reference_parity':'PASS','slice_determinism':'PASS'},indent=2)+'\n')
print('PASS: original 3B2.1 exact motif/occurrence/timing parity; real 16-packet session; deterministic slices; strict gate')
