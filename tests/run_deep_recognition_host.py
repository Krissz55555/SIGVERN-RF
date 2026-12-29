#!/usr/bin/env python3
"""Labelled synthetic RAW corpus; no historical measurement waveform fabrication."""
from pathlib import Path
import copy, hashlib, json, os, random, struct, subprocess, sys
from run_deep_evidence_decoder_host import cbor, container, content

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/fixtures/deep_recognition'
BUILD=ROOT/'tests/.build_recognition'

def padded(s,n): return s.encode()+bytes(n-len(s))
def wave(seed=17,length=50):
    rng=random.Random(seed)
    return [(1 if k%2 else -1)*(320 if rng.randrange(2) else 960) for k in range(length)]

def root_for(label):
    presses=[]
    for i in range(5):
        waves=[wave() for _ in range(4)]
        # v1 requires a retained packet in every approved press. This case has
        # no usable fifth waveform; a truly empty Source press is tested below
        # the decoder in the C++ adversarial adapter.
        if label=='missing_press' and i==4: waves=[wave()]
        if label=='repeat_bursts': waves=[wave()*(i+1)]*(1+i%3)
        if label=='internal_repeat': waves=[wave()*3]
        if label=='maximum': waves=[wave(17,512) for _ in range(16)]
        if label=='maximum_packet': waves=[wave(17,2048) for _ in range(4)]
        if label=='conflicting': waves=[wave(17 if i<3 else 23)]
        if label=='preamble_only': waves=[wave()[:12]+wave(100+i)[12:]]
        if label=='two_families': waves=[wave(17),wave(23)]
        if label=='candidate_cap': waves=[wave(800+j) for j in range(9)]
        if label=='variable':
            v=wave();v[20+i*2]*=3 if abs(v[20+i*2])==320 else 1
            # change exactly one timing position, keeping polarity
            v[20+i*2]=(1 if v[20+i*2]>0 else -1)*(320 if abs(wave()[20+i*2])==960 else 960)
            waves=[v]
        if label=='weak_in_noise': waves=[wave(100+i*5+j) for j in range(5)]+[wave()]
        if label=='jitter': waves=[[x+(4 if x>0 else -4) for x in wave()] for _ in range(4)]
        if label=='timing_scaled': waves=[[int(x*(1.35 if i==4 else 1)) for x in wave()]]
        if label=='nontransitive': waves=[[int(x*(1+i*.1)) for x in wave()]]
        if label=='polarity_conflict': waves=[[(-x if i==4 else x) for x in wave()]]
        if label=='ambiguous_alignment': waves=[[-320,960]*25]
        if label=='identical_many_one_press': waves=[wave()]*16 if i==0 else [wave(300+i)]
        if label=='tail_damage': waves=[wave()*2+wave()[:13]]
        if label=='late_signal': waves=[wave(200+i*20+j) for j in range(15)]+[wave()]
        if label.startswith('random_negative_'): waves=[wave(9000+int(label.rsplit('_',1)[1])*5+i)]
        packets=[];offset=0
        for j,raw in enumerate(waves):
            decision=1 if label=='known' else 2 if label=='ambiguous' else 0
            complete=label!='partial' and not(label=='missing_press' and i==4);valid=label!='invalid'
            if label=='zero': raw[0]=0
            if label=='int16_min': raw[0]=-32768
            if label=='bad_alternation': raw=[abs(x) for x in raw]
            frequency=float('nan') if label=='nan' else float('inf') if label=='inf' else 868.35 if label=='frequency_conflict' and i==4 else 433.92
            radio=2 if label=='radio_conflict' and i==4 else 1
            rssi=-110 if label=='weak_in_noise' and j==5 else -30
            q=[offset,100+j,1000+i*2000+j,sum(abs(x) for x in raw),struct.pack('<f',frequency),struct.pack('<f',rssi),len(raw),radio,decision,valid,complete,padded('accepted' if valid else 'synthetic_invalid',40),padded('edge_gap' if complete else 'buffer_full',24),0,0,raw]
            if label=='quality': q[13]=1
            if label=='duration_mismatch': q[3]+=100
            packets.append(q);offset+=len(raw)
        p=[i+1,1,1000+i*2000,2000+i*2000,0,0,0,0,0,len(packets),offset,len(packets),0,0,0,0,True,packets]
        if label=='loss' and i==4: p[15]=1
        if label=='duplicate_origin': p[0]=1
        if label=='press_unfit' and i==4: p[4]=512
        if label=='wrap': p[2]=0xffffff00;p[3]=744
        presses.append(p)
    root=[1,[12345678901234567,7,19],bytes(32),sum(p[9] for p in presses),sum(p[10] for p in presses),presses]
    root[2]=content(root)
    return root

def main():
    FIX.mkdir(exist_ok=True);BUILD.mkdir(exist_ok=True)
    mode=os.environ.get('PRESS_SANITIZER','address,undefined')
    flags=[] if mode=='none' else ['-fsanitize='+mode,'-fno-omit-frame-pointer']
    if os.name=='posix':flags+=['-fno-pie','-no-pie']
    common=['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g',*flags,'-Iinclude','src/deep_recognition.cpp','src/deep_evidence_codec.cpp','src/deep_evidence_decoder.cpp']
    subprocess.run(common+['tests/deep_recognition_test.cpp','-o',str(BUILD/'test')],cwd=ROOT,check=True)
    subprocess.run(common+['tools/evidence_recognizer/main.cpp','-o',str(BUILD/'recognize')],cwd=ROOT,check=True)
    positive=['consistent','jitter','wrap','weak_in_noise','repeat_bursts','internal_repeat','variable','maximum','maximum_packet','late_signal']
    insufficient=['missing_press','partial','invalid','known','ambiguous','quality','loss','duplicate_origin','zero','bad_alternation','nan','inf','duration_mismatch','press_unfit','ambiguous_alignment']
    conflicting=['conflicting','preamble_only','two_families','timing_scaled','frequency_conflict','radio_conflict','nontransitive','polarity_conflict','identical_many_one_press']
    # Tail is not silently repeat-reduced; equal complete captures can still
    # support their observed 113-pulse structure (not a repaired message).
    positive+=['int16_min']
    insufficient+=['tail_damage']
    conflicting += ['random_negative_'+str(i) for i in range(12)]
    entries=[]
    for label in positive+insufficient+conflicting+['candidate_cap']:
        verdict='CONSISTENT_STRUCTURE' if label in positive else 'INSUFFICIENT' if label in insufficient else 'CONFLICTING'
        data=container(cbor(root_for(label)));path=FIX/(label+'.sgr');path.write_bytes(data)
        output=BUILD/(label+'.json')
        subprocess.run([str(BUILD/'test'),str(path),str(output)],cwd=ROOT,check=True,timeout=180)
        report=json.loads(output.read_text())
        if label=='candidate_cap':
            verdict='INSUFFICIENT'
            assert report['status']=='BUDGET_EXHAUSTED' and report['work']['truncated_candidate_search']
        else:assert report['status']=='COMPLETE'
        assert report['recognition']==verdict,(label,report['recognition'],verdict)
        assert report['rolling_code']=='NOT_PROVEN' and report['tx_authorized'] is False
        assert report['work']['units']<=64000000
        assert len(report['packets'])==root_for(label)[3]
        if label=='variable':assert report['code_behavior']=='VARIABLE_POSITIONS_OBSERVED'
        if label=='weak_in_noise':assert report['candidates'][0]['member_refs']==[[i,5] for i in range(5)]
        if label=='internal_repeat':assert all(p['repeat_count']==3 and p['period']==50 for p in report['packets'])
        golden=FIX/(label+'.golden.json')
        if '--update-golden' in sys.argv:golden.write_bytes(output.read_bytes())
        assert golden.read_bytes()==output.read_bytes(),label+' golden differs'
        cli=BUILD/(label+'.cli.json');cli.unlink(missing_ok=True)
        result=subprocess.run([str(BUILD/'recognize'),str(path),str(cli),'--synthetic-corpus'])
        assert result.returncode==(5 if label=='candidate_cap' else 0)
        assert cli.read_bytes()==output.read_bytes()
        before=cli.read_bytes()
        assert subprocess.run([str(BUILD/'recognize'),str(path),str(cli)],capture_output=True).returncode==4
        assert cli.read_bytes()==before
        entries.append(dict(id=label,origin='synthetic/labelled_corpus',expected=verdict,file=path.name,sha256=hashlib.sha256(data).hexdigest(),golden=golden.name,golden_sha256=hashlib.sha256(golden.read_bytes()).hexdigest(),work_units=report['work']['units']))
        print('PASS',label,verdict,flush=True)
    bad=BUILD/'corrupt.sgr';bad.write_bytes(b'invalid');out=BUILD/'must-not-exist.json';out.unlink(missing_ok=True)
    assert subprocess.run([str(BUILD/'recognize'),str(bad),str(out)],capture_output=True).returncode!=0
    assert not out.exists()
    manifest=dict(schema_version=1,seed_policy='Python Random fixed integer seeds; full signed synthetic pulses',physical_waveforms='NOT RUN / not present in this corpus',algorithm='3B-1.0',cases=entries)
    text=json.dumps(manifest,indent=2)+'\n'
    if '--update-golden' in sys.argv:(FIX/'manifest.json').write_text(text)
    assert json.loads((FIX/'manifest.json').read_text())==manifest
    print('PASS',len(entries),'golden cases; all quotas byte identical; CLI decode, no-clobber, sanitizer:',mode)
if __name__=='__main__':main()
