"""Synthetic 3B-2 waveform corpus, deliberately unrelated to physical RF-218."""
from pathlib import Path
import copy,hashlib,json,os,random,struct,subprocess,sys
from run_deep_recognition_host import root_for,wave
from run_deep_evidence_decoder_host import cbor,container,content
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/fixtures/deep_recognition_fields'
BUILD=ROOT/'tests/.build_recognition_fields'

def frame(seed=10,pairs=32,header=0):
    rng=random.Random(seed)
    start=[-320,960,-960,320,-320,960,-320,960] if header==0 else [-960,320,-320,960,-960,320,-960,320]
    return start+sum(([-320,960] if rng.randrange(2) else [-960,320] for _ in range(pairs)),[])+[-960,320,-320,960,-960,320,-960,320]

def fixture(label):
    root=copy.deepcopy(root_for('consistent'))
    for i,p in enumerate(root[5]):
        seed=10 if label in ('identical','bursts','aba','aba_abb','missing_packet','partial','known','ambiguous','maximum','max_packet') else 10+i
        waves=[frame(seed)]
        if label=='high_variation':waves=[frame(10+i*500,pairs=64)]
        if label=='different_frame' and i==4:waves=[frame(seed,pairs=40)]
        if label=='two_transmitters':waves=[frame(50+i),frame(100+i)]
        if label=='corrupt_timing':
            waves[0][12]=-(400+i*35);waves[0][13]=900+i*29
        if label in ('aba','aba_abb','missing_packet'):
            a=frame(10);b=frame(20,pairs=40)
            waves=[a,b,a]
            if label=='aba_abb' and i==4:waves=[a,b,b]
            if label=='missing_packet' and i==4:waves=[a,b]
        if label=='bursts':waves=[frame(10)]*(i+1)+[frame(20,pairs=40)]*(1+i%3)+[frame(10)]*(1+i%2)
        if label=='weak_noise':waves=[wave(700+i*20+j,80) for j in range(5)]+[frame(10+i)]
        if label=='four_only' and i==4:waves=[wave(800+i,80)]
        if label=='competing':waves=[frame(10+i),frame(80+i,header=1)]
        if label=='maximum':waves=[frame(10,pairs=248) for _ in range(16)]
        if label=='max_packet':waves=[frame(10,pairs=1016) for _ in range(4)]
        if label=='section_cap':
            v=frame(10,pairs=60)
            for pos in range(0,60,2):
                if i%2:v[8+pos*2:10+pos*2]=[-v[8+pos*2+1],-v[8+pos*2]]
            waves=[v]
        packets=[];offset=0
        for j,raw in enumerate(waves):
            q=copy.deepcopy(p[17][0]);q[0]=offset;q[1]=100+j;q[3]=sum(map(abs,raw));q[6]=len(raw);q[15]=raw
            q[5]=struct.pack('<f',-115 if label=='weak_noise' and j==5 else -25)
            if label=='competing':q[5]=struct.pack('<f',-115 if j==0 else -25)
            if label=='partial' and i==4:q[10]=False
            if label=='known':q[8]=1
            if label=='ambiguous':q[8]=2
            packets.append(q);offset+=len(raw)
        p[9]=p[11]=len(packets);p[10]=offset;p[17]=packets
    root[3]=sum(p[9] for p in root[5]);root[4]=sum(p[10] for p in root[5]);root[2]=content(root)
    return root

def main():
    FIX.mkdir(exist_ok=True);BUILD.mkdir(exist_ok=True)
    mode=os.environ.get('PRESS_SANITIZER','address,undefined')
    flags=[] if mode=='none' else ['-fsanitize='+mode,'-fno-omit-frame-pointer']
    if os.name=='posix':flags+=['-fno-pie','-no-pie']
    common=['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g',*flags,'-Iinclude','src/deep_recognition_fields.cpp','src/deep_recognition.cpp','src/deep_evidence_codec.cpp','src/deep_evidence_decoder.cpp']
    subprocess.run(common+['tests/deep_recognition_fields_test.cpp','-o',str(BUILD/'test')],cwd=ROOT,check=True)
    subprocess.run(common+['tools/evidence_recognizer/main_fields.cpp','-o',str(BUILD/'fields')],cwd=ROOT,check=True)
    cases={
      'identical':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'variable':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'high_variation':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'different_frame':('INSUFFICIENT','INSUFFICIENT'),
      'two_transmitters':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'corrupt_timing':('INSUFFICIENT','INSUFFICIENT'),
      'aba':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'aba_abb':('CONSISTENT_STRUCTURE','CONFLICTING'),
      'missing_packet':('CONSISTENT_STRUCTURE','CONFLICTING'),
      'weak_noise':('CONSISTENT_STRUCTURE','INSUFFICIENT'),
      'four_only':('INSUFFICIENT','INSUFFICIENT'),
      'competing':('CONFLICTING','CONSISTENT_STRUCTURE'),
      'bursts':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'partial':('INSUFFICIENT','INSUFFICIENT'),
      'known':('INSUFFICIENT','INSUFFICIENT'),
      'ambiguous':('INSUFFICIENT','INSUFFICIENT'),
      'maximum':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'max_packet':('CONSISTENT_STRUCTURE','CONSISTENT_STRUCTURE'),
      'section_cap':('INSUFFICIENT','INSUFFICIENT')}
    entries=[]
    for label,expected in cases.items():
        root=fixture(label);data=container(cbor(root));path=FIX/(label+'.sgr');path.write_bytes(data)
        output=BUILD/(label+'.json')
        subprocess.run([str(BUILD/'test'),str(path),str(output)],check=True,timeout=240)
        r=json.loads(output.read_text())
        assert (r['structural_match'],r['ordered_sequence'])==expected,(label,r['structural_match'],r['ordered_sequence'])
        assert r['status']==('BUDGET_EXHAUSTED' if label=='section_cap' else 'COMPLETE'),label
        assert not r['tx_authorized'] and r['rolling_code']==r['transmitter_identity']==r['physical_replay']=='NOT_PROVEN'
        assert r['work']['total']==r['work']['legacy']+sum(r['work']['new_categories']) and r['work']['total']<=64000000
        assert len(r['packets'])==root[3]
        if label in ('variable','high_variation','two_transmitters'):
            assert r['code_behavior']=='VARIABLE_POSITIONS_OBSERVED' and r['replay']=='BLOCKED'
            assert r['families'][0]['variable_positions']>20
            assert r['families'][0]['field_boundary_hypotheses']
            sections=r['families'][0]['sections']
            assert sections[0]['begin']==0 and sections[0]['kind']=='STABLE'
            assert all(x['end']==y['begin'] for x,y in zip(sections,sections[1:]))
            assert all(x['support_mask']==31 for x in sections)
        if label=='identical':assert r['families'][0]['variable_positions']==0 and r['replay']=='OFFLINE_CANDIDATE'
        if label=='weak_noise':
            assert all(r['packets'][i*6+5]['family']==0 and r['packets'][i*6+5]['rssi_rank']==6 for i in range(5))
            assert all(s['foreign_packets']==5 for s in r['sequences']) and not r['complete_evidence']
            assert all(r['packets'][i*6]['alignment_sections'][0]['kind']=='UNALIGNED' for i in range(5))
        if label in ('aba','aba_abb'):assert [x['family'] for x in r['sequences'][0]['runs']]==[0,1,0]
        if label=='aba_abb':assert [x['family'] for x in r['sequences'][4]['runs']]==[0,1] and r['sequences'][4]['runs'][-1]['count']==2
        if label=='competing':
            assert r['competing_hypotheses'] and r['replay']=='BLOCKED'
            assert [f['relative_rssi_rank'] for f in r['families']]==[2,1]
        golden=FIX/(label+'.golden.json')
        if '--update-golden' in sys.argv:golden.write_bytes(output.read_bytes())
        assert golden.read_bytes()==output.read_bytes(),label
        cli=BUILD/(label+'.cli.json');cli.unlink(missing_ok=True)
        result=subprocess.run([str(BUILD/'fields'),str(path),str(cli),'--synthetic-corpus'],capture_output=True)
        assert result.returncode==(5 if label=='section_cap' else 0)
        assert cli.read_bytes()==output.read_bytes()
        assert subprocess.run([str(BUILD/'fields'),str(path),str(cli)],capture_output=True).returncode==4
        entries.append(dict(id=label,origin='synthetic/labelled_corpus; not RF-218 measurements',expected_structure=expected[0],expected_sequence=expected[1],file=path.name,sha256=hashlib.sha256(data).hexdigest(),golden=golden.name,golden_sha256=hashlib.sha256(output.read_bytes()).hexdigest(),work=r['work']['total']))
        print('PASS',label,*expected,flush=True)
    manifest=dict(schema_version=2,algorithm='3B-2.0',physical_rf218_validation='NOT RUN',cases=entries)
    if '--update-golden' in sys.argv:(FIX/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    assert json.loads((FIX/'manifest.json').read_text())==manifest
    print('PASS',len(entries),'3B-2 golden cases; sanitizer:',mode)
if __name__=='__main__':main()
