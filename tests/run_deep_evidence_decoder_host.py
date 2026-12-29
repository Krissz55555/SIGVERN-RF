#!/usr/bin/env python3
"""Independent Python-generated positive/negative corpus for production decoder."""
from pathlib import Path
import copy, hashlib, os, random, struct, subprocess
from run_deep_evidence_codec_host import check_file
ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/'tests/.build_decoder'
def head(m,n):
    if n<24:return bytes([(m<<5)|n])
    width=1 if n<=255 else 2 if n<=65535 else 4 if n<=0xffffffff else 8
    return bytes([(m<<5)|{1:24,2:25,4:26,8:27}[width]])+n.to_bytes(width,'big')
def cbor(x):
    if isinstance(x,bool):return b'\xf5' if x else b'\xf4'
    if isinstance(x,int):return head(0,x) if x>=0 else head(1,-1-x)
    if isinstance(x,bytes):return head(2,len(x))+x
    return head(4,len(x))+b''.join(map(cbor,x))
def container(body):
    h=b'SGREVID\0'+struct.pack('<HHIIIQ',1,0,64,len(body),0,0)
    return h+hashlib.sha256(h+body).digest()+body
def content(root):
    h=hashlib.sha256(b'SIGVERN-B0.1-evidence-v1\0')
    for p in root[5]:h.update(struct.pack('<9I3H4IB',*p[:17]))
    for p in root[5]:
        for q in p[17]:
            h.update(struct.pack('<H3I',*q[:4])+q[4]+q[5]+struct.pack('<H4B',*q[6:11]))
            h.update(q[11]+q[12]+struct.pack('<I',q[13]))
            h.update(struct.pack('<'+'h'*len(q[15]),*q[15]))
    return h.digest()
def main():
    BUILD.mkdir(exist_ok=True)
    cases=[]; groups={}
    def case(label,data,error):
        name=BUILD/(str(len(cases))+'.sgr');name.write_bytes(data)
        cases.append(f'{error} {name}\n');groups[label]=groups.get(label,0)+1
    fixtures=ROOT/'tests/fixtures/evidence_v1'
    for path in sorted(fixtures.glob('*.sgr')):
        data=path.read_bytes(); root=check_file(path)
        assert container(cbor(root))==data
        good=content(root)==root[2]
        case('original golden valid' if good else 'original synthetic contentHash rejection',data,0 if good else 6)
        if not good:
            root[2]=content(root)
            case('synthetic with independently repaired contentHash',container(cbor(root)),0)
    root=check_file(fixtures/'snapshot.sgr');body=cbor(root);data=container(body)
    # Every truncation point of the real snapshot, exact framing, all header bytes.
    for i in range(len(data)):case('all snapshot truncations',data[:i],2)
    maximum=(fixtures/'snapshot-max.sgr').read_bytes()
    for i in [0,1,63,64,65,len(maximum)//2,len(maximum)-1]:case('maximum truncations',maximum[:i],2)
    for i in range(64):
        b=bytearray(data);b[i]^=1
        case('all header byte tampering',b,3 if i>=32 else 2)
    case('trailing container byte',data+b'\0',2)
    case('file size ceiling',bytes(196609),2)
    case('valid header empty payload',container(b''),4)
    for i in range(1,len(body)):case('all rehashed payload truncations',container(body[:i]),4)
    for n in [24,25,26,27]:
        width=1<<(n-24)
        case('nonminimal scalar widths',container(body[:1]+bytes([n])+bytes(width-1)+b'\x01'+body[2:]),4)
    case('nonminimal array length',container(b'\x98\x06'+body[1:]),4)
    for b in [b'\x98\x06'+body[1:],b'\x86\x18\x01'+body[2:],b'\x9f'+body[1:],
              b'\xa6'+body[1:],b'\xc0'+body,b'\x86\x01\x83\x1b'+b'\0'*8+body[14:],
              b'\x86\x01\x83\x1c',b'\x86\x01\x83\x1f',body+b'\0',body[:-1],
              b'\x9b'+b'\xff'*8,b'\x86\x01\x83\x1b'+b'\xff'*7]:
        case('rehashed malformed noncanonical CBOR',container(b),4)
    def changed(path,value,error=5,label='semantic/type/count corruption'):
        x=copy.deepcopy(root);p=x
        for i in path[:-1]:p=p[i]
        p[path[-1]]=value
        case(label,container(cbor(x)),error)
    changed([0],2,4)
    changed([1,1],2**32,4)
    changed([2],bytes(31),4)
    changed([2],bytes(32),6,'B0.1 hash mismatch')
    for idx in [3,4]:
        for n in [0,1,81 if idx==3 else 40961,2**32]:changed([idx],n,4 if n==2**32 else 5)
    for presses in [root[5][:4],root[5]+root[5][:1]]:changed([5],presses,4)
    for idx in range(16):
        changed([5,0,idx],2**(16 if idx in (9,10,11) else 32),4)
    for idx,values in {9:[0,17,2],10:[0,8193,1],11:[0,17],4:[256],16:[False,1]}.items():
        for v in values:changed([5,0,idx],v,4 if idx==16 and v==1 else 5)
    changed([5,0,17],[],4)
    qpath=[5,0,17,0]
    for idx in [0,1,2,3,6,7,8,13]:
        bits=16 if idx in (0,6) else 8 if idx in (7,8) else 32
        changed(qpath+[idx],2**bits,4)
    for idx,vals in {0:[1,8192],6:[0,2049,1],14:[1],4:[bytes(3)],5:[bytes(5)],
                     9:[0],10:[1],11:[bytes(39)],12:[bytes(25)],15:[[],[32768],[-32769]]}.items():
        for v in vals:
            err=5 if idx==0 or (idx==6 and v!=1) else 4
            changed(qpath+[idx],v,err)
    # Pulse range tests use correct declared array length.
    for n in [-32769,32768,2**64-1,-2**64]:
        pulses=root[5][0][17][0][15].copy();pulses[0]=n
        changed(qpath+[15],pulses,4)
    for bits in [0,0x80000000,0x7f800000,0xff800000,0x7f800001,0xff800001,0x7fc12345,1,0xffffffff]:
        x=copy.deepcopy(root)
        x[5][0][17][0][4]=struct.pack('<I',bits)
        x[5][0][17][0][5]=struct.pack('<I',bits)
        x[5][0][17][0][13]=0xffffffff
        x[2]=content(x)
        case('all float bit classes and opaque quality flags',container(cbor(x)),0)
    for n in [0,1,2,3,255]:
        x=copy.deepcopy(root);x[5][0][17][0][8]=n;x[2]=content(x)
        case('opaque decision byte preserved',container(cbor(x)),0)
    # Rehashed malformed payload edits cannot be hidden behind container SHA.
    rng=random.Random(0xB02B01)
    for _ in range(256):
        b=bytearray(body);pos=rng.randrange(len(b));b[pos]^=1<<rng.randrange(8)
        # Any byte change alters structure or internal content; key bytes are not
        # part of contentHash, so avoid their 3 encoded integers here.
        if pos<26:continue
        case('deterministic payload bit mutations',container(b),-1)
    # -1 means rejection of any kind, checked by the executable.
    (BUILD/'cases.txt').write_text(''.join(cases))
    sanitizer=os.environ.get('PRESS_SANITIZER','address,undefined')
    flags=[] if sanitizer=='none' else ['-fsanitize='+sanitizer,'-fno-omit-frame-pointer']
    if os.name=='posix':flags+=['-fno-pie','-no-pie']
    subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread',*flags,
      '-Iinclude','-Itests/host/press_api','src/deep_evidence_codec.cpp','src/deep_evidence_decoder.cpp',
      'tests/deep_evidence_decoder_test.cpp','-o',str(BUILD/'decoder')],cwd=ROOT,check=True)
    subprocess.run([str(BUILD/'decoder'),str(BUILD/'cases.txt')],cwd=ROOT,check=True,timeout=180)
    for label,n in groups.items():print('PASS',label,n)
    print('PASS independent Python contentHash reconstruction and deterministic corpus; sanitizer:',sanitizer)
if __name__=='__main__':main()

