#!/usr/bin/env python3
"""Actual CLI process tests, independent JSON-to-evidence reconstruction."""
from pathlib import Path
import argparse,copy,json,os,struct,subprocess,sys,tempfile
from run_deep_evidence_codec_host import check_file
from run_deep_evidence_decoder_host import cbor,container,content
ROOT=Path(__file__).resolve().parents[1]
PRESS='collectorSession attempt armedAtMs closedAtMs issues skippedInvalid skippedIncomplete skippedKnown busyDrops packetCount pulseCount sourcePackets retainedInvalid retainedIncomplete unsafeDetails storageLostPackets approved'.split()
PACKET='offset finalizedDeltaMs capturedAtMs durationUs frequencyMHzBits rssiDbmBits pulseCount radioId decision baseValid complete rejectionReasonHex finalizeReasonHex qualityFlags rawRepresentation pulses'.split()
def reconstruct(j):
    presses=[]
    for p in j['presses']:
        packets=[]
        for q in p['packets']:
            v=[q[n] for n in PACKET]
            for i in (4,5):v[i]=int(v[i],16).to_bytes(4,'little')
            for i in (11,12):v[i]=bytes.fromhex(v[i])
            packets.append(v)
        presses.append([p[n] for n in PRESS]+[packets])
    return [1,[int(j['key']['bootId']),j['key']['session'],int(j['key']['revision'])],bytes.fromhex(j['contentHash']),j['totalPackets'],j['totalPulses'],presses]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--exe');a=ap.parse_args()
    build=ROOT/'tests/.build_importer';build.mkdir(exist_ok=True)
    if a.exe:exe=Path(a.exe).resolve()
    else:
        exe=build/'sgr-evidence-import';san=os.environ.get('PRESS_SANITIZER','address,undefined')
        flags=[] if san=='none' else ['-fsanitize='+san,'-fno-omit-frame-pointer']
        if os.name=='posix':flags+=['-fno-pie','-no-pie']
        subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g',*flags,'-Iinclude','tools/evidence_importer/main.cpp','src/deep_evidence_codec.cpp','src/deep_evidence_decoder.cpp','-o',str(exe)],cwd=ROOT,check=True)
    checks=0
    def call(args,code=0,**kwargs):
        nonlocal checks
        p=subprocess.run([str(exe),*map(str,args)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,**kwargs)
        assert p.returncode==code,(args,code,p.returncode,p.stderr.decode(errors='replace'))
        if code:assert not p.stdout and ('E'+str(code)).encode() in p.stderr,(args,p.stdout,p.stderr)
        else:assert not p.stderr,p.stderr
        checks+=1;return p.stdout
    fixtures=ROOT/'tests/fixtures/evidence_v1'
    with tempfile.TemporaryDirectory(prefix='sgr-import-') as tmp:
        w=Path(tmp);positive=[]
        for path in sorted(fixtures.glob('*.sgr')):
            data=path.read_bytes();root=check_file(path)
            if content(root)!=root[2]:
                for mode in ['--summary','--dump-json']:call([mode,path],26)
                root[2]=content(root);path=w/(path.stem+'.sgrevidence');data=container(cbor(root));path.write_bytes(data)
            positive.append((path,data,root))
        root=copy.deepcopy(positive[0][2])
        for bits in [0,0x80000000,0x7f800000,0xff800000,0x7f800001,0xff800001,0x7fc12345,1,0xffffffff]:
            x=copy.deepcopy(root);x[1]=[2**64-1,2**32-1,2**64-1];q=x[5][0][17][0]
            q[4]=q[5]=struct.pack('<I',bits);q[11]=bytes(range(40));q[12]=bytes(range(232,256));q[13]=2**32-1;q[8]=255
            x[2]=content(x);data=container(cbor(x));path=w/(hex(bits)+'.sgrevidence');path.write_bytes(data);positive.append((path,data,x))
        for i,(path,data,root) in enumerate(positive):
            raw=call(['--dump-json',path]);assert call(['--dump-json',path])==raw
            j=json.loads(raw);assert reconstruct(j)==root and container(cbor(reconstruct(j)))==data
            assert content(reconstruct(j))==bytes.fromhex(j['contentHash']) and j['containerSha256']==data[32:64].hex()
            summary=call(['--summary',path]);assert call(['--summary',path])==summary
            assert summary.count(b'\nPress ')==5 and b'containerSha256='+data[32:64].hex().encode() in summary and b'contentHash='+root[2].hex().encode() in summary
            for p in root[5]:
                for q in p[17]:
                    assert ('radioId='+str(q[7])).encode() in summary and ('qualityFlags='+str(q[13])).encode() in summary
            target=w/(str(i)+'.json');call(['--dump-json',path,'-o',target]);assert target.read_bytes()==raw
            call(['--dump-json',path,'-o',target],30);assert target.read_bytes()==raw
            call(['--dump-json',path,'-o',path],30);assert path.read_bytes()==data
            assert not list(w.glob('*.partial.*'))
        good=fixtures/'snapshot.sgr';data=good.read_bytes();bad=[]
        for i in [0,1,8,31,63,64,65,100,len(data)-1]:bad.append((data[:i],22))
        for i in range(64):
            b=bytearray(data);b[i]^=1;bad.append((b,23 if i>=32 else 22))
        bad += [(data+b'\0',22),(container(b'\x9f'),24),(container(b'\x98\x06'+data[65:]),24)]
        x=check_file(good);x[5][0][17][0][0]=1;bad.append((container(cbor(x)),25))
        for b,error in bad:
            path=w/'bad.sgrevidence';path.write_bytes(b);out=w/'must-not-exist.json'
            call(['--dump-json',path,'-o',out],error);assert not out.exists() and not list(w.glob('*.partial.*'))
        huge=w/'oversize.sgrevidence'
        with huge.open('wb') as f:f.truncate(2**30 if os.name=='posix' else 196609)
        call(['--dump-json',huge],12)
        exact=w/'limit.sgrevidence';exact.write_bytes(bytes(192*1024));call(['--dump-json',exact],22)
        call(['--dump-json',w/'missing.sgrevidence'],10);call(['--dump-json',w],10 if os.name=='nt' else 11)
        call(['--dump-json',good,'-o',w/'missing'/'out.json'],31)
        target=w/'existing.json';target.write_bytes(b'sentinel');path=w/'bad.sgrevidence';path.write_bytes(b'bad')
        call(['--dump-json',path,'-o',target],22);assert target.read_bytes()==b'sentinel'
        folder=w/'árvíztűrő 中文 space';folder.mkdir();path=folder/'mérés.sgrevidence';path.write_bytes(data);target=folder/'eredmény.json'
        call(['--dump-json',path,'-o',target]);assert container(cbor(reconstruct(json.loads(target.read_bytes()))))==data
        call([],2);call(['--wat',good],2);call(['--summary',good,'--out','x'],2);assert b'Usage:' in call(['--help'])
        # Race four publishers: exactly one can create the final name.
        target=w/'race.json'
        writers=[subprocess.Popen([str(exe),'--dump-json',str(good),'-o',str(target)],stdout=subprocess.PIPE,stderr=subprocess.PIPE) for _ in range(4)]
        codes=[]
        for proc in writers:
            out,err=proc.communicate(timeout=30);codes.append(proc.returncode)
            assert not out and proc.returncode in (0,30,34),(proc.returncode,err)
            checks+=1
        assert codes.count(0)==1 and container(cbor(reconstruct(json.loads(target.read_bytes()))))==data and not list(w.glob('*.partial.*'))
        if os.name=='posix':
            import resource,signal
            fifo=w/'fifo';os.mkfifo(fifo);call(['--summary',fifo],11)
            link=w/'symlink.json';link.symlink_to(target);call(['--dump-json',good,'-o',link],30)
            def limited():
                signal.signal(signal.SIGXFSZ,signal.SIG_IGN);resource.setrlimit(resource.RLIMIT_FSIZE,(128,128))
            target=w/'diskfull.json'
            p=subprocess.run([str(exe),'--dump-json',str(good),'-o',str(target)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=limited,timeout=30)
            assert p.returncode in (32,33) and not p.stdout and not target.exists() and not list(w.glob('*.partial.*'));checks+=1
            with open('/dev/full','wb') as full:
                p=subprocess.run([str(exe),'--dump-json',str(good)],stdout=full,stderr=subprocess.PIPE,timeout=30)
                assert p.returncode==32 and b'STDOUT_WRITE' in p.stderr;checks+=1
            if os.geteuid()==0:
                locked=w/'locked';locked.mkdir();locked.chmod(0o555);w.chmod(0o755)
                call(['--dump-json',good,'-o',locked/'out.json'],31,user=65534)
                path=w/'unreadable.sgrevidence';path.write_bytes(data);path.chmod(0)
                call(['--dump-json',path],10,user=65534);path.chmod(0o600)
            shim=build/'io-faults.so'
            subprocess.run(['gcc','-shared','-fPIC','-Wall','-Wextra','-Werror','tests/importer_io_faults.c','-ldl','-o',str(shim)],cwd=ROOT,check=True)
            # ASan interposes stdio itself and can bypass LD_PRELOAD faults.
            # Use the same production sources with UBSan for these eight cases.
            exe=build/'fault-cli'
            subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-fsanitize=undefined','-fno-pie','-no-pie','-Iinclude','tools/evidence_importer/main.cpp','src/deep_evidence_codec.cpp','src/deep_evidence_decoder.cpp','-o',str(exe)],cwd=ROOT,check=True)
            preload=str(shim)
            for fault,error in [('read',13),('grow',14),('input-close',13),('write',32),('flush',33),('sync',33),('output-close',33),('commit',34)]:
                path=w/'fault-input.sgrevidence';path.write_bytes(data);target=w/'fault-output.json'
                env=dict(os.environ,LD_PRELOAD=preload,SGR_TEST_FAULT=fault,SGR_TEST_INPUT=str(path))
                call(['--dump-json',path,'-o',target],error,env=env)
                print('PASS injected',fault,flush=True)
                assert not target.exists() and not list(w.glob('*.partial.*'))
        print('PASS',checks,'CLI process checks;',len(positive),'full metadata/RAW JSON round trips; platform',sys.platform)
        print('PASS maximum 40960 pulses, original goldens, float bits/reason bytes, both hashes, deterministic stdout/file output')
        print('PASS invalid/truncated/oversize/missing input; no-clobber; Unicode paths; output failures and temporary cleanup')
        if os.name=='posix':print('PASS FIFO, symlink no-clobber, OS short write, /dev/full, permissions; eight UBSan-only injected input/flush/close/commit failures')
if __name__=='__main__':main()
