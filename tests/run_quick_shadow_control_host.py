from pathlib import Path
import subprocess,json,hashlib,sys,os
root=Path(__file__).resolve().parents[1];out=root/'validation';out.mkdir(exist_ok=True)
flags=['-std=c++17','-Wall','-Wextra','-Werror','-O1','-g','-fsanitize=address,undefined','-fno-omit-frame-pointer','-fno-pie','-no-pie','-pthread','-DSIGVERN_QUICK_SHADOW_ENABLE=1','-DSIGVERN_QUICK_SHADOW_CONTROL_ENABLE=1','-Iinclude','-Itests/host/quick_shadow','-Itests/host/export_http']
secret_include=os.environ.get('SIGVERN_TEST_SECRET_INCLUDE')
if not secret_include or not (Path(secret_include)/'export_http_secret.h').is_file():
 raise SystemExit('Requires external test-only header directory SIGVERN_TEST_SECRET_INCLUDE; no token header is published')
flags += ['-I'+str(Path(secret_include).resolve())]
sources=['src/quick_shadow.cpp','src/quick_shadow_match.cpp','src/raw_match.cpp','src/quick_shadow_control.cpp','src/quick_shadow_web.cpp','tests/quick_shadow_control_test.cpp']
validated_paths=sources+['include/quick_shadow.h','include/quick_shadow_control.h','include/quick_shadow_web.h','include/quick_shadow_platform.h','tests/quick_shadow_test.cpp','tests/host/quick_shadow/WebServer.h']
validated={n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in validated_paths}
exe=out/'control-test';responses=out/'CONTROL_RESPONSES.jsonl'
subprocess.run(['g++',*flags,*sources,'-o',str(exe)],cwd=root,check=True)
result=subprocess.run([str(exe),str(responses)],cwd=root,capture_output=True,text=True)
(out/'control-test.log').write_text(result.stdout+result.stderr);print(result.stdout+result.stderr,flush=True)
assert result.returncode==0
count=0;packet_count=0
for line in responses.read_text().splitlines():
 d=json.loads(line);payload=line[len('{"payload":'):line.rindex(',"sha256":')]
 assert hashlib.sha256(payload.encode()).hexdigest()==d['sha256']
 assert d['payload']['producer_quiescence_proven'] is False
 p=d['payload'].get('packet')
 if p:
  packet_count+=1
  assert p['count']==2048 and p['copied']==64
  assert p['raw']==[300,-900]*32
  assert bytes.fromhex(p['finalize_hex']).decode() in ['timeout_gap','buffer_full']
  if p['index']==0:assert p['valid']==0 and p['complete']==0 and p['quality_flags']==3
  assert d['payload']['press'][p['press']]['packets']==2
 count+=1
assert packet_count==128
(out/'CONTROL_HOST_RESULTS.json').write_text(json.dumps(dict(status='PASS',sanitizers='ASan/UBSan',responses_sha256_verified=count,full_raw_chunks_verified=packet_count,hardware='NOT RUN',WCET='NOT PROVEN'),indent=2)+'\n')
print('PASS independent SHA256 and 4 complete 2048-pulse RAW records',flush=True)

assert validated=={n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in validated_paths}
(out/'CONTROL_VALIDATED_SOURCE_SHA256.json').write_text(json.dumps(validated,indent=2)+'\n')
subprocess.run([sys.executable,'tools/verify_shadow_diagnostics.py',str(responses)],cwd=root,check=True)
# A one-byte payload alteration must fail integrity verification.
changed=out/'tampered.jsonl';line=responses.read_text().splitlines()[0];changed.write_text(line.replace('"state":','"State":',1)+'\n')
p=subprocess.run([sys.executable,'tools/verify_shadow_diagnostics.py',str(changed)],cwd=root,capture_output=True,text=True)
assert p.returncode!=0
changed.unlink()
