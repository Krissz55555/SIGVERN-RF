from pathlib import Path
import os,subprocess
r=Path(__file__).resolve().parents[1];b=r/'tests/.build_export_probe';b.mkdir(exist_ok=True)
s=os.environ.get('PRESS_SANITIZER','address,undefined')
b=r/('tests/.build_export_probe_'+s.replace(',','_'));b.mkdir(exist_ok=True)
flags=[] if s=='none' else ['-fsanitize='+s,'-fno-omit-frame-pointer']
sources=['src/deep_analyzer.cpp','src/press_capture.cpp','src/deep_evidence.cpp','src/press_capture_json.cpp','src/press_capture_web.cpp','src/deep_evidence_codec.cpp','src/deep_evidence_codec_snapshot.cpp','src/deep_evidence_decoder.cpp','tests/export_engine_feasibility_test.cpp']
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread','-fno-pie','-no-pie',*flags,'-Iinclude','-Itests/host/press_api',*sources,'-o',str(b/'probe')],cwd=r,check=True)
subprocess.run([str(b/'probe')],cwd=r,check=True,timeout=120)
print('PASS probe assertions; sanitizer:',s,'(host observations are not ESP32 WCET or RF latency measurements)')
