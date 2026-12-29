from pathlib import Path
import os,subprocess
r=Path(__file__).resolve().parents[1]
b=r/'tests/.build_incremental_snapshot';b.mkdir(exist_ok=True)
fixture=(r/'tests/deep_evidence_codec_snapshot_test.cpp').read_text().split('int main() {')[0]
(b/'incremental_snapshot_fixture.h').write_text(fixture)
san=os.environ.get('PRESS_SANITIZER','address,undefined')
flags=[] if san=='none' else ['-fsanitize='+san,'-fno-omit-frame-pointer']
if os.name=='posix':flags+=['-fno-pie','-no-pie']
sources=['src/deep_analyzer.cpp','src/press_capture.cpp','src/deep_evidence.cpp',
 'src/press_capture_json.cpp','src/press_capture_web.cpp','src/deep_evidence_codec.cpp',
 'src/deep_evidence_codec_snapshot.cpp','src/deep_evidence_decoder.cpp',
 'tests/deep_evidence_incremental_snapshot_test.cpp']
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread',
 *flags,'-Iinclude','-Itests','-I'+str(b),'-Itests/host/press_api',*sources,'-o',str(b/'snapshot')],cwd=r,check=True)
subprocess.run([str(b/'snapshot')],cwd=r,check=True,timeout=120)
