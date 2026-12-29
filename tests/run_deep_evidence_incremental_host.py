from pathlib import Path
import os, subprocess
r=Path(__file__).resolve().parents[1]
b=r/'tests/.build_incremental'; b.mkdir(exist_ok=True)
san=os.environ.get('PRESS_SANITIZER','address,undefined')
flags=[] if san=='none' else ['-fsanitize='+san,'-fno-omit-frame-pointer']
if os.name=='posix': flags+=['-fno-pie','-no-pie']
subprocess.run(['g++','-std=c++11','-O1','-g','-Wall','-Wextra','-Werror',*flags,
 '-Iinclude','-Itests/host/press_api','src/deep_evidence_codec.cpp',
 'src/deep_evidence_decoder.cpp','tests/deep_evidence_incremental_test.cpp',
 '-o',str(b/'incremental')],cwd=r,check=True)
subprocess.run([str(b/'incremental')],cwd=r,check=True,timeout=120)
