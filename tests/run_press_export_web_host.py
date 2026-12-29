from pathlib import Path
import os,subprocess
root=Path(__file__).resolve().parents[1];build=root/'tests/.build_press';build.mkdir(exist_ok=True)
flags=[] if os.environ.get('PRESS_SANITIZER')=='none' else ['-fsanitize=address,undefined','-fno-omit-frame-pointer']
if os.name=='posix':flags+=['-fno-pie','-no-pie']
sources=['src/deep_analyzer.cpp','src/press_capture.cpp','src/deep_evidence.cpp','src/press_capture_json.cpp',
         'src/press_capture_web.cpp','src/press_export_web.cpp','tests/press_export_web_test.cpp']
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread',*flags,
 '-DSIGVERN_EXPORT_HTTP_ENABLE=1','-Iinclude','-Itests/host/press_api','-Itests/host/export_http',*sources,
 '-o',str(build/'web_export')],cwd=root,check=True)
subprocess.run([str(build/'web_export')],cwd=root,check=True,timeout=60)
