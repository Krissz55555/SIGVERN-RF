from pathlib import Path
import subprocess
root=Path(__file__).resolve().parents[1];out=root/'host-logs';out.mkdir(exist_ok=True)
(root/'tests/.build_press').mkdir(exist_ok=True)
sources=['src/deep_analyzer.cpp','src/press_capture.cpp','src/deep_evidence.cpp','src/press_capture_json.cpp','src/press_capture_web.cpp','src/deep_structure.cpp','src/press_analysis.cpp','tests/press_analysis_test.cpp']
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread','-fsanitize=address,undefined','-fno-omit-frame-pointer','-fno-pie','-no-pie','-Iinclude','-Itests/host/press_api',*sources,'-o',str(out/'press-analysis')],cwd=root,check=True)
subprocess.run([str(out/'press-analysis')],cwd=root,check=True,timeout=90)
