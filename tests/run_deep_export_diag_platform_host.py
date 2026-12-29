from pathlib import Path
import subprocess
r=Path(__file__).resolve().parents[1]
b=r/'tests/.build_diag_platform';b.mkdir(exist_ok=True)
out=b/'platform'
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g',
    '-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-omit-frame-pointer',
    '-DSIGVERN_EXPORT_DIAG_ENABLE=1','-DARDUINO_USB_MODE=1','-DARDUINO_USB_CDC_ON_BOOT=1',
    '-Itests/host/diag_platform','-Iinclude','src/deep_export_diag.cpp',
    'src/deep_export_diag_platform.cpp','tests/deep_export_diag_platform_test.cpp',
    '-o',str(out)],cwd=r,check=True)
subprocess.run([str(out)],cwd=r,check=True,timeout=30)
