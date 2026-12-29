from pathlib import Path
import importlib.util
import subprocess

r=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('patch',r/'tools/export_diag_hwcdc_patch.py')
patch=importlib.util.module_from_spec(spec);spec.loader.exec_module(patch)
b=r/'tests/.build_hwcdc';b.mkdir(exist_ok=True)
source=(r/'tests/host/hwcdc/write_original.inc').read_text()
(b/'write_patched.inc').write_text(patch.patched(source))
(b/'write_original.inc').write_text(source)
try:patch.patched(source.replace('while(connected && to_send)', 'while(connected)'))
except RuntimeError:pass
else:raise AssertionError('patch must fail closed')
for original in (0,1):
    out=b/('trywrite-'+str(original))
    subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g',
        '-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-omit-frame-pointer',
        '-DORIGINAL_DRIVER='+str(original),'-I'+str(b),'tests/host/hwcdc/test.cpp',
        '-o',str(out)],cwd=r,check=True)
    subprocess.run([str(out)],cwd=r,check=True,timeout=30)
