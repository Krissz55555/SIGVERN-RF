"""Compile prepared synthetic fixtures; does not open private profiles or captures."""
from pathlib import Path
import subprocess
root = Path(__file__).resolve().parents[1]
out = root / 'tests/.build_learned_shadow'
if not (out / 'headers/fixtures.h').is_file():
    raise SystemExit('First run: node tests/learned_shadow_parity.cjs prepare')
flags = ['-std=c++11','-Wall','-Wextra','-Werror','-O1','-g',
         '-fsanitize=address,undefined','-fno-omit-frame-pointer','-fno-pie','-no-pie',
         '-pthread','-Iinclude','-Itests/.build_learned_shadow/headers']
def run(name, sources, defines=(), args=(), capture=False):
    binary = out / name
    subprocess.run(['g++',*flags,*defines,*sources,'-o',str(binary)],cwd=root,check=True)
    result = subprocess.run([str(binary),*map(str,args)],cwd=root,check=True,text=True,capture_output=True)
    (out / (name+'.log')).write_text(result.stdout+result.stderr)
    if capture:
        (out/'results.txt').write_text(result.stdout)
    else:
        print(result.stdout,flush=True)
run('parity',['src/learned_shadow_engine.cpp','tests/learned_shadow_driver.cpp'],args=[out/'cases.txt'],capture=True)
run('engine-limits-test',['src/learned_shadow_engine.cpp','tests/learned_shadow_limits_test.cpp'])
run('runtime',['src/learned_shadow_engine.cpp','src/learned_shadow_runtime.cpp','src/quick_shadow.cpp',
               'src/quick_shadow_match.cpp','src/raw_match.cpp','src/quick_shadow_control.cpp',
               'tests/learned_shadow_runtime_test.cpp'],
    defines=['-DSIGVERN_QUICK_SHADOW_ENABLE=1','-DSIGVERN_QUICK_SHADOW_CONTROL_ENABLE=1','-DSIGVERN_LEARNED_SHADOW_ENABLE=1'])
subprocess.run([str(out/'runtime'),'empty'],cwd=root,check=True)
run('disabled',['src/learned_shadow_runtime.cpp','src/learned_shadow_profiles.cpp','tests/learned_shadow_disabled_test.cpp'])
print('PASS C++ ASan/UBSan synthetic suites; now run node tests/learned_shadow_parity.cjs verify')
