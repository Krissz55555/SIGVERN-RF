from pathlib import Path
import subprocess,os
r=Path(__file__).resolve().parents[1];b=r/'tests/.build_preflight';b.mkdir(exist_ok=True)
sources=['src/deep_export_boot_storage.cpp','src/deep_export_boot_platform.cpp','src/hardware_preflight_commands.cpp','src/hardware_preflight.cpp','tests/hardware_preflight_test.cpp']
for mode,fault in [(0,0),(1,0),(1,1),(1,2),(1,3)]:
 out=b/('preflight-%d-%d'%(mode,fault))
 args=['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-omit-frame-pointer','-Itests/host/preflight','-Iinclude','-DSIGVERN_PREFLIGHT_TEST_MODE='+str(mode),'-DSIGVERN_PREFLIGHT_BOOT_FAULT='+str(fault),*sources,'-o',str(out)]
 subprocess.run(args,cwd=r,check=True)
 for scenario in ['normal','absent','corrupt']:
  subprocess.run([str(out),scenario],cwd=r,check=True,timeout=60)
# Compile guards must reject fault injection in normal builds and unknown fault modes.
for flags in [['-DSIGVERN_PREFLIGHT_BOOT_FAULT=1'],['-DSIGVERN_PREFLIGHT_TEST_MODE=1','-DSIGVERN_PREFLIGHT_BOOT_FAULT=4']]:
 result=subprocess.run(['g++','-std=c++11','-Iinclude',*flags,'-x','c++','-fsyntax-only','-'],input='#include "hardware_preflight.h"\n',text=True,cwd=r,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 assert result.returncode!=0
 assert 'error:' in result.stderr
print('PASS compile guards, exact serial commands, overflow/discard, rate limit and millis wrap',flush=True)
