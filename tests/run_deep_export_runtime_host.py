from pathlib import Path
import subprocess
r=Path(__file__).resolve().parents[1]
b=r/'tests/.build_runtime';b.mkdir(exist_ok=True)
(b/'incremental_snapshot_fixture.h').write_text((r/'tests/deep_evidence_codec_snapshot_test.cpp').read_text().split('int main() {')[0])
boot=(r/'tests/deep_export_boot_test.cpp').read_text().replace('int main(){','int boot_regression_main(){')
(b/'boot_runtime_fixture.h').write_text(boot[:boot.rfind('}')]+ 'return 0;\n}\n')
sources=['deep_analyzer','press_capture','deep_evidence','press_capture_json','press_capture_web','deep_evidence_codec','deep_evidence_codec_snapshot','deep_evidence_decoder','deep_evidence_export','deep_export_boot_storage','deep_export_runtime']
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread','-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-omit-frame-pointer','-DSIGVERN_EXPORT_RUNTIME_ENABLE=1','-Iinclude','-Itests','-I'+str(b),'-Itests/host/press_api',*['src/'+s+'.cpp' for s in sources],'tests/deep_export_runtime_test.cpp','-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free','-o',str(b/'runtime')],cwd=r,check=True)
subprocess.run([str(b/'runtime')],cwd=r,check=True,timeout=240)
