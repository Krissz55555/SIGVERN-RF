"""Build only, never upload. Keep private headers/artifacts under ignored .pio."""
from pathlib import Path
import os, secrets, subprocess, sys

root = Path(__file__).resolve().parents[1]
out = root / '.pio' / 'learned-shadow-validation'
out.mkdir(parents=True, exist_ok=True)
environ = os.environ.copy()
environ['PLATFORMIO_SETTING_ENABLE_TELEMETRY'] = 'no'
environ['PLATFORMIO_SETTING_CHECK_PLATFORMIO_INTERVAL'] = '0'
environ['PLATFORMIO_SETTING_CHECK_PLATFORMS_INTERVAL'] = '0'
environ['PLATFORMIO_SETTING_CHECK_LIBRARIES_INTERVAL'] = '0'
# Ephemeral build-only access value. It is not a device credential and is not logged.
access = secrets.token_hex(32)
environ['SIGVERN_EXPORT_HTTP_TOKEN'] = access
for name in ['esp32s3', 'esp32s3-learned-shadow']:
    raw_log = out / (name + '.raw.log')
    public_log = out / (name + '.log')
    if public_log.exists():
        attempt = 1
        while (out / (name + '.attempt' + str(attempt) + '.log')).exists():
            attempt += 1
        public_log.rename(out / (name + '.attempt' + str(attempt) + '.log'))
    if raw_log.exists():
        attempt = 1
        while (out / (name + '.raw.attempt' + str(attempt) + '.log')).exists():
            attempt += 1
        raw_log.rename(out / (name + '.raw.attempt' + str(attempt) + '.log'))
    with raw_log.open('wb') as stream:
        result = subprocess.run([sys.executable, '-m', 'platformio', 'run', '-j', '2', '-e', name],
                                cwd=root, env=environ, stdout=stream, stderr=subprocess.STDOUT,
                                timeout=900)
    text = raw_log.read_bytes().decode('utf-8', errors='replace').replace(access, '[REDACTED]')
    public_log.write_text(text, encoding='utf-8')
    print(name, 'PASS' if result.returncode == 0 else 'FAIL', flush=True)
    print('\n'.join(text.splitlines()[-12:]), flush=True)
    if result.returncode:
        raise SystemExit(result.returncode)
