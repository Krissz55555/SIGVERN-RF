"""Opt-in build secret: never persist in source, logs, ZIP or public flags."""
Import("env")
import os,re
from pathlib import Path
secret=os.environ.get('SIGVERN_EXPORT_HTTP_TOKEN','')
if not re.fullmatch('[0-9a-f]{64}',secret) or len(set(secret))<8:
    raise RuntimeError('Set private SIGVERN_EXPORT_HTTP_TOKEN to random 32-byte lowercase hex before opted-in build')
p=Path(env.subst('$BUILD_DIR'))/'private';p.mkdir(parents=True,exist_ok=True)
(p/'export_http_secret.h').write_text('#define SIGVERN_EXPORT_HTTP_TOKEN "'+secret+'"\n')
env.Append(CPPPATH=[str(p.resolve())])
