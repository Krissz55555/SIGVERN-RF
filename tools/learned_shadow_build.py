"""Optional external private profile include; never copy it to public source."""
Import('env')
import os
from pathlib import Path
include = os.environ.get('SIGVERN_LEARNED_PROFILE_INCLUDE')
if include:
    directory = Path(include).resolve()
    if not (directory / 'learned_shadow_private_profiles.h').is_file():
        raise RuntimeError('External learned profile header is missing')
    # Do not add an arbitrary external directory to the compiler's header search:
    # an unrelated executable named "limits" can shadow the standard <limits>.
    private = Path(env.subst('$BUILD_DIR')) / 'private-learned'
    private.mkdir(parents=True, exist_ok=True)
    (private / 'learned_shadow_private_profiles.h').write_bytes(
        (directory / 'learned_shadow_private_profiles.h').read_bytes())
    env.Append(CPPPATH=[str(private.resolve())], CPPDEFINES=['SIGVERN_LEARNED_PRIVATE_PROFILES'])
