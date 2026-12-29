#include "learned_shadow_runtime.h"
#if SIGVERN_LEARNED_SHADOW_ENABLE && defined(SIGVERN_LEARNED_PRIVATE_PROFILES)
#include "learned_shadow_private_profiles.h"
learned_shadow::Library learnedShadowLibrary(){return learned_shadow_private::library;}
#else
learned_shadow::Library learnedShadowLibrary(){return {nullptr,nullptr,nullptr,nullptr,0,0,0,0};}
#endif
