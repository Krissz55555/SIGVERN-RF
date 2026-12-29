#include "learned_shadow_runtime.h"
#include <cassert>
#include <cstdio>
int main(){
  assert(!learned_shadow_runtime::begin());learned_shadow_runtime::loop(false);
  assert(learned_shadow_runtime::start(0,0)==quick_shadow::Result::DISABLED);
  learned_shadow_runtime::Summary s;
  assert(learned_shadow_runtime::summary(s)==quick_shadow::Result::DISABLED);
  assert(s.state==learned_shadow_runtime::State::DISABLED&&s.press[0].decision==learned_shadow::Decision::INSUFFICIENT_EVIDENCE);
  const auto l=learnedShadowLibrary();assert(!l.profileCount&&!l.templates);
  std::puts("PASS default-disabled link: no platform, capture source, profile or action dependencies");
}
