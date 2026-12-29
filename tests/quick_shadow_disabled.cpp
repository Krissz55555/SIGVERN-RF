#include "quick_shadow.h"
#include <cassert>
int main(){using namespace quick_shadow;Summary s;assert(!begin());assert(workspaceBytes()==0);assert(start(0,0)==Result::DISABLED);assert(command(Command::ARM,0,0,true)==Result::DISABLED);assert(summary(s)==Result::DISABLED&&s.state==State::DISABLED);loop(false);return 0;}
