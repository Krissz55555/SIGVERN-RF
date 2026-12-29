#include "hardware_preflight.h"
#include <cstring>
namespace hardware_preflight {
Request CommandGate::feed(char c,uint32_t nowMs) {
  if (c=='\r') return Request::NONE;
  if (c!='\n') {
    if (static_cast<unsigned char>(c)<32 || static_cast<unsigned char>(c)>126) discard_=true;
    if (size_t(used_)+1>=sizeof(line_)) discard_=true;
    if (!discard_) line_[used_++]=c;
    return Request::NONE;
  }
  line_[used_]=0;
  Request r=Request::NONE;
  if (!discard_) {
    if (!std::strcmp(line_,"PREFLIGHT M")) r=Request::MEMORY;
    if (!std::strcmp(line_,"PREFLIGHT I")) r=Request::INTEGRITY;
  }
  used_=0; discard_=false;
  if (r==Request::NONE || (seen_ && uint32_t(nowMs-last_)<5000)) return Request::NONE;
  seen_=true; last_=nowMs; return r;
}
}
