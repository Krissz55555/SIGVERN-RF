#include "deep_export_download.h"
#include <cstring>
#include <algorithm>
namespace deep_export_download {
namespace rt=deep_export_runtime; namespace ex=deep_evidence_export;
namespace {
bool number(const char*& p,uint64_t& n,uint64_t max,char delimiter) {
  if(*p<'0'||*p>'9'||(*p=='0'&&p[1]>='0'&&p[1]<='9'))return false;
  n=0; do {unsigned d=*p++-'0';if(n>(max-d)/10)return false;n=n*10+d;}while(*p>='0'&&*p<='9');
  if(*p!=delimiter)return false;
  ++p; return true;
}
bool literal(const char*& p,const char* s){size_t n=std::strlen(s);if(std::strncmp(p,s,n))return false;p+=n;return true;}
}
bool parse(const char* http,const char* secret,Request& out){
  if(!http||!secret||std::strlen(secret)!=64)return false;
  const char* p=http; Request r; uint64_t b,s,v,g,o,n;
  if(!literal(p,"GET /v1/evidence?boot=")||!number(p,b,UINT64_MAX,'&')||
     !literal(p,"session=")||!number(p,s,UINT32_MAX,'&')||
     !literal(p,"revision=")||!number(p,v,UINT64_MAX,'&')||
     !literal(p,"generation=")||!number(p,g,UINT64_MAX,'&')||
     !literal(p,"offset=")||!number(p,o,UINT32_MAX,'&')||
     !literal(p,"bytes=")||!number(p,n,128,' ')||!literal(p,"HTTP/1.1\r\n")||!b||!s||!v||!g)return false;
  bool auth=false,host=false;
  while(*p){
    const char* end=std::strstr(p,"\r\n");if(!end)return false;
    size_t len=end-p;
    if(!len){if(end[2]||!auth||!host)return false;break;}
    if(!std::strncmp(p,"Authorization: Bearer ",22)){
      if(auth||len!=86)return false;
      unsigned diff=0;for(unsigned i=0;i<64;++i)diff|=unsigned(p[22+i]^secret[i]);
      if(diff)return false;
      auth=true;
    }else if(!std::strncmp(p,"Host: ",6)){if(host||len<=6)return false;host=true;}
    else if(!std::strncmp(p,"Connection: close",17)&&len==17){}
    else return false; // no cookies, origins, bodies, transfer encoding or pipelining
    p=end+2;
  }
  if(!auth||!host||std::strlen(p)!=2||(!n&&o))return false;
  r.key.bootId=b;r.key.session=uint32_t(s);r.key.revision=v;r.generation=g;r.offset=uint32_t(o);r.bytes=uint16_t(n);out=r;return true;
}
bool Transfer::begin(const Request& r){
  if(!idle()||!r.generation||!r.key.bootId||!r.key.session||!r.key.revision||r.bytes>128||(!r.bytes&&r.offset))return false;
  request_=r;total_=offset_=bytes_=0;code_=0;sha_.reset();stage_=STATUS;return true;
}
void Transfer::fail(unsigned code){code_=code;bytes_=0;std::memset(data_,0,sizeof(data_));stage_=DONE;}
void Transfer::abort(){bytes_=0;std::memset(data_,0,sizeof(data_));stage_=pending_?DRAIN:IDLE;}
void Transfer::cycle(){
  if(stage_==IDLE||stage_==DONE)return;
  if(pending_){
    rt::Response r;if(!box_.take(ticket_,r))return;pending_=false;
    if(stage_==DRAIN){stage_=IDLE;return;}
    if(r.id!=id_||r.error!=ex::Error::OK||r.status.state!=ex::State::READY||
       r.snapshot.state!=deep_evidence::State::READY||r.snapshot.key!=request_.key||
       r.status.identity.key!=request_.key||r.status.storageGeneration!=request_.generation){fail(409);return;}
    if(stage_==STATUS){
      if(!r.status.fileBytes||r.status.fileBytes>deep_evidence_codec::MaxFileBytes){fail(409);return;}
      total_=r.status.fileBytes;
      if(request_.bytes&&(request_.offset>=total_||request_.bytes>total_-request_.offset)){fail(416);return;}
      stage_=READ;offset_=request_.bytes?request_.offset:0;
    }else{
      const uint16_t expected=request_.bytes?request_.bytes:std::min(uint32_t(128),total_-offset_);
      if(r.status.fileBytes!=total_||r.bytes!=expected){fail(409);return;}
      if(request_.bytes){bytes_=r.bytes;std::memcpy(data_,r.data,bytes_);code_=206;stage_=DONE;return;}
      sha_.update(r.data,r.bytes);offset_+=r.bytes;
      if(offset_==total_){sha_.finish(digest_);code_=200;stage_=DONE;return;}
    }
    return;
  }
  if(id_==UINT32_MAX){fail(503);return;}
  rt::Command c;c.id=++id_;c.operation=stage_==STATUS?rt::Operation::STATUS:rt::Operation::READ;
  c.key=request_.key;c.generation=request_.generation;c.offset=offset_;
  c.bytes=stage_==STATUS?0:(request_.bytes?request_.bytes:std::min(uint32_t(128),total_-offset_));
  pending_=box_.submit(c,ticket_); // bounded retry under backpressure; no lease acquired
}
}
