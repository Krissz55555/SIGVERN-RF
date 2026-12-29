#include "deep_evidence_decoder.h"
#include <cassert>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <thread>
#include <vector>
using deep_evidence_decoder::Evidence;
using deep_evidence_decoder::Error;
static std::string currentPath;
static std::vector<uint8_t> seed;
static bool sink(void* c,const uint8_t* p,size_t n) {
  auto& v=*static_cast<std::vector<uint8_t>*>(c); v.insert(v.end(),p,p+n); return true;
}
static void check(const std::vector<uint8_t>& data,int expected) {
  std::unique_ptr<Evidence> e(new Evidence);
  std::unique_ptr<deep_evidence_codec::Workspace> w(new deep_evidence_codec::Workspace);
  auto s=e->source();
  deep_evidence_codec::Info info;
  assert(!s.getInfo(s.context,info));
  if (expected!=0) {
    assert(deep_evidence_decoder::decode(seed.data(),seed.size(),*e)==Error::OK);
    assert(s.getInfo(s.context,info));
  }
  const uint8_t empty=0;
  auto result=deep_evidence_decoder::decode(data.empty()?&empty:data.data(),data.size(),*e);
  if ((expected==-1 && result==Error::OK) || (expected!=-1 && int(result)!=expected)) { std::cerr<<currentPath<<" expected "<<expected<<" got "<<int(result)<<"\n"; std::abort(); }
  assert(e->valid()==(result==Error::OK));
  if (result==Error::OK) {
    std::vector<uint8_t> output;
    assert(deep_evidence_codec::encode(s,*w,sink,&output).error==deep_evidence_codec::Error::OK);
    assert(output==data);
    press_capture::Press p;
    press_capture::Packet q;
    int16_t raw[2048];
    assert(!s.readPress(s.context,5,p));
    assert(!s.readPacket(s.context,5,0,q,raw,2048));
    assert(!s.readPacket(s.context,0,16,q,raw,2048));
    assert(!s.readPacket(s.context,0,0,q,raw,0));
    assert(!s.readPacket(s.context,0,0,q,nullptr,2048));
    assert(deep_evidence_decoder::decode(nullptr,0,*e)==Error::BAD_ARGUMENT);
    assert(!e->valid());
  }
  // A saved Source also revokes after failure; no partial/stale result exposed.
  assert(!s.getInfo(s.context,info));
  press_capture::Press p; press_capture::Packet q; int16_t raw[2048];
  assert(!s.readPress(s.context,0,p));
  assert(!s.readPacket(s.context,0,0,q,raw,2048));
}
int main(int argc,char** argv) {
  assert(argc==2);
  std::ifstream initial("tests/fixtures/evidence_v1/snapshot.sgr",std::ios::binary); assert(initial);
  seed.assign(std::istreambuf_iterator<char>(initial),{});
  std::ifstream manifest(argv[1]); assert(manifest);
  std::string path; int expected; size_t count=0;
  std::vector<uint8_t> good;
  while (manifest>>expected>>path) {
    std::ifstream f(path,std::ios::binary); assert(f);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)),{});
    currentPath=path; check(bytes,expected); if (!expected) good=bytes; ++count;
  }
  assert(!good.empty());
  std::thread a([&]{for(int i=0;i<8;++i) check(good,0);});
  std::thread b([&]{for(int i=0;i<8;++i) check(good,0);});
  a.join(); b.join();
  std::cout<<"PASS "<<count<<" decoder cases; byte-identical round trips; fail-closed access; independent concurrent instances\n";
  std::cout<<"Evidence bytes: "<<sizeof(Evidence)<<"; encoder workspace: "<<sizeof(deep_evidence_codec::Workspace)<<"\n";
}



