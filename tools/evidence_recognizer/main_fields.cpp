#include "deep_recognition_fields.h"
#include "deep_evidence_decoder.h"
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <cstdlib>
#include <sys/stat.h>

// All large buffers are statically owned, never placed on the host stack.
static uint8_t file[deep_evidence_codec::MaxFileBytes];
static deep_evidence_decoder::Evidence evidence;
static deep_recognition_fields::Workspace workspace;
static deep_recognition_fields::Engine engine;
static char io[16384];
static_assert(sizeof(file)+sizeof(evidence)+sizeof(workspace)+sizeof(engine)+sizeof(io)+8192<=640*1024,"3B complete reference path ceiling");
static bool sink(void* p,const char* s,size_t n) {return std::fwrite(s,1,n,static_cast<FILE*>(p))==n;}
int main(int argc,char** argv) {
  if(argc<3 || argc>4 || (argc==4 && std::strcmp(argv[3],"--synthetic-corpus"))) {
    std::fprintf(stderr,"usage: sgr-evidence-fields INPUT.sgr NEW-REPORT.json [--synthetic-corpus]\n");return 2;
  }
  struct stat st{};
  if(stat(argv[1],&st) || !S_ISREG(st.st_mode) || st.st_size<64 || st.st_size>long(sizeof(file))) {
    std::fprintf(stderr,"invalid regular input file/size\n");return 2;
  }
  FILE* in=std::fopen(argv[1],"rb");if(!in) return 2;
  size_t n=std::fread(file,1,sizeof(file),in);bool readError=std::ferror(in)!=0;int extra=std::fgetc(in);std::fclose(in);
  if(readError || n!=size_t(st.st_size) || extra!=EOF || deep_evidence_decoder::decode(file,n,evidence)!=deep_evidence_decoder::Error::OK) {
    std::fprintf(stderr,"Evidence decoder rejected input; no report published\n");return 3;
  }
  deep_recognition::Config config;config.synthetic=argc==4;
  engine.begin(evidence.source(),workspace,config);
  while(engine.report().status==deep_recognition::Status::RUNNING) engine.step();
  // Exclusive creation prevents accidental clobber, including concurrent invocations.
  FILE* out=std::fopen(argv[2],"wbx");if(!out) {std::fprintf(stderr,"cannot exclusively create report: %s\n",std::strerror(errno));return 4;}
  std::setvbuf(out,io,_IOFBF,sizeof(io));
  bool ok=deep_recognition_fields::json(engine,sink,out);
  if(std::fflush(out)) ok=false;
  if(std::fclose(out)) ok=false;
  if(!ok) {std::remove(argv[2]);return 4;}
  std::fprintf(stderr,"%s structure=%s sequence=%s work=%u\n",deep_recognition::statusName(engine.report().status),deep_recognition::verdictName(engine.report().structure),deep_recognition::verdictName(engine.report().sequence),engine.report().workUnits);
  return engine.report().status==deep_recognition::Status::COMPLETE?0:5;
}
