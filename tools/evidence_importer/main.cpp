// PC-only SGR-EVIDENCE v1 importer. Never compiled into firmware.
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef WINVER
#define WINVER 0x0600
#endif
#endif
#include "deep_evidence_decoder.h"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <csignal>
#include <cstdint>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <locale>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <sys/stat.h>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#include <process.h>
#else
#include <unistd.h>
#endif
namespace {
namespace codec=deep_evidence_codec;
namespace decoder=deep_evidence_decoder;
const size_t MaxOutputBytes=2*1024*1024;
int fail(int code,const char* name,const std::string& detail) {
  std::fprintf(stderr,"SGR_IMPORT E%d %s: %s\n",code,name,detail.c_str()); return code;
}
#ifdef _WIN32
std::wstring wide(const std::string& s) {
  const int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.c_str(),-1,nullptr,0);
  if (!n) throw std::runtime_error("invalid UTF-8 path");
  std::vector<wchar_t> b(static_cast<size_t>(n));
  if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.c_str(),-1,b.data(),n)) throw std::runtime_error("path conversion");
  return b.data();
}
std::string utf8(const wchar_t* s) {
  const int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s,-1,nullptr,0,nullptr,nullptr);
  if (!n) throw std::runtime_error("argument conversion");
  std::vector<char> b(static_cast<size_t>(n));
  if (!WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s,-1,b.data(),n,nullptr,nullptr)) throw std::runtime_error("argument conversion");
  return b.data();
}
using Stat=struct _stat64;
int statFile(int fd,Stat* s) { return _fstat64(fd,s); }
int openInput(const std::string& p) { return _wopen(wide(p).c_str(),_O_RDONLY|_O_BINARY); }
int openTemp(const std::string& p) { return _wopen(wide(p).c_str(),_O_WRONLY|_O_CREAT|_O_EXCL|_O_BINARY,_S_IREAD|_S_IWRITE); }
int closeFd(int fd) { return _close(fd); }
FILE* stream(int fd,const char* mode) { return _fdopen(fd,mode); }
int removeFile(const std::string& p) { return _wunlink(wide(p).c_str()); }
bool exists(const std::string& p) { return GetFileAttributesW(wide(p).c_str())!=INVALID_FILE_ATTRIBUTES; }
int syncFile(FILE* f) { return _commit(_fileno(f)); }
int descriptor(FILE* f) { return _fileno(f); }
unsigned long pid() { return static_cast<unsigned long>(_getpid()); }
bool regular(const Stat& s) { return (s.st_mode&_S_IFMT)==_S_IFREG; }
bool commit(const std::string& from,const std::string& to) {
  return MoveFileExW(wide(from).c_str(),wide(to).c_str(),MOVEFILE_WRITE_THROUGH)!=0;
}
#else
using Stat=struct stat;
int statFile(int fd,Stat* s) { return fstat(fd,s); }
int openInput(const std::string& p) { return open(p.c_str(),O_RDONLY|O_NONBLOCK); }
int openTemp(const std::string& p) { return open(p.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600); }
int closeFd(int fd) { return close(fd); }
FILE* stream(int fd,const char* mode) { return fdopen(fd,mode); }
int removeFile(const std::string& p) { return unlink(p.c_str()); }
bool exists(const std::string& p) { struct stat s; return lstat(p.c_str(),&s)==0; }
int syncFile(FILE* f) { return fsync(fileno(f)); }
int descriptor(FILE* f) { return fileno(f); }
unsigned long pid() { return static_cast<unsigned long>(getpid()); }
bool regular(const Stat& s) { return S_ISREG(s.st_mode); }
// link is an atomic, no-clobber publication of an already closed complete file.
bool commit(const std::string& from,const std::string& to) { return link(from.c_str(),to.c_str())==0; }
#endif
struct File {
  FILE* value=nullptr;
  explicit File(FILE* f):value(f) {}
  ~File() { if(value) std::fclose(value); }
  bool close() { FILE* f=value; value=nullptr; return std::fclose(f)==0; }
};
struct Temporary {
  std::string path;
  ~Temporary() { if(!path.empty()) removeFile(path); }
};
int readInput(const std::string& path,std::vector<uint8_t>& bytes) {
  const int fd=openInput(path);
  if (fd<0) return fail(10,"INPUT_OPEN",path);
  Stat before{};
  if (statFile(fd,&before)!=0) { closeFd(fd); return fail(13,"INPUT_STAT",path); }
  if (!regular(before)) { closeFd(fd); return fail(11,"INPUT_NOT_REGULAR",path); }
  if (before.st_size<0 || static_cast<uint64_t>(before.st_size)>codec::MaxFileBytes) {
    closeFd(fd); return fail(12,"INPUT_TOO_LARGE","maximum file size is 196608 bytes");
  }
  File input(stream(fd,"rb"));
  if (!input.value) { closeFd(fd); return fail(13,"INPUT_STREAM",path); }
  // Size has been checked using the open handle before allocating/reading.
  bytes.resize(static_cast<size_t>(before.st_size));
  if (!bytes.empty() && std::fread(bytes.data(),1,bytes.size(),input.value)!=bytes.size())
    return fail(13,"INPUT_READ",path);
  const int tail=std::fgetc(input.value);
  Stat after{};
  if (std::ferror(input.value) || statFile(descriptor(input.value),&after)!=0)
    return fail(13,"INPUT_READ",path);
  if (tail!=EOF || after.st_size!=before.st_size) return fail(14,"INPUT_CHANGED",path);
  if (!input.close()) return fail(13,"INPUT_CLOSE",path);
  return 0;
}
std::string hex(const void* data,size_t n) {
  static const char digits[]="0123456789abcdef";
  const auto* p=static_cast<const uint8_t*>(data);
  std::string out; out.reserve(2*n);
  for(size_t i=0;i<n;++i) { out+=digits[p[i]>>4]; out+=digits[p[i]&15]; }
  return out;
}
std::string bits(const float& f) {
  uint32_t b; std::memcpy(&b,&f,4);
  uint8_t be[4]={uint8_t(b>>24),uint8_t(b>>16),uint8_t(b>>8),uint8_t(b)};
  return "0x"+hex(be,4);
}
// Byte-oriented quoted representation for human summary, never C-string reads.
std::string quoted(const char* data,size_t n) {
  std::string s="\"";
  for(size_t i=0;i<n;++i) {
    const auto b=static_cast<unsigned char>(data[i]);
    if (b>=32 && b<127 && b!='"' && b!='\\') s+=static_cast<char>(b);
    else { s+="\\x"; s+=hex(&b,1); }
  }
  return s+'"';
}
void checkStream(std::ostringstream& out) {
  if (!out || out.tellp()>static_cast<std::streamoff>(MaxOutputBytes)) throw std::runtime_error("output bound");
}
std::string render(decoder::Evidence& evidence,const uint8_t* containerHash,bool json) {
  const auto source=evidence.source(); codec::Info info;
  if (!source.getInfo(source.context,info)) throw std::runtime_error("accepted evidence unavailable");
  std::ostringstream out; out.imbue(std::locale::classic()); out<<std::boolalpha;
  if (json) {
    out<<"{\"format\":\"SGR-EVIDENCE-v1\",\"containerSha256\":\""<<hex(containerHash,32)
       <<"\",\"contentHash\":\""<<hex(info.contentHash,32)<<"\",\"key\":{\"bootId\":\""<<info.key.bootId
       <<"\",\"session\":"<<info.key.session<<",\"revision\":\""<<info.key.revision
       <<"\"},\"totalPackets\":"<<info.packets<<",\"totalPulses\":"<<info.pulses<<",\"presses\":[";
  } else {
    out<<"SGR-EVIDENCE v1: validated\ncontainerSha256="<<hex(containerHash,32)<<"\ncontentHash="<<hex(info.contentHash,32)
       <<"\nbootId="<<info.key.bootId<<" session="<<info.key.session<<" revision="<<info.key.revision
       <<"\npresses=5 packets="<<info.packets<<" pulses="<<info.pulses<<"\n";
  }
  for (uint8_t i=0;i<5;++i) {
    press_capture::Press p;
    if (!source.readPress(source.context,i,p)) throw std::runtime_error("press read");
    if (json) {
      if(i) out<<',';
      out<<"{\"collectorSession\":"<<p.collectorSession<<",\"attempt\":"<<p.attempt
         <<",\"armedAtMs\":"<<p.armedAtMs<<",\"closedAtMs\":"<<p.closedAtMs<<",\"issues\":"<<p.issues
         <<",\"skippedInvalid\":"<<p.skippedInvalid<<",\"skippedIncomplete\":"<<p.skippedIncomplete
         <<",\"skippedKnown\":"<<p.skippedKnown<<",\"busyDrops\":"<<p.busyDrops<<",\"packetCount\":"<<p.packets
         <<",\"pulseCount\":"<<p.pulses<<",\"sourcePackets\":"<<p.sourcePackets<<",\"retainedInvalid\":"<<p.retainedInvalid
         <<",\"retainedIncomplete\":"<<p.retainedIncomplete<<",\"unsafeDetails\":"<<p.unsafeDetails
         <<",\"storageLostPackets\":"<<p.storageLostPackets<<",\"approved\":"<<p.approved<<",\"packets\":[";
    } else out<<"Press "<<unsigned(i+1)<<": approved="<<p.approved<<" packets="<<p.packets<<" pulses="<<p.pulses<<" issues="<<p.issues<<"\n";
    for(uint16_t j=0;j<p.packets;++j) {
      press_capture::Packet q; int16_t raw[kDeepAnalyzerMaxPulses];
      if(!source.readPacket(source.context,i,j,q,raw,kDeepAnalyzerMaxPulses)) throw std::runtime_error("packet read");
      const auto& m=q.raw;
      if (json) {
        if(j) out<<',';
        out<<"{\"offset\":"<<q.offset<<",\"finalizedDeltaMs\":"<<q.finalizedDeltaMs
           <<",\"capturedAtMs\":"<<m.capturedAtMs<<",\"durationUs\":"<<m.durationUs
           <<",\"frequencyMHzBits\":\""<<bits(m.frequencyMHz)<<"\",\"rssiDbmBits\":\""<<bits(m.rssiDbm)
           <<"\",\"pulseCount\":"<<m.pulseCount<<",\"radioId\":"<<unsigned(m.radioId)
           <<",\"decision\":"<<unsigned(static_cast<uint8_t>(m.decision))<<",\"baseValid\":"<<m.baseValid
           <<",\"complete\":"<<m.complete<<",\"rejectionReasonHex\":\""<<hex(m.rejectionReason,sizeof(m.rejectionReason))
           <<"\",\"finalizeReasonHex\":\""<<hex(m.finalizeReason,sizeof(m.finalizeReason))<<"\",\"qualityFlags\":"<<m.qualityFlags
           <<",\"rawRepresentation\":0,\"pulses\":[";
        for(uint16_t k=0;k<m.pulseCount;++k) { if(k) out<<','; out<<raw[k]; }
        out<<"]}";
      } else {
        out<<"  Packet "<<j<<": offset="<<q.offset<<" pulses="<<m.pulseCount<<" radioId="<<unsigned(m.radioId)
           <<" qualityFlags="<<m.qualityFlags<<" baseValid="<<m.baseValid<<" complete="<<m.complete
           <<" frequencyMHzBits="<<bits(m.frequencyMHz)<<" rssiDbmBits="<<bits(m.rssiDbm)
           <<"\n    rejectionReason="<<quoted(m.rejectionReason,sizeof(m.rejectionReason))
           <<"\n    finalizeReason="<<quoted(m.finalizeReason,sizeof(m.finalizeReason))<<"\n";
      }
      checkStream(out);
    }
    if(json) out<<"]}";
  }
  if(json) out<<"]}\n";
  checkStream(out); return out.str();
}
int outputFile(const std::string& target,const std::string& data) {
  if (exists(target)) return fail(30,"OUTPUT_EXISTS","refusing to replace "+target);
  Temporary temp; int fd=-1;
  for(unsigned i=0;i<32;++i) {
    temp.path=target+".partial."+std::to_string(pid())+"."+std::to_string(i);
    fd=openTemp(temp.path);
    if(fd>=0) break;
    // Do not unlink a pre-existing temporary owned by another invocation.
    temp.path.clear();
    if(errno!=EEXIST) return fail(31,"OUTPUT_OPEN",target);
  }
  if(fd<0) return fail(31,"OUTPUT_TEMP_EXHAUSTED",target);
  File out(stream(fd,"wb"));
  if(!out.value) { closeFd(fd); return fail(31,"OUTPUT_STREAM",target); }
  if(std::fwrite(data.data(),1,data.size(),out.value)!=data.size()) return fail(32,"OUTPUT_WRITE",target);
  if(std::fflush(out.value)!=0 || syncFile(out.value)!=0) return fail(33,"OUTPUT_FLUSH",target);
  if(!out.close()) return fail(33,"OUTPUT_CLOSE",target);
  if(!commit(temp.path,target)) return fail(34,"OUTPUT_COMMIT",target);
#ifndef _WIN32
  // The final name now refers to a complete closed file. A cleanup failure is
  // reported on stderr but does not revoke this successful publication.
  if(removeFile(temp.path)!=0) std::fprintf(stderr,"SGR_IMPORT WARNING TEMP_CLEANUP: %s\n",temp.path.c_str());
#endif
  temp.path.clear(); return 0;
}
int run(const std::vector<std::string>& args) {
  bool json=false; std::string input,output;
  if(args.size()==2 && args[1]=="--help") {
    std::puts("Usage: sgr-evidence-import (--summary|--dump-json) INPUT.sgrevidence [-o OUTPUT]\nExisting output files are never overwritten. Omit -o for stdout.");return 0;
  }
  if(args.size()!=3 && args.size()!=5) return fail(2,"USAGE","use --help");
  if(args[1]=="--dump-json") json=true;
  else if(args[1]!="--summary") return fail(2,"USAGE","choose --summary or --dump-json");
  input=args[2];
  if(args.size()==5) {
    if(args[3]!="-o" || args[4].empty()) return fail(2,"USAGE","expected -o OUTPUT");
    output=args[4];
  }
  std::vector<uint8_t> bytes;
  int code=readInput(input,bytes); if(code) return code;
  std::unique_ptr<decoder::Evidence> evidence(new decoder::Evidence);
  const uint8_t empty=0;
  const auto error=decoder::decode(bytes.empty()?&empty:bytes.data(),bytes.size(),*evidence);
  static const char* names[]={"OK","BAD_ARGUMENT","BAD_HEADER","HASH_MISMATCH","BAD_CBOR","INVALID_EVIDENCE","CONTENT_HASH_MISMATCH"};
  if(error!=decoder::Error::OK) return fail(20+int(error),names[int(error)],"evidence rejected; no result published");
  const std::string result=render(*evidence,bytes.data()+32,json);
  if(!output.empty()) return outputFile(output,result);
  if(std::fwrite(result.data(),1,result.size(),stdout)!=result.size() || std::fflush(stdout)!=0)
    return fail(32,"STDOUT_WRITE","output incomplete");
  return 0;
}
int guarded(const std::vector<std::string>& args) {
  try { return run(args); }
  catch(const std::bad_alloc&) { return fail(40,"NO_MEMORY","allocation failed"); }
  catch(const std::exception& e) { return fail(40,"INTERNAL",e.what()); }
}
}
#ifdef _WIN32
int wmain(int argc,wchar_t** argv) {
  _setmode(_fileno(stdout),_O_BINARY);
  try {
    std::vector<std::string> args;for(int i=0;i<argc;++i) args.push_back(utf8(argv[i]));
    return guarded(args);
  } catch(const std::exception& e) { return fail(40,"ARGUMENT_ENCODING",e.what()); }
}
#else
int main(int argc,char** argv) {
  std::signal(SIGPIPE,SIG_IGN);
  try { return guarded(std::vector<std::string>(argv,argv+argc)); }
  catch(const std::exception& e) { return fail(40,"ARGUMENTS",e.what()); }
}
#endif

