#include "hardware_preflight.h"
#include "deep_export_boot_storage.h"
#include <Arduino.h>
#include <dualcore.h>
#include <esp_heap_caps.h>
#include <cassert>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
namespace {
std::string output,input;
unsigned allocations=0,frees=0,integrityChecks=0,stackQueries=0,reads=0;
size_t used=0;
uint32_t now=1000;
int64_t clockUs=0;
bool integrity=true,present=true;
}
TestSerial Serial;TestESP ESP;
void TestSerial::printf(const char* fmt,...){char b[2048];va_list a;va_start(a,fmt);int n=vsnprintf(b,sizeof(b),fmt,a);va_end(a);assert(n>=0 && size_t(n)<sizeof(b));output+=b;}
void TestSerial::println(const char* s){output+=s;output+='\n';}
int TestSerial::available(){return input.size();}
int TestSerial::read(){assert(!input.empty());++reads;char c=input[0];input.erase(0,1);return c;}
uint32_t TestESP::getPsramSize(){return present?8388544:0;}
bool psramFound(){return present;}
size_t esp_spiram_get_size(){assert(present);return 8388608;}
uint32_t millis(){return now;}
int esp_reset_reason(){return 1;}
int64_t esp_timer_get_time(){return ++clockUs;}
TaskHandle_t xTaskGetCurrentTaskHandle(){return reinterpret_cast<void*>(1);}
unsigned uxTaskGetStackHighWaterMark(TaskHandle_t){++stackQueries;return 4096;}
DualCoreStackSample dualCoreStackSample(){++stackQueries;DualCoreStackSample s;s.systemAvailable=s.radioAvailable=true;s.systemMinimumFreeBytes=4000;s.radioMinimumFreeBytes=5000;return s;}
uint32_t rfEventProcessedCount(){return 80;}
uint32_t rfEventDroppedCount(){return 0;}
uint32_t rfEventQueueDepth(){return 0;}
void* heap_caps_malloc(size_t n,uint32_t caps){
 assert(caps==(MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT));++allocations;used+=n;
 return reinterpret_cast<void*>(allocations==1?0x3d800010:0x3da00000);
}
void heap_caps_free(void* p){assert(p==reinterpret_cast<void*>(0x3d800010));++frees;used-=7160;}
size_t heap_caps_get_total_size(uint32_t caps){return caps&MALLOC_CAP_SPIRAM?(present?8388608:0):300000;}
size_t heap_caps_get_free_size(uint32_t caps){return caps&MALLOC_CAP_SPIRAM?(present?8000000-used:0):250000;}
size_t heap_caps_get_largest_free_block(uint32_t caps){return caps&MALLOC_CAP_SPIRAM?(present?7000000-used:0):150000;}
size_t heap_caps_get_minimum_free_size(uint32_t caps){return heap_caps_get_free_size(caps);}
bool heap_caps_check_integrity(uint32_t caps,bool print){assert(caps==3 || caps==6);assert(!print);++integrityChecks;return integrity;}
namespace deep_evidence_export {
size_t Manager::contextBytes(){return 7160;} // isolated platform harness ABI fixture
size_t Manager::contextAlignment(){return 8;}
}
using hardware_preflight::Request;
Request line(hardware_preflight::CommandGate& g,const std::string& s,uint32_t t){Request r=Request::NONE;for(char c:s)r=g.feed(c,t);return r;}
int main(int argc,char** argv){
 const bool noPhysical=argc>1 && !std::strcmp(argv[1],"absent");
 const bool badIntegrity=argc>1 && !std::strcmp(argv[1],"corrupt");
 present=!noPhysical;integrity=!badIntegrity;
 hardware_preflight::CommandGate g;
 assert(line(g,"M\n",10)==Request::NONE);
 assert(line(g,"PREFLIGHT M\r\n",10)==Request::MEMORY);
 assert(line(g,"PREFLIGHT I\n",5009)==Request::NONE);
 assert(line(g,"PREFLIGHT I\n",5010)==Request::INTEGRITY);
 assert(line(g,"PREFLIGHT M extra\n",10010)==Request::NONE);
 assert(line(g,std::string("PREFLIGHT M\0\n",13),10010)==Request::NONE);
 assert(line(g,std::string(1000,'A')+"PREFLIGHT M\n",10010)==Request::NONE);
 assert(line(g,"PREFLIGHT M\n",10010)==Request::MEMORY);
 hardware_preflight::CommandGate wrap;
 assert(line(wrap,"PREFLIGHT M\n",UINT32_MAX-2000)==Request::MEMORY);
 assert(line(wrap,"PREFLIGHT M\n",1000)==Request::NONE);
 assert(line(wrap,"PREFLIGHT I\n",4000)==Request::INTEGRITY);
 hardware_preflight::bootMemoryBegin();
 auto& storage=deep_evidence_export::bootStorage();const auto d=storage.diagnostics();
 const bool success=SIGVERN_PREFLIGHT_BOOT_FAULT==0 && present;
 assert(storage.ready()==success);
 if (!present || SIGVERN_PREFLIGHT_BOOT_FAULT==1){assert(allocations==0 && frees==0);assert(d.result==deep_evidence_export::BootResult::NO_PSRAM);}
 else if(SIGVERN_PREFLIGHT_BOOT_FAULT==2){assert(allocations==0 && frees==0);assert(d.result==deep_evidence_export::BootResult::CONTEXT_ALLOCATION_FAILED);}
 else if(SIGVERN_PREFLIGHT_BOOT_FAULT==3){assert(allocations==1 && frees==1 && used==0);assert(d.result==deep_evidence_export::BootResult::BUFFER_ALLOCATION_FAILED);}
 else {assert(allocations==2 && !frees && used==203768);assert(d.contextExternal && d.bufferExternal && d.regionsValid);assert(d.contextAllocUs==1 && d.bufferAllocUs==1);}
 assert(d.totalUs>0);
 if(present)assert(output.find("psram_physical_bytes=8388608 psram_heap_bytes=8388544")!=std::string::npos);
 const auto bootOutput=output;const auto count=integrityChecks;
 hardware_preflight::bootMemoryBegin();assert(output==bootOutput && integrityChecks==count);
 assert(output.find("phase=before_export")!=std::string::npos && output.find("phase=after_export")!=std::string::npos);
 if(!success)assert(output.find("RF continues")!=std::string::npos);
 if(badIntegrity)assert(output.find("external_integrity=0 internal_integrity=0")!=std::string::npos);
 hardware_preflight::startupResult(true,true,true,true,true,true);
 hardware_preflight::startupSample();assert(stackQueries==2 && integrityChecks==count);
 const auto startupOutput=output;hardware_preflight::startupSample();assert(output==startupOutput);
 const unsigned ac=allocations,fr=frees,iq=integrityChecks;
 input="PREFLIGHT M\n";now=10000;hardware_preflight::poll();
#if SIGVERN_PREFLIGHT_TEST_MODE
 assert(output.find("phase=requested_memory")!=std::string::npos && integrityChecks==iq);
 input="PREFLIGHT I\n";now=15000;hardware_preflight::poll();
 assert(integrityChecks==iq+(present?2u:1u));
 const auto n=output.size();input="PREFLIGHT I\n";now=16000;hardware_preflight::poll();assert(output.size()==n);
 input=std::string(100,'X');reads=0;hardware_preflight::poll();assert(reads==32);
#else
 assert(!input.empty() && reads==0 && output==startupOutput && integrityChecks==iq);
#endif
 assert(allocations==ac && frees==fr); // diagnostics do not allocate export storage
 assert(output.find("0x3d")==std::string::npos && output.find("RAW")==std::string::npos);
 std::printf("PASS real preflight/platform code with host heap/time/serial seams: test_mode=%d fault=%d physical_present=%d integrity_ok=%d\n",SIGVERN_PREFLIGHT_TEST_MODE,SIGVERN_PREFLIGHT_BOOT_FAULT,present,integrity);
}
