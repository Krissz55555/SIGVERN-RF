#include "deep_export_http.h"
#if SIGVERN_EXPORT_HTTP_ENABLE
#if !SIGVERN_EXPORT_RUNTIME_ENABLE
#error Export HTTP requires enabled runtime
#endif
#include "export_http_secret.h" // generated only for explicitly opted-in builds
#include "deep_export_download.h"
#include <Arduino.h>
#include <algorithm>
#include <fcntl.h>
#include <unistd.h>
#include <lwip/sockets.h>
#include <cstdio>
#include <cstring>
namespace deep_export_http {
namespace {
int listener=-1,client=-1;
deep_export_download::Transfer transfer(deep_export_runtime::diagnostics());
char input[768]{}, output[768]{};size_t used=0,size=0,sent=0;uint32_t began=0;
bool listening=false,submitted=false,attempted=false;
uint32_t lastAttempt=0;
constexpr uint32_t RetryIntervalMs=1000;
void close(){if(client>=0)::close(client);client=-1;transfer.abort();std::memset(input,0,sizeof(input));used=size=sent=0;submitted=false;}
void response(unsigned code){
  char body[256]{};size_t bytes=0;
  if(code==200){
    char hash[65];for(unsigned i=0;i<32;++i)std::snprintf(hash+2*i,3,"%02x",transfer.digest()[i]);
    bytes=std::snprintf(body,sizeof(body),"{\"file_bytes\":%u,\"sha256\":\"%s\"}",unsigned(transfer.total()),hash);
  }else if(code==206){bytes=transfer.bytes();std::memcpy(body,transfer.data(),bytes);}
  size=std::snprintf(output,sizeof(output),"HTTP/1.1 %u %s\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Type: %s\r\nContent-Length: %u\r\n\r\n",code,code<300?"OK":"Rejected",code==200?"application/json":"application/octet-stream",unsigned(bytes));
  std::memcpy(output+size,body,bytes);size+=bytes;
}
}
void cycle(bool rfBusy){
  if(!listening){
    const uint32_t now=millis();
    if(rfBusy || (attempted && uint32_t(now-lastAttempt)<RetryIntervalMs))return;
    attempted=true;lastAttempt=now;
    const int candidate=::socket(AF_INET,SOCK_STREAM,0);
    if(candidate<0)return;
    sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_ANY);address.sin_port=htons(8081);
    int reuse=1;
    if(::setsockopt(candidate,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse))<0 ||
       ::fcntl(candidate,F_SETFL,O_NONBLOCK)<0 ||
       ::bind(candidate,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0 ||
       ::listen(candidate,1)<0){::close(candidate);return;}
    listener=candidate;listening=true;
  }
  if(client>=0&&uint32_t(millis()-began)>=10000){close();}
  // A disconnected consumer still drains its one pending mailbox response.
  if(client<0){transfer.cycle();if(!rfBusy&&transfer.idle()){
    if(listener<0)return;
    client=::accept(listener,nullptr,nullptr);
    if(client>=0){if(::fcntl(client,F_SETFL,O_NONBLOCK)<0){close();return;}began=millis();used=size=sent=0;submitted=false;}
  }return;}
  if(rfBusy)return;
  if(size){
    const int n=::send(client,output+sent,std::min(size_t(128),size-sent),MSG_DONTWAIT);
    if(n>0){sent+=n;if(sent==size)close();}
    else if(n<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK)close();
    return;
  }
  if(submitted){transfer.cycle();if(transfer.done())response(transfer.code());return;}
  const int n=::recv(client,input+used,std::min(size_t(128),sizeof(input)-1-used),MSG_DONTWAIT);
  if(n<=0){if(n==0||(errno!=EAGAIN&&errno!=EWOULDBLOCK))close();return;}
  if(std::memchr(input+used,0,n)){response(403);return;}
  used+=n;input[used]=0;
  if(std::strstr(input,"\r\n\r\n")){
    deep_export_download::Request r;
    if(!deep_export_download::parse(input,SIGVERN_EXPORT_HTTP_TOKEN,r)||!transfer.begin(r)){response(403);return;}
    submitted=true;
  }else if(used==sizeof(input)-1)response(431);
}
}
#else
namespace deep_export_http { void cycle(bool){} }
#endif
