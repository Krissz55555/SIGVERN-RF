#pragma once
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <cstddef>
enum HTTPMethod { HTTP_GET, HTTP_POST };
class WebServer {
 public:
  struct Client {
    std::string* output;
    size_t write(const unsigned char* data,size_t bytes) {output->append(reinterpret_cast<const char*>(data),bytes);return bytes;}
  };
  std::map<std::pair<std::string,int>,std::function<void()>> routes;
  std::string body, type, cache;int status=0;size_t length=0;
  std::map<std::string,std::string> arguments;
  std::string arg(const char* key) {return arguments[key];}
  std::function<void()> poll;
  void handleClient(){if(poll)poll();}
  void on(const char* path,HTTPMethod method,std::function<void()> callback) {routes[{path,method}]=callback;}
  void send(int code,const char* mime,const char* text) {status=code;type=mime;body=text;}
  void sendHeader(const char*,const char* value) {cache=value;}
  void setContentLength(size_t size) {length=size;}
  Client client(){return Client{&body};}
  void invoke(const char* path,HTTPMethod method) {
    body.clear();cache.clear();length=0;
    auto it=routes.find({path,method});if(it==routes.end()){status=404;return;}it->second();
  }
};
