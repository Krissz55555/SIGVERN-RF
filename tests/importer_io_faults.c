// Test-only POSIX fault injection at the OS/stdio boundary. Never linked into CLI.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int mode(const char* value) { const char* p=getenv("SGR_TEST_FAULT"); return p && strcmp(p,value)==0; }
size_t fread(void* p,size_t s,size_t n,FILE* f) {
    size_t (*real)(void*,size_t,size_t,FILE*)=dlsym(RTLD_NEXT,"fread");
    size_t r=real(p,s,n,f);
    if(mode("read")) return r?r-1:0;
    if(mode("grow")) {
        const char* path=getenv("SGR_TEST_INPUT");
        int fd=open(path,O_WRONLY|O_APPEND);
        if(fd>=0) { (void)write(fd,"x",1); close(fd); }
    }
    return r;
}
size_t fwrite(const void* p,size_t s,size_t n,FILE* f) {
    size_t (*real)(const void*,size_t,size_t,FILE*)=dlsym(RTLD_NEXT,"fwrite");
    if(mode("write") && fileno(f)>2) { errno=ENOSPC; return 0; }
    return real(p,s,n,f);
}
int fflush(FILE* f) {
    int (*real)(FILE*)=dlsym(RTLD_NEXT,"fflush");
    if(f && fileno(f)>2 && mode("flush")) { errno=EIO; return EOF; }
    return real(f);
}
int fsync(int fd) {
    int (*real)(int)=dlsym(RTLD_NEXT,"fsync");
    if(mode("sync")) { errno=EIO; return -1; }
    return real(fd);
}
int fclose(FILE* f) {
    int (*real)(FILE*)=dlsym(RTLD_NEXT,"fclose");
    int flags=fcntl(fileno(f),F_GETFL);
    int injected=(mode("input-close") && (flags&O_ACCMODE)==O_RDONLY) ||
                 (mode("output-close") && (flags&O_ACCMODE)==O_WRONLY);
    int r=real(f);
    if(injected) { errno=EIO; return EOF; }
    return r;
}
int link(const char* from,const char* to) {
    int (*real)(const char*,const char*)=dlsym(RTLD_NEXT,"link");
    if(mode("commit")) { errno=EIO; return -1; }
    return real(from,to);
}
// glibc's fortified call is a separate symbol and must be faulted explicitly.
size_t __fread_chk(void* p,size_t capacity,size_t s,size_t n,FILE* f) {
    size_t (*real)(void*,size_t,size_t,size_t,FILE*)=dlsym(RTLD_NEXT,"__fread_chk");
    size_t r=real(p,capacity,s,n,f);
    if(mode("read")) return r?r-1:0;
    if(mode("grow")) {
        const char* path=getenv("SGR_TEST_INPUT");
        int fd=open(path,O_WRONLY|O_APPEND);
        if(fd>=0) { (void)write(fd,"x",1); close(fd); }
    }
    return r;
}
