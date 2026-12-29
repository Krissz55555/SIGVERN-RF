#pragma once
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
extern int httpTestSocket,httpInitFailure,httpSocketCalls,httpListenerFd,httpListenerCloses,httpListenSuccess;
inline int testAccept(int,struct sockaddr*,socklen_t*){int fd=httpTestSocket;httpTestSocket=-1;if(fd<0)errno=EAGAIN;return fd;}
inline int testSocket(int a,int b,int c){++httpSocketCalls;if(httpInitFailure==1){errno=EMFILE;return -1;}return httpListenerFd=::socket(a,b,c);}
inline int testBind(int fd,const struct sockaddr* a,socklen_t n){if(httpInitFailure==2){errno=EADDRINUSE;return -1;}return ::bind(fd,a,n);}
inline int testListen(int fd,int n){if(httpInitFailure==3){errno=ENOBUFS;return -1;}int r=::listen(fd,n);if(!r)++httpListenSuccess;return r;}
inline int testFcntl(int fd,int op,int value){if(httpInitFailure==4){errno=EIO;return -1;}return ::fcntl(fd,op,value);}
inline int testSetsockopt(int fd,int level,int opt,const void* value,socklen_t n){if(httpInitFailure==5){errno=EIO;return -1;}return ::setsockopt(fd,level,opt,value,n);}
inline int testClose(int fd){if(fd==httpListenerFd){++httpListenerCloses;httpListenerFd=-1;}return ::close(fd);}
#define accept testAccept
#define socket testSocket
#define bind testBind
#define listen testListen
#define fcntl testFcntl
#define setsockopt testSetsockopt
#define close testClose
