#pragma once
#include <stdint.h>
#include <stddef.h>
#define F(x) x
struct TestSerial {
  void printf(const char*,...) __attribute__((format(printf,2,3)));
  void println(const char*);
  int available(); int read();
};
extern TestSerial Serial;
struct TestESP { uint32_t getPsramSize(); };
extern TestESP ESP;
bool psramFound();
uint32_t millis();
