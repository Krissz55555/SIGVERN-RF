#pragma once
#include <cassert>
#define USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY 1
extern unsigned fakeFlushes,fakeArms;
inline void usb_serial_jtag_ll_txfifo_flush(){++fakeFlushes;}
inline void usb_serial_jtag_ll_ena_intr_mask(unsigned n){assert(n==1);++fakeArms;}
