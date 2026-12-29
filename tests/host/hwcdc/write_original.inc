// Copyright 2015-2024 Espressif Systems (Shanghai) PTE LTD
// SPDX-License-Identifier: Apache-2.0
// Unmodified HWCDC::write from framework-arduinoespressif32
// 3.20017.241212+sha.dcc1105b; full HWCDC.cpp SHA-256: d0a8ca606c2729c8522a041113285dbf27033c22a5a6af8649a7305ffe84c449
size_t HWCDC::write(const uint8_t *buffer, size_t size)
{
    if(buffer == NULL || size == 0 || tx_ring_buf == NULL || tx_lock == NULL){
        return 0;
    }
    if(xSemaphoreTake(tx_lock, tx_timeout_ms / portTICK_PERIOD_MS) != pdPASS){
        return 0;
    }
    if(!isCDC_Connected()) {
        // just pop/push RingBuffer and apply FIFO policy
        flushTXBuffer(buffer, size);
    } else {
        size_t space = xRingbufferGetCurFreeSize(tx_ring_buf);
        size_t to_send = size, so_far = 0;

        if(space > size){
            space = size;
        }
        // Non-Blocking method, Sending data to ringbuffer, and handle the data in ISR.
        if(space > 0 && xRingbufferSend(tx_ring_buf, (void*) (buffer), space, 0) != pdTRUE){
            size = 0;
        } else {
            to_send -= space;
            so_far += space;
            // Now trigger the ISR to read data from the ring buffer.
            usb_serial_jtag_ll_txfifo_flush();
            if(connected) usb_serial_jtag_ll_ena_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY);
            // tracks CDC trasmission progress to avoid hanging if CDC is unplugged while still sending data
            size_t last_toSend = to_send; 
            uint32_t tries = tx_timeout_ms; // waits 1ms per sending data attempt, in case CDC is unplugged
            while(connected && to_send){
                space = xRingbufferGetCurFreeSize(tx_ring_buf);
                if(space > to_send){
                    space = to_send;
                }
                // Blocking method, Sending data to ringbuffer, and handle the data in ISR.
                if(xRingbufferSend(tx_ring_buf, (void*) (buffer+so_far), space, tx_timeout_ms / portTICK_PERIOD_MS) != pdTRUE){
                    size = so_far;
                    log_w("write failed due to ring buffer full - timeout");
                    break;
                }
                so_far += space;
                to_send -= space;
                // Now trigger the ISR to read data from the ring buffer.
                usb_serial_jtag_ll_txfifo_flush();
                if(connected) usb_serial_jtag_ll_ena_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY);
                if(last_toSend == to_send) {
                    // no progress in sending data... USB CDC is probably unplugged
                    tries--;
                    delay(1);
                } else {
                    last_toSend = to_send;
                    tries = tx_timeout_ms; // reset the timeout
                }
                if (tries == 0) {  // CDC isn't connected anymore...
                    size = so_far;
                    log_w("write failed due to waiting USB Host - timeout");
                    connected = false;
                }
            }
        }
        // CDC was diconnected while sending data ==> flush the TX buffer keeping the last data
        if(to_send && !usb_serial_jtag_ll_txfifo_writable()) {
            connected = false;
            flushTXBuffer(buffer + so_far, to_send);
        }
    }
    xSemaphoreGive(tx_lock);
    return size;
}

