#pragma once
#include <stdint.h>

void host_poll(void);   // answer a waiting command, if there is one
void host_fatal(void);  // tell the host that the device has failed
