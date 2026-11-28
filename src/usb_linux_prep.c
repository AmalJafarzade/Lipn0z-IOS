#ifdef __linux__
#include <stdio.h>
#include <palerain.h>

void lipn0z_prepare_usb(void) {
    FILE *f = fopen("/sys/module/usbcore/parameters/autosuspend", "w");
    if (f) {
        fputs("-1", f);
        fclose(f);
        LOG(LOG_INFO, "[Lipn0z] USB autosuspend disabled");
    }
}

#else

void lipn0z_prepare_usb(void) {
}

#endif
