#ifdef __linux__
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <palerain.h>

static int write_sysfs(const char *path, const char *value) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs(value, f);
    fclose(f);
    return 0;
}

static void disable_usb_autosuspend(void) {
    if (write_sysfs("/sys/module/usbcore/parameters/autosuspend", "-1") == 0)
        LOG(LOG_VERBOSE2, "[Lipn0z] USB autosuspend disabled");
    else
        LOG(LOG_WARNING, "[Lipn0z] Could not disable USB autosuspend (not root?)");
}

static void reset_usb_ports(void) {
    DIR *d = opendir("/sys/bus/usb/devices");
    if (!d) return;
    struct dirent *ent;
    int count = 0;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char path[512];
        snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/authorized", ent->d_name);
        struct stat st;
        if (stat(path, &st) != 0) continue;
        write_sysfs(path, "0");
        usleep(50000);
        write_sysfs(path, "1");
        count++;
    }
    closedir(d);
    if (count > 0)
        LOG(LOG_VERBOSE2, "[Lipn0z] Reset %d USB port(s)", count);
}

static void setup_udev_apple(void) {
    const char *rule = "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"05ac\", MODE=\"0666\"\n";
    const char *path = "/etc/udev/rules.d/99-lipn0z-apple.rules";
    struct stat st;
    if (stat(path, &st) == 0) return;
    FILE *f = fopen(path, "w");
    if (!f) {
        LOG(LOG_VERBOSE2, "[Lipn0z] Could not create udev rule (not root?)");
        return;
    }
    fputs(rule, f);
    fclose(f);
    system("udevadm control --reload-rules 2>/dev/null");
    system("udevadm trigger 2>/dev/null");
    LOG(LOG_INFO, "[Lipn0z] Created Apple USB udev rule");
}

void lipn0z_prepare_usb(void) {
    LOG(LOG_INFO, "[Lipn0z] Preparing USB for exploit...");
    disable_usb_autosuspend();
    setup_udev_apple();
    reset_usb_ports();
    usleep(500000);
    LOG(LOG_INFO, "[Lipn0z] USB ready");
}

#else

void lipn0z_prepare_usb(void) {
    /* no-op on macOS — IOKit handles USB natively */
}

#endif
