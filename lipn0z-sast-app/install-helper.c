#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <spawn.h>
#include <dirent.h>

static int run(const char *path, char *const argv[]) {
    pid_t pid;
    int status;
    if (posix_spawn(&pid, path, NULL, NULL, argv, NULL) != 0) return -1;
    waitpid(pid, &status, 0);
    return (status >> 8) & 0xFF;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "ERROR: Usage: %s /path/to/file.ipa\n", argv[0]);
        return 1;
    }

    // Escalate to root
    setuid(0);
    setgid(0);

    const char *ipa = argv[1];
    struct stat st;
    if (stat(ipa, &st) != 0) {
        printf("ERROR: IPA not found at %s\n", ipa);
        return 1;
    }

    // Create temp dir
    char tmpdir[256];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/lipn0z-inst-%d", getpid());
    mkdir(tmpdir, 0755);

    // Extract IPA
    char *unzip_args[] = {"/usr/bin/unzip", "-q", "-o", (char*)ipa, "-d", tmpdir, NULL};
    if (run("/usr/bin/unzip", unzip_args) != 0) {
        printf("ERROR: Failed to extract IPA\n");
        char *rm_args[] = {"/bin/rm", "-rf", tmpdir, NULL};
        run("/bin/rm", rm_args);
        return 2;
    }

    // Find .app in Payload
    char payload[512];
    snprintf(payload, sizeof(payload), "%s/Payload", tmpdir);
    DIR *dir = opendir(payload);
    if (!dir) {
        printf("ERROR: No Payload directory\n");
        char *rm_args[] = {"/bin/rm", "-rf", tmpdir, NULL};
        run("/bin/rm", rm_args);
        return 3;
    }

    char appname[256] = {0};
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        size_t len = strlen(ent->d_name);
        if (len > 4 && strcmp(ent->d_name + len - 4, ".app") == 0) {
            strncpy(appname, ent->d_name, sizeof(appname) - 1);
            break;
        }
    }
    closedir(dir);

    if (appname[0] == 0) {
        printf("ERROR: No .app found in Payload\n");
        char *rm_args[] = {"/bin/rm", "-rf", tmpdir, NULL};
        run("/bin/rm", rm_args);
        return 3;
    }

    char srcapp[768];
    char destapp[512];
    snprintf(srcapp, sizeof(srcapp), "%s/Payload/%s", tmpdir, appname);
    snprintf(destapp, sizeof(destapp), "/Applications/%s", appname);

    // Remove old version
    if (stat(destapp, &st) == 0) {
        char *rm_args[] = {"/bin/rm", "-rf", destapp, NULL};
        run("/bin/rm", rm_args);
    }

    // Copy to /Applications
    char *cp_args[] = {"/bin/cp", "-Rf", srcapp, destapp, NULL};
    if (run("/bin/cp", cp_args) != 0) {
        printf("ERROR: Copy to /Applications failed\n");
        char *rm_args[] = {"/bin/rm", "-rf", tmpdir, NULL};
        run("/bin/rm", rm_args);
        return 4;
    }

    // Fix ownership and permissions
    char *chown_args[] = {"/usr/sbin/chown", "-R", "root:wheel", destapp, NULL};
    run("/usr/sbin/chown", chown_args);

    char *chmod_args[] = {"/bin/chmod", "-R", "755", destapp, NULL};
    run("/bin/chmod", chmod_args);

    // Find executable and sign with ldid
    char plist_path[768];
    snprintf(plist_path, sizeof(plist_path), "%s/Info.plist", destapp);

    // Try to find ldid
    const char *ldid = NULL;
    if (stat("/usr/bin/ldid", &st) == 0) ldid = "/usr/bin/ldid";
    else if (stat("/usr/local/bin/ldid", &st) == 0) ldid = "/usr/local/bin/ldid";

    if (ldid) {
        // Sign all Mach-O executables in the app
        char bin_path[1024];
        // Try to get CFBundleExecutable from plist using plutil
        char plutil_cmd[1024];
        snprintf(plutil_cmd, sizeof(plutil_cmd),
            "plutil -key CFBundleExecutable '%s' 2>/dev/null || "
            "grep -A1 CFBundleExecutable '%s' 2>/dev/null | grep string | sed 's/.*<string>//;s/<\\/string.*//'",
            plist_path, plist_path);

        FILE *fp = popen(plutil_cmd, "r");
        char exec_name[256] = {0};
        if (fp) {
            if (fgets(exec_name, sizeof(exec_name), fp)) {
                // Strip newline
                size_t len = strlen(exec_name);
                if (len > 0 && exec_name[len-1] == '\n') exec_name[len-1] = 0;
            }
            pclose(fp);
        }

        if (exec_name[0]) {
            snprintf(bin_path, sizeof(bin_path), "%s/%s", destapp, exec_name);
            if (stat(bin_path, &st) == 0) {
                char *ldid_args[] = {(char*)ldid, "-S", bin_path, NULL};
                run(ldid, ldid_args);
            }
        }
    }

    // Refresh icon cache
    const char *uicache = NULL;
    if (stat("/usr/bin/uicache", &st) == 0) uicache = "/usr/bin/uicache";
    else if (stat("/var/jb/usr/bin/uicache", &st) == 0) uicache = "/var/jb/usr/bin/uicache";

    if (uicache) {
        char *ui_args[] = {(char*)uicache, "-p", destapp, NULL};
        run(uicache, ui_args);
    }

    // Cleanup
    char *rm_args[] = {"/bin/rm", "-rf", tmpdir, NULL};
    run("/bin/rm", rm_args);

    printf("OK: %s installed\n", appname);
    return 0;
}
