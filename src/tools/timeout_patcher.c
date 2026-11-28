#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

/*
 * Patches checkra1n's download-mode timeout from 20s to a user-specified value.
 * The timeout is stored as milliseconds (0x4E20 = 20000ms = 20s).
 *
 * macOS arm64: mov w8, #0x4e20  -> encoded as 0x5289C408 (little-endian: 08 C4 89 52)
 * Linux x86_64: mov $0x4e20, %edi -> encoded as BF 20 4E 00 00
 * Linux x86_64: mov $0x4e20, [mem] -> encoded as C7 00 20 4E 00 00 (or C7 xx ...)
 */

static int patch_arm64(uint8_t *data, size_t size, uint32_t new_timeout_ms) {
    uint8_t old_pattern[] = {0x08, 0xC4, 0x89, 0x52};
    uint32_t new_enc = 0x52800000 | ((new_timeout_ms & 0xFFFF) << 5) | 8;
    uint8_t new_pattern[4];
    new_pattern[0] = new_enc & 0xFF;
    new_pattern[1] = (new_enc >> 8) & 0xFF;
    new_pattern[2] = (new_enc >> 16) & 0xFF;
    new_pattern[3] = (new_enc >> 24) & 0xFF;

    int count = 0;
    for (size_t i = 0; i + 4 <= size; i++) {
        if (memcmp(data + i, old_pattern, 4) == 0) {
            memcpy(data + i, new_pattern, 4);
            count++;
            printf("  patched arm64 at 0x%zx\n", i);
        }
    }
    return count;
}

static int patch_x86_64_mov_edi(uint8_t *data, size_t size, uint32_t new_timeout_ms) {
    uint8_t old_pattern[] = {0xBF, 0x20, 0x4E, 0x00, 0x00};
    uint8_t new_pattern[] = {0xBF,
        (uint8_t)(new_timeout_ms & 0xFF),
        (uint8_t)((new_timeout_ms >> 8) & 0xFF),
        (uint8_t)((new_timeout_ms >> 16) & 0xFF),
        (uint8_t)((new_timeout_ms >> 24) & 0xFF)};

    int count = 0;
    for (size_t i = 0; i + 5 <= size; i++) {
        if (memcmp(data + i, old_pattern, 5) == 0) {
            memcpy(data + i, new_pattern, 5);
            count++;
            printf("  patched x86_64 mov edi at 0x%zx\n", i);
        }
    }
    return count;
}

static int patch_x86_64_mov_mem(uint8_t *data, size_t size, uint32_t new_timeout_ms) {
    uint8_t old_val[] = {0x20, 0x4E, 0x00, 0x00};
    uint8_t new_val[] = {
        (uint8_t)(new_timeout_ms & 0xFF),
        (uint8_t)((new_timeout_ms >> 8) & 0xFF),
        (uint8_t)((new_timeout_ms >> 16) & 0xFF),
        (uint8_t)((new_timeout_ms >> 24) & 0xFF)};

    int count = 0;
    for (size_t i = 0; i + 6 <= size; i++) {
        if ((data[i] == 0xC7 || data[i] == 0xC6) &&
            memcmp(data + i + 2, old_val, 4) == 0) {
            memcpy(data + i + 2, new_val, 4);
            count++;
            printf("  patched x86_64 mov mem at 0x%zx\n", i);
        }
    }
    return count;
}

int main(int argc, char *argv[]) {
    int timeout_sec = 60;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <checkra1n-binary> [timeout-seconds]\n", argv[0]);
        fprintf(stderr, "Default timeout: 60 seconds (original: 20)\n");
        return 1;
    }

    if (argc >= 3) {
        timeout_sec = atoi(argv[1 + 1]);
        if (timeout_sec < 20 || timeout_sec > 300) {
            fprintf(stderr, "Timeout must be between 20 and 300 seconds\n");
            return 1;
        }
    }

    uint32_t timeout_ms = (uint32_t)timeout_sec * 1000;
    printf("[Lipn0z] Patching download-mode timeout: 20s -> %ds (%u ms)\n",
           timeout_sec, timeout_ms);

    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror("Cannot open file");
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t *data = malloc(size);
    if (!data) {
        fclose(f);
        return 1;
    }
    fread(data, 1, size, f);
    fclose(f);

    int total = 0;

    if (data[0] == 0xCF && data[1] == 0xFA) {
        printf("[Lipn0z] Detected Mach-O (arm64)\n");
        total = patch_arm64(data, size, timeout_ms);
    } else if (data[0] == 0x7F && data[1] == 'E') {
        printf("[Lipn0z] Detected ELF (x86_64)\n");
        total += patch_x86_64_mov_edi(data, size, timeout_ms);
        total += patch_x86_64_mov_mem(data, size, timeout_ms);
    } else {
        fprintf(stderr, "Unknown binary format\n");
        free(data);
        return 1;
    }

    if (total == 0) {
        fprintf(stderr, "[Lipn0z] No timeout patterns found — binary may already be patched\n");
        free(data);
        return 1;
    }

    printf("[Lipn0z] Patched %d timeout location(s)\n", total);

    f = fopen(argv[1], "wb");
    if (!f) {
        perror("Cannot write file");
        free(data);
        return 1;
    }
    fwrite(data, 1, size, f);
    fclose(f);
    free(data);

    printf("[Lipn0z] Done! Timeout is now %d seconds\n", timeout_sec);
    return 0;
}
