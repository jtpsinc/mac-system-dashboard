// sysdash-fan: sets the Mac's fan speed. Writing to the SMC needs root, so this small
// tool is installed root-owned in /usr/local/libexec and allowed through one sudoers rule.
// It accepts only "auto" or a speed in rpm, and never sets a fan below its own minimum
// or above its maximum.
//
//   sysdash-fan auto      hand the fans back to macOS
//   sysdash-fan <rpm>     hold every fan at this speed (clamped to each fan's range)
//
// Build: clang -O2 -o sysdash-fan fanctl.c -framework IOKit
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define KERNEL_INDEX_SMC 2
#define SMC_CMD_READ_BYTES 5
#define SMC_CMD_WRITE_BYTES 6
#define SMC_CMD_READ_KEYINFO 9

typedef struct { char major, minor, build, reserved[1]; UInt16 release; } SMCVers;
typedef struct { UInt16 version, length; UInt32 cpuPLimit, gpuPLimit, memPLimit; } SMCPLimit;
typedef struct { UInt32 dataSize, dataType; char dataAttributes; } SMCKeyInfo;
typedef struct {
    UInt32 key; SMCVers vers; SMCPLimit pLimitData; SMCKeyInfo keyInfo;
    char result, status, data8; UInt32 data32; unsigned char bytes[32];
} SMCKeyData;

static io_connect_t conn;

static UInt32 fourcc(const char *s) { return (UInt32)s[0] << 24 | (UInt32)s[1] << 16 | (UInt32)s[2] << 8 | (UInt32)s[3]; }

static int call(SMCKeyData *in, SMCKeyData *out) {
    size_t sz = sizeof(SMCKeyData);
    return IOConnectCallStructMethod(conn, KERNEL_INDEX_SMC, in, sizeof(SMCKeyData), out, &sz) == kIOReturnSuccess
           && !out->result;
}

static int keyinfo(const char *key, SMCKeyInfo *info) {
    SMCKeyData in = {0}, out = {0};
    in.key = fourcc(key); in.data8 = SMC_CMD_READ_KEYINFO;
    if (!call(&in, &out)) return 0;
    *info = out.keyInfo;
    return 1;
}

static int read_float(const char *key, float *v) {
    SMCKeyInfo info; SMCKeyData in = {0}, out = {0};
    if (!keyinfo(key, &info) || info.dataType != fourcc("flt ") || info.dataSize != 4) return 0;
    in.key = fourcc(key); in.keyInfo.dataSize = 4; in.data8 = SMC_CMD_READ_BYTES;
    if (!call(&in, &out)) return 0;
    memcpy(v, out.bytes, 4);
    return 1;
}

static int write_bytes(const char *key, const void *bytes, UInt32 size) {
    SMCKeyInfo info; SMCKeyData in = {0}, out = {0};
    if (!keyinfo(key, &info) || info.dataSize != size) return 0;
    in.key = fourcc(key); in.keyInfo.dataSize = size; in.data8 = SMC_CMD_WRITE_BYTES;
    memcpy(in.bytes, bytes, size);
    return call(&in, &out);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: sysdash-fan auto | <rpm>\n"); return 2; }
    int automatic = !strcmp(argv[1], "auto");
    char *end; long rpm = strtol(argv[1], &end, 10);
    if (!automatic && (*end || rpm <= 0 || rpm > 20000)) { fprintf(stderr, "bad speed\n"); return 2; }

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
    if (!svc || IOServiceOpen(svc, mach_task_self(), 0, &conn) != kIOReturnSuccess) {
        fprintf(stderr, "cannot open SMC\n"); return 1;
    }
    SMCKeyInfo info; SMCKeyData in = {0}, out = {0};
    int fans = 1;
    if (keyinfo("FNum", &info)) {
        in.key = fourcc("FNum"); in.keyInfo.dataSize = info.dataSize; in.data8 = SMC_CMD_READ_BYTES;
        if (call(&in, &out)) fans = out.bytes[0];
    }
    int failed = 0;
    for (int i = 0; i < fans && i < 10; i++) {
        char md[5], tg[5], mn[5], mx[5];
        snprintf(md, 5, "F%dMd", i); snprintf(tg, 5, "F%dTg", i);
        snprintf(mn, 5, "F%dMn", i); snprintf(mx, 5, "F%dMx", i);
        unsigned char mode = automatic ? 0 : 1;
        if (!automatic) {
            float lo, hi, target = (float)rpm;
            if (!read_float(mn, &lo) || !read_float(mx, &hi)) { failed = 1; continue; }
            if (target < lo) target = lo;
            if (target > hi) target = hi;
            if (!write_bytes(md, &mode, 1) || !write_bytes(tg, &target, 4)) failed = 1;
            else printf("fan %d: %.0f rpm\n", i, target);
        } else {
            if (!write_bytes(md, &mode, 1)) failed = 1;
            else printf("fan %d: automatic\n", i);
        }
    }
    if (failed) fprintf(stderr, "the SMC refused the change (this needs to run as root)\n");
    return failed;
}
