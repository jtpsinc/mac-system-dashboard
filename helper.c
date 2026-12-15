// sysdash-helper: reads hardware sensors (SMC) and SSD health (NVMe SMART)
// without administrator access. Read-only: it never writes to the SMC.
//
//   sysdash-helper smc [seconds]   print all sensor readings as JSON (repeat every N s)
//   sysdash-helper nvme            print SSD SMART/health log as JSON
//   sysdash-helper quit <pid> [force]  ask an app to quit (like Cmd-Q), or force quit it
//   sysdash-helper ups [seconds]   print the UPS's own readings (USB HID power device) as JSON
//   sysdash-helper ups-test quick|stop  start a quick battery self-test, or stop one
//
// Build: clang -O2 -o sysdash-helper helper.c -framework IOKit -framework CoreFoundation -framework AppKit
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <IOKit/hid/IOHIDManager.h>
#include <IOKit/hid/IOHIDDevice.h>
#include <mach/mach_time.h>
#include <dlfcn.h>

/* ---------------- SMC ---------------- */
#define KERNEL_INDEX_SMC 2
#define SMC_CMD_READ_BYTES 5
#define SMC_CMD_READ_INDEX 8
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
static void unfourcc(UInt32 v, char *s) { s[0] = v >> 24; s[1] = v >> 16; s[2] = v >> 8; s[3] = v; s[4] = 0; }

static int smc_call(SMCKeyData *in, SMCKeyData *out) {
    size_t sz = sizeof(SMCKeyData);
    return IOConnectCallStructMethod(conn, KERNEL_INDEX_SMC, in, sizeof(SMCKeyData), out, &sz) == kIOReturnSuccess;
}

static int smc_open(void) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
    if (!svc) return 0;
    int ok = IOServiceOpen(svc, mach_task_self(), 0, &conn) == kIOReturnSuccess;
    IOObjectRelease(svc);
    return ok;
}

// Read a key; returns 1 and fills value if it is a numeric type we understand.
static int smc_read(UInt32 key, double *value, char *type) {
    SMCKeyData in = {0}, out = {0};
    in.key = key; in.data8 = SMC_CMD_READ_KEYINFO;
    if (!smc_call(&in, &out) || out.result) return 0;
    UInt32 size = out.keyInfo.dataSize, t = out.keyInfo.dataType;
    unfourcc(t, type);
    in.keyInfo.dataSize = size; in.data8 = SMC_CMD_READ_BYTES;
    memset(&out, 0, sizeof out);
    if (!smc_call(&in, &out) || out.result) return 0;
    unsigned char *b = out.bytes;
    if (!strcmp(type, "sp78") && size == 2) *value = (int16_t)(b[0] << 8 | b[1]) / 256.0;
    else if (!strcmp(type, "fpe2") && size == 2) *value = (b[0] << 8 | b[1]) / 4.0;
    else if (!strcmp(type, "flt ") && size == 4) { float f; memcpy(&f, b, 4); *value = f; }
    else if (!strcmp(type, "ui8 ") && size == 1) *value = b[0];
    else if (!strcmp(type, "ui16") && size == 2) *value = b[0] << 8 | b[1];
    else if (!strcmp(type, "ui32") && size == 4) *value = (UInt32)b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3];
    else if (!strcmp(type, "sp87") && size == 2) *value = (int16_t)(b[0] << 8 | b[1]) / 128.0;
    else if (!strcmp(type, "sp4b") && size == 2) *value = (int16_t)(b[0] << 8 | b[1]) / 2048.0;
    else return 0;
    return 1;
}

static int cmd_smc(int interval) {
    if (!smc_open()) { printf("{\"error\":\"cannot open SMC\"}\n"); return 1; }
    // Enumerate once: keep temperature (T), fan (F), power (P), voltage (V) and current (I) keys
    double n; char type[5];
    UInt32 keys[4096]; int nk = 0;
    if (smc_read(fourcc("#KEY"), &n, type)) {
        for (UInt32 i = 0; i < (UInt32)n && nk < 4096; i++) {
            SMCKeyData in = {0}, out = {0};
            in.data8 = SMC_CMD_READ_INDEX; in.data32 = i;
            if (!smc_call(&in, &out)) continue;
            char k[5]; unfourcc(out.key, k);
            if (strchr("TFPVI", k[0])) keys[nk++] = out.key;
        }
    }
    for (;;) {
        printf("{");
        int first = 1;
        for (int i = 0; i < nk; i++) {
            double v; char k[5];
            if (!smc_read(keys[i], &v, type)) continue;
            unfourcc(keys[i], k);
            // escape nothing: SMC keys are printable ASCII except rare cases; skip those
            int ok = 1; for (int j = 0; j < 4; j++) if (k[j] < 32 || k[j] > 126 || k[j] == '"' || k[j] == '\\') ok = 0;
            if (!ok) continue;
            printf("%s\"%s\":[%.3f,\"%s\"]", first ? "" : ",", k, v, type);
            first = 0;
        }
        printf("}\n");
        fflush(stdout);
        if (interval <= 0) break;
        sleep(interval);
    }
    return 0;
}

/* ---------------- NVMe SMART ---------------- */
// Interface published by Apple's NVMeSMARTLib plug-in (same definitions smartmontools uses).
#define kIONVMeSMARTUserClientTypeID CFUUIDGetConstantUUIDWithBytes(NULL, \
    0xAA, 0x0F, 0xA6, 0xF9, 0xC2, 0xD6, 0x45, 0x7F, 0xB1, 0x0B, 0x59, 0xA1, 0x32, 0x53, 0x29, 0x2F)
#define kIONVMeSMARTInterfaceID CFUUIDGetConstantUUIDWithBytes(NULL, \
    0xCC, 0xD1, 0xDB, 0x19, 0xFD, 0x9A, 0x4D, 0xAF, 0xBF, 0x95, 0x12, 0x45, 0x4B, 0x23, 0x0A, 0xB6)

typedef struct IONVMeSMARTInterface {
    IUNKNOWN_C_GUTS;
    UInt16 version, revision;
    IOReturn (*SMARTReadData)(void *self, void *log);
    IOReturn (*GetIdentifyData)(void *self, void *data, unsigned int ns);
    IOReturn (*GetFieldCounters)(void *self, char *buf);
    IOReturn (*ScheduleBGRefresh)(void *self);
    IOReturn (*GetLogPage)(void *self, void *data, unsigned int id, unsigned int len);
} IONVMeSMARTInterface;

static unsigned long long le128_lo(const unsigned char *p) {  // low 64 bits are plenty
    unsigned long long v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}

static int cmd_nvme(void) {
    io_iterator_t it;
    CFMutableDictionaryRef match = IOServiceMatching("IOService");
    CFDictionarySetValue(match, CFSTR("IOPropertyMatch"),
        (CFDictionaryRef)CFAutorelease(CFDictionaryCreate(NULL, (const void *[]){CFSTR("NVMe SMART Capable")},
            (const void *[]){kCFBooleanTrue}, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks)));
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &it) != kIOReturnSuccess) {
        printf("{\"error\":\"no SMART-capable SSD found\"}\n"); return 1;
    }
    io_service_t svc; int done = 0;
    while (!done && (svc = IOIteratorNext(it))) {
        IOCFPlugInInterface **plugin = NULL; SInt32 score;
        if (IOCreatePlugInInterfaceForService(svc, kIONVMeSMARTUserClientTypeID, kIOCFPlugInInterfaceID,
                                              &plugin, &score) == kIOReturnSuccess && plugin) {
            IONVMeSMARTInterface **smart = NULL;
            (*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIONVMeSMARTInterfaceID), (LPVOID *)&smart);
            if (smart) {
                unsigned char log[512] = {0};
                if ((*smart)->SMARTReadData(smart, log) == kIOReturnSuccess) {
                    int temp_k = log[1] | log[2] << 8;
                    printf("{\"critical_warning\":%d,\"temperature_c\":%d,\"available_spare\":%d,"
                           "\"spare_threshold\":%d,\"percent_used\":%d,\"data_units_read\":%llu,"
                           "\"data_units_written\":%llu,\"host_reads\":%llu,\"host_writes\":%llu,"
                           "\"busy_minutes\":%llu,\"power_cycles\":%llu,\"power_on_hours\":%llu,"
                           "\"unsafe_shutdowns\":%llu,\"media_errors\":%llu,\"error_log_entries\":%llu}\n",
                           log[0], temp_k ? temp_k - 273 : 0, log[3], log[4], log[5],
                           le128_lo(log + 32), le128_lo(log + 48), le128_lo(log + 64), le128_lo(log + 80),
                           le128_lo(log + 96), le128_lo(log + 112), le128_lo(log + 128), le128_lo(log + 144),
                           le128_lo(log + 160), le128_lo(log + 176));
                    done = 1;
                }
                (*smart)->Release(smart);
            }
            IODestroyPlugInInterface(plugin);
        }
        IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    if (!done) { printf("{\"error\":\"SSD did not return health data\"}\n"); return 1; }
    return 0;
}

/* ---------------- UPS (USB HID power device, read-only) ---------------- */
static void json_str(CFTypeRef v) {
    char buf[256] = "";
    if (v && CFGetTypeID(v) == CFStringGetTypeID()) CFStringGetCString(v, buf, sizeof buf, kCFStringEncodingUTF8);
    size_t n = strlen(buf); while (n && buf[n - 1] == ' ') buf[--n] = 0;      // UPSes pad with spaces
    putchar('"');
    for (char *c = buf; *c; c++) { if (*c == '"' || *c == '\\') putchar('\\'); if ((unsigned char)*c >= 32) putchar(*c); }
    putchar('"');
}
static long prop_num(IOHIDDeviceRef d, CFStringRef key) {
    long x = 0; CFTypeRef v = IOHIDDeviceGetProperty(d, key);
    if (v && CFGetTypeID(v) == CFNumberGetTypeID()) CFNumberGetValue(v, kCFNumberLongType, &x);
    return x;
}

static int cmd_ups(int interval) {
    IOHIDManagerRef m = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
    int page = 0x84;
    CFNumberRef pg = CFNumberCreate(NULL, kCFNumberIntType, &page);
    const void *k[] = { CFSTR(kIOHIDPrimaryUsagePageKey) }, *v[] = { pg };
    CFDictionaryRef match = CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    IOHIDManagerSetDeviceMatching(m, match);
    IOHIDManagerOpen(m, kIOHIDOptionsTypeNone);     // shared: macOS keeps using the UPS too
    for (;;) {
        CFSetRef devs = IOHIDManagerCopyDevices(m);
        CFIndex n = devs ? CFSetGetCount(devs) : 0;
        const void *arr[16]; if (n > 16) n = 16;
        if (devs) CFSetGetValues(devs, arr);
        printf("{\"devices\":[");
        for (CFIndex i = 0; i < n; i++) {
            IOHIDDeviceRef d = (IOHIDDeviceRef)arr[i];
            printf("%s{\"product\":", i ? "," : "");
            json_str(IOHIDDeviceGetProperty(d, CFSTR(kIOHIDProductKey)));
            printf(",\"manufacturer\":"); json_str(IOHIDDeviceGetProperty(d, CFSTR(kIOHIDManufacturerKey)));
            printf(",\"serial\":"); json_str(IOHIDDeviceGetProperty(d, CFSTR(kIOHIDSerialNumberKey)));
            printf(",\"vid\":%ld,\"pid\":%ld,\"el\":[", prop_num(d, CFSTR(kIOHIDVendorIDKey)), prop_num(d, CFSTR(kIOHIDProductIDKey)));
            CFArrayRef els = IOHIDDeviceCopyMatchingElements(d, NULL, 0);
            int first = 1;
            for (CFIndex j = 0; els && j < CFArrayGetCount(els); j++) {
                IOHIDElementRef e = (IOHIDElementRef)CFArrayGetValueAtIndex(els, j);
                IOHIDElementType t = IOHIDElementGetType(e);
                uint32_t up = IOHIDElementGetUsagePage(e), u = IOHIDElementGetUsage(e);
                if (t == kIOHIDElementTypeCollection || (up != 0x84 && up != 0x85)) continue;
                IOHIDElementRef par = IOHIDElementGetParent(e);
                IOHIDValueRef val = NULL;
                if (IOHIDDeviceGetValue(d, e, &val) != kIOReturnSuccess || !val) continue;
                printf("%s[%u,%u,%u,%d,%ld,%d,%u]", first ? "" : ",", up, u, par ? IOHIDElementGetUsage(par) : 0, (int)t,
                       (long)IOHIDValueGetIntegerValue(val), (int)IOHIDElementGetUnitExponent(e), IOHIDElementGetUnit(e));
                first = 0;
            }
            if (els) CFRelease(els);
            printf("]}");
        }
        printf("]}\n");
        fflush(stdout);
        if (devs) CFRelease(devs);
        if (interval <= 0) break;
        sleep(interval);
    }
    return 0;
}

// Self-test: writes the HID "Test" feature (Power Device page 0x84, usage 0x58) in the Battery
// collection. 1 = quick test, 3 = stop a running test. Nothing else is ever written.
static int cmd_ups_test(const char *what) {
    long code = !strcmp(what, "quick") ? 1 : !strcmp(what, "stop") ? 3 : 0;
    if (!code) { printf("{\"ok\":false,\"error\":\"bad command\"}\n"); return 2; }
    IOHIDManagerRef m = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
    int page = 0x84;
    CFNumberRef pg = CFNumberCreate(NULL, kCFNumberIntType, &page);
    const void *k[] = { CFSTR(kIOHIDPrimaryUsagePageKey) }, *v[] = { pg };
    IOHIDManagerSetDeviceMatching(m, CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    IOHIDManagerOpen(m, kIOHIDOptionsTypeNone);
    CFSetRef devs = IOHIDManagerCopyDevices(m);
    if (!devs || !CFSetGetCount(devs)) { printf("{\"ok\":false,\"error\":\"no UPS found\"}\n"); return 1; }
    const void *arr[16]; CFSetGetValues(devs, arr);
    IOHIDDeviceRef d = (IOHIDDeviceRef)arr[0];
    CFArrayRef els = IOHIDDeviceCopyMatchingElements(d, NULL, 0);
    IOHIDElementRef target = NULL;
    for (CFIndex j = 0; els && j < CFArrayGetCount(els); j++) {
        IOHIDElementRef e = (IOHIDElementRef)CFArrayGetValueAtIndex(els, j);
        if (IOHIDElementGetType(e) != kIOHIDElementTypeFeature) continue;
        if (IOHIDElementGetUsagePage(e) != 0x84 || IOHIDElementGetUsage(e) != 0x58) continue;
        IOHIDElementRef par = IOHIDElementGetParent(e);
        if (!target || (par && IOHIDElementGetUsage(par) == 0x12)) target = e;   // prefer the Battery collection
    }
    if (!target) { printf("{\"ok\":false,\"error\":\"this UPS has no self-test control\"}\n"); return 1; }
    IOHIDValueRef val = IOHIDValueCreateWithIntegerValue(kCFAllocatorDefault, target, mach_absolute_time(), code);
    IOReturn r = IOHIDDeviceSetValue(d, target, val);
    if (r != kIOReturnSuccess) { printf("{\"ok\":false,\"error\":\"the UPS refused (0x%x)\"}\n", r); return 1; }
    printf("{\"ok\":true}\n");
    return 0;
}

/* ---------------- quit an app ---------------- */
// Apps get a normal quit request (they can ask to save first); other processes get SIGTERM.
// Force quit uses SIGKILL / forceTerminate. Only works on this user's own processes.
static int cmd_quit(pid_t pid, int force) {
    Class cls = objc_getClass("NSRunningApplication");
    id app = cls ? ((id (*)(Class, SEL, pid_t))objc_msgSend)(cls, sel_registerName("runningApplicationWithProcessIdentifier:"), pid) : NULL;
    if (app) {
        BOOL ok = ((BOOL (*)(id, SEL))objc_msgSend)(app, sel_registerName(force ? "forceTerminate" : "terminate"));
        if (ok) { printf("{\"ok\":true,\"app\":true}\n"); return 0; }
    }
    if (kill(pid, force ? SIGKILL : SIGTERM) == 0) { printf("{\"ok\":true,\"app\":false}\n"); return 0; }
    printf("{\"ok\":false,\"error\":\"%s\"}\n", errno == EPERM ? "EPERM" : errno == ESRCH ? "ESRCH" : "other");
    return 1;
}

/* Lock the screen right away, the same as Control-Command-Q, whatever the "require password" setting. */
static int cmd_lock(void) {
    void *h = dlopen("/System/Library/PrivateFrameworks/login.framework/Versions/Current/login", RTLD_LAZY);
    int (*lock)(void) = h ? (int (*)(void))dlsym(h, "SACLockScreenImmediate") : NULL;
    if (!lock) { fprintf(stderr, "lock not available\n"); return 1; }
    return lock() ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "smc")) return cmd_smc(argc >= 3 ? atoi(argv[2]) : 0);
    if (argc >= 2 && !strcmp(argv[1], "nvme")) return cmd_nvme();
    if (argc >= 2 && !strcmp(argv[1], "lock")) return cmd_lock();
    if (argc >= 2 && !strcmp(argv[1], "ups")) return cmd_ups(argc >= 3 ? atoi(argv[2]) : 0);
    if (argc >= 3 && !strcmp(argv[1], "ups-test")) return cmd_ups_test(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "quit")) {
        pid_t pid = (pid_t)atoi(argv[2]);
        if (pid <= 1) return 2;
        return cmd_quit(pid, argc >= 4 && !strcmp(argv[3], "force"));
    }
    fprintf(stderr, "usage: %s smc [seconds] | nvme\n", argv[0]);
    return 2;
}
