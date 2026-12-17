/* Wave 1029: Deep Audits #32 (CRT/SEH) and #33 (HID/WIC) regressions. The nested active catch blocks (past the
 * old 24) are pinned in tests/cxxeh64.cpp (MSVC-ABI C++ through the builtin handlers, x64 and i386).
 *   - _mbspbrk: a string or set ending in a lone DBCS lead byte stops at the terminator (bug: read past it).
 *   - i386 _abnormal_termination / __intrinsic_abnormal_termination: TRUE in a __finally run by _local_unwind2
 *     (return out of __try) or by an exception unwind, FALSE on fall-through and inside a __try nested in the
 *     __finally (bug: always FALSE).
 *   - _fstat64/_futime64 on an open and a closed descriptor (now under the descriptor lock).
 *   - HID: bad buffers to HidD_GetFeature, HidD_Get/SetConfiguration, DeviceIoControl and WriteFile fail with
 *     ERROR_NOACCESS instead of faulting in the runtime (run with tests/fake_hid.py; skipped without a device).
 *   - WIC BMP encoder: a frame wider than a BMP's LONG width fails Commit with WINCODEC_ERR_IMAGESIZEOUTOFRANGE
 *     (x64; the stride is computed in 64 bits).
 */
#define COBJMACROS
#include <windows.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <wincodec.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/utime.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

static HMODULE crt;
#define CRT(T, name) ((T)(void *)GetProcAddress(crt, name))

/* ---- _mbspbrk: the string and the set end in a lone lead byte right before a no-access page */
static void test_mbspbrk(void)
{
    typedef unsigned char *(__cdecl *pbrk_t)(const unsigned char *, const unsigned char *);
    typedef int (__cdecl *setmbcp_t)(int);
    typedef int (__cdecl *getmbcp_t)(void);
    pbrk_t pbrk = CRT(pbrk_t, "_mbspbrk");
    setmbcp_t setmbcp = CRT(setmbcp_t, "_setmbcp");
    getmbcp_t getmbcp = CRT(getmbcp_t, "_getmbcp");
    CHECK(pbrk && setmbcp && getmbcp, "msvcrt exports");
    if (!pbrk || !setmbcp || !getmbcp) return;
    BYTE *page = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    CHECK(page && VirtualProtect(page + 0x1000, 0x1000, PAGE_NOACCESS, &old), "guard page");
    if (!page) return;
    int cp = getmbcp();
    CHECK(setmbcp(932) == 0, "_setmbcp(932)");
    unsigned char *end = page + 0x1000, *s = end - 4, *set = end - 3;
    memcpy(s, "ab\x81", 4);                           /* "ab" + lone lead byte + NUL: the page's last byte */
    CHECK(pbrk(s, (const unsigned char *)"z") == NULL, "no match: stops at the NUL after the lead byte");
    CHECK(pbrk(s, (const unsigned char *)"b") == s + 1, "a match before the lone lead byte");
    memcpy(set, "z\x81", 3);                          /* a set ending in a lone lead byte matches any character */
    const unsigned char *xy = (const unsigned char *)"xy";
    CHECK(pbrk(xy, set) == xy, "set ending in a lone lead byte");
    const unsigned char *dbcs = (const unsigned char *)"q\x82\xa0r";
    CHECK(pbrk(dbcs, (const unsigned char *)"r") == dbcs + 3, "a double-byte character is skipped whole");
    CHECK(pbrk(dbcs, (const unsigned char *)"\x82\xa0") == dbcs + 1, "a double-byte set member");
    CHECK(pbrk(dbcs, (const unsigned char *)"\xa0") == NULL, "a trail byte alone does not match");
    setmbcp(cp);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- _fstat64 / _futime64 */
static void test_fd_stat(void)
{
    typedef int (__cdecl *open_t)(const char *, int, ...);
    typedef int (__cdecl *close_t)(int);
    typedef int (__cdecl *fstat_t)(int, struct __stat64 *);
    typedef int (__cdecl *futime_t)(int, struct __utimbuf64 *);
    typedef int *(__cdecl *errno_t_)(void);
    open_t c_open = CRT(open_t, "_open");
    close_t c_close = CRT(close_t, "_close");
    fstat_t c_fstat = CRT(fstat_t, "_fstat64");
    futime_t c_futime = CRT(futime_t, "_futime64");
    errno_t_ c_errno = CRT(errno_t_, "_errno");
    CHECK(c_open && c_close && c_fstat && c_futime && c_errno, "msvcrt exports");
    if (!c_open || !c_close || !c_fstat || !c_futime || !c_errno) return;
    int fd = c_open("wave_1029.tmp", 0x0100 /* _O_CREAT */ | 0x0002 /* _O_RDWR */ | 0x8000 /* _O_BINARY */, 0x0180);
    CHECK(fd >= 0, "_open");
    if (fd < 0) return;
    struct __utimbuf64 t = { 1000000000, 1000000123 };
    CHECK(c_futime(fd, &t) == 0, "_futime64 on an open descriptor");
    struct __stat64 st;
    memset(&st, 0, sizeof st);
    CHECK(c_fstat(fd, &st) == 0 && st.st_mtime == 1000000123 && (st.st_mode & 0x8000), "_fstat64: mtime %lld mode %#x",
          (long long)st.st_mtime, st.st_mode);
    CHECK(c_close(fd) == 0, "_close");
    *c_errno() = 0;
    CHECK(c_fstat(fd, &st) == -1 && *c_errno() == EBADF, "_fstat64 on a closed descriptor: errno %d", *c_errno());
    *c_errno() = 0;
    CHECK(c_futime(fd, &t) == -1 && *c_errno() == EBADF, "_futime64 on a closed descriptor: errno %d", *c_errno());
    DeleteFileA("wave_1029.tmp");
}

/* ---- AbnormalTermination: msvcrt's x86 SEH frames built by hand (VC6 layout, src/msvcrt_eh32.cpp) */
#ifdef __i386__
typedef struct { int prev; void *filter; void *handler; } scope_entry;
typedef struct seh3_frame { void *next; void *handler; const scope_entry *scopetable; int trylevel; DWORD ebp; } seh3_frame;
typedef int (__cdecl *abn_t)(void);
static abn_t p_abn, p_iabn;
static volatile int g_ab = -1, g_ab2 = -1, g_inner = -1, g_after = -1;
static seh3_frame *volatile g_frame;
static void *seh_head(void) { void *p; __asm__ volatile("movl %%fs:0, %0" : "=r"(p)); return p; }
static void seh_set(void *p) { __asm__ volatile("movl %0, %%fs:0" :: "r"(p) : "memory"); }
static void fin_plain(void) { g_ab = p_abn(); g_ab2 = p_iabn(); }
/* a __try at level 1 nested inside the __finally of level 0 */
static void fin_nested(void)
{
    int lvl = g_frame->trylevel;
    g_frame->trylevel = 1;
    g_inner = p_abn();
    g_frame->trylevel = lvl;
    g_after = p_abn();
}
static EXCEPTION_DISPOSITION __cdecl pass_handler(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { return ExceptionContinueSearch; }

static void test_abnormal(void)
{
    typedef void (__cdecl *lu2_t)(seh3_frame *, int);
    lu2_t lu2 = CRT(lu2_t, "_local_unwind2");
    void *eh3 = (void *)GetProcAddress(crt, "_except_handler3");
    p_abn = CRT(abn_t, "_abnormal_termination");
    p_iabn = CRT(abn_t, "__intrinsic_abnormal_termination");
    CHECK(lu2 && eh3 && p_abn && p_iabn, "msvcrt exports");
    if (!lu2 || !eh3 || !p_abn || !p_iabn) return;
    CHECK(p_abn() == 0 && p_iabn() == 0, "outside a __finally");

    /* the outer record above the frame: the target of the exception unwind below */
    struct { seh3_frame f; EXCEPTION_REGISTRATION_RECORD outer; } s;
    scope_entry table[2] = { { -1, NULL, (void *)fin_plain }, { -1, NULL, NULL } };
    memset(&s, 0, sizeof s);
    s.f.handler = eh3; s.f.scopetable = table; g_frame = &s.f;
    void *head = seh_head();

    /* return out of the __try: the compiler calls _local_unwind2 */
    s.f.next = head; s.f.trylevel = 0; seh_set(&s.f);
    g_ab = g_ab2 = -1;
    lu2(&s.f, -1);
    seh_set(head);
    CHECK(g_ab == 1 && g_ab2 == 1 && s.f.trylevel == -1, "_local_unwind2: %d %d level %d", g_ab, g_ab2, s.f.trylevel);
    CHECK(p_abn() == 0, "after _local_unwind2");

    /* fall-through: the function sets the outer level and calls the __finally itself */
    s.f.next = head; s.f.trylevel = -1; seh_set(&s.f);
    g_ab = g_ab2 = -1;
    fin_plain();
    seh_set(head);
    CHECK(g_ab == 0 && g_ab2 == 0, "fall-through: %d %d", g_ab, g_ab2);

    /* an exception caught further out: RtlUnwind runs the frame's handler, which runs the __finally */
    s.outer.Next = head; s.outer.Handler = (void *)pass_handler;
    s.f.next = &s.outer; s.f.trylevel = 0; seh_set(&s.f);
    g_ab = g_ab2 = -1;
    RtlUnwind(&s.outer, NULL, NULL, 0);
    CHECK(seh_head() == &s.outer, "RtlUnwind left the chain at the target");
    seh_set(head);
    CHECK(g_ab == 1 && g_ab2 == 1 && s.f.trylevel == -1, "exception unwind: %d %d level %d", g_ab, g_ab2, s.f.trylevel);

    /* a __try nested in the __finally: FALSE inside it, TRUE again after it */
    table[0].handler = (void *)fin_nested;
    s.f.next = head; s.f.trylevel = 0; seh_set(&s.f);
    lu2(&s.f, -1);
    seh_set(head);
    CHECK(g_inner == 0 && g_after == 1, "nested __try in the __finally: %d %d", g_inner, g_after);
}
#else
static void test_abnormal(void)
{
    typedef int (__cdecl *abn_t)(void);
    abn_t p_iabn = CRT(abn_t, "__intrinsic_abnormal_termination");
    CHECK(p_iabn && p_iabn() == 0, "x64 __intrinsic_abnormal_termination");   /* x64: the funclet's argument instead */
}
#endif

/* ---- HID: bad caller buffers */
static HANDLE open_hid(void)
{
    GUID g;
    HidD_GetHidGuid(&g);
    for (int i = 0; i < 100; i++) {
        HDEVINFO set = SetupDiGetClassDevsW(&g, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        SP_DEVICE_INTERFACE_DATA ifd;
        ifd.cbSize = sizeof ifd;
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        det->cbSize = sizeof *det;
        BOOL ok = set != INVALID_HANDLE_VALUE && SetupDiEnumDeviceInterfaces(set, NULL, &g, 0, &ifd) &&
                  SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL);
        if (set != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(set);
        if (ok) return CreateFileW(det->DevicePath, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
        if (!GetEnvironmentVariableA("TITANIA_HID_ROOT", NULL, 0)) break;   /* no fake devices coming up */
        Sleep(50);
    }
    return INVALID_HANDLE_VALUE;
}
static void test_hid(void)
{
    HANDLE h = open_hid();
    if (h == INVALID_HANDLE_VALUE) { printf("skip: no HID device\n"); return; }
    void *bad = (void *)0x10;
    DWORD n = 0;
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetFeature(h, bad, 64) && GetLastError() == ERROR_NOACCESS, "HidD_GetFeature: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!HidD_SetFeature(h, bad, 64) && GetLastError() == ERROR_NOACCESS, "HidD_SetFeature: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetConfiguration(h, bad, sizeof(HIDD_CONFIGURATION)) && GetLastError() == ERROR_NOACCESS, "HidD_GetConfiguration: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!HidD_SetConfiguration(h, bad, sizeof(HIDD_CONFIGURATION)) && GetLastError() == ERROR_NOACCESS, "HidD_SetConfiguration: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetProductString(h, bad, 256) && GetLastError() == ERROR_NOACCESS, "HidD_GetProductString: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x000b0193 /* IOCTL_HID_GET_COLLECTION_DESCRIPTOR */, NULL, 0, bad, 4096, &n, NULL) &&
          GetLastError() == ERROR_NOACCESS, "IOCTL_HID_GET_COLLECTION_DESCRIPTOR: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x000b01a4 /* IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS */, bad, 4, NULL, 0, &n, NULL) &&
          GetLastError() == ERROR_NOACCESS, "IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(h, bad, 2, &n, NULL) && GetLastError() == ERROR_NOACCESS, "WriteFile: %lu", GetLastError());
    /* the same calls with good buffers still work */
    HIDD_CONFIGURATION cfg;
    memset(&cfg, 0, sizeof cfg);
    CHECK(HidD_GetConfiguration(h, &cfg, sizeof cfg) && cfg.size == 8 && cfg.RingBufferSize >= 2, "HidD_GetConfiguration");
    CHECK(HidD_SetConfiguration(h, &cfg, sizeof cfg), "HidD_SetConfiguration: %lu", GetLastError());
    ULONG nb = 0;
    CHECK(HidD_GetNumInputBuffers(h, &nb) && nb == cfg.RingBufferSize, "HidD_GetNumInputBuffers %lu", nb);
    BYTE desc[4096];
    CHECK(DeviceIoControl(h, 0x000b0193, NULL, 0, desc, sizeof desc, &n, NULL) && n > 0, "collection descriptor: %lu", GetLastError());
    SetLastError(0xdeadbeef);   /* a missing buffer keeps its own error */
    CHECK(!HidD_GetFeature(h, NULL, 0) && GetLastError() == ERROR_INVALID_USER_BUFFER, "HidD_GetFeature(NULL): %lu", GetLastError());
    CloseHandle(h);
}

/* ---- WIC BMP encoder: a frame wider than LONG_MAX (1 bpp: a 256 MiB row) */
static void test_wic_bmp(void)
{
#ifdef _WIN64
    IWICImagingFactory *f = NULL;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&f);
    CHECK(SUCCEEDED(hr), "WIC factory %#lx", hr);
    if (FAILED(hr)) return;
    IWICBitmapEncoder *enc = NULL;
    IWICBitmapFrameEncode *fr = NULL;
    IWICPalette *pal = NULL;
    IStream *st = NULL;
    const UINT w = 0x80000020u;
    const UINT rb = (w + 7) / 8;
    BYTE *row = VirtualAlloc(NULL, rb, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);   /* untouched zero pages */
    CHECK(row != NULL, "row");
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st)), "stream");
    CHECK(SUCCEEDED(IWICImagingFactory_CreateEncoder(f, &GUID_ContainerFormatBmp, NULL, &enc)), "BMP encoder");
    CHECK(SUCCEEDED(IWICBitmapEncoder_Initialize(enc, st, WICBitmapEncoderNoCache)), "Initialize");
    CHECK(SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fr, NULL)), "CreateNewFrame");
    CHECK(SUCCEEDED(IWICBitmapFrameEncode_Initialize(fr, NULL)), "frame Initialize");
    WICPixelFormatGUID pf = GUID_WICPixelFormat1bppIndexed;
    CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetSize(fr, w, 1)), "SetSize");
    CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetPixelFormat(fr, &pf)) && IsEqualGUID(&pf, &GUID_WICPixelFormat1bppIndexed), "SetPixelFormat");
    CHECK(SUCCEEDED(IWICImagingFactory_CreatePalette(f, &pal)) && SUCCEEDED(IWICPalette_InitializePredefined(pal, WICBitmapPaletteTypeFixedBW, FALSE)), "palette");
    CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetPalette(fr, pal)), "SetPalette");
    hr = row ? IWICBitmapFrameEncode_WritePixels(fr, 1, rb, rb, row) : E_OUTOFMEMORY;
    if (hr == E_OUTOFMEMORY) printf("skip: no memory for a %u-byte row\n", rb);
    else {
        CHECK(hr == S_OK, "WritePixels %#lx", hr);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_Commit(fr)), "frame Commit");
        hr = IWICBitmapEncoder_Commit(enc);
        CHECK(hr == WINCODEC_ERR_IMAGESIZEOUTOFRANGE, "encoder Commit %#lx", hr);
    }
    if (row) VirtualFree(row, 0, MEM_RELEASE);
    if (pal) IWICPalette_Release(pal);
    if (fr) IWICBitmapFrameEncode_Release(fr);
    if (enc) IWICBitmapEncoder_Release(enc);
    if (st) IStream_Release(st);
    IWICImagingFactory_Release(f);
    CoUninitialize();
#endif
}

int main(void)
{
    crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "msvcrt.dll");
    if (!crt) return 1;
    test_mbspbrk();
    test_fd_stat();
    test_abnormal();
    test_hid();
    test_wic_bmp();
    if (g_fail) { printf("WAVE_1029 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1029 OK\n");
    return 0;
}
