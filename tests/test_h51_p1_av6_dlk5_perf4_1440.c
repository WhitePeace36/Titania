/* Regression test for Bug Hunt 51 P1 wave (H51-DLK-05/06/07/08, H51-PRF-04/05/08, H51-AV-06, H51-ABI-05). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; } DUMMYUNIONNAME;
    ULONG_PTR Information;
} IOSB_;

#define STATUS_SUCCESS_            ((NTSTATUS)0x00000000)
#define STATUS_ACCESS_DENIED_      ((NTSTATUS)0xC0000022)
#define STATUS_PRIVILEGE_NOT_HELD_ ((NTSTATUS)0xC0000061)
#define OBJ_PERMANENT_             0x00000010u
#define ACCESS_SYSTEM_SECURITY_    0x01000000u
#define DIR_ALL_ACCESS_            0x000F000Fu
#define TIMER_ALL_ACCESS_          0x001F0003u

typedef NTSTATUS (WINAPI *fn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PVOID, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *fn_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *fn_NtCreatePrivateNamespace)(HANDLE *, ULONG, const OA_ *, const void *);
typedef NTSTATUS (WINAPI *fn_NtOpenPrivateNamespace)(HANDLE *, ULONG, const OA_ *, const void *);
typedef NTSTATUS (WINAPI *fn_NtDeletePrivateNamespace)(HANDLE);
typedef NTSTATUS (WINAPI *fn_NtCreateTimer2)(HANDLE *, PVOID, const OA_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtGetNlsSectionPtr)(ULONG, ULONG, PVOID, PVOID *, SIZE_T *);
typedef NTSTATUS (WINAPI *fn_RtlRegisterSecureMemoryCacheCallback)(PVOID);
typedef NTSTATUS (WINAPI *fn_RtlDeregisterSecureMemoryCacheCallback)(PVOID);
typedef BOOLEAN  (WINAPI *fn_RtlSetUserValueHeap)(HANDLE, ULONG, PVOID, PVOID);
typedef BOOLEAN  (WINAPI *fn_RtlSetUserFlagsHeap)(HANDLE, ULONG, PVOID, ULONG, ULONG);
typedef BOOLEAN  (WINAPI *fn_RtlGetUserInfoHeap)(HANDLE, ULONG, PVOID, PVOID *, ULONG *);

/* ---- 1. H51-DLK-05 + H51-DLK-06: RetireObjPin TLS freelist + NtReadFile/NtWriteFile probe window ---- */
struct io_worker_arg {
    fn_NtWriteFile pWrite;
    fn_NtReadFile  pRead;
    WCHAR path[MAX_PATH];
    int iters;
    int ok;
};

static DWORD WINAPI io_worker_proc(LPVOID param)
{
    struct io_worker_arg *a = (struct io_worker_arg *)param;
    HANDLE hf = CreateFileW(a->path, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { a->ok = 0; return 1; }
    char buf[64], rbuf[64];
    memset(buf, 0x5A, sizeof buf);
    for (int i = 0; i < a->iters; i++) {
        IOSB_ iosb = { { 0 }, 0 };
        LARGE_INTEGER off;
        off.QuadPart = 0;
        NTSTATUS st = a->pWrite(hf, NULL, NULL, NULL, &iosb, buf, sizeof buf, &off, NULL);
        if (st != STATUS_SUCCESS_ || iosb.Information != sizeof buf) { CloseHandle(hf); a->ok = 0; return 2; }
        /* Also hit the regular fast path (off == NULL) */
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        memset(rbuf, 0, sizeof rbuf);
        st = a->pRead(hf, NULL, NULL, NULL, &iosb, rbuf, sizeof rbuf, NULL, NULL);
        if (st != STATUS_SUCCESS_ || iosb.Information != sizeof rbuf || memcmp(buf, rbuf, sizeof buf) != 0) {
            CloseHandle(hf);
            a->ok = 0;
            return 3;
        }
        /* Zero-length fast path */
        st = a->pWrite(hf, NULL, NULL, NULL, &iosb, buf, 0, NULL, NULL);
        if (st != STATUS_SUCCESS_ || iosb.Information != 0) { CloseHandle(hf); a->ok = 0; return 4; }
    }
    /* Probe failure path must release object ref cleanly (no FD leak). */
    IOSB_ bad_iosb = { { 0 }, 0 };
    NTSTATUS bst = a->pWrite(hf, NULL, NULL, NULL, &bad_iosb, (const void *)(uintptr_t)0x1000, 64, NULL, NULL);
    if (bst >= 0) { CloseHandle(hf); a->ok = 0; return 5; }
    bst = a->pRead(hf, NULL, NULL, NULL, &bad_iosb, (void *)(uintptr_t)0x1000, 64, NULL, NULL);
    if (bst >= 0) { CloseHandle(hf); a->ok = 0; return 6; }
    CloseHandle(hf);
    DeleteFileW(a->path);
    a->ok = 1;
    return 0;
}

static void test_file_retire_tls_and_probes(HMODULE nt)
{
    fn_NtWriteFile pWrite = (fn_NtWriteFile)(void *)GetProcAddress(nt, "NtWriteFile");
    fn_NtReadFile  pRead  = (fn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
    CHECK(pWrite && pRead, "NtWriteFile/NtReadFile resolved");
    if (!pWrite || !pRead) return;

    WCHAR tmpdir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();

    /* Run 12 short-lived threads in 2 waves to exercise TLS freelist alloc/free + thread-exit drain */
    for (int wave = 0; wave < 2; wave++) {
        HANDLE th[6];
        struct io_worker_arg args[6];
        for (int i = 0; i < 6; i++) {
            args[i].pWrite = pWrite;
            args[i].pRead = pRead;
            args[i].iters = 40;
            args[i].ok = 0;
            swprintf(args[i].path, MAX_PATH, L"%sh51_io_%lu_%d_%d.tmp", tmpdir, (unsigned long)pid, wave, i);
            th[i] = CreateThread(NULL, 0, io_worker_proc, &args[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread wave=%d i=%d", wave, i);
        }
        WaitForMultipleObjects(6, th, TRUE, 15000);
        for (int i = 0; i < 6; i++) {
            CHECK(args[i].ok == 1, "io_worker wave=%d i=%d ok=%d", wave, i, args[i].ok);
            if (th[i]) CloseHandle(th[i]);
        }
    }
}

/* ---- 2. H51-PRF-05: Atom & Directory fast paths ---- */
static void test_atom_and_dirs(void)
{
    ATOM a_ascii = AddAtomW(L"H51_AsciiAtom_Test");
    CHECK(a_ascii >= 0xC000, "AddAtomW ASCII");
    WCHAR wbuf[128];
    UINT wn = GetAtomNameW(a_ascii, wbuf, 128);
    CHECK(wn == 18 && wcscmp(wbuf, L"H51_AsciiAtom_Test") == 0, "GetAtomNameW ASCII wn=%u", wn);
    char abuf[128];
    UINT an = GetAtomNameA(a_ascii, abuf, 128);
    CHECK(an == 18 && strcmp(abuf, "H51_AsciiAtom_Test") == 0, "GetAtomNameA ASCII an=%u", an);
    /* Truncation & error checks */
    UINT an_trunc = GetAtomNameA(a_ascii, abuf, 5);
    CHECK(an_trunc == 4 && strcmp(abuf, "H51_") == 0, "GetAtomNameA trunc=%u", an_trunc);
    SetLastError(0);
    CHECK(GetAtomNameA(a_ascii, abuf, 1) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetAtomNameA count=1");
    SetLastError(0);
    CHECK(GetAtomNameW(a_ascii, wbuf, 0) == 0 && GetLastError() == ERROR_MORE_DATA, "GetAtomNameW count=0");
    /* Non-ASCII path */
    WCHAR non_ascii[] = { 'H', '5', '1', 0x00E9, 0 };
    ATOM a_utf = AddAtomW(non_ascii);
    CHECK(a_utf >= 0xC000, "AddAtomW non-ASCII");
    memset(abuf, 0, sizeof abuf);
    UINT an_utf = GetAtomNameA(a_utf, abuf, 128);
    CHECK(an_utf >= 4 && memcmp(abuf, "H51", 3) == 0, "GetAtomNameA non-ASCII an=%u", an_utf);
    DeleteAtom(a_ascii);
    DeleteAtom(a_utf);

    /* GetWindowsDirectory / GetSystemDirectory / GetSystemWindowsDirectory */
    WCHAR dw[MAX_PATH];
    char da[MAX_PATH];
    UINT lw = GetWindowsDirectoryW(dw, MAX_PATH);
    UINT la = GetWindowsDirectoryA(da, MAX_PATH);
    CHECK(lw > 0 && la == lw && GetWindowsDirectoryW(NULL, 0) == lw + 1, "GetWindowsDirectory W/A lw=%u la=%u", lw, la);
    lw = GetSystemDirectoryW(dw, MAX_PATH);
    la = GetSystemDirectoryA(da, MAX_PATH);
    CHECK(lw > 0 && la == lw && GetSystemDirectoryA(NULL, 0) == la + 1, "GetSystemDirectory W/A lw=%u la=%u", lw, la);
    lw = GetSystemWindowsDirectoryW(dw, MAX_PATH);
    la = GetSystemWindowsDirectoryA(da, MAX_PATH);
    CHECK(lw > 0 && la == lw && GetSystemWindowsDirectoryW(NULL, 0) == lw + 1, "GetSystemWindowsDirectory W/A lw=%u la=%u", lw, la);
}

/* ---- 3. H51-ABI-05: NtCreatePrivateNamespace & NtCreateTimer2 privilege / access precedence ---- */
static void test_abi_priv_and_access(HMODULE nt)
{
    fn_NtCreatePrivateNamespace pCreatePns = (fn_NtCreatePrivateNamespace)(void *)GetProcAddress(nt, "NtCreatePrivateNamespace");
    fn_NtOpenPrivateNamespace   pOpenPns   = (fn_NtOpenPrivateNamespace)(void *)GetProcAddress(nt, "NtOpenPrivateNamespace");
    fn_NtDeletePrivateNamespace pDeletePns = (fn_NtDeletePrivateNamespace)(void *)GetProcAddress(nt, "NtDeletePrivateNamespace");
    fn_NtCreateTimer2           pCreateT2  = (fn_NtCreateTimer2)(void *)GetProcAddress(nt, "NtCreateTimer2");
    CHECK(pCreatePns && pOpenPns && pDeletePns && pCreateT2, "ABI-05 exports resolved");
    if (!pCreatePns || !pCreateT2) return;

    /* NtCreateTimer2: invalid/reserved access beats SeSecurityPrivilege; OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD */
    {
        HANDLE h = NULL;
        NTSTATUS st = pCreateT2(&h, NULL, NULL, 0, ACCESS_SYSTEM_SECURITY_ | 0x04000000u);
        CHECK(st == STATUS_ACCESS_DENIED_ && !h, "NtCreateTimer2 reserved|SACL st=0x%08lx", (unsigned long)st);
        st = pCreateT2(&h, NULL, NULL, 0, ACCESS_SYSTEM_SECURITY_ | 0x00000004u);
        CHECK(st == STATUS_ACCESS_DENIED_ && !h, "NtCreateTimer2 invalid_spec|SACL st=0x%08lx", (unsigned long)st);
        st = pCreateT2(&h, NULL, NULL, 0, ACCESS_SYSTEM_SECURITY_);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD_ && !h, "NtCreateTimer2 pure SACL st=0x%08lx", (unsigned long)st);
        OA_ oa = { sizeof oa, NULL, NULL, OBJ_PERMANENT_, NULL, NULL };
        st = pCreateT2(&h, NULL, &oa, 0, TIMER_ALL_ACCESS_);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD_ && !h, "NtCreateTimer2 OBJ_PERMANENT st=0x%08lx", (unsigned long)st);
        st = pCreateT2(&h, NULL, NULL, 0, TIMER_ALL_ACCESS_);
        CHECK(st == STATUS_SUCCESS_ && h != NULL, "NtCreateTimer2 valid st=0x%08lx", (unsigned long)st);
        if (h) CloseHandle(h);
    }

    /* NtCreatePrivateNamespace: OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD; invalid access beats SeSecurityPrivilege */
    {
        WCHAR bdname[64];
        swprintf(bdname, 64, L"H51BD_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE bd = CreateBoundaryDescriptorW(bdname, 0);
        CHECK(bd != NULL, "CreateBoundaryDescriptorW");
        if (bd) {
            SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
            PSID world_sid = NULL;
            if (AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid)) {
                CHECK(AddSIDToBoundaryDescriptor(&bd, world_sid), "AddSIDToBoundaryDescriptor");
                OA_ oa_perm = { sizeof oa_perm, NULL, NULL, OBJ_PERMANENT_, NULL, NULL };
                HANDLE h = NULL;
                NTSTATUS st = pCreatePns(&h, DIR_ALL_ACCESS_, &oa_perm, bd);
                CHECK(st == STATUS_PRIVILEGE_NOT_HELD_ && !h, "NtCreatePrivateNamespace OBJ_PERMANENT st=0x%08lx", (unsigned long)st);
                OA_ oa = { sizeof oa, NULL, NULL, 0, NULL, NULL };
                st = pCreatePns(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa, bd);
                CHECK(st == STATUS_ACCESS_DENIED_ && !h, "NtCreatePrivateNamespace reserved|SACL st=0x%08lx", (unsigned long)st);
                st = pCreatePns(&h, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE, &oa, bd);
                CHECK(st == STATUS_ACCESS_DENIED_ && !h, "NtCreatePrivateNamespace SYNCHRONIZE|SACL st=0x%08lx", (unsigned long)st);
                st = pCreatePns(&h, ACCESS_SYSTEM_SECURITY_, &oa, bd);
                CHECK(st == STATUS_PRIVILEGE_NOT_HELD_ && !h, "NtCreatePrivateNamespace pure SACL st=0x%08lx", (unsigned long)st);
                st = pCreatePns(&h, DIR_ALL_ACCESS_, &oa, bd);
                CHECK(st == STATUS_SUCCESS_ && h != NULL, "NtCreatePrivateNamespace valid st=0x%08lx", (unsigned long)st);
                if (h) { pDeletePns(h); CloseHandle(h); }
                FreeSid(world_sid);
            }
            DeleteBoundaryDescriptor(bd);
        }
    }
}

/* ---- 4. H51-PRF-04: mscms cached LUT precision & clamping ---- */
typedef struct { DWORD dwType; PVOID pProfileData; DWORD cbDataSize; } PROFILE_;
typedef struct { WORD red, green, blue; } RGBCOLOR_;
typedef union { RGBCOLOR_ rgb; struct { DWORD reserved1; void *reserved2; } pad; } COLOR_;
typedef HANDLE (WINAPI *fn_OpenColorProfileA)(PROFILE_ *, DWORD, DWORD, DWORD);
typedef BOOL   (WINAPI *fn_CloseColorProfile)(HANDLE);
typedef HANDLE (WINAPI *fn_CreateMultiProfileTransform)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD);
typedef BOOL   (WINAPI *fn_DeleteColorTransform)(HANDLE);
typedef BOOL   (WINAPI *fn_TranslateBitmapBits)(HANDLE, PVOID, DWORD, DWORD, DWORD, DWORD, PVOID, DWORD, DWORD, PVOID, LPARAM);
typedef BOOL   (WINAPI *fn_TranslateColors)(HANDLE, COLOR_ *, DWORD, DWORD, COLOR_ *, DWORD);

static void wbe32(BYTE *p, uint32_t v) { p[0]=(BYTE)(v>>24); p[1]=(BYTE)(v>>16); p[2]=(BYTE)(v>>8); p[3]=(BYTE)v; }
static void wbe16(BYTE *p, uint16_t v) { p[0]=(BYTE)(v>>8); p[1]=(BYTE)v; }

static size_t build_gamma_icc(BYTE *p, uint16_t gamma_u8f8)
{
    memset(p, 0, 356);
    wbe32(p + 0, 356);
    memcpy(p + 8, "\x02\x10\x00\x00mntrRGB XYZ ", 16);
    memcpy(p + 36, "acsp", 4);
    wbe32(p + 68, 0x0000F6D6u); wbe32(p + 72, 0x00010000u); wbe32(p + 76, 0x0000D32Du);
    wbe32(p + 128, 7);
    const char *tags[7] = { "wtpt", "rXYZ", "gXYZ", "bXYZ", "rTRC", "gTRC", "bTRC" };
    const uint32_t offs[7] = { 216, 236, 256, 276, 296, 312, 328 };
    const uint32_t szs[7]  = { 20,  20,  20,  20,  14,  14,  14 };
    for (int i = 0; i < 7; i++) {
        memcpy(p + 132 + i * 12, tags[i], 4);
        wbe32(p + 132 + i * 12 + 4, offs[i]);
        wbe32(p + 132 + i * 12 + 8, szs[i]);
    }
    memcpy(p + 216, "XYZ ", 4); wbe32(p + 224, 0x0000F351u); wbe32(p + 228, 0x00010000u); wbe32(p + 232, 0x000116CCu);
    memcpy(p + 236, "XYZ ", 4); wbe32(p + 244, 0x00006FA2u); wbe32(p + 248, 0x000038F5u); wbe32(p + 252, 0x00000390u);
    memcpy(p + 256, "XYZ ", 4); wbe32(p + 264, 0x00006299u); wbe32(p + 268, 0x0000B785u); wbe32(p + 272, 0x000018DAu);
    memcpy(p + 276, "XYZ ", 4); wbe32(p + 284, 0x000024A0u); wbe32(p + 288, 0x00000F84u); wbe32(p + 292, 0x0000B6CFu);
    for (int i = 0; i < 3; i++) {
        BYTE *q = p + 296 + i * 16;
        memcpy(q, "curv", 4);
        wbe32(q + 8, 1);
        wbe16(q + 12, gamma_u8f8);
    }
    return 356;
}

static void test_mscms_lut(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "LoadLibraryA(mscms.dll)");
    if (!m) return;
    fn_OpenColorProfileA pOpen = (fn_OpenColorProfileA)(void *)GetProcAddress(m, "OpenColorProfileA");
    fn_CloseColorProfile pClose = (fn_CloseColorProfile)(void *)GetProcAddress(m, "CloseColorProfile");
    fn_CreateMultiProfileTransform pCreate = (fn_CreateMultiProfileTransform)(void *)GetProcAddress(m, "CreateMultiProfileTransform");
    fn_DeleteColorTransform pDel = (fn_DeleteColorTransform)(void *)GetProcAddress(m, "DeleteColorTransform");
    fn_TranslateBitmapBits pTransBm = (fn_TranslateBitmapBits)(void *)GetProcAddress(m, "TranslateBitmapBits");
    fn_TranslateColors pTransCol = (fn_TranslateColors)(void *)GetProcAddress(m, "TranslateColors");
    CHECK(pOpen && pClose && pCreate && pDel && pTransBm && pTransCol, "mscms exports");
    if (!pOpen || !pCreate || !pTransBm || !pTransCol) return;

    BYTE icc22[356], icc10[356];
    build_gamma_icc(icc22, 563); /* ~2.2 */
    build_gamma_icc(icc10, 256); /* 1.0 (linear) */
    PROFILE_ pr1 = { 2 /* PROFILE_MEMBUFFER */, icc22, sizeof icc22 };
    PROFILE_ pr2 = { 2 /* PROFILE_MEMBUFFER */, icc10, sizeof icc10 };
    HANDLE hp1 = pOpen(&pr1, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
    HANDLE hp2 = pOpen(&pr2, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
    CHECK(hp1 && hp2, "OpenColorProfileA");
    if (hp1 && hp2) {
        HANDLE profs[2] = { hp1, hp2 };
        DWORD intents[1] = { 0 };
        HANDLE tr = pCreate(profs, 2, intents, 1, 0, 0);
        CHECK(tr != NULL, "CreateMultiProfileTransform");
        if (tr) {
            /* Full 0..255 ramp: gamma 2.2 -> linear 1.0 must match pow(v/255, 563/256)*255 within 1 LSB */
            BYTE src[256 * 3], dst[256 * 3];
            for (int i = 0; i < 256; i++) {
                src[i * 3 + 0] = (BYTE)i;
                src[i * 3 + 1] = (BYTE)i;
                src[i * 3 + 2] = (BYTE)i;
            }
            CHECK(pTransBm(tr, src, 0x0002 /* BM_RGBTRIPLETS */, 256, 1, 0, dst, 0x0002, 0, NULL, 0),
                  "TranslateBitmapBits gamma2.2->1.0");
            double g = 563.0 / 256.0;
            int max_err = 0;
            for (int i = 0; i < 256; i++) {
                int exp = (int)floor(pow(i / 255.0, g) * 255.0 + 0.5);
                int err = abs((int)dst[i * 3 + 0] - exp);
                if (err > max_err) max_err = err;
            }
            CHECK(max_err <= 1 && dst[0] == 0 && dst[255 * 3] == 255,
                  "mscms LUT ramp accuracy max_err=%d dst[0]=%u dst[255]=%u", max_err, dst[0], dst[255 * 3]);

            /* TranslateColors 16-bit check */
            COLOR_ cin[3] = { {{ 0, 0, 0 }}, {{ 32768, 32768, 32768 }}, {{ 65535, 65535, 65535 }} };
            COLOR_ cout[3];
            memset(cout, 0, sizeof cout);
            CHECK(pTransCol(tr, cin, 3, 2 /* COLOR_RGB */, cout, 2), "TranslateColors");
            int exp_mid = (int)floor(pow(32768.0 / 65535.0, g) * 65535.0 + 0.5);
            CHECK(cout[0].rgb.red == 0 && cout[2].rgb.red == 65535 && abs((int)cout[1].rgb.red - exp_mid) <= 4,
                  "TranslateColors precision mid=%u exp=%d", cout[1].rgb.red, exp_mid);
            pDel(tr);
        }
        pClose(hp1);
        pClose(hp2);
    }
    FreeLibrary(m);
}

/* ---- 5. H51-DLK-07: wlanapi open/register/close cycle ---- */
typedef DWORD (WINAPI *fn_WlanOpenHandle)(DWORD, PVOID, DWORD *, HANDLE *);
typedef DWORD (WINAPI *fn_WlanCloseHandle)(HANDLE, PVOID);
typedef DWORD (WINAPI *fn_WlanRegisterNotification)(HANDLE, DWORD, BOOL, PVOID, PVOID, PVOID, DWORD *);
static void WINAPI dummy_wlan_cb(PVOID data, PVOID ctx) { (void)data; (void)ctx; }

static void test_wlanapi_cycle(void)
{
    HMODULE m = LoadLibraryA("wlanapi.dll");
    CHECK(m != NULL, "LoadLibraryA(wlanapi.dll)");
    if (!m) return;
    fn_WlanOpenHandle pOpen = (fn_WlanOpenHandle)(void *)GetProcAddress(m, "WlanOpenHandle");
    fn_WlanCloseHandle pClose = (fn_WlanCloseHandle)(void *)GetProcAddress(m, "WlanCloseHandle");
    fn_WlanRegisterNotification pReg = (fn_WlanRegisterNotification)(void *)GetProcAddress(m, "WlanRegisterNotification");
    CHECK(pOpen && pClose && pReg, "wlanapi exports");
    if (pOpen && pClose && pReg) {
        DWORD neg = 0, prev = 0;
        HANDLE h = NULL;
        CHECK(pOpen(2, NULL, &neg, &h) == 0 && h != NULL, "WlanOpenHandle");
        if (h) {
            CHECK(pReg(h, 0xFFFFu, FALSE, (PVOID)dummy_wlan_cb, NULL, NULL, &prev) == 0, "WlanRegisterNotification on");
            CHECK(pReg(h, 0, FALSE, NULL, NULL, NULL, &prev) == 0 && prev == 0xFFFFu, "WlanRegisterNotification off prev=0x%lx", (unsigned long)prev);
            CHECK(pClose(h, NULL) == 0, "WlanCloseHandle");
        }
    }
    FreeLibrary(m);
}

/* ---- 6. H51-AV-06: NLS, SecureMemCb, RtlSetUserValueHeap/Flags, WahTable, RealGetWindowClassW ---- */
static NTSTATUS WINAPI dummy_sec_mem_cb(PVOID addr, SIZE_T len) { (void)addr; (void)len; return STATUS_SUCCESS_; }

typedef DWORD (WINAPI *fn_WahCreateHandleContextTable)(PVOID *);
typedef DWORD (WINAPI *fn_WahDestroyHandleContextTable)(PVOID);
typedef struct { HANDLE Handle; } WAH_CTX_;
typedef WAH_CTX_ *(WINAPI *fn_WahInsertHandleContext)(PVOID, WAH_CTX_ *);

static void test_av6_maps(HMODULE nt)
{
    /* NtGetNlsSectionPtr */
    fn_NtGetNlsSectionPtr pNls = (fn_NtGetNlsSectionPtr)(void *)GetProcAddress(nt, "NtGetNlsSectionPtr");
    CHECK(pNls != NULL, "NtGetNlsSectionPtr resolved");
    if (pNls) {
        PVOID ptr = NULL;
        SIZE_T sz = 0;
        CHECK(pNls(11, 1252, NULL, &ptr, &sz) == STATUS_SUCCESS_ && ptr != NULL && sz > 0, "NtGetNlsSectionPtr CP1252");
        ptr = NULL; sz = 0;
        CHECK(pNls(12, 1, NULL, &ptr, &sz) == STATUS_SUCCESS_ && ptr != NULL && sz > 0, "NtGetNlsSectionPtr NFC");
        ptr = NULL; sz = 0;
        CHECK(pNls(14, 0, NULL, &ptr, &sz) == STATUS_SUCCESS_ && ptr != NULL && sz > 0, "NtGetNlsSectionPtr type14");
    }

    /* RtlRegisterSecureMemoryCacheCallback / Deregister */
    fn_RtlRegisterSecureMemoryCacheCallback pRegSec =
        (fn_RtlRegisterSecureMemoryCacheCallback)(void *)GetProcAddress(nt, "RtlRegisterSecureMemoryCacheCallback");
    fn_RtlDeregisterSecureMemoryCacheCallback pDeregSec =
        (fn_RtlDeregisterSecureMemoryCacheCallback)(void *)GetProcAddress(nt, "RtlDeregisterSecureMemoryCacheCallback");
    if (pRegSec && pDeregSec) {
        CHECK(pRegSec((PVOID)dummy_sec_mem_cb) == STATUS_SUCCESS_, "RtlRegisterSecureMemoryCacheCallback");
        CHECK(pDeregSec((PVOID)dummy_sec_mem_cb) == STATUS_SUCCESS_, "RtlDeregisterSecureMemoryCacheCallback");
    }

    /* RtlSetUserValueHeap / RtlSetUserFlagsHeap / RtlGetUserInfoHeap */
    fn_RtlSetUserValueHeap pSetVal = (fn_RtlSetUserValueHeap)(void *)GetProcAddress(nt, "RtlSetUserValueHeap");
    fn_RtlSetUserFlagsHeap pSetFlg = (fn_RtlSetUserFlagsHeap)(void *)GetProcAddress(nt, "RtlSetUserFlagsHeap");
    fn_RtlGetUserInfoHeap  pGetInf = (fn_RtlGetUserInfoHeap)(void *)GetProcAddress(nt, "RtlGetUserInfoHeap");
    CHECK(pSetVal && pSetFlg && pGetInf, "Rtl*User*Heap resolved");
    if (pSetVal && pSetFlg && pGetInf) {
        HANDLE hp = GetProcessHeap();
        void *blk = HeapAlloc(hp, 0, 64);
        CHECK(blk != NULL, "HeapAlloc");
        if (blk) {
            void *tag = (void *)(uintptr_t)0x12345678u;
            CHECK(pSetVal(hp, 0, blk, tag) != 0, "RtlSetUserValueHeap");
            CHECK(pSetFlg(hp, 0, blk, 0, 0x200u) != 0, "RtlSetUserFlagsHeap");
            void *got_v = NULL;
            ULONG got_f = 0;
            CHECK(pGetInf(hp, 0, blk, &got_v, &got_f) != 0 && got_v == tag && (got_f & 0x200u) != 0,
                  "RtlGetUserInfoHeap got_v=%p got_f=0x%lx", got_v, (unsigned long)got_f);
            HeapFree(hp, 0, blk);
        }
    }

    /* WahCreateHandleContextTable / WahInsertHandleContext / WahDestroyHandleContextTable */
    HMODULE ws2h = LoadLibraryA("ws2help.dll");
    if (ws2h) {
        fn_WahCreateHandleContextTable pWCr = (fn_WahCreateHandleContextTable)(void *)GetProcAddress(ws2h, "WahCreateHandleContextTable");
        fn_WahDestroyHandleContextTable pWDe = (fn_WahDestroyHandleContextTable)(void *)GetProcAddress(ws2h, "WahDestroyHandleContextTable");
        fn_WahInsertHandleContext pWIn = (fn_WahInsertHandleContext)(void *)GetProcAddress(ws2h, "WahInsertHandleContext");
        if (pWCr && pWDe && pWIn) {
            PVOID tbl = NULL;
            CHECK(pWCr(&tbl) == 0 && tbl != NULL, "WahCreateHandleContextTable");
            if (tbl) {
                WAH_CTX_ c = { (HANDLE)(uintptr_t)0x42 };
                CHECK(pWIn(tbl, &c) == &c, "WahInsertHandleContext");
                CHECK(pWDe(tbl) == 0, "WahDestroyHandleContextTable");
            }
        }
        FreeLibrary(ws2h);
    }

    /* RealGetWindowClassW */
    HWND hw = CreateWindowExW(0, L"STATIC", L"h51", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (hw) {
        WCHAR cls[64] = { 0 };
        UINT cn = RealGetWindowClassW(hw, cls, 64);
        CHECK(cn > 0, "RealGetWindowClassW cn=%u", cn);
        DestroyWindow(hw);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return 1;

    test_file_retire_tls_and_probes(nt);
    test_atom_and_dirs();
    test_abi_priv_and_access(nt);
    test_mscms_lut();
    test_wlanapi_cycle();
    test_av6_maps(nt);

    printf("test_h51_p1_av6_dlk5_perf4_1440: %d checks, %d fails\n", g_checks, g_fails);
    if (g_fails != 0) return 1;
    printf("TEST_H51_P1_AV6_DLK5_PERF4_1440 OK\n");
    return 0;
}
