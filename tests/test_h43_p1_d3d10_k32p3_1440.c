/*
 * Dual-arch regression test for Hunt 42/43 P1/P2 fixes:
 *   1. H43-GFX-01 (src/d3d10.cpp): Blob::GetBufferPointer() uses guest-low tt_heap_alloc (< 2 GiB on non-LAA i386).
 *   2. H43-GFX-02 (src/d3d10.cpp): guest COM AppCalls (create/profile/parse_fx10) pass guest-low IID/out pointers under UnwindUndo.
 *   3. H42-SEC-01 (src/kernel32_p3_ext.cpp): DefineDosDeviceW/A rejects verbatim . / .. segments & enforces --no-z-drive root confinement.
 *   4. H42-CSP-09 (src/kernel32_p3_ext.cpp): UMS completion list & thread context use guest-low tt_heap_alloc (< 2 GiB on i386) + OOM-safe vector growth.
 *   5. H43-PLU-10 + H13E-1 (src/msvcrt_ext.cpp): cached TT_BUILTIN_FN/CDECL (_loaddll/_unloaddll/_getdllprocaddr/_heapwalk/_heapset/_winput_s) + ISO C99 __stdio_common_vfwscanf.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int ptr_is_guest_low(const void *p)
{
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(p, &mbi, sizeof mbi)) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ============================================================================
 * 1. H43-GFX-01: D3D10CreateBlob guest-low backing buffer
 * ============================================================================ */
typedef HRESULT (WINAPI *PFN_D3D10CreateBlob)(SIZE_T, ID3D10Blob **);
typedef LPCSTR  (WINAPI *PFN_D3D10GetVertexShaderProfile)(ID3D10Device *);
typedef HRESULT (WINAPI *PFN_D3D10CreateEffectFromMemory)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);

static void test_d3d10_blob(HMODULE d3d10)
{
    PFN_D3D10CreateBlob pCreateBlob = (PFN_D3D10CreateBlob)GetProcAddress(d3d10, "D3D10CreateBlob");
    CHECK(pCreateBlob != NULL, "D3D10CreateBlob export missing");
    if (!pCreateBlob) return;

    const SIZE_T sizes[3] = { 0, 64, 65536 };
    for (int i = 0; i < 3; i++) {
        ID3D10Blob *b = NULL;
        HRESULT hr = pCreateBlob(sizes[i], &b);
        CHECK(hr == S_OK && b != NULL, "D3D10CreateBlob(%zu) hr=0x%lx", (size_t)sizes[i], (unsigned long)hr);
        if (!b) continue;
        void *p = ID3D10Blob_GetBufferPointer(b);
        SIZE_T n = ID3D10Blob_GetBufferSize(b);
        CHECK(n == sizes[i], "GetBufferSize=%zu want %zu", (size_t)n, (size_t)sizes[i]);
        CHECK(ptr_is_guest_low(p), "Blob(%zu) ptr=%p not guest-low", (size_t)sizes[i], p);
        if (sizes[i] > 0 && p) {
            unsigned char *bp = (unsigned char *)p;
            CHECK(bp[0] == 0 && bp[sizes[i] - 1] == 0, "Blob(%zu) not zero-initialized", (size_t)sizes[i]);
            bp[0] = 0x5A;
            bp[sizes[i] - 1] = 0xA5;
            CHECK(bp[0] == 0x5A && bp[sizes[i] - 1] == 0xA5, "Blob(%zu) write check failed", (size_t)sizes[i]);
        }
        ID3D10Blob_Release(b);
    }

    /* Read-only output pointer must fail cleanly without host fault */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO failed");
    if (ro) {
        HRESULT hr = pCreateBlob(64, (ID3D10Blob **)ro);
        CHECK(hr == (HRESULT)0x8876086cu, "D3D10CreateBlob(RO) hr=0x%lx", (unsigned long)hr);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 2. H43-GFX-02: Guest COM AppCalls receive guest-low IID & out pointers
 * ============================================================================ */
static const GUID kIID_ID3D10Device1 =
    { 0x9b7e4c8f, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };

typedef struct {
    void **lpVtbl;
    LONG refs;
    int qi_calls;
    int qi_low_ok;
    int qi_iid_ok;
    int do_longjmp;
    jmp_buf *jb;
} ProbeDev;

static HRESULT WINAPI pdev_qi(void *self, REFIID riid, void **out)
{
    ProbeDev *d = (ProbeDev *)self;
    d->qi_calls++;
    if (ptr_is_guest_low(riid) && ptr_is_guest_low(out)) d->qi_low_ok++;
    if (riid && memcmp(riid, &kIID_ID3D10Device1, sizeof(GUID)) == 0) d->qi_iid_ok++;
    if (d->do_longjmp && d->jb) longjmp(*d->jb, 1);
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pdev_addref(void *self) { return (ULONG)InterlockedIncrement(&((ProbeDev *)self)->refs); }
static ULONG WINAPI pdev_release(void *self) { return (ULONG)InterlockedDecrement(&((ProbeDev *)self)->refs); }
static void *g_pdev_vtbl[3] = { (void *)pdev_qi, (void *)pdev_addref, (void *)pdev_release };

static void build_minimal_fx10(unsigned char out_buf[120])
{
    /* Minimal valid DXBC (36 B) + FX10 chunk header (8 B) + FX10 76 B header = 120 B */
    memset(out_buf, 0, 120);
    memcpy(out_buf, "DXBC", 4);
    UINT one = 1u, off = 36u, total = 120u, csz = 76u, ver = 0xfeff1001u;
    memcpy(out_buf + 20, &one, 4);
    memcpy(out_buf + 24, &total, 4);
    memcpy(out_buf + 28, &one, 4);
    memcpy(out_buf + 32, &off, 4);
    memcpy(out_buf + 36, "FX10", 4);
    memcpy(out_buf + 40, &csz, 4);
    memcpy(out_buf + 44, &ver, 4);
}

static void test_d3d10_low_appcall(HMODULE d3d10)
{
    PFN_D3D10GetVertexShaderProfile pProf =
        (PFN_D3D10GetVertexShaderProfile)GetProcAddress(d3d10, "D3D10GetVertexShaderProfile");
    PFN_D3D10CreateEffectFromMemory pFx =
        (PFN_D3D10CreateEffectFromMemory)GetProcAddress(d3d10, "D3D10CreateEffectFromMemory");
    CHECK(pProf != NULL && pFx != NULL, "d3d10 profile/effect exports missing");
    if (!pProf || !pFx) return;

    ProbeDev dev;
    memset(&dev, 0, sizeof dev);
    dev.lpVtbl = g_pdev_vtbl;
    dev.refs = 1;

    /* profile() calls dev->QueryInterface(IID_ID3D10Device1, &d1) */
    const char *prof = pProf((ID3D10Device *)&dev);
    CHECK(prof != NULL && strcmp(prof, "vs_4_0") == 0, "profile=%s", prof ? prof : "(null)");
    CHECK(dev.qi_calls == 1 && dev.qi_low_ok == 1 && dev.qi_iid_ok == 1,
          "profile QI calls=%d low=%d iid=%d", dev.qi_calls, dev.qi_low_ok, dev.qi_iid_ok);

    /* parse_fx10() calls dev->QueryInterface(IID_ID3D10Device1, &dev1) */
    unsigned char fx[120];
    build_minimal_fx10(fx);
    ID3D10Effect *eff = NULL;
    HRESULT hr = pFx(fx, sizeof fx, 0, (ID3D10Device *)&dev, NULL, &eff);
    CHECK(hr == S_OK && eff != NULL, "D3D10CreateEffectFromMemory hr=0x%lx", (unsigned long)hr);
    CHECK(dev.qi_calls == 2 && dev.qi_low_ok == 2 && dev.qi_iid_ok == 2,
          "parse_fx10 QI calls=%d low=%d iid=%d", dev.qi_calls, dev.qi_low_ok, dev.qi_iid_ok);
    if (eff) eff->lpVtbl->Release(eff);

    /* UnwindUndo cleanup across longjmp out of guest COM QueryInterface */
    jmp_buf jb;
    dev.do_longjmp = 1;
    dev.jb = &jb;
    int jumped = 0;
    if (setjmp(jb) == 0) {
        (void)pProf((ID3D10Device *)&dev);
    } else {
        jumped = 1;
    }
    dev.do_longjmp = 0;
    dev.jb = NULL;
    CHECK(jumped == 1 && dev.qi_calls == 3 && dev.qi_low_ok == 3,
          "longjmp unwind check jumped=%d calls=%d low=%d", jumped, dev.qi_calls, dev.qi_low_ok);
}

/* ============================================================================
 * 3. H42-SEC-01: DefineDosDeviceW verbatim .. & --no-z-drive confinement
 * ============================================================================ */
static void test_dosdev_common(int no_z)
{
    WCHAR qbuf[256];
    const DWORD want_err = no_z ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER;

    /* Verbatim / raw dot-dot and dot traversal must be rejected */
    SetLastError(0);
    CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\??\\C:\\..\\..\\..\\..\\etc") &&
          GetLastError() == want_err,
          "raw \\??\\C:\\..\\.. allowed (gle=%lu want=%lu)", (unsigned long)GetLastError(), (unsigned long)want_err);

    SetLastError(0);
    CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\\\?\\C:\\..\\etc") &&
          GetLastError() == want_err,
          "raw \\\\?\\C:\\.. allowed (gle=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!DefineDosDeviceW(0, L"X:", L"C:\\..\\..\\etc") &&
          GetLastError() == want_err,
          "non-raw C:\\..\\.. allowed (gle=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\??\\C:\\.\\Windows") &&
          GetLastError() == want_err,
          "raw \\??\\C:\\.\\Windows allowed (gle=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!DefineDosDeviceW(0, L"X:", L"C:..") &&
          GetLastError() == want_err,
          "drive-relative C:.. allowed (gle=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\??\\C:..\\system.reg") &&
          GetLastError() == want_err,
          "raw \\??\\C:..\\system.reg allowed (gle=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\??\\C:.") &&
          GetLastError() == want_err,
          "raw \\??\\C:. allowed (gle=%lu)", (unsigned long)GetLastError());

    if (no_z) {
        SetLastError(0);
        CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\??\\Z:\\etc") &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "no-z raw Z: allowed (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!DefineDosDeviceW(0, L"X:", L"Z:\\etc") &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "no-z non-raw Z: allowed (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\??\\unix\\etc") &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "no-z \\??\\unix allowed (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"/etc") &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "no-z /etc allowed (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"X:", L"\\\\?\\GLOBALROOT\\??\\Z:\\etc") &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "no-z GLOBALROOT Z: allowed (gle=%lu)", (unsigned long)GetLastError());
    }

    /* Legitimate drive_c alias still works in both modes */
    CHECK(DefineDosDeviceW(0, L"X:", L"C:\\Windows"),
          "valid DefineDosDeviceW(X: -> C:\\Windows) failed (gle=%lu)", (unsigned long)GetLastError());
    memset(qbuf, 0, sizeof qbuf);
    CHECK(QueryDosDeviceW(L"X:", qbuf, 256) > 0 && _wcsicmp(qbuf, L"\\??\\C:\\Windows") == 0,
          "QueryDosDeviceW(X:) mismatch");
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"X:", NULL),
          "DefineDosDeviceW remove X: failed (gle=%lu)", (unsigned long)GetLastError());
}

/* ============================================================================
 * 4. H42-CSP-09: UMS completion list & thread context guest-low + dynamic grow
 * ============================================================================ */
typedef BOOL (WINAPI *PFN_CreateUmsCompletionList)(void **);
typedef BOOL (WINAPI *PFN_DeleteUmsCompletionList)(void *);
typedef BOOL (WINAPI *PFN_GetUmsCompletionListEvent)(void *, HANDLE *);
typedef BOOL (WINAPI *PFN_CreateUmsThreadContext)(void **);
typedef BOOL (WINAPI *PFN_DeleteUmsThreadContext)(void *);
typedef BOOL (WINAPI *PFN_SetUmsThreadInformation)(void *, DWORD, void *, ULONG);
typedef BOOL (WINAPI *PFN_QueryUmsThreadInformation)(void *, DWORD, void *, ULONG, ULONG *);

static void test_ums(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_CreateUmsCompletionList pCL = (PFN_CreateUmsCompletionList)GetProcAddress(k32, "CreateUmsCompletionList");
    PFN_DeleteUmsCompletionList pDL = (PFN_DeleteUmsCompletionList)GetProcAddress(k32, "DeleteUmsCompletionList");
    PFN_GetUmsCompletionListEvent pEV = (PFN_GetUmsCompletionListEvent)GetProcAddress(k32, "GetUmsCompletionListEvent");
    PFN_CreateUmsThreadContext pCC = (PFN_CreateUmsThreadContext)GetProcAddress(k32, "CreateUmsThreadContext");
    PFN_DeleteUmsThreadContext pDC = (PFN_DeleteUmsThreadContext)GetProcAddress(k32, "DeleteUmsThreadContext");
    PFN_SetUmsThreadInformation pSet = (PFN_SetUmsThreadInformation)GetProcAddress(k32, "SetUmsThreadInformation");
    PFN_QueryUmsThreadInformation pQry = (PFN_QueryUmsThreadInformation)GetProcAddress(k32, "QueryUmsThreadInformation");
#if !defined(_WIN64)
    if (!pCL) return; /* Windows UMS APIs are x64-only */
#endif
    CHECK(pCL && pDL && pEV && pCC && pDC && pSet && pQry, "UMS exports missing");
    if (!pCL || !pDL || !pEV || !pCC || !pDC || !pSet || !pQry) return;

    void *lists[64];
    void *ctxs[64];
    memset(lists, 0, sizeof lists);
    memset(ctxs, 0, sizeof ctxs);
    int all_low = 1;
    for (int i = 0; i < 64; i++) {
        CHECK(pCL(&lists[i]) && lists[i] != NULL, "CreateUmsCompletionList[%d] failed", i);
        CHECK(pCC(&ctxs[i]) && ctxs[i] != NULL, "CreateUmsThreadContext[%d] failed", i);
        if (!ptr_is_guest_low(lists[i]) || !ptr_is_guest_low(ctxs[i])) all_low = 0;
    }
    CHECK(all_low, "UMS list/ctx pointers must be guest-low (< 2 GiB on non-LAA i386)");

    HANDLE ev = NULL;
    CHECK(pEV(lists[0], &ev) && ev != NULL, "GetUmsCompletionListEvent failed");
    void *tag = (void *)(uintptr_t)0x12345678u;
    void *got = NULL;
    ULONG ret_len = 0;
    CHECK(pSet(ctxs[0], 1, &tag, sizeof tag), "SetUmsThreadInformation failed");
    CHECK(pQry(ctxs[0], 1, &got, sizeof got, &ret_len) && got == tag && ret_len == sizeof got,
          "QueryUmsThreadInformation mismatch");

    for (int i = 63; i >= 0; i--) {
        if (lists[i]) CHECK(pDL(lists[i]), "DeleteUmsCompletionList[%d] failed", i);
        if (ctxs[i]) CHECK(pDC(ctxs[i]), "DeleteUmsThreadContext[%d] failed", i);
    }

    /* Read-only output pointers fail cleanly */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        CHECK(!pCL((void **)ro), "CreateUmsCompletionList(RO) should fail");
        CHECK(!pCC((void **)ro), "CreateUmsThreadContext(RO) should fail");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 5. H43-PLU-10 + H13E-1: msvcrt_ext cached lookups & vfwscanf ISO vs legacy
 * ============================================================================ */
typedef intptr_t (__cdecl *PFN_loaddll)(const char *);
typedef int      (__cdecl *PFN_unloaddll)(intptr_t);
typedef void *   (__cdecl *PFN_getdllprocaddr)(intptr_t, const char *, intptr_t);
typedef int      (__cdecl *PFN_heapset)(unsigned);
typedef int      (__cdecl *PFN_winput_s)(FILE *, const WCHAR *, va_list);
typedef int      (__cdecl *PFN_vfwscanf)(uint64_t, FILE *, const WCHAR *, void *, va_list);

static int call_winput_s(PFN_winput_s fn, FILE *f, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(f, fmt, ap);
    va_end(ap);
    return r;
}

static int call_ucrt_vfwscanf(PFN_vfwscanf fn, uint64_t opt, FILE *f, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(opt, f, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static void test_msvcrt_ext(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(crt != NULL && ucrt != NULL, "LoadLibrary msvcrt/ucrtbase failed");
    if (!crt || !ucrt) return;

    PFN_loaddll pLoad = (PFN_loaddll)GetProcAddress(crt, "_loaddll");
    PFN_unloaddll pUnload = (PFN_unloaddll)GetProcAddress(crt, "_unloaddll");
    PFN_getdllprocaddr pGpa = (PFN_getdllprocaddr)GetProcAddress(crt, "_getdllprocaddr");
    PFN_heapset pHeapset = (PFN_heapset)GetProcAddress(crt, "_heapset");
    PFN_winput_s pWinput = (PFN_winput_s)GetProcAddress(crt, "_winput_s");
    PFN_vfwscanf pVfw = (PFN_vfwscanf)GetProcAddress(ucrt, "__stdio_common_vfwscanf");
    CHECK(pLoad && pUnload && pGpa && pHeapset && pWinput && pVfw, "msvcrt_ext/ucrt exports missing");
    if (!pLoad || !pUnload || !pGpa || !pHeapset || !pWinput || !pVfw) return;

    /* Repeated calls exercise cached TT_BUILTIN_FN slots */
    int ok_dll = 1;
    for (int i = 0; i < 64; i++) {
        intptr_t h = pLoad("kernel32.dll");
        void *fn = h ? pGpa(h, "GetCurrentProcessId", -1) : NULL;
        int ur = h ? pUnload(h) : -1;
        if (!h || !fn || ur != 0) { ok_dll = 0; break; }
    }
    CHECK(ok_dll, "_loaddll/_getdllprocaddr/_unloaddll loop failed");
    CHECK(pHeapset(0) == -2 /* _HEAPOK */, "_heapset failed");

    /* H13E-1 verification:
     * - msvcrt!_winput_s passes SCANF_SECURECRT|SCANF_LEGACY_WIDE so %s writes WCHAR[].
     * - ucrtbase!__stdio_common_vfwscanf(opt=0) ISO C99 mode writes narrow char[] (no 2x overflow!). */
    FILE *(__cdecl *pTmp)(void) = (FILE *(__cdecl *)(void))GetProcAddress(ucrt, "tmpfile");
    int (__cdecl *pFclose)(FILE *) = (int (__cdecl *)(FILE *))GetProcAddress(ucrt, "fclose");
    void (__cdecl *pRewind)(FILE *) = (void (__cdecl *)(FILE *))GetProcAddress(ucrt, "rewind");
    size_t (__cdecl *pFwrite)(const void *, size_t, size_t, FILE *) =
        (size_t (__cdecl *)(const void *, size_t, size_t, FILE *))GetProcAddress(ucrt, "fwrite");
    if (pTmp && pFclose && pRewind && pFwrite) {
        FILE *f = pTmp();
        CHECK(f != NULL, "ucrtbase tmpfile failed");
        if (f) {
            /* tmpfile() is binary mode (O_BINARY) on Windows CRT, so _fgetwc_nolock reads WCHAR units */
            const WCHAR wtxt[] = L"hello\n";
            pFwrite(wtxt, sizeof(WCHAR), 6, f);
            pRewind(f);
            unsigned char nbuf[16];
            memset(nbuf, 0xCC, sizeof nbuf);
            int r1 = call_ucrt_vfwscanf(pVfw, 0ull, f, L"%s", (char *)nbuf);
            CHECK(r1 == 1 && strcmp((char *)nbuf, "hello") == 0 && nbuf[6] == 0xCC,
                  "ISO C99 __stdio_common_vfwscanf(0) r=%d buf='%c%c' guard=0x%02x",
                  r1, nbuf[0], nbuf[1], nbuf[6]);

            pRewind(f);
            WCHAR wbuf[16];
            memset(wbuf, 0, sizeof wbuf);
            int r2 = call_winput_s(pWinput, f, L"%s", wbuf, (unsigned)16);
            CHECK(r2 == 1 && wcscmp(wbuf, L"hello") == 0,
                  "_winput_s legacy wide r=%d", r2);
            pFclose(f);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--noz") == 0) {
        test_dosdev_common(1);
        if (g_fail) {
            fprintf(stderr, "TEST_H43_P1_D3D10_K32P3_1440 --noz FAILED (%d pass, %d fail)\n", g_pass, g_fail);
            return 1;
        }
        printf("TEST_H43_P1_D3D10_K32P3_1440 NOZ OK (%d checks)\n", g_pass);
        return 0;
    }

    HMODULE d3d10 = LoadLibraryA("d3d10.dll");
    CHECK(d3d10 != NULL, "LoadLibraryA(d3d10.dll) failed");
    if (d3d10) {
        test_d3d10_blob(d3d10);
        test_d3d10_low_appcall(d3d10);
    }
    test_dosdev_common(0);
    test_ums();
    test_msvcrt_ext();

    if (g_fail) {
        fprintf(stderr, "TEST_H43_P1_D3D10_K32P3_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H43_P1_D3D10_K32P3_1440 OK (%d checks)\n", g_pass);
    return 0;
}
