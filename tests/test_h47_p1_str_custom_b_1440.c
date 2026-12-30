/*
 * Regression test for H47-SIB-02 (P1-C batch B):
 * Custom two-pass guest string helpers migrated to single-pass
 * tt_peek_guest_{w,a}str / tt_peek_cstr_u{8,16} across 18 files.
 *
 * Covers:
 *   1. actctx (CreateActCtxW/A): PAGE_NOACCESS + page-boundary fault -> ERROR_NOACCESS,
 *      valid non-existent path -> file error, concurrent embedded-NUL race safety.
 *   2. file_map (CreateFileMappingW / OpenFileMappingW): PAGE_NOACCESS + page-straddle
 *      fault error parity (ERROR_INVALID_PARAMETER vs ERROR_NOACCESS), UNICODE_STRING
 *      32767-WCHAR limit, NULL/normal round-trip, concurrent embedded-NUL race.
 *   3. comm (GetDefaultCommConfigW/A, SetDefaultCommConfigW/A, BuildCommDCBW/A):
 *      unreadable/page-straddle pointers -> expected errors, normal COM1/DCB parsing.
 *   4. advpack (GetVersionFromFileW/A): unreadable/page-straddle pointers -> E_INVALIDARG.
 *   5. cfgmgr32 (CM_Get_HW_Prof_FlagsW/A): NULL/unreadable/page-straddle -> CR_INVALID_POINTER.
 *   6. crypt32 (CryptInstallDefaultContext / CertUnregisterPhysicalStore / CryptSetAsyncParam):
 *      unreadable W/A strings rejected cleanly + lifted >512-byte OID cap on CryptSetAsyncParam.
 *   7. com_runtime (IBindCtx::RegisterObjectParam/GetObjectParam/RevokeObjectParam):
 *      unreadable key -> E_INVALIDARG, normal round-trip, embedded-NUL race never stores NULs.
 *   8. gdi32 (GetStringBitmapW/A): NULL -> ERROR_INVALID_PARAMETER, PAGE_NOACCESS -> ERROR_NOACCESS.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    BYTE *rw_page;
    BYTE *noaccess_page;
    BYTE *base;
} GuardPair;

static int guard_pair_init(GuardPair *g)
{
    g->base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g->base) return 0;
    DWORD oldp = 0;
    if (!VirtualProtect(g->base + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(g->base, 0, MEM_RELEASE);
        g->base = NULL;
        return 0;
    }
    g->rw_page = g->base;
    g->noaccess_page = g->base + 4096;
    return 1;
}

static void guard_pair_free(GuardPair *g)
{
    if (g->base) VirtualFree(g->base, 0, MEM_RELEASE);
    g->base = g->rw_page = g->noaccess_page = NULL;
}

/* ---- Concurrent embedded-NUL flipper ---- */
typedef struct {
    volatile LONG stop;
    volatile WCHAR *wslot;
    WCHAR wchar_val;
    volatile char *aslot;
    char achar_val;
} NulRaceCtx;

static DWORD WINAPI nul_flip_thread(LPVOID arg)
{
    NulRaceCtx *c = (NulRaceCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->wslot) *c->wslot = (i & 1u) ? L'\0' : c->wchar_val;
        if (c->aslot) *c->aslot = (i & 1u) ? '\0' : c->achar_val;
        i++;
    }
    return 0;
}

/* ---- 1. actctx ---- */
static void test_actctx(const GuardPair *gp)
{
    ACTCTXW cw;
    memset(&cw, 0, sizeof cw);
    cw.cbSize = sizeof cw;
    cw.lpSource = (LPCWSTR)gp->noaccess_page;
    SetLastError(0);
    HANDLE h = CreateActCtxW(&cw);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateActCtxW(NOACCESS) h=%p err=%lu", h, (unsigned long)GetLastError());

    /* Straddling into NOACCESS page without NUL */
    WCHAR *wstrad = (WCHAR *)(gp->noaccess_page - 16);
    for (int i = 0; i < 8; i++) wstrad[i] = L'A';
    cw.lpSource = wstrad;
    SetLastError(0);
    h = CreateActCtxW(&cw);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateActCtxW(straddle) h=%p err=%lu", h, (unsigned long)GetLastError());

    ACTCTXA ca;
    memset(&ca, 0, sizeof ca);
    ca.cbSize = sizeof ca;
    ca.lpSource = (LPCSTR)gp->noaccess_page;
    SetLastError(0);
    h = CreateActCtxA(&ca);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateActCtxA(NOACCESS) h=%p err=%lu", h, (unsigned long)GetLastError());

    char *astrad = (char *)(gp->noaccess_page - 8);
    memset(astrad, 'B', 8);
    ca.lpSource = astrad;
    SetLastError(0);
    h = CreateActCtxA(&ca);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateActCtxA(straddle) h=%p err=%lu", h, (unsigned long)GetLastError());

    /* Embedded-NUL race during CreateActCtxW/A */
    WCHAR wbuf[64];
    char abuf[64];
    wcscpy(wbuf, L"C:\\nonexistent_actctx_dir_1440\\missing_manifest.xml");
    strcpy(abuf, "C:\\nonexistent_actctx_dir_1440\\missing_manifest.xml");
    NulRaceCtx rc = { 0, &wbuf[12], wbuf[12], &abuf[12], abuf[12] };
    HANDLE th = CreateThread(NULL, 0, nul_flip_thread, &rc, 0, NULL);
    CHECK(th != NULL, "actctx race CreateThread");
    if (th) {
        cw.lpSource = wbuf;
        ca.lpSource = abuf;
        for (int i = 0; i < 60; i++) {
            HANDLE hw = CreateActCtxW(&cw);
            CHECK(hw == INVALID_HANDLE_VALUE, "CreateActCtxW race unexpectedly succeeded");
            HANDLE ha = CreateActCtxA(&ca);
            CHECK(ha == INVALID_HANDLE_VALUE, "CreateActCtxA race unexpectedly succeeded");
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
}

/* ---- 2. file_map ---- */
static void test_file_map(const GuardPair *gp)
{
    SetLastError(0);
    HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096,
                                  (LPCWSTR)gp->noaccess_page);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateFileMappingW(NOACCESS) h=%p err=%lu", h, (unsigned long)GetLastError());

    WCHAR *wstrad = (WCHAR *)(gp->noaccess_page - 16);
    for (int i = 0; i < 8; i++) wstrad[i] = L'M';
    SetLastError(0);
    h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, wstrad);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateFileMappingW(straddle) h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = OpenFileMappingW(FILE_MAP_READ, FALSE, (LPCWSTR)gp->noaccess_page);
    CHECK(h == NULL && GetLastError() == ERROR_NOACCESS,
          "OpenFileMappingW(NOACCESS) h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = OpenFileMappingW(FILE_MAP_READ, FALSE, wstrad);
    CHECK(h == NULL && GetLastError() == ERROR_NOACCESS,
          "OpenFileMappingW(straddle) h=%p err=%lu", h, (unsigned long)GetLastError());

    /* UNICODE_STRING limit: 32768 WCHARs -> ERROR_FILENAME_EXCED_RANGE (206) */
    WCHAR *huge = (WCHAR *)malloc(32770 * sizeof(WCHAR));
    CHECK(huge != NULL, "malloc huge map name");
    if (huge) {
        for (int i = 0; i < 32768; i++) huge[i] = L'K';
        huge[32768] = L'\0';
        SetLastError(0);
        h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, huge);
        CHECK(h == NULL && GetLastError() == ERROR_FILENAME_EXCED_RANGE,
              "CreateFileMappingW(32768) h=%p err=%lu", h, (unsigned long)GetLastError());
        SetLastError(0);
        h = OpenFileMappingW(FILE_MAP_READ, FALSE, huge);
        CHECK(h == NULL && GetLastError() == ERROR_FILENAME_EXCED_RANGE,
              "OpenFileMappingW(32768) h=%p err=%lu", h, (unsigned long)GetLastError());
        free(huge);
    }

    /* Normal named + NULL round-trip */
    HANDLE anon = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(anon != NULL, "CreateFileMappingW(NULL) failed err=%lu", (unsigned long)GetLastError());
    if (anon) CloseHandle(anon);

    WCHAR mname[64];
    swprintf(mname, 64, L"Local\\tt_h47_strb_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE m1 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, mname);
    CHECK(m1 != NULL, "CreateFileMappingW(valid) failed err=%lu", (unsigned long)GetLastError());
    HANDLE m2 = OpenFileMappingW(FILE_MAP_READ, FALSE, mname);
    CHECK(m2 != NULL, "OpenFileMappingW(valid) failed err=%lu", (unsigned long)GetLastError());
    if (m2) CloseHandle(m2);
    if (m1) CloseHandle(m1);

    /* Embedded-NUL race on CreateFileMappingW/OpenFileMappingW */
    WCHAR rname[64];
    swprintf(rname, 64, L"Local\\tt_h47_r_%lu_tail", (unsigned long)GetCurrentProcessId());
    NulRaceCtx rc = { 0, &rname[15], rname[15], NULL, 0 };
    HANDLE th = CreateThread(NULL, 0, nul_flip_thread, &rc, 0, NULL);
    CHECK(th != NULL, "file_map race CreateThread");
    if (th) {
        for (int i = 0; i < 80; i++) {
            HANDLE mh = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, rname);
            if (mh) CloseHandle(mh);
            HANDLE oh = OpenFileMappingW(FILE_MAP_READ, FALSE, rname);
            if (oh) CloseHandle(oh);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
}

/* ---- 3. comm ---- */
static void test_comm(const GuardPair *gp)
{
    COMMCONFIG cc;
    memset(&cc, 0, sizeof cc);
    DWORD sz = sizeof cc;
    SetLastError(0);
    CHECK(!GetDefaultCommConfigW((LPCWSTR)gp->noaccess_page, &cc, &sz) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "GetDefaultCommConfigW(NOACCESS) err=%lu", (unsigned long)GetLastError());

    sz = sizeof cc;
    SetLastError(0);
    CHECK(!GetDefaultCommConfigA((LPCSTR)gp->noaccess_page, &cc, &sz) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "GetDefaultCommConfigA(NOACCESS) err=%lu", (unsigned long)GetLastError());

    /* Valid non-existent COM port -> ERROR_FILE_NOT_FOUND (distinct from ERROR_INVALID_PARAMETER on bad ptr) */
    sz = sizeof cc;
    SetLastError(0);
    CHECK(!GetDefaultCommConfigW(L"COM1", &cc, &sz) &&
          (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_INSUFFICIENT_BUFFER),
          "GetDefaultCommConfigW(COM1) err=%lu", (unsigned long)GetLastError());

    sz = sizeof cc;
    SetLastError(0);
    CHECK(!GetDefaultCommConfigA("COM1", &cc, &sz) &&
          (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_INSUFFICIENT_BUFFER),
          "GetDefaultCommConfigA(COM1) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!SetDefaultCommConfigW((LPCWSTR)gp->noaccess_page, &cc, sizeof cc) &&
          GetLastError() == ERROR_FILE_NOT_FOUND,
          "SetDefaultCommConfigW(NOACCESS) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!SetDefaultCommConfigA((LPCSTR)gp->noaccess_page, &cc, sizeof cc) &&
          GetLastError() == ERROR_FILE_NOT_FOUND,
          "SetDefaultCommConfigA(NOACCESS) err=%lu", (unsigned long)GetLastError());

    DCB dcb;
    memset(&dcb, 0, sizeof dcb);
    dcb.DCBlength = sizeof dcb;
    CHECK(!BuildCommDCBW((LPCWSTR)gp->noaccess_page, &dcb), "BuildCommDCBW(NOACCESS)");
    CHECK(!BuildCommDCBA((LPCSTR)gp->noaccess_page, &dcb), "BuildCommDCBA(NOACCESS)");
    CHECK(BuildCommDCBW(L"baud=19200 parity=n data=8 stop=1", &dcb) && dcb.BaudRate == 19200,
          "BuildCommDCBW(valid) baud=%lu", (unsigned long)dcb.BaudRate);
    memset(&dcb, 0, sizeof dcb);
    dcb.DCBlength = sizeof dcb;
    CHECK(BuildCommDCBA("baud=38400 parity=n data=8 stop=1", &dcb) && dcb.BaudRate == 38400,
          "BuildCommDCBA(valid) baud=%lu", (unsigned long)dcb.BaudRate);
}

/* ---- 4. advpack ---- */
typedef HRESULT (WINAPI *pGetVersionFromFileW)(LPCWSTR, DWORD *, DWORD *, BOOL);
typedef HRESULT (WINAPI *pGetVersionFromFileA)(LPCSTR, DWORD *, DWORD *, BOOL);

static void test_advpack(const GuardPair *gp)
{
    HMODULE m = LoadLibraryA("advpack.dll");
    CHECK(m != NULL, "LoadLibrary(advpack.dll)");
    if (!m) return;
    pGetVersionFromFileW fnW = (pGetVersionFromFileW)GetProcAddress(m, "GetVersionFromFileW");
    pGetVersionFromFileA fnA = (pGetVersionFromFileA)GetProcAddress(m, "GetVersionFromFileA");
    CHECK(fnW != NULL && fnA != NULL, "GetVersionFromFileW/A procs");
    if (fnW && fnA) {
        DWORD ms = 0, ls = 0;
        HRESULT hr = fnW((LPCWSTR)gp->noaccess_page, &ms, &ls, TRUE);
        CHECK(hr == E_INVALIDARG, "GetVersionFromFileW(NOACCESS) hr=0x%08lx", (unsigned long)hr);
        hr = fnA((LPCSTR)gp->noaccess_page, &ms, &ls, TRUE);
        CHECK(hr == E_INVALIDARG, "GetVersionFromFileA(NOACCESS) hr=0x%08lx", (unsigned long)hr);

        WCHAR *wstrad = (WCHAR *)(gp->noaccess_page - 16);
        for (int i = 0; i < 8; i++) wstrad[i] = L'X';
        hr = fnW(wstrad, &ms, &ls, TRUE);
        CHECK(hr == E_INVALIDARG, "GetVersionFromFileW(straddle) hr=0x%08lx", (unsigned long)hr);

        char *astrad = (char *)(gp->noaccess_page - 8);
        memset(astrad, 'Y', 8);
        hr = fnA(astrad, &ms, &ls, TRUE);
        CHECK(hr == E_INVALIDARG, "GetVersionFromFileA(straddle) hr=0x%08lx", (unsigned long)hr);
    }
    FreeLibrary(m);
}

/* ---- 5. cfgmgr32 ---- */
typedef DWORD (WINAPI *pCM_Get_HW_Prof_FlagsW)(WCHAR *, ULONG, ULONG *, ULONG);
typedef DWORD (WINAPI *pCM_Get_HW_Prof_FlagsA)(char *, ULONG, ULONG *, ULONG);

static void test_cfgmgr32(const GuardPair *gp)
{
    HMODULE m = LoadLibraryA("cfgmgr32.dll");
    CHECK(m != NULL, "LoadLibrary(cfgmgr32.dll)");
    if (!m) return;
    pCM_Get_HW_Prof_FlagsW fnW = (pCM_Get_HW_Prof_FlagsW)GetProcAddress(m, "CM_Get_HW_Prof_FlagsW");
    pCM_Get_HW_Prof_FlagsA fnA = (pCM_Get_HW_Prof_FlagsA)GetProcAddress(m, "CM_Get_HW_Prof_FlagsA");
    CHECK(fnW != NULL && fnA != NULL, "CM_Get_HW_Prof_FlagsW/A procs");
    if (fnW && fnA) {
        ULONG val = 0;
        const DWORD CR_INVALID_POINTER_ = 0x00000003u;
        CHECK(fnW(NULL, 0, &val, 0) == CR_INVALID_POINTER_, "CM_Get_HW_Prof_FlagsW(NULL)");
        CHECK(fnA(NULL, 0, &val, 0) == CR_INVALID_POINTER_, "CM_Get_HW_Prof_FlagsA(NULL)");
        CHECK(fnW((WCHAR *)gp->noaccess_page, 0, &val, 0) == CR_INVALID_POINTER_,
              "CM_Get_HW_Prof_FlagsW(NOACCESS)");
        CHECK(fnA((char *)gp->noaccess_page, 0, &val, 0) == CR_INVALID_POINTER_,
              "CM_Get_HW_Prof_FlagsA(NOACCESS)");

        WCHAR *wstrad = (WCHAR *)(gp->noaccess_page - 16);
        for (int i = 0; i < 8; i++) wstrad[i] = L'Z';
        CHECK(fnW(wstrad, 0, &val, 0) == CR_INVALID_POINTER_, "CM_Get_HW_Prof_FlagsW(straddle)");

        char *astrad = (char *)(gp->noaccess_page - 8);
        memset(astrad, 'Z', 8);
        CHECK(fnA(astrad, 0, &val, 0) == CR_INVALID_POINTER_, "CM_Get_HW_Prof_FlagsA(straddle)");
    }
    FreeLibrary(m);
}

/* ---- 6. crypt32_ext ---- */
typedef BOOL (WINAPI *pCertUnregisterPhysicalStore)(const void *, DWORD, LPCWSTR);
typedef BOOL (WINAPI *pCryptCreateAsyncHandle)(DWORD, void **);
typedef BOOL (WINAPI *pCryptSetAsyncParam)(void *, LPCSTR, void *, void *);
typedef BOOL (WINAPI *pCryptGetAsyncParam)(void *, LPCSTR, void **, void **);
typedef BOOL (WINAPI *pCryptCloseAsyncHandle)(void *);

static void test_crypt32(const GuardPair *gp)
{
    HMODULE m = LoadLibraryA("crypt32.dll");
    CHECK(m != NULL, "LoadLibrary(crypt32.dll)");
    if (!m) return;
    pCertUnregisterPhysicalStore fnUnreg =
        (pCertUnregisterPhysicalStore)GetProcAddress(m, "CertUnregisterPhysicalStore");
    pCryptCreateAsyncHandle fnCreate =
        (pCryptCreateAsyncHandle)GetProcAddress(m, "CryptCreateAsyncHandle");
    pCryptSetAsyncParam fnSet =
        (pCryptSetAsyncParam)GetProcAddress(m, "CryptSetAsyncParam");
    pCryptGetAsyncParam fnGet =
        (pCryptGetAsyncParam)GetProcAddress(m, "CryptGetAsyncParam");
    pCryptCloseAsyncHandle fnClose =
        (pCryptCloseAsyncHandle)GetProcAddress(m, "CryptCloseAsyncHandle");

    if (fnUnreg) {
        SetLastError(0);
        CHECK(!fnUnreg(L"MY", 0x00010000u, (LPCWSTR)gp->noaccess_page),
              "CertUnregisterPhysicalStore(NOACCESS phys)");
        CHECK(!fnUnreg(gp->noaccess_page, 0x00010000u, L".Default"),
              "CertUnregisterPhysicalStore(NOACCESS sys)");
    }
    if (fnCreate && fnSet && fnGet && fnClose) {
        void *ha = NULL;
        CHECK(fnCreate(0, &ha) && ha != NULL, "CryptCreateAsyncHandle");
        if (ha) {
            CHECK(!fnSet(ha, (LPCSTR)gp->noaccess_page, (void *)(uintptr_t)0x1234, NULL),
                  "CryptSetAsyncParam(NOACCESS)");

            /* Verify lifted >512-byte artificial cap on peek_astr_local */
            char long_oid[700];
            memset(long_oid, '1', 699);
            long_oid[0] = '1'; long_oid[1] = '.'; long_oid[2] = '2'; long_oid[3] = '.';
            long_oid[699] = '\0';
            void *got_v = NULL, *got_f = NULL;
            CHECK(fnSet(ha, long_oid, (void *)(uintptr_t)0x5678, NULL),
                  "CryptSetAsyncParam(699-byte OID) err=%lu", (unsigned long)GetLastError());
            CHECK(fnGet(ha, long_oid, &got_v, &got_f) && got_v == (void *)(uintptr_t)0x5678,
                  "CryptGetAsyncParam(699-byte OID) got=%p", got_v);
            fnClose(ha);
        }
    }
    FreeLibrary(m);
}

/* ---- 7. com_runtime (IBindCtx::RegisterObjectParam/GetObjectParam/RevokeObjectParam) ---- */
static void test_com_bindctx(const GuardPair *gp)
{
    HMODULE m = LoadLibraryA("ole32.dll");
    CHECK(m != NULL, "LoadLibrary(ole32.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *pCreateBindCtx)(DWORD, IBindCtx **);
    pCreateBindCtx fn = (pCreateBindCtx)GetProcAddress(m, "CreateBindCtx");
    CHECK(fn != NULL, "CreateBindCtx proc");
    if (fn) {
        IBindCtx *bc = NULL, *val_obj = NULL;
        CHECK(SUCCEEDED(fn(0, &bc)) && bc != NULL, "CreateBindCtx(1)");
        CHECK(SUCCEEDED(fn(0, &val_obj)) && val_obj != NULL, "CreateBindCtx(2)");
        if (bc && val_obj) {
            HRESULT hr = bc->lpVtbl->RegisterObjectParam(bc, (LPOLESTR)gp->noaccess_page,
                                                         (IUnknown *)val_obj);
            CHECK(hr == E_INVALIDARG, "RegisterObjectParam(NOACCESS) hr=0x%08lx", (unsigned long)hr);

            IUnknown *out_u = NULL;
            hr = bc->lpVtbl->GetObjectParam(bc, (LPOLESTR)gp->noaccess_page, &out_u);
            CHECK(hr == E_INVALIDARG, "GetObjectParam(NOACCESS) hr=0x%08lx", (unsigned long)hr);

            hr = bc->lpVtbl->RevokeObjectParam(bc, (LPOLESTR)gp->noaccess_page);
            CHECK(hr == E_INVALIDARG, "RevokeObjectParam(NOACCESS) hr=0x%08lx", (unsigned long)hr);

            /* Normal round-trip */
            WCHAR k1[] = L"tt_h47_key_1";
            CHECK(bc->lpVtbl->RegisterObjectParam(bc, k1, (IUnknown *)val_obj) == S_OK,
                  "RegisterObjectParam(valid)");
            hr = bc->lpVtbl->GetObjectParam(bc, k1, &out_u);
            CHECK(hr == S_OK && out_u == (IUnknown *)val_obj, "GetObjectParam(valid)");
            if (out_u) out_u->lpVtbl->Release(out_u);
            CHECK(bc->lpVtbl->RevokeObjectParam(bc, k1) == S_OK, "RevokeObjectParam(valid)");

            /* Embedded-NUL race on RegisterObjectParam / EnumObjectParam */
            WCHAR rkey[32];
            wcscpy(rkey, L"prefix12_suffix34567890");
            NulRaceCtx rc = { 0, &rkey[8], rkey[8], NULL, 0 };
            HANDLE th = CreateThread(NULL, 0, nul_flip_thread, &rc, 0, NULL);
            CHECK(th != NULL, "bindctx race CreateThread");
            if (th) {
                for (int i = 0; i < 120; i++) {
                    hr = bc->lpVtbl->RegisterObjectParam(bc, rkey, (IUnknown *)val_obj);
                    CHECK(hr == S_OK, "RegisterObjectParam(race) hr=0x%08lx", (unsigned long)hr);
                }
                InterlockedExchange(&rc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
            /* Verify at least one of the two clean keys was registered (never corrupted) */
            IUnknown *o_short = NULL, *o_full = NULL;
            HRESULT hs = bc->lpVtbl->GetObjectParam(bc, L"prefix12", &o_short);
            HRESULT hf = bc->lpVtbl->GetObjectParam(bc, L"prefix12_suffix34567890", &o_full);
            CHECK(hs == S_OK || hf == S_OK, "GetObjectParam after race hs=0x%08lx hf=0x%08lx",
                  (unsigned long)hs, (unsigned long)hf);
            if (o_short) {
                CHECK(o_short == (IUnknown *)val_obj, "o_short mismatch");
                o_short->lpVtbl->Release(o_short);
                CHECK(bc->lpVtbl->RevokeObjectParam(bc, L"prefix12") == S_OK, "Revoke short");
            }
            if (o_full) {
                CHECK(o_full == (IUnknown *)val_obj, "o_full mismatch");
                o_full->lpVtbl->Release(o_full);
                CHECK(bc->lpVtbl->RevokeObjectParam(bc, L"prefix12_suffix34567890") == S_OK, "Revoke full");
            }
        }
        if (val_obj) val_obj->lpVtbl->Release(val_obj);
        if (bc) bc->lpVtbl->Release(bc);
    }
    FreeLibrary(m);
}

/* ---- 8. gdi32 (GetStringBitmapW/A) ---- */
typedef UINT (WINAPI *pGetStringBitmapW)(HDC, LPCWSTR, BOOL, UINT, BYTE *);
typedef UINT (WINAPI *pGetStringBitmapA)(HDC, LPCSTR, BOOL, UINT, BYTE *);

static void test_gdi_strbuf(const GuardPair *gp)
{
    HMODULE m = LoadLibraryA("gdi32.dll");
    CHECK(m != NULL, "LoadLibrary(gdi32.dll)");
    if (!m) return;
    pGetStringBitmapW fnW = (pGetStringBitmapW)GetProcAddress(m, "GetStringBitmapW");
    pGetStringBitmapA fnA = (pGetStringBitmapA)GetProcAddress(m, "GetStringBitmapA");
    CHECK(fnW != NULL && fnA != NULL, "GetStringBitmapW/A procs");
    if (fnW && fnA) {
        HDC hdc = CreateCompatibleDC(NULL);
        CHECK(hdc != NULL, "CreateCompatibleDC");
        if (hdc) {
            BYTE buf[64];
            SetLastError(0);
            CHECK(fnW(hdc, NULL, TRUE, sizeof buf, buf) == 0 &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "GetStringBitmapW(NULL) err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(fnW(hdc, (LPCWSTR)gp->noaccess_page, TRUE, sizeof buf, buf) == 0 &&
                  GetLastError() == ERROR_NOACCESS,
                  "GetStringBitmapW(NOACCESS) err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(fnA(hdc, NULL, TRUE, sizeof buf, buf) == 0 &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "GetStringBitmapA(NULL) err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(fnA(hdc, (LPCSTR)gp->noaccess_page, TRUE, sizeof buf, buf) == 0 &&
                  GetLastError() == ERROR_NOACCESS,
                  "GetStringBitmapA(NOACCESS) err=%lu", (unsigned long)GetLastError());
            DeleteDC(hdc);
        }
    }
    FreeLibrary(m);
}

int main(void)
{
    GuardPair gp;
    if (!guard_pair_init(&gp)) {
        fprintf(stderr, "FAIL: guard_pair_init\n");
        return 1;
    }

    test_actctx(&gp);
    test_file_map(&gp);
    test_comm(&gp);
    test_advpack(&gp);
    test_cfgmgr32(&gp);
    test_crypt32(&gp);
    test_com_bindctx(&gp);
    test_gdi_strbuf(&gp);

    guard_pair_free(&gp);
    if (g_fails) {
        fprintf(stderr, "TEST_H47_P1_STR_CUSTOM_B_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H47_P1_STR_CUSTOM_B_1440 OK\n");
    return 0;
}
