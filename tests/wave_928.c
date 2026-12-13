/*
 * wave_928.c: Wave 928 dual-arch regression test for final 17-DLL Matrix OK->EXC zero-kill.
 * Covers: d3d10, d3d10_1, dcomp, avifil32, imm32, dhcpcsvc, rasapi32, t2embed, coremessaging,
 * sensapi, uxtheme, xaudio2_8, ktmw32, mscat32, windows.storage, olecli32, olesvr32.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_fail++; \
    } \
} while (0)

static void *alloc_unmapped(void)
{
    void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(p != NULL);
    return p;
}

static void test_d3d10_family(const char *dll, void *bad)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL);
    if (!m) return;

    typedef const char *(WINAPI *prof_t)(void *);
    prof_t gv = (prof_t)GetProcAddress(m, "D3D10GetVertexShaderProfile");
    prof_t gp = (prof_t)GetProcAddress(m, "D3D10GetPixelShaderProfile");
    prof_t gg = (prof_t)GetProcAddress(m, "D3D10GetGeometryShaderProfile");
    CHECK(gv && gp && gg);
    if (gv && gp && gg) {
        DWORD bogus[4] = { 0xdeadbeefu, 0, 0, 0 };
        CHECK(gv(NULL) != NULL && strcmp(gv(NULL), "vs_4_0") == 0);
        CHECK(gv(bad) != NULL && strcmp(gv(bad), "vs_4_0") == 0);
        CHECK(gv(bogus) != NULL && strcmp(gv(bogus), "vs_4_0") == 0);
        CHECK(gp((void *)(uintptr_t)0xdeadbeefu) != NULL && strcmp(gp(bad), "ps_4_0") == 0);
        CHECK(gg(bogus) != NULL && strcmp(gg(bad), "gs_4_0") == 0);
    }

    typedef HRESULT (WINAPI *cs_t)(const char *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, void **, void **);
    typedef HRESULT (WINAPI *ce_t)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, void **, void **);
    cs_t cs = (cs_t)GetProcAddress(m, "D3D10CompileShader");
    ce_t ce = (ce_t)GetProcAddress(m, "D3D10CompileEffectFromMemory");
    CHECK(cs && ce);
    if (cs && ce) {
        void *out = NULL, *err = NULL;
        DWORD bogus[4] = { 0xdeadbeefu, 0xdeadbeefu, 0, 0 };
        CHECK(FAILED(cs(NULL, 0, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL)));
        CHECK(FAILED(cs((const char *)bogus, 0xffffffffu, NULL, bogus, bogus, "main", "ps_4_0", 0xffffffffu, &out, &err)));
        CHECK(FAILED(cs("x", 1, NULL, NULL, NULL, "main", "ps_4_0", 0, (void **)bad, NULL)));
        CHECK(FAILED(ce(NULL, 0, NULL, NULL, NULL, 0, 0, NULL, NULL)));
        CHECK(FAILED(ce(bogus, 0xffffffffu, NULL, bogus, bogus, 0xffffffffu, 0xffffffffu, &out, &err)));
        CHECK(FAILED(ce((void *)"x", 1, NULL, NULL, NULL, 0, 0, (void **)bad, NULL)));
    }

    typedef HRESULT (WINAPI *sig_t)(const void *, SIZE_T, void **);
    sig_t si = (sig_t)GetProcAddress(m, "D3D10GetInputSignatureBlob");
    sig_t so = (sig_t)GetProcAddress(m, "D3D10GetOutputSignatureBlob");
    sig_t sio = (sig_t)GetProcAddress(m, "D3D10GetInputAndOutputSignatureBlob");
    sig_t dbg = (sig_t)GetProcAddress(m, "D3D10GetShaderDebugInfo");
    if (si && so && sio) {
        void *b = NULL;
        CHECK(si(bad, 64, (void **)bad) == E_FAIL);
        CHECK(so(bad, 64, (void **)bad) == E_FAIL);
        CHECK(sio(bad, 64, (void **)bad) == E_FAIL);
        if (dbg) CHECK(dbg(bad, 64, (void **)bad) == E_FAIL);
        CHECK(si(bad, 64, &b) == E_FAIL && b == NULL);
    }
}

static void test_dcomp(void *bad)
{
    HMODULE m = LoadLibraryA("dcomp.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef HRESULT (WINAPI *dc_t)(void *, const GUID *, void **);
    const char *names[3] = { "DCompositionCreateDevice", "DCompositionCreateDevice2", "DCompositionCreateDevice3" };
    GUID bogus_iid = { 0x11111111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    DWORD bogus_dev[4] = { 0xdeadbeefu, 0, 0, 0 };
    for (int i = 0; i < 3; i++) {
        dc_t fn = (dc_t)GetProcAddress(m, names[i]);
        CHECK(fn != NULL);
        if (!fn) continue;
        void *out = (void *)1;
        CHECK(fn(NULL, NULL, NULL) == E_INVALIDARG);
        CHECK(fn(bogus_dev, &bogus_iid, &out) == E_NOINTERFACE && out == NULL);
        CHECK(fn((void *)(uintptr_t)0xdeadbeefu, &bogus_iid, &out) == E_NOINTERFACE);
        CHECK(fn(NULL, (const GUID *)bad, &out) == E_INVALIDARG);
        CHECK(fn(NULL, &bogus_iid, (void **)bad) == E_INVALIDARG);
    }
}

static void test_avifil32(void *bad)
{
    HMODULE m = LoadLibraryA("avifil32.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef HRESULT (WINAPI *bf_a_t)(char *, LONG, BOOL);
    typedef HRESULT (WINAPI *os_a_t)(void **, const char *, DWORD, LONG, UINT, GUID *);
    typedef HRESULT (WINAPI *os_w_t)(void **, const WCHAR *, DWORD, LONG, UINT, GUID *);
    bf_a_t bf = (bf_a_t)GetProcAddress(m, "AVIBuildFilter");
    bf_a_t bfa = (bf_a_t)GetProcAddress(m, "AVIBuildFilterA");
    os_a_t osa = (os_a_t)GetProcAddress(m, "AVIStreamOpenFromFileA");
    os_w_t osw = (os_w_t)GetProcAddress(m, "AVIStreamOpenFromFileW");
    CHECK(bf && bfa && osa && osw);
    if (bf && bfa) {
        CHECK(bf((char *)bad, 16, FALSE) == (HRESULT)0x80044074L);
        CHECK(bfa((char *)bad, 16, FALSE) == (HRESULT)0x80044074L);
        CHECK(bfa(NULL, 0, FALSE) == (HRESULT)0x8004406AL);
    }
    if (osa && osw) {
        /* COM/AVIFileInit not initialized yet -> CO_E_NOTINITIALIZED (0x800401f0) */
        CHECK(osa((void **)(uintptr_t)0xdeadbeefu, (const char *)(uintptr_t)0xdeadbeefu, 0, 0, 0, NULL) == (HRESULT)0x800401f0L);
        CHECK(osw((void **)(uintptr_t)0xdeadbeefu, (const WCHAR *)(uintptr_t)0xdeadbeefu, 0, 0, 0, NULL) == (HRESULT)0x800401f0L);
        CHECK(osa(NULL, NULL, 0, 0, 0, NULL) == (HRESULT)0x80040154L);
        CHECK(osw(NULL, NULL, 0, 0, 0, NULL) == (HRESULT)0x8004406AL);
    }
}

static void test_imm32(void *bad)
{
    HMODULE m = LoadLibraryA("imm32.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef BOOL (WINAPI *eic_t)(DWORD, void *, LPARAM);
    eic_t fn = (eic_t)GetProcAddress(m, "ImmEnumInputContext");
    CHECK(fn != NULL);
    if (!fn) return;
    DWORD data_buf[4] = { 0 };
    CHECK(fn(0, NULL, 0) == FALSE);
    CHECK(fn(0xdeadbeefu, bad, 0) == FALSE);
    CHECK(fn(1u, data_buf, 0) == FALSE);
    CHECK(fn((DWORD)-1, bad, 0) == FALSE);
    CHECK(fn((DWORD)-1, data_buf, 0) == FALSE);
}

static void test_dhcpcsvc(void *bad)
{
    HMODULE m = LoadLibraryA("dhcpcsvc.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef DWORD (WINAPI *raw9_t)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    raw9_t fn = (raw9_t)GetProcAddress(m, "DhcpRequestParams");
    CHECK(fn != NULL);
    if (!fn) return;
#ifdef _WIN64
    /* Win64 ABI passes 16-byte DHCPCAPI_PARAMS_ARRAY by hidden pointer */
    CHECK(fn(0, 0, 0, 0, 0, 0, 0, 0, 0) == ERROR_INVALID_PARAMETER);
    CHECK(fn(0, 0, (uintptr_t)bad, (uintptr_t)bad, (uintptr_t)bad, (uintptr_t)bad, (uintptr_t)bad, (uintptr_t)bad, 0) == ERROR_INVALID_PARAMETER);
#else
    /* x86 passes 8-byte structs by value on stack (11 DWORD args total) */
    typedef DWORD (WINAPI *raw11_t)(DWORD, void *, WCHAR *, void *, ULONG, void *, ULONG, void *, BYTE *, DWORD *, WCHAR *);
    raw11_t fn32 = (raw11_t)GetProcAddress(m, "DhcpRequestParams");
    CHECK(fn32(0, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
#endif
}

static void test_coremessaging(void *bad)
{
    HMODULE m = LoadLibraryA("coremessaging.dll");
    CHECK(m != NULL);
    if (!m) return;
#ifdef _WIN64
    /* Win64 ABI passes 12-byte DispatcherQueueOptions by hidden pointer in RCX */
    typedef HRESULT (WINAPI *raw2_t)(uintptr_t, uintptr_t);
    raw2_t fn = (raw2_t)GetProcAddress(m, "CreateDispatcherQueueController");
    CHECK(fn != NULL);
    if (fn) {
        CHECK(fn(0, 0) == E_POINTER);
        CHECK(fn((uintptr_t)0xdeadbeefu, (uintptr_t)0xdeadbeefu) == E_POINTER);
        CHECK(fn((uintptr_t)bad, (uintptr_t)bad) == E_POINTER);
    }
#else
    struct dq_opt { DWORD dwSize; int threadType; int apartmentType; };
    typedef HRESULT (WINAPI *dqc_t)(struct dq_opt, void **);
    dqc_t fn = (dqc_t)GetProcAddress(m, "CreateDispatcherQueueController");
    CHECK(fn != NULL);
    if (fn) {
        struct dq_opt z = { 0, 0, 0 };
        void *out = NULL;
        CHECK(fn(z, NULL) == E_POINTER);
        CHECK(fn(z, &out) == E_INVALIDARG);
    }
#endif
}

static void test_rasapi32(void *bad)
{
    HMODULE m = LoadLibraryA("rasapi32.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef DWORD (WINAPI *ras3_t)(void *, DWORD *, DWORD *);
    const char *names[4] = { "RasEnumConnectionsA", "RasEnumConnectionsW", "RasEnumDevicesA", "RasEnumDevicesW" };
    for (int i = 0; i < 4; i++) {
        ras3_t fn = (ras3_t)GetProcAddress(m, names[i]);
        CHECK(fn != NULL);
        if (!fn) continue;
        DWORD cb = 4, n = 0;
        CHECK(fn(NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fn((void *)(uintptr_t)0xdeadbeefu, &cb, &n) == 632u /* ERROR_INVALID_SIZE */);
        CHECK(fn(bad, &cb, &n) == 632u);
        CHECK(fn(NULL, (DWORD *)bad, &n) == ERROR_INVALID_PARAMETER);
    }
}

static void test_t2embed(void *bad)
{
    HMODULE m = LoadLibraryA("t2embed.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef LONG (WINAPI *t2l_t)(HANDLE *, ULONG, ULONG *, ULONG, ULONG *, void *, void *, LPWSTR, LPSTR, void *);
    t2l_t fn = (t2l_t)GetProcAddress(m, "TTLoadEmbeddedFont");
    CHECK(fn != NULL);
    if (!fn) return;
    HANDLE hf = NULL;
    ULONG priv = 0, st = 0;
    DWORD data_buf[4] = { 0xdeadbeefu, 0, 0, 0 };
    CHECK(fn(NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL) == 0x0008);
    CHECK(fn((HANDLE *)bad, 0, &priv, 0, &st, NULL, NULL, NULL, NULL, NULL) == 0x0013);
    CHECK(fn(&hf, 0xffffffffu, &priv, 0, &st, data_buf, NULL, NULL, NULL, NULL) == 0x010C);
    CHECK(fn(&hf, 0, &priv, 0, &st, data_buf, NULL, NULL, NULL, data_buf) == 0x0105);
    CHECK(fn(&hf, 0, &priv, 0, &st, data_buf, NULL, NULL, NULL, NULL) == 0x0105);
}

static void test_sensapi(void *bad)
{
    HMODULE m = LoadLibraryA("sensapi.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef BOOL (WINAPI *ra_t)(const char *, void *);
    typedef BOOL (WINAPI *rw_t)(const WCHAR *, void *);
    ra_t ra = (ra_t)GetProcAddress(m, "IsDestinationReachableA");
    rw_t rw = (rw_t)GetProcAddress(m, "IsDestinationReachableW");
    CHECK(ra && rw);
    if (ra && rw) {
        SetLastError(0);
        CHECK(ra((const char *)bad, bad) == FALSE && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);
        SetLastError(0);
        CHECK(rw((const WCHAR *)bad, bad) == FALSE && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);
        CHECK(ra("127.0.0.1", NULL) == TRUE);
    }
}

static void test_uxtheme(void *bad)
{
    HMODULE m = LoadLibraryA("uxtheme.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef HRESULT (WINAPI *dtb_t)(HANDLE, HDC, int, int, const RECT *, const RECT *);
    typedef HRESULT (WINAPI *dtt_t)(HANDLE, HDC, int, int, LPCWSTR, int, DWORD, DWORD, const RECT *);
    dtb_t dtb = (dtb_t)GetProcAddress(m, "DrawThemeBackground");
    dtt_t dtt = (dtt_t)GetProcAddress(m, "DrawThemeText");
    CHECK(dtb && dtt);
    if (dtb && dtt) {
        CHECK(dtb((HANDLE)bad, (HDC)bad, 0, 0, (const RECT *)bad, (const RECT *)bad) == (HRESULT)0x80070006L);
        CHECK(dtt((HANDLE)bad, (HDC)bad, 0, 0, (LPCWSTR)bad, 0, 0, 0, (const RECT *)bad) == (HRESULT)0x80070006L);
    }
}

static void test_xaudio2_8(void *bad)
{
    HMODULE m = LoadLibraryA("xaudio2_8.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef HRESULT (WINAPI *xa_t)(void **, UINT32, UINT32);
    typedef void (__cdecl *x3d_t)(const BYTE *, const void *, const void *, UINT32, void *);
    xa_t xa = (xa_t)GetProcAddress(m, "XAudio2Create");
    x3d_t x3d = (x3d_t)GetProcAddress(m, "X3DAudioCalculate");
    CHECK(xa && x3d);
    if (xa) {
        CHECK(xa((void **)bad, 0, 0) == (HRESULT)0x88960001L);
        CHECK(xa(NULL, 0, 0) == (HRESULT)0x88960001L);
    }
    if (x3d) {
        x3d((const BYTE *)(uintptr_t)0xdeadbeefu, (const void *)(uintptr_t)0xdeadbeefu,
            (const void *)(uintptr_t)0xdeadbeefu, 0xffffffffu, (void *)(uintptr_t)0xdeadbeefu);
        x3d((const BYTE *)bad, bad, bad, 0xffffffffu, bad);
    }
}

static void test_ktmw32(void *bad)
{
    HMODULE m = LoadLibraryA("ktmw32.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef HANDLE (WINAPI *ct_t)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    ct_t fn = (ct_t)GetProcAddress(m, "CreateTransaction");
    CHECK(fn != NULL);
    if (!fn) return;
    SetLastError(0);
    CHECK(fn((void *)(uintptr_t)0xdeadbeefu, NULL, 0, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(fn(bad, bad, 0, 0, 0, 0, (LPWSTR)bad) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE h = fn(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && h != NULL);
    if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

static void test_mscat32(void *bad)
{
    HMODULE m = LoadLibraryA("mscat32.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef void *(WINAPI *put_t)(HANDLE, WCHAR *, DWORD, DWORD, BYTE *);
    put_t fn = (put_t)GetProcAddress(m, "CryptCATPutCatAttrInfo");
    CHECK(fn != NULL);
    if (!fn) return;
    SetLastError(0);
    CHECK(fn((HANDLE)bad, (WCHAR *)bad, 0, 4, (BYTE *)bad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_windows_storage(void *bad)
{
    HMODULE m = LoadLibraryA("windows.storage.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef HRESULT (WINAPI *shgfp_t)(HWND, int, HANDLE, DWORD, LPWSTR);
    shgfp_t fn = (shgfp_t)GetProcAddress(m, "SHGetFolderPathW");
    CHECK(fn != NULL);
    if (!fn) return;
    SetLastError(0);
    CHECK(fn(NULL, 0, (HANDLE)(uintptr_t)0xdeadbeefu, 0, (LPWSTR)bad) == (HRESULT)0x80070006L && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(fn(NULL, 0, NULL, 0xffffffffu, (LPWSTR)bad) == E_INVALIDARG);
    WCHAR buf[MAX_PATH] = { 0 };
    CHECK(fn(NULL, 0x0005 /* CSIDL_PERSONAL */, NULL, 0, buf) == S_OK && buf[0] != 0);
    buf[0] = 0;
    CHECK(fn(NULL, 0x0024 /* CSIDL_WINDOWS */, NULL, 2, buf) == S_OK && buf[0] != 0);
}

static void test_olecli_olesvr(void *bad)
{
    HMODULE cli = LoadLibraryA("olecli32.dll");
    if (cli) {
        typedef LONG (WINAPI *qclip_t)(const char *, LONG, ULONG);
        typedef LONG (WINAPI *cclip_t)(const char *, void *, LONG_PTR, const char *, void **, LONG, ULONG);
        typedef LONG (WINAPI *save_t)(void *, void *);
        qclip_t qc = (qclip_t)GetProcAddress(cli, "OleQueryCreateFromClip");
        qclip_t ql = (qclip_t)GetProcAddress(cli, "OleQueryLinkFromClip");
        cclip_t cc = (cclip_t)GetProcAddress(cli, "OleCreateFromClip");
        cclip_t cl = (cclip_t)GetProcAddress(cli, "OleCreateLinkFromClip");
        save_t sv = (save_t)GetProcAddress(cli, "OleSaveToStream");
        CHECK(qc && ql && cc && cl && sv);
        if (qc && ql) {
            CHECK(qc((const char *)bad, 0, 0) == 0x10);
            CHECK(ql((const char *)bad, 0, 0) == 0x10);
            CHECK(qc("StdFileEditing", 99, 0) == 0x0f);
        }
        if (cc && cl) {
            CHECK(cc((const char *)bad, bad, 0xdead, (const char *)bad, (void **)bad, 0, 0) == 0x12);
            CHECK(cl((const char *)bad, bad, 0xdead, (const char *)bad, (void **)bad, 0, 0) == 0x12);
        }
        if (sv) {
            DWORD bogus[4] = { 0xdeadbeefu, 0, 0, 0 };
            CHECK(sv(NULL, NULL) == 0x0d);
            CHECK(sv(bad, bad) == 0x0d);
            CHECK(sv(bogus, bogus) == 0x0d);
        }
    }
    HMODULE svr = LoadLibraryA("olesvr32.dll");
    if (svr) {
        typedef LONG (WINAPI *unb_t)(LONG_PTR, BOOL *);
        unb_t unb = (unb_t)GetProcAddress(svr, "OleUnblockServer");
        CHECK(unb != NULL);
        if (unb) CHECK(unb(0xdead, (BOOL *)bad) == 0x12);
    }
}

int main(void)
{
    void *bad = alloc_unmapped();
    test_d3d10_family("d3d10.dll", bad);
    test_d3d10_family("d3d10_1.dll", bad);
    test_dcomp(bad);
    test_avifil32(bad);
    test_imm32(bad);
    test_dhcpcsvc(bad);
    test_coremessaging(bad);
    test_rasapi32(bad);
    test_t2embed(bad);
    test_sensapi(bad);
    test_uxtheme(bad);
    test_xaudio2_8(bad);
    test_ktmw32(bad);
    test_mscat32(bad);
    test_windows_storage(bad);
    test_olecli_olesvr(bad);
    VirtualFree(bad, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "WAVE_928 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_928 OK\n");
    return 0;
}
