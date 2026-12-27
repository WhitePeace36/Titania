/*
 * Hunt-16 Sibling regression test:
 *   - SIB-H16STR-1: src/msctf.cpp context_unserialize_property unchecked got > hdr.cb
 *     from malicious guest IStream::Read (VT_BSTR / VT_I4 / VT_I2 heap over-read,
 *     both direct pStream and ITfPersistentPropertyLoaderACP::LoadProperty paths,
 *     plus valid positive controls).
 *   - SIB-H16-ABI-2: user32 DISPLAYCONFIG_VIDEO_SIGNAL_INFO / TARGET_PREFERRED_MODE /
 *     MODE_INFO 8-byte ABI alignment & runtime DisplayConfigGetDeviceInfo check.
 *   - SIB-H16SP-15: proclist.cpp page mapping via try_wrap_shared smoke check.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msctf.h>
#include <textstor.h>
#include <tlhelp32.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: %s -- ", __FILE__, __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

/* ---- SIB-H16STR-1 mocks ---- */

typedef struct {
    ISequentialStream iface;
    LONG ref;
    BYTE payload[32];
    ULONG copy_len;
    ULONG fake_got;
    int eof_after_first;
    int reads;
} MalStream;

static HRESULT WINAPI ms_qi(ISequentialStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&((MalStream *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(ISequentialStream *s) { return (ULONG)InterlockedIncrement(&((MalStream *)s)->ref); }
static ULONG WINAPI ms_release(ISequentialStream *s) { return (ULONG)InterlockedDecrement(&((MalStream *)s)->ref); }
static HRESULT WINAPI ms_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *got)
{
    MalStream *m = (MalStream *)s;
    if (m->eof_after_first && m->reads++ > 0) {
        if (got) *got = 0;
        return S_FALSE;
    }
    ULONG n = cb < m->copy_len ? cb : m->copy_len;
    if (n && pv) memcpy(pv, m->payload, n);
    if (got) *got = m->fake_got;
    return S_OK;
}
static HRESULT WINAPI ms_write(ISequentialStream *s, const void *pv, ULONG cb, ULONG *wr)
{ (void)s; (void)pv; (void)cb; if (wr) *wr = 0; return E_NOTIMPL; }
static ISequentialStreamVtbl g_ms_vtbl = { ms_qi, ms_addref, ms_release, ms_read, ms_write };

typedef struct {
    ITfPersistentPropertyLoaderACP iface;
    LONG ref;
    MalStream *stm;
} MockLoader;

static HRESULT WINAPI ml_qi(ITfPersistentPropertyLoaderACP *l, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfPersistentPropertyLoaderACP)) {
        InterlockedIncrement(&((MockLoader *)l)->ref);
        *out = l;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ml_addref(ITfPersistentPropertyLoaderACP *l) { return (ULONG)InterlockedIncrement(&((MockLoader *)l)->ref); }
static ULONG WINAPI ml_release(ITfPersistentPropertyLoaderACP *l) { return (ULONG)InterlockedDecrement(&((MockLoader *)l)->ref); }
static HRESULT WINAPI ml_load(ITfPersistentPropertyLoaderACP *l, const TF_PERSISTENT_PROPERTY_HEADER_ACP *h, IStream **pp)
{
    MockLoader *ml = (MockLoader *)l;
    (void)h;
    InterlockedIncrement(&ml->stm->ref);
    *pp = (IStream *)&ml->stm->iface;
    return S_OK;
}
static ITfPersistentPropertyLoaderACPVtbl g_ml_vtbl = { ml_qi, ml_addref, ml_release, ml_load };

typedef struct {
    ITfProperty iface;
    LONG ref;
    int set_calls;
    VARTYPE last_vt;
    LONG last_lval;
    UINT last_bstr_len;
    WCHAR last_bstr[16];
} SpyProp;

static HRESULT WINAPI sp_qi(ITfProperty *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfProperty)) {
        InterlockedIncrement(&((SpyProp *)p)->ref);
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sp_addref(ITfProperty *p) { return (ULONG)InterlockedIncrement(&((SpyProp *)p)->ref); }
static ULONG WINAPI sp_release(ITfProperty *p) { return (ULONG)InterlockedDecrement(&((SpyProp *)p)->ref); }
static HRESULT WINAPI sp_stub(ITfProperty *p, ...) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI sp_setval(ITfProperty *p, TfEditCookie ec, ITfRange *r, const VARIANT *v)
{
    SpyProp *sp = (SpyProp *)p;
    (void)ec; (void)r;
    sp->set_calls++;
    if (v) {
        sp->last_vt = v->vt;
        sp->last_lval = v->lVal;
        sp->last_bstr_len = 0;
        sp->last_bstr[0] = 0;
        if (v->vt == VT_BSTR && v->bstrVal) {
            sp->last_bstr_len = SysStringLen(v->bstrVal);
            UINT n = sp->last_bstr_len < 15 ? sp->last_bstr_len : 15;
            memcpy(sp->last_bstr, v->bstrVal, n * sizeof(WCHAR));
            sp->last_bstr[n] = 0;
        }
    }
    return S_OK;
}
static ITfPropertyVtbl g_sp_vtbl = {
    sp_qi, sp_addref, sp_release,
    (void *)sp_stub, (void *)sp_stub, (void *)sp_stub, (void *)sp_stub,
    (void *)sp_stub, (void *)sp_stub, sp_setval, (void *)sp_stub
};

typedef struct {
    ITfEditSession iface;
    LONG ref;
    ITfContext *ctx;
} UnsecEditSession;

static HRESULT WINAPI ues_qi(ITfEditSession *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfEditSession)) {
        InterlockedIncrement(&((UnsecEditSession *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ues_addref(ITfEditSession *s) { return (ULONG)InterlockedIncrement(&((UnsecEditSession *)s)->ref); }
static ULONG WINAPI ues_release(ITfEditSession *s) { return (ULONG)InterlockedDecrement(&((UnsecEditSession *)s)->ref); }
static HRESULT WINAPI ues_do(ITfEditSession *s, TfEditCookie ec)
{
    UnsecEditSession *u = (UnsecEditSession *)s;
    (void)ec;
    ITfContextOwnerServices *cos = NULL;
    HRESULT hr = ITfContext_QueryInterface(u->ctx, &IID_ITfContextOwnerServices, (void **)&cos);
    CHECK(hr == S_OK && cos, "QI ITfContextOwnerServices hr=%#lx", (unsigned long)hr);
    if (!cos) return S_OK;

    /* Case 1: Malicious VT_BSTR claiming got = 38 > hdr.cb = 6 (heap over-read) */
    {
        TF_PERSISTENT_PROPERTY_HEADER_ACP hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.cb = 6;
        MalStream stm;
        memset(&stm, 0, sizeof stm);
        stm.iface.lpVtbl = &g_ms_vtbl;
        stm.ref = 1;
        stm.payload[0] = (BYTE)VT_BSTR;
        stm.payload[1] = 0;
        stm.payload[2] = 32; /* blen = 32 bytes (16 WCHARs) past 6-byte wire buffer */
        stm.copy_len = 6;
        stm.fake_got = 38;
        SpyProp prop;
        memset(&prop, 0, sizeof prop);
        prop.iface.lpVtbl = &g_sp_vtbl;
        prop.ref = 1;
        hr = ITfContextOwnerServices_Unserialize(cos, &prop.iface, &hdr, (IStream *)&stm.iface, NULL);
        CHECK(FAILED(hr), "VT_BSTR got>hdr.cb must fail, got hr=%#lx", (unsigned long)hr);
        CHECK(prop.set_calls == 0, "VT_BSTR got>hdr.cb must not call SetValue, calls=%d", prop.set_calls);
        CHECK(stm.ref == 1, "direct stream ref=%ld", (long)stm.ref);
    }

    /* Case 2: Malicious VT_I4 claiming got = 6 > hdr.cb = 2 (reads wire[2..5] OOB) */
    {
        TF_PERSISTENT_PROPERTY_HEADER_ACP hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.cb = 2;
        MalStream stm;
        memset(&stm, 0, sizeof stm);
        stm.iface.lpVtbl = &g_ms_vtbl;
        stm.ref = 1;
        stm.payload[0] = (BYTE)VT_I4;
        stm.payload[1] = 0;
        stm.copy_len = 2;
        stm.fake_got = 6;
        SpyProp prop;
        memset(&prop, 0, sizeof prop);
        prop.iface.lpVtbl = &g_sp_vtbl;
        prop.ref = 1;
        hr = ITfContextOwnerServices_Unserialize(cos, &prop.iface, &hdr, (IStream *)&stm.iface, NULL);
        CHECK(FAILED(hr), "VT_I4 got>hdr.cb must fail, got hr=%#lx", (unsigned long)hr);
        CHECK(prop.set_calls == 0, "VT_I4 got>hdr.cb must not call SetValue, calls=%d", prop.set_calls);
    }

    /* Case 3: Malicious VT_I2 claiming got = 4 > hdr.cb = 2 (reads wire[2..3] OOB) */
    {
        TF_PERSISTENT_PROPERTY_HEADER_ACP hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.cb = 2;
        MalStream stm;
        memset(&stm, 0, sizeof stm);
        stm.iface.lpVtbl = &g_ms_vtbl;
        stm.ref = 1;
        stm.payload[0] = (BYTE)VT_I2;
        stm.payload[1] = 0;
        stm.copy_len = 2;
        stm.fake_got = 4;
        SpyProp prop;
        memset(&prop, 0, sizeof prop);
        prop.iface.lpVtbl = &g_sp_vtbl;
        prop.ref = 1;
        hr = ITfContextOwnerServices_Unserialize(cos, &prop.iface, &hdr, (IStream *)&stm.iface, NULL);
        CHECK(FAILED(hr), "VT_I2 got>hdr.cb must fail, got hr=%#lx", (unsigned long)hr);
        CHECK(prop.set_calls == 0, "VT_I2 got>hdr.cb must not call SetValue, calls=%d", prop.set_calls);
    }

    /* Case 4: Malicious stream delivered via ITfPersistentPropertyLoaderACP::LoadProperty */
    {
        TF_PERSISTENT_PROPERTY_HEADER_ACP hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.cb = 6;
        MalStream stm;
        memset(&stm, 0, sizeof stm);
        stm.iface.lpVtbl = &g_ms_vtbl;
        stm.ref = 1;
        stm.payload[0] = (BYTE)VT_BSTR;
        stm.payload[2] = 16;
        stm.copy_len = 6;
        stm.fake_got = 22;
        MockLoader ldr = { { &g_ml_vtbl }, 1, &stm };
        SpyProp prop;
        memset(&prop, 0, sizeof prop);
        prop.iface.lpVtbl = &g_sp_vtbl;
        prop.ref = 1;
        hr = ITfContextOwnerServices_Unserialize(cos, &prop.iface, &hdr, NULL, &ldr.iface);
        CHECK(FAILED(hr), "loader got>hdr.cb must fail, got hr=%#lx", (unsigned long)hr);
        CHECK(prop.set_calls == 0, "loader got>hdr.cb must not call SetValue, calls=%d", prop.set_calls);
        CHECK(stm.ref == 1, "loader stream must be released cleanly, ref=%ld", (long)stm.ref);
    }

    /* Case 5: Valid VT_BSTR ("Hi") and valid short-read VT_I4 still succeed */
    {
        TF_PERSISTENT_PROPERTY_HEADER_ACP hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.cb = 10;
        MalStream stm;
        memset(&stm, 0, sizeof stm);
        stm.iface.lpVtbl = &g_ms_vtbl;
        stm.ref = 1;
        stm.payload[0] = (BYTE)VT_BSTR;
        stm.payload[2] = 4; /* 2 WCHARs */
        stm.payload[6] = 'H'; stm.payload[7] = 0;
        stm.payload[8] = 'i'; stm.payload[9] = 0;
        stm.copy_len = 10;
        stm.fake_got = 10;
        SpyProp prop;
        memset(&prop, 0, sizeof prop);
        prop.iface.lpVtbl = &g_sp_vtbl;
        prop.ref = 1;
        hr = ITfContextOwnerServices_Unserialize(cos, &prop.iface, &hdr, (IStream *)&stm.iface, NULL);
        CHECK(hr == S_OK, "valid VT_BSTR hr=%#lx", (unsigned long)hr);
        CHECK(prop.set_calls == 1 && prop.last_vt == VT_BSTR && prop.last_bstr_len == 2 &&
              prop.last_bstr[0] == L'H' && prop.last_bstr[1] == L'i',
              "valid VT_BSTR value mismatch calls=%d vt=%u len=%u", prop.set_calls, prop.last_vt, prop.last_bstr_len);

        /* Valid short read (got=6 < hdr.cb=16) for VT_I4 */
        hdr.cb = 16;
        memset(&stm.payload, 0, sizeof stm.payload);
        stm.payload[0] = (BYTE)VT_I4;
        stm.payload[2] = 0x78; stm.payload[3] = 0x56; stm.payload[4] = 0x34; stm.payload[5] = 0x12;
        stm.copy_len = 6;
        stm.fake_got = 6;
        stm.eof_after_first = 1;
        stm.reads = 0;
        prop.set_calls = 0;
        hr = ITfContextOwnerServices_Unserialize(cos, &prop.iface, &hdr, (IStream *)&stm.iface, NULL);
        CHECK(hr == S_OK, "valid short-read VT_I4 hr=%#lx", (unsigned long)hr);
        CHECK(prop.set_calls == 1 && prop.last_vt == VT_I4 && prop.last_lval == 0x12345678,
              "valid VT_I4 mismatch calls=%d vt=%u val=%#lx", prop.set_calls, prop.last_vt, (unsigned long)prop.last_lval);
    }

    ITfContextOwnerServices_Release(cos);
    return S_OK;
}
static ITfEditSessionVtbl g_ues_vtbl = { ues_qi, ues_addref, ues_release, ues_do };

static void test_msctf_unserialize_got_bounds(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    ITfThreadMgr *tm = NULL;
    hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr, (void **)&tm);
    CHECK(hr == S_OK && tm, "CoCreateInstance ITfThreadMgr hr=%#lx", (unsigned long)hr);
    if (tm) {
        TfClientId cid = 0;
        ITfDocumentMgr *dm = NULL;
        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        CHECK(ITfThreadMgr_Activate(tm, &cid) == S_OK, "Activate");
        CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm, "CreateDocumentMgr");
        if (dm) {
            CHECK(ITfDocumentMgr_CreateContext(dm, cid, 0, NULL, &ctx, &ec) == S_OK && ctx, "CreateContext");
            if (ctx) {
                CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK, "Push");
                UnsecEditSession es = { { &g_ues_vtbl }, 1, ctx };
                HRESULT shr = E_FAIL;
                hr = ITfContext_RequestEditSession(ctx, cid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &shr);
                CHECK(hr == S_OK && shr == S_OK, "RequestEditSession hr=%#lx shr=%#lx",
                      (unsigned long)hr, (unsigned long)shr);
                ITfDocumentMgr_Pop(dm, TF_POPF_ALL);
                ITfContext_Release(ctx);
            }
            ITfDocumentMgr_Release(dm);
        }
        ITfThreadMgr_Deactivate(tm);
        ITfThreadMgr_Release(tm);
    }
    CoUninitialize();
}

static void test_displayconfig_signal_abi(void)
{
    /* Pin Windows 11 8-byte alignment & exact offsets of DISPLAYCONFIG_VIDEO_SIGNAL_INFO / TARGET_PREFERRED_MODE / MODE_INFO */
    CHECK(sizeof(DISPLAYCONFIG_VIDEO_SIGNAL_INFO) == 48, "sizeof VIDEO_SIGNAL_INFO=%zu", sizeof(DISPLAYCONFIG_VIDEO_SIGNAL_INFO));
    CHECK(sizeof(DISPLAYCONFIG_MODE_INFO) == 64, "sizeof MODE_INFO=%zu", sizeof(DISPLAYCONFIG_MODE_INFO));
    CHECK(sizeof(DISPLAYCONFIG_TARGET_PREFERRED_MODE) == 80, "sizeof TARGET_PREFERRED_MODE=%zu", sizeof(DISPLAYCONFIG_TARGET_PREFERRED_MODE));
    CHECK(offsetof(DISPLAYCONFIG_TARGET_PREFERRED_MODE, width) == 20, "offsetof width=%zu", offsetof(DISPLAYCONFIG_TARGET_PREFERRED_MODE, width));
    CHECK(offsetof(DISPLAYCONFIG_TARGET_PREFERRED_MODE, height) == 24, "offsetof height=%zu", offsetof(DISPLAYCONFIG_TARGET_PREFERRED_MODE, height));
    CHECK(offsetof(DISPLAYCONFIG_TARGET_PREFERRED_MODE, targetMode) == 32, "offsetof targetMode=%zu", offsetof(DISPLAYCONFIG_TARGET_PREFERRED_MODE, targetMode));
    CHECK(offsetof(DISPLAYCONFIG_MODE_INFO, targetMode) == 16, "offsetof MODE_INFO.targetMode=%zu", offsetof(DISPLAYCONFIG_MODE_INFO, targetMode));

    UINT32 np = 0, nm = 0;
    LONG rc = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    if (rc == ERROR_SUCCESS && np > 0 && nm > 0 && np <= 16 && nm <= 32) {
        DISPLAYCONFIG_PATH_INFO pi[16];
        DISPLAYCONFIG_MODE_INFO mi[32];
        rc = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL);
        CHECK(rc == ERROR_SUCCESS && np >= 1, "QueryDisplayConfig rc=%ld np=%u", (long)rc, np);
        if (rc == ERROR_SUCCESS && np >= 1) {
            DISPLAYCONFIG_TARGET_PREFERRED_MODE pm;
            memset(&pm, 0xCC, sizeof pm);
            pm.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_PREFERRED_MODE;
            pm.header.size = sizeof pm;
            pm.header.adapterId = pi[0].targetInfo.adapterId;
            pm.header.id = pi[0].targetInfo.id;
            rc = DisplayConfigGetDeviceInfo(&pm.header);
            CHECK(rc == ERROR_SUCCESS, "DisplayConfigGetDeviceInfo(GET_TARGET_PREFERRED_MODE) rc=%ld", (long)rc);
            if (rc == ERROR_SUCCESS) {
                CHECK(pm.width > 0 && pm.height > 0, "preferred mode w=%u h=%u", pm.width, pm.height);
                CHECK(pm.targetMode.targetVideoSignalInfo.pixelRate > 0, "pixelRate=%llu",
                      (unsigned long long)pm.targetMode.targetVideoSignalInfo.pixelRate);
                CHECK(pm.targetMode.targetVideoSignalInfo.activeSize.cx == pm.width &&
                      pm.targetMode.targetVideoSignalInfo.activeSize.cy == pm.height,
                      "activeSize=%ux%u vs %ux%u",
                      pm.targetMode.targetVideoSignalInfo.activeSize.cx,
                      pm.targetMode.targetVideoSignalInfo.activeSize.cy,
                      pm.width, pm.height);
            }
        }
    }
}

static void test_proclist_smoke(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        memset(&pe, 0, sizeof pe);
        pe.dwSize = sizeof pe;
        DWORD self = GetCurrentProcessId();
        int found = 0;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == self) found = 1;
            } while (Process32NextW(snap, &pe));
        }
        CHECK(found, "self pid %lu found in proclist snapshot", (unsigned long)self);
        CloseHandle(snap);
    }
}

int main(void)
{
    test_msctf_unserialize_got_bounds();
    test_displayconfig_signal_abi();
    test_proclist_smoke();
    if (fails) {
        printf("test_h16_abi_str_1440: %d FAIL\n", fails);
        return 1;
    }
    printf("test_h16_abi_str_1440: OK\n");
    return 0;
}
