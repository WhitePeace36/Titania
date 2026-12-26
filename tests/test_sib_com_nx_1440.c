/*
 * SIB-COM-1 regression test: enforce tt_code_callable in shared COM safety helpers:
 *   1. tt::com_release_safe  (src/util/com_box.h)     via ole32!PropVariantClear
 *   2. tt::com_addref_safe   (src/util/com_box.h)     via ole32!PropVariantCopy
 *   3. tt_probe_com_iface    (src/util/guest_probe.h) via CreateClassMoniker + IPersistStream::Load
 *   4. tt_probe_com_slots    (src/util/com_slots.h)   via ole32!OpenOrCreateStream (check_iunk=false)
 *                                                     and CoRegisterClassObject + CoGetClassObject (check_iunk=true)
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

typedef struct {
    void **vtbl;
    LONG calls;
} MockUnk;

_Static_assert(offsetof(MockUnk, calls) == sizeof(void *), "MockUnk.calls offset");

static HRESULT WINAPI mock_qi_noiface(void *self, const GUID *riid, void **ppv)
{
    MockUnk *m = (MockUnk *)self;
    (void)riid;
    m->calls++;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_inc(void *self)
{
    MockUnk *m = (MockUnk *)self;
    return (ULONG)InterlockedIncrement(&m->calls);
}

static ULONG WINAPI mock_noop_ref(void *self)
{
    (void)self;
    return 1;
}

/* Mock IStream for IPersistStream::Load (ClassMoniker reads {GUID, ULONG=0} = 20 bytes). */
typedef struct {
    void **vtbl;
    LONG read_calls;
} MockStream;

static HRESULT WINAPI mock_stm_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStream *s = (MockStream *)self;
    s->read_calls++;
    if (pv && cb) memset(pv, 0, cb);
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}

static HRESULT WINAPI mock_stm_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)self; (void)pv; (void)cb;
    if (pcbWritten) *pcbWritten = 0;
    return E_NOTIMPL;
}

/* Mock IStorage for OpenOrCreateStream (slot 3 = CreateStream). */
typedef struct {
    void **vtbl;
    LONG create_calls;
} MockStorage;

static HRESULT WINAPI mock_create_stream(void *self, const WCHAR *name, DWORD mode,
                                         DWORD res1, DWORD res2, void **out)
{
    MockStorage *s = (MockStorage *)self;
    (void)name; (void)mode; (void)res1; (void)res2;
    s->create_calls++;
    if (out) *out = NULL;
    return STG_E_ACCESSDENIED;
}

/* Machine-code stub matching mock_inc(MockUnk *self): increments self->calls and returns it. */
#if defined(__x86_64__)
static const unsigned char g_inc_stub[] = {
    0xFF, 0x41, 0x08, /* inc dword ptr [rcx + 8] */
    0x8B, 0x41, 0x08, /* mov eax, [rcx + 8] */
    0xC3              /* ret */
};
#elif defined(__i386__)
static const unsigned char g_inc_stub[] = {
    0x8B, 0x44, 0x24, 0x04, /* mov eax, [esp + 4] */
    0xFF, 0x40, 0x04,       /* inc dword ptr [eax + 4] */
    0x8B, 0x40, 0x04,       /* mov eax, [eax + 4] */
    0xC2, 0x04, 0x00        /* ret 4 */
};
#else
#error unsupported arch
#endif

static void *alloc_stub_page(DWORD final_prot)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memcpy(p, g_inc_stub, sizeof(g_inc_stub));
    DWORD old = 0;
    if (final_prot != PAGE_READWRITE) {
        if (!VirtualProtect(p, 4096, final_prot, &old)) {
            VirtualFree(p, 0, MEM_RELEASE);
            return NULL;
        }
    }
    if ((final_prot & 0xF0u) && !(final_prot & PAGE_GUARD))
        FlushInstructionCache(GetCurrentProcess(), p, sizeof(g_inc_stub));
    return p;
}

typedef HRESULT (WINAPI *pv_clear_t)(PROPVARIANT *);
typedef HRESULT (WINAPI *pv_copy_t)(PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *create_class_mk_t)(const GUID *, void **);
typedef HRESULT (WINAPI *open_or_create_stm_t)(void *, const WCHAR *, void **);
typedef HRESULT (WINAPI *co_reg_cls_t)(const GUID *, void *, DWORD, DWORD, DWORD *);
typedef HRESULT (WINAPI *co_get_cls_t)(const GUID *, DWORD, void *, const GUID *, void **);
typedef HRESULT (WINAPI *co_rev_cls_t)(DWORD);
typedef HRESULT (WINAPI *moniker_load_t)(void *, void *);

static const GUID kTestClsid = {
    0x1440c0a1, 0x51b1, 0x4c0a, { 0x91, 0x44, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x01 }
};

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "LoadLibraryA(ole32.dll)");
    if (!ole32) return 1;

    pv_clear_t pPropVariantClear = (pv_clear_t)GetProcAddress(ole32, "PropVariantClear");
    pv_copy_t pPropVariantCopy = (pv_copy_t)GetProcAddress(ole32, "PropVariantCopy");
    create_class_mk_t pCreateClassMoniker = (create_class_mk_t)GetProcAddress(ole32, "CreateClassMoniker");
    open_or_create_stm_t pOpenOrCreateStream = (open_or_create_stm_t)GetProcAddress(ole32, "OpenOrCreateStream");
    co_reg_cls_t pCoRegisterClassObject = (co_reg_cls_t)GetProcAddress(ole32, "CoRegisterClassObject");
    co_get_cls_t pCoGetClassObject = (co_get_cls_t)GetProcAddress(ole32, "CoGetClassObject");
    co_rev_cls_t pCoRevokeClassObject = (co_rev_cls_t)GetProcAddress(ole32, "CoRevokeClassObject");

    CHECK(pPropVariantClear && pPropVariantCopy && pCreateClassMoniker && pOpenOrCreateStream &&
          pCoRegisterClassObject && pCoGetClassObject && pCoRevokeClassObject,
          "ole32 exports resolved");
    if (!pPropVariantClear || !pPropVariantCopy || !pCreateClassMoniker || !pOpenOrCreateStream ||
        !pCoRegisterClassObject || !pCoGetClassObject || !pCoRevokeClassObject)
        return 1;

    void *page_ro = alloc_stub_page(PAGE_READONLY);
    void *page_rw = alloc_stub_page(PAGE_READWRITE);
    void *page_guard = alloc_stub_page(PAGE_EXECUTE_READ | PAGE_GUARD);
    void *page_rx = alloc_stub_page(PAGE_EXECUTE_READ);
    CHECK(page_ro && page_rw && page_guard && page_rx, "alloc_stub_page succeeded");
    if (!page_ro || !page_rw || !page_guard || !page_rx) return 1;

    void *bad_pages[3] = { page_ro, page_rw, page_guard };
    const char *bad_names[3] = { "PAGE_READONLY", "PAGE_READWRITE", "PAGE_GUARD" };

    /* ------------------------------------------------------------------
     * 1. tt::com_release_safe (src/util/com_box.h) via PropVariantClear
     * ------------------------------------------------------------------ */
    for (int i = 0; i < 3; i++) {
        void *vtbl[3] = { (void *)mock_qi_noiface, (void *)mock_noop_ref, bad_pages[i] };
        MockUnk obj = { vtbl, 0 };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&obj;
        hr = pPropVariantClear(&pv);
        CHECK(hr == S_OK && pv.vt == VT_EMPTY && obj.calls == 0,
              "com_release_safe rejects %s slot 2 (hr=0x%08lx vt=%u calls=%ld)",
              bad_names[i], (unsigned long)hr, (unsigned)pv.vt, (long)obj.calls);
    }
    {
        void *vtbl[3] = { (void *)mock_qi_noiface, (void *)mock_noop_ref, (void *)mock_inc };
        MockUnk obj = { vtbl, 0 };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&obj;
        hr = pPropVariantClear(&pv);
        CHECK(hr == S_OK && pv.vt == VT_EMPTY && obj.calls == 1,
              "com_release_safe calls valid C Release (hr=0x%08lx calls=%ld)", (unsigned long)hr, (long)obj.calls);
    }
    {
        void *vtbl[3] = { (void *)mock_qi_noiface, (void *)mock_noop_ref, page_rx };
        MockUnk obj = { vtbl, 0 };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&obj;
        hr = pPropVariantClear(&pv);
        CHECK(hr == S_OK && pv.vt == VT_EMPTY && obj.calls == 1,
              "com_release_safe calls valid PAGE_EXECUTE_READ Release (hr=0x%08lx calls=%ld)",
              (unsigned long)hr, (long)obj.calls);
    }

    /* ------------------------------------------------------------------
     * 2. tt::com_addref_safe (src/util/com_box.h) via PropVariantCopy
     * ------------------------------------------------------------------ */
    for (int i = 0; i < 3; i++) {
        void *vtbl[3] = { (void *)mock_qi_noiface, bad_pages[i], (void *)mock_noop_ref };
        MockUnk obj = { vtbl, 0 };
        PROPVARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_UNKNOWN;
        src.punkVal = (IUnknown *)&obj;
        hr = pPropVariantCopy(&dst, &src);
        CHECK(hr == E_POINTER && dst.vt == VT_EMPTY && obj.calls == 0,
              "com_addref_safe rejects %s slot 1 (hr=0x%08lx calls=%ld)",
              bad_names[i], (unsigned long)hr, (long)obj.calls);
    }
    {
        void *vtbl[3] = { (void *)mock_qi_noiface, (void *)mock_inc, (void *)mock_noop_ref };
        MockUnk obj = { vtbl, 0 };
        PROPVARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_UNKNOWN;
        src.punkVal = (IUnknown *)&obj;
        hr = pPropVariantCopy(&dst, &src);
        CHECK(hr == S_OK && dst.vt == VT_UNKNOWN && dst.punkVal == (IUnknown *)&obj && obj.calls == 1,
              "com_addref_safe calls valid C AddRef (hr=0x%08lx calls=%ld)", (unsigned long)hr, (long)obj.calls);
    }
    {
        void *vtbl[3] = { (void *)mock_qi_noiface, page_rx, (void *)mock_noop_ref };
        MockUnk obj = { vtbl, 0 };
        PROPVARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_UNKNOWN;
        src.punkVal = (IUnknown *)&obj;
        hr = pPropVariantCopy(&dst, &src);
        CHECK(hr == S_OK && dst.vt == VT_UNKNOWN && dst.punkVal == (IUnknown *)&obj && obj.calls == 1,
              "com_addref_safe calls valid PAGE_EXECUTE_READ AddRef (hr=0x%08lx calls=%ld)",
              (unsigned long)hr, (long)obj.calls);
    }

    /* ------------------------------------------------------------------
     * 3. tt_probe_com_iface(..., 5, true) (src/util/guest_probe.h)
     *    via CreateClassMoniker + IPersistStream::Load (slot 5)
     * ------------------------------------------------------------------ */
    {
        void *mk = NULL;
        hr = pCreateClassMoniker(&kTestClsid, &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "CreateClassMoniker hr=0x%08lx", (unsigned long)hr);
        if (mk) {
            moniker_load_t fn_load = (moniker_load_t)SLOT(mk, 5);
            for (int i = 0; i < 3; i++) {
                void *vtbl[5] = {
                    (void *)mock_qi_noiface, (void *)mock_noop_ref, (void *)mock_noop_ref,
                    bad_pages[i], (void *)mock_stm_write
                };
                MockStream stm = { vtbl, 0 };
                hr = fn_load(mk, &stm);
                CHECK(hr == E_INVALIDARG && stm.read_calls == 0,
                      "tt_probe_com_iface rejects %s slot 3 (hr=0x%08lx calls=%ld)",
                      bad_names[i], (unsigned long)hr, (long)stm.read_calls);
            }
            /* Also verify uncalled slot 4 checked by min_slots=5 rejects NX. */
            {
                void *vtbl[5] = {
                    (void *)mock_qi_noiface, (void *)mock_noop_ref, (void *)mock_noop_ref,
                    (void *)mock_stm_read, page_ro
                };
                MockStream stm = { vtbl, 0 };
                hr = fn_load(mk, &stm);
                CHECK(hr == E_INVALIDARG && stm.read_calls == 0,
                      "tt_probe_com_iface rejects PAGE_READONLY slot 4 (hr=0x%08lx calls=%ld)",
                      (unsigned long)hr, (long)stm.read_calls);
            }
            /* Valid control: all 5 slots executable -> Read called and Load succeeds. */
            {
                void *vtbl[5] = {
                    (void *)mock_qi_noiface, (void *)mock_noop_ref, (void *)mock_noop_ref,
                    (void *)mock_stm_read, (void *)mock_stm_write
                };
                MockStream stm = { vtbl, 0 };
                hr = fn_load(mk, &stm);
                CHECK(hr == S_OK && stm.read_calls == 1,
                      "tt_probe_com_iface accepts valid IStream (hr=0x%08lx calls=%ld)",
                      (unsigned long)hr, (long)stm.read_calls);
            }
            IUnknown_Release((IUnknown *)mk);
        }
    }

    /* ------------------------------------------------------------------
     * 4a. tt_probe_com_slots (check_iunk=false) via ole32!OpenOrCreateStream
     * ------------------------------------------------------------------ */
    for (int i = 0; i < 3; i++) {
        void *vtbl[4] = { NULL, NULL, NULL, bad_pages[i] };
        MockStorage stg = { vtbl, 0 };
        void *out = (void *)(uintptr_t)0x1234;
        hr = pOpenOrCreateStream(&stg, L"test", &out);
        CHECK(hr == E_POINTER && out == NULL && stg.create_calls == 0,
              "tt_probe_com_slots(check_iunk=false) rejects %s slot 3 (hr=0x%08lx calls=%ld)",
              bad_names[i], (unsigned long)hr, (long)stg.create_calls);
    }
    {
        void *vtbl[4] = { NULL, NULL, NULL, (void *)mock_create_stream };
        MockStorage stg = { vtbl, 0 };
        void *out = (void *)(uintptr_t)0x1234;
        hr = pOpenOrCreateStream(&stg, L"test", &out);
        CHECK(hr == STG_E_ACCESSDENIED && out == NULL && stg.create_calls == 1,
              "tt_probe_com_slots(check_iunk=false) accepts valid sparse slot 3 (hr=0x%08lx calls=%ld)",
              (unsigned long)hr, (long)stg.create_calls);
    }

    /* ------------------------------------------------------------------
     * 4b. tt_probe_com_slots (check_iunk=true) via CoRegisterClassObject + CoGetClassObject
     * ------------------------------------------------------------------ */
    {
        void *vtbl[3] = { (void *)mock_qi_noiface, (void *)mock_noop_ref, (void *)mock_noop_ref };
        MockUnk fac = { vtbl, 0 };
        DWORD cookie = 0;
        hr = pCoRegisterClassObject(&kTestClsid, &fac, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
        CHECK(SUCCEEDED(hr) && cookie != 0, "CoRegisterClassObject hr=0x%08lx cookie=%lu",
              (unsigned long)hr, (unsigned long)cookie);
        if (SUCCEEDED(hr) && cookie != 0) {
            for (int i = 0; i < 3; i++) {
                vtbl[0] = bad_pages[i];
                void *out = NULL;
                hr = pCoGetClassObject(&kTestClsid, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, &out);
                CHECK(hr == E_FAIL && out == NULL && fac.calls == 0,
                      "tt_probe_com_slots(check_iunk=true) rejects %s slot 0 (hr=0x%08lx calls=%ld)",
                      bad_names[i], (unsigned long)hr, (long)fac.calls);
            }
            /* Restore valid slot 0 -> CoGetClassObject invokes mock_qi_noiface. */
            vtbl[0] = (void *)mock_qi_noiface;
            void *out = NULL;
            hr = pCoGetClassObject(&kTestClsid, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, &out);
            CHECK(hr == E_NOINTERFACE && out == NULL && fac.calls == 1,
                  "tt_probe_com_slots(check_iunk=true) accepts valid slot 0 (hr=0x%08lx calls=%ld)",
                  (unsigned long)hr, (long)fac.calls);
            hr = pCoRevokeClassObject(cookie);
            CHECK(SUCCEEDED(hr), "CoRevokeClassObject hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* ------------------------------------------------------------------
     * 5. Host dlopen()'d COM object (d3dcompiler_47 -> libvkd3d-utils ID3DBlob):
     *    - Executable vtable slots in host .so MUST be accepted by tt_probe_com_slots
     *      (D3DWriteBlobToFile) and tt::com_addref_safe/com_release_safe (PropVariantCopy/Clear).
     *    - Non-executable host .so data (blob->lpVtbl in .rodata/.data.rel.ro) and host heap
     *      (blob itself) MUST still be rejected by all four helpers.
     * ------------------------------------------------------------------ */
    {
        typedef HRESULT (WINAPI *d3d_compile_t)(const void *, SIZE_T, const char *, const void *,
                                                void *, const char *, const char *, UINT, UINT,
                                                void **, void **);
        typedef HRESULT (WINAPI *d3d_write_blob_t)(void *, const WCHAR *, BOOL);
        HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
        CHECK(d3dc != NULL, "LoadLibraryA(d3dcompiler_47.dll)");
        if (d3dc) {
            d3d_compile_t pD3DCompile = (d3d_compile_t)GetProcAddress(d3dc, "D3DCompile");
            d3d_write_blob_t pD3DWriteBlobToFile = (d3d_write_blob_t)GetProcAddress(d3dc, "D3DWriteBlobToFile");
            CHECK(pD3DCompile && pD3DWriteBlobToFile, "d3dcompiler_47 exports resolved");
            if (pD3DCompile && pD3DWriteBlobToFile) {
                static const char kVs[] =
                    "float4 main(float3 p : POSITION) : SV_Position { return float4(p, 1.0); }\n";
                void *blob = NULL, *err = NULL;
                hr = pD3DCompile(kVs, sizeof(kVs) - 1, "vs.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, &blob, &err);
                if (err) IUnknown_Release((IUnknown *)err);
                CHECK(hr == S_OK && blob != NULL, "D3DCompile hr=0x%08lx blob=%p", (unsigned long)hr, blob);
                if (blob) {
                    /* 5a. D3DWriteBlobToFile exercises tt_probe_com_slots on host .so ID3DBlob. */
                    WCHAR tmp_dir[MAX_PATH] = {0}, tmp_path[MAX_PATH] = {0};
                    DWORD tlen = GetTempPathW(MAX_PATH, tmp_dir);
                    CHECK(tlen > 0 && tlen < MAX_PATH - 32, "GetTempPathW len=%lu", (unsigned long)tlen);
                    if (tlen > 0 && tlen < MAX_PATH - 32) {
                        wsprintfW(tmp_path, L"%ls\\sib_com1_dlopen_%lu.cso", tmp_dir, (unsigned long)GetCurrentProcessId());
                        DeleteFileW(tmp_path);
                        hr = pD3DWriteBlobToFile(blob, tmp_path, FALSE);
                        CHECK(hr == S_OK, "D3DWriteBlobToFile(vkd3d blob, FALSE) hr=0x%08lx", (unsigned long)hr);
                        hr = pD3DWriteBlobToFile(blob, tmp_path, TRUE);
                        CHECK(hr == S_OK, "D3DWriteBlobToFile(vkd3d blob, TRUE) hr=0x%08lx", (unsigned long)hr);
                        DeleteFileW(tmp_path);
                    }

                    /* 5b. PropVariantCopy + PropVariantClear exercise com_addref_safe + com_release_safe on host .so ID3DBlob. */
                    {
                        PROPVARIANT src, dst;
                        memset(&src, 0, sizeof(src));
                        memset(&dst, 0, sizeof(dst));
                        src.vt = VT_UNKNOWN;
                        src.punkVal = (IUnknown *)blob;
                        hr = pPropVariantCopy(&dst, &src);
                        CHECK(hr == S_OK && dst.vt == VT_UNKNOWN && dst.punkVal == (IUnknown *)blob,
                              "PropVariantCopy(vkd3d blob) hr=0x%08lx", (unsigned long)hr);
                        if (SUCCEEDED(hr)) {
                            ULONG r_copy = IUnknown_AddRef((IUnknown *)blob);
                            IUnknown_Release((IUnknown *)blob);
                            CHECK(r_copy == 3, "PropVariantCopy incremented vkd3d blob refcount (got %lu)",
                                  (unsigned long)r_copy);
                            hr = pPropVariantClear(&dst);
                            CHECK(hr == S_OK && dst.vt == VT_EMPTY,
                                  "PropVariantClear(vkd3d blob) hr=0x%08lx", (unsigned long)hr);
                            ULONG r_clear = IUnknown_AddRef((IUnknown *)blob);
                            IUnknown_Release((IUnknown *)blob);
                            CHECK(r_clear == 2, "PropVariantClear decremented vkd3d blob refcount (got %lu)",
                                  (unsigned long)r_clear);
                        }
                    }

                    /* 5c. Non-executable host .so vtable address (in .rodata/.data.rel.ro) and host heap (blob)
                     *     MUST be rejected as callable code pointers by all four helpers. */
                    void *host_dso_data = *(void **)blob; /* pointer to libvkd3d-utils ID3DBlob vtable in data segment */
                    void *host_bad[2] = { host_dso_data, blob };
                    const char *host_bad_names[2] = { "host_dso_data(vtbl)", "host_heap(blob)" };
                    void *mk2 = NULL;
                    hr = pCreateClassMoniker(&kTestClsid, &mk2);
                    CHECK(SUCCEEDED(hr) && mk2 != NULL, "CreateClassMoniker(host_bad) hr=0x%08lx", (unsigned long)hr);
                    for (int i = 0; i < 2; i++) {
                        /* com_addref_safe */
                        {
                            void *vtbl[3] = { (void *)mock_qi_noiface, host_bad[i], (void *)mock_noop_ref };
                            MockUnk obj = { vtbl, 0 };
                            PROPVARIANT src, dst;
                            memset(&src, 0, sizeof(src));
                            memset(&dst, 0, sizeof(dst));
                            src.vt = VT_UNKNOWN;
                            src.punkVal = (IUnknown *)&obj;
                            hr = pPropVariantCopy(&dst, &src);
                            CHECK(hr == E_POINTER && dst.vt == VT_EMPTY,
                                  "com_addref_safe rejects %s (hr=0x%08lx)", host_bad_names[i], (unsigned long)hr);
                        }
                        /* com_release_safe */
                        {
                            void *vtbl[3] = { (void *)mock_qi_noiface, (void *)mock_noop_ref, host_bad[i] };
                            MockUnk obj = { vtbl, 0 };
                            PROPVARIANT pv;
                            memset(&pv, 0, sizeof(pv));
                            pv.vt = VT_UNKNOWN;
                            pv.punkVal = (IUnknown *)&obj;
                            hr = pPropVariantClear(&pv);
                            CHECK(hr == S_OK && pv.vt == VT_EMPTY,
                                  "com_release_safe rejects %s without faulting (hr=0x%08lx)",
                                  host_bad_names[i], (unsigned long)hr);
                        }
                        /* tt_probe_com_iface */
                        if (mk2) {
                            moniker_load_t fn_load = (moniker_load_t)SLOT(mk2, 5);
                            void *vtbl[5] = {
                                (void *)mock_qi_noiface, (void *)mock_noop_ref, (void *)mock_noop_ref,
                                host_bad[i], (void *)mock_stm_write
                            };
                            MockStream stm = { vtbl, 0 };
                            hr = fn_load(mk2, &stm);
                            CHECK(hr == E_INVALIDARG && stm.read_calls == 0,
                                  "tt_probe_com_iface rejects %s (hr=0x%08lx)", host_bad_names[i], (unsigned long)hr);
                        }
                        /* tt_probe_com_slots */
                        {
                            void *vtbl[4] = { NULL, NULL, NULL, host_bad[i] };
                            MockStorage stg = { vtbl, 0 };
                            void *out = (void *)(uintptr_t)0x1234;
                            hr = pOpenOrCreateStream(&stg, L"test", &out);
                            CHECK(hr == E_POINTER && out == NULL && stg.create_calls == 0,
                                  "tt_probe_com_slots rejects %s (hr=0x%08lx)", host_bad_names[i], (unsigned long)hr);
                        }
                    }
                    if (mk2) IUnknown_Release((IUnknown *)mk2);

                    ULONG r_final = IUnknown_Release((IUnknown *)blob);
                    CHECK(r_final == 0, "final vkd3d blob Release returned %lu", (unsigned long)r_final);
                }
            }
            FreeLibrary(d3dc);
        }
    }

    /* Verify PAGE_GUARD was never consumed by any probe above. */
    {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        SIZE_T q = VirtualQuery(page_guard, &mbi, sizeof(mbi));
        CHECK(q >= sizeof(mbi) && (mbi.Protect & PAGE_GUARD) != 0,
              "page_guard still armed after probes (prot=0x%lx)", (unsigned long)mbi.Protect);
    }

    VirtualFree(page_ro, 0, MEM_RELEASE);
    VirtualFree(page_rw, 0, MEM_RELEASE);
    VirtualFree(page_guard, 0, MEM_RELEASE);
    VirtualFree(page_rx, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "test_sib_com_nx_1440: %d passed, %d FAILED\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_SIB_COM_NX_1440 OK (%d checks)\n", g_pass);
    return 0;
}
