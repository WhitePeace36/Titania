#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dispex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} H50_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    H50_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} H50_OBJECT_ATTRIBUTES;

static void init_us(H50_UNICODE_STRING *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = buf;
}

static void init_oa(H50_OBJECT_ATTRIBUTES *oa, HANDLE root, H50_UNICODE_STRING *name, ULONG attr)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attr;
}

/* 1. ntdll_obj: dynamic namespace directories + symlinks (combined atomic by_id + bp probe, rehash, erase) */
static void test_ntdll_obj_ns(void)
{
    typedef LONG (WINAPI *pfn_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, H50_OBJECT_ATTRIBUTES *);
    typedef LONG (WINAPI *pfn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, H50_OBJECT_ATTRIBUTES *, H50_UNICODE_STRING *);
    typedef LONG (WINAPI *pfn_NtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, H50_OBJECT_ATTRIBUTES *);
    typedef LONG (WINAPI *pfn_NtQuerySymbolicLinkObject)(HANDLE, H50_UNICODE_STRING *, ULONG *);
    typedef LONG (WINAPI *pfn_NtClose)(HANDLE);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_NtCreateDirectoryObject    fn_mk_dir  = nt ? (pfn_NtCreateDirectoryObject)GetProcAddress(nt, "NtCreateDirectoryObject") : NULL;
    pfn_NtCreateSymbolicLinkObject fn_mk_sym  = nt ? (pfn_NtCreateSymbolicLinkObject)GetProcAddress(nt, "NtCreateSymbolicLinkObject") : NULL;
    pfn_NtOpenSymbolicLinkObject   fn_op_sym  = nt ? (pfn_NtOpenSymbolicLinkObject)GetProcAddress(nt, "NtOpenSymbolicLinkObject") : NULL;
    pfn_NtQuerySymbolicLinkObject  fn_q_sym   = nt ? (pfn_NtQuerySymbolicLinkObject)GetProcAddress(nt, "NtQuerySymbolicLinkObject") : NULL;
    pfn_NtClose                    fn_close   = nt ? (pfn_NtClose)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(fn_mk_dir && fn_mk_sym && fn_op_sym && fn_q_sym && fn_close, "ntdll_obj exports missing");
    if (!fn_mk_dir || !fn_mk_sym || !fn_op_sym || !fn_q_sym || !fn_close) return;

    DWORD pid = GetCurrentProcessId();
    HANDLE dirs[20];
    HANDLE syms[20];
    memset(dirs, 0, sizeof(dirs));
    memset(syms, 0, sizeof(syms));

    for (int i = 0; i < 20; i++) {
        WCHAR dname[96], sname[64], target[96];
        swprintf(dname, 96, L"\\BaseNamedObjects\\H50Uni8Dir_%lu_%02d", (unsigned long)pid, i);
        H50_UNICODE_STRING dus;
        H50_OBJECT_ATTRIBUTES doa;
        init_us(&dus, dname);
        init_oa(&doa, NULL, &dus, 0x40 /* OBJ_CASE_INSENSITIVE */);
        LONG st = fn_mk_dir(&dirs[i], 0x000F000Fu /* DIRECTORY_ALL_ACCESS */, &doa);
        CHECK(st == 0 && dirs[i] != NULL, "NtCreateDirectoryObject[%d] st=0x%lx", i, (unsigned long)st);
        if (st != 0 || !dirs[i]) continue;

        swprintf(sname, 64, L"Link_%02d", i);
        swprintf(target, 96, L"\\Device\\H50Target_%02d", i);
        H50_UNICODE_STRING sus, tus;
        H50_OBJECT_ATTRIBUTES soa;
        init_us(&sus, sname);
        init_us(&tus, target);
        init_oa(&soa, dirs[i], &sus, 0x40);
        st = fn_mk_sym(&syms[i], 0x000F0001u /* SYMBOLIC_LINK_ALL_ACCESS */, &soa, &tus);
        CHECK(st == 0 && syms[i] != NULL, "NtCreateSymbolicLinkObject[%d] st=0x%lx", i, (unsigned long)st);
    }

    for (int i = 0; i < 20; i++) {
        if (!dirs[i] || !syms[i]) continue;
        WCHAR sname[64], qbuf[128], exp[96];
        swprintf(sname, 64, L"Link_%02d", i);
        swprintf(exp, 96, L"\\Device\\H50Target_%02d", i);
        H50_UNICODE_STRING sus;
        H50_OBJECT_ATTRIBUTES soa;
        init_us(&sus, sname);
        init_oa(&soa, dirs[i], &sus, 0x40);
        HANDLE oh = NULL;
        LONG st = fn_op_sym(&oh, 1 /* SYMBOLIC_LINK_QUERY */, &soa);
        CHECK(st == 0 && oh != NULL, "NtOpenSymbolicLinkObject[%d] st=0x%lx", i, (unsigned long)st);
        if (st == 0 && oh) {
            memset(qbuf, 0, sizeof(qbuf));
            H50_UNICODE_STRING qus = { 0, (USHORT)sizeof(qbuf), qbuf };
            ULONG rlen = 0;
            st = fn_q_sym(oh, &qus, &rlen);
            CHECK(st == 0 && qus.Length == wcslen(exp) * sizeof(WCHAR) &&
                  memcmp(qbuf, exp, qus.Length) == 0,
                  "NtQuerySymbolicLinkObject[%d] st=0x%lx len=%u", i, (unsigned long)st, (unsigned)qus.Length);
            fn_close(oh);
        }
    }

    for (int i = 0; i < 20; i++) {
        if (syms[i]) fn_close(syms[i]);
        if (dirs[i]) fn_close(dirs[i]);
    }
}

/* 2. ntdll_alpc_ext: reserves + sec_contexts insert/rehash/delete */
typedef struct {
    ULONG Flags;
    SECURITY_QUALITY_OF_SERVICE *QoS;
    HANDLE ContextHandle;
} H50_ALPC_SECURITY_ATTR;

static void test_ntdll_alpc_maps(void)
{
    typedef LONG (WINAPI *pfn_NtAlpcCreatePort)(HANDLE *, H50_OBJECT_ATTRIBUTES *, void *);
    typedef LONG (WINAPI *pfn_NtAlpcCreateResourceReserve)(HANDLE, ULONG, SIZE_T, HANDLE *);
    typedef LONG (WINAPI *pfn_NtAlpcDeleteResourceReserve)(HANDLE, ULONG, HANDLE);
    typedef LONG (WINAPI *pfn_NtAlpcCreateSecurityContext)(HANDLE, ULONG, H50_ALPC_SECURITY_ATTR *);
    typedef LONG (WINAPI *pfn_NtAlpcDeleteSecurityContext)(HANDLE, ULONG, HANDLE);
    typedef LONG (WINAPI *pfn_NtClose)(HANDLE);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_NtAlpcCreatePort            fn_port     = nt ? (pfn_NtAlpcCreatePort)GetProcAddress(nt, "NtAlpcCreatePort") : NULL;
    pfn_NtAlpcCreateResourceReserve fn_mk_res   = nt ? (pfn_NtAlpcCreateResourceReserve)GetProcAddress(nt, "NtAlpcCreateResourceReserve") : NULL;
    pfn_NtAlpcDeleteResourceReserve fn_del_res  = nt ? (pfn_NtAlpcDeleteResourceReserve)GetProcAddress(nt, "NtAlpcDeleteResourceReserve") : NULL;
    pfn_NtAlpcCreateSecurityContext fn_mk_sec   = nt ? (pfn_NtAlpcCreateSecurityContext)GetProcAddress(nt, "NtAlpcCreateSecurityContext") : NULL;
    pfn_NtAlpcDeleteSecurityContext fn_del_sec  = nt ? (pfn_NtAlpcDeleteSecurityContext)GetProcAddress(nt, "NtAlpcDeleteSecurityContext") : NULL;
    pfn_NtClose                     fn_close    = nt ? (pfn_NtClose)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(fn_port && fn_mk_res && fn_del_res && fn_mk_sec && fn_del_sec && fn_close, "ntdll ALPC exports missing");
    if (!fn_port || !fn_mk_res || !fn_del_res || !fn_mk_sec || !fn_del_sec || !fn_close) return;

    HANDLE port = NULL;
    LONG st = fn_port(&port, NULL, NULL);
    CHECK(st == 0 && port != NULL, "NtAlpcCreatePort st=0x%lx", (unsigned long)st);
    if (st != 0 || !port) return;

    HANDLE res[24], secs[24];
    memset(res, 0, sizeof(res));
    memset(secs, 0, sizeof(secs));
    for (int i = 0; i < 24; i++) {
        st = fn_mk_res(port, 0, 256, &res[i]);
        CHECK(st == 0 && res[i] != NULL, "NtAlpcCreateResourceReserve[%d] st=0x%lx", i, (unsigned long)st);

        SECURITY_QUALITY_OF_SERVICE qos;
        memset(&qos, 0, sizeof(qos));
        qos.Length = sizeof(qos);
        qos.ImpersonationLevel = SecurityImpersonation;
        qos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
        H50_ALPC_SECURITY_ATTR sattr = { 0, &qos, NULL };
        st = fn_mk_sec(port, 0, &sattr);
        CHECK(st == 0 && sattr.ContextHandle != NULL, "NtAlpcCreateSecurityContext[%d] st=0x%lx", i, (unsigned long)st);
        secs[i] = sattr.ContextHandle;
    }
    for (int i = 0; i < 24; i++) {
        if (res[i]) CHECK(fn_del_res(port, 0, res[i]) == 0, "NtAlpcDeleteResourceReserve[%d] failed", i);
        if (secs[i]) CHECK(fn_del_sec(port, 0, secs[i]) == 0, "NtAlpcDeleteSecurityContext[%d] failed", i);
    }
    fn_close(port);
}

/* 3. msvcrt: onexit_table_bufs insert/rehash/grow/erase across 24 tables */
typedef struct { void **first, **last, **end; } H50_ONEXIT_TABLE;
static int g_onexit_calls = 0;
static int __cdecl h50_onexit_cb(void) { g_onexit_calls++; return 0; }

static void test_msvcrt_onexit_tables(void)
{
    typedef int (__cdecl *pfn_init)(H50_ONEXIT_TABLE *);
    typedef int (__cdecl *pfn_reg)(H50_ONEXIT_TABLE *, int (__cdecl *)(void));
    typedef int (__cdecl *pfn_exec)(H50_ONEXIT_TABLE *);

    HMODULE crt = LoadLibraryW(L"ucrtbase.dll");
    if (!crt) crt = LoadLibraryW(L"msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary(ucrtbase/msvcrt) failed");
    if (!crt) return;

    pfn_init fn_init = (pfn_init)GetProcAddress(crt, "_initialize_onexit_table");
    pfn_reg  fn_reg  = (pfn_reg)GetProcAddress(crt, "_register_onexit_function");
    pfn_exec fn_exec = (pfn_exec)GetProcAddress(crt, "_execute_onexit_table");
    CHECK(fn_init && fn_reg && fn_exec, "CRT onexit_table exports missing");
    if (!fn_init || !fn_reg || !fn_exec) return;

    g_onexit_calls = 0;
    H50_ONEXIT_TABLE tabs[24];
    memset(tabs, 0, sizeof(tabs));
    for (int i = 0; i < 24; i++) {
        CHECK(fn_init(&tabs[i]) == 0, "_initialize_onexit_table[%d] failed", i);
        CHECK(fn_reg(&tabs[i], h50_onexit_cb) == 0, "_register_onexit_function[%d][0] failed", i);
        CHECK(fn_reg(&tabs[i], h50_onexit_cb) == 0, "_register_onexit_function[%d][1] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        CHECK(fn_exec(&tabs[i]) == 0, "_execute_onexit_table[%d] failed", i);
    }
    CHECK(g_onexit_calls == 48, "expected 48 onexit callbacks, got %d", g_onexit_calls);
}

/* 4. nsi: g_nsi_persist_allocs insert/rehash/free across 24 concurrent tables (72 tracked allocs) */
typedef struct {
    USHORT Length;
    DWORD  Type;
    GUID   Guid;
} H50_NPI_MODULEID;

struct h50_ip_cmpt_rw { UINT not_forwarding, unk, default_ttl, unk2; };

static void test_nsi_persist_allocs(void)
{
    typedef DWORD (WINAPI *pfn_set)(DWORD, const H50_NPI_MODULEID *, DWORD, const void *, DWORD, const void *, DWORD, const void *);
    typedef DWORD (WINAPI *pfn_alloc)(DWORD, const H50_NPI_MODULEID *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD *);
    typedef void  (WINAPI *pfn_free)(void *, void *, void *);

    static const H50_NPI_MODULEID mod_ipv4 = {
        sizeof(H50_NPI_MODULEID), 1,
        { 0xeb004a00, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
    };

    HMODULE nsi = LoadLibraryW(L"nsi.dll");
    CHECK(nsi != NULL, "LoadLibrary(nsi.dll) failed");
    if (!nsi) return;

    pfn_set   fn_set   = (pfn_set)GetProcAddress(nsi, "NsiSetAllPersistentParametersWithMask");
    pfn_alloc fn_alloc = (pfn_alloc)GetProcAddress(nsi, "NsiAllocateAndGetPersistentDataWithMaskTable");
    pfn_free  fn_free  = (pfn_free)GetProcAddress(nsi, "NsiFreePersistentDataWithMaskTable");
    CHECK(fn_set && fn_alloc && fn_free, "nsi persistent exports missing");
    if (!fn_set || !fn_alloc || !fn_free) return;

    UINT cmpt = 17;
    struct h50_ip_cmpt_rw rw_in = { 0, 0, 64, 0 }, rw_mask = { 0, 0, 0xFFFFFFFFu, 0 };
    DWORD rc = fn_set(2 /* CreateOrSet */, &mod_ipv4, 2, &cmpt, sizeof(cmpt), &rw_in, sizeof(rw_in), &rw_mask);
    CHECK(rc == NO_ERROR, "NsiSetAllPersistentParametersWithMask rc=%lu", (unsigned long)rc);

    void *kd[24], *rd[24], *md[24];
    memset(kd, 0, sizeof(kd));
    memset(rd, 0, sizeof(rd));
    memset(md, 0, sizeof(md));
    for (int i = 0; i < 24; i++) {
        DWORD cnt = 0;
        rc = fn_alloc(0, &mod_ipv4, 2, &kd[i], sizeof(UINT), &rd[i], sizeof(rw_in), &md[i], &cnt);
        CHECK(rc == NO_ERROR && cnt >= 1 && kd[i] && rd[i] && md[i],
              "NsiAllocateAndGetPersistentDataWithMaskTable[%d] rc=%lu cnt=%lu", i, (unsigned long)rc, (unsigned long)cnt);
    }
    for (int i = 0; i < 24; i++) {
        fn_free(kd[i], rd[i], md[i]);
    }
    fn_set(3 /* Delete */, &mod_ipv4, 2, &cmpt, sizeof(cmpt), NULL, 0, NULL);
}

/* 5. menu + loader_api: child hierarchy + popup menus + repeated LoadLibrary/FreeLibrary */
static void test_menu_and_loader(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H50Uni8MenuWnd";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, wc.lpszClassName, L"H50Top", WS_OVERLAPPEDWINDOW,
                               0, 0, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(top != NULL, "CreateWindowExW(top) failed");
    if (top) {
        for (int i = 0; i < 24; i++) {
            HWND ch = CreateWindowExW(0, wc.lpszClassName, L"C", WS_CHILD,
                                      i * 4, 0, 4, 4, top, NULL, wc.hInstance, NULL);
            CHECK(ch != NULL, "CreateWindowExW(child %d) failed", i);
        }
        HMENU hm = CreatePopupMenu();
        CHECK(hm != NULL, "CreatePopupMenu failed");
        if (hm) {
            for (int i = 0; i < 20; i++) {
                WCHAR txt[32];
                swprintf(txt, 32, L"Item %d", i);
                CHECK(AppendMenuW(hm, MF_STRING, (UINT_PTR)(100 + i), txt), "AppendMenuW[%d] failed", i);
            }
            CHECK(GetMenuItemCount(hm) == 20, "GetMenuItemCount mismatch");
            CHECK(DestroyMenu(hm), "DestroyMenu failed");
        }
        DestroyWindow(top);
    }

    const WCHAR *dlls[] = { L"mscms.dll", L"nsi.dll", L"msctf.dll", L"mfplay.dll" };
    for (int r = 0; r < 3; r++) {
        for (int i = 0; i < 4; i++) {
            HMODULE m = LoadLibraryW(dlls[i]);
            CHECK(m != NULL, "LoadLibraryW(%ls) failed", dlls[i]);
            if (m) CHECK(FreeLibrary(m), "FreeLibrary(%ls) failed", dlls[i]);
        }
    }
}

/* 6. mshtml: doc expandos (combined doc_expando_idx_ + ci), window expandos, and CSS style prop_index_ */
static const CLSID H50_CLSID_HTMLDocument = {
    0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 }
};

static void test_mshtml_hash_maps(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    IUnknown *doc = NULL;
    hr = CoCreateInstance(&H50_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (!doc) { CoUninitialize(); return; }

    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        IPersistStreamInit_InitNew(psi);
        IPersistStreamInit_Release(psi);
    }

    IDispatchEx *dex = NULL;
    hr = IUnknown_QueryInterface(doc, &IID_IDispatchEx, (void **)&dex);
    CHECK(SUCCEEDED(hr) && dex != NULL, "QI(IDispatchEx) hr=0x%lx", (unsigned long)hr);
    if (dex) {
        /* 24 document expandos -> exercises combined hash_insert_probe_bytes + rehash */
        for (int i = 0; i < 24; i++) {
            WCHAR name[32];
            swprintf(name, 32, L"h50DocExp_%02d", i);
            BSTR b = SysAllocString(name);
            DISPID id = DISPID_UNKNOWN;
            hr = IDispatchEx_GetDispID(dex, b, fdexNameEnsure, &id);
            CHECK(SUCCEEDED(hr) && id != DISPID_UNKNOWN, "Doc GetDispID[%d] hr=0x%lx", i, (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 1000 + i;
                DISPID putid = DISPID_PROPERTYPUT;
                DISPPARAMS dp = { &v, &putid, 1, 1 };
                hr = IDispatchEx_InvokeEx(dex, id, 0x0409, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
                CHECK(SUCCEEDED(hr), "Doc PUT[%d] hr=0x%lx", i, (unsigned long)hr);

                VARIANT out; VariantInit(&out);
                DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                hr = IDispatchEx_InvokeEx(dex, id, 0x0409, DISPATCH_PROPERTYGET, &dp0, &out, NULL, NULL);
                CHECK(SUCCEEDED(hr) && out.vt == VT_I4 && out.lVal == 1000 + i,
                      "Doc GET[%d] hr=0x%lx vt=%u val=%ld", i, (unsigned long)hr, (unsigned)out.vt, (long)out.lVal);
                VariantClear(&out);
            }
            SysFreeString(b);
        }

        /* 24 window expandos -> exercises mshtml_location combined hash_insert_probe_bytes + rehash */
        BSTR pwnm = SysAllocString(L"parentWindow");
        DISPID pwid = DISPID_UNKNOWN;
        if (SUCCEEDED(IDispatchEx_GetDispID(dex, pwnm, 0, &pwid))) {
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            VARIANT wv; VariantInit(&wv);
            if (SUCCEEDED(IDispatchEx_InvokeEx(dex, pwid, 0x0409, DISPATCH_PROPERTYGET, &dp0, &wv, NULL, NULL)) &&
                wv.vt == VT_DISPATCH && wv.pdispVal) {
                IDispatchEx *wdex = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(wv.pdispVal, &IID_IDispatchEx, (void **)&wdex)) && wdex) {
                    for (int i = 0; i < 24; i++) {
                        WCHAR wname[32];
                        swprintf(wname, 32, L"h50WinExp_%02d", i);
                        BSTR wb = SysAllocString(wname);
                        DISPID wid = DISPID_UNKNOWN;
                        hr = IDispatchEx_GetDispID(wdex, wb, fdexNameEnsure, &wid);
                        CHECK(SUCCEEDED(hr) && wid != DISPID_UNKNOWN, "Win GetDispID[%d] hr=0x%lx", i, (unsigned long)hr);
                        if (SUCCEEDED(hr)) {
                            VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 2000 + i;
                            DISPID putid = DISPID_PROPERTYPUT;
                            DISPPARAMS dp = { &v, &putid, 1, 1 };
                            hr = IDispatchEx_InvokeEx(wdex, wid, 0x0409, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
                            CHECK(SUCCEEDED(hr), "Win PUT[%d] hr=0x%lx", i, (unsigned long)hr);
                        }
                        SysFreeString(wb);
                    }
                    IDispatchEx_Release(wdex);
                }
            }
            VariantClear(&wv);
        }
        SysFreeString(pwnm);

        /* createElement("div") -> style -> cssText with 20 properties (mshtml_style prop_index_ + rehash) */
        BSTR ce_nm = SysAllocString(L"createElement");
        DISPID ce_id = DISPID_UNKNOWN;
        if (SUCCEEDED(IDispatchEx_GetDispID(dex, ce_nm, 0, &ce_id))) {
            VARIANT arg; VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"div");
            DISPPARAMS dp1 = { &arg, NULL, 1, 0 };
            VARIANT ev; VariantInit(&ev);
            if (SUCCEEDED(IDispatchEx_InvokeEx(dex, ce_id, 0x0409, DISPATCH_METHOD, &dp1, &ev, NULL, NULL)) &&
                ev.vt == VT_DISPATCH && ev.pdispVal) {
                BSTR st_nm = SysAllocString(L"style");
                DISPID st_id = DISPID_UNKNOWN;
                if (SUCCEEDED(IDispatch_GetIDsOfNames(ev.pdispVal, &IID_NULL, &st_nm, 1, 0x0409, &st_id))) {
                    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                    VARIANT sv; VariantInit(&sv);
                    if (SUCCEEDED(IDispatch_Invoke(ev.pdispVal, st_id, &IID_NULL, 0x0409, DISPATCH_PROPERTYGET, &dp0, &sv, NULL, NULL)) &&
                        sv.vt == VT_DISPATCH && sv.pdispVal) {
                        BSTR ct_nm = SysAllocString(L"cssText");
                        DISPID ct_id = DISPID_UNKNOWN;
                        if (SUCCEEDED(IDispatch_GetIDsOfNames(sv.pdispVal, &IID_NULL, &ct_nm, 1, 0x0409, &ct_id))) {
                            VARIANT css; VariantInit(&css); css.vt = VT_BSTR;
                            css.bstrVal = SysAllocString(
                                L"color:red;background-color:blue;width:10px;height:20px;margin-top:1px;"
                                L"margin-right:2px;margin-bottom:3px;margin-left:4px;padding-top:5px;"
                                L"padding-right:6px;padding-bottom:7px;padding-left:8px;top:9px;left:10px;"
                                L"right:11px;bottom:12px;display:block;position:relative;z-index:5;opacity:1");
                            DISPID putid = DISPID_PROPERTYPUT;
                            DISPPARAMS dpp = { &css, &putid, 1, 1 };
                            hr = IDispatch_Invoke(sv.pdispVal, ct_id, &IID_NULL, 0x0409, DISPATCH_PROPERTYPUT, &dpp, NULL, NULL, NULL);
                            CHECK(SUCCEEDED(hr), "style.cssText PUT hr=0x%lx", (unsigned long)hr);
                            VariantClear(&css);

                            VARIANT got; VariantInit(&got);
                            hr = IDispatch_Invoke(sv.pdispVal, ct_id, &IID_NULL, 0x0409, DISPATCH_PROPERTYGET, &dp0, &got, NULL, NULL);
                            CHECK(SUCCEEDED(hr) && got.vt == VT_BSTR && got.bstrVal && wcsstr(got.bstrVal, L"color") != NULL,
                                  "style.cssText GET failed hr=0x%lx", (unsigned long)hr);
                            VariantClear(&got);
                        }
                        SysFreeString(ct_nm);
                    }
                    VariantClear(&sv);
                }
                SysFreeString(st_nm);
            }
            VariantClear(&ev);
            VariantClear(&arg);
        }
        SysFreeString(ce_nm);

        IDispatchEx_Release(dex);
    }

    IUnknown_Release(doc);
    CoUninitialize();
}

/* 7. mscms: WcsSet/GetUsePerUserProfiles + ColorCplLoad/Save/Overwrite (combined hash_insert_probe_bytes) */
static void test_mscms_hash_maps(void)
{
    typedef BOOL    (WINAPI *pfn_set_pu)(LPCWSTR, DWORD, BOOL);
    typedef BOOL    (WINAPI *pfn_get_pu)(LPCWSTR, DWORD, BOOL *);
    typedef HRESULT (WINAPI *pfn_load_al)(DWORD, LPCWSTR, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *pfn_save_al)(DWORD, LPCWSTR, DWORD, DWORD, void *);
    typedef HRESULT (WINAPI *pfn_over_al)(LPCWSTR, DWORD);

    HMODULE cms = LoadLibraryW(L"mscms.dll");
    CHECK(cms != NULL, "LoadLibrary(mscms.dll) failed");
    if (!cms) return;

    pfn_set_pu  fn_set_pu  = (pfn_set_pu)GetProcAddress(cms, "WcsSetUsePerUserProfiles");
    pfn_get_pu  fn_get_pu  = (pfn_get_pu)GetProcAddress(cms, "WcsGetUsePerUserProfiles");
    pfn_load_al fn_load_al = (pfn_load_al)GetProcAddress(cms, "ColorCplLoadAssociationList");
    pfn_save_al fn_save_al = (pfn_save_al)GetProcAddress(cms, "ColorCplSaveAssociationList");
    pfn_over_al fn_over_al = (pfn_over_al)GetProcAddress(cms, "ColorCplOverwritePerUserAssociationList");
    CHECK(fn_set_pu && fn_get_pu && fn_load_al && fn_save_al && fn_over_al, "mscms exports missing");
    if (!fn_set_pu || !fn_get_pu || !fn_load_al || !fn_save_al || !fn_over_al) return;

    for (int i = 0; i < 24; i++) {
        WCHAR dev[48];
        swprintf(dev, 48, L"DISPLAY\\H50DEV_%02d", i);
        BOOL want = (i & 1) ? TRUE : FALSE;
        CHECK(fn_set_pu(dev, 0x6D6E7472u /* CLASS_MONITOR */, want), "WcsSetUsePerUserProfiles[%d] failed", i);
        BOOL got = !want;
        CHECK(fn_get_pu(dev, 0x6D6E7472u, &got) && got == want, "WcsGetUsePerUserProfiles[%d] mismatch", i);

        void *list = NULL;
        HRESULT hr = fn_load_al(0, dev, 0x6D6E7472u, 0, &list);
        CHECK(SUCCEEDED(hr) && list != NULL, "ColorCplLoadAssociationList[%d] hr=0x%lx", i, (unsigned long)hr);
        if (SUCCEEDED(hr) && list) {
            hr = fn_save_al(0, dev, 0x6D6E7472u, 0, list);
            CHECK(SUCCEEDED(hr), "ColorCplSaveAssociationList[%d] hr=0x%lx", i, (unsigned long)hr);
            hr = fn_over_al(dev, 0x6D6E7472u);
            CHECK(SUCCEEDED(hr), "ColorCplOverwritePerUserAssociationList[%d] hr=0x%lx", i, (unsigned long)hr);
        }
    }
}

/* 8. kernelbase_win10_sec: SetProtectedPolicy + batch SetProcessDynamicEHContinuationTargets */
typedef struct {
    ULONG_PTR TargetAddress;
    ULONG_PTR Flags;
} H50_EH_TARGET;

static void test_kernelbase_win10_sec_maps(void)
{
    typedef BOOL (WINAPI *pfn_set_pol)(const GUID *, ULONG_PTR, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_qry_pol)(const GUID *, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_set_eh)(HANDLE, USHORT, H50_EH_TARGET *);

    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
    pfn_set_pol fn_set_pol = kb ? (pfn_set_pol)GetProcAddress(kb, "SetProtectedPolicy") : NULL;
    pfn_qry_pol fn_qry_pol = kb ? (pfn_qry_pol)GetProcAddress(kb, "QueryProtectedPolicy") : NULL;
    pfn_set_eh  fn_set_eh  = kb ? (pfn_set_eh)GetProcAddress(kb, "SetProcessDynamicEHContinuationTargets") : NULL;
    CHECK(fn_set_pol && fn_qry_pol && fn_set_eh, "kernelbase win10_sec exports missing");
    if (!fn_set_pol || !fn_qry_pol || !fn_set_eh) return;

    for (int i = 0; i < 24; i++) {
        GUID g = { (DWORD)(0x50144000u + (DWORD)i), 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, (BYTE)i } };
        ULONG_PTR oldv = 99, val = (ULONG_PTR)(0xA000u + (unsigned)i), got = 0;
        CHECK(fn_set_pol(&g, val, &oldv) && oldv == 0, "SetProtectedPolicy[%d] failed", i);
        CHECK(fn_qry_pol(&g, &got) && got == val, "QueryProtectedPolicy[%d] mismatch", i);
    }

    H50_EH_TARGET tgts[20];
    for (int i = 0; i < 20; i++) {
        tgts[i].TargetAddress = (ULONG_PTR)(0x100000u + (unsigned)i * 16u);
        tgts[i].Flags = 1u; /* ADD */
    }
    CHECK(fn_set_eh(GetCurrentProcess(), 20, tgts), "SetProcessDynamicEHContinuationTargets(ADD 20) failed");
    for (int i = 0; i < 20; i++) {
        CHECK((tgts[i].Flags & 2u) != 0, "EH target[%d] not marked PROCESSED", i);
        tgts[i].Flags = 0u; /* REMOVE */
    }
    CHECK(fn_set_eh(GetCurrentProcess(), 20, tgts), "SetProcessDynamicEHContinuationTargets(REMOVE 20) failed");
}

int main(void)
{
    test_ntdll_obj_ns();
    test_ntdll_alpc_maps();
    test_msvcrt_onexit_tables();
    test_nsi_persist_allocs();
    test_menu_and_loader();
    test_mshtml_hash_maps();
    test_mscms_hash_maps();
    test_kernelbase_win10_sec_maps();

    if (failures == 0) {
        printf("TEST_H50_P1_UNI8_HASH_C_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H50_P1_UNI8_HASH_C_1440 FAILED (%d failures)\n", failures);
    return 1;
}
