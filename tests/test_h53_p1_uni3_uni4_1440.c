/* Regression test for Hunt 53 P1 BSTR/getline/OOM/out-poke/NoSuspend wave (w1440-h53-p1-uni3-uni4):
 *  - registry (RegLoadAppKeyW) & security (GetTokenInformation(TokenLinkedToken)) read-only out-pointer fault safety
 *  - ntdll_propset (RtlConvertVariantToProperty/RtlConvertPropertyToVariant), ole32_ext (StgConvert*),
 *    ole32_propset (PropVariantCopy), shlwapi_ext (SHCreatePropertyBagOnRegKey) VT_BSTR paths
 *  - pdh, rstrtmgr, kernel32_sysinfo, display, ntdll_vm (tt_getline_str /proc & sysfs paths)
 *  - ntdll_sysadmin_syscalls (NtCreateCpuPartition / NtOpenCpuPartition)
 *  - rtworkq multithreaded work queue lifecycle (run_mt delete outside NoSuspend)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define __WINESRC__
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <oleauto.h>
#include <oaidl.h>
#include <objbase.h>
#include <propidl.h>
#include <rtworkq.h>

static volatile LONG g_fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); InterlockedIncrement(&g_fails); } } while (0)

typedef struct { DWORD dwType; BYTE rgb[1]; } SPV;

/* 1. registry (RegLoadAppKeyW) & security (GetTokenInformation TokenLinkedToken) RO out-pointer safety */
static void test_registry_and_security_ro_out(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL);
    if (!ro) return;
    memset(ro, 0xCC, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &old_prot));

    /* RegLoadAppKeyW: RO out pointer must not fault and must return ERROR_NOACCESS */
    WCHAR tmp_dir[MAX_PATH] = {0}, hive_path[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH);
    wsprintfW(hive_path, L"%sh53_apphive_%lu.dat", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(hive_path);

    typedef LONG (WINAPI *RegLoadAppKeyW_t)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    RegLoadAppKeyW_t pRegLoadAppKeyW = adv ? (RegLoadAppKeyW_t)GetProcAddress(adv, "RegLoadAppKeyW") : NULL;
    CHECK(pRegLoadAppKeyW != NULL);
    if (pRegLoadAppKeyW) {
        LONG rc = pRegLoadAppKeyW(hive_path, (PHKEY)ro, KEY_ALL_ACCESS, 0, 0);
        CHECK(rc == ERROR_NOACCESS);

        HKEY hk1 = NULL, hk2 = NULL;
        rc = pRegLoadAppKeyW(hive_path, &hk1, KEY_ALL_ACCESS, 0, 0);
        CHECK(rc == ERROR_SUCCESS && hk1 != NULL);
        if (rc == ERROR_SUCCESS && hk1) {
            /* Shared reopen exercises the existing-mount path in load_app_key too */
            LONG rc2 = pRegLoadAppKeyW(hive_path, &hk2, KEY_READ, 0, 0);
            CHECK(rc2 == ERROR_SUCCESS && hk2 != NULL);
            if (hk2) RegCloseKey(hk2);
            RegCloseKey(hk1);
        }
        DeleteFileW(hive_path);
    }

    /* GetTokenInformation(TokenLinkedToken): RO info buffer must not fault */
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok != NULL);
    if (tok) {
        DWORD ret_len = 0;
        SetLastError(0);
        BOOL ok = GetTokenInformation(tok, TokenLinkedToken, ro, (DWORD)sizeof(HANDLE), &ret_len);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS);

        HANDLE linked = NULL;
        ret_len = 0;
        ok = GetTokenInformation(tok, TokenLinkedToken, &linked, (DWORD)sizeof(HANDLE), &ret_len);
        if (ok) {
            CHECK(linked != NULL && ret_len == (DWORD)sizeof(HANDLE));
            if (linked) CloseHandle(linked);
        } else {
            DWORD err = GetLastError();
            CHECK(err == ERROR_NO_SUCH_LOGON_SESSION);
        }
        CloseHandle(tok);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* 2. BSTR paths: ntdll_propset, ole32_ext, ole32_propset, shlwapi_ext */
static void test_bstr_paths(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(nt != NULL && ole32 != NULL && shlw != NULL);

    /* ntdll_propset: RtlConvertVariantToProperty + RtlConvertPropertyToVariant (CP 1200 & 65001) */
    typedef SPV *(WINAPI *RtlConvVarToProp_t)(const PROPVARIANT *, USHORT, SPV *, ULONG *, ULONG, BOOLEAN, ULONG *);
    typedef BOOLEAN (WINAPI *RtlConvPropToVar_t)(const SPV *, USHORT, PROPVARIANT *, void *);
    RtlConvVarToProp_t pRtlV2P = nt ? (RtlConvVarToProp_t)GetProcAddress(nt, "RtlConvertVariantToProperty") : NULL;
    RtlConvPropToVar_t pRtlP2V = nt ? (RtlConvPropToVar_t)GetProcAddress(nt, "RtlConvertPropertyToVariant") : NULL;
    CHECK(pRtlV2P != NULL && pRtlP2V != NULL);
    if (pRtlV2P && pRtlP2V) {
        static const USHORT cps[2] = { 1200, 65001 };
        for (int i = 0; i < 2; i++) {
            PROPVARIANT src, dst;
            PropVariantInit(&src);
            PropVariantInit(&dst);
            src.vt = VT_BSTR;
            src.bstrVal = SysAllocString(L"H53_BSTR_Propset_Test");
            CHECK(src.bstrVal != NULL);
            BYTE buf[256];
            ULONG cb = sizeof(buf);
            SPV *spv = pRtlV2P(&src, cps[i], (SPV *)buf, &cb, 2, FALSE, NULL);
            CHECK(spv != NULL && cb > 4);
            if (spv) {
                BOOLEAN ok = pRtlP2V((const SPV *)buf, cps[i], &dst, NULL);
                CHECK(ok && dst.vt == VT_BSTR && dst.bstrVal != NULL);
                if (ok && dst.bstrVal) {
                    CHECK(wcscmp(dst.bstrVal, L"H53_BSTR_Propset_Test") == 0);
                    SysFreeString(dst.bstrVal);
                }
            }
            SysFreeString(src.bstrVal);
        }
    }

    /* ole32_ext: StgConvertVariantToProperty + StgConvertPropertyToVariant + ole32_propset: PropVariantCopy */
    typedef SPV *(WINAPI *StgConvVarToProp_t)(const PROPVARIANT *, USHORT, SPV *, ULONG *, ULONG, BOOLEAN, ULONG *);
    typedef BOOLEAN (WINAPI *StgConvPropToVar_t)(const SPV *, USHORT, PROPVARIANT *, void *);
    StgConvVarToProp_t pStgV2P = ole32 ? (StgConvVarToProp_t)GetProcAddress(ole32, "StgConvertVariantToProperty") : NULL;
    StgConvPropToVar_t pStgP2V = ole32 ? (StgConvPropToVar_t)GetProcAddress(ole32, "StgConvertPropertyToVariant") : NULL;
    CHECK(pStgV2P != NULL && pStgP2V != NULL);
    if (pStgV2P && pStgP2V) {
        static const USHORT cps[2] = { 1200, 65001 };
        for (int i = 0; i < 2; i++) {
            PROPVARIANT src, dst, copy;
            PropVariantInit(&src);
            PropVariantInit(&dst);
            PropVariantInit(&copy);
            src.vt = VT_BSTR;
            src.bstrVal = SysAllocString(L"Ole32_BSTR_Check");
            CHECK(src.bstrVal != NULL);
            BYTE buf[256];
            ULONG cb = sizeof(buf);
            SPV *spv = pStgV2P(&src, cps[i], (SPV *)buf, &cb, 2, FALSE, NULL);
            CHECK(spv != NULL && cb > 4);
            if (spv) {
                BOOLEAN indirect = pStgP2V((const SPV *)buf, cps[i], &dst, NULL);
                CHECK(!indirect && dst.vt == VT_BSTR && dst.bstrVal != NULL);
                if (dst.vt == VT_BSTR && dst.bstrVal) {
                    CHECK(wcscmp(dst.bstrVal, L"Ole32_BSTR_Check") == 0);
                    HRESULT hr = PropVariantCopy(&copy, &dst);
                    CHECK(hr == S_OK && copy.vt == VT_BSTR && copy.bstrVal != NULL &&
                          wcscmp(copy.bstrVal, L"Ole32_BSTR_Check") == 0);
                    PropVariantClear(&copy);
                    PropVariantClear(&dst);
                }
            }
            PropVariantClear(&src);
        }
    }

    /* shlwapi_ext: SHCreatePropertyBagOnRegKey reading REG_SZ into VT_BSTR */
    typedef HRESULT (WINAPI *SHCreatePropBagReg_t)(HKEY, LPCWSTR, DWORD, REFIID, void **);
    SHCreatePropBagReg_t pBagReg = shlw ? (SHCreatePropBagReg_t)GetProcAddress(shlw, "SHCreatePropertyBagOnRegKey") : NULL;
    CHECK(pBagReg != NULL);
    if (pBagReg) {
        const WCHAR *sub = L"Software\\TitaniaTestH53Uni3";
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            const WCHAR *val = L"BagBstrValue";
            RegSetValueExW(hk, L"Name", 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk);

            IPropertyBag *bag = NULL;
            HRESULT hr = pBagReg(HKEY_CURRENT_USER, sub, STGM_READ, &IID_IPropertyBag, (void **)&bag);
            CHECK(hr == S_OK && bag != NULL);
            if (bag) {
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_BSTR;
                hr = IPropertyBag_Read(bag, L"Name", &v, NULL);
                CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal != NULL && wcscmp(v.bstrVal, val) == 0);
                VariantClear(&v);
                IPropertyBag_Release(bag);
            }
            RegDeleteKeyW(HKEY_CURRENT_USER, sub);
        }
    }
}

/* 3. tt_getline_str paths: pdh, rstrtmgr, kernel32_sysinfo, display, ntdll_vm */
static void test_getline_paths(void)
{
    /* kernel32_sysinfo: GetSystemTimes + GetProcessIoCounters */
    FILETIME ft_idle = {0}, ft_kern = {0}, ft_user = {0};
    CHECK(GetSystemTimes(&ft_idle, &ft_kern, &ft_user));
    IO_COUNTERS ioc;
    memset(&ioc, 0, sizeof(ioc));
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &ioc));

    /* display: EnumDisplayDevicesW */
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof(dd));
    dd.cb = sizeof(dd);
    BOOL has_disp = EnumDisplayDevicesW(NULL, 0, &dd, 0);
    CHECK(has_disp || GetLastError() != ERROR_INVALID_PARAMETER);

    /* ntdll_vm: NtAreMappedFilesTheSame comparing loaded exe image with mapped view of exe file */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *NtAreMappedFilesTheSame_t)(void *, void *);
    NtAreMappedFilesTheSame_t pSame = nt ? (NtAreMappedFilesTheSame_t)GetProcAddress(nt, "NtAreMappedFilesTheSame") : NULL;
    CHECK(pSame != NULL);
    if (pSame) {
        WCHAR exe_path[MAX_PATH] = {0};
        CHECK(GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0);
        HANDLE fh = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE);
        if (fh != INVALID_HANDLE_VALUE) {
            HANDLE mh = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
            CHECK(mh != NULL);
            if (mh) {
                void *v1 = MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 4096);
                CHECK(v1 != NULL);
                if (v1) {
                    LONG st = pSame((void *)GetModuleHandleW(NULL), v1);
                    CHECK(st == 0);
                    UnmapViewOfFile(v1);
                }
                CloseHandle(mh);
            }
            CloseHandle(fh);
        }
    }

    /* pdh: open query + add CPU/Memory counters + collect */
    HMODULE pdh = LoadLibraryA("pdh.dll");
    CHECK(pdh != NULL);
    if (pdh) {
        typedef LONG (WINAPI *PdhOpenQueryW_t)(LPCWSTR, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *PdhAddEnglishCounterW_t)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *PdhCollectQueryData_t)(HANDLE);
        typedef LONG (WINAPI *PdhCloseQuery_t)(HANDLE);
        PdhOpenQueryW_t pOpen = (PdhOpenQueryW_t)GetProcAddress(pdh, "PdhOpenQueryW");
        PdhAddEnglishCounterW_t pAdd = (PdhAddEnglishCounterW_t)GetProcAddress(pdh, "PdhAddEnglishCounterW");
        PdhCollectQueryData_t pCollect = (PdhCollectQueryData_t)GetProcAddress(pdh, "PdhCollectQueryData");
        PdhCloseQuery_t pClose = (PdhCloseQuery_t)GetProcAddress(pdh, "PdhCloseQuery");
        CHECK(pOpen && pAdd && pCollect && pClose);
        if (pOpen && pAdd && pCollect && pClose) {
            HANDLE q = NULL, c1 = NULL, c2 = NULL;
            CHECK(pOpen(NULL, 0, &q) == 0 && q != NULL);
            if (q) {
                CHECK(pAdd(q, L"\\Processor(_Total)\\% Processor Time", 0, &c1) == 0);
                CHECK(pAdd(q, L"\\Memory\\Available Bytes", 0, &c2) == 0);
                CHECK(pCollect(q) == 0);
                CHECK(pClose(q) == 0);
            }
        }
    }

    /* rstrtmgr: RmStartSession + RmRegisterResources + RmGetList + RmEndSession */
    HMODULE rm = LoadLibraryA("rstrtmgr.dll");
    CHECK(rm != NULL);
    if (rm) {
        typedef DWORD (WINAPI *RmStartSession_t)(DWORD *, DWORD, WCHAR *);
        typedef DWORD (WINAPI *RmRegisterResources_t)(DWORD, UINT, LPCWSTR *, UINT, void *, UINT, LPCWSTR *);
        typedef DWORD (WINAPI *RmGetList_t)(DWORD, UINT *, UINT *, void *, DWORD *);
        typedef DWORD (WINAPI *RmEndSession_t)(DWORD);
        RmStartSession_t pStart = (RmStartSession_t)GetProcAddress(rm, "RmStartSession");
        RmRegisterResources_t pReg = (RmRegisterResources_t)GetProcAddress(rm, "RmRegisterResources");
        RmGetList_t pList = (RmGetList_t)GetProcAddress(rm, "RmGetList");
        RmEndSession_t pEnd = (RmEndSession_t)GetProcAddress(rm, "RmEndSession");
        CHECK(pStart && pReg && pList && pEnd);
        if (pStart && pReg && pList && pEnd) {
            DWORD sess = 0;
            WCHAR key[64] = {0};
            CHECK(pStart(&sess, 0, key) == ERROR_SUCCESS);
            WCHAR self_path[MAX_PATH] = {0};
            GetModuleFileNameW(NULL, self_path, MAX_PATH);
            LPCWSTR files[1] = { self_path };
            CHECK(pReg(sess, 1, files, 0, NULL, 0, NULL) == ERROR_SUCCESS);
            UINT needed = 0, count = 0;
            DWORD reason = 0;
            DWORD rc = pList(sess, &needed, &count, NULL, &reason);
            CHECK(rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA);
            CHECK(pEnd(sess) == ERROR_SUCCESS);
        }
    }
}

/* 4. ntdll_sysadmin_syscalls: NtCreateCpuPartition / NtOpenCpuPartition */
static void test_cpu_partition(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
    typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA;
#ifdef _WIN64
    typedef LONG (WINAPI *NtCreateCpuPart_t)(HANDLE *, DWORD, const OA *, ULONG);
#else
    typedef LONG (WINAPI *NtCreateCpuPart_t)(HANDLE *, DWORD, const OA *, ULONG, ULONG);
#endif
    typedef LONG (WINAPI *NtOpenCpuPart_t)(HANDLE *, DWORD, const OA *);
    NtCreateCpuPart_t pCreate = nt ? (NtCreateCpuPart_t)GetProcAddress(nt, "NtCreateCpuPartition") : NULL;
    NtOpenCpuPart_t pOpen = nt ? (NtOpenCpuPart_t)GetProcAddress(nt, "NtOpenCpuPartition") : NULL;
    if (!pCreate || !pOpen) return;

    WCHAR name_buf[96];
    wsprintfW(name_buf, L"\\BaseNamedObjects\\H53CpuPart_%lu", (unsigned long)GetCurrentProcessId());
    USTR us = { (USHORT)(wcslen(name_buf) * sizeof(WCHAR)), (USHORT)((wcslen(name_buf) + 1) * sizeof(WCHAR)), name_buf };
    OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */

    HANDLE h1 = NULL, h2 = NULL;
#ifdef _WIN64
    LONG st = pCreate(&h1, 0x001F0003u, &oa, 0);
#else
    LONG st = pCreate(&h1, 0x001F0003u, &oa, 0, 0);
#endif
    CHECK(st == 0 && h1 != NULL);
    if (st == 0 && h1) {
        LONG st2 = pOpen(&h2, 0x00000001u, &oa);
        CHECK(st2 == 0 && h2 != NULL);
        if (h2) CloseHandle(h2);
        CloseHandle(h1);
    }
}

/* 5. rtworkq: multithreaded work queue lifecycle (exercises run_mt MtItem delete outside NoSuspend) */
typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    HANDLE done_ev;
    volatile LONG invoked;
} TestCb;

static HRESULT WINAPI cb_qi(IRtwqAsyncCallback *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IRtwqAsyncCallback)) {
        *out = self;
        IRtwqAsyncCallback_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cb_addref(IRtwqAsyncCallback *self)
{
    TestCb *c = (TestCb *)self;
    return (ULONG)InterlockedIncrement(&c->ref);
}
static ULONG WINAPI cb_release(IRtwqAsyncCallback *self)
{
    TestCb *c = (TestCb *)self;
    ULONG r = (ULONG)InterlockedDecrement(&c->ref);
    if (!r) free(c);
    return r;
}
static HRESULT WINAPI cb_get_params(IRtwqAsyncCallback *self, DWORD *flags, DWORD *queue)
{
    (void)self;
    if (flags) *flags = 0;
    if (queue) *queue = 0;
    return S_OK;
}
static HRESULT WINAPI cb_invoke(IRtwqAsyncCallback *self, IRtwqAsyncResult *res)
{
    (void)res;
    TestCb *c = (TestCb *)self;
    InterlockedIncrement(&c->invoked);
    if (c->done_ev) SetEvent(c->done_ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl g_cb_vtbl = { cb_qi, cb_addref, cb_release, cb_get_params, cb_invoke };

static void test_rtworkq_mt_lifecycle(void)
{
    HMODULE rq = LoadLibraryA("rtworkq.dll");
    CHECK(rq != NULL);
    if (!rq) return;
    typedef HRESULT (WINAPI *RtwqStartup_t)(void);
    typedef HRESULT (WINAPI *RtwqShutdown_t)(void);
    typedef HRESULT (WINAPI *RtwqAllocateWorkQueue_t)(RTWQ_WORKQUEUE_TYPE, DWORD *);
    typedef HRESULT (WINAPI *RtwqUnlockWorkQueue_t)(DWORD);
    typedef HRESULT (WINAPI *RtwqCreateAsyncResult_t)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
    typedef HRESULT (WINAPI *RtwqPutWorkItem_t)(DWORD, LONG, IRtwqAsyncResult *);

    RtwqStartup_t pStartup = (RtwqStartup_t)GetProcAddress(rq, "RtwqStartup");
    RtwqShutdown_t pShutdown = (RtwqShutdown_t)GetProcAddress(rq, "RtwqShutdown");
    RtwqAllocateWorkQueue_t pAllocQ = (RtwqAllocateWorkQueue_t)GetProcAddress(rq, "RtwqAllocateWorkQueue");
    RtwqUnlockWorkQueue_t pUnlockQ = (RtwqUnlockWorkQueue_t)GetProcAddress(rq, "RtwqUnlockWorkQueue");
    RtwqCreateAsyncResult_t pCreateRes = (RtwqCreateAsyncResult_t)GetProcAddress(rq, "RtwqCreateAsyncResult");
    RtwqPutWorkItem_t pPut = (RtwqPutWorkItem_t)GetProcAddress(rq, "RtwqPutWorkItem");
    CHECK(pStartup && pShutdown && pAllocQ && pUnlockQ && pCreateRes && pPut);
    if (!(pStartup && pShutdown && pAllocQ && pUnlockQ && pCreateRes && pPut)) return;

    CHECK(pStartup() == S_OK);
    DWORD qid = 0;
    CHECK(pAllocQ(RTWQ_MULTITHREADED_WORKQUEUE, &qid) == S_OK && qid != 0);
    if (qid) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        TestCb *cb = (TestCb *)calloc(1, sizeof(TestCb));
        CHECK(ev != NULL && cb != NULL);
        if (ev && cb) {
            cb->iface.lpVtbl = &g_cb_vtbl;
            cb->ref = 1;
            cb->done_ev = ev;
            IRtwqAsyncResult *res = NULL;
            CHECK(pCreateRes(NULL, &cb->iface, NULL, &res) == S_OK && res != NULL);
            if (res) {
                CHECK(pPut(qid, 0, res) == S_OK);
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
                CHECK(cb->invoked == 1);
                IRtwqAsyncResult_Release(res);
            }
            IRtwqAsyncCallback_Release(&cb->iface);
        }
        if (ev) CloseHandle(ev);
        CHECK(pUnlockQ(qid) == S_OK);
    }
    CHECK(pShutdown() == S_OK);
}

int main(void)
{
    test_registry_and_security_ro_out();
    test_bstr_paths();
    test_getline_paths();
    test_cpu_partition();
    test_rtworkq_mt_lifecycle();

    if (g_fails != 0) {
        printf("TEST_H53_P1_UNI3_UNI4_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H53_P1_UNI3_UNI4_1440 OK\n");
    return 0;
}
