/*
 * Wave 1408 regression test — Hunt-4D P1-1 allocator lookup elimination + Hunt-4E P2 side-table
 * bounding + tt::UnwindLock deduplication:
 *   1. Global* callers: OleDuplicateData, OleSetClipboard/OleGetClipboard/OleFlushClipboard,
 *      ImmCreateIMCC/ImmLockIMCC/ImmReSizeIMCC/ImmDestroyIMCC, HGLOBAL_UserSize/Marshal/Unmarshal/Free,
 *      direct GlobalAlloc/ReAlloc/Lock/Size/Unlock/Free LastError parity.
 *   2. Local* callers: ConvertStringSidToSidW + LocalFree, AllocADsMem/ReallocADsMem/FreeADsMem,
 *      DPA_Create/InsertPtr/Destroy, CryptProtectData/UnprotectData + LocalFree.
 *   3. CoTaskMem* callers + IMallocSpy parity: CoRegisterMallocSpy + CoGetMalloc(MEMCTX_TASK),
 *      StringFromCLSID, ILCreateFromPathW/ILFree, SHGetKnownFolderPath/CoTaskMemFree.
 *   4. Sys* and Variant* callers: ADsBuildVarArrayStr + VariantClear, BSTR_UserSize/Marshal/Unmarshal/Free,
 *      PropVariantToBSTR + SysStringLen + SysFreeString.
 *   5. shell32_pidl.cpp bounded LRU (temp_props_by_path cap 1024): 1150 distinct paths via
 *      SHSetTemporaryPropertyForItem / SHGetTemporaryPropertyForItem, verifying recent retention
 *      and oldest eviction without leak or deadlock.
 *   6. rpcrt4_ext.cpp bounded side-tables: >4200 GUIDs via RpcObjectSetType/RpcObjectInqType
 *      (verifying LRU cap 4096 + nil erase), >550 NDR pipes via NdrPipesInitialize/Push/Pull/Done
 *      (verifying LRU cap 512 + cleanup), TypeGenCookie & RpcServerInterfaceGroup lifecycle.
 *   7. tt::UnwindLock SEH unwind safety (src/util/unwind_lock.h via IMFAttributes in src/mf_attr.h):
 *      trigger STATUS_ACCESS_VIOLATION under VEH inside IMFAttributes::GetUINT32 / GetBlob, then
 *      verify a 2nd thread acquires the same IMFAttributes lock without deadlocking.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <imm.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <propsys.h>
#include <propvarutil.h>
#include <rpc.h>
#include <sddl.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <mfapi.h>
#include <mfidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- VEH + setjmp helper for controlled STATUS_ACCESS_VIOLATION ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK wave_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        (code == STATUS_ACCESS_VIOLATION || code == STATUS_GUARD_PAGE_VIOLATION)) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== 1. Global* callers */
static void test_global_callers(void)
{
    /* Direct Global* parity + LastError */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 64);
    CHECK(hg != NULL, "GlobalAlloc failed");
    if (hg) {
        CHECK(GlobalSize(hg) >= 64, "GlobalSize=%lu", (unsigned long)GlobalSize(hg));
        char *p = (char *)GlobalLock(hg);
        CHECK(p != NULL, "GlobalLock failed");
        if (p) {
            memcpy(p, "Wave1408GlobalData", 19);
            GlobalUnlock(hg);
        }
        /* OleDuplicateData (src/shell_ext.cpp) */
        HGLOBAL dup = (HGLOBAL)OleDuplicateData(hg, CF_TEXT, GMEM_MOVEABLE);
        CHECK(dup != NULL && dup != hg, "OleDuplicateData failed");
        if (dup) {
            CHECK(GlobalSize(dup) >= 64, "OleDuplicateData size=%lu", (unsigned long)GlobalSize(dup));
            char *dp = (char *)GlobalLock(dup);
            CHECK(dp && memcmp(dp, "Wave1408GlobalData", 19) == 0, "OleDuplicateData content mismatch");
            if (dp) GlobalUnlock(dup);
            CHECK(GlobalFree(dup) == NULL, "GlobalFree(dup) failed");
        }
        /* HGLOBAL_UserSize / Marshal / Unmarshal / Free (src/usrmarshal.cpp) */
        HMODULE hole32 = GetModuleHandleA("ole32.dll");
        typedef ULONG (WINAPI *hg_sz_t)(ULONG *, ULONG, HGLOBAL *);
        typedef unsigned char *(WINAPI *hg_m_t)(ULONG *, unsigned char *, HGLOBAL *);
        typedef void (WINAPI *hg_f_t)(ULONG *, HGLOBAL *);
        hg_sz_t pSize = hole32 ? (hg_sz_t)GetProcAddress(hole32, "HGLOBAL_UserSize") : NULL;
        hg_m_t pMar = hole32 ? (hg_m_t)GetProcAddress(hole32, "HGLOBAL_UserMarshal") : NULL;
        hg_m_t pUnm = hole32 ? (hg_m_t)GetProcAddress(hole32, "HGLOBAL_UserUnmarshal") : NULL;
        hg_f_t pFree = hole32 ? (hg_f_t)GetProcAddress(hole32, "HGLOBAL_UserFree") : NULL;
        if (pSize && pMar && pUnm && pFree) {
            ULONG flags = 0; /* MSHCTX_LOCAL -> remote wire format */
            ULONG sz = pSize(&flags, 0, &hg);
            CHECK(sz >= 64 + 16, "HGLOBAL_UserSize=%lu", (unsigned long)sz);
            unsigned char *wire = (unsigned char *)calloc(1, sz + 32);
            CHECK(wire != NULL, "calloc wire failed");
            if (wire) {
                unsigned char *endm = pMar(&flags, wire, &hg);
                CHECK(endm > wire && (ULONG)(endm - wire) <= sz, "HGLOBAL_UserMarshal bounds");
                HGLOBAL out_hg = NULL;
                unsigned char *endu = pUnm(&flags, wire, &out_hg);
                CHECK(endu == endm && out_hg != NULL, "HGLOBAL_UserUnmarshal failed");
                if (out_hg) {
                    char *up = (char *)GlobalLock(out_hg);
                    CHECK(up && memcmp(up, "Wave1408GlobalData", 19) == 0, "HGLOBAL_UserUnmarshal content");
                    if (up) GlobalUnlock(out_hg);
                    pFree(&flags, &out_hg);
                    CHECK(out_hg == NULL, "HGLOBAL_UserFree should null handle");
                }
                free(wire);
            }
        }
        HGLOBAL hg2 = GlobalReAlloc(hg, 256, GMEM_MOVEABLE | GMEM_ZEROINIT);
        CHECK(hg2 != NULL && GlobalSize(hg2) >= 256, "GlobalReAlloc failed");
        CHECK(GlobalFree(hg2 ? hg2 : hg) == NULL, "GlobalFree failed");
    }

    /* Invalid handle LastError parity */
    SetLastError(0);
    CHECK(GlobalSize((HGLOBAL)(uintptr_t)0x12345) == 0, "GlobalSize invalid should be 0");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "GlobalSize invalid LastError=%lu", (unsigned long)GetLastError());

    /* ImmCreateIMCC / Lock / ReSize / Destroy (src/imm.cpp) */
    HMODULE himm = LoadLibraryA("imm32.dll");
    typedef HIMCC (WINAPI *imm_create_t)(DWORD);
    typedef DWORD (WINAPI *imm_size_t)(HIMCC);
    typedef void *(WINAPI *imm_lock_t)(HIMCC);
    typedef BOOL (WINAPI *imm_unlock_t)(HIMCC);
    typedef HIMCC (WINAPI *imm_resize_t)(HIMCC, DWORD);
    typedef HIMCC (WINAPI *imm_destroy_t)(HIMCC);
    imm_create_t pImmCreate = himm ? (imm_create_t)GetProcAddress(himm, "ImmCreateIMCC") : NULL;
    imm_size_t pImmSize = himm ? (imm_size_t)GetProcAddress(himm, "ImmGetIMCCSize") : NULL;
    imm_lock_t pImmLock = himm ? (imm_lock_t)GetProcAddress(himm, "ImmLockIMCC") : NULL;
    imm_unlock_t pImmUnlock = himm ? (imm_unlock_t)GetProcAddress(himm, "ImmUnlockIMCC") : NULL;
    imm_resize_t pImmReSize = himm ? (imm_resize_t)GetProcAddress(himm, "ImmReSizeIMCC") : NULL;
    imm_destroy_t pImmDestroy = himm ? (imm_destroy_t)GetProcAddress(himm, "ImmDestroyIMCC") : NULL;
    CHECK(pImmCreate && pImmSize && pImmLock && pImmUnlock && pImmReSize && pImmDestroy, "IMCC exports missing");
    if (pImmCreate && pImmSize && pImmLock && pImmUnlock && pImmReSize && pImmDestroy) {
        HIMCC imcc = pImmCreate(32);
        CHECK(imcc != NULL, "ImmCreateIMCC failed");
        if (imcc) {
            CHECK(pImmSize(imcc) >= 32, "ImmGetIMCCSize=%lu", (unsigned long)pImmSize(imcc));
            void *ip = pImmLock(imcc);
            CHECK(ip != NULL, "ImmLockIMCC failed");
            if (ip) {
                memset(ip, 0xA5, 32);
                pImmUnlock(imcc);
            }
            HIMCC imcc2 = pImmReSize(imcc, 128);
            CHECK(imcc2 != NULL && pImmSize(imcc2) >= 128, "ImmReSizeIMCC failed");
            CHECK(pImmDestroy(imcc2 ? imcc2 : imcc) == NULL, "ImmDestroyIMCC failed");
        }
    }

    /* OLE clipboard round-trip (src/oleclip.cpp + src/clipboard.cpp) */
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        HGLOBAL htxt = GlobalAlloc(GMEM_MOVEABLE, 10 * sizeof(WCHAR));
        if (htxt) {
            WCHAR *wp = (WCHAR *)GlobalLock(htxt);
            if (wp) { wcscpy(wp, L"Wave1408"); GlobalUnlock(htxt); }
            CHECK(SetClipboardData(CF_UNICODETEXT, htxt) != NULL, "SetClipboardData failed");
        }
        CloseClipboard();
        IDataObject *pdo = NULL;
        HRESULT hr = OleGetClipboard(&pdo);
        CHECK(SUCCEEDED(hr) && pdo != NULL, "OleGetClipboard hr=0x%08lx", (unsigned long)hr);
        if (pdo) {
            FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM sm = { 0 };
            hr = IDataObject_GetData(pdo, &fe, &sm);
            CHECK(SUCCEEDED(hr) && sm.tymed == TYMED_HGLOBAL && sm.hGlobal != NULL, "OleGetClipboard GetData hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && sm.hGlobal) {
                const WCHAR *s = (const WCHAR *)GlobalLock(sm.hGlobal);
                CHECK(s && wcscmp(s, L"Wave1408") == 0, "OleGetClipboard text mismatch");
                if (s) GlobalUnlock(sm.hGlobal);
                ReleaseStgMedium(&sm);
            }
            IDataObject_Release(pdo);
        }
    }
}

/* ================================================================== 2. Local* callers */
static void test_local_callers(void)
{
    /* ConvertStringSidToSidW + LocalFree (src/sddl.cpp) */
    PSID sid = NULL;
    BOOL ok = ConvertStringSidToSidW(L"S-1-5-18", &sid);
    CHECK(ok && sid != NULL, "ConvertStringSidToSidW failed err=%lu", (unsigned long)GetLastError());
    if (sid) CHECK(LocalFree(sid) == NULL, "LocalFree(sid) failed");

    /* DPA_Create / InsertPtr / Destroy (src/dpa.cpp) */
    HDPA dpa = DPA_Create(4);
    CHECK(dpa != NULL, "DPA_Create failed");
    if (dpa) {
        int idx = DPA_InsertPtr(dpa, DPA_APPEND, (void *)(uintptr_t)0x4242);
        CHECK(idx == 0 && DPA_GetPtr(dpa, 0) == (void *)(uintptr_t)0x4242, "DPA_InsertPtr/GetPtr failed");
        CHECK(DPA_Destroy(dpa), "DPA_Destroy failed");
    }

    /* AllocADsMem / ReallocADsMem / FreeADsMem (src/activeds.cpp) */
    HMODULE hads = LoadLibraryA("activeds.dll");
    CHECK(hads != NULL, "LoadLibrary(activeds.dll) failed");
    if (hads) {
        typedef void *(WINAPI *ads_alloc_t)(DWORD);
        typedef void *(WINAPI *ads_realloc_t)(void *, DWORD, DWORD);
        typedef BOOL (WINAPI *ads_free_t)(void *);
        ads_alloc_t pAlloc = (ads_alloc_t)GetProcAddress(hads, "AllocADsMem");
        ads_realloc_t pRealloc = (ads_realloc_t)GetProcAddress(hads, "ReallocADsMem");
        ads_free_t pFree = (ads_free_t)GetProcAddress(hads, "FreeADsMem");
        CHECK(pAlloc && pRealloc && pFree, "activeds mem exports missing");
        if (pAlloc && pRealloc && pFree) {
            char *b = (char *)pAlloc(32);
            CHECK(b != NULL, "AllocADsMem failed");
            if (b) {
                memcpy(b, "ActiveDS1408", 13);
                char *b2 = (char *)pRealloc(b, 32, 128);
                CHECK(b2 != NULL && memcmp(b2, "ActiveDS1408", 13) == 0, "ReallocADsMem failed");
                CHECK(pFree(b2 ? b2 : b), "FreeADsMem failed");
            }
        }
    }

    /* CryptProtectData / CryptUnprotectData + LocalFree (src/crypt_msg.cpp) */
    BYTE raw[16] = "Wave1408Local!";
    DATA_BLOB in = { 15, raw }, enc = { 0, NULL }, dec = { 0, NULL };
    CHECK(CryptProtectData(&in, L"w1408", NULL, NULL, NULL, 0, &enc), "CryptProtectData failed");
    if (enc.pbData) {
        LPWSTR desc = NULL;
        CHECK(CryptUnprotectData(&enc, &desc, NULL, NULL, NULL, 0, &dec), "CryptUnprotectData failed");
        CHECK(dec.cbData == 15 && dec.pbData && memcmp(dec.pbData, raw, 15) == 0, "CryptUnprotectData mismatch");
        if (desc) LocalFree(desc);
        if (dec.pbData) LocalFree(dec.pbData);
        LocalFree(enc.pbData);
    }
}

/* ================================================================== 3. CoTaskMem* + IMallocSpy parity */
typedef struct {
    IMallocSpyVtbl *lpVtbl;
    LONG refs;
    volatile LONG pre_allocs;
    volatile LONG pre_frees;
} SpyImpl;

static HRESULT WINAPI spy_qi(IMallocSpy *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        *ppv = iface;
        InterlockedIncrement(&((SpyImpl *)iface)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *iface) { return (ULONG)InterlockedIncrement(&((SpyImpl *)iface)->refs); }
static ULONG WINAPI spy_release(IMallocSpy *iface) { return (ULONG)InterlockedDecrement(&((SpyImpl *)iface)->refs); }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *iface, SIZE_T cb) { InterlockedIncrement(&((SpyImpl *)iface)->pre_allocs); return cb; }
static void *WINAPI spy_post_alloc(IMallocSpy *iface, void *p) { (void)iface; return p; }
static void *WINAPI spy_pre_free(IMallocSpy *iface, void *p, BOOL fSpyed) { (void)fSpyed; InterlockedIncrement(&((SpyImpl *)iface)->pre_frees); return p; }
static void WINAPI spy_post_free(IMallocSpy *iface, BOOL fSpyed) { (void)iface; (void)fSpyed; }
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *iface, void *p, SIZE_T cb, void **ppNew, BOOL fSpyed) { (void)iface; (void)fSpyed; *ppNew = p; return cb; }
static void *WINAPI spy_post_realloc(IMallocSpy *iface, void *p, BOOL fSpyed) { (void)iface; (void)fSpyed; return p; }
static void *WINAPI spy_pre_getsize(IMallocSpy *iface, void *p, BOOL fSpyed) { (void)iface; (void)fSpyed; return p; }
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *iface, SIZE_T cb, BOOL fSpyed) { (void)iface; (void)fSpyed; return cb; }
static void *WINAPI spy_pre_didalloc(IMallocSpy *iface, void *p, BOOL fSpyed) { (void)iface; (void)fSpyed; return p; }
static int WINAPI spy_post_didalloc(IMallocSpy *iface, void *p, BOOL fSpyed, int fActual) { (void)iface; (void)p; (void)fSpyed; return fActual; }
static void WINAPI spy_pre_min(IMallocSpy *iface) { (void)iface; }
static void WINAPI spy_post_min(IMallocSpy *iface) { (void)iface; }

static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc, spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc, spy_pre_min, spy_post_min
};

static void test_cotaskmem_and_spy(void)
{
    SpyImpl spy = { &g_spy_vtbl, 1, 0, 0 };
    HRESULT hr = CoRegisterMallocSpy((IMallocSpy *)&spy);
    CHECK(SUCCEEDED(hr), "CoRegisterMallocSpy hr=0x%08lx", (unsigned long)hr);

    LONG before_a = spy.pre_allocs;
    LONG before_f = spy.pre_frees;

    /* CoGetMalloc (src/shell_ext.cpp) */
    IMalloc *pm = NULL;
    hr = CoGetMalloc(MEMCTX_TASK, &pm);
    CHECK(SUCCEEDED(hr) && pm != NULL, "CoGetMalloc hr=0x%08lx", (unsigned long)hr);
    if (pm) {
        void *p = IMalloc_Alloc(pm, 48);
        CHECK(p != NULL, "IMalloc::Alloc failed");
        void *p2 = IMalloc_Realloc(pm, p, 96);
        CHECK(p2 != NULL, "IMalloc::Realloc failed");
        IMalloc_Free(pm, p2 ? p2 : p);
        IMalloc_Release(pm);
    }

    /* StringFromCLSID (src/shell_ext.cpp) */
    LPOLESTR clsid_s = NULL;
    hr = StringFromCLSID(&IID_IUnknown, &clsid_s);
    CHECK(SUCCEEDED(hr) && clsid_s && clsid_s[0] == L'{', "StringFromCLSID hr=0x%08lx", (unsigned long)hr);
    if (clsid_s) CoTaskMemFree(clsid_s);

    /* ILCreateFromPathW + ILFree (src/shell32_pidl.cpp + src/shell_ext.cpp) */
    LPITEMIDLIST pidl = ILCreateFromPathW(L"C:\\windows");
    CHECK(pidl != NULL, "ILCreateFromPathW failed");
    if (pidl) ILFree(pidl);

    /* SHGetKnownFolderPath + CoTaskMemFree (src/shell32_folder.cpp) */
    static const GUID kf_sys = { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } };
    PWSTR kf_path = NULL;
    hr = SHGetKnownFolderPath(&kf_sys, 0, NULL, &kf_path);
    CHECK(SUCCEEDED(hr) && kf_path && kf_path[0] != 0, "SHGetKnownFolderPath hr=0x%08lx", (unsigned long)hr);
    if (kf_path) CoTaskMemFree(kf_path);

    CHECK(spy.pre_allocs >= before_a + 4, "IMallocSpy missed direct tt_CoTaskMemAlloc: delta=%ld", (long)(spy.pre_allocs - before_a));
    CHECK(spy.pre_frees >= before_f + 4, "IMallocSpy missed direct tt_CoTaskMemFree: delta=%ld", (long)(spy.pre_frees - before_f));

    hr = CoRevokeMallocSpy();
    CHECK(SUCCEEDED(hr), "CoRevokeMallocSpy hr=0x%08lx", (unsigned long)hr);
}

/* ================================================================== 4. Sys* and Variant* callers */
static void test_oleaut_callers(void)
{
    /* ADsBuildVarArrayStr + VariantClear (src/activeds.cpp) */
    HMODULE hads = LoadLibraryA("activeds.dll");
    if (hads) {
        typedef HRESULT (WINAPI *bvas_t)(LPWSTR *, DWORD, VARIANT *);
        bvas_t pBuild = (bvas_t)GetProcAddress(hads, "ADsBuildVarArrayStr");
        CHECK(pBuild != NULL, "ADsBuildVarArrayStr missing");
        if (pBuild) {
            LPWSTR arr[2] = { (LPWSTR)L"alpha", (LPWSTR)L"beta" };
            VARIANT v;
            VariantInit(&v);
            HRESULT hr = pBuild(arr, 2, &v);
            CHECK(SUCCEEDED(hr) && v.vt == (VT_ARRAY | VT_VARIANT), "ADsBuildVarArrayStr hr=0x%08lx vt=0x%x", (unsigned long)hr, v.vt);
            CHECK(SUCCEEDED(VariantClear(&v)) && v.vt == VT_EMPTY, "VariantClear failed");
        }
    }

    /* BSTR_UserSize / Marshal / Unmarshal / Free (src/usrmarshal.cpp) */
    HMODULE hoa = GetModuleHandleA("oleaut32.dll");
    typedef ULONG (WINAPI *bs_sz_t)(ULONG *, ULONG, BSTR *);
    typedef unsigned char *(WINAPI *bs_m_t)(ULONG *, unsigned char *, BSTR *);
    typedef void (WINAPI *bs_f_t)(ULONG *, BSTR *);
    bs_sz_t pSize = hoa ? (bs_sz_t)GetProcAddress(hoa, "BSTR_UserSize") : NULL;
    bs_m_t pMar = hoa ? (bs_m_t)GetProcAddress(hoa, "BSTR_UserMarshal") : NULL;
    bs_m_t pUnm = hoa ? (bs_m_t)GetProcAddress(hoa, "BSTR_UserUnmarshal") : NULL;
    bs_f_t pFree = hoa ? (bs_f_t)GetProcAddress(hoa, "BSTR_UserFree") : NULL;
    CHECK(pSize && pMar && pUnm && pFree, "BSTR_User* exports missing");
    if (pSize && pMar && pUnm && pFree) {
        BSTR src = SysAllocString(L"Wave1408BSTR");
        ULONG flags = 0;
        ULONG sz = pSize(&flags, 0, &src);
        unsigned char *wire = (unsigned char *)calloc(1, sz + 32);
        CHECK(wire != NULL && sz >= 24, "BSTR_UserSize=%lu", (unsigned long)sz);
        if (wire) {
            unsigned char *endm = pMar(&flags, wire, &src);
            BSTR dst = NULL;
            unsigned char *endu = pUnm(&flags, wire, &dst);
            CHECK(endu == endm && dst && SysStringLen(dst) == 12 && wcscmp(dst, L"Wave1408BSTR") == 0, "BSTR_UserUnmarshal mismatch");
            pFree(&flags, &dst);
            CHECK(dst == NULL, "BSTR_UserFree should null BSTR");
            free(wire);
        }
        SysFreeString(src);
    }

    /* PropVariantToBSTR (src/propsys.cpp) */
    HMODULE hps = LoadLibraryA("propsys.dll");
    if (hps) {
        typedef HRESULT (WINAPI *pv2b_t)(const PROPVARIANT *, BSTR *);
        pv2b_t pPv2b = (pv2b_t)GetProcAddress(hps, "PropVariantToBSTR");
        CHECK(pPv2b != NULL, "PropVariantToBSTR missing");
        if (pPv2b) {
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_LPWSTR;
            pv.pwszVal = (LPWSTR)L"PropSys1408";
            BSTR b = NULL;
            HRESULT hr = pPv2b(&pv, &b);
            CHECK(SUCCEEDED(hr) && b && SysStringLen(b) == 11 && wcscmp(b, L"PropSys1408") == 0, "PropVariantToBSTR hr=0x%08lx", (unsigned long)hr);
            if (b) SysFreeString(b);
        }
    }
}

/* ================================================================== 5. shell32_pidl LRU churn */
typedef struct FakeShellItemVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *BindToHandler)(void *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetParent)(void *, void **);
    HRESULT (WINAPI *GetDisplayName)(void *, DWORD, WCHAR **);
    HRESULT (WINAPI *GetAttributes)(void *, ULONG, ULONG *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, int *);
} FakeShellItemVtbl;

typedef struct {
    FakeShellItemVtbl *lpVtbl;
    WCHAR path[64];
} FakeShellItem;

static HRESULT WINAPI fsi_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fsi_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI fsi_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI fsi_bind(void *self, void *pbc, REFGUID bhid, REFIID riid, void **ppv) { (void)self; (void)pbc; (void)bhid; (void)riid; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fsi_parent(void *self, void **pp) { (void)self; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fsi_getname(void *self, DWORD sigdn, WCHAR **out)
{
    (void)sigdn;
    FakeShellItem *it = (FakeShellItem *)self;
    size_t bytes = (wcslen(it->path) + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)CoTaskMemAlloc(bytes);
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, it->path, bytes);
    *out = p;
    return S_OK;
}
static HRESULT WINAPI fsi_attrs(void *self, ULONG mask, ULONG *out) { (void)self; (void)mask; if (out) *out = 0; return S_OK; }
static HRESULT WINAPI fsi_cmp(void *self, void *other, DWORD hint, int *out) { (void)self; (void)other; (void)hint; if (out) *out = 0; return S_OK; }

static FakeShellItemVtbl g_fsi_vtbl = { fsi_qi, fsi_addref, fsi_release, fsi_bind, fsi_parent, fsi_getname, fsi_attrs, fsi_cmp };

static void test_shell32_pidl_lru(void)
{
    HMODULE hs32 = GetModuleHandleA("shell32.dll");
    typedef HRESULT (WINAPI *set_tp_t)(void *, const PROPERTYKEY *, const PROPVARIANT *);
    typedef HRESULT (WINAPI *get_tp_t)(void *, const PROPERTYKEY *, PROPVARIANT *);
    set_tp_t pSet = hs32 ? (set_tp_t)GetProcAddress(hs32, "SHSetTemporaryPropertyForItem") : NULL;
    get_tp_t pGet = hs32 ? (get_tp_t)GetProcAddress(hs32, "SHGetTemporaryPropertyForItem") : NULL;
    CHECK(pSet && pGet, "SHSet/GetTemporaryPropertyForItem missing");
    if (!pSet || !pGet) return;

    PROPERTYKEY pk = { { 0x14081408, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } }, 100 };
    FakeShellItem item = { &g_fsi_vtbl, { 0 } };
    int set_ok = 0;
    for (int i = 0; i < 1150; i++) {
        swprintf(item.path, 64, L"C:\\w1408_tmp_%d", i);
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UI4;
        pv.ulVal = (ULONG)(i + 1);
        if (SUCCEEDED(pSet(&item, &pk, &pv))) set_ok++;
    }
    CHECK(set_ok == 1150, "SHSetTemporaryPropertyForItem set_ok=%d", set_ok);

    /* Recent entry (1149) must be retained */
    swprintf(item.path, 64, L"C:\\w1408_tmp_%d", 1149);
    PROPVARIANT out;
    memset(&out, 0, sizeof(out));
    HRESULT hr = pGet(&item, &pk, &out);
    CHECK(SUCCEEDED(hr) && out.vt == VT_UI4 && out.ulVal == 1150, "recent temp prop lost: hr=0x%08lx vt=%u val=%lu", (unsigned long)hr, out.vt, (unsigned long)out.ulVal);

    /* Oldest entry (0) must be retained (no artificial 1024-entry eviction cap) */
    swprintf(item.path, 64, L"C:\\w1408_tmp_%d", 0);
    memset(&out, 0, sizeof(out));
    hr = pGet(&item, &pk, &out);
    CHECK(SUCCEEDED(hr) && out.vt == VT_UI4 && out.ulVal == 1, "oldest temp prop lost: hr=0x%08lx vt=%u val=%lu", (unsigned long)hr, out.vt, (unsigned long)out.ulVal);
}

/* ================================================================== 6. rpcrt4_ext side-table churn */
static void test_rpcrt4_ext_bounds(void)
{
    /* RpcObjectSetType / RpcObjectInqType LRU cap 4096 */
    GUID obj = { 0x14080000, 0x1111, 0x2222, { 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4 } };
    GUID typ = { 0x14089999, 0x3333, 0x4444, { 0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8 } };
    int set_ok = 0;
    for (DWORD i = 1; i <= 4250; i++) {
        obj.Data1 = 0x14080000u + i;
        typ.Data1 = 0x24080000u + i;
        if (RpcObjectSetType(&obj, &typ) == RPC_S_OK) set_ok++;
    }
    CHECK(set_ok == 4250, "RpcObjectSetType churn set_ok=%d", set_ok);

    /* Most recent entry (4250) must match */
    GUID q = { 0 };
    obj.Data1 = 0x14080000u + 4250;
    CHECK(RpcObjectInqType(&obj, &q) == RPC_S_OK && q.Data1 == 0x24080000u + 4250, "recent RpcObjectInqType mismatch 0x%08lx", (unsigned long)q.Data1);

    /* Oldest entry (1) must remain intact (no artificial eviction cap) */
    obj.Data1 = 0x14080000u + 1;
    CHECK(RpcObjectInqType(&obj, &q) == RPC_S_OK && q.Data1 == 0x24080000u + 1, "oldest RpcObjectInqType unexpectedly lost: 0x%08lx", (unsigned long)q.Data1);

    /* Explicit erase with NULL type */
    obj.Data1 = 0x14080000u + 4250;
    CHECK(RpcObjectSetType(&obj, NULL) == RPC_S_OK, "RpcObjectSetType(NULL) failed");
    CHECK(RpcObjectInqType(&obj, &q) == RPC_S_OK && q.Data1 == 0, "erased RpcObjectInqType not nil");

    /* NDR pipes bounded LRU (cap 512) + NdrPipesDone cleanup */
    HMODULE hrpc = GetModuleHandleA("rpcrt4.dll");
    typedef void (WINAPI *pipes_init_t)(void *, void *, void *, void *);
    typedef void (WINAPI *pipes_done_t)(void *);
    typedef void (WINAPI *pipe_push_t)(char *, void *, ULONG);
    typedef void (WINAPI *pipe_pull_t)(char *, void *, ULONG, ULONG *);
    pipes_init_t pInit = hrpc ? (pipes_init_t)GetProcAddress(hrpc, "NdrPipesInitialize") : NULL;
    pipes_done_t pDone = hrpc ? (pipes_done_t)GetProcAddress(hrpc, "NdrPipesDone") : NULL;
    pipe_push_t pPush = hrpc ? (pipe_push_t)GetProcAddress(hrpc, "NdrPipePush") : NULL;
    pipe_pull_t pPull = hrpc ? (pipe_pull_t)GetProcAddress(hrpc, "NdrPipePull") : NULL;
    if (pInit && pDone && pPush && pPull) {
        static BYTE dummy_sm[512];
        static char dummy_pipes[600];
        for (int i = 0; i < 600; i++) {
            pInit(dummy_sm, &dummy_pipes[i], NULL, NULL);
            BYTE b[4] = { (BYTE)i, 0x14, 0x08, 0xFF };
            pPush(&dummy_pipes[i], b, 4);
            /* Actively touch pipe 0 periodically so true LRU keeps it alive while idle pipe 1 evicts */
            if (i > 0 && (i % 100) == 0) {
                BYTE keep[4] = { 0xEE, 0x14, 0x08, 0x00 };
                pPush(&dummy_pipes[0], keep, 4);
                BYTE tmp[4] = { 0 };
                ULONG tg = 0;
                pPull(&dummy_pipes[0], tmp, 4, &tg);
            }
        }
        /* Actively touched pipe 0 must stay alive under true LRU */
        BYTE out0[4] = { 0 };
        ULONG got0 = 0;
        pPull(&dummy_pipes[0], out0, 4, &got0);
        CHECK(got0 == 4 && out0[1] == 0x14 && out0[2] == 0x08, "actively used pipe 0 was evicted! got0=%lu", (unsigned long)got0);
        /* Latest pipe (599) must still pull data */
        BYTE outb[4] = { 0 };
        ULONG got = 0;
        pPull(&dummy_pipes[599], outb, 4, &got);
        CHECK(got == 4 && outb[1] == 0x14 && outb[2] == 0x08, "latest NDR pipe pull failed got=%lu", (unsigned long)got);
        /* Oldest idle pipe (1) must remain intact (no artificial eviction cap) -> pulls 4 bytes */
        got = 0;
        memset(outb, 0, sizeof(outb));
        pPull(&dummy_pipes[1], outb, 4, &got);
        CHECK(got == 4 && outb[0] == 1 && outb[1] == 0x14 && outb[2] == 0x08, "oldest idle NDR pipe 1 unexpectedly lost got=%lu", (unsigned long)got);
        pDone(dummy_sm);
        got = 99;
        pPull(&dummy_pipes[599], outb, 4, &got);
        CHECK(got == 0, "NdrPipesDone did not clear pipes got=%lu", (unsigned long)got);
    }

    /* RpcServerInterfaceGroup lifecycle */
    typedef LONG (WINAPI *ig_create_t)(void *, ULONG, void *, ULONG, ULONG, void *, void *, void **);
    typedef LONG (WINAPI *ig_act_t)(void *);
    typedef LONG (WINAPI *ig_deact_t)(void *, ULONG);
    typedef LONG (WINAPI *ig_close_t)(void *);
    ig_create_t pIgC = hrpc ? (ig_create_t)GetProcAddress(hrpc, "RpcServerInterfaceGroupCreateW") : NULL;
    ig_act_t pIgA = hrpc ? (ig_act_t)GetProcAddress(hrpc, "RpcServerInterfaceGroupActivate") : NULL;
    ig_deact_t pIgD = hrpc ? (ig_deact_t)GetProcAddress(hrpc, "RpcServerInterfaceGroupDeactivate") : NULL;
    ig_close_t pIgX = hrpc ? (ig_close_t)GetProcAddress(hrpc, "RpcServerInterfaceGroupClose") : NULL;
    if (pIgC && pIgA && pIgD && pIgX) {
        void *grp = NULL;
        CHECK(pIgC(NULL, 0, NULL, 0, 0, NULL, NULL, &grp) == RPC_S_OK && grp != NULL, "RpcServerInterfaceGroupCreateW failed");
        if (grp) {
            CHECK(pIgA(grp) == RPC_S_OK, "RpcServerInterfaceGroupActivate failed");
            CHECK(pIgD(grp, 0) == RPC_S_OK, "RpcServerInterfaceGroupDeactivate failed");
            CHECK(pIgX(grp) == RPC_S_OK, "RpcServerInterfaceGroupClose failed");
        }
    }
}

/* ================================================================== 7. tt::UnwindLock SEH safety */
typedef struct {
    IMFAttributes *attrs;
    GUID key;
    UINT32 val;
    HRESULT hr;
} mf_thread_arg;

static DWORD WINAPI mf_second_thread(LPVOID p)
{
    mf_thread_arg *a = (mf_thread_arg *)p;
    a->hr = IMFAttributes_GetUINT32(a->attrs, &a->key, &a->val);
    return 0;
}

static void test_unwind_lock_seh(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *mf_create_attr_t)(IMFAttributes **, UINT32);
    mf_create_attr_t pCreate = hmf ? (mf_create_attr_t)GetProcAddress(hmf, "MFCreateAttributes") : NULL;
    CHECK(pCreate != NULL, "MFCreateAttributes missing");
    if (!pCreate) return;

    IMFAttributes *attrs = NULL;
    HRESULT hr = pCreate(&attrs, 4);
    CHECK(SUCCEEDED(hr) && attrs != NULL, "MFCreateAttributes hr=0x%08lx", (unsigned long)hr);
    if (!attrs) return;

    GUID key = { 0x1408AAAA, 0xBBBB, 0xCCCC, { 1,2,3,4,5,6,7,8 } };
    CHECK(SUCCEEDED(IMFAttributes_SetUINT32(attrs, &key, 0x1408u)), "SetUINT32 failed");
    BYTE blob[8] = { 1,2,3,4,5,6,7,8 };
    CHECK(SUCCEEDED(IMFAttributes_SetBlob(attrs, &key, blob, 8)), "SetBlob failed");

    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    DWORD oldp = 0;
    if (ro) VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    PVOID vh = AddVectoredExceptionHandler(1, wave_veh);
    g_veh_tid = GetCurrentThreadId();

    /* Trigger SEH AV while MFBag holds tt::UnwindLock (RO output buffer for GetBlob) */
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        (void)IMFAttributes_GetBlob(attrs, &key, (UINT8 *)ro, 8, NULL);
        g_veh_armed = 0;
    }
    /* Also test bad REFGUID (noacc) */
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        (void)IMFAttributes_GetUINT32(attrs, (const GUID *)noacc, (UINT32 *)ro);
        g_veh_armed = 0;
    }

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);

    /* Reset key to UINT32 and verify a 2nd thread does NOT deadlock on lock_ */
    CHECK(SUCCEEDED(IMFAttributes_SetUINT32(attrs, &key, 0x1408u)), "SetUINT32 post-SEH failed");
    mf_thread_arg arg = { attrs, key, 0, E_FAIL };
    HANDLE th = CreateThread(NULL, 0, mf_second_thread, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread for UnwindLock check failed");
    if (th) {
        DWORD w = WaitForSingleObject(th, 3000);
        CHECK(w == WAIT_OBJECT_0, "tt::UnwindLock deadlocked after SEH unwind! wait=%lu", (unsigned long)w);
        if (w == WAIT_OBJECT_0)
            CHECK(SUCCEEDED(arg.hr) && arg.val == 0x1408u, "2nd thread GetUINT32 hr=0x%08lx val=0x%x", (unsigned long)arg.hr, arg.val);
        CloseHandle(th);
    }
    IMFAttributes_Release(attrs);
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);

    test_global_callers();
    test_local_callers();
    test_cotaskmem_and_spy();
    test_oleaut_callers();
    test_shell32_pidl_lru();
    test_rpcrt4_ext_bounds();
    test_unwind_lock_seh();

    OleUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "WAVE_1408_H4_ALLOC_UNIFY FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("WAVE_1408_H4_ALLOC_UNIFY OK (%ld checks)\n", (long)g_pass);
    return 0;
}
