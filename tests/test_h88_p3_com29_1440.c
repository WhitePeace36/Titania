/* Regression test for Bug Hunt 88 P3 COM29 (H84-AV-12 Part 29 + H87-PRF-06):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes,
 * multi-out non-clobber, zero COM/CoTaskMem refcount leaks, guest input reads,
 * happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/ole32_lockbytes.cpp
 *   2. src/ole32_git.cpp
 *   3. src/ole32_oleobj.cpp
 *   4. src/ole32_ole1.cpp
 *   5. src/ole32_ole.cpp
 *   6. src/ole32_comcat.cpp
 *   7. src/p4_tail_w4.cpp (wminet_utils, wiaservc, atmlib, inetcomm)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory"
    );
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_BEGIN() xmm128_t xmm_saved_[10]; load_xmm_canary(xmm_saved_)
#define XMM_END(lbl) CHECK(check_xmm_canary(xmm_saved_), "XMM6-15 clobbered in %s", lbl)
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(lbl) do { (void)(lbl); } while (0)
#endif

static void *g_ro;
static void *g_na;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- 1. ole32_lockbytes ---- */
static void test_lockbytes(void)
{
    ILockBytes *lb = NULL;
    HGLOBAL hg = NULL;
    STATSTG st;
    ULONG n = 0;
    ULARGE_INTEGER off = {{0, 0}}, sz = {{16, 0}};
    char buf[16] = {0};

    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, (ILockBytes **)g_ro) == E_INVALIDARG, "CreateILockBytes RO");
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, (ILockBytes **)g_na) == E_INVALIDARG, "CreateILockBytes NA");
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb != NULL, "CreateILockBytes ok");

    ULONG r0 = get_refcount((IUnknown *)lb);
    CHECK(ILockBytes_QueryInterface(lb, &IID_ILockBytes, (void **)g_ro) == E_INVALIDARG, "LB QI RO");
    CHECK(ILockBytes_QueryInterface(lb, &IID_ILockBytes, (void **)g_na) == E_INVALIDARG, "LB QI NA");
    CHECK(ILockBytes_QueryInterface(lb, (const GUID *)g_na, (void **)&hg) == E_INVALIDARG && hg == NULL, "LB QI bad iid");
    CHECK(get_refcount((IUnknown *)lb) == r0, "LB QI zero ref leak");

    XMM_BEGIN();
    CHECK(GetHGlobalFromILockBytes(lb, (HGLOBAL *)g_ro) == E_INVALIDARG, "GetHGlobal RO");
    CHECK(GetHGlobalFromILockBytes(lb, (HGLOBAL *)g_na) == E_INVALIDARG, "GetHGlobal NA");
    CHECK(GetHGlobalFromILockBytes(lb, &hg) == S_OK && hg != NULL, "GetHGlobal ok");
    CHECK(ILockBytes_SetSize(lb, sz) == S_OK, "LB SetSize");
    CHECK(ILockBytes_WriteAt(lb, off, "hello", 5, &n) == S_OK && n == 5, "LB WriteAt");
    CHECK(ILockBytes_ReadAt(lb, off, buf, 5, &n) == S_OK && n == 5 && memcmp(buf, "hello", 5) == 0, "LB ReadAt");
    CHECK(ILockBytes_Stat(lb, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 16, "LB Stat");
    XMM_END("ole32_lockbytes");

    CHECK(ILockBytes_Release(lb) == 0, "LB final release");
}

/* ---- 2. ole32_git ---- */
static void test_git(void)
{
    IGlobalInterfaceTable *git = NULL;
    CHECK(CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IGlobalInterfaceTable, (void **)&git) == S_OK && git != NULL, "CoCreate GIT");

    void *pv = (void *)(uintptr_t)0x1234;
    CHECK(IGlobalInterfaceTable_QueryInterface(git, &IID_IGlobalInterfaceTable, (void **)g_ro) == E_POINTER, "GIT QI RO");
    CHECK(IGlobalInterfaceTable_QueryInterface(git, (const GUID *)g_na, &pv) == E_POINTER && pv == NULL, "GIT QI bad iid");

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "GIT CreateStream");
    DWORD cookie = 0;

    XMM_BEGIN();
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)stm, &IID_IStream, (DWORD *)g_ro) == E_POINTER, "GIT Reg RO");
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)stm, &IID_IStream, (DWORD *)g_na) == E_POINTER, "GIT Reg NA");
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)stm, &IID_IStream, &cookie) == S_OK && cookie != 0, "GIT Reg ok");

    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &IID_IStream, (void **)g_ro) == E_POINTER, "GIT Get RO");
    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &IID_IStream, (void **)g_na) == E_POINTER, "GIT Get NA");
    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, (const GUID *)g_na, &pv) == E_POINTER && pv == NULL, "GIT Get bad iid");

    IStream *got = NULL;
    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &IID_IStream, (void **)&got) == S_OK && got != NULL, "GIT Get ok");
    IStream_Release(got);
    CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, cookie) == S_OK, "GIT Revoke ok");
    XMM_END("ole32_git");

    IStream_Release(stm);
    IGlobalInterfaceTable_Release(git);
}

/* ---- 3 & 4 & 5. ole32_oleobj, ole32_ole1, ole32_ole ---- */
static void test_ole32_suite(void)
{
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    CHECK(ole32 != NULL, "ole32 loaded");

    /* ole32_oleobj */
    IStorage *stg = NULL;
    ILockBytes *lb = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK, "stg lb");
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK, "stg docfile");

    CHECK(OleLoad(stg, &IID_IUnknown, NULL, (void **)g_ro) == E_POINTER, "OleLoad RO");
    CHECK(OleLoad(stg, &IID_IUnknown, NULL, (void **)g_na) == E_POINTER, "OleLoad NA");
    CHECK(OleCreate(&IID_IUnknown, &IID_IUnknown, OLERENDER_NONE, NULL, NULL, stg, (void **)g_ro) == E_POINTER, "OleCreate RO");
    CHECK(OleCreate(&IID_IUnknown, &IID_IUnknown, OLERENDER_NONE, NULL, NULL, stg, (void **)g_na) == E_POINTER, "OleCreate NA");
    CHECK(OleCreateFromFile(&CLSID_NULL, L"nonexistent.txt", &IID_IUnknown, OLERENDER_NONE, NULL, NULL, stg, (void **)g_ro) == E_POINTER, "OleCreateFromFile RO");

    /* ole32_ole1: OpenOrCreateStream, WriteOleStg, ReadOleStg, MonikerRelativePathTo, OleCreateEx, OleConvertOLESTREAMToIStorageEx */
    typedef HRESULT (WINAPI *open_or_create_t)(IStorage *, LPCWSTR, IStream **);
    typedef HRESULT (WINAPI *write_ole_stg_t)(IStorage *, void *, DWORD, IStream **);
    typedef HRESULT (WINAPI *read_ole_stg_t)(IStorage *, DWORD *, DWORD *, DWORD *, IMoniker **, IStream **);
    typedef HRESULT (WINAPI *mk_rel_t)(IMoniker *, IMoniker *, IMoniker **, BOOL);
    typedef HRESULT (WINAPI *ole_create_ex_t)(const GUID *, const GUID *, DWORD, DWORD, ULONG, DWORD *, FORMATETC *, IUnknown *, DWORD *, IUnknown *, IStorage *, void **);
    typedef HRESULT (WINAPI *conv_ex_t)(void *, IStorage *, WORD *, LONG *, LONG *, DWORD *, STGMEDIUM *);

    open_or_create_t pOpenOrCreate = (open_or_create_t)GetProcAddress(ole32, "OpenOrCreateStream");
    write_ole_stg_t pWriteOleStg = (write_ole_stg_t)GetProcAddress(ole32, "WriteOleStg");
    read_ole_stg_t pReadOleStg = (read_ole_stg_t)GetProcAddress(ole32, "ReadOleStg");
    mk_rel_t pMkRel = (mk_rel_t)GetProcAddress(ole32, "MonikerRelativePathTo");
    ole_create_ex_t pOleCreateEx = (ole_create_ex_t)GetProcAddress(ole32, "OleCreateEx");
    conv_ex_t pConvEx = (conv_ex_t)GetProcAddress(ole32, "OleConvertOLESTREAMToIStorageEx");

    CHECK(pOpenOrCreate && pWriteOleStg && pReadOleStg && pMkRel && pOleCreateEx && pConvEx, "ole32_ole1 exports");
    if (pOpenOrCreate) {
        CHECK(pOpenOrCreate(stg, L"S1", (IStream **)g_ro) == E_POINTER, "OpenOrCreateStream RO");
        IStream *s = NULL;
        CHECK(pOpenOrCreate(stg, L"S1", &s) == S_OK && s != NULL, "OpenOrCreateStream ok");
        if (s) IStream_Release(s);
    }
    if (pWriteOleStg && pReadOleStg) {
        CHECK(pWriteOleStg(stg, NULL, 0, (IStream **)g_ro) == E_POINTER, "WriteOleStg RO");
        IStream *ws = NULL;
        CHECK(pWriteOleStg(stg, NULL, 42, &ws) == S_OK && ws != NULL, "WriteOleStg ok");
        if (ws) IStream_Release(ws);

        /* Multi-out partial bad ptr: flags valid, reserved RO -> flags must NOT be clobbered */
        DWORD fl = 0xDEADBEEFu, upd = 0xCAFEBABEu, resv = 0;
        CHECK(pReadOleStg(stg, &fl, &upd, (DWORD *)g_ro, NULL, NULL) == E_POINTER, "ReadOleStg partial RO");
        CHECK(fl == 0xDEADBEEFu && upd == 0xCAFEBABEu, "ReadOleStg non-clobber");
        IStream *rs = NULL;
        CHECK(pReadOleStg(stg, &fl, &upd, &resv, NULL, &rs) == S_OK && resv == 42 && rs != NULL, "ReadOleStg ok");
        if (rs) IStream_Release(rs);
    }
    if (pMkRel) {
        IMoniker *m1 = NULL, *m2 = NULL, *mout = NULL;
        CHECK(CreateFileMoniker(L"C:\\a", &m1) == S_OK && CreateFileMoniker(L"C:\\b", &m2) == S_OK, "CreateFileMoniker");
        ULONG r2 = get_refcount((IUnknown *)m2);
        CHECK(pMkRel(m1, m2, (IMoniker **)g_ro, TRUE) == E_POINTER, "MonikerRelativePathTo RO");
        CHECK(get_refcount((IUnknown *)m2) == r2, "MonikerRelativePathTo zero ref leak");
        CHECK(pMkRel(m1, m2, &mout, TRUE) == MK_S_HIM && mout != NULL, "MonikerRelativePathTo ok");
        if (mout) IMoniker_Release(mout);
        IMoniker_Release(m1);
        IMoniker_Release(m2);
    }
    if (pOleCreateEx) {
        CHECK(pOleCreateEx(&IID_IUnknown, &IID_IUnknown, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, (void **)g_ro) == E_POINTER, "OleCreateEx RO");
    }
    if (pConvEx) {
        WORD cf = 0; LONG w = 0, h = 0; DWORD sz2 = 0; STGMEDIUM med; memset(&med, 0, sizeof(med));
        CHECK(pConvEx(g_ro, stg, (WORD *)g_ro, &w, &h, &sz2, &med) == E_POINTER, "OleConvertOLESTREAMToIStorageEx RO");
    }

    /* ole32_ole: StringFromIID, VerbEnum::Clone, CreateDataAdviseHolder */
    LPOLESTR s_iid = (LPOLESTR)(uintptr_t)0x1234;
    CHECK(StringFromIID(&IID_IUnknown, (LPOLESTR *)g_ro) == E_POINTER, "StringFromIID RO");
    CHECK(StringFromIID((const IID *)g_na, &s_iid) == E_POINTER && s_iid == (LPOLESTR)(uintptr_t)0x1234, "StringFromIID bad iid");
    CHECK(StringFromIID(&IID_IUnknown, &s_iid) == S_OK && s_iid != NULL, "StringFromIID ok");
    CoTaskMemFree(s_iid);

    IDataAdviseHolder *dah = NULL;
    CHECK(CreateDataAdviseHolder((IDataAdviseHolder **)g_ro) == E_INVALIDARG, "CreateDataAdviseHolder RO");
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder ok");
    if (dah) IDataAdviseHolder_Release(dah);

    IStorage_Release(stg);
    ILockBytes_Release(lb);
}

/* ---- 6. ole32_comcat ---- */
static void test_comcat(void)
{
    static const GUID kCLSID_CatMgr = { 0x0002E005, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    static const GUID kIID_CatInfo  = { 0x0002E013, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    static const GUID kCLSID_MRE    = { 0x0000032C, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    static const GUID kIID_SyncH    = { 0x00000031, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };

    IUnknown *cm = NULL;
    CHECK(CoCreateInstance(&kCLSID_CatMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_CatInfo, (void **)&cm) == S_OK && cm != NULL, "CatMgr create");
    if (cm) {
        ULONG r0 = get_refcount(cm);
        CHECK(IUnknown_QueryInterface(cm, &kIID_CatInfo, (void **)g_ro) == E_POINTER, "CatMgr QI RO");
        CHECK(get_refcount(cm) == r0, "CatMgr QI zero leak");
        IUnknown_Release(cm);
    }

    typedef struct ISyncH_vtbl {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetHandle)(void *, HANDLE *);
    } ISyncH_vtbl;
    typedef struct { const ISyncH_vtbl *lpVtbl; } ISyncH;

    ISyncH *sh = NULL;
    CHECK(CoCreateInstance(&kCLSID_MRE, NULL, CLSCTX_INPROC_SERVER, &kIID_SyncH, (void **)&sh) == S_OK && sh != NULL, "MRE create");
    if (sh) {
        HANDLE h = NULL;
        CHECK(sh->lpVtbl->GetHandle(sh, (HANDLE *)g_ro) == E_POINTER, "MRE GetHandle RO");
        CHECK(sh->lpVtbl->GetHandle(sh, &h) == S_OK && h != NULL, "MRE GetHandle ok");
        sh->lpVtbl->Release(sh);
    }
}

/* ---- 7. p4_tail_w4: wminet_utils, wiaservc, atmlib, inetcomm ---- */
static void test_p4_tail_w4(void)
{
    /* 7a. wminet_utils */
    HMODULE wminet = LoadLibraryA("wminet_utils.dll");
    CHECK(wminet != NULL, "load wminet_utils");
    if (wminet) {
        typedef HRESULT (WINAPI *set_sec_t)(BOOL *, HANDLE *);
        typedef HRESULT (WINAPI *gpih_t)(int, void *, LONG, BSTR *, LONG *);
        set_sec_t pSetSec = (set_sec_t)GetProcAddress(wminet, "SetSecurity");
        gpih_t pGpih = (gpih_t)GetProcAddress(wminet, "GetPropertyInfoByHandle");
        CHECK(pSetSec && pGpih, "wminet_utils exports");
        if (pSetSec) {
            BOOL need = TRUE;
            HANDLE h = (HANDLE)(uintptr_t)0x5555;
            CHECK(pSetSec(&need, (HANDLE *)g_ro) == E_POINTER && need == TRUE, "SetSecurity partial RO non-clobber");
            CHECK(pSetSec((BOOL *)g_ro, &h) == E_POINTER && h == (HANDLE)(uintptr_t)0x5555, "SetSecurity first RO non-clobber");
            CHECK(pSetSec(&need, &h) == S_OK && need == FALSE && h == NULL, "SetSecurity ok");
        }
        if (pGpih) {
            BSTR sentinel = (BSTR)(uintptr_t)0x1234;
            CHECK(pGpih(0, NULL, 1, &sentinel, (LONG *)g_ro) == E_POINTER && sentinel == (BSTR)(uintptr_t)0x1234,
                  "GetPropertyInfoByHandle partial RO non-clobber");
        }
    }

    /* 7b. wiaservc (x64-only on Win11) */
    HMODULE wia = LoadLibraryA("wiaservc.dll");
#ifndef _WIN64
    CHECK(wia == NULL, "wiaservc absent on i386 (Win11 x64-only)");
#else
    CHECK(wia != NULL, "load wiaservc");
#endif
    if (wia) {
        typedef struct IWiaDrvItem_vtbl {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetItemFlags)(void *, LONG *);
            HRESULT (WINAPI *GetDeviceSpecContext)(void *, BYTE **);
            HRESULT (WINAPI *DumpItemData)(void *, BSTR *);
            HRESULT (WINAPI *AddItemToFolder)(void *, void *);
            HRESULT (WINAPI *UnlinkItemTree)(void *, LONG);
            HRESULT (WINAPI *RemoveItemFromFolder)(void *, LONG);
            HRESULT (WINAPI *FindItemByName)(void *, LONG, BSTR, void **);
            HRESULT (WINAPI *FindChildItemByName)(void *, BSTR, void **);
            HRESULT (WINAPI *GetParentItem)(void *, void **);
            HRESULT (WINAPI *GetFirstChildItem)(void *, void **);
            HRESULT (WINAPI *GetNextSiblingItem)(void *, void **);
            HRESULT (WINAPI *GetItemName)(void *, BSTR *);
            HRESULT (WINAPI *GetFullItemName)(void *, BSTR *);
        } IWiaDrvItem_vtbl;
        typedef struct { const IWiaDrvItem_vtbl *lpVtbl; } IWiaDrvItem_T;

        typedef HRESULT (WINAPI *create_drv_t)(LONG, BSTR, BSTR, void *, LONG, BYTE **, void **);
        typedef HRESULT (WINAPI *create_log_t)(BYTE *, void **);
        typedef HRESULT (WINAPI *create_child_t)(BYTE *, LONG, BSTR, BSTR, BYTE **);
        typedef HRESULT (WINAPI *get_type_t)(BYTE *, LONG *);
        typedef HRESULT (WINAPI *get_root_t)(BYTE *, BYTE **);
        typedef HRESULT (WINAPI *write_long_t)(BYTE *, ULONG, LONG);
        typedef HRESULT (WINAPI *read_long_t)(BYTE *, ULONG, LONG *, LONG *, BOOL);
        typedef HRESULT (WINAPI *write_str_t)(BYTE *, ULONG, BSTR);
        typedef HRESULT (WINAPI *read_str_t)(BYTE *, ULONG, BSTR *, BSTR *, BOOL);
        typedef HRESULT (WINAPI *write_bin_t)(BYTE *, ULONG, LONG, const BYTE *);
        typedef HRESULT (WINAPI *read_bin_t)(BYTE *, ULONG, BYTE **, BYTE **, BOOL);

        create_drv_t pCreateDrv = (create_drv_t)GetProcAddress(wia, "wiasCreateDrvItem");
        create_log_t pCreateLog = (create_log_t)GetProcAddress(wia, "wiasCreateLogInstance");
        create_child_t pCreateChild = (create_child_t)GetProcAddress(wia, "wiasCreateChildAppItem");
        get_type_t pGetType = (get_type_t)GetProcAddress(wia, "wiasGetItemType");
        get_root_t pGetRoot = (get_root_t)GetProcAddress(wia, "wiasGetRootItem");
        write_long_t pWriteLong = (write_long_t)GetProcAddress(wia, "wiasWritePropLong");
        read_long_t pReadLong = (read_long_t)GetProcAddress(wia, "wiasReadPropLong");
        write_str_t pWriteStr = (write_str_t)GetProcAddress(wia, "wiasWritePropStr");
        read_str_t pReadStr = (read_str_t)GetProcAddress(wia, "wiasReadPropStr");
        write_bin_t pWriteBin = (write_bin_t)GetProcAddress(wia, "wiasWritePropBin");
        read_bin_t pReadBin = (read_bin_t)GetProcAddress(wia, "wiasReadPropBin");

        static const GUID kIID_IWiaDrvItem = { 0x1f02b5c5, 0xb00c, 0x11d2, { 0xa0,0x94,0,0xc0,0x4f,0x72,0xdc,0x3c } };
        static const GUID kIID_IWiaLogEx   = { 0xa00c10b6, 0x82a1, 0x452f, { 0x8b,0x6c,0x86,0x06,0x2a,0xad,0x68,0x90 } };

        BSTR bRoot = SysAllocString(L"Root");
        BSTR bChild = SysAllocString(L"Child");
        BYTE *dev_sent = (BYTE *)(uintptr_t)0x9999;
        CHECK(pCreateDrv(1, bRoot, bRoot, NULL, 16, &dev_sent, (void **)g_ro) == E_POINTER && dev_sent == (BYTE *)(uintptr_t)0x9999,
              "wiasCreateDrvItem partial RO non-clobber");

        IWiaDrvItem_T *root = NULL, *child = NULL;
        BYTE *dev = NULL;
        CHECK(pCreateDrv(0x11, bRoot, bRoot, NULL, 16, &dev, (void **)&root) == S_OK && root && dev, "wiasCreateDrvItem root");
        CHECK(pCreateDrv(0x22, bChild, L"Root\\Child", NULL, 0, NULL, (void **)&child) == S_OK && child, "wiasCreateDrvItem child");
        CHECK(child->lpVtbl->AddItemToFolder(child, root) == S_OK, "AddItemToFolder");

        ULONG r_root = get_refcount((IUnknown *)root);
        ULONG r_child = get_refcount((IUnknown *)child);
        XMM_BEGIN();
        CHECK(root->lpVtbl->QueryInterface(root, &kIID_IWiaDrvItem, (void **)g_ro) == E_POINTER, "WiaDrv QI RO");
        CHECK(root->lpVtbl->GetItemFlags(root, (LONG *)g_ro) == E_POINTER, "WiaDrv GetItemFlags RO");
        CHECK(root->lpVtbl->GetDeviceSpecContext(root, (BYTE **)g_ro) == E_POINTER, "WiaDrv GetDevSpec RO");
        CHECK(child->lpVtbl->GetParentItem(child, (void **)g_ro) == E_POINTER, "WiaDrv GetParent RO");
        CHECK(root->lpVtbl->GetFirstChildItem(root, (void **)g_ro) == E_POINTER, "WiaDrv GetFirstChild RO");
        CHECK(root->lpVtbl->FindChildItemByName(root, bChild, (void **)g_ro) == E_POINTER, "WiaDrv FindChild RO");
        LONG fl = 0; BYTE *ds = NULL;
        CHECK(root->lpVtbl->GetItemFlags(root, &fl) == S_OK && fl == 0x11, "WiaDrv GetItemFlags ok");
        CHECK(root->lpVtbl->GetDeviceSpecContext(root, &ds) == S_OK && ds == dev, "WiaDrv GetDevSpec ok");
        IWiaDrvItem_T *got_p = NULL;
        CHECK(child->lpVtbl->GetParentItem(child, (void **)&got_p) == S_OK && got_p == root, "WiaDrv GetParent ok");
        if (got_p) got_p->lpVtbl->Release(got_p);
        XMM_END("wiaservc_drvitem");
        CHECK(get_refcount((IUnknown *)root) == r_root, "WiaDrv root zero ref leak");
        CHECK(get_refcount((IUnknown *)child) == r_child, "WiaDrv child zero ref leak");

        CHECK(child->lpVtbl->UnlinkItemTree(child, 0) == S_OK, "Unlink child");
        child->lpVtbl->Release(child);
        root->lpVtbl->Release(root);

        CHECK(pCreateLog(NULL, (void **)g_ro) == E_POINTER, "wiasCreateLogInstance RO");
        IUnknown *log = NULL;
        CHECK(pCreateLog(NULL, (void **)&log) == S_OK && log != NULL, "wiasCreateLogInstance ok");
        if (log) {
            ULONG rl = get_refcount(log);
            CHECK(IUnknown_QueryInterface(log, &kIID_IWiaLogEx, (void **)g_ro) == E_POINTER, "WiaLogEx QI RO");
            CHECK(get_refcount(log) == rl, "WiaLogEx zero leak");
            IUnknown_Release(log);
        }

        BYTE *ctx = NULL;
        CHECK(pCreateChild(NULL, 0x33, bRoot, bRoot, &ctx) == S_OK && ctx != NULL, "wiasCreateChildAppItem");
        CHECK(pGetType(ctx, (LONG *)g_ro) == E_POINTER, "wiasGetItemType RO");
        CHECK(pGetRoot(ctx, (BYTE **)g_ro) == E_POINTER, "wiasGetRootItem RO");
        CHECK(pWriteLong(ctx, 100, 12345) == S_OK, "wiasWritePropLong");
        LONG lv = 0;
        CHECK(pReadLong(ctx, 100, (LONG *)g_ro, NULL, TRUE) == E_POINTER, "wiasReadPropLong RO");
        CHECK(pReadLong(ctx, 100, &lv, (LONG *)g_ro, TRUE) == E_POINTER && lv == 0, "wiasReadPropLong partial RO non-clobber");
        CHECK(pReadLong(ctx, 100, &lv, NULL, TRUE) == S_OK && lv == 12345, "wiasReadPropLong ok");

        BSTR bVal = SysAllocString(L"hello");
        CHECK(pWriteStr(ctx, 101, bVal) == S_OK, "wiasWritePropStr");
        BSTR s_sent = (BSTR)(uintptr_t)0x1234;
        CHECK(pReadStr(ctx, 101, &s_sent, (BSTR *)g_ro, TRUE) == E_POINTER && s_sent == (BSTR)(uintptr_t)0x1234,
              "wiasReadPropStr partial RO non-clobber");
        BSTR s_out = NULL;
        CHECK(pReadStr(ctx, 101, &s_out, NULL, TRUE) == S_OK && s_out && wcscmp(s_out, L"hello") == 0, "wiasReadPropStr ok");
        SysFreeString(s_out);
        SysFreeString(bVal);

        static const BYTE kBin[4] = { 1, 2, 3, 4 };
        CHECK(pWriteBin(ctx, 102, 4, kBin) == S_OK, "wiasWritePropBin");
        BYTE *b_sent = (BYTE *)(uintptr_t)0x4321;
        CHECK(pReadBin(ctx, 102, &b_sent, (BYTE **)g_ro, TRUE) == E_POINTER && b_sent == (BYTE *)(uintptr_t)0x4321,
              "wiasReadPropBin partial RO non-clobber");
        BYTE *b_out = NULL;
        CHECK(pReadBin(ctx, 102, &b_out, NULL, TRUE) == S_OK && b_out && memcmp(b_out, kBin, 4) == 0, "wiasReadPropBin ok");
        CoTaskMemFree(b_out);

        SysFreeString(bRoot);
        SysFreeString(bChild);
    }

    /* 7c. atmlib */
    HMODULE atm = LoadLibraryA("atmlib.dll");
    CHECK(atm != NULL, "load atmlib");
    if (atm) {
        typedef int (WINAPI *bbox_t)(HDC, int32_t *);
        typedef int (WINAPI *add_a_t)(LPCSTR, LPCSTR, int);
        typedef int (WINAPI *paths_a_t)(LPCSTR, int, LPSTR, int, LPSTR, int);
        typedef int (WINAPI *rem_a_t)(LPCSTR, int);
        bbox_t pBBox = (bbox_t)GetProcAddress(atm, "ATMGetFontBBox");
        add_a_t pAddA = (add_a_t)GetProcAddress(atm, "ATMAddFontA");
        paths_a_t pPathsA = (paths_a_t)GetProcAddress(atm, "ATMGetFontPathsA");
        rem_a_t pRemA = (rem_a_t)GetProcAddress(atm, "ATMRemoveFontA");
        HDC hdc = CreateCompatibleDC(NULL);
        int32_t box[4] = {0};
        XMM_BEGIN();
        CHECK(pBBox(hdc, (int32_t *)g_ro) == -11, "ATMGetFontBBox RO");
        CHECK(pBBox(hdc, box) == 0 && box[2] == 1000 && box[3] == 900, "ATMGetFontBBox ok");
        XMM_END("atmlib_bbox");
        DeleteDC(hdc);

        CHECK(pAddA("C:\\fonts\\TestCom29.pfm", "C:\\fonts\\TestCom29.pfb", 0) == 0, "ATMAddFontA");
        char mpath[64] = "KEEP_ME";
        CHECK(pPathsA("TestCom29", 0, mpath, sizeof(mpath), (LPSTR)g_ro, 64) == -11 && strcmp(mpath, "KEEP_ME") == 0,
              "ATMGetFontPathsA partial RO non-clobber");
        char fpath[64] = {0};
        CHECK(pPathsA("TestCom29", 0, mpath, sizeof(mpath), fpath, sizeof(fpath)) == 0 &&
              strstr(mpath, "TestCom29.pfm") && strstr(fpath, "TestCom29.pfb"), "ATMGetFontPathsA ok");
        CHECK(pRemA("TestCom29", 0) == 0, "ATMRemoveFontA");
    }

    /* 7d. inetcomm */
    HMODULE ic = LoadLibraryA("inetcomm.dll");
    CHECK(ic != NULL, "load inetcomm");
    if (ic) {
        /* RangeList */
        typedef struct IRangeList_vtbl {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *Clear)(void *);
            HRESULT (WINAPI *IsInRange)(void *, ULONG);
            HRESULT (WINAPI *Min)(void *, ULONG *);
            HRESULT (WINAPI *Max)(void *, ULONG *);
            HRESULT (WINAPI *Save)(void *, BYTE **, ULONG *);
            HRESULT (WINAPI *Load)(void *, const BYTE *, ULONG);
            HRESULT (WINAPI *AddRange)(void *, ULONG, ULONG);
            HRESULT (WINAPI *AddSingleValue)(void *, ULONG);
            HRESULT (WINAPI *AddRangeList)(void *, void *);
            HRESULT (WINAPI *DeleteRange)(void *, ULONG, ULONG);
            HRESULT (WINAPI *DeleteSingleValue)(void *, ULONG);
            HRESULT (WINAPI *DeleteRangeList)(void *, void *);
            HRESULT (WINAPI *MinOfRange)(void *, ULONG, ULONG *);
            HRESULT (WINAPI *MaxOfRange)(void *, ULONG, ULONG *);
            HRESULT (WINAPI *RangeToIMAPString)(void *, LPSTR *, DWORD *);
            HRESULT (WINAPI *Next)(void *, ULONG, ULONG *);
            HRESULT (WINAPI *Prev)(void *, ULONG, ULONG *);
            HRESULT (WINAPI *Cardinality)(void *, ULONG *);
            HRESULT (WINAPI *CardinalityFrom)(void *, ULONG, ULONG *);
        } IRangeList_vtbl;
        typedef struct { const IRangeList_vtbl *lpVtbl; } IRangeList_T;
        static const GUID kIID_IRangeList = { 0x8c438160, 0x4ef6, 0x11d0, { 0x87,0x4f,0,0xaa,0,0x53,0x0e,0xe9 } };

        typedef HRESULT (WINAPI *create_rl_t)(void **);
        create_rl_t pCreateRL = (create_rl_t)GetProcAddress(ic, "CreateRangeList");
        CHECK(pCreateRL((void **)g_ro) == E_POINTER, "CreateRangeList RO");
        IRangeList_T *rl = NULL;
        CHECK(pCreateRL((void **)&rl) == S_OK && rl != NULL, "CreateRangeList ok");
        if (rl) {
            CHECK(rl->lpVtbl->AddRange(rl, 10, 20) == S_OK, "RL AddRange");
            ULONG r0 = get_refcount((IUnknown *)rl);
            ULONG v = 0;
            XMM_BEGIN();
            CHECK(rl->lpVtbl->QueryInterface(rl, &kIID_IRangeList, (void **)g_ro) == E_POINTER, "RL QI RO");
            CHECK(rl->lpVtbl->Min(rl, (ULONG *)g_ro) == E_POINTER, "RL Min RO");
            CHECK(rl->lpVtbl->Max(rl, (ULONG *)g_ro) == E_POINTER, "RL Max RO");
            CHECK(rl->lpVtbl->MinOfRange(rl, 15, (ULONG *)g_ro) == E_POINTER, "RL MinOfRange RO");
            CHECK(rl->lpVtbl->MaxOfRange(rl, 15, (ULONG *)g_ro) == E_POINTER, "RL MaxOfRange RO");
            CHECK(rl->lpVtbl->Next(rl, 10, (ULONG *)g_ro) == E_POINTER, "RL Next RO");
            CHECK(rl->lpVtbl->Prev(rl, 20, (ULONG *)g_ro) == E_POINTER, "RL Prev RO");
            CHECK(rl->lpVtbl->CardinalityFrom(rl, 0, (ULONG *)g_ro) == E_POINTER, "RL CardFrom RO");
            CHECK(rl->lpVtbl->Min(rl, &v) == S_OK && v == 10, "RL Min ok");
            CHECK(rl->lpVtbl->Max(rl, &v) == S_OK && v == 20, "RL Max ok");
            CHECK(rl->lpVtbl->Cardinality(rl, &v) == S_OK && v == 11, "RL Card ok");
            XMM_END("inetcomm_rangelist");
            CHECK(get_refcount((IUnknown *)rl) == r0, "RL zero ref leak");

            BYTE *sb_sent = (BYTE *)(uintptr_t)0x5555;
            CHECK(rl->lpVtbl->Save(rl, &sb_sent, (ULONG *)g_ro) == E_POINTER && sb_sent == (BYTE *)(uintptr_t)0x5555,
                  "RL Save partial RO non-clobber");
            LPSTR imap_sent = (LPSTR)(uintptr_t)0x6666;
            CHECK(rl->lpVtbl->RangeToIMAPString(rl, &imap_sent, (DWORD *)g_ro) == E_POINTER && imap_sent == (LPSTR)(uintptr_t)0x6666,
                  "RL IMAP partial RO non-clobber");
            LPSTR imap = NULL; DWORD ilen = 0;
            CHECK(rl->lpVtbl->RangeToIMAPString(rl, &imap, &ilen) == S_OK && imap && strcmp(imap, "10:20") == 0 && ilen == 5, "RL IMAP ok");
            CoTaskMemFree(imap);
            rl->lpVtbl->Release(rl);
        }

        /* MimeHeaderTable */
        typedef struct IMimeHT_vtbl {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetClassID)(void *, GUID *);
            HRESULT (WINAPI *IsDirty)(void *);
            HRESULT (WINAPI *Load)(void *, void *);
            HRESULT (WINAPI *Save)(void *, void *, BOOL);
            HRESULT (WINAPI *GetSizeMax)(void *, uint64_t *);
            HRESULT (WINAPI *FindFirstRow)(void *, void *, HANDLE *);
            HRESULT (WINAPI *FindNextRow)(void *, void *, HANDLE *);
            HRESULT (WINAPI *CountRows)(void *, LPCSTR, ULONG *);
            HRESULT (WINAPI *AppendRow)(void *, LPCSTR, DWORD, LPCSTR, ULONG, HANDLE *);
            HRESULT (WINAPI *DeleteRow)(void *, HANDLE);
            HRESULT (WINAPI *GetRowData)(void *, HANDLE, DWORD, LPSTR *, ULONG *);
            HRESULT (WINAPI *SetRowData)(void *, HANDLE, DWORD, LPCSTR, ULONG);
            HRESULT (WINAPI *GetRowInfo)(void *, HANDLE, void *);
            HRESULT (WINAPI *SetRowNumber)(void *, HANDLE, DWORD);
            HRESULT (WINAPI *EnumRows)(void *, LPCSTR, DWORD, void **);
            HRESULT (WINAPI *Clone)(void *, void **);
            HRESULT (WINAPI *BindToObject)(void *, REFIID, void **);
        } IMimeHT_vtbl;
        typedef struct { const IMimeHT_vtbl *lpVtbl; } IMimeHT_T;
        static const GUID kIID_IMimeHT = { 0xfd853cd1, 0x7f86, 0x11d0, { 0x82,0x52,0,0xc0,0x4f,0xd8,0x5a,0xb4 } };

        typedef HRESULT (WINAPI *create_ht_t)(void **);
        create_ht_t pCreateHT = (create_ht_t)GetProcAddress(ic, "MimeOleCreateHeaderTable");
        CHECK(pCreateHT((void **)g_ro) == E_POINTER, "CreateHeaderTable RO");
        IMimeHT_T *ht = NULL;
        CHECK(pCreateHT((void **)&ht) == S_OK && ht != NULL, "CreateHeaderTable ok");
        if (ht) {
            HANDLE row = NULL;
            CHECK(ht->lpVtbl->AppendRow(ht, "Subject", 0, "Hello", 5, &row) == S_OK && row != NULL, "HT AppendRow");
            ULONG r0 = get_refcount((IUnknown *)ht);
            GUID cid; uint64_t smax = 0; ULONG cnt = 0;
            struct { DWORD n; ULONG a, b, c; } rinfo = {0};
            XMM_BEGIN();
            CHECK(ht->lpVtbl->QueryInterface(ht, &kIID_IMimeHT, (void **)g_ro) == E_POINTER, "HT QI RO");
            CHECK(ht->lpVtbl->GetClassID(ht, (GUID *)g_ro) == E_POINTER, "HT GetClassID RO");
            CHECK(ht->lpVtbl->GetSizeMax(ht, (uint64_t *)g_ro) == E_POINTER, "HT GetSizeMax RO");
            CHECK(ht->lpVtbl->GetRowInfo(ht, row, g_ro) == E_POINTER, "HT GetRowInfo RO");
            CHECK(ht->lpVtbl->GetClassID(ht, &cid) == S_OK && IsEqualGUID(&cid, &kIID_IMimeHT), "HT GetClassID ok");
            CHECK(ht->lpVtbl->GetSizeMax(ht, &smax) == S_OK && smax > 2, "HT GetSizeMax ok");
            CHECK(ht->lpVtbl->GetRowInfo(ht, row, &rinfo) == S_OK && rinfo.n == 0, "HT GetRowInfo ok");
            CHECK(ht->lpVtbl->CountRows(ht, "Subject", &cnt) == S_OK && cnt == 1, "HT CountRows ok");
            XMM_END("inetcomm_headertable");
            CHECK(get_refcount((IUnknown *)ht) == r0, "HT zero ref leak");

            LPSTR d_sent = (LPSTR)(uintptr_t)0x7777;
            CHECK(ht->lpVtbl->GetRowData(ht, row, 0, &d_sent, (ULONG *)g_ro) == E_POINTER && d_sent == (LPSTR)(uintptr_t)0x7777,
                  "HT GetRowData partial RO non-clobber");
            CHECK(ht->lpVtbl->Clone(ht, (void **)g_ro) == E_POINTER, "HT Clone RO");
            IMimeHT_T *ht2 = NULL;
            CHECK(ht->lpVtbl->Clone(ht, (void **)&ht2) == S_OK && ht2 != NULL, "HT Clone ok");
            if (ht2) ht2->lpVtbl->Release(ht2);
            ht->lpVtbl->Release(ht);
        }

        /* MimeOleGetFileInfo / ParseMhtmlUrl / AlgName / AlgStrength */
        typedef HRESULT (WINAPI *get_fi_t)(LPSTR, LPSTR *, LPSTR *, LPSTR *, LPSTR *, LPSTR *);
        typedef HRESULT (WINAPI *parse_mht_t)(LPSTR, LPSTR *, LPSTR *);
        typedef HRESULT (WINAPI *alg_name_t)(const BYTE *, DWORD, LPCSTR *);
        typedef HRESULT (WINAPI *alg_str_t)(const BYTE *, DWORD, BOOL, DWORD *);
        get_fi_t pGetFI = (get_fi_t)GetProcAddress(ic, "MimeOleGetFileInfo");
        parse_mht_t pParseMht = (parse_mht_t)GetProcAddress(ic, "MimeOleParseMhtmlUrl");
        alg_name_t pAlgName = (alg_name_t)GetProcAddress(ic, "MimeOleAlgNameFromSMimeCap");
        alg_str_t pAlgStr = (alg_str_t)GetProcAddress(ic, "MimeOleAlgStrengthFromSMimeCap");

        if (pGetFI) {
            LPSTR pri_sent = (LPSTR)(uintptr_t)0x8888;
            CHECK(pGetFI((LPSTR)"C:\\doc.txt", &pri_sent, (LPSTR *)g_ro, NULL, NULL, NULL) == E_POINTER &&
                  pri_sent == (LPSTR)(uintptr_t)0x8888, "MimeOleGetFileInfo partial RO non-clobber");
            LPSTR pri = NULL, sub = NULL, fn = NULL, ext = NULL;
            CHECK(pGetFI((LPSTR)"C:\\doc.txt", &pri, &sub, NULL, &fn, &ext) == S_OK &&
                  pri && strcmp(pri, "text") == 0 && sub && strcmp(sub, "plain") == 0 &&
                  fn && strcmp(fn, "doc.txt") == 0 && ext && strcmp(ext, ".txt") == 0, "MimeOleGetFileInfo ok");
            CoTaskMemFree(pri); CoTaskMemFree(sub); CoTaskMemFree(fn); CoTaskMemFree(ext);
        }
        if (pParseMht) {
            LPSTR r_sent = (LPSTR)(uintptr_t)0x9999;
            CHECK(pParseMht((LPSTR)"mhtml:http://a/b!part1", &r_sent, (LPSTR *)g_ro) == E_POINTER &&
                  r_sent == (LPSTR)(uintptr_t)0x9999, "MimeOleParseMhtmlUrl partial RO non-clobber");
            LPSTR ru = NULL, bu = NULL;
            CHECK(pParseMht((LPSTR)"mhtml:http://a/b!part1", &ru, &bu) == S_OK &&
                  ru && strcmp(ru, "http://a/b") == 0 && bu && strcmp(bu, "part1") == 0, "MimeOleParseMhtmlUrl ok");
            CoTaskMemFree(ru); CoTaskMemFree(bu);
        }
        if (pAlgName && pAlgStr) {
            static const BYTE kAes[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A };
            LPCSTR an = NULL; DWORD bits = 0;
            CHECK(pAlgName(kAes, sizeof(kAes), (LPCSTR *)g_ro) == E_POINTER, "AlgName RO");
            CHECK(pAlgName(kAes, sizeof(kAes), &an) == S_OK && an && strstr(an, "2.16.840"), "AlgName ok");
            CHECK(pAlgStr(kAes, sizeof(kAes), TRUE, (DWORD *)g_ro) == E_POINTER, "AlgStrength RO");
            CHECK(pAlgStr(kAes, sizeof(kAes), TRUE, &bits) == S_OK && bits == 256, "AlgStrength ok");
        }
    }
}

int main(void)
{
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro != NULL && g_na != NULL, "guard pages");

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    test_lockbytes();
    test_git();
    test_ole32_suite();
    test_comcat();
    test_p4_tail_w4();

    CoUninitialize();
    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM29_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM29_1440 OK\n");
    return 0;
}
