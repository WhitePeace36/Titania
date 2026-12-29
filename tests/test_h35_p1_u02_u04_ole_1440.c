/*
 * Bug Hunt 35 P1 regression test (w1440-h35-p1-u02-u04-ole):
 *   - H35-UNIFY-02: ole32_propset (PropEnum/SetEnum unprobed Next/Clone + Skip(0) bug),
 *                   ole32_storage (StatEnum unprobed Next/Clone + overflow)
 *   - H35-UNIFY-03: richedit (tom_get_typeinfo & GetTypeInfoCount/TomTypeInfo unprobed writes)
 *   - H35-UNIFY-04 + H35-SC-08: fltlib (>1024 WCHAR names + unmapped probe + 32767 wire limit),
 *                   wer (read_guest_wstr fault vs length-exceeded),
 *                   lzexpand (LZOpenFile/GetExpandedName unmapped probe),
 *                   shlwapi_com (SHPropertyBag_ReadPOINTL/WritePOINTL sub_name probe)
 *   - H35-UNIFY-01: ntdll_ktm_syscalls (OA SQOS probe, misalignment, UNICODE_STRING probe),
 *                   advapi32_etw_elf_reg (ElfOpenEventLogA/W, BaseRegCreateKey, PerfRegEnumKey)
 *   - H35-ABI-05:   kernelbase_win10_sec (GetOsSafeBootMode 1-byte UCHAR at 0x7FFE02EC)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <richedit.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct _U_STR {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} U_STR;
typedef struct _A_STR {
    USHORT Length;
    USHORT MaximumLength;
    PSTR   Buffer;
} A_STR;
typedef struct _OA_RAW {
    ULONG  Length;
    HANDLE RootDirectory;
    U_STR *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} OA_RAW;

/* Minimal in-memory IPropertyBag for shlwapi_com tests */
typedef struct TestBag {
    IPropertyBag iface;
    LONG ref;
    LONG vals[2];
    int has[2];
} TestBag;

static int bag_idx(LPCOLESTR name)
{
    if (!name) return -1;
    size_t n = wcslen(name);
    if (n >= 2 && name[n - 2] == L'.' && name[n - 1] == L'x') return 0;
    if (n >= 2 && name[n - 2] == L'.' && name[n - 1] == L'y') return 1;
    return -1;
}

static HRESULT WINAPI tb_qi(IPropertyBag *me, REFIID iid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyBag)) {
        *ppv = me;
        IPropertyBag_AddRef(me);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tb_addref(IPropertyBag *me) { return (ULONG)InterlockedIncrement(&((TestBag *)me)->ref); }
static ULONG WINAPI tb_release(IPropertyBag *me) { return (ULONG)InterlockedDecrement(&((TestBag *)me)->ref); }
static HRESULT WINAPI tb_read(IPropertyBag *me, LPCOLESTR name, VARIANT *v, IErrorLog *el)
{
    (void)el;
    TestBag *b = (TestBag *)me;
    int idx = bag_idx(name);
    if (idx < 0 || !b->has[idx]) return E_INVALIDARG;
    VariantInit(v);
    V_VT(v) = VT_I4;
    V_I4(v) = b->vals[idx];
    return S_OK;
}
static HRESULT WINAPI tb_write(IPropertyBag *me, LPCOLESTR name, VARIANT *v)
{
    TestBag *b = (TestBag *)me;
    int idx = bag_idx(name);
    if (idx < 0 || !v) return E_INVALIDARG;
    b->vals[idx] = V_I4(v);
    b->has[idx] = 1;
    return S_OK;
}
static IPropertyBagVtbl g_tb_vtbl = { tb_qi, tb_addref, tb_release, tb_read, tb_write };

static void test_ole32_enums(void *ro_page)
{
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile");
    if (!stg) return;

    IStream *stm = NULL;
    hr = IStorage_CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStream S1");
    if (stm) IStream_Release(stm);

    /* H35-UNIFY-02: ole32_storage StatEnum::Next / Clone / Skip(0) */
    IEnumSTATSTG *senum = NULL;
    hr = IStorage_EnumElements(stg, 0, NULL, 0, &senum);
    CHECK(hr == S_OK && senum != NULL, "IStorage::EnumElements");
    if (senum) {
        ULONG fetched = 99;
        STATSTG st = { 0 };
        CHECK(IEnumSTATSTG_Next(senum, 1, (STATSTG *)ro_page, &fetched) == STG_E_INVALIDPOINTER, "StatEnum::Next ro out");
        CHECK(IEnumSTATSTG_Next(senum, 1, &st, (ULONG *)ro_page) == STG_E_INVALIDPOINTER, "StatEnum::Next ro fetched");
        CHECK(IEnumSTATSTG_Next(senum, 0x40000000u, &st, &fetched) == STG_E_INVALIDPOINTER, "StatEnum::Next overflow/unmapped");
        CHECK(IEnumSTATSTG_Clone(senum, (IEnumSTATSTG **)ro_page) == STG_E_INVALIDPOINTER, "StatEnum::Clone ro out");
        CHECK(IEnumSTATSTG_Skip(senum, 0) == S_OK, "StatEnum::Skip(0)");
        fetched = 0;
        hr = IEnumSTATSTG_Next(senum, 1, &st, &fetched);
        CHECK(hr == S_OK && fetched == 1 && st.pwcsName != NULL, "StatEnum::Next valid after Skip(0)");
        if (st.pwcsName) CoTaskMemFree(st.pwcsName);
        IEnumSTATSTG_Release(senum);
    }

    /* H35-UNIFY-02: ole32_propset PropEnum & SetEnum Next / Clone / Skip(0) */
    IPropertySetStorage *pss = NULL;
    hr = StgCreatePropSetStg(stg, 0, &pss);
    CHECK(hr == S_OK && pss != NULL, "StgCreatePropSetStg");
    if (pss) {
        static const GUID fmtid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &fmtid, NULL, PROPSETFLAG_DEFAULT,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(hr == S_OK && ps != NULL, "IPropertySetStorage::Create");
        if (ps) {
            PROPSPEC specs[2];
            PROPVARIANT vals[2];
            specs[0].ulKind = PRSPEC_PROPID; specs[0].propid = 2;
            specs[1].ulKind = PRSPEC_LPWSTR; specs[1].lpwstr = (LPOLESTR)L"NamedProp";
            PropVariantInit(&vals[0]); vals[0].vt = VT_UI4; vals[0].ulVal = 42;
            PropVariantInit(&vals[1]); vals[1].vt = VT_UI4; vals[1].ulVal = 99;
            hr = IPropertyStorage_WriteMultiple(ps, 2, specs, vals, 2);
            CHECK(hr == S_OK, "IPropertyStorage::WriteMultiple");

            IEnumSTATPROPSTG *penum = NULL;
            hr = IPropertyStorage_Enum(ps, &penum);
            CHECK(hr == S_OK && penum != NULL, "IPropertyStorage::Enum");
            if (penum) {
                ULONG fetched = 0;
                STATPROPSTG sp = { 0 };
                CHECK(IEnumSTATPROPSTG_Next(penum, 1, (STATPROPSTG *)ro_page, &fetched) == E_POINTER, "PropEnum::Next ro out");
                CHECK(IEnumSTATPROPSTG_Next(penum, 1, &sp, (ULONG *)ro_page) == E_POINTER, "PropEnum::Next ro fetched");
                CHECK(IEnumSTATPROPSTG_Next(penum, 2, &sp, NULL) == E_INVALIDARG, "PropEnum::Next n>1 null fetched");
                CHECK(IEnumSTATPROPSTG_Clone(penum, (IEnumSTATPROPSTG **)ro_page) == E_POINTER, "PropEnum::Clone ro out");

                /* Key regression: Skip(0) MUST return S_OK and NOT jump cursor to EOF! */
                CHECK(IEnumSTATPROPSTG_Skip(penum, 0) == S_OK, "PropEnum::Skip(0) returns S_OK");
                hr = IEnumSTATPROPSTG_Next(penum, 1, &sp, &fetched);
                CHECK(hr == S_OK && fetched == 1, "PropEnum::Next after Skip(0) returns 1st item");
                if (sp.lpwstrName) CoTaskMemFree(sp.lpwstrName);
                CHECK(IEnumSTATPROPSTG_Skip(penum, 0) == S_OK, "PropEnum::Skip(0) mid-stream returns S_OK");
                CHECK(IEnumSTATPROPSTG_Skip(penum, 10) == S_FALSE, "PropEnum::Skip(10) past EOF returns S_FALSE");
                CHECK(IEnumSTATPROPSTG_Skip(penum, 0) == S_OK, "PropEnum::Skip(0) at EOF returns S_OK");
                IEnumSTATPROPSTG_Release(penum);
            }
            IPropertyStorage_Release(ps);
        }

        IEnumSTATPROPSETSTG *psenum = NULL;
        hr = IPropertySetStorage_Enum(pss, &psenum);
        CHECK(hr == S_OK && psenum != NULL, "IPropertySetStorage::Enum");
        if (psenum) {
            ULONG fetched = 0;
            STATPROPSETSTG sps = { 0 };
            CHECK(IEnumSTATPROPSETSTG_Next(psenum, 1, (STATPROPSETSTG *)ro_page, &fetched) == E_POINTER, "SetEnum::Next ro out");
            CHECK(IEnumSTATPROPSETSTG_Clone(psenum, (IEnumSTATPROPSETSTG **)ro_page) == E_POINTER, "SetEnum::Clone ro out");
            CHECK(IEnumSTATPROPSETSTG_Skip(psenum, 0) == S_OK, "SetEnum::Skip(0) returns S_OK");
            hr = IEnumSTATPROPSETSTG_Next(psenum, 1, &sps, &fetched);
            CHECK(hr == S_OK && fetched == 1, "SetEnum::Next after Skip(0) returns set");
            IEnumSTATPROPSETSTG_Release(psenum);
        }
        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(stg);
}

static void test_richedit_typeinfo(void *ro_page)
{
    HMODULE hre = LoadLibraryW(L"msftedit.dll");
    CHECK(hre != NULL, "LoadLibraryW(msftedit.dll)");
    if (!hre) return;
    HWND hwnd = CreateWindowExW(0, L"RICHEDIT50W", L"Hello", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW RICHEDIT50W");
    if (hwnd) {
        IUnknown *ole = NULL;
        SendMessageW(hwnd, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
        CHECK(ole != NULL, "EM_GETOLEINTERFACE");
        if (ole) {
            static const GUID IID_ITextDocument_ = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };
            IDispatch *disp = NULL;
            HRESULT hr = IUnknown_QueryInterface(ole, &IID_ITextDocument_, (void **)&disp);
            CHECK(hr == S_OK && disp != NULL, "QI ITextDocument");
            if (disp) {
                CHECK(IDispatch_GetTypeInfoCount(disp, (UINT *)ro_page) == E_INVALIDARG, "TOM GetTypeInfoCount ro ptr");
                CHECK(IDispatch_GetTypeInfo(disp, 0, 0, (ITypeInfo **)ro_page) == E_POINTER, "TOM GetTypeInfo ro ptr");
                UINT cnt = 0;
                CHECK(IDispatch_GetTypeInfoCount(disp, &cnt) == S_OK && cnt == 1, "TOM GetTypeInfoCount valid");
                ITypeInfo *ti = NULL;
                CHECK(IDispatch_GetTypeInfo(disp, 0, 0, &ti) == S_OK && ti != NULL, "TOM GetTypeInfo valid");
                if (ti) {
                    CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)ro_page) == E_INVALIDARG, "TomTypeInfo::GetTypeAttr ro ptr");
                    CHECK(ITypeInfo_GetTypeComp(ti, (ITypeComp **)ro_page) == E_INVALIDARG, "TomTypeInfo::GetTypeComp ro ptr");
                    CHECK(ITypeInfo_GetDocumentation(ti, -1, (BSTR *)ro_page, NULL, NULL, NULL) == E_POINTER, "TomTypeInfo::GetDocumentation ro ptr");
                    TYPEATTR *ta = NULL;
                    CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta != NULL, "TomTypeInfo::GetTypeAttr valid");
                    if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
                    ITypeInfo_Release(ti);
                }
                IDispatch_Release(disp);
            }
            IUnknown_Release(ole);
        }
        DestroyWindow(hwnd);
    }
}

static void test_fltlib(void)
{
    HMODULE hf = LoadLibraryW(L"fltlib.dll");
    CHECK(hf != NULL, "LoadLibraryW(fltlib.dll)");
    if (!hf) return;
    typedef HRESULT (WINAPI *fn_FilterLoad)(LPCWSTR);
    typedef HRESULT (WINAPI *fn_FilterCreate)(LPCWSTR, HANDLE *);
    fn_FilterLoad pLoad = (fn_FilterLoad)GetProcAddress(hf, "FilterLoad");
    fn_FilterCreate pCreate = (fn_FilterCreate)GetProcAddress(hf, "FilterCreate");
    CHECK(pLoad && pCreate, "fltlib exports");
    if (!pLoad || !pCreate) return;

    CHECK(pLoad((LPCWSTR)(ULONG_PTR)0x1000) == (HRESULT)0x800703E6u, "FilterLoad bad ptr -> HR_NOACCESS");

    /* H35-SC-08: >1024 WCHAR filter name must NOT be rejected with E_INVALIDARG (0x80070057) */
    WCHAR *long2k = (WCHAR *)calloc(2050, sizeof(WCHAR));
    for (int i = 0; i < 2048; i++) long2k[i] = L'A';
    HANDLE h = NULL;
    HRESULT hr = pCreate(long2k, &h);
    CHECK(hr != (HRESULT)0x80070057u && hr == (HRESULT)0x801F0013u, "FilterCreate 2048-char name accepted by prober (NOT_FOUND, not INVALID_PARAM)");
    free(long2k);

    /* Wire limit > 32767 WCHARs -> E_INVALIDARG */
    WCHAR *long33k = (WCHAR *)calloc(32800, sizeof(WCHAR));
    for (int i = 0; i < 32790; i++) long33k[i] = L'B';
    hr = pCreate(long33k, &h);
    CHECK(hr == (HRESULT)0x80070057u, "FilterCreate >32767 WCHARs -> E_INVALIDARG");
    free(long33k);
}

static void test_wer(void)
{
    HMODULE hw = LoadLibraryW(L"wer.dll");
    CHECK(hw != NULL, "LoadLibraryW(wer.dll)");
    if (!hw) return;
    typedef HRESULT (WINAPI *fn_Create)(PCWSTR, int, PVOID, HANDLE *);
    typedef HRESULT (WINAPI *fn_SetParam)(HANDLE, DWORD, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *fn_Close)(HANDLE);
    fn_Create pCreate = (fn_Create)GetProcAddress(hw, "WerReportCreate");
    fn_SetParam pSet = (fn_SetParam)GetProcAddress(hw, "WerReportSetParameter");
    fn_Close pClose = (fn_Close)GetProcAddress(hw, "WerReportCloseHandle");
    CHECK(pCreate && pSet && pClose, "wer exports");
    if (!pCreate || !pSet || !pClose) return;

    HANDLE hRep = NULL;
    CHECK(pCreate(L"H35TestEvent", 0, NULL, &hRep) == S_OK && hRep != NULL, "WerReportCreate");
    if (hRep) {
        CHECK(pSet(hRep, 0, L"P0", (PCWSTR)(ULONG_PTR)0x1000) == E_INVALIDARG, "WerReportSetParameter bad ptr");
        WCHAR over[200];
        for (int i = 0; i < 199; i++) over[i] = L'X';
        over[199] = 0;
        CHECK(pSet(hRep, 0, over, L"V") == (HRESULT)0x80070503u, "WerReportSetParameter length exceeded");
        CHECK(pSet(hRep, 0, L"P0", L"GoodValue") == S_OK, "WerReportSetParameter valid");
        pClose(hRep);
    }
}

static void test_lzexpand(void *ro_page)
{
    HMODULE hlz = LoadLibraryW(L"lz32.dll");
    CHECK(hlz != NULL, "LoadLibraryW(lz32.dll)");
    if (!hlz) return;
    typedef INT (WINAPI *fn_LZOpenA)(LPSTR, LPOFSTRUCT, WORD);
    typedef INT (WINAPI *fn_LZOpenW)(LPWSTR, LPOFSTRUCT, WORD);
    typedef INT (WINAPI *fn_GetExpA)(LPSTR, LPSTR);
    typedef INT (WINAPI *fn_GetExpW)(LPWSTR, LPWSTR);
    fn_LZOpenA pOpenA = (fn_LZOpenA)GetProcAddress(hlz, "LZOpenFileA");
    fn_LZOpenW pOpenW = (fn_LZOpenW)GetProcAddress(hlz, "LZOpenFileW");
    fn_GetExpA pExpA = (fn_GetExpA)GetProcAddress(hlz, "GetExpandedNameA");
    fn_GetExpW pExpW = (fn_GetExpW)GetProcAddress(hlz, "GetExpandedNameW");
    CHECK(pOpenA && pOpenW && pExpA && pExpW, "lz32 exports");
    if (!pOpenA || !pOpenW || !pExpA || !pExpW) return;

    OFSTRUCT ofs = { 0 };
    ofs.cBytes = sizeof(ofs);
    SetLastError(0);
    CHECK(pOpenA((LPSTR)(ULONG_PTR)0x1000, &ofs, OF_READ) == -1 && GetLastError() == ERROR_NOACCESS, "LZOpenFileA bad ptr");
    SetLastError(0);
    CHECK(pOpenW((LPWSTR)(ULONG_PTR)0x1000, &ofs, OF_READ) == -1 && GetLastError() == ERROR_NOACCESS, "LZOpenFileW bad ptr");
    char obA[64]; WCHAR obW[64];
    SetLastError(0);
    CHECK(pExpA((LPSTR)(ULONG_PTR)0x1000, obA) == -7 && GetLastError() == ERROR_NOACCESS, "GetExpandedNameA bad ptr");
    SetLastError(0);
    CHECK(pExpW((LPWSTR)(ULONG_PTR)0x1000, obW) == -7 && GetLastError() == ERROR_NOACCESS, "GetExpandedNameW bad ptr");
    CHECK(pExpW((LPWSTR)L"nonexistent.tx_", (LPWSTR)ro_page) == -7, "GetExpandedNameW ro out");
}

static void test_shlwapi_com(void)
{
    HMODULE hsh = LoadLibraryW(L"shlwapi.dll");
    CHECK(hsh != NULL, "LoadLibraryW(shlwapi.dll)");
    if (!hsh) return;
    typedef HRESULT (WINAPI *fn_ReadPt)(IUnknown *, LPCWSTR, POINTL *);
    typedef HRESULT (WINAPI *fn_WritePt)(IUnknown *, LPCWSTR, const POINTL *);
    fn_ReadPt pReadPt = (fn_ReadPt)GetProcAddress(hsh, (LPCSTR)(ULONG_PTR)521);
    fn_WritePt pWritePt = (fn_WritePt)GetProcAddress(hsh, (LPCSTR)(ULONG_PTR)522);
    CHECK(pReadPt && pWritePt, "shlwapi SHPropertyBag_*POINTL ordinals");
    if (!pReadPt || !pWritePt) return;

    TestBag bag = { { &g_tb_vtbl }, 1, { 0, 0 }, { 0, 0 } };
    POINTL pt = { 12, 34 }, out = { 0, 0 };
    CHECK(pWritePt((IUnknown *)&bag.iface, L"Pos", &pt) == S_OK, "SHPropertyBag_WritePOINTL valid");
    CHECK(pReadPt((IUnknown *)&bag.iface, L"Pos", &out) == S_OK && out.x == 12 && out.y == 34, "SHPropertyBag_ReadPOINTL valid");
    CHECK(pReadPt((IUnknown *)&bag.iface, (LPCWSTR)(ULONG_PTR)0x1000, &out) == E_FAIL, "SHPropertyBag_ReadPOINTL bad name ptr");
}

static void test_ktm_oa(void)
{
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    typedef NTSTATUS (WINAPI *fn_CreateTM)(HANDLE *, ACCESS_MASK, const OA_RAW *, const U_STR *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_CreateTx)(HANDLE *, ACCESS_MASK, const OA_RAW *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const U_STR *);
    fn_CreateTM pCreateTM = (fn_CreateTM)GetProcAddress(hnt, "NtCreateTransactionManager");
    fn_CreateTx pCreateTx = (fn_CreateTx)GetProcAddress(hnt, "NtCreateTransaction");
    CHECK(pCreateTM && pCreateTx, "ntdll KTM exports");
    if (!pCreateTM || !pCreateTx) return;

    /* Bad SecurityQualityOfService -> STATUS_ACCESS_VIOLATION (proves tt_probe_oa_copy SQOS probe) */
    OA_RAW oa = { sizeof(OA_RAW), NULL, NULL, 0, NULL, (PVOID)(ULONG_PTR)0x1000 };
    HANDLE htm = NULL;
    NTSTATUS st = pCreateTM(&htm, 0x000F003Fu, &oa, NULL, 1 /* VOLATILE */, 0);
    CHECK(st == (NTSTATUS)0xC0000005u, "NtCreateTransactionManager bad SQOS -> STATUS_ACCESS_VIOLATION");

#ifdef _WIN64
    /* Odd-aligned OA on x64 -> STATUS_DATATYPE_MISALIGNMENT */
    unsigned char raw[sizeof(OA_RAW) + 8];
    memset(raw, 0, sizeof(raw));
    st = pCreateTM(&htm, 0x000F003Fu, (const OA_RAW *)(raw + 1), NULL, 1, 0);
    CHECK(st == (NTSTATUS)0x80000002u, "NtCreateTransactionManager misaligned OA -> STATUS_DATATYPE_MISALIGNMENT");
#endif

    /* Valid volatile TM + bad Description UNICODE_STRING buffer -> STATUS_ACCESS_VIOLATION */
    OA_RAW good_oa = { sizeof(OA_RAW), NULL, NULL, 0, NULL, NULL };
    st = pCreateTM(&htm, 0x000F003Fu, &good_oa, NULL, 1, 0);
    CHECK(st == 0 && htm != NULL, "NtCreateTransactionManager volatile valid");
    if (htm) {
        U_STR bad_desc = { 8, 8, (PWSTR)(ULONG_PTR)0x1000 };
        HANDLE htx = NULL;
        st = pCreateTx(&htx, 0x0012003Fu, &good_oa, NULL, htm, 0, 0, 0, NULL, &bad_desc);
        CHECK(st == (NTSTATUS)0xC0000005u, "NtCreateTransaction bad desc buffer -> STATUS_ACCESS_VIOLATION");

        WCHAR dtxt[] = L"H35Tx";
        U_STR ok_desc = { 10, 12, dtxt };
        st = pCreateTx(&htx, 0x0012003Fu, &good_oa, NULL, NULL, 0, 0, 0, NULL, &ok_desc);
        CHECK(st == 0 && htx != NULL, "NtCreateTransaction valid desc");
        if (htx) CloseHandle(htx);
        CloseHandle(htm);
    }
}

static void test_advapi_elf(void *ro_page)
{
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    CHECK(hadv != NULL, "LoadLibraryW(advapi32.dll)");
    if (!hadv) return;
    typedef NTSTATUS (WINAPI *fn_ElfOpenA)(const A_STR *, const A_STR *, HANDLE *);
    typedef NTSTATUS (WINAPI *fn_ElfOpenW)(const U_STR *, const U_STR *, HANDLE *);
    typedef LONG (WINAPI *fn_PerfEnumKey)(HANDLE, DWORD, U_STR *, PVOID, U_STR *, PFILETIME);
    fn_ElfOpenA pOpenA = (fn_ElfOpenA)GetProcAddress(hadv, "ElfOpenEventLogA");
    fn_ElfOpenW pOpenW = (fn_ElfOpenW)GetProcAddress(hadv, "ElfOpenEventLogW");
    fn_PerfEnumKey pPerfEnum = (fn_PerfEnumKey)GetProcAddress(hadv, "PerfRegEnumKey");
    CHECK(pOpenA && pOpenW && pPerfEnum, "advapi32 Elf/Perf exports");
    if (!pOpenA || !pOpenW || !pPerfEnum) return;

    HANDLE h = NULL;
    A_STR badA = { 8, 8, (PSTR)(ULONG_PTR)0x1000 };
    U_STR badW = { 8, 8, (PWSTR)(ULONG_PTR)0x1000 };
    CHECK(pOpenA(NULL, &badA, &h) == (NTSTATUS)0xC000000Du, "ElfOpenEventLogA bad ANSI_STRING buffer");
    CHECK(pOpenW(NULL, &badW, &h) == (NTSTATUS)0xC000000Du, "ElfOpenEventLogW bad UNICODE_STRING buffer");

    /* write_unicode_string with read-only buffer -> ERROR_INVALID_PARAMETER (87) */
    U_STR roW = { 0, 256, (PWSTR)ro_page };
    CHECK(pPerfEnum((HANDLE)HKEY_LOCAL_MACHINE, 0, &roW, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
          "PerfRegEnumKey write_unicode_string ro buffer");
}

static void test_safe_boot_mode(void *ro_page)
{
    HMODULE hkb = LoadLibraryW(L"kernelbase.dll");
    CHECK(hkb != NULL, "LoadLibraryW(kernelbase.dll)");
    if (!hkb) return;
    typedef BOOL (WINAPI *fn_GetSafeBoot)(DWORD *);
    fn_GetSafeBoot pGetSafeBoot = (fn_GetSafeBoot)GetProcAddress(hkb, "GetOsSafeBootMode");
    CHECK(pGetSafeBoot != NULL, "GetOsSafeBootMode export");
    if (!pGetSafeBoot) return;

    SetLastError(0);
    CHECK(!pGetSafeBoot(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetOsSafeBootMode(NULL)");
    SetLastError(0);
    CHECK(!pGetSafeBoot((DWORD *)ro_page) && GetLastError() == ERROR_NOACCESS, "GetOsSafeBootMode(ro_page)");

    DWORD flags = 0xDEADBEEFu;
    CHECK(pGetSafeBoot(&flags) == TRUE, "GetOsSafeBootMode(&flags) succeeds");
    unsigned char kusd_sb = *(const volatile unsigned char *)(ULONG_PTR)0x7FFE02ECu;
    CHECK(flags == (DWORD)kusd_sb, "GetOsSafeBootMode matches 1-byte UCHAR KUSER_SHARED_DATA.SafeBootMode");
    CHECK((flags & ~0xFFu) == 0, "GetOsSafeBootMode upper 24 bits zero (no VirtualizationFlags/Reserved12 leak)");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro_page) return 1;

    test_ole32_enums(ro_page);
    test_richedit_typeinfo(ro_page);
    test_fltlib();
    test_wer();
    test_lzexpand(ro_page);
    test_shlwapi_com();
    test_ktm_oa();
    test_advapi_elf(ro_page);
    test_safe_boot_mode(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H35_P1_U02_U04_OLE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H35_P1_U02_U04_OLE_1440 OK\n");
    return 0;
}
