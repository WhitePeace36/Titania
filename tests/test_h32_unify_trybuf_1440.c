/*
 * Dual-arch regression test for Bug Hunt 32 wave w1440-h32-unify-trybuf:
 *  1. mapi32.cpp (H32-AV-05): COMDAT tt_peek_table elimination across IPropDataImpl,
 *     MapiMemoryStream, MapiProgressWrapper, MapiTableViewImpl, MapiTnefImpl — verifies
 *     normal operation AND fault recovery on PAGE_READONLY / PAGE_NOACCESS buffers.
 *  2. fusion.cpp (H32-UNIFY-06 + H32-UNIFY-08): tt::TryBuf replacement for ByteBuf
 *     (IApplicationContext Set/Get, IAssemblyName PublicKey/Custom/Clone/IsEqual/reset)
 *     and tt_reg_list_keys enumeration of HKLM\...\Fusion\References (including >128-char subkeys).
 *  3. user32_rim_inject_ext.cpp (H32-UNIFY-06): tt::TryBuf replacement for ByteBuf
 *     (InitializeInputDeviceInjection, InjectGenericHidInput, SetFeatureReportResponse,
 *     RIMDeviceIoControl round-trip & fault/OOM rejection).
 *  4. user32_window.cpp (H32-PERF-10 #3): cold TT_COLD_FN debug helpers in create_window /
 *     show_window (missing class ERROR_CANNOT_FIND_WND_CLASS + CreateWindowExW/A + ShowWindow).
 *  5. gdi_text.cpp (H32-UNIFY-08): tt_reg_list_values in enum_hklm_values for FontSubstitutes
 *     and FontLink\SystemLink (including >8 KiB REG_MULTI_SZ value).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ============================================================================
 * 1. mapi32.cpp (H32-AV-05 COMDAT probe fault recovery)
 * ============================================================================ */
typedef LONG SCODE_;
typedef SCODE_ (WINAPI *PFN_ALLOCATEBUFFER)(ULONG, LPVOID *);
typedef SCODE_ (WINAPI *PFN_ALLOCATEMORE)(ULONG, LPVOID, LPVOID *);
typedef ULONG  (WINAPI *PFN_FREEBUFFER)(LPVOID);

typedef struct { ULONG cb; BYTE *lpb; } T_SBinary;
typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        ULONG ul;
        uint64_t u64;
        T_SBinary bin;
        char *lpszA;
        WCHAR *lpszW;
        SCODE_ err;
    } Value;
} T_SPropValue;

typedef struct {
    ULONG cValues;
    ULONG aulPropTag[4];
} T_SPropTagArray;

typedef struct {
    ULONG ulIndex;
    ULONG ulPropTag;
    SCODE_ scode;
} T_SPropProblem;

typedef struct {
    ULONG cProblem;
    T_SPropProblem aProblem[1];
} T_SPropProblemArray;

typedef struct T_IPropData T_IPropData;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IPropData *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IPropData *);
    ULONG   (WINAPI *Release)(T_IPropData *);
    HRESULT (WINAPI *GetLastError)(T_IPropData *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *SaveChanges)(T_IPropData *, ULONG);
    HRESULT (WINAPI *GetProps)(T_IPropData *, T_SPropTagArray *, ULONG, ULONG *, T_SPropValue **);
    HRESULT (WINAPI *GetPropList)(T_IPropData *, ULONG, T_SPropTagArray **);
    HRESULT (WINAPI *OpenProperty)(T_IPropData *, ULONG, const GUID *, ULONG, ULONG, void **);
    HRESULT (WINAPI *SetProps)(T_IPropData *, ULONG, T_SPropValue *, T_SPropProblemArray **);
    HRESULT (WINAPI *DeleteProps)(T_IPropData *, T_SPropTagArray *, T_SPropProblemArray **);
    HRESULT (WINAPI *CopyTo)(T_IPropData *, ULONG, const GUID *, T_SPropTagArray *, ULONG_PTR, void *, const GUID *, LPVOID, ULONG, T_SPropProblemArray **);
    HRESULT (WINAPI *CopyProps)(T_IPropData *, T_SPropTagArray *, ULONG_PTR, void *, const GUID *, LPVOID, ULONG, T_SPropProblemArray **);
    HRESULT (WINAPI *GetNamesFromIDs)(T_IPropData *, T_SPropTagArray **, const GUID *, ULONG, ULONG *, void ***);
    HRESULT (WINAPI *GetIDsFromNames)(T_IPropData *, ULONG, void **, ULONG, T_SPropTagArray **);
    HRESULT (WINAPI *HrSetObjAccess)(T_IPropData *, ULONG);
    HRESULT (WINAPI *HrSetPropAccess)(T_IPropData *, T_SPropTagArray *, ULONG *);
    HRESULT (WINAPI *HrGetPropAccess)(T_IPropData *, T_SPropTagArray **, ULONG **);
    HRESULT (WINAPI *HrAddObjProps)(T_IPropData *, T_SPropTagArray *, T_SPropProblemArray **);
} T_IPropDataVtbl;
struct T_IPropData { T_IPropDataVtbl *lpVtbl; };

typedef struct T_IMAPIProgress T_IMAPIProgress;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMAPIProgress *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IMAPIProgress *);
    ULONG   (WINAPI *Release)(T_IMAPIProgress *);
    HRESULT (WINAPI *Progress)(T_IMAPIProgress *, ULONG, ULONG, ULONG);
    HRESULT (WINAPI *GetFlags)(T_IMAPIProgress *, ULONG *);
    HRESULT (WINAPI *GetMax)(T_IMAPIProgress *, ULONG *);
    HRESULT (WINAPI *GetMin)(T_IMAPIProgress *, ULONG *);
    HRESULT (WINAPI *SetLimits)(T_IMAPIProgress *, ULONG *, ULONG *, ULONG *);
} T_IMAPIProgressVtbl;
struct T_IMAPIProgress { T_IMAPIProgressVtbl *lpVtbl; };

static HRESULT WINAPI stub_prog_qi(T_IMAPIProgress *self, const GUID *riid, void **ppv) { (void)self; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI stub_prog_addref(T_IMAPIProgress *self) { (void)self; return 2; }
static ULONG WINAPI stub_prog_release(T_IMAPIProgress *self) { (void)self; return 1; }
static HRESULT WINAPI stub_prog_progress(T_IMAPIProgress *self, ULONG v, ULONG c, ULONG t) { (void)self; (void)v; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI stub_prog_get(T_IMAPIProgress *self, ULONG *p) { (void)self; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI stub_prog_set(T_IMAPIProgress *self, ULONG *a, ULONG *b, ULONG *c) { (void)self; (void)a; (void)b; (void)c; return S_OK; }
static T_IMAPIProgressVtbl g_stub_prog_vtbl = {
    stub_prog_qi, stub_prog_addref, stub_prog_release, stub_prog_progress,
    stub_prog_get, stub_prog_get, stub_prog_get, stub_prog_set
};
static T_IMAPIProgress g_stub_prog = { &g_stub_prog_vtbl };

typedef struct T_ITableData T_ITableData;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ITableData *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_ITableData *);
    ULONG   (WINAPI *Release)(T_ITableData *);
    HRESULT (WINAPI *HrGetView)(T_ITableData *, void *, void *, ULONG, void **);
} T_ITableDataVtbl;
struct T_ITableData { T_ITableDataVtbl *lpVtbl; };

typedef struct T_IMAPITable T_IMAPITable;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMAPITable *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IMAPITable *);
    ULONG   (WINAPI *Release)(T_IMAPITable *);
    HRESULT (WINAPI *GetLastError)(T_IMAPITable *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *Advise)(T_IMAPITable *, ULONG, void *, ULONG_PTR *);
    HRESULT (WINAPI *Unadvise)(T_IMAPITable *, ULONG_PTR);
    HRESULT (WINAPI *GetStatus)(T_IMAPITable *, ULONG *, ULONG *);
    HRESULT (WINAPI *SetColumns)(T_IMAPITable *, T_SPropTagArray *, ULONG);
} T_IMAPITableVtbl;
struct T_IMAPITable { T_IMAPITableVtbl *lpVtbl; };

typedef struct T_ITnef T_ITnef;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ITnef *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_ITnef *);
    ULONG   (WINAPI *Release)(T_ITnef *);
    HRESULT (WINAPI *AddProps)(T_ITnef *, ULONG, ULONG, LPVOID, T_SPropTagArray *);
    HRESULT (WINAPI *ExtractProps)(T_ITnef *, ULONG, T_SPropTagArray *, T_SPropProblemArray **);
    HRESULT (WINAPI *Finish)(T_ITnef *, ULONG, WORD *, T_SPropProblemArray **);
} T_ITnefVtbl;
struct T_ITnef { T_ITnefVtbl *lpVtbl; };

typedef SCODE_  (WINAPI *pCreateIProp)(const GUID *, PFN_ALLOCATEBUFFER, PFN_ALLOCATEMORE, PFN_FREEBUFFER, LPVOID, void **);
typedef HRESULT (WINAPI *pOpenStreamOnFile)(PFN_ALLOCATEBUFFER, PFN_FREEBUFFER, ULONG, LPCSTR, LPCSTR, void **);
typedef HRESULT (WINAPI *pWrapProgress)(ULONG, void *, ULONG, ULONG, void **);
typedef SCODE_  (WINAPI *pCreateTable)(const GUID *, PFN_ALLOCATEBUFFER, PFN_ALLOCATEMORE, PFN_FREEBUFFER, LPVOID, ULONG, ULONG, T_SPropTagArray *, void **);
typedef HRESULT (WINAPI *pOpenTnefStream)(LPVOID, void *, LPSTR, ULONG, void *, WORD, void **);

static void test_mapi32_comdat_probes(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibrary(mapi32.dll) failed err=%lu", GetLastError());
    if (!hm) return;

    pCreateIProp fnCreateIProp = (pCreateIProp)GetProcAddress(hm, "CreateIProp@24");
    pOpenStreamOnFile fnOpenStream = (pOpenStreamOnFile)GetProcAddress(hm, "OpenStreamOnFile");
    pWrapProgress fnWrapProgress = (pWrapProgress)GetProcAddress(hm, "WrapProgress@20");
    pCreateTable fnCreateTable = (pCreateTable)GetProcAddress(hm, "CreateTable@36");
    pOpenTnefStream fnOpenTnef = (pOpenTnefStream)GetProcAddress(hm, "OpenTnefStream");
    PFN_ALLOCATEBUFFER fnAlloc = (PFN_ALLOCATEBUFFER)GetProcAddress(hm, "MAPIAllocateBuffer");
    PFN_ALLOCATEMORE fnMore = (PFN_ALLOCATEMORE)GetProcAddress(hm, "MAPIAllocateMore");
    PFN_FREEBUFFER fnFree = (PFN_FREEBUFFER)GetProcAddress(hm, "MAPIFreeBuffer");
    CHECK(fnCreateIProp && fnOpenStream && fnWrapProgress && fnCreateTable && fnOpenTnef && fnAlloc && fnMore && fnFree,
          "missing mapi32 exports");
    if (!fnCreateIProp || !fnOpenStream || !fnWrapProgress || !fnCreateTable || !fnOpenTnef || !fnAlloc || !fnMore || !fnFree) {
        FreeLibrary(hm);
        return;
    }

    /* Two-page arena: page 0 = RW (later RO), page 1 = PAGE_NOACCESS */
    BYTE *arena = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(arena != NULL, "VirtualAlloc arena failed");
    if (!arena) { FreeLibrary(hm); return; }
    DWORD oldp = 0;
    CHECK(VirtualProtect(arena + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS failed");
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect READONLY failed");

    /* 1a. IPropDataImpl: normal round-trip + RO/NOACCESS fault recovery */
    T_IPropData *ip = NULL;
    HRESULT hr = fnCreateIProp(NULL, fnAlloc, fnMore, fnFree, NULL, (void **)&ip);
    CHECK(hr == S_OK && ip != NULL, "CreateIProp hr=0x%lx", (unsigned long)hr);
    if (ip) {
        T_SPropValue pv = {0};
        pv.ulPropTag = 0x30010003u; /* PT_LONG */
        pv.Value.l = 4242;
        hr = ip->lpVtbl->SetProps(ip, 1, &pv, NULL);
        CHECK(hr == S_OK, "SetProps hr=0x%lx", (unsigned long)hr);

        T_SPropTagArray tags = { 2, { 0x30010003u, 0x30020003u, 0, 0 } };
        ULONG cnt = 0;
        T_SPropValue *out = NULL;
        hr = ip->lpVtbl->GetProps(ip, &tags, 0, &cnt, &out);
        CHECK(hr == (HRESULT)0x00040380u && cnt == 2 && out != NULL, "GetProps hr=0x%lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
        if (out) {
            CHECK(out[0].ulPropTag == 0x30010003u && out[0].Value.l == 4242, "GetProps val0=%ld", (long)out[0].Value.l);
            CHECK((out[1].ulPropTag & 0xFFFFu) == 0x000Au /* PT_ERROR */, "GetProps val1 tag=0x%lx", (unsigned long)out[1].ulPropTag);
            fnFree(out);
        }

        /* Straddling SPropTagArray into PAGE_NOACCESS */
        T_SPropTagArray *bad_tags = (T_SPropTagArray *)(arena + 4096 - sizeof(ULONG));
        bad_tags->cValues = 4;
        cnt = 0; out = NULL;
        hr = ip->lpVtbl->GetProps(ip, bad_tags, 0, &cnt, &out);
        CHECK(hr == (HRESULT)0x80070057u, "GetProps bad_tags hr=0x%lx", (unsigned long)hr);

        /* Read-only output pointers */
        hr = ip->lpVtbl->GetProps(ip, &tags, 0, (ULONG *)ro_page, &out);
        CHECK(hr == (HRESULT)0x80070057u, "GetProps RO lpcValues hr=0x%lx", (unsigned long)hr);

        T_SPropTagArray *plist = NULL;
        hr = ip->lpVtbl->GetPropList(ip, 0, &plist);
        CHECK(hr == S_OK && plist && plist->cValues == 1, "GetPropList hr=0x%lx", (unsigned long)hr);
        if (plist) fnFree(plist);
        hr = ip->lpVtbl->GetPropList(ip, 0, (T_SPropTagArray **)ro_page);
        CHECK(hr == (HRESULT)0x80070057u, "GetPropList RO hr=0x%lx", (unsigned long)hr);

        /* HrSetPropAccess / HrGetPropAccess */
        T_SPropTagArray one = { 1, { 0x30010003u, 0, 0, 0 } };
        ULONG acc_ro = 1; /* IPROP_READONLY */
        hr = ip->lpVtbl->HrSetPropAccess(ip, &one, &acc_ro);
        CHECK(hr == S_OK, "HrSetPropAccess hr=0x%lx", (unsigned long)hr);
        hr = ip->lpVtbl->HrSetPropAccess(ip, &one, (ULONG *)(arena + 4096));
        CHECK(hr == (HRESULT)0x80070057u, "HrSetPropAccess NOACCESS hr=0x%lx", (unsigned long)hr);

        T_SPropTagArray *atags = NULL;
        ULONG *aacc = NULL;
        hr = ip->lpVtbl->HrGetPropAccess(ip, &atags, &aacc);
        CHECK(hr == S_OK && atags && aacc && atags->cValues == 1 && aacc[0] == 1, "HrGetPropAccess hr=0x%lx", (unsigned long)hr);
        if (atags) fnFree(atags);
        if (aacc) fnFree(aacc);
        hr = ip->lpVtbl->HrGetPropAccess(ip, &atags, (ULONG **)ro_page);
        CHECK(hr == (HRESULT)0x80070057u, "HrGetPropAccess RO hr=0x%lx", (unsigned long)hr);

        /* DeleteProps with RO property produces problem array; RO lppProblems rejects */
        T_SPropProblemArray *probs = NULL;
        hr = ip->lpVtbl->DeleteProps(ip, &one, &probs);
        CHECK(hr == S_OK && probs && probs->cProblem == 1, "DeleteProps RO prop hr=0x%lx", (unsigned long)hr);
        if (probs) fnFree(probs);
        hr = ip->lpVtbl->DeleteProps(ip, &one, (T_SPropProblemArray **)ro_page);
        CHECK(hr == (HRESULT)0x80070057u, "DeleteProps RO lppProblems hr=0x%lx", (unsigned long)hr);

        hr = ip->lpVtbl->HrAddObjProps(ip, &one, NULL);
        CHECK(hr == S_OK, "HrAddObjProps hr=0x%lx", (unsigned long)hr);

        ip->lpVtbl->Release(ip);
    }

    /* 1b. MapiMemoryStream: Read/Write/Stat + RO/NOACCESS recovery */
    IStream *stm = NULL;
    hr = fnOpenStream(fnAlloc, fnFree, 0x00000002u /* STGM_CREATE */ | 0x00000001u, NULL, NULL, (void **)&stm);
    CHECK(hr == S_OK && stm != NULL, "OpenStreamOnFile hr=0x%lx", (unsigned long)hr);
    if (stm) {
        const char msg[] = "Hello-MapiMemoryStream-H32";
        ULONG wr = 0, rd = 0;
        hr = stm->lpVtbl->Write(stm, msg, (ULONG)sizeof(msg), &wr);
        CHECK(hr == S_OK && wr == sizeof(msg), "Stream Write hr=0x%lx wr=%lu", (unsigned long)hr, (unsigned long)wr);

        LARGE_INTEGER zero = {0};
        hr = stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
        CHECK(hr == S_OK, "Stream Seek hr=0x%lx", (unsigned long)hr);

        char buf[64] = {0};
        hr = stm->lpVtbl->Read(stm, buf, (ULONG)sizeof(msg), &rd);
        CHECK(hr == S_OK && rd == sizeof(msg) && memcmp(buf, msg, sizeof(msg)) == 0,
              "Stream Read hr=0x%lx rd=%lu", (unsigned long)hr, (unsigned long)rd);

        STATSTG stg = {0};
        hr = stm->lpVtbl->Stat(stm, &stg, STATFLAG_NONAME);
        CHECK(hr == S_OK && stg.cbSize.QuadPart == sizeof(msg), "Stream Stat hr=0x%lx sz=%llu",
              (unsigned long)hr, (unsigned long long)stg.cbSize.QuadPart);

        /* Fault recovery on RO/NOACCESS buffers */
        stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
        hr = stm->lpVtbl->Read(stm, ro_page, 16, &rd);
        CHECK(hr == E_POINTER, "Stream Read RO hr=0x%lx", (unsigned long)hr);
        hr = stm->lpVtbl->Write(stm, arena + 4096, 16, &wr);
        CHECK(hr == E_POINTER, "Stream Write NOACCESS hr=0x%lx", (unsigned long)hr);
        hr = stm->lpVtbl->Stat(stm, (STATSTG *)ro_page, STATFLAG_NONAME);
        CHECK(hr == E_POINTER, "Stream Stat RO hr=0x%lx", (unsigned long)hr);

        /* 1e. MapiTnefImpl::Finish with valid key and RO lpKey */
        T_ITnef *tnef = NULL;
        stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
        hr = fnOpenTnef(NULL, stm, (LPSTR)"winmail.dat", 0x00000002u /* TNEF_ENCODE */, NULL, 0x1234u, (void **)&tnef);
        CHECK(hr == S_OK && tnef != NULL, "OpenTnefStream hr=0x%lx", (unsigned long)hr);
        if (tnef) {
            WORD kout = 0;
            hr = tnef->lpVtbl->Finish(tnef, 0, &kout, NULL);
            CHECK(hr == S_OK && kout == 0x1234u, "TNEF Finish hr=0x%lx key=0x%x", (unsigned long)hr, (unsigned)kout);
            /* RO lpKey must not crash */
            hr = tnef->lpVtbl->Finish(tnef, 0, (WORD *)ro_page, NULL);
            CHECK(hr == S_OK, "TNEF Finish RO lpKey hr=0x%lx", (unsigned long)hr);
            tnef->lpVtbl->Release(tnef);
        }

        stm->lpVtbl->Release(stm);
    }

    /* 1c. MapiProgressWrapper::SetLimits normal + NOACCESS */
    T_IMAPIProgress *prog = NULL;
    hr = fnWrapProgress(0, &g_stub_prog, 0, 100, (void **)&prog);
    CHECK(hr == S_OK && prog != NULL, "WrapProgress hr=0x%lx", (unsigned long)hr);
    if (prog) {
        ULONG mn = 10, mx = 200, fl = 3;
        hr = prog->lpVtbl->SetLimits(prog, &mn, &mx, &fl);
        CHECK(hr == S_OK, "SetLimits hr=0x%lx", (unsigned long)hr);
        ULONG rmn = 0, rmx = 0, rfl = 0;
        prog->lpVtbl->GetMin(prog, &rmn);
        prog->lpVtbl->GetMax(prog, &rmx);
        prog->lpVtbl->GetFlags(prog, &rfl);
        CHECK(rmn == 10 && rmx == 200 && rfl == 3, "Progress limits mismatch %lu/%lu/%lu",
              (unsigned long)rmn, (unsigned long)rmx, (unsigned long)rfl);

        hr = prog->lpVtbl->SetLimits(prog, (ULONG *)(arena + 4096), NULL, NULL);
        CHECK(hr == (HRESULT)0x80070057u, "SetLimits NOACCESS hr=0x%lx", (unsigned long)hr);
        prog->lpVtbl->Release(prog);
    }

    /* 1d. MapiTableViewImpl: SetColumns + Advise fault recovery */
    T_ITableData *tdata = NULL;
    hr = fnCreateTable(NULL, fnAlloc, fnMore, fnFree, NULL, 2, 0x30000003u, NULL, (void **)&tdata);
    CHECK(hr == S_OK && tdata != NULL, "CreateTable hr=0x%lx", (unsigned long)hr);
    if (tdata) {
        T_IMAPITable *view = NULL;
        hr = tdata->lpVtbl->HrGetView(tdata, NULL, NULL, 0, (void **)&view);
        CHECK(hr == S_OK && view != NULL, "HrGetView hr=0x%lx", (unsigned long)hr);
        if (view) {
            T_SPropTagArray cols = { 1, { 0x30000003u, 0, 0, 0 } };
            hr = view->lpVtbl->SetColumns(view, &cols, 0);
            CHECK(hr == S_OK, "SetColumns hr=0x%lx", (unsigned long)hr);
            T_SPropTagArray *bad_cols = (T_SPropTagArray *)(arena + 4096 - sizeof(ULONG));
            bad_cols->cValues = 4;
            hr = view->lpVtbl->SetColumns(view, bad_cols, 0);
            CHECK(hr == (HRESULT)0x80070057u, "SetColumns NOACCESS hr=0x%lx", (unsigned long)hr);
            hr = view->lpVtbl->Advise(view, 0, &g_stub_prog, (ULONG_PTR *)ro_page);
            CHECK(hr == (HRESULT)0x80070057u, "Advise RO lpCxn hr=0x%lx", (unsigned long)hr);
            view->lpVtbl->Release(view);
        }
        tdata->lpVtbl->Release(tdata);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(arena, 0, MEM_RELEASE);
    FreeLibrary(hm);
}

/* ============================================================================
 * 2. fusion.cpp (H32-UNIFY-06 TryBuf + H32-UNIFY-08 tt_reg_list_keys)
 * ============================================================================ */
typedef struct T_IAssemblyName T_IAssemblyName;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAssemblyName *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IAssemblyName *);
    ULONG   (WINAPI *Release)(T_IAssemblyName *);
    HRESULT (WINAPI *SetProperty)(T_IAssemblyName *, DWORD, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(T_IAssemblyName *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(T_IAssemblyName *);
    HRESULT (WINAPI *GetDisplayName)(T_IAssemblyName *, WCHAR *, DWORD *, DWORD);
    HRESULT (WINAPI *Reserved)(T_IAssemblyName *, const GUID *, void *, void *, const WCHAR *, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(T_IAssemblyName *, DWORD *, WCHAR *);
    HRESULT (WINAPI *GetVersion)(T_IAssemblyName *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(T_IAssemblyName *, T_IAssemblyName *, DWORD);
    HRESULT (WINAPI *Clone)(T_IAssemblyName *, T_IAssemblyName **);
} T_IAssemblyNameVtbl;
struct T_IAssemblyName { T_IAssemblyNameVtbl *lpVtbl; };

typedef struct T_IApplicationContext T_IApplicationContext;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IApplicationContext *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IApplicationContext *);
    ULONG   (WINAPI *Release)(T_IApplicationContext *);
    HRESULT (WINAPI *SetContextNameObject)(T_IApplicationContext *, T_IAssemblyName *);
    HRESULT (WINAPI *GetContextNameObject)(T_IApplicationContext *, T_IAssemblyName **);
    HRESULT (WINAPI *Set)(T_IApplicationContext *, const WCHAR *, void *, DWORD, DWORD);
    HRESULT (WINAPI *Get)(T_IApplicationContext *, const WCHAR *, void *, DWORD *, DWORD);
} T_IApplicationContextVtbl;
struct T_IApplicationContext { T_IApplicationContextVtbl *lpVtbl; };

typedef struct {
    DWORD cbSize;
    DWORD dwFlags;
    GUID guidScheme;
    const WCHAR *szIdentifier;
    const WCHAR *szNonCannonicalData;
} T_FUSION_INSTALL_REFERENCE;

typedef struct T_IInstallReferenceItem T_IInstallReferenceItem;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IInstallReferenceItem *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IInstallReferenceItem *);
    ULONG   (WINAPI *Release)(T_IInstallReferenceItem *);
    HRESULT (WINAPI *GetReference)(T_IInstallReferenceItem *, T_FUSION_INSTALL_REFERENCE **, DWORD, void *);
} T_IInstallReferenceItemVtbl;
struct T_IInstallReferenceItem { T_IInstallReferenceItemVtbl *lpVtbl; };

typedef struct T_IInstallReferenceEnum T_IInstallReferenceEnum;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IInstallReferenceEnum *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IInstallReferenceEnum *);
    ULONG   (WINAPI *Release)(T_IInstallReferenceEnum *);
    HRESULT (WINAPI *GetNextInstallReferenceItem)(T_IInstallReferenceEnum *, T_IInstallReferenceItem **, DWORD, void *);
} T_IInstallReferenceEnumVtbl;
struct T_IInstallReferenceEnum { T_IInstallReferenceEnumVtbl *lpVtbl; };

typedef HRESULT (WINAPI *pCreateAssemblyNameObject)(T_IAssemblyName **, const WCHAR *, DWORD, void *);
typedef HRESULT (WINAPI *pCreateApplicationContext)(T_IAssemblyName *, T_IApplicationContext **);
typedef HRESULT (WINAPI *pCreateInstallReferenceEnum)(T_IInstallReferenceEnum **, T_IAssemblyName *, DWORD, void *);

static void test_fusion_trybuf_and_reg_list(void)
{
    HMODULE hf = LoadLibraryA("fusion.dll");
    CHECK(hf != NULL, "LoadLibrary(fusion.dll) failed err=%lu", GetLastError());
    if (!hf) return;

    pCreateAssemblyNameObject fnCreateName = (pCreateAssemblyNameObject)GetProcAddress(hf, "CreateAssemblyNameObject");
    pCreateApplicationContext fnCreateCtx = (pCreateApplicationContext)GetProcAddress(hf, "CreateApplicationContext");
    pCreateInstallReferenceEnum fnCreateRefEnum = (pCreateInstallReferenceEnum)GetProcAddress(hf, "CreateInstallReferenceEnum");
    CHECK(fnCreateName && fnCreateCtx && fnCreateRefEnum, "missing fusion exports");
    if (!fnCreateName || !fnCreateCtx || !fnCreateRefEnum) { FreeLibrary(hf); return; }

    /* 2a. IApplicationContext Set/Get round-trip with growing/shrinking TryBuf payloads */
    T_IApplicationContext *ctx = NULL;
    HRESULT hr = fnCreateCtx(NULL, &ctx);
    CHECK(hr == S_OK && ctx != NULL, "CreateApplicationContext hr=0x%lx", (unsigned long)hr);
    if (ctx) {
        BYTE big[256];
        for (int i = 0; i < 256; i++) big[i] = (BYTE)(i ^ 0x5Au);
        hr = ctx->lpVtbl->Set(ctx, L"H32_BIN_KEY", big, sizeof(big), 0);
        CHECK(hr == S_OK, "AppCtx Set big hr=0x%lx", (unsigned long)hr);

        DWORD cb = 16;
        BYTE small_out[256] = {0};
        hr = ctx->lpVtbl->Get(ctx, L"H32_BIN_KEY", small_out, &cb, 0);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && cb == sizeof(big),
              "AppCtx Get small hr=0x%lx cb=%lu", (unsigned long)hr, (unsigned long)cb);

        cb = sizeof(small_out);
        hr = ctx->lpVtbl->Get(ctx, L"H32_BIN_KEY", small_out, &cb, 0);
        CHECK(hr == S_OK && cb == sizeof(big) && memcmp(small_out, big, sizeof(big)) == 0,
              "AppCtx Get big mismatch hr=0x%lx cb=%lu", (unsigned long)hr, (unsigned long)cb);

        ctx->lpVtbl->Release(ctx);
    }

    /* 2b. IAssemblyName Custom/PublicKey TryBuf, Clone, IsEqual, reset */
    T_IAssemblyName *an1 = NULL, *an2 = NULL, *an_clone = NULL;
    hr = fnCreateName(&an1, L"H32TestAsm, Version=1.2.3.4, Culture=neutral, PublicKeyToken=0102030405060708, Custom=aabbccdd11223344", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
    CHECK(hr == S_OK && an1 != NULL, "CreateAssemblyNameObject an1 hr=0x%lx", (unsigned long)hr);
    if (an1) {
        hr = an1->lpVtbl->Clone(an1, &an_clone);
        CHECK(hr == S_OK && an_clone != NULL, "Clone hr=0x%lx", (unsigned long)hr);
        if (an_clone) {
            hr = an1->lpVtbl->IsEqual(an1, an_clone, 0x0100 /* ASM_CMPF_DEFAULT */);
            CHECK(hr == S_OK, "IsEqual clone hr=0x%lx", (unsigned long)hr);

            /* Mutate custom on clone -> IsEqual must return S_FALSE */
            BYTE diff_custom[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
            hr = an_clone->lpVtbl->SetProperty(an_clone, 17 /* ASM_NAME_CUSTOM */, diff_custom, sizeof(diff_custom));
            CHECK(hr == S_OK, "SetProperty CUSTOM hr=0x%lx", (unsigned long)hr);
            hr = an1->lpVtbl->IsEqual(an1, an_clone, 0x0080 /* ASM_CMPF_CUSTOM */);
            CHECK(hr == S_FALSE, "IsEqual diff custom hr=0x%lx", (unsigned long)hr);

            /* Clear custom via ASM_NAME_NULL_CUSTOM -> TryBuf::reset() */
            hr = an_clone->lpVtbl->SetProperty(an_clone, 18 /* ASM_NAME_NULL_CUSTOM */, NULL, 0);
            CHECK(hr == S_OK, "SetProperty NULL_CUSTOM hr=0x%lx", (unsigned long)hr);
            an_clone->lpVtbl->Release(an_clone);
        }
        an1->lpVtbl->Release(an1);
    }

    /* 2c. Fusion registry install-ref enumeration via tt_reg_list_keys (including >128-char subkey) */
    const WCHAR *root_sub = L"SOFTWARE\\Microsoft\\Fusion\\References";
    WCHAR long_leaf[180];
    wcscpy(long_leaf, L"h32_long_leaf_");
    for (int i = 14; i < 160; i++) long_leaf[i] = (WCHAR)(L'a' + (i % 26));
    long_leaf[160] = 0;

    WCHAR leaf_path[260], ref_path[320];
    _snwprintf(leaf_path, 260, L"%s\\%s", root_sub, long_leaf);
    _snwprintf(ref_path, 320, L"%s\\r_h32testref0001", leaf_path);

    HKEY hleaf = NULL, href = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, leaf_path, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &hleaf, NULL);
    CHECK(rc == 0 && hleaf != NULL, "RegCreateKeyExW fusion leaf rc=%ld", (long)rc);
    if (rc == 0 && hleaf) {
        const WCHAR id_str[] = L"h32regasm|1.0.0.0||0102030405060708|1";
        RegSetValueExW(hleaf, L"_id", 0, REG_SZ, (const BYTE *)id_str, (DWORD)((wcslen(id_str) + 1) * sizeof(WCHAR)));
        rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, ref_path, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &href, NULL);
        CHECK(rc == 0 && href != NULL, "RegCreateKeyExW fusion ref rc=%ld", (long)rc);
        if (rc == 0 && href) {
            /* Build valid 1SFR RefBlobHeader + UTF-16 identifier */
            const WCHAR ref_id[] = L"H32-INSTALLER-ID";
            const DWORD id_chars = (DWORD)wcslen(ref_id);
            BYTE blob[32 + 64] = {0};
            DWORD magic = 0x52465331u; /* "1SFR" */
            memcpy(blob + 0, &magic, 4);
            memcpy(blob + 24, &id_chars, 4);
            memcpy(blob + 32, ref_id, id_chars * sizeof(WCHAR));
            RegSetValueExW(href, L"data", 0, REG_BINARY, blob, 32 + id_chars * (DWORD)sizeof(WCHAR));
            RegCloseKey(href);
        }
        RegCloseKey(hleaf);

        /* Query with partial name filter (hits hroot enumeration over >128-char subkey!) */
        hr = fnCreateName(&an2, L"h32regasm", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
        CHECK(hr == S_OK && an2 != NULL, "CreateAssemblyNameObject partial hr=0x%lx", (unsigned long)hr);
        if (an2) {
            T_IInstallReferenceEnum *renum = NULL;
            hr = fnCreateRefEnum(&renum, an2, 0, NULL);
            CHECK(hr == S_OK && renum != NULL, "CreateInstallReferenceEnum hr=0x%lx", (unsigned long)hr);
            if (renum) {
                T_IInstallReferenceItem *item = NULL;
                hr = renum->lpVtbl->GetNextInstallReferenceItem(renum, &item, 0, NULL);
                CHECK(hr == S_OK && item != NULL, "GetNextInstallReferenceItem (>128-char leaf) hr=0x%lx", (unsigned long)hr);
                if (item) {
                    T_FUSION_INSTALL_REFERENCE *rd = NULL;
                    hr = item->lpVtbl->GetReference(item, &rd, 0, NULL);
                    CHECK(hr == S_OK && rd && rd->szIdentifier && wcscmp(rd->szIdentifier, L"H32-INSTALLER-ID") == 0,
                          "GetReference mismatch hr=0x%lx", (unsigned long)hr);
                    item->lpVtbl->Release(item);
                }
                renum->lpVtbl->Release(renum);
            }
            an2->lpVtbl->Release(an2);
        }

        /* Cleanup synthetic registry keys */
        HKEY hroot = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, leaf_path, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &hleaf) == 0) {
            RegDeleteKeyExW(hleaf, L"r_h32testref0001", KEY_WOW64_64KEY, 0);
            RegCloseKey(hleaf);
        }
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, root_sub, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &hroot) == 0) {
            RegDeleteKeyExW(hroot, long_leaf, KEY_WOW64_64KEY, 0);
            RegCloseKey(hroot);
        }
    }

    FreeLibrary(hf);
}

/* ============================================================================
 * 3. user32_rim_inject_ext.cpp (H32-UNIFY-06 TryBuf + can_alloc_hw)
 * ============================================================================ */
typedef BOOL (WINAPI *pInitInputDevInj)(USHORT, USHORT, const void *, DWORD, HMONITOR, DWORD, HANDLE *);
typedef BOOL (WINAPI *pInjectGenericHidInput)(HANDLE, const void *, DWORD);
typedef BOOL (WINAPI *pSetFeatureReportResponse)(HANDLE, const void *, DWORD);
typedef BOOL (WINAPI *pRemoveInjectionDevice)(HANDLE);
typedef LONG (WINAPI *pRIMRegisterForInput)(DWORD, const void *, DWORD, DWORD, HANDLE, void *, void *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *pRIMUnregisterForInput)(HANDLE);
typedef LONG (WINAPI *pRIMDeviceIoControl)(HANDLE, HANDLE, DWORD, const void *, DWORD, void *, DWORD, DWORD *, DWORD);

static void test_user32_rim_trybuf(void)
{
    HMODULE hu = GetModuleHandleA("user32.dll");
    CHECK(hu != NULL, "GetModuleHandle(user32.dll) failed");
    if (!hu) return;

    pInitInputDevInj fnInit = (pInitInputDevInj)GetProcAddress(hu, "InitializeInputDeviceInjection");
    pInjectGenericHidInput fnInjHid = (pInjectGenericHidInput)GetProcAddress(hu, "InjectGenericHidInput");
    pSetFeatureReportResponse fnSetFeat = (pSetFeatureReportResponse)GetProcAddress(hu, "SetFeatureReportResponse");
    pRemoveInjectionDevice fnRem = (pRemoveInjectionDevice)GetProcAddress(hu, "RemoveInjectionDevice");
    pRIMRegisterForInput fnRimReg = (pRIMRegisterForInput)GetProcAddress(hu, "RIMRegisterForInput");
    pRIMUnregisterForInput fnRimUnreg = (pRIMUnregisterForInput)GetProcAddress(hu, "RIMUnregisterForInput");
    pRIMDeviceIoControl fnRimIoctl = (pRIMDeviceIoControl)GetProcAddress(hu, "RIMDeviceIoControl");
    CHECK(fnInit && fnInjHid && fnSetFeat && fnRem && fnRimReg && fnRimUnreg && fnRimIoctl,
          "missing user32 RIM/injection exports");
    if (!fnInit || !fnInjHid || !fnSetFeat || !fnRem || !fnRimReg || !fnRimUnreg || !fnRimIoctl) return;

    const BYTE desc[12] = { 0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0x75, 0x08, 0x95, 0x04 };
    HANDLE hdev = NULL;
    BOOL ok = fnInit(0x0001u, 0x0002u, desc, sizeof(desc), NULL, 0, &hdev);
    CHECK(ok && hdev != NULL, "InitializeInputDeviceInjection failed err=%lu", GetLastError());
    if (ok && hdev) {
        const BYTE feat[6] = { 0x07, 0x11, 0x22, 0x33, 0x44, 0x55 };
        CHECK(fnSetFeat(hdev, feat, sizeof(feat)), "SetFeatureReportResponse failed err=%lu", GetLastError());

        const BYTE rep[5] = { 0x01, 0xAA, 0xBB, 0xCC, 0xDD };
        CHECK(fnInjHid(hdev, rep, sizeof(rep)), "InjectGenericHidInput failed err=%lu", GetLastError());

        /* Read back feature report & last input report through RIMDeviceIoControl (exercises TryBuf clone/peek) */
        HANDLE hrim = NULL;
        LONG st = fnRimReg(0x0004u /* HID */, NULL, 0, 0, NULL, NULL, NULL, 0, 0, &hrim);
        CHECK(st == 0 && hrim != NULL, "RIMRegisterForInput st=0x%lx", (unsigned long)st);
        if (st == 0 && hrim) {
            BYTE out_buf[16] = { 0x07 };
            DWORD ret_bytes = 0;
            st = fnRimIoctl(hrim, hdev, 0x000B0192u /* IOCTL_HID_GET_FEATURE */,
                            NULL, 0, out_buf, sizeof(out_buf), &ret_bytes, 0);
            CHECK(st == 0 && ret_bytes == sizeof(feat) && memcmp(out_buf, feat, sizeof(feat)) == 0,
                  "RIMDeviceIoControl GET_FEATURE st=0x%lx bytes=%lu", (unsigned long)st, (unsigned long)ret_bytes);

            memset(out_buf, 0, sizeof(out_buf));
            ret_bytes = 0;
            st = fnRimIoctl(hrim, hdev, 0x000B01A2u /* IOCTL_HID_GET_INPUT_REPORT */,
                            NULL, 0, out_buf, sizeof(out_buf), &ret_bytes, 0);
            CHECK(st == 0 && ret_bytes == sizeof(rep) && memcmp(out_buf, rep, sizeof(rep)) == 0,
                  "RIMDeviceIoControl GET_INPUT_REPORT st=0x%lx bytes=%lu", (unsigned long)st, (unsigned long)ret_bytes);

            fnRimUnreg(hrim);
        }

        /* Unmapped buffer must fail cleanly without abort */
        SetLastError(0);
        ok = fnInjHid(hdev, (const void *)(uintptr_t)0x1000u, 64);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "InjectGenericHidInput bad ptr ok=%d err=%lu", ok, GetLastError());

        CHECK(fnRem(hdev), "RemoveInjectionDevice failed err=%lu", GetLastError());
    }
}

/* ============================================================================
 * 4. user32_window.cpp (H32-PERF-10 #3 cold debug helpers)
 * ============================================================================ */
static void test_user32_window_create(void)
{
    SetLastError(0);
    HWND bad = CreateWindowExW(0, L"H32NoSuchWindowClass_1440", L"x", WS_OVERLAPPEDWINDOW,
                               0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(bad == NULL && GetLastError() == ERROR_CANNOT_FIND_WND_CLASS,
          "CreateWindowExW missing class bad=%p err=%lu", (void *)bad, GetLastError());

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H32TestWinClass_1440";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW failed err=%lu", GetLastError());
    if (a) {
        HWND hw = CreateWindowExW(0, wc.lpszClassName, L"H32 Title", WS_OVERLAPPEDWINDOW,
                                  10, 20, 200, 120, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        CHECK(hw != NULL && IsWindow(hw), "CreateWindowExW failed err=%lu", GetLastError());
        if (hw) {
            CHECK(!ShowWindow(hw, SW_SHOW), "first ShowWindow should return FALSE (was hidden)");
            CHECK(ShowWindow(hw, SW_HIDE), "second ShowWindow should return TRUE (was visible)");
            CHECK(DestroyWindow(hw), "DestroyWindow failed err=%lu", GetLastError());
        }
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
    }
}

/* ============================================================================
 * 5. gdi_text.cpp (H32-UNIFY-08 tt_reg_list_values in enum_hklm_values)
 * ============================================================================ */
static int CALLBACK enum_font_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lparam)
{
    (void)lf; (void)tm; (void)type;
    int *cnt = (int *)lparam;
    (*cnt)++;
    return 1;
}

static void test_gdi_text_font_reg_enum(void)
{
    const WCHAR *sub_key = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes";
    const WCHAR *lnk_key = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink";
    const WCHAR *alias = L"H32AliasFont_1440";
    const WCHAR *unknown_face = L"H32UnknownNoSubFont_1440";
    const WCHAR *target = L"Arial";
    const WCHAR *lnk_name = L"H32LinkFont_1440";

    HKEY hsub = NULL, hlnk = NULL;
    LONG rc1 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub_key, 0, NULL, 0, KEY_SET_VALUE, NULL, &hsub, NULL);
    LONG rc2 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, lnk_key, 0, NULL, 0, KEY_SET_VALUE, NULL, &hlnk, NULL);
    CHECK(rc1 == 0 && hsub != NULL, "open FontSubstitutes rc=%ld", (long)rc1);
    if (rc1 == 0 && hsub) {
        RegSetValueExW(hsub, alias, 0, REG_SZ, (const BYTE *)target, (DWORD)((wcslen(target) + 1) * sizeof(WCHAR)));
    }

    /* Also write a >8 KiB REG_MULTI_SZ in FontLink\SystemLink to exercise dynamic tt_reg_list_values sizing */
    if (rc2 == 0 && hlnk) {
        const size_t nchars = 5000;
        WCHAR *big = (WCHAR *)calloc(nchars + 2, sizeof(WCHAR));
        if (big) {
            size_t pos = 0;
            const WCHAR entry[] = L"arial.ttf,Arial";
            const size_t elen = wcslen(entry) + 1;
            while (pos + elen + 1 < nchars) {
                memcpy(big + pos, entry, elen * sizeof(WCHAR));
                pos += elen;
            }
            big[pos++] = 0;
            RegSetValueExW(hlnk, lnk_name, 0, REG_MULTI_SZ, (const BYTE *)big, (DWORD)(pos * sizeof(WCHAR)));
            free(big);
        }
    }

    /* Trigger load_substitutes() via font creation + GetTextFaceW + EnumFontFamiliesExW:
     * Win11/Titania keeps the alias name in GetTextFaceW ONLY when FontSubstitutes maps it;
     * an unmapped unknown face falls back to the realized host family name. */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC failed");
    if (dc) {
        LOGFONTW lf = {0};
        lf.lfHeight = -16;
        wcscpy(lf.lfFaceName, alias);
        HFONT hf = CreateFontIndirectW(&lf);
        CHECK(hf != NULL, "CreateFontIndirectW alias failed");
        if (hf) {
            HGDIOBJ old = SelectObject(dc, hf);
            WCHAR face[64] = {0};
            int n = GetTextFaceW(dc, 64, face);
            CHECK(n > 0 && _wcsicmp(face, alias) == 0,
                  "FontSubstitutes alias expected '%ls', got '%ls' (n=%d)", alias, face, n);
            SelectObject(dc, old);
            DeleteObject(hf);
        }

        LOGFONTW ulf = {0};
        ulf.lfHeight = -16;
        wcscpy(ulf.lfFaceName, unknown_face);
        HFONT uhf = CreateFontIndirectW(&ulf);
        if (uhf) {
            HGDIOBJ old = SelectObject(dc, uhf);
            WCHAR face[64] = {0};
            int n = GetTextFaceW(dc, 64, face);
            CHECK(n > 0 && _wcsicmp(face, unknown_face) != 0,
                  "unmapped unknown face should fall back, got '%ls'", face);
            SelectObject(dc, old);
            DeleteObject(uhf);
        }

        LOGFONTW elf = {0};
        elf.lfCharSet = DEFAULT_CHARSET;
        wcscpy(elf.lfFaceName, alias);
        int hits = 0;
        EnumFontFamiliesExW(dc, &elf, enum_font_cb, (LPARAM)&hits, 0);
        CHECK(hits > 0, "EnumFontFamiliesExW on FontSubstitutes alias returned 0 hits");

        DeleteDC(dc);
    }

    /* Cleanup temporary registry values */
    if (hsub) {
        RegDeleteValueW(hsub, alias);
        RegCloseKey(hsub);
    }
    if (hlnk) {
        RegDeleteValueW(hlnk, lnk_name);
        RegCloseKey(hlnk);
    }
}

int main(void)
{
    test_mapi32_comdat_probes();
    test_fusion_trybuf_and_reg_list();
    test_user32_rim_trybuf();
    test_user32_window_create();
    test_gdi_text_font_reg_enum();

    if (g_fails != 0) {
        printf("TEST_H32_UNIFY_TRYBUF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_UNIFY_TRYBUF_1440 OK\n");
    return 0;
}
