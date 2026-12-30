/*
 * Dual-arch regression test for Bug Hunt 47 P1 (H47-AV-03, H47-AV-04, H47-AV-05, H47-AV-07 & H47-UNI-02):
 *   - atom.cpp: RtlCreateAtomTable / RtlAddAtomToAtomTable / RtlLookupAtomInAtomTable /
 *     RtlDeleteAtomFromAtomTable / RtlEmptyAtomTable / AddAtomW faulting output ptrs & slot reuse
 *   - combase_ext.cpp: HSTRING_UserMarshal (inproc + non-inproc) & InternalIrot* faulting/RO ptrs
 *   - shcore_ext.cpp: RegisterScaleChangeEvent, SubscribeFeatureStateChangeNotification, RecordFeatureUsage,
 *     and H47-UNI-02 IStream_Copy/WriteStr/ReadStr partial reads/writes + <2 GiB i386 staging
 *   - qwave.cpp: QOSCreateHandle, QOSAddSocketToFlow, QOSEnumerateFlows, QOSStartTrackingClient,
 *     QOSRemoveSocketFromFlow, QOSCloseHandle with faulting/RO pointers
 *   - nsi.cpp: NsiRegisterChangeNotification, NsiSetAllPersistentParametersWithMask,
 *     NsiEnumerateObjectsAllPersistentParametersWithMask, NsiAllocateAndGetPersistentDataWithMaskTable
 *   - fusion.cpp: CreateAssemblyNameObject (publish/release/clone), CompareAssemblyIdentity
 *   - tdh.cpp: TdhLoadManifestFromMemory, TdhCreatePayloadFilter, TdhAggregatePayloadFilters,
 *     TdhOpenDecodingHandle with valid + RO/faulting pointers
 *   - d3drm.cpp: IDirect3DRMMeshBuilder3::AddTriangles valid + faulting buffer
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_last_seh_code = 0;

static LONG CALLBACK h47_veh(PEXCEPTION_POINTERS ep)
{
    if (!ep || !ep->ExceptionRecord || !g_seh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_last_seh_code = ep->ExceptionRecord->ExceptionCode;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jmp, 1);
}

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0, 4096);
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ============================================================================
 * 1. atom.cpp (H47-AV-04)
 * ============================================================================ */
typedef LONG (WINAPI *pRtlCreateAtomTable_t)(ULONG, void **);
typedef LONG (WINAPI *pRtlDestroyAtomTable_t)(void *);
typedef LONG (WINAPI *pRtlEmptyAtomTable_t)(void *, BOOLEAN);
typedef LONG (WINAPI *pRtlAddAtomToAtomTable_t)(void *, const WCHAR *, WORD *);
typedef LONG (WINAPI *pRtlLookupAtomInAtomTable_t)(void *, const WCHAR *, WORD *);
typedef LONG (WINAPI *pRtlDeleteAtomFromAtomTable_t)(void *, WORD);
typedef LONG (WINAPI *pRtlPinAtomInAtomTable_t)(void *, WORD);
typedef LONG (WINAPI *pRtlQueryAtomInAtomTable_t)(void *, WORD, ULONG *, ULONG *, WCHAR *, ULONG *);

static void test_atom(void *ro_page, void *na_page)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pRtlCreateAtomTable_t pCreate = (pRtlCreateAtomTable_t)GetProcAddress(hnt, "RtlCreateAtomTable");
    pRtlDestroyAtomTable_t pDestroy = (pRtlDestroyAtomTable_t)GetProcAddress(hnt, "RtlDestroyAtomTable");
    pRtlEmptyAtomTable_t pEmpty = (pRtlEmptyAtomTable_t)GetProcAddress(hnt, "RtlEmptyAtomTable");
    pRtlAddAtomToAtomTable_t pAdd = (pRtlAddAtomToAtomTable_t)GetProcAddress(hnt, "RtlAddAtomToAtomTable");
    pRtlLookupAtomInAtomTable_t pLookup = (pRtlLookupAtomInAtomTable_t)GetProcAddress(hnt, "RtlLookupAtomInAtomTable");
    pRtlDeleteAtomFromAtomTable_t pDelete = (pRtlDeleteAtomFromAtomTable_t)GetProcAddress(hnt, "RtlDeleteAtomFromAtomTable");
    pRtlPinAtomInAtomTable_t pPin = (pRtlPinAtomInAtomTable_t)GetProcAddress(hnt, "RtlPinAtomInAtomTable");
    pRtlQueryAtomInAtomTable_t pQuery = (pRtlQueryAtomInAtomTable_t)GetProcAddress(hnt, "RtlQueryAtomInAtomTable");
    CHECK(pCreate && pDestroy && pEmpty && pAdd && pLookup && pDelete && pPin && pQuery, "ntdll atom exports");
    if (!pCreate || !pDestroy || !pEmpty || !pAdd || !pLookup || !pDelete || !pPin || !pQuery) return;

    CHECK(pCreate(37, (void **)ro_page) == (LONG)0xC0000005u, "RtlCreateAtomTable RO out");
    void *tbl = NULL;
    CHECK(pCreate(37, &tbl) == 0 && tbl != NULL, "RtlCreateAtomTable valid");
    if (!tbl) return;

    CHECK(pAdd(tbl, L"AtomOne", (WORD *)ro_page) == (LONG)0xC0000005u, "RtlAddAtom RO out");
    CHECK(pAdd(tbl, (const WCHAR *)na_page, (WORD *)ro_page) == (LONG)0xC0000005u, "RtlAddAtom NA name");

    WORD atoms[32];
    WCHAR nm[32];
    for (int i = 0; i < 32; i++) {
        swprintf(nm, 32, L"H47Atom_%02d", i);
        atoms[i] = 0;
        CHECK(pAdd(tbl, nm, &atoms[i]) == 0 && atoms[i] >= 0xC000, "add atom %d", i);
    }
    CHECK(pPin(tbl, atoms[0]) == 0, "pin atom[0]");
    CHECK(pDelete(tbl, atoms[0]) == (LONG)0x40000019u, "delete pinned atom returns STATUS_WAS_LOCKED");

    /* Delete half, then Empty(FALSE) keeping pinned, then re-add reusing free_slots */
    for (int i = 1; i < 16; i++)
        CHECK(pDelete(tbl, atoms[i]) == 0, "delete atom %d", i);
    CHECK(pEmpty(tbl, FALSE) == 0, "RtlEmptyAtomTable(FALSE)");

    WORD found = 0;
    CHECK(pLookup(tbl, L"H47Atom_00", &found) == 0 && found == atoms[0], "pinned atom survives Empty(FALSE)");
    CHECK(pLookup(tbl, L"H47Atom_00", (WORD *)ro_page) == (LONG)0xC0000005u, "lookup RO out");
    CHECK(pLookup(tbl, L"H47Atom_20", &found) == (LONG)0xC0000034u, "unpinned atom removed by Empty(FALSE)");

    WORD reused = 0;
    CHECK(pAdd(tbl, L"ReusedAtom", &reused) == 0 && reused >= 0xC000 && reused < 0xC020, "reused slot=%#x", reused);
    ULONG refc = 0, pinc = 0, nlen = sizeof(nm);
    CHECK(pQuery(tbl, reused, &refc, &pinc, nm, &nlen) == 0 && refc == 1 && pinc == 0 && wcscmp(nm, L"ReusedAtom") == 0, "query reused");

    CHECK(pEmpty(tbl, TRUE) == 0, "RtlEmptyAtomTable(TRUE)");
    CHECK(pDestroy(tbl) == 0, "RtlDestroyAtomTable");

    /* Kernel32 local atom table path (get_local_table) */
    ATOM la = AddAtomW(L"H47LocalAtom");
    CHECK(la >= 0xC000, "AddAtomW");
    CHECK(FindAtomW(L"h47localatom") == la, "FindAtomW case-insensitive");
    CHECK(DeleteAtom(la) == 0, "DeleteAtom");
}

/* ============================================================================
 * 2. combase_ext.cpp (H47-AV-03)
 * ============================================================================ */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *pWinCreateStr_t)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pWinDeleteStr_t)(HSTRING_);
typedef unsigned char *(WINAPI *pHstrMarshal_t)(ULONG *, unsigned char *, HSTRING_ *);
typedef unsigned char *(WINAPI *pHstrUnmarshal_t)(ULONG *, unsigned char *, HSTRING_ *);
typedef void (WINAPI *pHstrFree_t)(ULONG *, HSTRING_ *);

typedef struct { ULONG ulCntData; BYTE abData[32]; } IrotBuf_;
typedef HRESULT (WINAPI *pIrotReg_t)(const IrotBuf_ *, const IrotBuf_ *, const IrotBuf_ *, const FILETIME *, DWORD, DWORD *, void **);
typedef HRESULT (WINAPI *pIrotRevoke_t)(DWORD, void **, void **, void **);
typedef HRESULT (WINAPI *pIrotIsRun_t)(const IrotBuf_ *);
typedef HRESULT (WINAPI *pIrotGetObj_t)(const IrotBuf_ *, void **, DWORD *, DWORD, DWORD);
typedef HRESULT (WINAPI *pIrotGetTime_t)(const IrotBuf_ *, FILETIME *);

static void test_combase_ext(void *ro_page, void *na_page)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase.dll");
    if (!hcb) return;

    pWinCreateStr_t pCreate = (pWinCreateStr_t)GetProcAddress(hcb, "WindowsCreateString");
    pWinDeleteStr_t pDelete = (pWinDeleteStr_t)GetProcAddress(hcb, "WindowsDeleteString");
    pHstrMarshal_t pMarshal = (pHstrMarshal_t)GetProcAddress(hcb, "HSTRING_UserMarshal");
    pHstrUnmarshal_t pUnmarshal = (pHstrUnmarshal_t)GetProcAddress(hcb, "HSTRING_UserUnmarshal");
    pHstrFree_t pFree = (pHstrFree_t)GetProcAddress(hcb, "HSTRING_UserFree");
    CHECK(pCreate && pDelete && pMarshal && pUnmarshal && pFree, "HSTRING exports");

    if (pCreate && pDelete && pMarshal && pUnmarshal && pFree) {
        HSTRING_ h = NULL;
        CHECK(pCreate(L"HelloH47", 8, &h) == S_OK && h != NULL, "WindowsCreateString");

        /* Non-inproc marshal/unmarshal roundtrip */
        ULONG flags_local = 0; /* MSHCTX_LOCAL */
        unsigned char wire[128];
        memset(wire, 0, sizeof(wire));
        unsigned char *end = pMarshal(&flags_local, wire, &h);
        CHECK(end != NULL && end > wire, "HSTRING_UserMarshal local");
        HSTRING_ h2 = NULL;
        unsigned char *uend = pUnmarshal(&flags_local, wire, &h2);
        CHECK(uend == end && h2 != NULL, "HSTRING_UserUnmarshal local");
        if (h2) pDelete(h2);

        /* Faulting RO wire buffer raises RPC SEH cleanly without host SIGSEGV */
        int caught = 0;
        g_last_seh_code = 0;
        if (setjmp(g_seh_jmp) == 0) {
            InterlockedExchange(&g_seh_armed, 1);
            pMarshal(&flags_local, (unsigned char *)ro_page, &h);
            InterlockedExchange(&g_seh_armed, 0);
        } else {
            caught = 1;
        }
        CHECK(caught == 1 && g_last_seh_code != 0, "HSTRING_UserMarshal RO raises RPC SEH (%#lx)", (unsigned long)g_last_seh_code);

        /* Faulting inproc marshal into RO buffer: must not leak duplicated HSTRING */
        ULONG flags_inproc = 3; /* MSHCTX_INPROC */
        caught = 0;
        g_last_seh_code = 0;
        if (setjmp(g_seh_jmp) == 0) {
            InterlockedExchange(&g_seh_armed, 1);
            pMarshal(&flags_inproc, (unsigned char *)ro_page, &h);
            InterlockedExchange(&g_seh_armed, 0);
        } else {
            caught = 1;
        }
        CHECK(caught == 1, "HSTRING_UserMarshal inproc RO raises RPC SEH");

        pDelete(h);
    }

    /* InternalIrot* */
    pIrotReg_t pReg = (pIrotReg_t)GetProcAddress(hcb, "InternalIrotRegister");
    pIrotRevoke_t pRev = (pIrotRevoke_t)GetProcAddress(hcb, "InternalIrotRevoke");
    pIrotIsRun_t pIsRun = (pIrotIsRun_t)GetProcAddress(hcb, "InternalIrotIsRunning");
    pIrotGetObj_t pGetObj = (pIrotGetObj_t)GetProcAddress(hcb, "InternalIrotGetObject");
    pIrotGetTime_t pGetTime = (pIrotGetTime_t)GetProcAddress(hcb, "InternalIrotGetTimeOfLastChange");
    CHECK(pReg && pRev && pIsRun && pGetObj && pGetTime, "InternalIrot exports");
    if (pReg && pRev && pIsRun && pGetObj && pGetTime) {
        IrotBuf_ mk = { 8, { 'H','4','7','I','R','O','T','1' } };
        IrotBuf_ obj = { 4, { 1, 2, 3, 4 } };
        FILETIME ft = { 0x11223344u, 0x01D00000u };
        DWORD ck = 0;
        CHECK(pReg((const IrotBuf_ *)na_page, &obj, &mk, &ft, 0, &ck, NULL) == E_INVALIDARG, "IrotRegister NA mk");
        CHECK(pReg(&mk, &obj, &mk, &ft, 0, (DWORD *)ro_page, NULL) == E_INVALIDARG, "IrotRegister RO cookie");
        CHECK(pIsRun((const IrotBuf_ *)na_page) == E_INVALIDARG, "IrotIsRunning NA");
        HRESULT hr = pReg(&mk, &obj, &mk, &ft, 0, &ck, NULL);
        CHECK(hr == S_OK && ck != 0, "IrotRegister valid hr=%#lx ck=%lu", (unsigned long)hr, (unsigned long)ck);
        if (hr == S_OK) {
            CHECK(pIsRun(&mk) == S_OK, "IrotIsRunning found");
            FILETIME ft_out = { 0, 0 };
            CHECK(pGetTime(&mk, (FILETIME *)ro_page) == E_INVALIDARG, "IrotGetTime RO");
            CHECK(pGetTime(&mk, &ft_out) == S_OK && ft_out.dwLowDateTime == ft.dwLowDateTime, "IrotGetTime valid");
            void *od = NULL;
            DWORD ck2 = 0;
            CHECK(pGetObj(&mk, (void **)ro_page, &ck2, 0, 0) == E_INVALIDARG, "IrotGetObject RO obj");
            CHECK(pGetObj(&mk, &od, &ck2, 0, 0) == S_OK && od != NULL && ck2 == ck, "IrotGetObject valid");
            if (od) CoTaskMemFree(od);
            void *rev_o = NULL, *rev_m = NULL;
            CHECK(pRev(ck, NULL, &rev_o, &rev_m) == S_OK, "IrotRevoke");
            if (rev_o) CoTaskMemFree(rev_o);
            if (rev_m) CoTaskMemFree(rev_m);
        }
    }
    FreeLibrary(hcb);
}

/* ============================================================================
 * 3. shcore_ext.cpp (H47-AV-05 + H47-UNI-02)
 * ============================================================================ */
typedef struct PartialStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE data[4096];
    ULONG len;
    ULONG pos;
    ULONG max_step;
    int saw_high_ptr;
    int read_calls;
    int write_calls;
} PartialStream;

static void check_guest_ptr(PartialStream *s, const void *p)
{
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) s->saw_high_ptr = 1;
#else
    (void)s; (void)p;
#endif
}

static HRESULT STDMETHODCALLTYPE ps_qi(IStream *self, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = self;
    ((PartialStream *)self)->refs++;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE ps_addref(IStream *self) { return (ULONG)++((PartialStream *)self)->refs; }
static ULONG STDMETHODCALLTYPE ps_release(IStream *self) { return (ULONG)--((PartialStream *)self)->refs; }
static HRESULT STDMETHODCALLTYPE ps_read(IStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    PartialStream *s = (PartialStream *)self;
    check_guest_ptr(s, pv);
    if (pcbRead) check_guest_ptr(s, pcbRead);
    s->read_calls++;
    ULONG avail = s->pos < s->len ? s->len - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n > s->max_step) n = s->max_step;
    if (n) memcpy(pv, s->data + s->pos, n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return (n < cb && s->pos == s->len) ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_write(IStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialStream *s = (PartialStream *)self;
    check_guest_ptr(s, pv);
    if (pcbWritten) check_guest_ptr(s, pcbWritten);
    s->write_calls++;
    ULONG room = s->pos < sizeof(s->data) ? (ULONG)sizeof(s->data) - s->pos : 0;
    ULONG n = cb < room ? cb : room;
    if (n > s->max_step) n = s->max_step;
    if (n) memcpy(s->data + s->pos, pv, n);
    s->pos += n;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_seek(IStream *self, LARGE_INTEGER d, DWORD org, ULARGE_INTEGER *np)
{ (void)self; (void)d; (void)org; (void)np; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_setsize(IStream *self, ULARGE_INTEGER sz) { (void)self; (void)sz; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_copyto(IStream *self, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *pcbRead, ULARGE_INTEGER *pcbWritten)
{
    PartialStream *s = (PartialStream *)self;
    (void)pstm; (void)cb;
    if (pcbRead) check_guest_ptr(s, pcbRead);
    if (pcbWritten) check_guest_ptr(s, pcbWritten);
    return E_NOTIMPL; /* force fallback Read/Write loop */
}
static HRESULT STDMETHODCALLTYPE ps_commit(IStream *self, DWORD f) { (void)self; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_revert(IStream *self) { (void)self; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_lock(IStream *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ (void)self; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_unlock(IStream *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ (void)self; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_stat(IStream *self, STATSTG *ps, DWORD f) { (void)self; (void)ps; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_clone(IStream *self, IStream **pp) { (void)self; (void)pp; return E_NOTIMPL; }

static const IStreamVtbl g_ps_vtbl = {
    ps_qi, ps_addref, ps_release, ps_read, ps_write, ps_seek, ps_setsize,
    ps_copyto, ps_commit, ps_revert, ps_lock, ps_unlock, ps_stat, ps_clone
};

typedef HRESULT (WINAPI *pRegScaleEv_t)(HANDLE, DWORD_PTR *);
typedef HRESULT (WINAPI *pUnregScaleEv_t)(DWORD_PTR);
typedef void (WINAPI *pSubFeat_t)(HANDLE *, void (WINAPI *)(void *), void *);
typedef void (WINAPI *pUnsubFeat_t)(HANDLE);
typedef void (WINAPI *pRecFeat_t)(uint32_t, uint32_t, uint32_t, const char *);
typedef HRESULT (WINAPI *pIStreamCopy_t)(IStream *, IStream *, DWORD);
typedef HRESULT (WINAPI *pIStreamWriteStr_t)(IStream *, const WCHAR *);
typedef HRESULT (WINAPI *pIStreamReadStr_t)(IStream *, WCHAR **);

static void WINAPI dummy_feat_cb(void *ctx) { (void)ctx; }

static void test_shcore_ext(void *ro_page)
{
    HMODULE hsc = LoadLibraryA("shcore.dll");
    CHECK(hsc != NULL, "LoadLibrary shcore.dll");
    if (!hsc) return;

    pRegScaleEv_t pRegEv = (pRegScaleEv_t)GetProcAddress(hsc, "RegisterScaleChangeEvent");
    pUnregScaleEv_t pUnregEv = (pUnregScaleEv_t)GetProcAddress(hsc, "UnregisterScaleChangeEvent");
    pSubFeat_t pSub = (pSubFeat_t)GetProcAddress(hsc, "SubscribeFeatureStateChangeNotification");
    pUnsubFeat_t pUnsub = (pUnsubFeat_t)GetProcAddress(hsc, "UnsubscribeFeatureStateChangeNotification");
    pRecFeat_t pRec = (pRecFeat_t)GetProcAddress(hsc, "RecordFeatureUsage");
    pIStreamCopy_t pCopy = (pIStreamCopy_t)GetProcAddress(hsc, "IStream_Copy");
    pIStreamWriteStr_t pWStr = (pIStreamWriteStr_t)GetProcAddress(hsc, "IStream_WriteStr");
    pIStreamReadStr_t pRStr = (pIStreamReadStr_t)GetProcAddress(hsc, "IStream_ReadStr");
    CHECK(pRegEv && pUnregEv && pSub && pUnsub && pRec && pCopy && pWStr && pRStr, "shcore exports");

    if (pRegEv && pUnregEv) {
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEvent");
        if (ev) {
            CHECK(pRegEv(ev, (DWORD_PTR *)ro_page) == E_POINTER, "RegisterScaleChangeEvent RO cookie");
            DWORD_PTR ck = 0;
            CHECK(pRegEv(ev, &ck) == S_OK && ck != 0, "RegisterScaleChangeEvent valid");
            if (ck) CHECK(pUnregEv(ck) == S_OK, "UnregisterScaleChangeEvent");
            CloseHandle(ev);
        }
    }
    if (pSub && pUnsub && pRec) {
        pRec(4242, 1, 1, "test");
        pSub((HANDLE *)ro_page, dummy_feat_cb, NULL); /* must not crash */
        HANDLE sub = NULL;
        pSub(&sub, dummy_feat_cb, NULL);
        CHECK(sub != NULL, "SubscribeFeatureStateChangeNotification valid");
        if (sub) pUnsub(sub);
    }
    if (pCopy && pWStr && pRStr) {
        PartialStream src = { &g_ps_vtbl, 1, {0}, 100, 0, 7, 0, 0, 0 };
        PartialStream dst = { &g_ps_vtbl, 1, {0}, 0, 0, 5, 0, 0, 0 };
        for (ULONG i = 0; i < 100; i++) src.data[i] = (BYTE)(0x30 + (i % 70));
        HRESULT hr = pCopy((IStream *)&src, (IStream *)&dst, 100);
        CHECK(hr == S_OK && dst.len == 100 && memcmp(src.data, dst.data, 100) == 0,
              "IStream_Copy partial read/write hr=%#lx len=%lu", (unsigned long)hr, (unsigned long)dst.len);
        CHECK(src.read_calls > 1 && dst.write_calls > 1, "partial loop exercised rd=%d wr=%d", src.read_calls, dst.write_calls);
        CHECK(!src.saw_high_ptr && !dst.saw_high_ptr, "IStream_Copy <2 GiB i386 staging");

        /* WriteStr + ReadStr with 1-byte partial steps */
        PartialStream sstr = { &g_ps_vtbl, 1, {0}, 0, 0, 1, 0, 0, 0 };
        const WCHAR *msg = L"H47-UNI-02-PartialStream!";
        hr = pWStr((IStream *)&sstr, msg);
        CHECK(hr == S_OK && !sstr.saw_high_ptr, "IStream_WriteStr partial hr=%#lx", (unsigned long)hr);
        sstr.pos = 0;
        WCHAR *out_str = NULL;
        CHECK(pRStr((IStream *)&sstr, (WCHAR **)ro_page) == E_POINTER, "IStream_ReadStr RO out");
        hr = pRStr((IStream *)&sstr, &out_str);
        CHECK(hr == S_OK && out_str != NULL && wcscmp(out_str, msg) == 0 && !sstr.saw_high_ptr,
              "IStream_ReadStr partial roundtrip hr=%#lx", (unsigned long)hr);
        if (out_str) CoTaskMemFree(out_str);
    }
    FreeLibrary(hsc);
}

/* ============================================================================
 * 4. qwave.cpp (H47-AV-05)
 * ============================================================================ */
typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VER_;
typedef BOOL (WINAPI *pQOSCreate_t)(QOS_VER_ *, HANDLE *);
typedef BOOL (WINAPI *pQOSClose_t)(HANDLE);
typedef BOOL (WINAPI *pQOSAdd_t)(HANDLE, SOCKET, void *, int, DWORD, DWORD *);
typedef BOOL (WINAPI *pQOSRem_t)(HANDLE, SOCKET, DWORD, DWORD);
typedef BOOL (WINAPI *pQOSEnum_t)(HANDLE, ULONG *, void *);
typedef BOOL (WINAPI *pQOSTrack_t)(HANDLE, void *, DWORD);

static void test_qwave(void *ro_page, void *na_page)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return;
    HMODULE hq = LoadLibraryA("qwave.dll");
    CHECK(hq != NULL, "LoadLibrary qwave.dll");
    if (!hq) { WSACleanup(); return; }

    pQOSCreate_t pCreate = (pQOSCreate_t)GetProcAddress(hq, "QOSCreateHandle");
    pQOSClose_t pClose = (pQOSClose_t)GetProcAddress(hq, "QOSCloseHandle");
    pQOSAdd_t pAdd = (pQOSAdd_t)GetProcAddress(hq, "QOSAddSocketToFlow");
    pQOSRem_t pRem = (pQOSRem_t)GetProcAddress(hq, "QOSRemoveSocketFromFlow");
    pQOSEnum_t pEnum = (pQOSEnum_t)GetProcAddress(hq, "QOSEnumerateFlows");
    pQOSTrack_t pStart = (pQOSTrack_t)GetProcAddress(hq, "QOSStartTrackingClient");
    pQOSTrack_t pStop = (pQOSTrack_t)GetProcAddress(hq, "QOSStopTrackingClient");
    CHECK(pCreate && pClose && pAdd && pRem && pEnum && pStart && pStop, "qwave exports");

    if (pCreate && pClose && pAdd && pRem && pEnum && pStart && pStop) {
        QOS_VER_ ver = { 1, 0 };
        CHECK(!pCreate(&ver, (HANDLE *)ro_page), "QOSCreateHandle RO out");
        HANDLE h = NULL;
        CHECK(pCreate(&ver, &h) && h != NULL, "QOSCreateHandle valid");
        if (h) {
            SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            CHECK(s != INVALID_SOCKET, "UDP socket");
            if (s != INVALID_SOCKET) {
                CHECK(!pAdd(h, s, NULL, 3, 2, (DWORD *)ro_page) && GetLastError() == ERROR_NOACCESS,
                      "QOSAddSocketToFlow RO flow_id");
                DWORD fid = 0;
                CHECK(pAdd(h, s, NULL, 3, 2, &fid) && fid != 0, "QOSAddSocketToFlow valid");
                ULONG sz = 16;
                CHECK(!pEnum(h, &sz, ro_page) && GetLastError() == ERROR_NOACCESS, "QOSEnumerateFlows RO buf");
                DWORD ids[4] = { 0 };
                sz = sizeof(ids);
                CHECK(pEnum(h, &sz, ids) && sz == sizeof(DWORD) && ids[0] == fid, "QOSEnumerateFlows valid");
                CHECK(pRem(h, s, fid, 0), "QOSRemoveSocketFromFlow");
                closesocket(s);
            }
            CHECK(!pStart(h, na_page, 0) && GetLastError() == ERROR_NOACCESS, "QOSStartTrackingClient NA");
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(0x0A000001u); /* 10.0.0.1 non-loopback */
            CHECK(pStart(h, &sa, 0), "QOSStartTrackingClient valid");
            CHECK(pStop(h, &sa, 0), "QOSStopTrackingClient valid");
            CHECK(pClose(h), "QOSCloseHandle");
        }
    }
    FreeLibrary(hq);
    WSACleanup();
}

/* ============================================================================
 * 5. nsi.cpp (H47-AV-05)
 * ============================================================================ */
typedef struct { USHORT Length; ULONG Type; GUID Guid; } NPI_MOD_;
static const NPI_MOD_ kMOD_IPV4 = { sizeof(NPI_MOD_), 1, { 0xeb004a00, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } };
typedef struct { DWORD a, b, ttl, c; } IpCmptRw_;

typedef DWORD (WINAPI *pNsiReg_t)(const NPI_MOD_ *, DWORD, void *, void *, BOOLEAN, HANDLE *);
typedef DWORD (WINAPI *pNsiDereg_t)(const NPI_MOD_ *, DWORD, HANDLE);
typedef DWORD (WINAPI *pNsiSetP_t)(DWORD, const NPI_MOD_ *, DWORD, const void *, DWORD, const void *, DWORD, const void *);
typedef DWORD (WINAPI *pNsiEnumP_t)(DWORD, const NPI_MOD_ *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD *);
typedef DWORD (WINAPI *pNsiAllocP_t)(DWORD, const NPI_MOD_ *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD *);
typedef void  (WINAPI *pNsiFreeP_t)(void *, void *, void *);

static void WINAPI dummy_nsi_cb(void *ctx, void *k, void *p, DWORD t)
{ (void)ctx; (void)k; (void)p; (void)t; }

static void test_nsi(void *ro_page, void *na_page)
{
    HMODULE hnsi = LoadLibraryA("nsi.dll");
    CHECK(hnsi != NULL, "LoadLibrary nsi.dll");
    if (!hnsi) return;

    pNsiReg_t pReg = (pNsiReg_t)GetProcAddress(hnsi, "NsiRegisterChangeNotification");
    pNsiDereg_t pDereg = (pNsiDereg_t)GetProcAddress(hnsi, "NsiDeregisterChangeNotification");
    pNsiSetP_t pSetP = (pNsiSetP_t)GetProcAddress(hnsi, "NsiSetAllPersistentParametersWithMask");
    pNsiEnumP_t pEnumP = (pNsiEnumP_t)GetProcAddress(hnsi, "NsiEnumerateObjectsAllPersistentParametersWithMask");
    pNsiAllocP_t pAllocP = (pNsiAllocP_t)GetProcAddress(hnsi, "NsiAllocateAndGetPersistentDataWithMaskTable");
    pNsiFreeP_t pFreeP = (pNsiFreeP_t)GetProcAddress(hnsi, "NsiFreePersistentDataWithMaskTable");
    CHECK(pReg && pDereg && pSetP && pEnumP && pAllocP && pFreeP, "nsi exports");

    if (pReg && pDereg) {
        CHECK(pReg(&kMOD_IPV4, 2, (void *)dummy_nsi_cb, NULL, FALSE, (HANDLE *)ro_page) == ERROR_INVALID_PARAMETER,
              "NsiRegisterChangeNotification RO handle");
        HANDLE nh = NULL;
        CHECK(pReg(&kMOD_IPV4, 2, (void *)dummy_nsi_cb, NULL, FALSE, &nh) == NO_ERROR && nh != NULL,
              "NsiRegisterChangeNotification valid");
        if (nh) CHECK(pDereg(&kMOD_IPV4, 2, nh) == NO_ERROR, "NsiDeregisterChangeNotification");
    }
    if (pSetP && pEnumP && pAllocP && pFreeP) {
        UINT cmpt = 7;
        IpCmptRw_ rw = { 0, 0, 64, 0 }, mask = { 0, 0, 0xFFFFFFFFu, 0 };
        CHECK(pSetP(2, &kMOD_IPV4, 2, &cmpt, sizeof(cmpt), na_page, sizeof(rw), &mask) == ERROR_INVALID_PARAMETER,
              "NsiSetPersist NA rw");
        CHECK(pSetP(2, &kMOD_IPV4, 2, &cmpt, sizeof(cmpt), &rw, sizeof(rw), &mask) == NO_ERROR,
              "NsiSetPersist valid");
        DWORD cnt = 0;
        CHECK(pEnumP(0, &kMOD_IPV4, 2, NULL, 0, NULL, 0, NULL, &cnt) == NO_ERROR && cnt >= 1,
              "NsiEnumPersist count=%lu", (unsigned long)cnt);
        void *ak = NULL, *ar = NULL, *am = NULL;
        DWORD acnt = 0;
        CHECK(pAllocP(0, &kMOD_IPV4, 2, &ak, sizeof(cmpt), &ar, sizeof(rw), &am, &acnt) == NO_ERROR && acnt >= 1,
              "NsiAllocPersist valid");
        pFreeP(ak, ar, am);
        CHECK(pSetP(3, &kMOD_IPV4, 2, &cmpt, sizeof(cmpt), NULL, 0, NULL) == NO_ERROR, "NsiSetPersist delete");
    }
    FreeLibrary(hnsi);
}

/* ============================================================================
 * 6. fusion.cpp (H47-AV-07)
 * ============================================================================ */
typedef HRESULT (WINAPI *pCreateAsmName_t)(IUnknown **, const WCHAR *, DWORD, void *);
typedef HRESULT (WINAPI *pCompareAsmId_t)(const WCHAR *, BOOL, const WCHAR *, BOOL, BOOL *, DWORD *);

static void test_fusion(void)
{
    HMODULE hf = LoadLibraryA("fusion.dll");
    CHECK(hf != NULL, "LoadLibrary fusion.dll");
    if (!hf) return;

    pCreateAsmName_t pCreate = (pCreateAsmName_t)GetProcAddress(hf, "CreateAssemblyNameObject");
    pCompareAsmId_t pCmp = (pCompareAsmId_t)GetProcAddress(hf, "CompareAssemblyIdentity");
    CHECK(pCreate && pCmp, "fusion exports");

    if (pCreate) {
        IUnknown *names[8] = { 0 };
        for (int i = 0; i < 8; i++) {
            HRESULT hr = pCreate(&names[i], L"TestAsm, Version=1.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089", 1, NULL);
            CHECK(hr == S_OK && names[i] != NULL, "CreateAssemblyNameObject[%d]", i);
        }
        /* IAssemblyName::Clone is vtable slot 10 (0=QI,1=AddRef,2=Release,3=SetProperty,4=GetProperty,5=Finalize,6=GetDisplayName,7=Reserved,8=GetName,9=GetVersion,10=IsEqual,11=Clone) */
        typedef HRESULT (WINAPI *pClone_t)(void *, IUnknown **);
        if (names[0]) {
            void **vt = *(void ***)names[0];
            IUnknown *cloned = NULL;
            HRESULT hr = ((pClone_t)vt[11])(names[0], &cloned);
            CHECK(hr == S_OK && cloned != NULL, "IAssemblyName::Clone hr=%#lx", (unsigned long)hr);
            if (cloned) IUnknown_Release(cloned);
        }
        for (int i = 0; i < 8; i++) if (names[i]) IUnknown_Release(names[i]);
    }
    if (pCmp) {
        BOOL eq = FALSE;
        DWORD res = 0;
        HRESULT hr = pCmp(L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089", FALSE,
                          L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089", FALSE,
                          &eq, &res);
        CHECK(hr == S_OK && eq == TRUE, "CompareAssemblyIdentity equal");
    }
    FreeLibrary(hf);
}

/* ============================================================================
 * 7. tdh.cpp (H47-AV-07)
 * ============================================================================ */
typedef struct { USHORT Id; UCHAR Ver, Chan, Lvl, Op; USHORT Task; ULONGLONG Kw; } TdhEvDesc_;
typedef struct { WCHAR *FieldName; USHORT CompareOp; WCHAR *Value; } TdhPred_;
typedef struct { ULONGLONG Ptr; ULONG Size; ULONG Type; } TdhFilterDesc_;

typedef ULONG (WINAPI *pTdhLoadMem_t)(const void *, ULONG);
typedef ULONG (WINAPI *pTdhUnloadMem_t)(const void *, ULONG);
typedef ULONG (WINAPI *pTdhCreatePF_t)(const GUID *, const TdhEvDesc_ *, BOOLEAN, ULONG, const TdhPred_ *, void **);
typedef ULONG (WINAPI *pTdhDeletePF_t)(void **);
typedef ULONG (WINAPI *pTdhAggPF_t)(ULONG, void **, BOOLEAN *, TdhFilterDesc_ *);
typedef ULONG (WINAPI *pTdhCleanPF_t)(TdhFilterDesc_ *);
typedef ULONG (WINAPI *pTdhOpenDec_t)(HANDLE *);
typedef ULONG (WINAPI *pTdhCloseDec_t)(HANDLE);

static void test_tdh(void *ro_page, void *na_page)
{
    HMODULE htdh = LoadLibraryA("tdh.dll");
    CHECK(htdh != NULL, "LoadLibrary tdh.dll");
    if (!htdh) return;

    pTdhLoadMem_t pLoadMem = (pTdhLoadMem_t)GetProcAddress(htdh, "TdhLoadManifestFromMemory");
    pTdhUnloadMem_t pUnloadMem = (pTdhUnloadMem_t)GetProcAddress(htdh, "TdhUnloadManifestFromMemory");
    pTdhCreatePF_t pCreatePF = (pTdhCreatePF_t)GetProcAddress(htdh, "TdhCreatePayloadFilter");
    pTdhDeletePF_t pDeletePF = (pTdhDeletePF_t)GetProcAddress(htdh, "TdhDeletePayloadFilter");
    pTdhAggPF_t pAggPF = (pTdhAggPF_t)GetProcAddress(htdh, "TdhAggregatePayloadFilters");
    pTdhCleanPF_t pCleanPF = (pTdhCleanPF_t)GetProcAddress(htdh, "TdhCleanupPayloadEventFilterDescriptor");
    pTdhOpenDec_t pOpenDec = (pTdhOpenDec_t)GetProcAddress(htdh, "TdhOpenDecodingHandle");
    pTdhCloseDec_t pCloseDec = (pTdhCloseDec_t)GetProcAddress(htdh, "TdhCloseDecodingHandle");
    CHECK(pLoadMem && pUnloadMem && pCreatePF && pDeletePF && pAggPF && pCleanPF && pOpenDec && pCloseDec, "tdh exports");

    if (pLoadMem && pUnloadMem) {
        CHECK(pLoadMem(na_page, 16) == ERROR_INVALID_PARAMETER, "TdhLoadManifestFromMemory NA");
        /* Minimal valid CRIM header: "CRIM", size=16, maj=3, min=0, count=0 */
        BYTE crim[16] = { 'C','R','I','M', 16,0,0,0, 3,0, 0,0, 0,0,0,0 };
        CHECK(pLoadMem(crim, sizeof(crim)) == ERROR_SUCCESS, "TdhLoadManifestFromMemory valid");
        CHECK(pLoadMem(crim, sizeof(crim)) == ERROR_SUCCESS, "TdhLoadManifestFromMemory dup");
        CHECK(pUnloadMem(crim, sizeof(crim)) == ERROR_SUCCESS, "TdhUnloadManifestFromMemory");
    }
    if (pCreatePF && pDeletePF && pAggPF && pCleanPF) {
        GUID prov = { 0x11112222, 0x3333, 0x4444, { 1,2,3,4,5,6,7,8 } };
        TdhEvDesc_ desc = { 1, 0, 0, 4, 0, 0, 0 };
        WCHAR fn[] = L"FieldA", val[] = L"42";
        TdhPred_ pred = { fn, 0, val };
        CHECK(pCreatePF(&prov, &desc, FALSE, 1, &pred, (void **)ro_page) == ERROR_INVALID_PARAMETER,
              "TdhCreatePayloadFilter RO out");
        void *pf = NULL;
        CHECK(pCreatePF(&prov, &desc, FALSE, 1, &pred, &pf) == ERROR_SUCCESS && pf != NULL,
              "TdhCreatePayloadFilter valid");
        if (pf) {
            CHECK(pAggPF(1, &pf, NULL, (TdhFilterDesc_ *)ro_page) == ERROR_INVALID_PARAMETER,
                  "TdhAggregatePayloadFilters RO out");
            TdhFilterDesc_ agg = { 0, 0, 0 };
            CHECK(pAggPF(1, &pf, NULL, &agg) == ERROR_SUCCESS && agg.Ptr != 0,
                  "TdhAggregatePayloadFilters valid");
            CHECK(pCleanPF(&agg) == ERROR_SUCCESS && agg.Ptr == 0, "TdhCleanupPayloadEventFilterDescriptor");
            CHECK(pDeletePF(&pf) == ERROR_SUCCESS && pf == NULL, "TdhDeletePayloadFilter");
        }
    }
    if (pOpenDec && pCloseDec) {
        CHECK(pOpenDec((HANDLE *)ro_page) == ERROR_INVALID_PARAMETER, "TdhOpenDecodingHandle RO out");
        HANDLE dh = NULL;
        CHECK(pOpenDec(&dh) == ERROR_SUCCESS && dh != NULL, "TdhOpenDecodingHandle valid");
        if (dh) CHECK(pCloseDec(dh) == ERROR_SUCCESS, "TdhCloseDecodingHandle");
    }
    FreeLibrary(htdh);
}

/* ============================================================================
 * 8. d3drm.cpp (H47-AV-07)
 * ============================================================================ */
typedef HRESULT (WINAPI *pD3DRMCreate_t)(IUnknown **);
typedef HRESULT (WINAPI *pCreateMB_t)(void *, void **);
typedef int     (WINAPI *pGetCount_t)(void *);
typedef HRESULT (WINAPI *pAddTris_t)(void *, DWORD, DWORD, DWORD, void *);

static void test_d3drm(void *na_page)
{
    HMODULE hd = LoadLibraryA("d3drm.dll");
    CHECK(hd != NULL, "LoadLibrary d3drm.dll");
    if (!hd) return;

    pD3DRMCreate_t pCreate = (pD3DRMCreate_t)GetProcAddress(hd, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate export");
    if (!pCreate) { FreeLibrary(hd); return; }

    IUnknown *rm = NULL;
    CHECK(pCreate(&rm) == S_OK && rm != NULL, "Direct3DRMCreate");
    if (rm) {
        void **rmvt = *(void ***)rm;
        IUnknown *mb1 = NULL;
        CHECK(((pCreateMB_t)rmvt[6])(rm, (void **)&mb1) == S_OK && mb1 != NULL, "CreateMeshBuilder");
        if (mb1) {
            static const GUID kIID_MB3 = { 0x4516ec82, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
            IUnknown *mb3 = NULL;
            CHECK(IUnknown_QueryInterface(mb1, &kIID_MB3, (void **)&mb3) == S_OK && mb3 != NULL, "QI MeshBuilder3");
            if (mb3) {
                void **vt3 = *(void ***)mb3;
                typedef HRESULT (WINAPI *pCreateMesh_t)(void *, IUnknown **);
                /* Faulting buffer must fail cleanly with E_INVALIDARG and 0 verts */
                CHECK(((pAddTris_t)vt3[64])(mb3, 0, 0, 3, na_page) == E_INVALIDARG, "AddTriangles NA data");
                CHECK(((pGetCount_t)vt3[46])(mb3) == 0, "AddTriangles NA left 0 verts");
                float verts[9] = { 0,0,0, 1,0,0, 0,1,0 };
                CHECK(((pAddTris_t)vt3[64])(mb3, 0, 0, 3, verts) == S_OK, "AddTriangles valid");
                CHECK(((pGetCount_t)vt3[46])(mb3) == 3, "AddTriangles added 3 verts");
                IUnknown *mesh = NULL;
                CHECK(((pCreateMesh_t)vt3[48])(mb3, &mesh) == S_OK && mesh != NULL, "CreateMesh from AddTriangles");
                if (mesh) IUnknown_Release(mesh);
                IUnknown_Release(mb3);
            }
            IUnknown_Release(mb1);
        }
        IUnknown_Release(rm);
    }
    FreeLibrary(hd);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h47_veh);
    void *ro_page = alloc_ro_page();
    void *na_page = alloc_noaccess_page();
    CHECK(ro_page != NULL && na_page != NULL, "guard pages");
    if (!ro_page || !na_page) return 1;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_atom(ro_page, na_page);
    test_combase_ext(ro_page, na_page);
    test_shcore_ext(ro_page);
    test_qwave(ro_page, na_page);
    test_nsi(ro_page, na_page);
    test_fusion();
    test_tdh(ro_page, na_page);
    test_d3drm(na_page);

    CoUninitialize();
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("test_h47_p1_av03_04_05_07_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        puts("TEST_H47_P1_AV03_04_05_07_1440 OK");
        return 0;
    }
    return 1;
}
