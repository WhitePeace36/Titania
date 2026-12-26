/*
 * Regression tests for Hunt-14 dbg/actctx/imagehlp/wer/misc fixes:
 *  1. SIB-MISC-CF-NULLOUT (misc.cpp): DirectSound8/DirectSound ClassFactory::CreateInstance(out=NULL)
 *     returns DSERR_INVALIDPARAM (E_INVALIDARG), while bad non-null out / bad riid return E_POINTER
 *     and SpVoice(out=NULL) still returns E_POINTER; ClassFactory::QueryInterface probes out/riid.
 *  2. H14I-2 (debugapi.cpp): WaitForDebugEvent{,Ex}(NULL / RO ev) fails BEFORE dequeuing debug event
 *     so CREATE_PROCESS_DEBUG_EVENT is preserved and debuggee does not freeze.
 *  3. H14I-9 / DBGBRK-1 (debugapi.cpp): DebugBreakProcess requires PROCESS_CREATE_THREAD on BOTH
 *     real-self and remote process handles (ERROR_ACCESS_DENIED without it).
 *  4. H14I-14 (dbgeng.cpp): DebugClientObj::Release uses UnwindUndo so an SEH unwind in one
 *     callback's Release() still releases remaining registered COM callbacks.
 *  5. H14I-15 (imagehlp.cpp): RemovePrivateCvSymbolicEx enforces DebugSize bounds (rejects OOB
 *     lfo_dir and subsection ranges even when memory past DebugSize is readable).
 *  6. H14I-33 (imagehlp.cpp): MapAndLoad / loaded-image helpers survive file truncation (SIGBUS)
 *     without crashing the process.
 *  7. H14I-16 / H14I-34 (actctx.cpp, dbgeng.cpp, wer.cpp): basic ActCtx/dbgeng/WER probe & roundtrip checks.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. SIB-MISC-CF-NULLOUT (misc.cpp) ---- */
static const GUID kCLSID_DirectSound  = { 0x47d4d946, 0x62e8, 0x11cf, { 0x93,0xbc,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID kCLSID_DirectSound8 = { 0x3901cc3f, 0x84b5, 0x4fa4, { 0xba,0x35,0xaa,0x81,0x72,0xb8,0xa0,0x9b } };
static const GUID kIID_IDirectSound8  = { 0xc50a7e93, 0xf395, 0x4834, { 0x9e,0xf6,0x7f,0xa9,0x9d,0xe5,0x09,0x66 } };
static const GUID kCLSID_SpVoice      = { 0x96749377, 0x3391, 0x11d2, { 0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96 } };

static void test_misc_cf(void)
{
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ds != NULL, "LoadLibrary(dsound.dll) gle=%lu", (unsigned long)GetLastError());
    if (!ds) return;
    typedef HRESULT (WINAPI *gco_t)(const GUID *, const GUID *, void **);
    gco_t gco = (gco_t)GetProcAddress(ds, "DllGetClassObject");
    CHECK(gco != NULL, "GetProcAddress(dsound!DllGetClassObject)");
    if (!gco) { FreeLibrary(ds); return; }

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro) VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    IClassFactory *cf = NULL;
    HRESULT hr = gco(&kCLSID_DirectSound8, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "dsound DllGetClassObject(DS8) hr=0x%lx", (unsigned long)hr);
    if (cf) {
        /* DS8 CreateInstance(out=NULL) MUST return DSERR_INVALIDPARAM (E_INVALIDARG = 0x80070057) */
        hr = cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IDirectSound8, NULL);
        CHECK(hr == E_INVALIDARG, "DS8 CreateInstance(out=NULL) hr=0x%lx want 0x80070057", (unsigned long)hr);

        /* Bad non-null out must return E_POINTER without crashing */
        hr = cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IDirectSound8, (void **)(uintptr_t)0x10);
        CHECK(hr == E_POINTER, "DS8 CreateInstance(out=0x10) hr=0x%lx", (unsigned long)hr);
        if (ro) {
            hr = cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IDirectSound8, (void **)ro);
            CHECK(hr == E_POINTER, "DS8 CreateInstance(out=RO) hr=0x%lx", (unsigned long)hr);
        }

        /* Bad riid must return E_POINTER and clear *out */
        void *obj = (void *)(uintptr_t)0xDEADBEEF;
        hr = cf->lpVtbl->CreateInstance(cf, NULL, NULL, &obj);
        CHECK(hr == E_POINTER && obj == NULL, "DS8 CreateInstance(riid=NULL) hr=0x%lx obj=%p", (unsigned long)hr, obj);

        /* ClassFactory::QueryInterface bad out / bad riid must return E_POINTER without crashing */
        hr = cf->lpVtbl->QueryInterface(cf, &IID_IClassFactory, (void **)(uintptr_t)0x10);
        CHECK(hr == E_POINTER, "CF QI(out=0x10) hr=0x%lx", (unsigned long)hr);
        if (ro) {
            hr = cf->lpVtbl->QueryInterface(cf, &IID_IClassFactory, (void **)ro);
            CHECK(hr == E_POINTER, "CF QI(out=RO) hr=0x%lx", (unsigned long)hr);
        }
        obj = (void *)(uintptr_t)0xDEADBEEF;
        hr = cf->lpVtbl->QueryInterface(cf, (const IID *)(uintptr_t)0x10, &obj);
        CHECK(hr == E_POINTER && obj == NULL, "CF QI(riid=0x10) hr=0x%lx obj=%p", (unsigned long)hr, obj);

        /* Valid CreateInstance succeeds */
        obj = NULL;
        hr = cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IDirectSound8, &obj);
        CHECK(hr == S_OK && obj != NULL, "DS8 CreateInstance(valid) hr=0x%lx", (unsigned long)hr);
        if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        cf->lpVtbl->Release(cf);
    }

    /* CLSID_DirectSound too */
    cf = NULL;
    hr = gco(&kCLSID_DirectSound, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "dsound DllGetClassObject(DS) hr=0x%lx", (unsigned long)hr);
    if (cf) {
        hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUnknown, NULL);
        CHECK(hr == E_INVALIDARG, "DS CreateInstance(out=NULL) hr=0x%lx want 0x80070057", (unsigned long)hr);
        cf->lpVtbl->Release(cf);
    }

    /* Standard class factory (SpVoice) still returns E_POINTER on out=NULL */
    cf = NULL;
    hr = CoGetClassObject(&kCLSID_SpVoice, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(SpVoice) hr=0x%lx", (unsigned long)hr);
    if (cf) {
        hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUnknown, NULL);
        CHECK(hr == E_POINTER, "SpVoice CreateInstance(out=NULL) hr=0x%lx want E_POINTER", (unsigned long)hr);
        cf->lpVtbl->Release(cf);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    FreeLibrary(ds);
}

/* ---- 2. H14I-2: WaitForDebugEvent{,Ex} probe ev BEFORE wait_dbg_obj ---- */
static void test_wait_dbg_probe(const char *self_exe)
{
    typedef BOOL (WINAPI *wfde_ex_t)(LPDEBUG_EVENT, DWORD);
    wfde_ex_t pWaitEx = (wfde_ex_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WaitForDebugEventEx");

    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child_exit", self_exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(DEBUG_ONLY_THIS_PROCESS) gle=%lu", (unsigned long)GetLastError());
    if (!ok) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro) VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    /* Calling WaitForDebugEvent(NULL) and WaitForDebugEventEx(RO) must fail with ERROR_NOACCESS
     * WITHOUT consuming CREATE_PROCESS_DEBUG_EVENT or freezing the debuggee */
    SetLastError(0);
    ok = WaitForDebugEvent(NULL, 2000);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "WaitForDebugEvent(NULL) ok=%d gle=%lu (want 0, 998)", ok, (unsigned long)GetLastError());

    if (pWaitEx && ro) {
        SetLastError(0);
        ok = pWaitEx((LPDEBUG_EVENT)ro, 2000);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "WaitForDebugEventEx(RO) ok=%d gle=%lu (want 0, 998)", ok, (unsigned long)GetLastError());
    }

    /* Now the real CREATE_PROCESS_DEBUG_EVENT MUST still be queued and arrive promptly */
    DEBUG_EVENT ev;
    memset(&ev, 0, sizeof ev);
    ok = WaitForDebugEvent(&ev, 2000);
    CHECK(ok && ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT,
          "WaitForDebugEvent after bad probes ok=%d code=%lu gle=%lu",
          ok, (unsigned long)ev.dwDebugEventCode, (unsigned long)GetLastError());

    BOOL saw_exit = FALSE;
    if (ok) {
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
            CloseHandle(ev.u.CreateProcessInfo.hFile);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        for (int i = 0; i < 200; i++) {
            memset(&ev, 0, sizeof ev);
            if (!WaitForDebugEvent(&ev, 2000)) break;
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
                CloseHandle(ev.u.LoadDll.hFile);
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
                saw_exit = TRUE;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            if (saw_exit) break;
        }
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CHECK(saw_exit, "debuggee exited cleanly after bad WaitForDebugEvent probes");

    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- 3. H14I-9 / DBGBRK-1: DebugBreakProcess PROCESS_CREATE_THREAD check ---- */
static void test_debug_break_access(const char *self_exe)
{
    /* Pseudo-handle to self (not debugged): TRUE */
    CHECK(DebugBreakProcess(GetCurrentProcess()),
          "DebugBreakProcess(GetCurrentProcess()) gle=%lu", (unsigned long)GetLastError());

    /* Invalid handle -> FALSE, ERROR_INVALID_HANDLE */
    SetLastError(0);
    CHECK(!DebugBreakProcess(NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "DebugBreakProcess(NULL) gle=%lu", (unsigned long)GetLastError());

    /* Real handle to SELF without PROCESS_CREATE_THREAD -> FALSE, ERROR_ACCESS_DENIED (Win11 RUN19 DB 9) */
    HANDLE hSelfLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(hSelfLim != NULL, "OpenProcess(self, QUERY_LIMITED) gle=%lu", (unsigned long)GetLastError());
    if (hSelfLim) {
        SetLastError(0);
        BOOL ok = DebugBreakProcess(hSelfLim);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "DebugBreakProcess(self without CREATE_THREAD) ok=%d gle=%lu (want 0, 5)",
              ok, (unsigned long)GetLastError());
        CloseHandle(hSelfLim);
    }

    /* Real handle to REMOTE process without PROCESS_CREATE_THREAD -> FALSE, ERROR_ACCESS_DENIED */
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\h14i_dbg_stop_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hStop = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(hStop != NULL, "CreateEvent stop gle=%lu", (unsigned long)GetLastError());
    if (!hStop) return;

    char cmd[MAX_PATH + 96];
    snprintf(cmd, sizeof cmd, "\"%s\" child_wait %s", self_exe, ev_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(child_wait) gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        HANDLE hRemLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(hRemLim != NULL, "OpenProcess(remote, QUERY_LIMITED) gle=%lu", (unsigned long)GetLastError());
        if (hRemLim) {
            SetLastError(0);
            BOOL b = DebugBreakProcess(hRemLim);
            CHECK(!b && GetLastError() == ERROR_ACCESS_DENIED,
                  "DebugBreakProcess(remote without CREATE_THREAD) ok=%d gle=%lu (want 0, 5)",
                  b, (unsigned long)GetLastError());
            CloseHandle(hRemLim);
        }
        /* Child must still be alive (not crashed by INT3) */
        DWORD w = WaitForSingleObject(pi.hProcess, 50);
        CHECK(w == WAIT_TIMEOUT, "remote child stayed alive after denied DebugBreakProcess (w=%lu)", (unsigned long)w);
        SetEvent(hStop);
        WaitForSingleObject(pi.hProcess, 3000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "remote child exited cleanly ec=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hStop);
}

/* ---- 4. H14I-14: dbgeng obj_release SEH UnwindUndo ---- */
static const GUID kIID_IDebugClient = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
static const GUID kIID_IDebugSymbols = { 0x8c31e98c, 0x983a, 0x48a5, { 0x90,0x16,0x6f,0xe5,0xd6,0x67,0xa9,0x50 } };

typedef struct DbgFakeCb {
    void **vtbl;
    LONG ref;
    int throw_on_zero;
    LONG release_zero_hits;
} DbgFakeCb;

static HRESULT WINAPI cb_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&((DbgFakeCb *)s)->ref);
    return S_OK;
}
static ULONG WINAPI cb_addref(void *s)
{
    return (ULONG)InterlockedIncrement(&((DbgFakeCb *)s)->ref);
}
static ULONG WINAPI cb_release(void *s)
{
    DbgFakeCb *c = (DbgFakeCb *)s;
    LONG r = InterlockedDecrement(&c->ref);
    if (r == 0) {
        InterlockedIncrement(&c->release_zero_hits);
        if (c->throw_on_zero)
            RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI cb_nop(void *s) { (void)s; return S_OK; }
static void *g_cb_vtbl[8] = {
    (void *)cb_qi, (void *)cb_addref, (void *)cb_release,
    (void *)cb_nop, (void *)cb_nop, (void *)cb_nop, (void *)cb_nop, (void *)cb_nop
};

static jmp_buf g_dbg_jmp;
static volatile LONG g_dbg_caught = 0;
static LONG WINAPI dbg_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        InterlockedIncrement(&g_dbg_caught);
        longjmp(g_dbg_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_dbgeng_unwind_and_ver(void)
{
    HMODULE de = LoadLibraryA("dbgeng.dll");
    CHECK(de != NULL, "LoadLibrary(dbgeng.dll) gle=%lu", (unsigned long)GetLastError());
    if (!de) return;
    typedef HRESULT (WINAPI *dcreate_t)(const GUID *, void **);
    dcreate_t pDebugCreate = (dcreate_t)GetProcAddress(de, "DebugCreate");
    CHECK(pDebugCreate != NULL, "GetProcAddress(DebugCreate)");
    if (!pDebugCreate) { FreeLibrary(de); return; }

    void *client = NULL;
    HRESULT hr = pDebugCreate(&kIID_IDebugClient, &client);
    CHECK(hr == S_OK && client != NULL, "DebugCreate hr=0x%lx", (unsigned long)hr);
    if (client) {
        typedef HRESULT (WINAPI *setcb_t)(void *, void *);
        typedef ULONG   (WINAPI *rel_t)(void *);
        void **v = *(void ***)client;

        DbgFakeCb cb1 = { g_cb_vtbl, 0, 1, 0 }; /* input_cb: throws SEH on Release->0 */
        DbgFakeCb cb2 = { g_cb_vtbl, 0, 0, 0 }; /* output_cb: must still be released! */
        CHECK(((setcb_t)v[32])(client, &cb1) == S_OK, "SetInputCallbacks");
        CHECK(((setcb_t)v[34])(client, &cb2) == S_OK, "SetOutputCallbacks");
        CHECK(cb1.ref == 1 && cb2.ref == 1, "cb refs after set: %ld, %ld", (long)cb1.ref, (long)cb2.ref);

        g_dbg_caught = 0;
        PVOID vh = AddVectoredExceptionHandler(1, dbg_veh);
        if (setjmp(g_dbg_jmp) == 0) {
            ((rel_t)v[2])(client);
        }
        RemoveVectoredExceptionHandler(vh);
        CHECK(g_dbg_caught == 1, "dbgeng SEH caught=%ld", (long)g_dbg_caught);
        CHECK(cb1.release_zero_hits == 1, "cb1 released=%ld", (long)cb1.release_zero_hits);
        CHECK(cb2.release_zero_hits == 1 && cb2.ref == 0,
              "H14I-14: cb2 leaked on cb1 SEH unwind (hits=%ld ref=%ld)",
              (long)cb2.release_zero_hits, (long)cb2.ref);
    }

    /* H14I-34 sanity check on sym_GetModuleVersionInformation invalid item */
    client = NULL;
    if (pDebugCreate(&kIID_IDebugClient, &client) == S_OK && client) {
        typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *gmvi_t)(void *, ULONG, uint64_t, const char *, void *, ULONG, ULONG *);
        typedef ULONG   (WINAPI *rel_t)(void *);
        void **cv = *(void ***)client;
        void *syms = NULL;
        if (((qi_t)cv[0])(client, &kIID_IDebugSymbols, &syms) == S_OK && syms) {
            void **sv = *(void ***)syms;
            ULONG vsz = 0;
            hr = ((gmvi_t)sv[52])(syms, 0, 0, NULL, NULL, 0, &vsz);
            CHECK(hr == E_INVALIDARG, "GetModuleVersionInformation(NULL item) hr=0x%lx", (unsigned long)hr);
            ((rel_t)sv[2])(syms);
        }
        ((rel_t)cv[2])(client);
    }
    FreeLibrary(de);
}

/* ---- 5 & 6. H14I-15 & H14I-33 (imagehlp.cpp) ---- */
static void wr16_le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32_le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

typedef struct LOADED_IMAGE_T {
    PSTR ModuleName;
    HANDLE hFile;
    PUCHAR MappedAddress;
    void *FileHeader;
    void *LastRvaSection;
    ULONG NumberOfSections;
    void *Sections;
    ULONG Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    UCHAR Version;
    LIST_ENTRY Links;
    ULONG SizeOfImage;
} LOADED_IMAGE_T;

static void test_imagehlp(const char *self_exe, const char *sigbus_dir)
{
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(ih != NULL, "LoadLibrary(imagehlp.dll) gle=%lu", (unsigned long)GetLastError());
    if (!ih) return;

    typedef BOOL  (WINAPI *rmcv_ex_t)(char *, ULONG, char **, ULONG *);
    typedef BOOL  (WINAPI *mapload_t)(const char *, const char *, LOADED_IMAGE_T *, BOOL, BOOL);
    typedef BOOL  (WINAPI *unmapload_t)(LOADED_IMAGE_T *);
    typedef DWORD (WINAPI *unused_hdr_t)(LOADED_IMAGE_T *, DWORD *);

    rmcv_ex_t    pRmCvEx    = (rmcv_ex_t)GetProcAddress(ih, "RemovePrivateCvSymbolicEx");
    mapload_t    pMapAndLoad = (mapload_t)GetProcAddress(ih, "MapAndLoad");
    unmapload_t  pUnMapAndLoad = (unmapload_t)GetProcAddress(ih, "UnMapAndLoad");
    unused_hdr_t pUnusedHdr = (unused_hdr_t)GetProcAddress(ih, "GetImageUnusedHeaderBytes");
    CHECK(pRmCvEx && pMapAndLoad && pUnMapAndLoad && pUnusedHdr, "imagehlp exports");

    /* H14I-15: RemovePrivateCvSymbolicEx must enforce DebugSize */
    if (pRmCvEx) {
        uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc CV buf");
        if (buf) {
            /* Case A: lfo_dir points to offset 4096 (readable page 1), but DebugSize = 64 */
            memcpy(buf, "NB09", 4);
            wr32_le(buf + 4, 4096);
            /* Valid directory at offset 4096 with 1 public subsection (sst=0x120) at offset 4200, len 16 */
            wr16_le(buf + 4096 + 0, 16);
            wr16_le(buf + 4096 + 2, 12);
            wr32_le(buf + 4096 + 4, 1);
            wr16_le(buf + 4096 + 16 + 0, 0x120); /* public subsection */
            wr16_le(buf + 4096 + 16 + 2, 1);
            wr32_le(buf + 4096 + 16 + 4, 4200);
            wr32_le(buf + 4096 + 16 + 8, 16);
            memset(buf + 4200, 0xAA, 16);

            char *out_data = (char *)(uintptr_t)0x1;
            ULONG out_sz = 999;
            BOOL ok = pRmCvEx((char *)buf, 64, &out_data, &out_sz);
            CHECK(!ok && out_data == NULL && out_sz == 0,
                  "H14I-15 Case A (lfo_dir > DebugSize): ok=%d out=%p sz=%lu", ok, (void *)out_data, (unsigned long)out_sz);
            if (out_data && out_data != (char *)(uintptr_t)0x1) VirtualFree(out_data, 0, MEM_RELEASE);

            /* Case B: directory inside DebugSize, but subsection payload extends past DebugSize */
            memset(buf, 0, 8192);
            memcpy(buf, "NB11", 4);
            wr32_le(buf + 4, 8);
            wr16_le(buf + 8 + 0, 16);
            wr16_le(buf + 8 + 2, 12);
            wr32_le(buf + 8 + 4, 1);
            wr16_le(buf + 8 + 16 + 0, 0x120);
            wr16_le(buf + 8 + 16 + 2, 1);
            wr32_le(buf + 8 + 16 + 4, 64);  /* payload at 64..96 */
            wr32_le(buf + 8 + 16 + 8, 32);
            out_data = (char *)(uintptr_t)0x1;
            out_sz = 999;
            ok = pRmCvEx((char *)buf, 80, &out_data, &out_sz); /* DebugSize=80 < 64+32=96 */
            CHECK(!ok && out_data == NULL && out_sz == 0,
                  "H14I-15 Case B (subsec past DebugSize): ok=%d out=%p sz=%lu", ok, (void *)out_data, (unsigned long)out_sz);
            if (out_data && out_data != (char *)(uintptr_t)0x1) VirtualFree(out_data, 0, MEM_RELEASE);

            /* Case C: DebugSize < 8 rejected */
            ok = pRmCvEx((char *)buf, 4, &out_data, &out_sz);
            CHECK(!ok && out_data == NULL && out_sz == 0, "H14I-15 Case C (DebugSize=4): ok=%d", ok);

            /* Case D: Valid blob strictly within DebugSize=96 succeeds */
            ok = pRmCvEx((char *)buf, 96, &out_data, &out_sz);
            CHECK(ok && out_data != NULL && out_sz > 0,
                  "H14I-15 Case D (valid within DebugSize=96): ok=%d out=%p sz=%lu", ok, (void *)out_data, (unsigned long)out_sz);
            if (out_data) VirtualFree(out_data, 0, MEM_RELEASE);

            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    /* H14I-33: SIGBUS protection when mapped PE file is externally truncated while mapped */
    if (pMapAndLoad && pUnMapAndLoad && pUnusedHdr) {
        char tmp_pe[MAX_PATH], go_file[MAX_PATH], done_file[MAX_PATH];
        BOOL use_ext_trunc = FALSE;
        if (sigbus_dir && sigbus_dir[0]) {
            snprintf(tmp_pe, sizeof tmp_pe, "%s\\pe.exe", sigbus_dir);
            snprintf(go_file, sizeof go_file, "%s\\go", sigbus_dir);
            snprintf(done_file, sizeof done_file, "%s\\done", sigbus_dir);
            use_ext_trunc = TRUE;
        } else {
            char tmp_dir[MAX_PATH];
            tmp_pe[0] = 0;
            if (GetTempPathA(sizeof tmp_dir, tmp_dir))
                GetTempFileNameA(tmp_dir, "ihp", 0, tmp_pe);
        }
        if (tmp_pe[0] && CopyFileA(self_exe, tmp_pe, FALSE)) {
            LOADED_IMAGE_T li;
            memset(&li, 0, sizeof li);
            BOOL ok = pMapAndLoad(tmp_pe, NULL, &li, FALSE, TRUE);
            CHECK(ok && li.MappedAddress != NULL, "MapAndLoad(tmp_pe) ok=%d gle=%lu", ok, (unsigned long)GetLastError());
            if (ok) {
                /* Baseline: valid mapped PE succeeds */
                DWORD unused = 0;
                DWORD off0 = pUnusedHdr(&li, &unused);
                CHECK(off0 > 0, "GetImageUnusedHeaderBytes(valid) off=%lu", (unsigned long)off0);

                if (use_ext_trunc) {
                    /* Trigger real external POSIX truncation (SIGBUS on raw mapped page deref) */
                    HANDLE hgo = CreateFileA(go_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hgo != INVALID_HANDLE_VALUE) CloseHandle(hgo);
                    BOOL got_done = FALSE;
                    for (int i = 0; i < 200; i++) {
                        if (GetFileAttributesA(done_file) != INVALID_FILE_ATTRIBUTES) { got_done = TRUE; break; }
                        Sleep(10);
                    }
                    CHECK(got_done, "external truncate handshake completed");
                    if (got_done) {
                        unused = 0x1234;
                        DWORD ret = pUnusedHdr(&li, &unused);
                        CHECK(ret == 0 && unused == 0,
                              "H14I-33 GetImageUnusedHeaderBytes on SIGBUS truncated map ret=%lu unused=%lu",
                              (unsigned long)ret, (unsigned long)unused);
                    }
                } else {
                    DWORD oldp = 0;
                    if (VirtualProtect(li.MappedAddress, 4096, PAGE_NOACCESS, &oldp)) {
                        unused = 0x1234;
                        DWORD ret = pUnusedHdr(&li, &unused);
                        CHECK(ret == 0 && unused == 0,
                              "H14I-33 GetImageUnusedHeaderBytes on NOACCESS map ret=%lu unused=%lu",
                              (unsigned long)ret, (unsigned long)unused);
                        VirtualProtect(li.MappedAddress, 4096, oldp, &oldp);
                    }
                }
                pUnMapAndLoad(&li);
            }
            if (!use_ext_trunc) DeleteFileA(tmp_pe);
        }
    }

    FreeLibrary(ih);
}

/* ---- 7. ActCtx + WER sanity checks (H14I-16 / H14I-31 / H14I-34) ---- */
static void test_actctx_and_wer(void)
{
    /* CreateActCtxW/A bad lpSource pointer -> ERROR_NOACCESS (998) */
    ACTCTXW acw;
    memset(&acw, 0, sizeof acw);
    acw.cbSize = sizeof acw;
    acw.lpSource = (LPCWSTR)(uintptr_t)0x10;
    SetLastError(0);
    HANDLE h = CreateActCtxW(&acw);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateActCtxW(bad lpSource) h=%p gle=%lu", h, (unsigned long)GetLastError());

    ACTCTXA aca;
    memset(&aca, 0, sizeof aca);
    aca.cbSize = sizeof aca;
    aca.lpSource = (LPCSTR)(uintptr_t)0x10;
    SetLastError(0);
    h = CreateActCtxA(&aca);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateActCtxA(bad lpSource) h=%p gle=%lu", h, (unsigned long)GetLastError());

    /* Valid manifest file roundtrip via CreateActCtxA + QueryActCtxSettingsW */
    char tmp_dir[MAX_PATH], tmp_man[MAX_PATH];
    if (GetTempPathA(sizeof tmp_dir, tmp_dir) && GetTempFileNameA(tmp_dir, "acx", 0, tmp_man)) {
        const char *xml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
            "<application xmlns=\"urn:schemas-microsoft-com:asm.v3\">"
            "<windowsSettings><dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware></windowsSettings>"
            "</application></assembly>";
        HANDLE hf = CreateFileA(tmp_man, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(hf, xml, (DWORD)strlen(xml), &bw, NULL);
            CloseHandle(hf);
            memset(&aca, 0, sizeof aca);
            aca.cbSize = sizeof aca;
            aca.lpSource = tmp_man;
            h = CreateActCtxA(&aca);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxA(valid) gle=%lu", (unsigned long)GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                typedef BOOL (WINAPI *qset_t)(DWORD, HANDLE, LPCWSTR, LPCWSTR, LPWSTR, SIZE_T, SIZE_T *);
                qset_t pQSet = (qset_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryActCtxSettingsW");
                if (pQSet) {
                    WCHAR val[32] = { 0 };
                    SIZE_T written = 0;
                    BOOL ok = pQSet(0, h, NULL, L"dpiAware", val, 32, &written);
                    CHECK(ok && wcscmp(val, L"true") == 0, "QueryActCtxSettingsW(dpiAware) ok=%d", ok);
                }
                ReleaseActCtx(h);
            }
        }
        DeleteFileA(tmp_man);
    }

    /* WER basic roundtrip (alloc_wer_string / open_wer_store / WerReportCreate) */
    HMODULE wer = LoadLibraryA("wer.dll");
    if (wer) {
        typedef HRESULT (WINAPI *wcreate_t)(LPCWSTR, int, void *, HANDLE *);
        typedef HRESULT (WINAPI *wclose_t)(HANDLE);
        typedef HRESULT (WINAPI *wopen_t)(DWORD, HANDLE *);
        typedef HRESULT (WINAPI *wsclose_t)(HANDLE);
        wcreate_t pCreate = (wcreate_t)GetProcAddress(wer, "WerReportCreate");
        wclose_t  pClose  = (wclose_t)GetProcAddress(wer, "WerReportCloseHandle");
        wopen_t   pOpen   = (wopen_t)GetProcAddress(wer, "WerpOpenUserQueue");
        wsclose_t pSClose = (wsclose_t)GetProcAddress(wer, "WerpCloseStore");
        if (pCreate && pClose) {
            HANDLE hrp = NULL;
            HRESULT hr = pCreate(L"TestH14I", 1, NULL, &hrp);
            CHECK(hr == S_OK && hrp != NULL, "WerReportCreate hr=0x%lx", (unsigned long)hr);
            if (hrp) pClose(hrp);
        }
        if (pOpen && pSClose) {
            HANDLE hst = NULL;
            HRESULT hr = pOpen(0, &hst);
            CHECK(hr == S_OK && hst != NULL, "WerpOpenUserQueue hr=0x%lx", (unsigned long)hr);
            if (hst) pSClose(hst);
        }
        FreeLibrary(wer);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child_exit") == 0) {
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "child_wait") == 0) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev) {
            WaitForSingleObject(ev, 5000);
            CloseHandle(ev);
        }
        return 0;
    }

    char self_exe[MAX_PATH];
    GetModuleFileNameA(NULL, self_exe, sizeof self_exe);

    const char *sigbus_dir = (argc >= 2) ? argv[1] : NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_misc_cf();
    test_wait_dbg_probe(self_exe);
    test_debug_break_access(self_exe);
    test_dbgeng_unwind_and_ver();
    test_imagehlp(self_exe, sigbus_dir);
    test_actctx_and_wer();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H14I_DBG_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H14I_DBG_1440 OK\n");
    return 0;
}
