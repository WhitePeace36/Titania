/*
 * Regression tests for Phase 2 Wave 2S (w1440-p2-com-notimpl-w6):
 *   1. Part 1 i386 polish:
 *      - PEB64.NtGlobalFlag (0x0BC) mirrored with 0x70 under DEBUG_PROCESS (i386)
 *      - NtSetInformationProcess(ProcessInstrumentationCallback = 40) dual-arch Win11 length parity
 *   2. Part 2 Deep COM E_NOTIMPL burn-down across 5 files:
 *      - src/shdocvw.cpp: InternetShortcut IPropertyStorage/IPropertySetStorage/IShellLink,
 *        CUrlHistory (AddUrl/QueryUrl/EnumUrls/BindToObject/DeleteUrl/ClearHistory),
 *        FolderShortcut (InitializeEx/GetFolderTargetInfo + IShellFolder delegation)
 *      - src/dshow_render.cpp: IBasicAudio/IVideoWindow/IBasicVideo IDispatch (GetIDsOfNames/Invoke),
 *        EVR IMFVideoDisplayControl (SetFullscreen/GetFullscreen, SetRenderingPrefs/GetRenderingPrefs),
 *        VMR9 IAMVideoAccelerator & IAMCertifiedOutputProtection state/pointer checks
 *      - src/dshow_classes.cpp: DeviceMoniker (ComposeWith/GetTimeOfLastChange/RelativePathTo),
 *        WMP (ITypeInfo::GetTypeComp/GetMops/GetContainingTypeLib, IOleInPlaceObject::ContextSensitiveHelp/
 *        ReactivateAndUndo, IOleObject::SetMoniker/GetMoniker/InitFromData/EnumVerbs/Advise/Unadvise/EnumAdvise),
 *        amstream IStreamSample::Update APC path
 *      - src/richedit.cpp: TOM ITypeInfo (GetTypeComp/GetDocumentation/GetMops/GetDllEntry),
 *        ITextDocument/ITextRange/ITextFont/ITextPara IDispatch, ITextStoryRanges, AttachMsgFilter,
 *        IOleClientSite/IOleInPlaceSite, IRichEditOle::ConvertObject/ActivateAs
 *      - src/urlmon.cpp: QueryAssociations, HlinkSimpleNavigateToMoniker fallback bind
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <ocidl.h>
#include <olectl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlguid.h>
#include <intshcut.h>
#include <urlhist.h>
#include <urlmon.h>
#include <richedit.h>
#include <richole.h>
#include <initguid.h>
#include <dshow.h>
#include <stdio.h>
#include <stdint.h>
#include "own_exit.h"
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Minimal COM interface definitions not always in MinGW headers ---- */

typedef struct T_IMockUnk {
    IUnknown iface;
    LONG refs;
    LONG bind_calls;
} T_IMockUnk;

static HRESULT WINAPI mock_unk_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = s; IUnknown_AddRef(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_unk_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((T_IMockUnk *)s)->refs); }
static ULONG WINAPI mock_unk_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((T_IMockUnk *)s)->refs); }
static IUnknownVtbl g_mock_unk_vtbl = { mock_unk_qi, mock_unk_addref, mock_unk_rel };

/* Custom minimal IMoniker for HlinkSimpleNavigateToMoniker test */
typedef struct T_MockMoniker {
    IMoniker iface;
    LONG refs;
    LONG bind_calls;
} T_MockMoniker;

static HRESULT WINAPI mmk_qi(IMoniker *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) {
        *out = s;
        InterlockedIncrement(&((T_MockMoniker *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mmk_addref(IMoniker *s) { return (ULONG)InterlockedIncrement(&((T_MockMoniker *)s)->refs); }
static ULONG WINAPI mmk_rel(IMoniker *s) { return (ULONG)InterlockedDecrement(&((T_MockMoniker *)s)->refs); }
static HRESULT WINAPI mmk_gclsid(IMoniker *s, CLSID *c) { (void)s; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mmk_dirty(IMoniker *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI mmk_load(IMoniker *s, IStream *st) { (void)s; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI mmk_save(IMoniker *s, IStream *st, BOOL c) { (void)s; (void)st; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mmk_sz(IMoniker *s, ULARGE_INTEGER *u) { (void)s; if (u) u->QuadPart = 0; return S_OK; }
static HRESULT WINAPI mmk_bindobj(IMoniker *s, IBindCtx *pbc, IMoniker *left, REFIID riid, void **out)
{
    T_MockMoniker *m = (T_MockMoniker *)s;
    (void)pbc; (void)left; (void)riid;
    InterlockedIncrement(&m->bind_calls);
    if (out) { *out = s; InterlockedIncrement(&m->refs); }
    return S_OK;
}
static HRESULT WINAPI mmk_stub(IMoniker *s) { (void)s; return E_NOTIMPL; }
static IMonikerVtbl g_mmk_vtbl = {
    mmk_qi, mmk_addref, mmk_rel, mmk_gclsid, mmk_dirty, mmk_load, mmk_save, mmk_sz,
    mmk_bindobj,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub
};

static HRESULT WINAPI mmk_bindobj_badret(IMoniker *s, IBindCtx *pbc, IMoniker *left, REFIID riid, void **out)
{
    T_MockMoniker *m = (T_MockMoniker *)s;
    (void)pbc; (void)left; (void)riid;
    InterlockedIncrement(&m->bind_calls);
    if (out) *out = (void *)(uintptr_t)0xdeadbeefu;
    return S_OK;
}
static IMonikerVtbl g_mmk_badret_vtbl = {
    mmk_qi, mmk_addref, mmk_rel, mmk_gclsid, mmk_dirty, mmk_load, mmk_save, mmk_sz,
    mmk_bindobj_badret,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub
};

/* Re-entrant IUnknown whose AddRef destroys a RichEdit HWND (pins Finding 2 tom_pin/detach) */
typedef struct T_DestroyOnAddRef {
    IUnknown iface;
    LONG refs;
    HWND target_hwnd;
} T_DestroyOnAddRef;
static HRESULT WINAPI doa_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = s; InterlockedIncrement(&((T_DestroyOnAddRef *)s)->refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI doa_addref(IUnknown *s)
{
    T_DestroyOnAddRef *d = (T_DestroyOnAddRef *)s;
    ULONG r = (ULONG)InterlockedIncrement(&d->refs);
    if (d->target_hwnd) {
        HWND h = d->target_hwnd;
        d->target_hwnd = NULL;
        DestroyWindow(h);
    }
    return r;
}
static ULONG WINAPI doa_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((T_DestroyOnAddRef *)s)->refs); }
static IUnknownVtbl g_doa_vtbl = { doa_qi, doa_addref, doa_rel };

/* Fake COM object with NULL AddRef slot (pins Finding 2 strict vtable slot probe) */
static void *g_null_addref_vtbl[23] = { (void *)mock_unk_qi, NULL, (void *)mock_unk_rel };
static void *g_null_slot22_vtbl[23] = {
    (void *)mmk_qi, (void *)mmk_addref, (void *)mmk_rel, (void *)mmk_gclsid, (void *)mmk_dirty,
    (void *)mmk_load, (void *)mmk_save, (void *)mmk_sz, (void *)mmk_bindobj,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, NULL
};

/* ---- Part 1a: DEBUG_PROCESS PEB64.NtGlobalFlag check ---- */
static int run_debuggee_check(void)
{
    uint32_t gflags32 = 0;
#ifdef _WIN64
    uint8_t *peb = (uint8_t *)__readgsqword(0x60);
    gflags32 = *(volatile uint32_t *)(peb + 0x0BC);
    if ((gflags32 & 0x70u) != 0x70u) return 11;
    return 42;
#else
    uint8_t *teb32 = (uint8_t *)__readfsdword(0x18);
    uint8_t *peb32 = (uint8_t *)__readfsdword(0x30);
    gflags32 = *(volatile uint32_t *)(peb32 + 0x068);
    if ((gflags32 & 0x70u) != 0x70u) return 11;
    uint8_t *teb64 = teb32 - 0x2000;
    uint64_t peb64_addr = *(volatile uint64_t *)(teb64 + 0x60);
    if (!peb64_addr || peb64_addr > 0xFFFFFFFFull) return 12;
    uint32_t gflags64 = *(volatile uint32_t *)((uint8_t *)(uintptr_t)peb64_addr + 0x0BC);
    if ((gflags64 & 0x70u) != 0x70u) return 13;
    return 42;
#endif
}

#ifndef _WIN64
static int callback_child(int len)
{
    LONG (WINAPI *pSIP)(HANDLE, int, void *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationProcess");
    BYTE nbuf[12];
    memset(nbuf, 0, sizeof(nbuf));
    *(void **)(nbuf + 0) = (void *)(uintptr_t)0x12345678u;   /* the callback (WoW64 reads the first DWORD, whatever the length) */
    *(void **)(nbuf + 8) = (void *)(uintptr_t)0x12345678u;
    if (len == 4) return pSIP(GetCurrentProcess(), 40, nbuf, 4) ? 1 : 2;
    CHECK(pSIP(GetCurrentProcess(), 40, nbuf, 12) == (LONG)0xC00000BB, "i386 cls=40 len=12 non-NULL");   /* not recorded: main's answer */
    return g_fail;
}
#endif
static void test_part1_debug_peb64_and_instrcb(void)
{
    /* 1a: PEB64.NtGlobalFlag under DEBUG_PROCESS */
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" --debuggee", exe);
    SetEnvironmentVariableA("_NO_DEBUG_HEAP", NULL);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS,
                             NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(DEBUG_PROCESS) gle=%lu", GetLastError());
    if (ok) {
        DWORD exit_code = 0;
        for (int iter = 0; iter < 512; iter++) {
            DEBUG_EVENT ev;
            memset(&ev, 0, sizeof(ev));
            if (!WaitForDebugEvent(&ev, 5000)) break;
            DWORD cont = DBG_CONTINUE;
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT &&
                ev.u.Exception.ExceptionRecord.ExceptionCode != 0x4000001Fu)
                cont = DBG_EXCEPTION_NOT_HANDLED;
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                exit_code = ev.u.ExitProcess.dwExitCode;
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
                break;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
        }
        WaitForSingleObject(pi.hProcess, 5000);
        if (!exit_code) GetExitCodeProcess(pi.hProcess, &exit_code);
        CHECK(exit_code == 42, "debuggee PEB/PEB64.NtGlobalFlag exit=%lu (want 42)", (unsigned long)exit_code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* 1b: ProcessInstrumentationCallback (cls=40) */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *NtSIP_t)(HANDLE, int, void *, ULONG);
    NtSIP_t pSIP = (NtSIP_t)GetProcAddress(nt, "NtSetInformationProcess");
    CHECK(pSIP != NULL, "NtSetInformationProcess resolved");
    if (pSIP) {
        BYTE zbuf[32];
        memset(zbuf, 0, sizeof(zbuf));
#ifdef _WIN64
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 4) == (LONG)0xC0000004, "x64 cls=40 len=4");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 8) == 0, "x64 cls=40 len=8");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 16) == 0, "x64 cls=40 len=16");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 24) == (LONG)0xC0000004, "x64 cls=40 len=24");
#else
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 2) == (LONG)0xC0000004, "i386 cls=40 len=2");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 8) == 0, "i386 cls=40 len=8");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 11) == 0, "i386 cls=40 len=11");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 13) == 0, "i386 cls=40 len=13");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 16) == 0, "i386 cls=40 len=16");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 24) == 0, "i386 cls=40 len=24");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 4) == 0, "i386 cls=40 len=4 NULL");
        CHECK(pSIP(GetCurrentProcess(), 40, zbuf, 12) == 0, "i386 cls=40 len=12 NULL");
        /* an address that is no code is taken and called: the process ends (Windows 11 26100: own-tests of this program, run5 and
         * run6 x86; sweep215 cb32.callback.instrcb_1290.pointer.length_4). A process of its own, callback_child */
        CHECK(own_exit("--callback4") == 0xC0000005, "i386 cls=40 len=4 non-NULL");
        CHECK(own_exit("--callback12") == 0, "i386 cls=40 len=12 non-NULL (the check is in the child)");
#endif
    }
}

/* ---- Part 2a: shdocvw (InternetShortcut, CUrlHistory, FolderShortcut) ---- */
static void test_part2_shdocvw(void)
{
    /* 1. InternetShortcut: IPropertySetStorage / IPropertyStorage / IShellLinkW/A */
    IUniformResourceLocatorW *url = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IUniformResourceLocatorW, (void **)&url);
    CHECK(SUCCEEDED(hr) && url != NULL, "CLSID_InternetShortcut hr=%#lx", (unsigned long)hr);
    if (url) {
        CHECK(SUCCEEDED(url->lpVtbl->SetURL(url, L"https://example.org/w6", 0)), "SetURL");
        IPropertySetStorage *pss = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)url, &IID_IPropertySetStorage, (void **)&pss);
        CHECK(SUCCEEDED(hr) && pss, "QI IPropertySetStorage hr=%#lx", (unsigned long)hr);
        if (pss) {
            static const GUID kFMTID_Intshcut = { 0x000214a0, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            IPropertyStorage *ps = NULL;
            hr = IPropertySetStorage_Open(pss, &kFMTID_Intshcut, STGM_READWRITE, &ps);
            CHECK(SUCCEEDED(hr) && ps, "IPropertySetStorage::Open hr=%#lx", (unsigned long)hr);
            if (ps) {
                PROPID pid = 2;
                LPOLESTR wname = (LPOLESTR)L"ShortcutUrl";
                LPOLESTR rname = NULL;
                CHECK(IPropertyStorage_WritePropertyNames(ps, 1, &pid, &wname) == S_OK, "WritePropertyNames");
                CHECK(IPropertyStorage_ReadPropertyNames(ps, 1, &pid, &rname) == S_OK && rname && wcscmp(rname, L"ShortcutUrl") == 0,
                      "ReadPropertyNames");
                if (rname) CoTaskMemFree(rname);
                FILETIME ct = { 10, 20 }, at = { 30, 40 }, mt = { 50, 60 };
                CHECK(IPropertyStorage_SetTimes(ps, &ct, &at, &mt) == S_OK, "SetTimes");
                STATPROPSETSTG st;
                memset(&st, 0, sizeof(st));
                CHECK(IPropertyStorage_Stat(ps, &st) == S_OK && st.ctime.dwLowDateTime == 10 &&
                      st.atime.dwLowDateTime == 30 && st.mtime.dwLowDateTime == 50, "Stat times");
                IEnumSTATPROPSTG *en = NULL;
                CHECK(IPropertyStorage_Enum(ps, &en) == S_OK && en != NULL, "IPropertyStorage::Enum");
                if (en) {
                    STATPROPSTG item;
                    ULONG got = 0;
                    memset(&item, 0, sizeof(item));
                    CHECK(IEnumSTATPROPSTG_Next(en, 1, &item, &got) == S_OK && got == 1 && item.propid == 2, "Enum propid=2");
                    if (item.lpwstrName) CoTaskMemFree(item.lpwstrName);
                    IEnumSTATPROPSTG_Release(en);
                }
                CHECK(IPropertyStorage_DeletePropertyNames(ps, 1, &pid) == S_OK, "DeletePropertyNames");
                rname = (LPOLESTR)0x1;
                CHECK(IPropertyStorage_ReadPropertyNames(ps, 1, &pid, &rname) == S_FALSE && rname == NULL, "Read after Delete");
                IPropertyStorage_Release(ps);
            }
            IEnumSTATPROPSETSTG *psen = NULL;
            CHECK(IPropertySetStorage_Enum(pss, &psen) == S_OK && psen != NULL, "IPropertySetStorage::Enum");
            if (psen) {
                STATPROPSETSTG item;
                ULONG got = 0;
                CHECK(IEnumSTATPROPSETSTG_Next(psen, 1, &item, &got) == S_OK && got == 1, "Enum prop sets");
                IEnumSTATPROPSETSTG_Release(psen);
            }
            CHECK(IPropertySetStorage_Delete(pss, &kFMTID_Intshcut) == S_OK, "IPropertySetStorage::Delete");
            IPropertySetStorage_Release(pss);
        }
        IShellLinkW *slw = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)url, &IID_IShellLinkW, (void **)&slw)) && slw) {
            CHECK(IShellLinkW_SetRelativePath(slw, L"rel\\path", 0) == S_OK, "IShellLinkW::SetRelativePath");
            CHECK(IShellLinkW_SetIDList(slw, NULL) == S_OK, "IShellLinkW::SetIDList(NULL)");
            IShellLinkW_Release(slw);
        }
        IShellLinkA *sla = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)url, &IID_IShellLinkA, (void **)&sla)) && sla) {
            CHECK(IShellLinkA_SetRelativePath(sla, "rel\\path", 0) == S_OK, "IShellLinkA::SetRelativePath");
            IShellLinkA_Release(sla);
        }
        IUnknown_Release((IUnknown *)url);
    }

    /* 2. CUrlHistory */
    static const CLSID kCLSID_CUrlHistory = { 0x3c374a40, 0xbae4, 0x11cf, { 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee } };
    static const IID kIID_IUrlHistoryStg2 = { 0xafa0dc11, 0xc313, 0x11d0, { 0x83, 0x1a, 0x00, 0xc0, 0x4f, 0xd5, 0xae, 0x38 } };
    IUrlHistoryStg2 *uh = NULL;
    hr = CoCreateInstance(&kCLSID_CUrlHistory, NULL, CLSCTX_INPROC_SERVER, &kIID_IUrlHistoryStg2, (void **)&uh);
    CHECK(SUCCEEDED(hr) && uh != NULL, "CLSID_CUrlHistory hr=%#lx", (unsigned long)hr);
    if (uh) {
        CHECK(IUrlHistoryStg2_AddUrl(uh, L"https://titania.test/a", L"Title A", 0) == S_OK, "AddUrl A");
        CHECK(IUrlHistoryStg2_AddUrl(uh, L"https://titania.test/b", L"Title B", 0) == S_OK, "AddUrl B");
        STATURL su;
        memset(&su, 0, sizeof(su));
        su.cbSize = sizeof(su);
        CHECK(IUrlHistoryStg2_QueryUrl(uh, L"https://titania.test/a", 0, &su) == S_OK &&
              su.pwcsUrl && wcscmp(su.pwcsUrl, L"https://titania.test/a") == 0 &&
              su.pwcsTitle && wcscmp(su.pwcsTitle, L"Title A") == 0, "QueryUrl A");
        if (su.pwcsUrl) CoTaskMemFree(su.pwcsUrl);
        if (su.pwcsTitle) CoTaskMemFree(su.pwcsTitle);

        IEnumSTATURL *eu = NULL;
        CHECK(IUrlHistoryStg2_EnumUrls(uh, &eu) == S_OK && eu != NULL, "EnumUrls");
        if (eu) {
            STATURL arr[2];
            ULONG got = 0;
            memset(arr, 0, sizeof(arr));
            CHECK(IEnumSTATURL_Next(eu, 2, arr, &got) == S_OK && got == 2, "IEnumSTATURL::Next got=%lu", (unsigned long)got);
            for (ULONG i = 0; i < got; i++) {
                if (arr[i].pwcsUrl) CoTaskMemFree(arr[i].pwcsUrl);
                if (arr[i].pwcsTitle) CoTaskMemFree(arr[i].pwcsTitle);
            }
            CHECK(IEnumSTATURL_Reset(eu) == S_OK, "IEnumSTATURL::Reset");
            CHECK(IEnumSTATURL_SetFilter(eu, L"https://titania.test/b", 0) == S_OK, "IEnumSTATURL::SetFilter");
            memset(arr, 0, sizeof(arr));
            got = 0;
            CHECK(IEnumSTATURL_Next(eu, 2, arr, &got) == S_FALSE && got == 1, "IEnumSTATURL filtered got=%lu", (unsigned long)got);
            if (got && arr[0].pwcsUrl) CoTaskMemFree(arr[0].pwcsUrl);
            if (got && arr[0].pwcsTitle) CoTaskMemFree(arr[0].pwcsTitle);
            IEnumSTATURL_Release(eu);
        }

        IMoniker *mk = NULL;
        CHECK(IUrlHistoryStg2_BindToObject(uh, L"https://titania.test/a", &IID_IMoniker, (void **)&mk) == S_OK && mk != NULL,
              "IUrlHistoryStg2::BindToObject(IID_IMoniker)");
        if (mk) IMoniker_Release(mk);

        CHECK(IUrlHistoryStg2_DeleteUrl(uh, L"https://titania.test/a", 0) == S_OK, "DeleteUrl A");
        CHECK(IUrlHistoryStg2_QueryUrl(uh, L"https://titania.test/a", 0, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
              "QueryUrl deleted");
        CHECK(IUrlHistoryStg2_ClearHistory(uh) == S_OK, "ClearHistory");
        CHECK(IUrlHistoryStg2_QueryUrl(uh, L"https://titania.test/b", 0, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
              "QueryUrl cleared");
        IUrlHistoryStg2_Release(uh);
    }

    /* 3. FolderShortcut (via shdocvw!DllGetClassObject to exercise shdocvw.cpp FolderShortcutObj directly) */
    static const CLSID kCLSID_FolderShortcut = { 0x0afaced1, 0xe828, 0x11d1, { 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d } };
    IShellFolder *fsf = NULL;
    HMODULE hshdoc = LoadLibraryA("shdocvw.dll");
    if (hshdoc) {
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        dgco_t pDGCO = (dgco_t)GetProcAddress(hshdoc, "DllGetClassObject");
        IClassFactory *cf = NULL;
        if (pDGCO && SUCCEEDED(pDGCO(&kCLSID_FolderShortcut, &IID_IClassFactory, (void **)&cf)) && cf) {
            hr = IClassFactory_CreateInstance(cf, NULL, &IID_IShellFolder, (void **)&fsf);
            IClassFactory_Release(cf);
        }
    }
    CHECK(SUCCEEDED(hr) && fsf != NULL, "shdocvw CLSID_FolderShortcut hr=%#lx", (unsigned long)hr);
    if (fsf) {
        IPersistFolder3 *pf3 = NULL;
        hr = IShellFolder_QueryInterface(fsf, &IID_IPersistFolder3, (void **)&pf3);
        CHECK(SUCCEEDED(hr) && pf3 != NULL, "QI IPersistFolder3");
        if (pf3) {
            BYTE empty_pidl[2] = { 0, 0 };
            PERSIST_FOLDER_TARGET_INFO ti, ti_out;
            memset(&ti, 0, sizeof(ti));
            memset(&ti_out, 0, sizeof(ti_out));
            lstrcpyW(ti.szTargetParsingName, L"C:\\");
            ti.dwAttributes = FILE_ATTRIBUTE_DIRECTORY;
            ti.csidl = CSIDL_DRIVES;
            CHECK(IPersistFolder3_InitializeEx(pf3, NULL, (LPCITEMIDLIST)empty_pidl, &ti) == S_OK, "InitializeEx");
            CHECK(IPersistFolder3_GetFolderTargetInfo(pf3, &ti_out) == S_OK &&
                  wcscmp(ti_out.szTargetParsingName, L"C:\\") == 0 &&
                  ti_out.dwAttributes == FILE_ATTRIBUTE_DIRECTORY &&
                  ti_out.csidl == CSIDL_DRIVES, "GetFolderTargetInfo");
            if (ti_out.pidlTargetFolder) CoTaskMemFree(ti_out.pidlTargetFolder);

            /* Finding 7: invalid ppfti must NOT partially mutate pidl_ */
            BYTE pidl2[6] = { 4, 0, 0xAA, 0xBB, 0, 0 };
            CHECK(IPersistFolder3_InitializeEx(pf3, NULL, (LPCITEMIDLIST)pidl2, (const PERSIST_FOLDER_TARGET_INFO *)(uintptr_t)0xdeadbeefu) == E_INVALIDARG,
                  "InitializeEx bad ppfti -> E_INVALIDARG");
            LPITEMIDLIST cur_pidl = NULL;
            CHECK(IPersistFolder3_GetCurFolder(pf3, &cur_pidl) == S_OK && cur_pidl && cur_pidl->mkid.cb == 0,
                  "InitializeEx bad ppfti preserved prior pidl_");
            if (cur_pidl) CoTaskMemFree(cur_pidl);

            IEnumIDList *eil = NULL;
            hr = IShellFolder_EnumObjects(fsf, NULL, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &eil);
            CHECK(hr != E_NOTIMPL, "FolderShortcut::EnumObjects hr=%#lx (not E_NOTIMPL)", (unsigned long)hr);
            if (eil) IEnumIDList_Release(eil);
            IPersistFolder3_Release(pf3);
        }
        IShellFolder_Release(fsf);
    }
}

/* ---- Part 2b: dshow_render (IDispatch, EVR display, VMR9 VA/COPP) ---- */
typedef struct T_IMFGetServiceVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetService)(void *, REFGUID, REFIID, void **);
} T_IMFGetServiceVtbl;
typedef struct T_IMFGetService { const T_IMFGetServiceVtbl *lpVtbl; } T_IMFGetService;

typedef struct T_IMFVideoDisplayControlVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNativeVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoPosition)(void *, const void *, const RECT *);
    HRESULT (WINAPI *GetVideoPosition)(void *, void *, RECT *);
    HRESULT (WINAPI *SetAspectRatioMode)(void *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(void *, DWORD *);
    HRESULT (WINAPI *SetVideoWindow)(void *, HWND);
    HRESULT (WINAPI *GetVideoWindow)(void *, HWND *);
    HRESULT (WINAPI *RepaintVideo)(void *);
    HRESULT (WINAPI *GetCurrentImage)(void *, void *, BYTE **, DWORD *, LONGLONG *);
    HRESULT (WINAPI *SetBorderColor)(void *, COLORREF);
    HRESULT (WINAPI *GetBorderColor)(void *, COLORREF *);
    HRESULT (WINAPI *SetRenderingPrefs)(void *, DWORD);
    HRESULT (WINAPI *GetRenderingPrefs)(void *, DWORD *);
    HRESULT (WINAPI *SetFullscreen)(void *, BOOL);
    HRESULT (WINAPI *GetFullscreen)(void *, BOOL *);
} T_IMFVideoDisplayControlVtbl;
typedef struct T_IMFVideoDisplayControl { const T_IMFVideoDisplayControlVtbl *lpVtbl; } T_IMFVideoDisplayControl;

typedef struct T_IAMVideoAcceleratorVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetVideoAcceleratorGUIDs)(void *, DWORD *, GUID *);
    HRESULT (WINAPI *GetUncompFormatsSupported)(void *, const GUID *, DWORD *, void *);
    HRESULT (WINAPI *GetInternalMemInfo)(void *, const GUID *, const void *, void *);
    HRESULT (WINAPI *GetCompBufferInfo)(void *, const GUID *, const void *, DWORD *, void *);
    HRESULT (WINAPI *GetInternalCompBufferInfo)(void *, DWORD *, void *);
    HRESULT (WINAPI *BeginFrame)(void *, const void *);
} T_IAMVideoAcceleratorVtbl;
typedef struct T_IAMVideoAccelerator { const T_IAMVideoAcceleratorVtbl *lpVtbl; } T_IAMVideoAccelerator;

typedef struct T_IAMCoppVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *KeyExchange)(void *, GUID *, BYTE **, DWORD *);
    HRESULT (WINAPI *SessionSequenceStart)(void *, void *);
} T_IAMCoppVtbl;
typedef struct T_IAMCopp { const T_IAMCoppVtbl *lpVtbl; } T_IAMCopp;

static void test_part2_dshow_render(void)
{
    /* 1. DSoundRender IBasicAudio IDispatch */
    IBaseFilter *ar = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar);
    CHECK(SUCCEEDED(hr) && ar, "CLSID_DSoundRender hr=%#lx", (unsigned long)hr);
    if (ar) {
        IBasicAudio *ba = NULL;
        hr = IBaseFilter_QueryInterface(ar, &IID_IBasicAudio, (void **)&ba);
        CHECK(SUCCEEDED(hr) && ba, "QI IBasicAudio");
        if (ba) {
            LPOLESTR nm = (LPOLESTR)L"Volume";
            DISPID did = -1;
            CHECK(IBasicAudio_GetIDsOfNames(ba, &IID_NULL, &nm, 1, 0, &did) == S_OK && did != -1, "IBasicAudio GetIDsOfNames(Volume)");
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            arg.vt = VT_I4; arg.lVal = -2500;
            DISPID propput = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &arg, &propput, 1, 1 };
            CHECK(IBasicAudio_Invoke(ba, did, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK, "Invoke put Volume");
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            CHECK(IBasicAudio_Invoke(ba, did, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL) == S_OK &&
                  res.vt == VT_I4 && res.lVal == -2500, "Invoke get Volume=%ld", (long)res.lVal);
            DISPID did_vol = did;
            LPOLESTR bad = (LPOLESTR)L"NoSuchProp";
            CHECK(IBasicAudio_GetIDsOfNames(ba, &IID_NULL, &bad, 1, 0, &did) == DISP_E_UNKNOWNNAME, "Unknown name");
            /* Finding 4: cArgs wrap overflow check (i386 0x10000001 * 16 wraps) */
            DISPPARAMS dp_wrap = { &arg, &propput, 0x10000001u, 1 };
            CHECK(IBasicAudio_Invoke(ba, did_vol, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_wrap, NULL, NULL, NULL) == DISP_E_TYPEMISMATCH,
                  "IBasicAudio Invoke cArgs wrap -> DISP_E_TYPEMISMATCH");
            IBasicAudio_Release(ba);
        }
        IBaseFilter_Release(ar);
    }

    /* 2. VideoRenderer IVideoWindow + IBasicVideo IDispatch */
    IBaseFilter *vr = NULL;
    hr = CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    CHECK(SUCCEEDED(hr) && vr, "CLSID_VideoRenderer hr=%#lx", (unsigned long)hr);
    if (vr) {
        IVideoWindow *vw = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw)) && vw) {
            LPOLESTR nm = (LPOLESTR)L"Caption";
            DISPID did = -1;
            CHECK(IVideoWindow_GetIDsOfNames(vw, &IID_NULL, &nm, 1, 0, &did) == S_OK && did != -1, "IVideoWindow GetIDsOfNames");
            LONG fs = 0;
            CHECK(IVideoWindow_get_FullScreenMode(vw, &fs) == E_NOTIMPL, "IVideoWindow get_FullScreenMode keeps Win11 E_NOTIMPL");
            IVideoWindow_Release(vw);
        }
        IBasicVideo *bv = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(vr, &IID_IBasicVideo, (void **)&bv)) && bv) {
            LPOLESTR nm = (LPOLESTR)L"VideoWidth";
            DISPID did = -1;
            CHECK(IBasicVideo_GetIDsOfNames(bv, &IID_NULL, &nm, 1, 0, &did) == S_OK && did != -1, "IBasicVideo GetIDsOfNames");
            IBasicVideo_Release(bv);
        }
        IBaseFilter_Release(vr);
    }

    /* 3. EVR IMFVideoDisplayControl SetFullscreen / SetRenderingPrefs */
    static const CLSID kCLSID_EVR = { 0xfa10746c, 0x9b63, 0x4b6c, { 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56 } };
    static const IID kIID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
    static const GUID kMR_VIDEO_RENDER_SERVICE = { 0x1092a86c, 0xab1a, 0x459a, { 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff } };
    static const IID kIID_IMFVideoDisplayControl = { 0xa490b1e4, 0xab84, 0x4d31, { 0xa1, 0xb2, 0x18, 0x1e, 0x03, 0xb1, 0x07, 0x7a } };
    T_IMFGetService *gs = NULL;
    hr = CoCreateInstance(&kCLSID_EVR, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFGetService, (void **)&gs);
    CHECK(SUCCEEDED(hr) && gs, "CLSID_EVR QI IMFGetService hr=%#lx", (unsigned long)hr);
    if (gs) {
        T_IMFVideoDisplayControl *vdc = NULL;
        hr = gs->lpVtbl->GetService(gs, &kMR_VIDEO_RENDER_SERVICE, &kIID_IMFVideoDisplayControl, (void **)&vdc);
        CHECK(SUCCEEDED(hr) && vdc, "EVR GetService(IMFVideoDisplayControl)");
        if (vdc) {
            BOOL fs = FALSE;
            DWORD prefs = 0;
            CHECK(vdc->lpVtbl->SetFullscreen(vdc, TRUE) == S_OK, "EVR SetFullscreen(TRUE)");
            CHECK(vdc->lpVtbl->GetFullscreen(vdc, &fs) == S_OK && fs == TRUE, "EVR GetFullscreen==TRUE");
            CHECK(vdc->lpVtbl->SetFullscreen(vdc, FALSE) == S_OK, "EVR SetFullscreen(FALSE)");
            CHECK(vdc->lpVtbl->GetFullscreen(vdc, &fs) == S_OK && fs == FALSE, "EVR GetFullscreen==FALSE");
            CHECK(vdc->lpVtbl->SetRenderingPrefs(vdc, 3) == S_OK, "EVR SetRenderingPrefs(3)");
            CHECK(vdc->lpVtbl->GetRenderingPrefs(vdc, &prefs) == S_OK && prefs == 3, "EVR GetRenderingPrefs==3");
            vdc->lpVtbl->Release(vdc);
        }
        gs->lpVtbl->Release(gs);
    }

    /* 4. VMR9 IAMCertifiedOutputProtection + IAMVideoAccelerator */
    static const IID kIID_IAMCopp = { 0x6feded3e, 0x0ff1, 0x4901, { 0xa2, 0xf1, 0x43, 0xf7, 0x01, 0x2c, 0x85, 0x15 } };
    static const IID kIID_IAMVideoAccelerator = { 0x256a6a22, 0xfbad, 0x11d1, { 0x82, 0xbf, 0x00, 0xa0, 0xc9, 0x69, 0x6c, 0x8f } };
    IBaseFilter *vmr9 = NULL;
    hr = CoCreateInstance(&CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr9);
    CHECK(SUCCEEDED(hr) && vmr9, "CLSID_VideoMixingRenderer9");
    if (vmr9) {
        T_IAMCopp *copp = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(vmr9, &kIID_IAMCopp, (void **)&copp)) && copp) {
            GUID rnd; BYTE *cert = (BYTE *)0x1; DWORD clen = 99;
            hr = copp->lpVtbl->KeyExchange(copp, &rnd, &cert, &clen);
            CHECK(hr == (HRESULT)0x80040273u && cert == NULL && clen == 0, "COPP KeyExchange hr=%#lx", (unsigned long)hr);
            DWORD sig = 0;
            CHECK(copp->lpVtbl->SessionSequenceStart(copp, &sig) == E_UNEXPECTED, "COPP SessionSequenceStart");
            copp->lpVtbl->Release(copp);
        }
        IPin *pin = NULL;
        if (SUCCEEDED(IBaseFilter_FindPin(vmr9, L"VMR Input0", &pin)) && pin) {
            T_IAMVideoAccelerator *va = NULL;
            if (SUCCEEDED(IPin_QueryInterface(pin, &kIID_IAMVideoAccelerator, (void **)&va)) && va) {
                DWORD cnt = 99;
                CHECK(va->lpVtbl->GetVideoAcceleratorGUIDs(va, &cnt, NULL) == VFW_E_NOT_CONNECTED && cnt == 0,
                      "IAMVideoAccelerator disconnected -> VFW_E_NOT_CONNECTED");
                CHECK(va->lpVtbl->GetVideoAcceleratorGUIDs(va, NULL, NULL) == E_POINTER, "IAMVideoAccelerator NULL -> E_POINTER");
                va->lpVtbl->Release(va);
            }
            IPin_Release(pin);
        }
        IBaseFilter_Release(vmr9);
    }
}

/* ---- Part 2c: dshow_classes (DeviceMoniker, WMP, amstream APC) ---- */
static void test_part2_dshow_classes(void)
{
    /* 1. DeviceMoniker */
    ICreateDevEnum *cde = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&cde);
    CHECK(SUCCEEDED(hr) && cde, "CLSID_SystemDeviceEnum");
    if (cde) {
        IEnumMoniker *em = NULL;
        hr = ICreateDevEnum_CreateClassEnumerator(cde, &CLSID_LegacyAmFilterCategory, &em, 0);
        if (hr == S_OK && em) {
            IMoniker *mk = NULL;
            ULONG got = 0;
            if (IEnumMoniker_Next(em, 1, &mk, &got) == S_OK && mk) {
                FILETIME ft;
                CHECK(IMoniker_GetTimeOfLastChange(mk, NULL, NULL, &ft) == MK_E_UNAVAILABLE, "DeviceMoniker GetTimeOfLastChange");
                IMoniker *rel = NULL;
                CHECK(IMoniker_RelativePathTo(mk, mk, &rel) == MK_S_HIM && rel != NULL, "DeviceMoniker RelativePathTo(self)");
                if (rel) IMoniker_Release(rel);
                IMoniker *comp = NULL;
                CHECK(IMoniker_ComposeWith(mk, mk, TRUE, &comp) == MK_E_NEEDGENERIC && comp == NULL, "DeviceMoniker ComposeWith(onlyNonGeneric)");
                CHECK(IMoniker_ComposeWith(mk, mk, FALSE, &comp) == S_OK && comp != NULL, "DeviceMoniker ComposeWith(generic)");
                if (comp) IMoniker_Release(comp);
                /* Finding 2: strict 23-slot non-null vtable probe rejects NULL slot 22 */
                void *bad_mk = &g_null_slot22_vtbl;
                CHECK(IMoniker_ComposeWith(mk, (IMoniker *)&bad_mk, FALSE, &comp) == E_INVALIDARG && comp == NULL,
                      "DeviceMoniker ComposeWith NULL slot 22 -> E_INVALIDARG");
                CHECK(IMoniker_RelativePathTo(mk, (IMoniker *)&bad_mk, &rel) == E_INVALIDARG && rel == NULL,
                      "DeviceMoniker RelativePathTo NULL slot 22 -> E_INVALIDARG");
                IMoniker_Release(mk);
            }
            IEnumMoniker_Release(em);
        }
        ICreateDevEnum_Release(cde);
    }

    /* 2. WindowsMediaPlayer ITypeInfo, IOleInPlaceObject, IOleObject */
    static const CLSID kCLSID_WMP = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
    IUnknown *wmp = NULL;
    hr = CoCreateInstance(&kCLSID_WMP, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&wmp);
    CHECK(SUCCEEDED(hr) && wmp, "CLSID_WindowsMediaPlayer");
    if (wmp) {
        IProvideClassInfo *pci = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(wmp, &IID_IProvideClassInfo, (void **)&pci)) && pci) {
            ITypeInfo *ti = NULL;
            if (SUCCEEDED(IProvideClassInfo_GetClassInfo(pci, &ti)) && ti) {
                ITypeComp *tc = NULL;
                CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && tc != NULL, "WMP ITypeInfo::GetTypeComp");
                if (tc) {
                    ITypeInfo *bti = (ITypeInfo *)0x1; DESCKIND dk = DESCKIND_FUNCDESC; BINDPTR bp;
                    CHECK(ITypeComp_Bind(tc, (LPOLESTR)L"Foo", 0, 0, &bti, &dk, &bp) == S_OK && dk == DESCKIND_NONE && bti == NULL,
                          "WMP ITypeComp::Bind");
                    /* Finding 1: unwritable out-pointer -> E_POINTER (no silent S_OK / fault) */
                    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                    if (ro) {
                        CHECK(ITypeComp_Bind(tc, (LPOLESTR)L"Foo", 0, 0, (ITypeInfo **)ro, &dk, &bp) == E_POINTER,
                              "WMP ITypeComp::Bind unwritable -> E_POINTER");
                        CHECK(ITypeComp_BindType(tc, (LPOLESTR)L"Foo", 0, (ITypeInfo **)ro, (ITypeComp **)ro) == E_POINTER,
                              "WMP ITypeComp::BindType unwritable -> E_POINTER");
                        VirtualFree(ro, 0, MEM_RELEASE);
                    }
                    ITypeComp_Release(tc);
                }
                BSTR mops = (BSTR)0x1;
                CHECK(ITypeInfo_GetMops(ti, -1, &mops) == S_OK && mops == NULL, "WMP ITypeInfo::GetMops(-1)");
                ITypeLib *tl = NULL; UINT idx = 99;
                CHECK(ITypeInfo_GetContainingTypeLib(ti, &tl, &idx) == TYPE_E_ELEMENTNOTFOUND && tl == NULL,
                      "WMP ITypeInfo::GetContainingTypeLib");
                ITypeInfo_Release(ti);
            }
            IProvideClassInfo_Release(pci);
        }
        IOleInPlaceObject *ipo = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(wmp, &IID_IOleInPlaceObject, (void **)&ipo)) && ipo) {
            CHECK(IOleInPlaceObject_ContextSensitiveHelp(ipo, TRUE) == S_OK, "WMP ContextSensitiveHelp");
            CHECK(IOleInPlaceObject_ReactivateAndUndo(ipo) == INPLACE_E_NOTUNDOABLE, "WMP ReactivateAndUndo");
            IOleInPlaceObject_Release(ipo);
        }
        IOleObject *oo = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(wmp, &IID_IOleObject, (void **)&oo)) && oo) {
            T_MockMoniker mk = { { &g_mmk_vtbl }, 1, 0 };
            IMoniker *got_mk = NULL;
            CHECK(IOleObject_GetMoniker(oo, 0, 0, &got_mk) == MK_E_UNAVAILABLE, "WMP GetMoniker unset");
            CHECK(IOleObject_SetMoniker(oo, 0, &mk.iface) == S_OK, "WMP SetMoniker");
            CHECK(IOleObject_GetMoniker(oo, 0, 0, &got_mk) == S_OK && got_mk == &mk.iface, "WMP GetMoniker round-trip");
            if (got_mk) IMoniker_Release(got_mk);
            CHECK(IOleObject_InitFromData(oo, NULL, TRUE, 0) == S_FALSE, "WMP InitFromData(NULL)");
            IEnumOLEVERB *ev = NULL;
            CHECK(IOleObject_EnumVerbs(oo, &ev) == S_OK && ev != NULL, "WMP EnumVerbs");
            if (ev) {
                OLEVERB verbs[8]; ULONG got = 0;
                CHECK(IEnumOLEVERB_Next(ev, 8, verbs, &got) == S_FALSE && got == 5, "WMP EnumVerbs count=%lu", (unsigned long)got);
                for (ULONG i = 0; i < got; i++) if (verbs[i].lpszVerbName) CoTaskMemFree(verbs[i].lpszVerbName);
                IEnumOLEVERB_Release(ev);
            }
            T_IMockUnk sink = { { &g_mock_unk_vtbl }, 1, 0 };
            DWORD cookie = 0;
            CHECK(IOleObject_Advise(oo, (IAdviseSink *)&sink.iface, &cookie) == S_OK && cookie != 0, "WMP Advise");
            IEnumSTATDATA *esd = NULL;
            CHECK(IOleObject_EnumAdvise(oo, &esd) == S_OK && esd != NULL, "WMP EnumAdvise");
            if (esd) {
                STATDATA sd; ULONG got = 0;
                memset(&sd, 0, sizeof(sd));
                CHECK(IEnumSTATDATA_Next(esd, 1, &sd, &got) == S_OK && got == 1 && sd.dwConnection == cookie, "WMP EnumAdvise item");
                if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                IEnumSTATDATA_Release(esd);
            }
            CHECK(IOleObject_Unadvise(oo, cookie) == S_OK, "WMP Unadvise");
            CHECK(IOleObject_Unadvise(oo, cookie) == OLE_E_NOCONNECTION, "WMP Unadvise twice");
            /* Finding 2: NULL AddRef slot rejected by strict probe */
            void *bad_unk = &g_null_addref_vtbl;
            CHECK(IOleObject_SetMoniker(oo, 0, (IMoniker *)&bad_unk) == E_POINTER, "WMP SetMoniker NULL AddRef -> E_POINTER");
            cookie = 99;
            CHECK(IOleObject_Advise(oo, (IAdviseSink *)&bad_unk, &cookie) == E_INVALIDARG && cookie == 0,
                  "WMP Advise NULL AddRef -> E_INVALIDARG");
            IOleObject_Release(oo);
        }
        IUnknown_Release(wmp);
    }
}

/* ---- Part 2d: richedit TOM IDispatch / ITypeInfo / ITextStoryRanges / IRichEditOle ---- */
typedef struct T_ITextRangeVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetText)(void *, BSTR *);
    HRESULT (WINAPI *SetText)(void *, BSTR);
} T_ITextRangeVtbl;
typedef struct T_ITextRange { const T_ITextRangeVtbl *lpVtbl; } T_ITextRange;

typedef struct T_ITextStoryRangesVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *NewEnum)(void *, IUnknown **);
    HRESULT (WINAPI *Item)(void *, LONG, T_ITextRange **);
    HRESULT (WINAPI *GetCount)(void *, LONG *);
} T_ITextStoryRangesVtbl;
typedef struct T_ITextStoryRanges { const T_ITextStoryRangesVtbl *lpVtbl; } T_ITextStoryRanges;

typedef struct T_ITextDocument2OldVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetName)(void *, BSTR *);
    HRESULT (WINAPI *GetSelection)(void *, void **);
    HRESULT (WINAPI *GetStoryCount)(void *, LONG *);
    HRESULT (WINAPI *GetStoryRanges)(void *, T_ITextStoryRanges **);
    HRESULT (WINAPI *GetSaved)(void *, LONG *);
    HRESULT (WINAPI *SetSaved)(void *, LONG);
    HRESULT (WINAPI *GetDefaultTabStop)(void *, float *);
    HRESULT (WINAPI *SetDefaultTabStop)(void *, float);
    HRESULT (WINAPI *New)(void *);
    HRESULT (WINAPI *Open)(void *, VARIANT *, LONG, LONG);
    HRESULT (WINAPI *Save)(void *, VARIANT *, LONG, LONG);
    HRESULT (WINAPI *Freeze)(void *, LONG *);
    HRESULT (WINAPI *Unfreeze)(void *, LONG *);
    HRESULT (WINAPI *BeginEditCollection)(void *);
    HRESULT (WINAPI *EndEditCollection)(void *);
    HRESULT (WINAPI *Undo)(void *, LONG, LONG *);
    HRESULT (WINAPI *Redo)(void *, LONG, LONG *);
    HRESULT (WINAPI *Range)(void *, LONG, LONG, T_ITextRange **);
    HRESULT (WINAPI *RangeFromPoint)(void *, LONG, LONG, T_ITextRange **);
    HRESULT (WINAPI *AttachMsgFilter)(void *, IUnknown *);
} T_ITextDocument2OldVtbl;
typedef struct T_ITextDocument2Old { const T_ITextDocument2OldVtbl *lpVtbl; } T_ITextDocument2Old;

static void test_part2_richedit(void)
{
    HMODULE hre = LoadLibraryA("riched20.dll");
    CHECK(hre != NULL, "LoadLibraryA(riched20.dll)");
    HWND hwnd = CreateWindowExW(0, L"RichEdit20W", L"Hello TOM", WS_CHILD | ES_MULTILINE,
                                0, 0, 200, 100, HWND_MESSAGE, NULL, NULL, NULL);
    if (!hwnd) hwnd = CreateWindowExW(0, L"RichEdit20W", L"Hello TOM", WS_OVERLAPPEDWINDOW | ES_MULTILINE,
                                      0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW(RichEdit20W)");
    if (!hwnd) return;

    IRichEditOle *reo = NULL;
    SendMessageW(hwnd, EM_GETOLEINTERFACE, 0, (LPARAM)&reo);
    CHECK(reo != NULL, "EM_GETOLEINTERFACE");
    if (reo) {
        static const IID kIID_ITextDocument2Old = { 0x01c25500, 0x4268, 0x11d1, { 0x88, 0x3a, 0x3c, 0x8b, 0x00, 0xc1, 0x00, 0x00 } };
        T_ITextDocument2Old *doc = NULL;
        HRESULT hr = reo->lpVtbl->QueryInterface(reo, &kIID_ITextDocument2Old, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc, "QI ITextDocument2Old hr=%#lx", (unsigned long)hr);
        if (doc) {
            /* ITypeInfo */
            ITypeInfo *ti = NULL;
            CHECK(doc->lpVtbl->GetTypeInfo(doc, 0, 0, &ti) == S_OK && ti, "TOM GetTypeInfo");
            if (ti) {
                ITypeComp *tc = NULL;
                CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && tc, "TOM ITypeInfo::GetTypeComp");
                if (tc) {
                    /* Finding 1: unwritable out-pointer -> E_POINTER */
                    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                    if (ro) {
                        DESCKIND dk = DESCKIND_NONE; BINDPTR bp;
                        CHECK(ITypeComp_Bind(tc, (LPOLESTR)L"X", 0, 0, (ITypeInfo **)ro, &dk, &bp) == E_POINTER,
                              "TOM ITypeComp::Bind unwritable -> E_POINTER");
                        CHECK(ITypeComp_BindType(tc, (LPOLESTR)L"X", 0, (ITypeInfo **)ro, (ITypeComp **)ro) == E_POINTER,
                              "TOM ITypeComp::BindType unwritable -> E_POINTER");
                        CHECK(ITypeInfo_GetDocumentation(ti, -1, (BSTR *)ro, NULL, NULL, NULL) == E_POINTER,
                              "TOM ITypeInfo::GetDocumentation unwritable -> E_POINTER");
                        VirtualFree(ro, 0, MEM_RELEASE);
                    }
                    ITypeComp_Release(tc);
                }
                BSTR nm = NULL;
                CHECK(ITypeInfo_GetDocumentation(ti, -1, &nm, NULL, NULL, NULL) == S_OK && nm &&
                      wcscmp(nm, L"ITextDocument") == 0, "TOM GetDocumentation(-1)");
                if (nm) SysFreeString(nm);
                BSTR mops = (BSTR)0x1;
                CHECK(ITypeInfo_GetMops(ti, -1, &mops) == S_OK && mops == NULL, "TOM GetMops(-1)");
                CHECK(ITypeInfo_GetDllEntry(ti, 1, INVOKE_FUNC, NULL, NULL, NULL) == TYPE_E_BADMODULEKIND, "TOM GetDllEntry");
                ITypeInfo_Release(ti);
            }

            /* ITextDocument IDispatch */
            LPOLESTR tab_nm = (LPOLESTR)L"DefaultTabStop";
            DISPID did = -1;
            /* Finding 4: non-IID_NULL -> DISP_E_UNKNOWNINTERFACE */
            CHECK(doc->lpVtbl->GetIDsOfNames(doc, &IID_IUnknown, &tab_nm, 1, 0, &did) == DISP_E_UNKNOWNINTERFACE,
                  "Doc GetIDsOfNames non-IID_NULL -> DISP_E_UNKNOWNINTERFACE");
            CHECK(doc->lpVtbl->Invoke(doc, 5, &IID_IUnknown, 0, DISPATCH_PROPERTYGET, NULL, NULL, NULL, NULL) == DISP_E_UNKNOWNINTERFACE,
                  "Doc Invoke non-IID_NULL -> DISP_E_UNKNOWNINTERFACE");
            CHECK(doc->lpVtbl->GetIDsOfNames(doc, &IID_NULL, &tab_nm, 1, 0, &did) == S_OK && did != -1, "Doc GetIDsOfNames(DefaultTabStop)");
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            arg.vt = VT_R4; arg.fltVal = 48.0f;
            DISPID pp = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &arg, &pp, 1, 1 };
            CHECK(doc->lpVtbl->Invoke(doc, did, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK, "Doc Invoke put DefaultTabStop");
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            CHECK(doc->lpVtbl->Invoke(doc, did, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL) == S_OK &&
                  res.vt == VT_R4 && res.fltVal == 48.0f, "Doc Invoke get DefaultTabStop=%.1f", (double)res.fltVal);

            /* ITextStoryRanges */
            T_ITextStoryRanges *sr = NULL;
            CHECK(doc->lpVtbl->GetStoryRanges(doc, &sr) == S_OK && sr != NULL, "Doc GetStoryRanges");
            if (sr) {
                LONG cnt = 0;
                CHECK(sr->lpVtbl->GetCount(sr, &cnt) == S_OK && cnt == 1, "StoryRanges GetCount==1");
                T_ITextRange *rng = NULL;
                CHECK(sr->lpVtbl->Item(sr, 1, &rng) == S_OK && rng != NULL, "StoryRanges Item(1)");
                if (rng) {
                    /* ITextRange IDispatch Text get/put */
                    LPOLESTR tnm = (LPOLESTR)L"Text";
                    DISPID tdid = -1;
                    CHECK(rng->lpVtbl->GetIDsOfNames(rng, &IID_NULL, &tnm, 1, 0, &tdid) == S_OK && tdid == 0, "Range GetIDsOfNames(Text)");
                    VARIANT rtxt; VariantInit(&rtxt);
                    CHECK(rng->lpVtbl->Invoke(rng, tdid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &rtxt, NULL, NULL) == S_OK &&
                          rtxt.vt == VT_BSTR && rtxt.bstrVal && wcsstr(rtxt.bstrVal, L"Hello TOM") != NULL, "Range Invoke get Text");
                    VariantClear(&rtxt);

                    /* ITextFont via Range IDispatch */
                    LPOLESTR fnm = (LPOLESTR)L"Font";
                    DISPID fdid = -1;
                    CHECK(rng->lpVtbl->GetIDsOfNames(rng, &IID_NULL, &fnm, 1, 0, &fdid) == S_OK, "Range GetIDsOfNames(Font)");
                    VARIANT rf; VariantInit(&rf);
                    CHECK(rng->lpVtbl->Invoke(rng, fdid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &rf, NULL, NULL) == S_OK &&
                          rf.vt == VT_DISPATCH && rf.pdispVal != NULL, "Range Invoke get Font");
                    if (rf.vt == VT_DISPATCH && rf.pdispVal) {
                        LPOLESTR bnm = (LPOLESTR)L"Bold";
                        DISPID bdid = -1;
                        CHECK(IDispatch_GetIDsOfNames(rf.pdispVal, &IID_NULL, &bnm, 1, 0, &bdid) == S_OK, "Font GetIDsOfNames(Bold)");
                        VARIANT ba, br; VariantInit(&ba); VariantInit(&br);
                        ba.vt = VT_I4; ba.lVal = -1;
                        DISPPARAMS bdp = { &ba, &pp, 1, 1 };
                        CHECK(IDispatch_Invoke(rf.pdispVal, bdid, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &bdp, NULL, NULL, NULL) == S_OK, "Font Invoke put Bold");
                        CHECK(IDispatch_Invoke(rf.pdispVal, bdid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &br, NULL, NULL) == S_OK &&
                              br.vt == VT_I4 && br.lVal == -1, "Font Invoke get Bold=%ld", (long)br.lVal);
                        /* Finding 4: cArgs wrap overflow check on TomFont */
                        DISPPARAMS bdp_wrap = { &ba, &pp, 0x10000001u, 1 };
                        CHECK(IDispatch_Invoke(rf.pdispVal, bdid, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &bdp_wrap, NULL, NULL, NULL) == DISP_E_TYPEMISMATCH,
                              "TomFont Invoke cArgs wrap -> DISP_E_TYPEMISMATCH");
                        IDispatch_Release(rf.pdispVal);
                    }
                    /* Finding 4: TomPara::Invoke preserves other indents when putting Left/Right/FirstLineIndent */
                    LPOLESTR pnm = (LPOLESTR)L"Para";
                    DISPID pdid = -1;
                    CHECK(rng->lpVtbl->GetIDsOfNames(rng, &IID_NULL, &pnm, 1, 0, &pdid) == S_OK, "Range GetIDsOfNames(Para)");
                    VARIANT rp; VariantInit(&rp);
                    CHECK(rng->lpVtbl->Invoke(rng, pdid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &rp, NULL, NULL) == S_OK &&
                          rp.vt == VT_DISPATCH && rp.pdispVal != NULL, "Range Invoke get Para");
                    if (rp.vt == VT_DISPATCH && rp.pdispVal) {
                        LPOLESTR lnm = (LPOLESTR)L"LeftIndent", rnm = (LPOLESTR)L"RightIndent", fnm2 = (LPOLESTR)L"FirstLineIndent";
                        DISPID ldid = -1, rdid = -1, fdid2 = -1;
                        CHECK(IDispatch_GetIDsOfNames(rp.pdispVal, &IID_NULL, &lnm, 1, 0, &ldid) == S_OK, "Para LeftIndent");
                        CHECK(IDispatch_GetIDsOfNames(rp.pdispVal, &IID_NULL, &rnm, 1, 0, &rdid) == S_OK, "Para RightIndent");
                        CHECK(IDispatch_GetIDsOfNames(rp.pdispVal, &IID_NULL, &fnm2, 1, 0, &fdid2) == S_OK, "Para FirstLineIndent");
                        VARIANT pa, pr; VariantInit(&pa); VariantInit(&pr);
                        DISPPARAMS pdp = { &pa, &pp, 1, 1 };
                        pa.vt = VT_R4; pa.fltVal = 12.0f;
                        CHECK(IDispatch_Invoke(rp.pdispVal, ldid, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL) == S_OK, "Para put LeftIndent");
                        pa.fltVal = 24.0f;
                        CHECK(IDispatch_Invoke(rp.pdispVal, rdid, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL) == S_OK, "Para put RightIndent");
                        pa.fltVal = 6.0f;
                        CHECK(IDispatch_Invoke(rp.pdispVal, fdid2, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL) == S_OK, "Para put FirstLineIndent");
                        CHECK(IDispatch_Invoke(rp.pdispVal, ldid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &pr, NULL, NULL) == S_OK &&
                              pr.vt == VT_R4 && pr.fltVal == 12.0f, "Para LeftIndent preserved (%.1f)", (double)pr.fltVal);
                        CHECK(IDispatch_Invoke(rp.pdispVal, rdid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &pr, NULL, NULL) == S_OK &&
                              pr.vt == VT_R4 && pr.fltVal == 24.0f, "Para RightIndent preserved (%.1f)", (double)pr.fltVal);
                        CHECK(IDispatch_Invoke(rp.pdispVal, fdid2, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &pr, NULL, NULL) == S_OK &&
                              pr.vt == VT_R4 && pr.fltVal == 6.0f, "Para FirstLineIndent preserved (%.1f)", (double)pr.fltVal);
                        IDispatch_Release(rp.pdispVal);
                    }
                    /* Finding 4: Range PUT Text uses rgvarg[cArgs - 1] (arg 0) */
                    {
                        VARIANT args2[2];
                        VariantInit(&args2[0]); VariantInit(&args2[1]);
                        args2[0].vt = VT_I4; args2[0].lVal = 999; /* extra trailing arg */
                        args2[1].vt = VT_BSTR; args2[1].bstrVal = SysAllocString(L"Updated TOM");
                        DISPPARAMS dp2 = { args2, &pp, 2, 1 };
                        CHECK(rng->lpVtbl->Invoke(rng, tdid, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp2, NULL, NULL, NULL) == S_OK,
                              "Range PUT Text uses rgvarg[cArgs-1]");
                        SysFreeString(args2[1].bstrVal);
                    }
                    rng->lpVtbl->Release(rng);
                }
                IUnknown *unk_en = NULL;
                CHECK(sr->lpVtbl->NewEnum(sr, &unk_en) == S_OK && unk_en != NULL, "StoryRanges NewEnum");
                if (unk_en) {
                    IEnumVARIANT *ev = NULL;
                    CHECK(SUCCEEDED(IUnknown_QueryInterface(unk_en, &IID_IEnumVARIANT, (void **)&ev)) && ev, "QI IEnumVARIANT");
                    if (ev) {
                        VARIANT v; ULONG got = 0; VariantInit(&v);
                        CHECK(IEnumVARIANT_Next(ev, 1, &v, &got) == S_OK && got == 1 && v.vt == VT_DISPATCH && v.pdispVal, "StoryEnum Next");
                        if (v.vt == VT_DISPATCH && v.pdispVal) IDispatch_Release(v.pdispVal);
                        IEnumVARIANT_Release(ev);
                    }
                    IUnknown_Release(unk_en);
                }
                sr->lpVtbl->Release(sr);
            }

            /* AttachMsgFilter */
            T_IMockUnk mf = { { &g_mock_unk_vtbl }, 1, 0 };
            CHECK(doc->lpVtbl->AttachMsgFilter(doc, &mf.iface) == S_OK && mf.refs == 2, "AttachMsgFilter addrefs");
            CHECK(doc->lpVtbl->AttachMsgFilter(doc, NULL) == S_OK && mf.refs == 1, "AttachMsgFilter(NULL) releases");
            doc->lpVtbl->Release(doc);
        }

        /* IOleClientSite / IOleInPlaceSite */
        IOleClientSite *cs = NULL;
        CHECK(reo->lpVtbl->GetClientSite(reo, &cs) == S_OK && cs != NULL, "GetClientSite");
        if (cs) {
            CHECK(IOleClientSite_RequestNewObjectLayout(cs) == S_OK, "RequestNewObjectLayout");
            IOleInPlaceSite *ips = NULL;
            if (SUCCEEDED(IOleClientSite_QueryInterface(cs, &IID_IOleInPlaceSite, (void **)&ips)) && ips) {
                CHECK(IOleInPlaceSite_ContextSensitiveHelp(ips, FALSE) == S_OK, "IPS ContextSensitiveHelp");
                RECT pr = { 0 }, cr = { 0 };
                OLEINPLACEFRAMEINFO fi; memset(&fi, 0, sizeof(fi)); fi.cb = sizeof(fi);
                CHECK(IOleInPlaceSite_GetWindowContext(ips, NULL, NULL, &pr, &cr, &fi) == S_OK && fi.hwndFrame == hwnd,
                      "IPS GetWindowContext");
                SIZE sc = { 0, 10 };
                CHECK(IOleInPlaceSite_Scroll(ips, sc) == S_OK, "IPS Scroll");
                IOleInPlaceSite_Release(ips);
            }
            IOleClientSite_Release(cs);
        }

        /* ConvertObject & ActivateAs */
        static const CLSID kClsidA = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };
        static const CLSID kClsidB = { 0x22222222, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };
        static const CLSID kClsidC = { 0x33333333, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };
        REOBJECT obj;
        memset(&obj, 0, sizeof(obj));
        obj.cbStruct = sizeof(obj);
        obj.cp = 0;
        obj.clsid = kClsidA;
        obj.dvaspect = DVASPECT_CONTENT;
        CHECK(reo->lpVtbl->InsertObject(reo, &obj) == S_OK, "InsertObject");
        CHECK(reo->lpVtbl->ConvertObject(reo, 0, &kClsidB, "TypeB") == S_OK, "ConvertObject");
        REOBJECT q; memset(&q, 0, sizeof(q)); q.cbStruct = sizeof(q);
        CHECK(reo->lpVtbl->GetObject(reo, 0, &q, REO_GETOBJ_NO_INTERFACES) == S_OK && IsEqualCLSID(&q.clsid, &kClsidB),
              "GetObject after ConvertObject");
        CHECK(reo->lpVtbl->ActivateAs(reo, &kClsidB, &kClsidC) == S_OK, "ActivateAs");
        memset(&q, 0, sizeof(q)); q.cbStruct = sizeof(q);
        CHECK(reo->lpVtbl->GetObject(reo, 0, &q, REO_GETOBJ_NO_INTERFACES) == S_OK && IsEqualCLSID(&q.clsid, &kClsidC),
              "GetObject after ActivateAs");

        reo->lpVtbl->Release(reo);
    }
    DestroyWindow(hwnd);

    /* Finding 2: re-entrant AttachMsgFilter AddRef destroying RichEdit HWND must not UAF/leak */
    HWND hwnd2 = CreateWindowExW(0, L"RichEdit20W", L"DestroyTest", WS_CHILD | ES_MULTILINE,
                                 0, 0, 100, 50, HWND_MESSAGE, NULL, NULL, NULL);
    if (!hwnd2) hwnd2 = CreateWindowExW(0, L"RichEdit20W", L"DestroyTest", WS_OVERLAPPEDWINDOW | ES_MULTILINE,
                                        0, 0, 100, 50, NULL, NULL, NULL, NULL);
    if (hwnd2) {
        IRichEditOle *reo2 = NULL;
        SendMessageW(hwnd2, EM_GETOLEINTERFACE, 0, (LPARAM)&reo2);
        if (reo2) {
            static const IID kIID_ITextDocument2Old = { 0x01c25500, 0x4268, 0x11d1, { 0x88, 0x3a, 0x3c, 0x8b, 0x00, 0xc1, 0x00, 0x00 } };
            T_ITextDocument2Old *doc2 = NULL;
            if (SUCCEEDED(reo2->lpVtbl->QueryInterface(reo2, &kIID_ITextDocument2Old, (void **)&doc2)) && doc2) {
                T_DestroyOnAddRef doa = { { &g_doa_vtbl }, 1, hwnd2 };
                HRESULT dhr = doc2->lpVtbl->AttachMsgFilter(doc2, &doa.iface);
                CHECK(dhr == (HRESULT)0x800401FFu, "AttachMsgFilter re-entrant destroy -> CO_E_RELEASED (hr=%#lx)", (unsigned long)dhr);
                CHECK(doa.refs == 1, "AttachMsgFilter re-entrant destroy released filter (refs=%ld)", (long)doa.refs);
                doc2->lpVtbl->Release(doc2);
            }
            reo2->lpVtbl->Release(reo2);
        }
    }
}

/* ---- Part 2e: urlmon (HlinkSimpleNavigateToMoniker, QueryAssociations) ---- */
static void test_part2_urlmon(void)
{
    HMODULE hum = LoadLibraryA("urlmon.dll");
    CHECK(hum != NULL, "LoadLibraryA(urlmon.dll)");
    if (!hum) return;

    typedef HRESULT (WINAPI *HlinkNavMk_t)(IMoniker *, LPCWSTR, LPCWSTR, IUnknown *, IBindCtx *, IBindStatusCallback *, DWORD, DWORD);
    HlinkNavMk_t pNavMk = (HlinkNavMk_t)GetProcAddress(hum, "HlinkSimpleNavigateToMoniker");
    CHECK(pNavMk != NULL, "HlinkSimpleNavigateToMoniker resolved");
    if (pNavMk) {
        T_MockMoniker mk = { { &g_mmk_vtbl }, 1, 0 };
        HRESULT hr = pNavMk(&mk.iface, NULL, NULL, NULL, NULL, NULL, 0, 0);
        CHECK(hr == S_OK && mk.bind_calls == 1, "HlinkSimpleNavigateToMoniker fallback BindToObject hr=%#lx calls=%ld",
              (unsigned long)hr, (long)mk.bind_calls);
        /* Finding 3: unprobed pbc, pbsc, and bad returned obj pointer */
        CHECK(pNavMk(&mk.iface, NULL, NULL, NULL, (IBindCtx *)(uintptr_t)0xdeadbeefu, NULL, 0, 0) == E_INVALIDARG,
              "HlinkSimpleNavigateToMoniker bad pbc -> E_INVALIDARG");
        CHECK(pNavMk(&mk.iface, NULL, NULL, NULL, NULL, (IBindStatusCallback *)(uintptr_t)0xdeadbeefu, 0, 0) == E_INVALIDARG,
              "HlinkSimpleNavigateToMoniker bad pbsc -> E_INVALIDARG");
        T_MockMoniker mk_bad = { { &g_mmk_badret_vtbl }, 1, 0 };
        CHECK(pNavMk(&mk_bad.iface, NULL, NULL, NULL, NULL, NULL, 0, 0) == S_OK && mk_bad.bind_calls == 1,
              "HlinkSimpleNavigateToMoniker bad returned obj does not fault on Release");
    }

    typedef HRESULT (WINAPI *QueryAssoc_t)(DWORD, DWORD, LPCWSTR, LPWSTR *);
    QueryAssoc_t pQA = (QueryAssoc_t)GetProcAddress(hum, "QueryAssociations");
    if (pQA) {
        LPWSTR out = (LPWSTR)0x1;
        CHECK(pQA(0, 1, L".txt", NULL) == E_POINTER, "QueryAssociations NULL out");
        CHECK(pQA(0, 1, NULL, &out) == E_INVALIDARG && out == NULL, "QueryAssociations NULL assoc");
        out = NULL;
        HRESULT hr = pQA(0, 1, L".nonexistent_w6_ext_1440", &out);
        CHECK(hr != E_NOTIMPL, "QueryAssociations does not return E_NOTIMPL (hr=%#lx)", (unsigned long)hr);
        if (out) CoTaskMemFree(out);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--debuggee") == 0)
        return run_debuggee_check();
#ifndef _WIN64
    if (argc >= 2 && strncmp(argv[1], "--callback", 10) == 0) return callback_child(atoi(argv[1] + 10));
#endif

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_part1_debug_peb64_and_instrcb();
    test_part2_shdocvw();
    test_part2_dshow_render();
    test_part2_dshow_classes();
    test_part2_richedit();
    test_part2_urlmon();
    CoUninitialize();

    printf("test_p2_com_notimpl_w6_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_COM_NOTIMPL_W6_1440 OK\n");
    return g_fail ? 1 : 0;
}
