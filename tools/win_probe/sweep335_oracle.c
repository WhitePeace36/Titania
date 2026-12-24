/*
 * sweep335_oracle.c - suite "q1440conf": scans/wave4-conformance.md, questions 1 to 7:
 *   stub  first bytes of functions of ntdll.dll, in memory and in the file, and a copy of one that is called;  close  NtClose of special values: plain, strict handle policy, under a debugger
 *   ods  OutputDebugString and RaiseException(DBG_*) under a debugger that handles them or not;  resume  CoResumeClassObjects;  rawname  the names of raw input devices opened
 *   mouse  relative moves by speed and precision;  crc  DIACTIONFORMAT.dwCRC
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#define DIRECTINPUT_VERSION 0x0800
#include <dinput.h>
#include <hidsdi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "hid.lib")
#pragma comment(lib, "dinput8.lib")
#pragma comment(lib, "dxguid.lib")
#endif
#include "bytes_run.inc"
static void sv_work(int m) { (void)m; }
/* ==== stub ==== */
static const char *const fn_[] = { "NtQueryInformationProcess", "NtClose", "NtCreateFile", "NtReadFile", "NtDelayExecution", "NtTerminateProcess", "NtQuerySystemTime", "NtTestAlert", "NtContinue", "NtSetContextThread", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateThreadEx", "NtWaitForSingleObject", "NtQueryPerformanceCounter", "NtQueryInformationThread", "NtSetInformationProcess", "NtQuerySystemInformation", "NtRaiseException", "NtCallbackReturn", "NtMapViewOfSection", "NtGetTickCount", "KiUserApcDispatcher", "KiUserExceptionDispatcher", "KiUserCallbackDispatcher", "LdrInitializeThunk", "RtlUserThreadStart", "DbgBreakPoint", "DbgUserBreakPoint", "RtlGetCurrentPeb", "NtCurrentTeb" };
static void hex_(const BYTE *b, int n) { int i; for (i = 0; i < n; i++) SAY("%s%02X", i % 4 ? "" : " ", b[i]); }
static void grp_stub(int arg)
{
    int i; HMODULE f; WCHAR p[MAX_PATH]; (void)arg; GetSystemDirectoryW(p, MAX_PATH); wcscat(p, L"\\ntdll.dll"); f = LoadLibraryExW(p, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE); f = (HMODULE)((ULONG_PTR)f & ~(ULONG_PTR)3);
    for (i = 0; i < 31; i++) if (CASE("bytes.%s", fn_[i])) { BYTE *q = GET(g_nt, fn_[i]); o_[0] = 0; if (!q) SAY("not exported"); else { SAY("align16=%d", (int)((ULONG_PTR)q & 15)); hex_(q, 32); if (f) { BYTE *z = (BYTE *)f + (q - (BYTE *)g_nt); SAY(" file image: %s", memcmp(z, q, 32) ? "other bytes" : "the same"); } } put_row(); }
    if (CASE("a_copy_is_called")) { BYTE *q = GET(g_nt, "NtQueryInformationProcess"), *m = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE); void *pb[6] = { 0 }; memcpy(m, q, 32); o_[0] = 0; ASK("copy", ((LONG (NTAPI *)(HANDLE, int, void *, ULONG, ULONG *))(void *)m)(GetCurrentProcess(), 0, pb, sizeof pb, NULL)); SAY(" own id=%d", (DWORD)(ULONG_PTR)pb[4] == GetCurrentProcessId()); put_row(); }
}
/* ==== the child of close and ods: writes "name=value" lines ==== */
static volatile LONG vn_; static char vt_[1500]; static HMODULE vm_[3];
static LONG CALLBACK veh_(EXCEPTION_POINTERS *x)
{
    EXCEPTION_RECORD *r = x->ExceptionRecord; DWORD i, l = (DWORD)strlen(vt_); vn_++; if (l > 1300) return r->ExceptionCode == 0xC0000008 || !(r->ExceptionFlags & 1) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
    l += (DWORD)snprintf(vt_ + l, 200, " {%08lX flags=%lX in %s n=%lu", r->ExceptionCode, r->ExceptionFlags, (BYTE *)r->ExceptionAddress >= (BYTE *)vm_[0] && (BYTE *)r->ExceptionAddress < (BYTE *)vm_[0] + 0x260000 ? "ntdll" : "another module", r->NumberParameters);
    for (i = 0; i < r->NumberParameters && i < 4; i++) l += (DWORD)snprintf(vt_ + l, 60, r->ExceptionInformation[i] < 0x10000 ? " %lX" : " address", (unsigned long)r->ExceptionInformation[i]);
    if ((r->ExceptionCode == 0x40010006 || r->ExceptionCode == 0x4001000A) && r->NumberParameters >= 2 && r->ExceptionInformation[1] > 0xFFFF) { if (r->ExceptionCode == 0x40010006) l += (DWORD)snprintf(vt_ + l, 60, " text=%.10s", (const char *)r->ExceptionInformation[1]); else l += (DWORD)snprintf(vt_ + l, 60, " text=%.10ls", (const WCHAR *)r->ExceptionInformation[1]); }
    snprintf(vt_ + l, 4, "}"); return EXCEPTION_CONTINUE_EXECUTION;
}
static int child_close(int strict)
{
    static const struct { const char *n; LONG_PTR h; } v[] = { { "0", 0 }, { "-1", -1 }, { "-2", -2 }, { "-3", -3 }, { "-4", -4 }, { "-5", -5 }, { "-6", -6 }, { "-7", -7 }, { "1", 1 }, { "3", 3 }, { "DEADBEEF", (LONG)0xDEADBEEF }, { "7FFFFFFC", 0x7FFFFFFC }, { "FFF0", 0xFFF0 }, { "closed_before", 0 }, { "protected", 0 } }; int i, k;
    static const char *const fn[] = { "NtClose", "CloseHandle", "WaitForSingleObject", "NtDuplicateObject", "SetEvent", "NtDuplicateObject_close_source", "GetHandleInformation" };
    vm_[0] = g_nt = GetModuleHandleW(L"ntdll.dll"); AddVectoredExceptionHandler(1, veh_); if (strict) { PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY p; memset(&p, 0, sizeof p); p.RaiseExceptionOnInvalidHandleReference = 1; p.HandleExceptionsPermanentlyEnabled = 1; printf("policy=%d\n", SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &p, sizeof p)); fflush(stdout); }
    for (k = 0; k < 7; k++) for (i = 0; i < 15; i++) { HANDLE h = (HANDLE)v[i].h, d = NULL; LONG s = 0; if (i >= 13) { h = CreateEventW(NULL, 0, 0, NULL); if (i == 13) CloseHandle(h); else SetHandleInformation(h, 2, 2); } vn_ = 0; vt_[0] = 0; SetLastError(0);
        switch (k) { case 0: s = NT(LONG, "NtClose", HANDLE)(h); break; case 1: s = CloseHandle(h); break; case 2: s = (LONG)WaitForSingleObject(h, 0); break; case 3: s = NT(LONG, "NtDuplicateObject", HANDLE, HANDLE, HANDLE, HANDLE *, ULONG, ULONG, ULONG)(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, 0, 2); break; case 4: s = SetEvent(h); break; case 5: s = i == 14 ? 0 : NT(LONG, "NtDuplicateObject", HANDLE, HANDLE, HANDLE, HANDLE *, ULONG, ULONG, ULONG)(GetCurrentProcess(), h, NULL, NULL, 0, 0, 1); break; default: { DWORD q; s = GetHandleInformation(h, &q); } }
        printf("%s(%s)=%lX/%lu handler=%ld%s\n", fn[k], v[i].n, (unsigned long)s, k == 0 || k == 3 || k == 5 ? 0 : GetLastError(), vn_, vt_); fflush(stdout); }
    return 0;
}
static int child_ods(void)
{
    static const ULONG_PTR a2[4] = { 5, 7, 9, 11 }; static const DWORD c[] = { 0x40010007, 0x40010005, 0x40010008, 0x40010009, 0x4001000A, 0x40010006, 0x4000001F, 0x406D1388, 0xE0000001, 0x40010003, 0x40010004 }; int i, k; ULONG_PTR a[4]; vm_[0] = g_nt = GetModuleHandleW(L"ntdll.dll"); AddVectoredExceptionHandler(1, veh_); setvbuf(stdout, NULL, _IONBF, 0);
#define ODS(n, call) do { vn_ = 0; vt_[0] = 0; SetLastError(77); call; i = (int)GetLastError(); printf("%s=last error=%d handler=%ld%s\n", n, i, vn_, vt_); } while (0)
    ODS("OutputDebugStringA", OutputDebugStringA("hello A")); ODS("OutputDebugStringW", OutputDebugStringW(L"hello W")); ODS("OutputDebugStringA(empty)", OutputDebugStringA("")); ODS("OutputDebugStringW(empty)", OutputDebugStringW(L"")); ODS("OutputDebugStringA(NULL)", OutputDebugStringA(NULL)); ODS("OutputDebugStringW(NULL)", OutputDebugStringW(NULL)); ODS("DbgPrint", ((ULONG (__cdecl *)(const char *, ...))GET(g_nt, "DbgPrint"))("dbg %d\n", 5));
    for (k = 0; k < 11; k++) for (i = 0; i < 3; i++) { char n[60]; int j; memcpy(a, a2, sizeof a); if (k == 4 || k == 5) { a[0] = 3; a[1] = k == 5 ? (ULONG_PTR)"ab" : (ULONG_PTR)L"ab"; a[2] = 3; a[3] = (ULONG_PTR)"ab"; } snprintf(n, 60, "RaiseException(%08lX,%d parameters)", c[k], i * 2); j = i; vn_ = 0; vt_[0] = 0; RaiseException(c[k], 0, (DWORD)i * 2, a); printf("%s=handler=%ld%s\n", n, vn_, vt_); i = j; }
    return 0;
}
static void debugged(const char *what, const WCHAR *args, int refuse, int show)
{
    WCHAR me[MAX_PATH], c[2 * MAX_PATH], o[MAX_PATH]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; HANDLE h; DEBUG_EVENT e; DWORD code = 0xFFFFFFFF, how, t0 = GetTickCount(); char *b, *p, *q; int first = 1, bp = 0; static char ev[4000]; ev[0] = 0;
    if (!CASE("%s.run", what)) return; GetModuleFileNameW(NULL, me, MAX_PATH); path_in(o, L"dbg.txt"); h = CreateFileW(o, GENERIC_READ | GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = h; _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" %ls", me, args);
    if (!CreateProcessW(me, c, NULL, NULL, TRUE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) { o_[0] = 0; SAY("not started"); put_row(); return; }
    while (GetTickCount() - t0 < 12000) { size_t l = strlen(ev); if (!WaitForDebugEvent(&e, 3000)) { TerminateProcess(pi.hProcess, 0xDEAD); snprintf(ev + l, 40, " NO EVENT FOR 3 S"); break; } how = DBG_CONTINUE;
        switch (e.dwDebugEventCode) { case EXCEPTION_DEBUG_EVENT: { EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord; if ((r->ExceptionCode == 0x80000003 || r->ExceptionCode == 0x4000001F) && bp < 1) { bp++; break; } if (l < 3500) snprintf(ev + l, 300, " EXC %08lX flags=%lX n=%lu chance=%lu;", r->ExceptionCode, r->ExceptionFlags, r->NumberParameters, e.u.Exception.dwFirstChance ? 1ul : 2ul); how = DBG_EXCEPTION_NOT_HANDLED; break; }
            case OUTPUT_DEBUG_STRING_EVENT: if (l < 3500) snprintf(ev + l, 300, " ODS unicode=%u length=%u;", e.u.DebugString.fUnicode, e.u.DebugString.nDebugStringLength); how = refuse ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE; break; case RIP_EVENT: if (l < 3500) snprintf(ev + l, 300, " RIP error=%lu type=%lu;", e.u.RipInfo.dwError, e.u.RipInfo.dwType); how = refuse ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE; break;
            case CREATE_PROCESS_DEBUG_EVENT: CloseHandle(e.u.CreateProcessInfo.hFile); break; case LOAD_DLL_DEBUG_EVENT: CloseHandle(e.u.LoadDll.hFile); break; case EXIT_PROCESS_DEBUG_EVENT: code = e.u.ExitProcess.dwExitCode; first = 0; break; default: break; }
        ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); if (!first) break; }
    WaitForSingleObject(pi.hProcess, 3000); b = slurp(h); o_[0] = 0; SAY("exit code=%lX", code); if (show) SAY(" the debugger saw:%s", ev); put_row();
    for (p = b; *p; p = q) { char *x; q = strchr(p, '\n'); if (q) *q++ = 0; else q = p + strlen(p); p[strcspn(p, "\r")] = 0; for (x = p; *x; x++) if (*x == '\t') *x = ' '; x = strchr(p, '='); if (!x) continue; *x++ = 0; if (CASE("%s.%s", what, p)) { o_[0] = 0; SAY("%s", x); put_row(); } } free(b);
}
static void grp_close(int arg) { WCHAR me[MAX_PATH]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH); run_lines("plain", me, L" child_close 0", NULL, 8000); run_lines("strict", me, L" child_close 1", NULL, 8000); debugged("under_a_debugger", L"child_close 0", 0, 0); debugged("strict_under_a_debugger", L"child_close 1", 0, 0); }
static void grp_ods(int arg) { WCHAR me[MAX_PATH]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH); run_lines("no_debugger", me, L" child_ods", NULL, 8000); debugged("debugger_continues", L"child_ods", 0, 1); debugged("debugger_refuses", L"child_ods", 1, 1); }
/* ==== resume ==== */
static HRESULT STDMETHODCALLTYPE cf_qi(IClassFactory *t, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE cf_ref(IClassFactory *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE cf_ci(IClassFactory *t, IUnknown *u, REFIID r, void **o) { (void)t; (void)u; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cf_ls(IClassFactory *t, BOOL b) { (void)t; (void)b; return S_OK; }
static IClassFactoryVtbl cf_v = { cf_qi, cf_ref, cf_ref, cf_ci, cf_ls }; static IClassFactory cf_ = { &cf_v };
static void grp_resume(int arg)
{
    static const struct { const char *n; DWORD ctx, fl; int k; } x[] = { { "nothing_registered", 0, 0, 0 }, { "INPROC.suspended", 1, 4, 0 }, { "INPROC.not_suspended", 1, 1, 0 }, { "INPROC_HANDLER.suspended", 2, 4, 0 }, { "LOCAL.suspended", 4, 4, 0 }, { "LOCAL.not_suspended", 4, 1, 0 }, { "LOCAL_and_INPROC.suspended", 5, 4, 0 }, { "LOCAL_and_INPROC.not_suspended", 5, 1, 0 }, { "LOCAL.suspended.revoked", 4, 4, 1 }, { "LOCAL.not_suspended.revoked", 4, 1, 1 }, { "INPROC.suspended.revoked", 1, 4, 1 }, { "not_initialized", 0, 0, 2 }, { "MTA.nothing_registered", 0, 0, 3 } }; int i; CLSID id = { 0x14401440, 0x335, 0x1440, { 1, 2, 3, 4, 5, 6, 7, 8 } }; (void)arg;
    for (i = 0; i < 13; i++) if (CASE("%s", x[i].n)) { DWORD c = 0; IUnknown *u = NULL; o_[0] = 0; if (x[i].k != 2) CoInitializeEx(NULL, x[i].k == 3 ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); if (x[i].ctx) { ASK("register", CoRegisterClassObject(&id, (IUnknown *)&cf_, x[i].ctx, x[i].fl, &c)); if (x[i].k == 1) ASK("revoke", CoRevokeClassObject(c)); else if (x[i].ctx & 1) ASK("CoGetClassObject(INPROC)", CoGetClassObject(&id, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&u)); }
        ASK("resume", CoResumeClassObjects()); ASK("again", CoResumeClassObjects()); ASK("suspend", CoSuspendClassObjects()); ASK("resume", CoResumeClassObjects()); if ((x[i].ctx & 1) && x[i].k != 1) ASK("CoGetClassObject(INPROC)", CoGetClassObject(&id, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&u)); put_row(); NEXT_PROCESS(); }
}
/* ==== rawname ==== */
static void grp_rawname(int arg)
{
    RAWINPUTDEVICELIST l[64]; UINT n = 64, i; (void)arg; n = GetRawInputDeviceList(l, &n, sizeof *l); if (CASE("count")) { int m = 0, k = 0, h = 0; for (i = 0; n != (UINT)-1 && i < n; i++) { if (l[i].dwType == 0) m++; else if (l[i].dwType == 1) k++; else h++; } o_[0] = 0; SAY("mice=%d keyboards=%d others=%d", m, k, h); put_row(); }
    for (i = 0; n != (UINT)-1 && i < n; i++) if (CASE("%s_%u", l[i].dwType == 0 ? "mouse" : l[i].dwType == 1 ? "keyboard" : "other", i)) { WCHAR w[300] = L"", s[130]; UINT z = 300; static const DWORD ac[] = { 0, GENERIC_READ, GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE, FILE_READ_ATTRIBUTES }; int k; HANDLE h = INVALID_HANDLE_VALUE; o_[0] = 0; GetRawInputDeviceInfoW(l[i].hDevice, RIDI_DEVICENAME, w, &z); SAY("%.24ls..", w);
        for (k = 4; k >= 0; k--) { SetLastError(0); h = CreateFileW(w, ac[k], 3, NULL, OPEN_EXISTING, 0, NULL); SAY(" access %lX=%s/%lu", ac[k], h == INVALID_HANDLE_VALUE ? "no" : "ok", h == INVALID_HANDLE_VALUE ? GetLastError() : 0); if (k && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
        if (h != INVALID_HANDLE_VALUE) { HIDD_ATTRIBUTES a; PHIDP_PREPARSED_DATA pp = NULL; ULONG b = 0; DWORD g; char rb[64]; a.Size = sizeof a; YES("HidD_GetAttributes", HidD_GetAttributes(h, &a)); s[0] = 0; YES("HidD_GetProductString", HidD_GetProductString(h, s, sizeof s)); YES("HidD_GetManufacturerString", HidD_GetManufacturerString(h, s, sizeof s)); YES("HidD_GetSerialNumberString", HidD_GetSerialNumberString(h, s, sizeof s)); YES("HidD_GetPreparsedData", HidD_GetPreparsedData(h, &pp)); YES("HidD_GetNumInputBuffers", HidD_GetNumInputBuffers(h, &b)); YES("ReadFile", ReadFile(h, rb, 64, &g, NULL)); SAY(" type=%lu", GetFileType(h)); } put_row(); }
}
/* ==== mouse ==== */
static int sgn_; static void moves(int dy)
{
    int d; POINT p; for (d = 1; d <= 40; d++) { SetCursorPos(400, 400); mouse_event(MOUSEEVENTF_MOVE, (DWORD)(dy ? 0 : sgn_ * d), (DWORD)(dy ? sgn_ * d : 0), 0, 0); Sleep(4); GetCursorPos(&p); SAY(" %ld", (dy ? p.y : p.x) - 400); if (dy ? p.x != 400 : p.y != 400) SAY("(%ld)", (dy ? p.x : p.y) - 400); }
}
static void grp_mouse(int arg)
{
    static const int sp[] = { 10, 1, 4, 6, 14, 20 }; static const struct { const char *n; int m[3]; } acc[] = { { "precision_on", { 6, 10, 1 } }, { "precision_off", { 0, 0, 0 } }, { "old_acceleration_4_12_2", { 4, 12, 2 } } }; int i, k, j, old[3], os; POINT p; (void)arg; SystemParametersInfoW(SPI_GETMOUSE, 0, old, 0); SystemParametersInfoW(SPI_GETMOUSESPEED, 0, &os, 0);
    if (CASE("before")) { o_[0] = 0; SAY("SPI_GETMOUSE=%d %d %d speed=%d screen=%dx%d", old[0], old[1], old[2], os, GetSystemMetrics(0), GetSystemMetrics(1)); put_row(); }
    for (k = 0; k < 3; k++) for (i = 0; i < 6; i++) if ((k < 2 || i < 1) && CASE("%s.speed_%d", acc[k].n, sp[i])) { o_[0] = 0; YES("set", SystemParametersInfoW(SPI_SETMOUSE, 0, (void *)acc[k].m, 0)); YES("speed", SystemParametersInfoW(SPI_SETMOUSESPEED, 0, (void *)(INT_PTR)sp[i], 0)); sgn_ = 1; SAY(" right:"); moves(0); sgn_ = -1; SAY("; left:"); moves(0); if (!i) { SAY("; up:"); moves(1); }
        SetCursorPos(400, 400); for (j = 0; j < 100; j++) mouse_event(MOUSEEVENTF_MOVE, (DWORD)-1, 0, 0, 0); Sleep(20); GetCursorPos(&p); SAY("; 100 times -1: %ld", p.x - 400); SetCursorPos(400, 400); for (j = 0; j < 100; j++) { mouse_event(MOUSEEVENTF_MOVE, 1, 0, 0, 0); Sleep(3); } GetCursorPos(&p); SAY("; 100 times 1, 3 ms apart: %ld", p.x - 400); SetCursorPos(400, 400); for (j = 0; j < 10; j++) { mouse_event(MOUSEEVENTF_MOVE, 7, 3, 0, 0); Sleep(3); } GetCursorPos(&p); SAY("; 10 times (7,3): (%ld,%ld)", p.x - 400, p.y - 400); put_row(); }
    SystemParametersInfoW(SPI_SETMOUSE, 0, old, 0); SystemParametersInfoW(SPI_SETMOUSESPEED, 0, (void *)(INT_PTR)os, 0);
}
/* ==== crc ==== */
static void grp_crc(int arg)
{
    static const char *const f[] = { "base", "dwNumActions_1", "guidActionMap_byte0", "guidActionMap_byte15", "dwGenre", "dwBufferSize", "lAxisMin", "lAxisMax", "hInstString", "tszActionMap", "action0.uAppData", "action1.uAppData", "action0.dwSemantic", "action1.dwSemantic", "action0.dwFlags", "action0.lptszActionName", "dwCRC_before", "ftTimeStamp", "actions_swapped", "base_flag_INITIALIZE", "base_flag_HWDEFAULTS", "three_actions", "guid_zero_genre_same", "A_version" }; int i, k; (void)arg;
    for (i = 0; i < 24; i++) if (CASE("%s", f[i])) { IDirectInput8W *d = NULL; IDirectInputDevice8W *v[2] = { 0 }; HRESULT h; o_[0] = 0; h = DirectInput8Create(GetModuleHandleW(NULL), 0x800, i == 23 ? &IID_IDirectInput8A : &IID_IDirectInput8W, (void **)&d, NULL); if (!d) { SAY("no DirectInput %08lX", (unsigned long)h); put_row(); continue; } IDirectInput8_CreateDevice(d, &GUID_SysKeyboard, &v[0], NULL); IDirectInput8_CreateDevice(d, &GUID_SysMouse, &v[1], NULL);
        for (k = 0; k < 2; k++) { DIACTIONW a[3]; DIACTIONFORMATW m; DWORD fl = DIDBAM_DEFAULT; if (!v[k]) { SAY(" no device"); continue; } memset(a, 0, sizeof a); memset(&m, 0, sizeof m); a[0].uAppData = 1; a[0].dwSemantic = 0x81000401 /* keyboard W area */; a[0].lptszActionName = L"one"; a[1].uAppData = 2; a[1].dwSemantic = 0x82000201 | 0x100; a[1].lptszActionName = L"two"; a[2] = a[0]; a[2].uAppData = 3; a[2].dwSemantic = 0x8100041E; a[0].dwSemantic = 0x8100041E - 1; a[1].dwSemantic = 0x02008C01 - 0x02008C01 + 0x81000420;
            m.dwSize = sizeof m; m.dwActionSize = sizeof(DIACTIONW); m.dwNumActions = 2; m.dwDataSize = i == 1 ? 4 : i == 21 ? 12 : 8; m.rgoAction = a; m.guidActionMap.Data1 = 0x14401440; m.guidActionMap.Data4[7] = 0x33; m.dwGenre = 0x01000000; m.dwBufferSize = 16; m.lAxisMin = -100; m.lAxisMax = 100; wcscpy(m.tszActionMap, L"map");
            switch (i) { case 1: m.dwNumActions = 1; break; case 2: m.guidActionMap.Data1++; break; case 3: m.guidActionMap.Data4[7]++; break; case 4: m.dwGenre = 0x02000000; break; case 5: m.dwBufferSize++; break; case 6: m.lAxisMin++; break; case 7: m.lAxisMax++; break; case 8: m.hInstString = GetModuleHandleW(NULL); break; case 9: wcscpy(m.tszActionMap, L"mbp"); break; case 10: a[0].uAppData = 5; break; case 11: a[1].uAppData = 5; break; case 12: a[0].dwSemantic++; break; case 13: a[1].dwSemantic++; break; case 14: a[0].dwFlags = 1; break; case 15: a[0].lptszActionName = L"xne"; break; case 16: m.dwCRC = 0x12345678; break; case 17: m.ftTimeStamp.dwLowDateTime = 5; break; case 18: { DIACTIONW t = a[0]; a[0] = a[1]; a[1] = t; break; } case 19: fl = DIDBAM_INITIALIZE; break; case 20: fl = DIDBAM_HWDEFAULTS; break; case 21: m.dwNumActions = 3; break; case 22: memset(&m.guidActionMap, 0, 16); break; case 23: { DIACTIONFORMATA ma; DIACTIONA aa[2]; memset(aa, 0, sizeof aa); memset(&ma, 0, sizeof ma); aa[0].uAppData = 1; aa[0].dwSemantic = a[0].dwSemantic; aa[0].lptszActionName = "one"; aa[1].uAppData = 2; aa[1].dwSemantic = a[1].dwSemantic; aa[1].lptszActionName = "two"; ma.dwSize = sizeof ma; ma.dwActionSize = sizeof(DIACTIONA); ma.dwNumActions = 2; ma.dwDataSize = 8; ma.rgoAction = aa; ma.guidActionMap = m.guidActionMap; ma.dwGenre = m.dwGenre; ma.dwBufferSize = 16; ma.lAxisMin = -100; ma.lAxisMax = 100; strcpy(ma.tszActionMap, "map"); h = ((HRESULT (STDMETHODCALLTYPE *)(void *, DIACTIONFORMATA *, const char *, DWORD))(void *)v[k]->lpVtbl->BuildActionMap)(v[k], &ma, NULL, fl); SAY(" %s=%08lX crc=%08lX", k ? "mouse" : "keyboard", (unsigned long)h, ma.dwCRC); continue; } default: break; }
            h = IDirectInputDevice8_BuildActionMap(v[k], &m, NULL, fl); SAY(" %s=%08lX crc=%08lX how=%lX/%lX obj=%lX/%lX time=%d", k ? "mouse" : "keyboard", (unsigned long)h, m.dwCRC, a[0].dwHow, a[1].dwHow, a[0].dwObjID, a[1].dwObjID, m.ftTimeStamp.dwLowDateTime != 0); } put_row(); }
}
static const Group groups[] = { { "stub", grp_stub, 0, 0, 3000 }, { "close", grp_close, 0, 0, 30000 }, { "ods", grp_ods, 0, 0, 25000 }, { "resume", grp_resume, 0, 0, 5000 }, { "rawname", grp_rawname, 0, 0, 8000 }, { "mouse", grp_mouse, 0, 0, 20000 }, { "crc", grp_crc, 0, 0, 5000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)restart_rows; if (argc > 2 && !strcmp(argv[1], "child_close")) return child_close(atoi(argv[2])); if (argc > 1 && !strcmp(argv[1], "child_ods")) return child_ods(); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440conf"); }
