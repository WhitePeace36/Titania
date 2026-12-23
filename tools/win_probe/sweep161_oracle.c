/*
 * sweep161_oracle.c - suite "q1440game": thread names across processes, which media and system DLLs exist and load, one COM class,
 * device topology, WMI class Win32_Bus. Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <ole2.h>
#include <wbemcli.h>
#include <mmdeviceapi.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "version.lib")

static WCHAR g_self[MAX_PATH];
typedef PF(HRESULT, (WINAPI *GetDesc))(HANDLE, PWSTR *);
typedef PF(HRESULT, (WINAPI *SetDesc))(HANDLE, PCWSTR);
static GetDesc gd; static SetDesc sd;

/* ---- 1. thread names ---- */
typedef struct { DWORD tid_named, tid_bare, tid_gone; HRESULT set, own, back; HANDLE gone; WCHAR now[64]; } Names;
static HANDLE g_ev;
static DWORD WINAPI idle(void *p) { (void)p; WaitForSingleObject(g_ev, 20000); return 0; }
static DWORD WINAPI quick(void *p) { (void)p; return 7; }
/* the other process: "names MAP GO TELL": GO ends it, TELL (auto reset) asks for the names as it sees them */
static int names_main(char **a)
{
    Names *n = MapViewOfFile((HANDLE)(ULONG_PTR)strtoull(a[2], NULL, 10), FILE_MAP_ALL_ACCESS, 0, 0, sizeof *n); HANDLE ready = (HANDLE)(ULONG_PTR)strtoull(a[4], NULL, 10), t, h; PWSTR w = NULL;
    g_ev = (HANDLE)(ULONG_PTR)strtoull(a[3], NULL, 10);
    t = CreateThread(NULL, 0, idle, NULL, 0, &n->tid_named); n->set = sd(t, L"q1440 worker"); n->own = gd(t, &w); if (w) LocalFree(w);
    CreateThread(NULL, 0, idle, NULL, 0, &n->tid_bare);
    h = CreateThread(NULL, 0, quick, NULL, CREATE_SUSPENDED, &n->tid_gone); sd(h, L"gone"); ResumeThread(h); WaitForSingleObject(h, 5000); n->gone = h;
    sd(GetCurrentThread(), L"main name");
    SetEvent(ready);
    while (WaitForSingleObject(g_ev, 20) == WAIT_TIMEOUT) { w = NULL; n->back = gd(t, &w); if (w) { wcsncpy(n->now, w, 63); LocalFree(w); } }
    return 0;
}
static void row_get(HANDLE h)
{
    PWSTR w = (PWSTR)SENT; char t[100];
    CALL(gd(h, &w));
    if (w == (PWSTR)SENT) strcpy(t, "pointer=untouched"); else if (!w) strcpy(t, "pointer=NULL"); else { snprintf(t, sizeof t, "text=[%ls] LocalSize=%d", w, (int)LocalSize(w)); LocalFree(w); }
    ROWST("%s last_error=%s", t, g_err == SEED ? "kept" : "set");
}
static void grp_names(int arg)
{
    static const struct { const char *n; DWORD a; } acc[] = { { "ALL", THREAD_ALL_ACCESS }, { "QUERY_LIMITED", THREAD_QUERY_LIMITED_INFORMATION }, { "QUERY", THREAD_QUERY_INFORMATION }, { "SYNCHRONIZE", SYNCHRONIZE }, { "SET_LIMITED", THREAD_SET_LIMITED_INFORMATION }, { "SET", THREAD_SET_INFORMATION }, { "SET_LIMITED_and_QUERY_LIMITED", THREAD_SET_LIMITED_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION } };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL), go = CreateEventW(&sa, TRUE, FALSE, NULL), rdy = CreateEventW(&sa, TRUE, FALSE, NULL), h; Names *n = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *n);
    STARTUPINFOW si; PROCESS_INFORMATION pi, ps; WCHAR c[MAX_PATH + 80]; int i, k; DWORD tid[3]; static const char *const tn[] = { "named", "never_named", "main" }; (void)arg;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    _snwprintf(c, MAX_PATH + 80, L"\"%ls\" names %llu %llu %llu", g_self, (ULONGLONG)(ULONG_PTR)m, (ULONGLONG)(ULONG_PTR)go, (ULONGLONG)(ULONG_PTR)rdy);
    CreateProcessW(g_self, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi); k = WaitForSingleObject(rdy, 5000);
    CreateProcessW(g_self, c, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &ps);
    INFO("setup", "ready=%d set_in_the_other_process=%08lx get_there=%08lx", !k, n->set, n->own);
    tid[0] = n->tid_named; tid[1] = n->tid_bare; tid[2] = pi.dwThreadId;
    if (CASE("Get.other.main.handle_of_CreateProcess")) row_get(pi.hThread);
    if (CASE("Get.other.suspended_before_start.handle_of_CreateProcess")) row_get(ps.hThread);
    for (k = 0; k < 3; k++) for (i = 0; i < 7; i++) {
        if (!CASE("Get.other.%s.OpenThread_%s", tn[k], acc[i].n)) continue;
        h = OpenThread(acc[i].a, FALSE, tid[k]); if (!h) { SKIPROW("OpenThread"); continue; }
        row_get(h); CloseHandle(h);
    }
    if (CASE("Get.other.ended_thread")) { h = NULL; DuplicateHandle(pi.hProcess, n->gone, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS); row_get(h); CloseHandle(h); }
    for (i = 0; i < 7; i++) {
        WCHAR w[40]; if (!CASE("Set.other.never_named.OpenThread_%s", acc[i].n)) continue;
        h = OpenThread(acc[i].a, FALSE, tid[1]); _snwprintf(w, 40, L"set%d", i); CALL(sd(h, w)); { LONGLONG r = g_ret; PWSTR q = NULL; HANDLE a = OpenThread(THREAD_ALL_ACCESS, FALSE, tid[1]); gd(a, &q); g_ret = r; ROWST("read_back=[%ls]", q ? q : L"(null)"); LocalFree(q); CloseHandle(a); } CloseHandle(h);
    }
    if (CASE("Set.other.named.seen_by_the_other_process")) { h = OpenThread(THREAD_ALL_ACCESS, FALSE, tid[0]); CALL(sd(h, L"from outside")); Sleep(200); ROWST("it reads %08lx [%ls]", n->back, n->now); CloseHandle(h); }
    if (CASE("Set.other.NULL_name")) { h = OpenThread(THREAD_ALL_ACCESS, FALSE, tid[0]); CALL(sd(h, NULL)); ROWST("-"); CloseHandle(h); }
    if (CASE("Get.other.after_NULL_name")) { h = OpenThread(THREAD_ALL_ACCESS, FALSE, tid[0]); sd(h, L"x"); sd(h, NULL); row_get(h); CloseHandle(h); }
    if (CASE("Get.other.after_empty_name")) { h = OpenThread(THREAD_ALL_ACCESS, FALSE, tid[0]); sd(h, L"x"); sd(h, L""); row_get(h); CloseHandle(h); }
    SetEvent(go); WaitForSingleObject(pi.hProcess, 5000);
    if (CASE("Get.other.process_ended.main")) row_get(pi.hThread);
    if (CASE("Set.other.process_ended.main")) { CALL(sd(pi.hThread, L"late")); ROWST("-"); }
    if (CASE("Get.other.process_ended.main.after_Set")) { sd(pi.hThread, L"late"); row_get(pi.hThread); }
    TerminateProcess(ps.hProcess, 0);
    h = CreateThread(NULL, 0, quick, NULL, CREATE_SUSPENDED, NULL); sd(h, L"mine"); ResumeThread(h); WaitForSingleObject(h, 5000);
    if (CASE("Get.own.ended_thread")) row_get(h);
    if (CASE("Set.own.ended_thread")) { CALL(sd(h, L"later")); ROWST("-"); }
    if (CASE("Get.own.ended_thread.after_Set")) { sd(h, L"later"); row_get(h); }
    if (CASE("Get.own.never_named")) row_get(GetCurrentThread());
    if (CASE("Get.bad_handle")) row_get((HANDLE)(ULONG_PTR)0x7654320);
    if (CASE("Get.NULL_handle")) row_get(NULL);
    if (CASE("Get.process_handle")) row_get(ps.hProcess);
    if (CASE("Get.NULL_pointer")) { CALL(gd(GetCurrentThread(), NULL)); ROWST("-"); }
}

/* ---- 2. DLLs ---- */
static const WCHAR *const dll[] = { L"msvproc.dll", L"gamemode.dll", L"msmpeg2adec.dll", L"msmpeg2vdec.dll", L"mfperfhelper.dll", L"MDMRegistration.dll", L"drvstore.dll", L"mfplat.dll", L"mf.dll", L"msmpeg2enc.dll", L"mfh264enc.dll", L"mfaacenc.dll", L"MP3DMOD.DLL", L"wmvdecod.dll", L"colorcnv.dll", L"resampledmo.dll", L"mfsvr.dll", L"mfh265enc.dll", L"MSAudDecMFT.dll", L"mfmp4srcsnk.dll", L"dxva2.dll", L"d3d9.dll", L"xinput1_4.dll", L"xinput9_1_0.dll", L"XInputUap.dll", L"GameInput.dll", L"gameux.dll", L"xgameruntime.dll", L"GamePanel.exe", L"gamingtcui.dll", L"wmvcore.dll", L"wmasf.dll", L"quartz.dll", L"d3dcompiler_47.dll", L"X3DAudio1_7.dll", L"XAudio2_9.dll", L"XAudio2_8.dll", L"dsound.dll", L"dinput8.dll", L"dinput.dll", L"d3d11.dll", L"d3d12.dll", L"D3D12Core.dll", L"DirectML.dll", L"vulkan-1.dll", L"OpenCL.dll" };
static void version(const WCHAR *f, char *o)
{
    DWORD z, n = GetFileVersionInfoSizeW(f, &z); void *b = malloc(n + 8); VS_FIXEDFILEINFO *v; UINT l; strcpy(o, "no version");
    if (n && GetFileVersionInfoW(f, 0, n, b) && VerQueryValueW(b, L"\\", (void **)&v, &l)) sprintf(o, "%u.%u.%u", HIWORD(v->dwFileVersionMS), LOWORD(v->dwFileVersionMS), HIWORD(v->dwFileVersionLS));
    free(b);
}
static void grp_dlls(int arg)
{
    int i; WCHAR win[MAX_PATH]; BOOL wow = FALSE; (void)arg;
    IsWow64Process(GetCurrentProcess(), &wow); GetWindowsDirectoryW(win, MAX_PATH);
    for (i = 0; i < (int)(sizeof dll / sizeof *dll); i++) {
        WCHAR a[MAX_PATH], b[MAX_PATH], c[MAX_PATH] = L"-"; char v[60], v2[60]; HMODULE m; int e1, e2; char *p;
        if (!CASE("dll.%ls", dll[i])) continue;
        _snwprintf(a, MAX_PATH, L"%ls\\%ls\\%ls", win, wow ? L"Sysnative" : L"System32", dll[i]); _snwprintf(b, MAX_PATH, L"%ls\\SysWOW64\\%ls", win, dll[i]);
        e1 = GetFileAttributesW(a) != INVALID_FILE_ATTRIBUTES; e2 = GetFileAttributesW(b) != INVALID_FILE_ATTRIBUTES; version(a, v); version(b, v2);
        m = NULL; CALL((m = LoadLibraryW(dll[i])) != NULL);
        if (m) GetModuleFileNameW(m, c, MAX_PATH);
        for (p = v; *p; p++) if (*p == '\n') *p = ' ';
        ROW("(LoadLibraryW) System32=%d (%s) SysWOW64=%d (%s) loaded_from=%s", e1, v, e2, v2, !m ? "-" : wcsstr(c, L"ystem32") || wcsstr(c, L"SYSTEM32") ? "System32" : wcsstr(c, L"SysW") || wcsstr(c, L"SysWOW64") || wcsstr(c, L"SYSWOW64") ? "SysWOW64" : "elsewhere");
    }
    for (i = 0; i < 7; i++) {
        static char o[5800]; int n = 0, j, named = 0; HMODULE m; BYTE *q; IMAGE_NT_HEADERS *nt; IMAGE_EXPORT_DIRECTORY *x;
        if (!CASE("exports.%ls", dll[i])) continue;
        m = LoadLibraryExW(dll[i], NULL, DONT_RESOLVE_DLL_REFERENCES); if (!m) { SKIPROW("not_there"); continue; }
        q = (BYTE *)m; nt = (void *)(q + ((IMAGE_DOS_HEADER *)q)->e_lfanew); x = (void *)(q + nt->OptionalHeader.DataDirectory[0].VirtualAddress); o[0] = 0;
        if (!nt->OptionalHeader.DataDirectory[0].Size) { SKIPROW("no_exports"); continue; }
        for (j = 0; j < (int)x->NumberOfNames && n < 5600; j++, named++) n += snprintf(o + n, sizeof o - (size_t)n, "%s@%u ", (char *)q + ((DWORD *)(q + x->AddressOfNames))[j], (unsigned)(((WORD *)(q + x->AddressOfNameOrdinals))[j] + x->Base));
        g_ret = x->NumberOfFunctions; g_err = SEED; g_exc = 0; ROW("(functions) base=%lu names=%lu listed=%d: %s", x->Base, x->NumberOfNames, named, o);
    }
}

/* ---- 3. the class ---- */
static void reg_text(HKEY root, const WCHAR *sub, const WCHAR *name, REGSAM view, char *o, int n)
{
    HKEY k; WCHAR w[300]; DWORD c = sizeof w - 2, t = 0; LONG e = RegOpenKeyExW(root, sub, 0, KEY_READ | view, &k);
    if (e) { snprintf(o, (size_t)n, "(no key, %ld)", e); return; }
    memset(w, 0, sizeof w); e = RegQueryValueExW(k, name, NULL, &t, (BYTE *)w, &c); RegCloseKey(k);
    if (e) snprintf(o, (size_t)n, "(no value, %ld)", e); else snprintf(o, (size_t)n, "[%.290ls]", w);
}
static void grp_class(int arg)
{
    static const WCHAR id[] = L"{05921124-5057-483e-a037-e9497b523590}"; static const REGSAM vw[] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY }; static const char *const vn[] = { "64", "32" }; int i; CLSID c; (void)arg;
    for (i = 0; i < 2; i++) {
        char a[320], b[320], t[320], l[320], ap[320], pg[320]; WCHAR s[200]; HKEY k; LONG e;
        if (!CASE("class.registry_view_%s", vn[i])) continue;
        _snwprintf(s, 200, L"CLSID\\%ls", id); e = RegOpenKeyExW(HKEY_CLASSES_ROOT, s, 0, KEY_READ | vw[i], &k); if (!e) RegCloseKey(k);
        reg_text(HKEY_CLASSES_ROOT, s, NULL, vw[i], a, 320); reg_text(HKEY_CLASSES_ROOT, s, L"AppID", vw[i], ap, 320); _snwprintf(s, 200, L"CLSID\\%ls\\InprocServer32", id); reg_text(HKEY_CLASSES_ROOT, s, NULL, vw[i], b, 320); reg_text(HKEY_CLASSES_ROOT, s, L"ThreadingModel", vw[i], t, 320);
        _snwprintf(s, 200, L"CLSID\\%ls\\LocalServer32", id); reg_text(HKEY_CLASSES_ROOT, s, NULL, vw[i], l, 320); _snwprintf(s, 200, L"CLSID\\%ls\\ProgID", id); reg_text(HKEY_CLASSES_ROOT, s, NULL, vw[i], pg, 320);
        g_ret = e; g_err = SEED; g_exc = 0; ROW("(error of the key) name=%s InprocServer32=%s ThreadingModel=%s LocalServer32=%s AppID=%s ProgID=%s", a, b, t, l, ap, pg);
    }
    if (CASE("class.other_places")) {
        char a[320], b[320], p[320], r[320]; WCHAR s[200];
        _snwprintf(s, 200, L"Interface\\%ls", id); reg_text(HKEY_CLASSES_ROOT, s, NULL, 0, a, 320); _snwprintf(s, 200, L"AppID\\%ls", id); reg_text(HKEY_CLASSES_ROOT, s, NULL, 0, b, 320); _snwprintf(s, 200, L"PackagedCom\\ClassIndex\\%ls", id); reg_text(HKEY_CLASSES_ROOT, s, NULL, 0, p, 320);
        _snwprintf(s, 200, L"SOFTWARE\\Microsoft\\WindowsRuntime\\CLSID\\%ls", id); reg_text(HKEY_LOCAL_MACHINE, s, NULL, KEY_WOW64_64KEY, r, 320); CALL(0); g_err = SEED; ROW("Interface=%s AppID=%s PackagedCom=%s WindowsRuntime=%s", a, b, p, r);
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED); CLSIDFromString(id, &c);
    for (i = 0; i < 2; i++) if (CASE("class.CoCreateInstance.%s", i ? "ALL" : "INPROC_SERVER")) { IUnknown *u = NULL; static const GUID unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }; CALL(CoCreateInstance(&c, NULL, i ? CLSCTX_ALL : CLSCTX_INPROC_SERVER, &unk, (void **)&u)); ROWST("object=%d", u != NULL); if (u) IUnknown_Release(u); }
}

/* ---- 4. device topology and WMI ---- */
static void grp_topo(int arg)
{
    static const CLSID ce = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } }; static const IID ie = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } }, it = { 0x2A07407E, 0x6497, 0x4A18, { 0x97, 0x87, 0x32, 0xF7, 0x9B, 0xD0, 0xD9, 0x8F } };
    IMMDeviceEnumerator *e = NULL; IMMDeviceCollection *c = NULL; IMMDevice *d = NULL; UINT n = 0; int f; (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (CASE("topology.enumerator")) { CALL(CoCreateInstance(&ce, NULL, CLSCTX_ALL, &ie, (void **)&e)); ROWST("-"); }
    if (!e) return;
    for (f = 0; f < 2; f++) {
        if (CASE("topology.%s.active_devices", f ? "capture" : "render")) { c = NULL; n = 99; CALL(IMMDeviceEnumerator_EnumAudioEndpoints(e, f ? eCapture : eRender, DEVICE_STATE_ACTIVE, &c)); if (c) IMMDeviceCollection_GetCount(c, &n); ROWST("count=%u", n); }
        if (CASE("topology.%s.default_endpoint", f ? "capture" : "render")) { d = NULL; CALL(IMMDeviceEnumerator_GetDefaultAudioEndpoint(e, f ? eCapture : eRender, eConsole, &d)); ROWST("device=%d", d != NULL); }
        if (CASE("topology.%s.Activate_IDeviceTopology", f ? "capture" : "render")) { void *t = SENT; if (!d) { SKIPROW("no_audio_device"); continue; } CALL(IMMDevice_Activate(d, &it, CLSCTX_ALL, NULL, &t)); ROWST("object=%s", t == SENT ? "untouched" : t ? "yes" : "NULL"); }
    }
}
static void grp_wmi(int arg)
{
    static const CLSID cl = { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0, 0xAA, 0, 0x4B, 0x2E, 0x24 } }; static const IID il = { 0xDC12A687, 0x737F, 0x11CF, { 0x88, 0x4D, 0, 0xAA, 0, 0x4B, 0x2E, 0x24 } };
    static const WCHAR *const q[] = { L"Win32_Bus", L"Win32_PnPEntity", L"Win32_NoSuchClass" }; IWbemLocator *l = NULL; IWbemServices *s = NULL; BSTR ns = SysAllocString(L"ROOT\\CIMV2"), wql = SysAllocString(L"WQL"); int i; (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED); CoInitializeSecurity(NULL, -1, NULL, NULL, 0, 3, NULL, 0, NULL);
    if (CASE("wmi.connect")) { CoCreateInstance(&cl, NULL, CLSCTX_INPROC_SERVER, &il, (void **)&l); CALL(l ? l->lpVtbl->ConnectServer(l, ns, NULL, NULL, NULL, 0, NULL, NULL, &s) : E_POINTER); ROWST("-"); }
    if (!s) return;
    CoSetProxyBlanket((IUnknown *)s, 10, 0, NULL, 3, 3, NULL, 0);
    for (i = 0; i < 3; i++) {
        BSTR n = SysAllocString(q[i]), t; WCHAR w[100]; IEnumWbemClassObject *e = NULL; IWbemClassObject *o = NULL, *first = NULL; ULONG got = 0; int rows = 0; HRESULT hr = 0;
        if (CASE("wmi.GetObject.%ls", q[i])) { CALL(s->lpVtbl->GetObject(s, n, 0, NULL, &o, NULL)); ROWST("object=%d", o != NULL); if (o) o->lpVtbl->Release(o); }
        if (!CASE("wmi.select_all.%ls", q[i])) continue;
        _snwprintf(w, 100, L"SELECT * FROM %ls", q[i]); t = SysAllocString(w); CALL(s->lpVtbl->ExecQuery(s, wql, t, 0x30, NULL, &e));
        if (e) { CoSetProxyBlanket((IUnknown *)e, 10, 0, NULL, 3, 3, NULL, 0); while ((hr = e->lpVtbl->Next(e, 8000, 1, &o, &got)) == 0 && got) { rows++; if (!first) first = o; else o->lpVtbl->Release(o); } }
        ROWST("rows=%s last_Next=%08lX", i == 1 ? rows ? "many" : "0" : rows > 9 ? "ten_or_more" : (char[2]){ (char)('0' + rows), 0 }, hr);
        if (first && !i) {
            static char d[3000]; int k = 0; BSTR pn; VARIANT v; CIMTYPE ct; LONG fl; first->lpVtbl->BeginEnumeration(first, 0x40 /* WBEM_FLAG_NONSYSTEM_ONLY */);
            while (!first->lpVtbl->Next(first, 0, &pn, &v, &ct, &fl) && k < 2800) {
                if (!wcscmp(pn, L"SystemName")) k += sprintf(d + k, "%ls:%ld=(left out) ", pn, ct); else if (V_VT(&v) == VT_BSTR) k += sprintf(d + k, "%ls:%ld=[%.60ls] ", pn, ct, V_BSTR(&v)); else if (V_VT(&v) == VT_I4) k += sprintf(d + k, "%ls:%ld=%ld ", pn, ct, V_I4(&v)); else k += sprintf(d + k, "%ls:%ld=vt%d ", pn, ct, V_VT(&v));
                VariantClear(&v); SysFreeString(pn);
            }
            INFO("wmi.first_row.Win32_Bus", "%s", d);
        } else if (!i) INFO("wmi.first_row.Win32_Bus", "none");
    }
}
static const Group groups[] = {
    { "game_env", grp_env, 0, 0, 5000 }, { "thread", grp_names, 0, 0, 20000 }, { "files", grp_dlls, 0, 0, 25000 }, { "com", grp_class, 0, 0, 12000 }, { "audio", grp_topo, 0, 0, 10000 }, { "wmi", grp_wmi, 0, 0, 25000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    gd = (GetDesc)GET(GetModuleHandleW(L"kernelbase.dll"), "GetThreadDescription"); sd = (SetDesc)GET(GetModuleHandleW(L"kernelbase.dll"), "SetThreadDescription");
    if (argc == 5 && !strcmp(argv[1], "names")) return names_main(argv);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440game");
}
