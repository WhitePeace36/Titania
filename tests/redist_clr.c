/* tests/redist_dotnet.sh: a stand-in for Microsoft's mscoree.dll (built with -DFAKE_MSCOREE: the CLR shim the
 * .NET Framework installs into system32/SysWOW64) and a native program that hosts the CLR (redist_clr.exe: it
 * loads mscoree.dll at run time, as CLR hosts do).
 *   mscoree.dll   _CorExeMain prints "fake _CorExeMain: <bits>-bit, <exe file name>" and returns 42, as the
 *                 real one returns the managed Main's exit code
 *   redist_clr.exe          LoadLibrary("mscoree.dll"): prints "mscoree loaded", what _CorValidateImage answers, what
 *                           the forwarded CorBindToRuntimeHost and GetCORVersion return (the stand-in's), (64-bit)
 *                           what an export the stand-in mscoreei.dll lacks returns, then calls _CorExeMain; or
 *                           "mscoree missing <GetLastError()>" (exit 3)
 *   redist_clr.exe file     system32\mscoree.dll as a file: "mscoree file <major>.<minor>" (its version resource, as
 *                           the framework installer's NGEN step reads it), then LoadLibrary of that full path:
 *                           "mscoree path loaded" or "mscoree path missing <GetLastError()>" */
#include <windows.h>
#include <stdio.h>

#ifdef FAKE_MSCOREE
__declspec(dllexport) int WINAPI _CorExeMain(void)
{
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    const char *b = strrchr(exe, '\\') ? strrchr(exe, '\\') + 1 : exe;
    printf("fake _CorExeMain: %d-bit, %s\n", (int)sizeof(void *) * 8, b);
    fflush(stdout);
    return 42;
}
/* exports with their real signatures: the shim passes registers, stack arguments and the return value untouched
 * (eight arguments: four on the x64 stack; i386 stdcall: the callee removes 32 bytes) */
__declspec(dllexport) HRESULT WINAPI CorBindToRuntimeHost(const WCHAR *ver, const WCHAR *flavor, const WCHAR *cfg, void *res,
                                                         DWORD flags, const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = res;
    return wcscmp(ver, L"v4.0.30319") || wcscmp(flavor, L"wks") || cfg || flags != 0x12345678 || clsid->Data1 != 0xcb2f6723 ||
           iid->Data1 != 0xcb2f6722 ? E_INVALIDARG : S_FALSE;
}
__declspec(dllexport) HRESULT WINAPI GetCORVersion(WCHAR *buf, DWORD len, DWORD *written)
{
    if (!written) return E_POINTER;
    *written = 11;
    if (len < 11 || !buf) return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    memcpy(buf, L"v4.0.30319", 22);
    return S_OK;
}
/* the CLR's classes reach it through system32\mscoree.dll: which class was asked, CLASS_E_CLASSNOTAVAILABLE */
__declspec(dllexport) HRESULT WINAPI DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    (void)iid;
    if (out) *out = NULL;
    printf("fake DllGetClassObject %08lx %02x\n", clsid->Data1, clsid->Data4[7]);
    fflush(stdout);
    return CLASS_E_CLASSNOTAVAILABLE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { (void)h; (void)r; (void)p; return TRUE; }
#else
/* CoCreateInstance of a class mscoree.dll serves (Windows registers them with the OS): goes to mscoreei.dll */
static void clr_classes(void)
{
    static const GUID iunk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } },
        cls[] = { { 0xcb2f6723, 0xab3a, 0x11d2, { 0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e } },
                  { 0x90f1a06e, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02 } },
                  { 0x90f1a06e, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x01 } },
                  { 0xe5cb7a31, 0x7512, 0x11d2, { 0x89, 0xce, 0x00, 0x80, 0xc7, 0x92, 0xe5, 0xd8 } },
                  { 0x1ec2de53, 0x75cc, 0x11d2, { 0x97, 0x75, 0x00, 0xa0, 0xc9, 0xb4, 0xd5, 0x0c } },
                  { 0xcb2f6723, 0xab3a, 0x11d2, { 0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3f } } };  /* not a class */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (unsigned i = 0; i < sizeof cls / sizeof *cls; i++) {
        void *o = (void *)1;
        HRESULT hr = CoCreateInstance(&cls[i], NULL, CLSCTX_INPROC_SERVER, &iunk, &o);
        printf("CoCreateInstance %08lx %02x %08lx %s\n", cls[i].Data1, cls[i].Data4[7], (unsigned long)hr, o ? "set" : "null");
    }
    printf("CoCreateInstance null out %08lx\n", (unsigned long)CoCreateInstance(&cls[0], NULL, CLSCTX_INPROC_SERVER, &iunk, NULL));
    CoUninitialize();
}
int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "file")) {
        const char *path = "C:\\windows\\system32\\mscoree.dll";
        DWORD h = 0, n = GetFileVersionInfoSizeA(path, &h);
        static char buf[8192];
        VS_FIXEDFILEINFO *fi = NULL; UINT fl = 0;
        if (n && n <= sizeof buf && GetFileVersionInfoA(path, 0, n, buf) && VerQueryValueA(buf, "\\", (void **)&fi, &fl) && fi)
            printf("mscoree file %lu.%lu\n", fi->dwFileVersionMS >> 16, fi->dwFileVersionMS & 0xFFFF);
        else printf("mscoree file none %lu\n", GetLastError());
        HMODULE pm = LoadLibraryA(path);
        if (pm) printf("mscoree path loaded\n"); else printf("mscoree path missing %lu\n", GetLastError());
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "com")) {
        clr_classes();
        fflush(stdout);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "non_sys")) {
        HMODULE pm = LoadLibraryA("C:\\app\\bin\\mscoree.dll");
        if (pm) printf("non_sys loaded\n"); else printf("non_sys missing %lu\n", GetLastError());
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "sys_appdir")) {
        HMODULE pm = LoadLibraryExA("C:\\windows\\system32\\mscoree.dll", NULL, 0x00000200 /* LOAD_LIBRARY_SEARCH_APPLICATION_DIR */);
        if (pm) printf("mscoree sys_appdir loaded\n"); else printf("mscoree sys_appdir missing %lu\n", GetLastError());
        return 0;
    }
    HMODULE m = LoadLibraryA("mscoree.dll");
    if (!m) { printf("mscoree missing %lu\n", GetLastError()); return 3; }
    int (WINAPI *f)(void) = (int (WINAPI *)(void))GetProcAddress(m, "_CorExeMain");
    printf("mscoree loaded\n");
    LONG (WINAPI *val)(void **, const WCHAR *) = (LONG (WINAPI *)(void **, const WCHAR *))GetProcAddress(m, "_CorValidateImage");
    void *base = GetModuleHandleA(NULL), *none = NULL;
    if (val) printf("_CorValidateImage %08lx %08lx %08lx\n", val(&base, L"x.exe"), val(&none, L"x.exe"), val(NULL, NULL));
    void (WINAPI *unl)(void *) = (void (WINAPI *)(void *))GetProcAddress(m, "_CorImageUnloading");
    if (unl) { unl(base); unl(NULL); printf("_CorImageUnloading returned\n"); }
    HRESULT (WINAPI *bind)(const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD, const GUID *, const GUID *, void **) =
        (HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD, const GUID *, const GUID *, void **))GetProcAddress(m, "CorBindToRuntimeHost");
    static const GUID crh = { 0xcb2f6723, 0, 0, { 0 } }, icrh = { 0xcb2f6722, 0, 0, { 0 } };
    void *host = NULL;
    if (bind) {
        HRESULT ok = bind(L"v4.0.30319", L"wks", NULL, (void *)0x5a5a, 0x12345678, &crh, &icrh, &host);
        void *got = host;
        HRESULT wrong = bind(L"v2.0.50727", L"wks", NULL, NULL, 0x12345678, &crh, &icrh, &host);
        printf("CorBindToRuntimeHost %08lx %lx %08lx %08lx\n", (unsigned long)ok, (unsigned long)(ULONG_PTR)got, (unsigned long)wrong,
               (unsigned long)bind(L"v4.0.30319", L"wks", NULL, NULL, 0x12345678, &crh, &icrh, NULL));
    }
    HRESULT (WINAPI *ver)(WCHAR *, DWORD, DWORD *) = (HRESULT (WINAPI *)(WCHAR *, DWORD, DWORD *))GetProcAddress(m, "GetCORVersion");
    if (ver) {
        WCHAR v[16] = { 0 };
        DWORD n = 0, n2 = 0;
        HRESULT ok = ver(v, 16, &n), small = ver(v, 10, &n2);
        printf("GetCORVersion %08lx %ls %lu %08lx %lu %08lx\n", (unsigned long)ok, v, n, (unsigned long)small, n2, (unsigned long)ver(v, 16, NULL));
    }
    clr_classes();
#ifdef _WIN64
    /* not in the stand-in mscoreei.dll: the shim's failure, CLR_E_SHIM_RUNTIMELOAD */
    LONG (WINAPI *cci)(const GUID *, const GUID *, void **) = (LONG (WINAPI *)(const GUID *, const GUID *, void **))GetProcAddress(m, "CLRCreateInstance");
    void *out = (void *)1;
    if (cci) printf("CLRCreateInstance %08lx\n", cci(NULL, NULL, &out));
#endif
    fflush(stdout);
    return f ? f() : 4;
}
#endif
