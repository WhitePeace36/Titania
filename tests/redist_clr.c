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
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { (void)h; (void)r; (void)p; return TRUE; }
#else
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
