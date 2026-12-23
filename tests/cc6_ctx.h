/* The common controls 6 for a part of a test: cc6_begin() activates a context whose manifest asks for them, as the
 * recorded Windows 11 programs do; cc6_end() leaves it. Outside of it the test sees version 5.82. */
#pragma once
#include <windows.h>
static HANDLE cc6_ctx = INVALID_HANDLE_VALUE;
static ULONG_PTR cc6_cookie;
static BOOL cc6_begin(void)
{
    static const char manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, dir) || !GetTempFileNameA(dir, "cc6", 0, path)) return FALSE;
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    BOOL ok = f != INVALID_HANDLE_VALUE && WriteFile(f, manifest, sizeof manifest - 1, &n, NULL) && n == sizeof manifest - 1;
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    ACTCTXA a = { sizeof a };
    a.lpSource = path;
    if (ok) cc6_ctx = CreateActCtxA(&a);
    DeleteFileA(path);
    return cc6_ctx != INVALID_HANDLE_VALUE && ActivateActCtx(cc6_ctx, &cc6_cookie);
}
static void cc6_end(void)
{
    DeactivateActCtx(0, cc6_cookie);
    ReleaseActCtx(cc6_ctx);
    cc6_ctx = INVALID_HANDLE_VALUE;
}
