/*
 * Wave 972:
 *   1. FindFirstChangeNotification handles closed by CloseHandle (not FindCloseChangeNotification) free
 *      their inotify instance: 300 create/close cycles stay below max_user_instances (128); a duplicated
 *      handle keeps the watch alive until the last handle closes.
 *   2. FilterGraph IMediaSeeking: ConvertTimeFormat / SetPositions reject unreadable GUIDs and
 *      unreadable / read-only LONGLONGs with E_POINTER.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <stdio.h>
#include <windows.h>
#include <ole2.h>
#include <dshow.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { g_checks++; if (!(cond)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void test_dirwatch_close(void)
{
    WCHAR dir[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    lstrcatW(dir, L"w972_watch");
    CreateDirectoryW(dir, NULL);
    int ok = 0;
    for (int i = 0; i < 300; i++) {
        HANDLE h = FindFirstChangeNotificationW(dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
        if (h == INVALID_HANDLE_VALUE) { CHECK(0, "iter %d err=%lu", i, GetLastError()); break; }
        if (!CloseHandle(h)) { CHECK(0, "CloseHandle iter %d", i); break; }
        ok++;
    }
    CHECK(ok == 300, "only %d/300 watches", ok);

    HANDLE h = FindFirstChangeNotificationW(dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME), dup = NULL;
    CHECK(h != INVALID_HANDLE_VALUE, "dup watch err=%lu", GetLastError());
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
    CHECK(CloseHandle(h), "close original");
    lstrcpyW(file, dir);
    lstrcatW(file, L"\\f.txt");
    HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create file");
    CloseHandle(f);
    CHECK(WaitForSingleObject(dup, 5000) == WAIT_OBJECT_0, "dup not signaled after original closed");
    CHECK(FindNextChangeNotification(dup), "FindNext on dup");
    CHECK(CloseHandle(dup), "close dup");
    DeleteFileW(file);
    RemoveDirectoryW(dir);
}

static void test_graph_seeking(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    LONGLONG *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    IGraphBuilder *g = NULL;
    IMediaSeeking *ms = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(hr == S_OK && g, "FilterGraph hr=%#lx", (unsigned long)hr);
    if (!g || IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms) != S_OK) { CHECK(0, "IMediaSeeking"); goto out; }
    LONGLONG t = 0;
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, (LONGLONG *)noacc, NULL, 0, NULL) == E_POINTER, "Convert bad target");
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, ro, NULL, 0, NULL) == E_POINTER, "Convert RO target");
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, &t, (const GUID *)noacc, 0, NULL) == E_POINTER, "Convert bad tf");
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, &t, NULL, 0, (const GUID *)noacc) == E_POINTER, "Convert bad sf");
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, &t, &TIME_FORMAT_MEDIA_TIME, 5, NULL) == S_OK && t == 5, "Convert ok");
    CHECK(IMediaSeeking_SetPositions(ms, (LONGLONG *)noacc, AM_SEEKING_AbsolutePositioning, NULL, 0) == E_POINTER, "SetPositions bad cur");
    CHECK(IMediaSeeking_SetPositions(ms, NULL, 0, (LONGLONG *)noacc, AM_SEEKING_AbsolutePositioning) == E_POINTER, "SetPositions bad stop");
    CHECK(IMediaSeeking_SetPositions(ms, ro, AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime, NULL, 0) == E_POINTER, "SetPositions RO cur ReturnTime");
    CHECK(IMediaSeeking_GetDuration(ms, (LONGLONG *)noacc) == E_POINTER, "GetDuration bad");
    CHECK(IMediaSeeking_GetCurrentPosition(ms, ro) == E_POINTER, "GetCurrentPosition RO");
    CHECK(IMediaSeeking_GetAvailable(ms, (LONGLONG *)noacc, NULL) == E_POINTER, "GetAvailable bad early");
    CHECK(IMediaSeeking_GetAvailable(ms, NULL, ro) == E_POINTER, "GetAvailable RO late");
out:
    if (ms) IMediaSeeking_Release(ms);
    if (g) IGraphBuilder_Release(g);
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dirwatch_close();
    test_graph_seeking();
    CoUninitialize();
    if (g_fails) { printf("WAVE_972 FAILED (%d/%d)\n", g_fails, g_checks); return 1; }
    printf("WAVE_972 OK (%d checks)\n", g_checks);
    return 0;
}
