/* Regression test for Bug Hunt 35 P1/P2 (Clocks/IO: kernelbase_p3_ext, opengl, steam, display, file_reparse):
 *   - H35-CIO-04 [P1]: EndUpdateResourceW CRS-1 durability (tt_fd_sync + parent-dir fsync, O_NOFOLLOW, KeepErrno)
 *   - H35-CIO-05 [P2]: opengl tt_gl_window_destroyed deferred Wayland role detach while SwapBuffers executes
 *   - H35-CIO-07 [P2]: display / steam EINTR retry loops (EnumDisplayDevicesW / --vk-gpu-names)
 *   - H35-CIO-08 [P2]: file_reparse FSCTL_SET_REPARSE_POINT / FSCTL_DELETE_REPARSE_POINT CRS-1 durability
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define TAG_SYMLINK 0xA000000Cu
#define TAG_MOUNT   0xA0000003u
#define FSCTL_SET   0x900A4u
#define FSCTL_GET   0x900A8u
#define FSCTL_DEL   0x900ACu
#define OPEN_LINK   (FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)

static int count_tmp_files(const WCHAR *dir, const WCHAR *pattern)
{
    WCHAR q[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(q, MAX_PATH, L"%ls\\%ls", dir, pattern);
    HANDLE h = FindFirstFileW(q, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

/* H35-CIO-04: EndUpdateResourceW CRS-1 sync + parent-dir sync + clean atomic replace */
static void test_h35_cio_04_end_update_resource(const WCHAR *work_dir)
{
    WCHAR self_path[MAX_PATH] = {0};
    WCHAR copy_path[MAX_PATH] = {0};
    CHECK(GetModuleFileNameW(NULL, self_path, MAX_PATH) > 0, "GetModuleFileNameW failed");
    swprintf(copy_path, MAX_PATH, L"%ls\\rsrc_target.exe", work_dir);
    CHECK(CopyFileW(self_path, copy_path, FALSE), "CopyFileW failed (%lu)", (unsigned long)GetLastError());

    const char p1[] = "H35_CIO_04_CRS1_PAYLOAD_V1";
    HANDLE hupd = BeginUpdateResourceW(copy_path, TRUE);
    CHECK(hupd != NULL, "BeginUpdateResourceW(TRUE) failed (%lu)", (unsigned long)GetLastError());
    if (hupd) {
        CHECK(UpdateResourceW(hupd, L"H35RES", MAKEINTRESOURCEW(101), 0x0409, (void *)p1, (DWORD)sizeof(p1)),
              "UpdateResourceW v1 failed (%lu)", (unsigned long)GetLastError());
        CHECK(EndUpdateResourceW(hupd, FALSE), "EndUpdateResourceW v1 failed (%lu)", (unsigned long)GetLastError());
    }
    CHECK(count_tmp_files(work_dir, L"*.rsrc_tmp.*") == 0, "leftover .rsrc_tmp.* after EndUpdateResourceW v1");

    HMODULE mod = LoadLibraryExW(copy_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(mod != NULL, "LoadLibraryExW v1 failed (%lu)", (unsigned long)GetLastError());
    if (mod) {
        HRSRC hr = FindResourceExW(mod, L"H35RES", MAKEINTRESOURCEW(101), 0x0409);
        CHECK(hr != NULL, "FindResourceExW v1 failed");
        if (hr) {
            HGLOBAL hg = LoadResource(mod, hr);
            void *ptr = LockResource(hg);
            DWORD sz = SizeofResource(mod, hr);
            CHECK(ptr && sz == sizeof(p1) && memcmp(ptr, p1, sizeof(p1)) == 0, "v1 resource payload mismatch");
        }
        FreeLibrary(mod);
    }

    /* Second update preserving existing resources and replacing with a larger payload */
    char p2[8192];
    for (size_t i = 0; i < sizeof(p2); i++) p2[i] = (char)((i * 37u + 13u) & 0xFFu);
    hupd = BeginUpdateResourceW(copy_path, FALSE);
    CHECK(hupd != NULL, "BeginUpdateResourceW(FALSE) v2 failed (%lu)", (unsigned long)GetLastError());
    if (hupd) {
        CHECK(UpdateResourceW(hupd, L"H35RES", MAKEINTRESOURCEW(102), 0x0409, p2, (DWORD)sizeof(p2)),
              "UpdateResourceW v2 failed (%lu)", (unsigned long)GetLastError());
        CHECK(EndUpdateResourceW(hupd, FALSE), "EndUpdateResourceW v2 failed (%lu)", (unsigned long)GetLastError());
    }
    CHECK(count_tmp_files(work_dir, L"*.rsrc_tmp.*") == 0, "leftover .rsrc_tmp.* after EndUpdateResourceW v2");

    mod = LoadLibraryExW(copy_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(mod != NULL, "LoadLibraryExW v2 failed (%lu)", (unsigned long)GetLastError());
    if (mod) {
        HRSRC hr1 = FindResourceExW(mod, L"H35RES", MAKEINTRESOURCEW(101), 0x0409);
        HRSRC hr2 = FindResourceExW(mod, L"H35RES", MAKEINTRESOURCEW(102), 0x0409);
        CHECK(hr1 != NULL && hr2 != NULL, "FindResourceExW v2 missing resource (hr1=%p hr2=%p)", hr1, hr2);
        if (hr2) {
            HGLOBAL hg = LoadResource(mod, hr2);
            void *ptr = LockResource(hg);
            DWORD sz = SizeofResource(mod, hr2);
            CHECK(ptr && sz == sizeof(p2) && memcmp(ptr, p2, sizeof(p2)) == 0, "v2 resource payload mismatch");
        }
        FreeLibrary(mod);
    }

    /* Discard path must not clobber file or leave temp artifacts */
    hupd = BeginUpdateResourceW(copy_path, FALSE);
    CHECK(hupd != NULL, "BeginUpdateResourceW discard failed");
    if (hupd) {
        CHECK(EndUpdateResourceW(hupd, TRUE), "EndUpdateResourceW(TRUE) discard failed");
    }
    CHECK(count_tmp_files(work_dir, L"*.rsrc_tmp.*") == 0, "leftover .rsrc_tmp.* after discard");

    DeleteFileW(copy_path);
}

/* H35-CIO-05: opengl concurrent SwapBuffers + DestroyWindow + SetParent teardown */
typedef HGLRC (WINAPI *wglCreateContext_fn)(HDC);
typedef BOOL  (WINAPI *wglMakeCurrent_fn)(HDC, HGLRC);
typedef BOOL  (WINAPI *wglDeleteContext_fn)(HGLRC);

struct GlSwapCtx {
    HWND hwnd;
    HDC dc;
    HGLRC rc;
    volatile LONG stop;
    volatile LONG started;
    volatile LONG swaps;
    wglMakeCurrent_fn pMakeCurrent;
};

static DWORD WINAPI gl_swap_thread(LPVOID arg)
{
    struct GlSwapCtx *c = (struct GlSwapCtx *)arg;
    if (c->pMakeCurrent(c->dc, c->rc)) {
        InterlockedExchange(&c->started, 1);
        for (int i = 0; i < 64 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
            SwapBuffers(c->dc);
            InterlockedIncrement(&c->swaps);
        }
        c->pMakeCurrent(NULL, NULL);
    } else {
        InterlockedExchange(&c->started, 1);
    }
    return 0;
}

static void test_h35_cio_05_opengl_destroy_swap(void)
{
    HMODULE gl = LoadLibraryW(L"opengl32.dll");
    CHECK(gl != NULL, "LoadLibraryW(opengl32.dll) failed (%lu)", (unsigned long)GetLastError());
    if (!gl) return;
    wglCreateContext_fn pCreate = (wglCreateContext_fn)GetProcAddress(gl, "wglCreateContext");
    wglMakeCurrent_fn pMakeCur = (wglMakeCurrent_fn)GetProcAddress(gl, "wglMakeCurrent");
    wglDeleteContext_fn pDelete = (wglDeleteContext_fn)GetProcAddress(gl, "wglDeleteContext");
    CHECK(pCreate && pMakeCur && pDelete, "wgl exports missing");
    if (!pCreate || !pMakeCur || !pDelete) { FreeLibrary(gl); return; }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H35GlDestroyCls";
    RegisterClassW(&wc);

    for (int iter = 0; iter < 4; iter++) {
        HWND top = CreateWindowExW(0, wc.lpszClassName, L"h35-top", WS_OVERLAPPEDWINDOW,
                                   0, 0, 128, 128, NULL, NULL, wc.hInstance, NULL);
        CHECK(top != NULL, "CreateWindowExW top failed");
        if (!top) continue;

        HWND target = top;
        if (iter & 1) {
            target = CreateWindowExW(0, wc.lpszClassName, L"h35-child", WS_CHILD | WS_VISIBLE,
                                     0, 0, 64, 64, top, NULL, wc.hInstance, NULL);
            CHECK(target != NULL, "CreateWindowExW child failed");
            if (!target) { DestroyWindow(top); continue; }
        }

        HDC dc = GetDC(target);
        PIXELFORMATDESCRIPTOR pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.nSize = sizeof(pfd);
        pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | ((iter & 2) ? 0u : PFD_DOUBLEBUFFER);
        pfd.iPixelType = PFD_TYPE_RGBA;
        pfd.cColorBits = 32;
        int pf = ChoosePixelFormat(dc, &pfd);
        CHECK(pf > 0, "ChoosePixelFormat iter=%d failed (%lu)", iter, (unsigned long)GetLastError());
        if (pf > 0 && SetPixelFormat(dc, pf, &pfd)) {
            HGLRC rc = pCreate(dc);
            CHECK(rc != NULL, "wglCreateContext iter=%d failed (%lu)", iter, (unsigned long)GetLastError());
            if (rc) {
                struct GlSwapCtx ctx = { target, dc, rc, 0, 0, 0, pMakeCur };
                HANDLE th = CreateThread(NULL, 0, gl_swap_thread, &ctx, 0, NULL);
                CHECK(th != NULL, "CreateThread failed");
                if (th) {
                    DWORD t0 = GetTickCount();
                    while (!InterlockedCompareExchange(&ctx.started, 0, 0) && GetTickCount() - t0 < 2000)
                        Sleep(1);
                    Sleep(2);
                    /* Destroy window concurrently with active SwapBuffers loop */
                    CHECK(DestroyWindow(target), "DestroyWindow target iter=%d failed", iter);
                    InterlockedExchange(&ctx.stop, 1);
                    DWORD wr = WaitForSingleObject(th, 5000);
                    CHECK(wr == WAIT_OBJECT_0, "gl_swap_thread iter=%d timed out (%lu)", iter, (unsigned long)wr);
                    CloseHandle(th);
                }
                pDelete(rc);
            }
        }
        ReleaseDC(target, dc);
        if (target != top) DestroyWindow(top);
    }

    /* Reparenting while context is bound (keep_format=true path) */
    HWND p1 = CreateWindowExW(0, wc.lpszClassName, L"h35-p1", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, wc.hInstance, NULL);
    HWND p2 = CreateWindowExW(0, wc.lpszClassName, L"h35-p2", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, wc.hInstance, NULL);
    HWND ch = CreateWindowExW(0, wc.lpszClassName, L"h35-ch", WS_CHILD | WS_VISIBLE, 0, 0, 64, 64, p1, NULL, wc.hInstance, NULL);
    if (p1 && p2 && ch) {
        HDC dc = GetDC(ch);
        PIXELFORMATDESCRIPTOR pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.nSize = sizeof(pfd);
        pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
        pfd.iPixelType = PFD_TYPE_RGBA;
        pfd.cColorBits = 32;
        int pf = ChoosePixelFormat(dc, &pfd);
        if (pf > 0 && SetPixelFormat(dc, pf, &pfd)) {
            HGLRC rc = pCreate(dc);
            if (rc) {
                CHECK(pMakeCur(dc, rc), "wglMakeCurrent child failed");
                CHECK(SwapBuffers(dc), "SwapBuffers before reparent failed");
                SetParent(ch, p2);
                CHECK(SwapBuffers(dc), "SwapBuffers after reparent failed");
                pMakeCur(NULL, NULL);
                pDelete(rc);
            }
        }
        ReleaseDC(ch, dc);
    }
    if (ch) DestroyWindow(ch);
    if (p1) DestroyWindow(p1);
    if (p2) DestroyWindow(p2);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    FreeLibrary(gl);
}

/* H35-CIO-08: file_reparse FSCTL_SET_REPARSE_POINT / FSCTL_DELETE_REPARSE_POINT CRS-1 durability */
static DWORD build_mount_reparse(BYTE *b, const WCHAR *full_target)
{
    WCHAR sub[MAX_PATH + 8];
    swprintf(sub, MAX_PATH + 8, L"\\??\\%ls", full_target);
    USHORT sl = (USHORT)(wcslen(sub) * 2);
    USHORT pl = (USHORT)(wcslen(full_target) * 2);
    USHORT po = (USHORT)(sl + 2);
    USHORT len = (USHORT)(8 + sl + 2 + pl + 2);
    USHORT z = 0;
    DWORD tag = TAG_MOUNT;
    memset(b, 0, 8u + len);
    memcpy(b, &tag, 4);
    memcpy(b + 4, &len, 2);
    memcpy(b + 8, &z, 2);
    memcpy(b + 10, &sl, 2);
    memcpy(b + 12, &po, 2);
    memcpy(b + 14, &pl, 2);
    memcpy(b + 16, sub, sl);
    memcpy(b + 16 + sl + 2, full_target, pl);
    return 8u + len;
}

static DWORD build_symlink_reparse(BYTE *b, const WCHAR *rel_target)
{
    USHORT sl = (USHORT)(wcslen(rel_target) * 2);
    USHORT pl = sl;
    USHORT po = (USHORT)(sl + 2);
    USHORT len = (USHORT)(12 + sl + 2 + pl + 2);
    USHORT z = 0;
    DWORD tag = TAG_SYMLINK;
    DWORD flags = 1; /* SYMLINK_FLAG_RELATIVE */
    memset(b, 0, 8u + len);
    memcpy(b, &tag, 4);
    memcpy(b + 4, &len, 2);
    memcpy(b + 8, &z, 2);
    memcpy(b + 10, &sl, 2);
    memcpy(b + 12, &po, 2);
    memcpy(b + 14, &pl, 2);
    memcpy(b + 16, &flags, 4);
    memcpy(b + 20, rel_target, sl);
    memcpy(b + 20 + sl + 2, rel_target, pl);
    return 8u + len;
}

static void test_h35_cio_08_file_reparse(const WCHAR *work_dir)
{
    WCHAR tgt_dir[MAX_PATH], junc_dir[MAX_PATH], tgt_file[MAX_PATH], sym_file[MAX_PATH];
    swprintf(tgt_dir, MAX_PATH, L"%ls\\rp_target_dir", work_dir);
    swprintf(junc_dir, MAX_PATH, L"%ls\\rp_junc_dir", work_dir);
    swprintf(tgt_file, MAX_PATH, L"%ls\\rp_target.txt", work_dir);
    swprintf(sym_file, MAX_PATH, L"%ls\\rp_sym.txt", work_dir);

    CHECK(CreateDirectoryW(tgt_dir, NULL), "CreateDirectoryW tgt_dir failed");
    CHECK(CreateDirectoryW(junc_dir, NULL), "CreateDirectoryW junc_dir failed");

    /* 1) Directory junction: SET -> GET -> DELETE -> verify restored plain directory */
    BYTE buf[2048];
    DWORD inl = build_mount_reparse(buf, tgt_dir);
    HANDLE hd = CreateFileW(junc_dir, GENERIC_WRITE | GENERIC_READ, 7, NULL, OPEN_EXISTING, OPEN_LINK, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open junc_dir failed (%lu)", (unsigned long)GetLastError());
    if (hd != INVALID_HANDLE_VALUE) {
        DWORD ret = 0;
        CHECK(DeviceIoControl(hd, FSCTL_SET, buf, inl, NULL, 0, &ret, NULL),
              "FSCTL_SET mount failed (%lu)", (unsigned long)GetLastError());
        BYTE out[2048];
        CHECK(DeviceIoControl(hd, FSCTL_GET, NULL, 0, out, sizeof(out), &ret, NULL) && ret >= 16,
              "FSCTL_GET mount failed (%lu)", (unsigned long)GetLastError());
        DWORD got_tag = 0;
        memcpy(&got_tag, out, 4);
        CHECK(got_tag == TAG_MOUNT, "FSCTL_GET mount tag mismatch %#lx", (unsigned long)got_tag);

        BYTE del[8];
        memset(del, 0, sizeof(del));
        DWORD mtag = TAG_MOUNT;
        memcpy(del, &mtag, 4);
        CHECK(DeviceIoControl(hd, FSCTL_DEL, del, sizeof(del), NULL, 0, &ret, NULL),
              "FSCTL_DEL mount failed (%lu)", (unsigned long)GetLastError());
        CloseHandle(hd);
    }
    DWORD da = GetFileAttributesW(junc_dir);
    CHECK(da != INVALID_FILE_ATTRIBUTES && (da & FILE_ATTRIBUTE_DIRECTORY) && !(da & FILE_ATTRIBUTE_REPARSE_POINT),
          "junc_dir attrs after delete=%#lx", (unsigned long)da);

    /* 2) File symlink: empty file -> SET -> GET -> write raw data -> DELETE -> verify regular file */
    {
        HANDLE hf = CreateFileW(tgt_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD nw = 0;
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "TARGET", 6, &nw, NULL); CloseHandle(hf); }
        hf = CreateFileW(sym_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create sym_file failed");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }
    inl = build_symlink_reparse(buf, L"rp_target.txt");
    HANDLE hs = CreateFileW(sym_file, GENERIC_WRITE | GENERIC_READ, 7, NULL, OPEN_EXISTING, OPEN_LINK, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "open sym_file for reparse failed (%lu)", (unsigned long)GetLastError());
    if (hs != INVALID_HANDLE_VALUE) {
        DWORD ret = 0;
        CHECK(DeviceIoControl(hs, FSCTL_SET, buf, inl, NULL, 0, &ret, NULL),
              "FSCTL_SET symlink failed (%lu)", (unsigned long)GetLastError());
        BYTE out[2048];
        CHECK(DeviceIoControl(hs, FSCTL_GET, NULL, 0, out, sizeof(out), &ret, NULL) && ret >= 20,
              "FSCTL_GET symlink failed (%lu)", (unsigned long)GetLastError());
        DWORD got_tag = 0;
        memcpy(&got_tag, out, 4);
        CHECK(got_tag == TAG_SYMLINK, "FSCTL_GET symlink tag mismatch %#lx", (unsigned long)got_tag);

        /* Write data to the reparse file handle so FSCTL_DELETE exercises saved_len > 0 + tt_fd_sync + rename */
        const char rp_payload[] = "H35_CIO_08_REPARSE_SAVED_DATA";
        DWORD nw = 0;
        CHECK(WriteFile(hs, rp_payload, (DWORD)(sizeof(rp_payload) - 1), &nw, NULL) && nw == sizeof(rp_payload) - 1,
              "WriteFile on reparse handle failed (%lu)", (unsigned long)GetLastError());

        BYTE del[8];
        memset(del, 0, sizeof(del));
        DWORD stag = TAG_SYMLINK;
        memcpy(del, &stag, 4);
        CHECK(DeviceIoControl(hs, FSCTL_DEL, del, sizeof(del), NULL, 0, &ret, NULL),
              "FSCTL_DEL symlink failed (%lu)", (unsigned long)GetLastError());
        CloseHandle(hs);

        HANDLE hr = CreateFileW(sym_file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hr != INVALID_HANDLE_VALUE, "reopen restored sym_file failed (%lu)", (unsigned long)GetLastError());
        if (hr != INVALID_HANDLE_VALUE) {
            char rbuf[64] = {0};
            DWORD nr = 0;
            CHECK(ReadFile(hr, rbuf, sizeof(rbuf) - 1, &nr, NULL) && nr == sizeof(rp_payload) - 1 &&
                  memcmp(rbuf, rp_payload, sizeof(rp_payload) - 1) == 0,
                  "restored sym_file payload mismatch (nr=%lu)", (unsigned long)nr);
            CloseHandle(hr);
        }
    }
    DWORD fa = GetFileAttributesW(sym_file);
    CHECK(fa != INVALID_FILE_ATTRIBUTES && !(fa & FILE_ATTRIBUTE_DIRECTORY) && !(fa & FILE_ATTRIBUTE_REPARSE_POINT),
          "sym_file attrs after delete=%#lx", (unsigned long)fa);

    DeleteFileW(sym_file);
    DeleteFileW(tgt_file);
    RemoveDirectoryW(junc_dir);
    RemoveDirectoryW(tgt_dir);
}

/* H35-CIO-07: display enumeration exercising display.cpp GPU probe path */
static void test_h35_cio_07_display_enum(void)
{
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof(dd));
    dd.cb = sizeof(dd);
    BOOL ok = EnumDisplayDevicesW(NULL, 0, &dd, 0);
    CHECK(ok && dd.DeviceName[0] != 0, "EnumDisplayDevicesW(0) failed");

    DEVMODEW dm;
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth > 0 && dm.dmPelsHeight > 0,
          "EnumDisplaySettingsW failed");
}

int main(void)
{
    WCHAR tmp_root[MAX_PATH] = {0};
    WCHAR work_dir[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmp_root) > 0, "GetTempPathW failed");
    swprintf(work_dir, MAX_PATH, L"%lsh35_cio_res_gl_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(work_dir, NULL), "CreateDirectoryW work_dir failed (%lu)", (unsigned long)GetLastError());

    test_h35_cio_04_end_update_resource(work_dir);
    test_h35_cio_05_opengl_destroy_swap();
    test_h35_cio_08_file_reparse(work_dir);
    test_h35_cio_07_display_enum();

    RemoveDirectoryW(work_dir);

    if (g_fail) {
        fprintf(stderr, "TEST_H35_P1_CIO_RES_GL_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H35_P1_CIO_RES_GL_1440 OK\n");
    return 0;
}
