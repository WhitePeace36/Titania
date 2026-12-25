/* Wave 1440, small batch 1. Every part runs alone: test_small_batch1_1440.exe [title|sec|images|crlf|cwd|mailslot|wnf|console|addr DIR];
 * without a name: all parts that need neither a compositor (title) nor tests/addr_first_change.sh (addr).
 *  title    a window title of more than 4 KB in UTF-8 does not end the process; GetWindowText returns all of it
 *  sec      a child shows its directory's new DACL as soon as SetNamedSecurityInfo returns, other threads reading it, and
 *           no removed one after a move with FOF_NOCOPYSECURITYATTRIBS
 *  images   LR_SHARED images: one handle per name and size, never the image of a module that was unloaded, and no new
 *           image with every load of the same DLL
 *  crlf     HitTestPoint at or past the end of a line that ends in CR LF gives the CR
 *  cwd      SetCurrentDirectory with process parameters that cannot be written or read does not end the process;
 *           GetCurrentDirectory gives a whole name then, and while another thread changes it
 *  wnf      the session's foreground table is taken over from an earlier session without its foreground process. Needs the test
 *           hook that came with the fix: a runtime without it fails for the missing hook and says nothing about the bug
 *           (shown with the old order of the two stores put back)
 *  console  AllocConsole and FreeConsole while another thread makes the process parameters read-only and writable again
 *  mailslot a cancelled mailslot read is complete when CancelIoEx returns, also for the thread that found nothing
 *  addr     NotifyAddrChange reports a change that comes right after it returned
 */
#define COBJMACROS
#include <stddef.h>
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <shellapi.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <dwrite.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d %s: ", __FILE__, __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static WCHAR g_tmp[MAX_PATH];
static const WCHAR *in_tmp(const WCHAR *name)
{
    static WCHAR b[4][MAX_PATH]; static int k;
    WCHAR *r = b[k++ & 3];
    _snwprintf(r, MAX_PATH, L"%ls\\%ls", g_tmp, name);
    return r;
}
static void make_file(const WCHAR *f)
{
    HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%ls: %lu", f, GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

/* ---- title */
static void pump(DWORD ms)
{
    for (DWORD end = GetTickCount() + ms; (LONG)(end - GetTickCount()) > 0; Sleep(5))
        for (MSG m; PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); ) DispatchMessageW(&m);
}
static void title_is(HWND w, const WCHAR *t, int n)
{
    static WCHAR got[40000];
    CHECK(GetWindowTextLengthW(w) == n, "length %d, not %d", GetWindowTextLengthW(w), n);
    CHECK(GetWindowTextW(w, got, 40000) == n && !memcmp(got, t, n * sizeof *t), "GetWindowText lost a part of the title");
}
static void part_title(void)
{
    static WCHAR t[40000];
    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"SmallBatch1Title" };
    RegisterClassW(&wc);
    /* the title a window has before it is shown goes to the compositor with the window */
    for (int i = 0; i < 5000; i++) t[i] = 0x4E2D;
    t[5000] = 0;
    HWND w = CreateWindowExW(0, wc.lpszClassName, t, WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindow %lu", GetLastError());
    ShowWindow(w, SW_SHOW); pump(150);
    title_is(w, t, 5000);
    for (int i = 0; i < 32000; i++) t[i] = 'x';
    t[32000] = 0;
    CHECK(SetWindowTextW(w, t), "SetWindowText %lu", GetLastError());
    pump(50); title_is(w, t, 32000);
    /* characters of 3 and 4 bytes, the cut at each of their bytes */
    for (int lead = 0; lead < 4; lead++) for (int wide = 0; wide < 2; wide++) {
        int n = 0;
        while (n < lead) t[n++] = 'a';
        while (n < 3000) { if (wide) { t[n++] = 0xD83D; t[n++] = 0xDE00; } else t[n++] = 0x4E2D; }
        t[n] = 0;
        CHECK(SetWindowTextW(w, t), "SetWindowText %lu", GetLastError());
        pump(20); title_is(w, t, n);
    }
    ShowWindow(w, SW_HIDE); pump(50); ShowWindow(w, SW_SHOW); pump(150);   /* a new role object takes the title again */
    CHECK(SetWindowTextW(w, L"short"), "SetWindowText %lu", GetLastError());
    pump(50); title_is(w, L"short", 5);
    DestroyWindow(w); pump(50);
}

/* ---- sec */
static BYTE g_world[SECURITY_MAX_SID_SIZE];
static DWORD world_mask(const WCHAR *f)   /* what f's DACL allows everyone */
{
    union { SECURITY_DESCRIPTOR sd; BYTE b[4096]; } u;
    DWORD n = 0, mask = 0; BOOL present = FALSE, def; ACL *acl = NULL;
    if (!GetFileSecurityW(f, DACL_SECURITY_INFORMATION, &u.sd, sizeof u, &n)) return ~0u;
    if (!GetSecurityDescriptorDacl(&u.sd, &present, &acl, &def) || !present || !acl) return ~1u;
    for (DWORD i = 0; i < acl->AceCount; i++) {
        ACCESS_ALLOWED_ACE *a;
        if (GetAce(acl, i, (void **)&a) && a->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && EqualSid(&a->SidStart, g_world)) mask |= a->Mask;
    }
    return mask;
}
static DWORD set_dir(const WCHAR *d, DWORD mask)
{
    union { ACL acl; BYTE b[256]; } u;
    InitializeAcl(&u.acl, sizeof u, ACL_REVISION);
    AddAccessAllowedAceEx(&u.acl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, mask, g_world);
    return SetNamedSecurityInfoW((WCHAR *)d, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, &u.acl, NULL);
}
static WCHAR g_child[MAX_PATH];
static volatile LONG g_stop;
static DWORD WINAPI sec_reader(void *p) { (void)p; while (!g_stop) world_mask(g_child); return 0; }
static void part_sec(void)
{
    static const DWORD masks[2] = { FILE_ALL_ACCESS, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE };
    WCHAR d[MAX_PATH], other[MAX_PATH];
    DWORD n = sizeof g_world; int bad = 0, rounds = 0;
    CreateWellKnownSid(WinWorldSid, NULL, g_world, &n);
    wcscpy(d, in_tmp(L"sec")); wcscpy(other, in_tmp(L"sec2"));
    CreateDirectoryW(d, NULL);
    _snwprintf(g_child, MAX_PATH, L"%ls\\f", d);
    make_file(g_child);
    HANDLE th[3];
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, sec_reader, NULL, 0, NULL);
    for (DWORD end = GetTickCount() + 1000; (LONG)(end - GetTickCount()) > 0; rounds++) {
        DWORD e = set_dir(d, masks[rounds & 1]);
        if (e) { CHECK(!e, "SetNamedSecurityInfo %lu", e); break; }
        if (world_mask(g_child) != masks[rounds & 1]) bad++;
    }
    g_stop = 1;
    WaitForMultipleObjects(3, th, TRUE, INFINITE);
    CHECK(!bad, "the child had the directory's previous DACL in %d of %d rounds", bad, rounds);
    /* another directory of the same name: nothing of the first one's DACL */
    CHECK(!set_dir(d, FILE_ALL_ACCESS), "SetNamedSecurityInfo");
    CHECK(world_mask(g_child) == FILE_ALL_ACCESS, "%#lx", world_mask(g_child));
    CHECK(DeleteFileW(g_child) && RemoveDirectoryW(d), "delete %lu", GetLastError());
    CreateDirectoryW(d, NULL); CreateDirectoryW(other, NULL);
    make_file(g_child);
    wcscat(other, L"\\f"); make_file(other);
    CHECK(world_mask(g_child) == world_mask(other), "a file in the new directory allows everyone %#lx, elsewhere %#lx", world_mask(g_child), world_mask(other));
    DWORD fresh = world_mask(other);
    DeleteFileW(other); RemoveDirectoryW(in_tmp(L"sec2"));
    /* the directory goes away and comes back without its descriptor */
    WCHAR from[MAX_PATH + 1] = { 0 }, to[MAX_PATH + 1] = { 0 };
    wcscpy(from, in_tmp(L"sec2")); wcscpy(to, d);
    CHECK(!set_dir(d, FILE_ALL_ACCESS) && world_mask(g_child) == FILE_ALL_ACCESS && MoveFileW(d, from), "move %lu", GetLastError());
    SHFILEOPSTRUCTW op = { .wFunc = FO_MOVE, .pFrom = from, .pTo = to, .fFlags = FOF_NO_UI | FOF_NOCOPYSECURITYATTRIBS };
    int e = SHFileOperationW(&op);
    CHECK(!e && world_mask(g_child) == fresh, "SHFileOperation %d: allows everyone %#lx, not %#lx", e, world_mask(g_child), fresh);
    DeleteFileW(g_child); RemoveDirectoryW(d);
}

/* ---- images */
static BOOL make_icon_dll(const WCHAR *dll, DWORD colour)
{
    static struct { BITMAPINFOHEADER h; DWORD px[256]; BYTE mask[64]; } img;
    struct { WORD zero, type, n; WORD d[7]; } grp = { 0, 1, 1, { 0x1010, 0, 1, 32, sizeof img, 0, 1 } };
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!CopyFileW(self, dll, FALSE)) return FALSE;
    img.h.biSize = sizeof img.h; img.h.biWidth = 16; img.h.biHeight = 32; img.h.biPlanes = 1; img.h.biBitCount = 32;
    for (int i = 0; i < 256; i++) img.px[i] = colour;
    HANDLE u = BeginUpdateResourceW(dll, FALSE);
    return u && UpdateResourceW(u, (WCHAR *)RT_ICON, MAKEINTRESOURCEW(1), 0, &img, sizeof img) &&
           UpdateResourceW(u, (WCHAR *)RT_GROUP_ICON, MAKEINTRESOURCEW(77), 0, &grp, sizeof grp) && EndUpdateResourceW(u, FALSE);
}
static DWORD icon_colour(HICON h)
{
    ICONINFO ii; DWORD px[1] = { 0 }, all[64 * 64];
    if (!h || !GetIconInfo(h, &ii)) return 0;
    if (GetBitmapBits(ii.hbmColor, sizeof all, all) >= 4) px[0] = all[0];
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    return px[0] & 0xFFFFFF;
}
static void part_images(void)
{
    static const DWORD how[] = { DONT_RESOLVE_DLL_REFERENCES, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE };
    WCHAR *id = MAKEINTRESOURCEW(77), red[MAX_PATH], blue[MAX_PATH];
    wcscpy(red, in_tmp(L"red.dll")); wcscpy(blue, in_tmp(L"blue.dll"));
    CHECK(make_icon_dll(red, 0xFFFF0000) && make_icon_dll(blue, 0xFF0000FF), "test modules %lu", GetLastError());
    for (int k = 0; k < 3; k++) {
        int same_base = 0;
        HMODULE last = NULL;
        for (int r = 0; r < 4; r++) {
            HMODULE m = LoadLibraryExW(r & 1 ? blue : red, NULL, how[k]);
            CHECK(m != NULL, "LoadLibraryEx(%#lx) %lu", how[k], GetLastError());
            if (!m) continue;
            if (m == last) same_base++;
            last = m;
            HICON a = LoadIconW(m, id), s = LoadImageW(m, id, IMAGE_ICON, 16, 16, LR_SHARED);
            /* recorded on Windows 26100: q1440.shared_images.one_after_other.* */
            CHECK(a && a == LoadIconW(m, id) && a == LoadImageW(m, id, IMAGE_ICON, 0, 0, LR_SHARED | LR_DEFAULTSIZE), "one handle per name and size");
            CHECK(s && s != a && s == LoadImageW(m, id, IMAGE_ICON, 16, 16, LR_SHARED), "another size has its own handle");
            CHECK(icon_colour(a) == (r & 1 ? 0x0000FF : 0xFF0000) && icon_colour(s) == icon_colour(a),
                  "flags %#lx, round %d: icon %06lx %06lx is the unloaded module's", how[k], r, icon_colour(a), icon_colour(s));
            ICONINFOEXW ex = { .cbSize = sizeof ex };
            BOOL named = GetIconInfoExW(a, &ex);
            if (named) { DeleteObject(ex.hbmColor); DeleteObject(ex.hbmMask); }
            CHECK(named && ex.wResID == 77, "GetIconInfoEx %d id %u", named, ex.wResID);
            FreeLibrary(m);
            CHECK(icon_colour(a) == (r & 1 ? 0x0000FF : 0xFF0000), "the icon stays usable without its module");
        }
        printf("images: flags %#lx, the next module at the previous one's address %d times\n", how[k], same_base);
    }
    /* more images of unloaded modules than there are handles: they do not use the table up, the program's own ones stay */
    int k = 0;
    HMODULE own = LoadLibraryExW(blue, NULL, LOAD_LIBRARY_AS_DATAFILE);
    HICON priv = LoadImageW(own, id, IMAGE_ICON, 16, 16, 0), copy = CopyIcon(priv);
    FreeLibrary(own);
    for (; k < 100; k++) {
        HMODULE m = LoadLibraryExW(red, NULL, LOAD_LIBRARY_AS_DATAFILE);
        int s = 1;
        for (; s <= 90 && LoadImageW(m, id, IMAGE_ICON, s, 1, LR_SHARED); s++) {}
        FreeLibrary(m);
        if (s <= 90) break;
    }
    CHECK(k == 100, "no image after %d modules with 90 sizes each: %lu", k, GetLastError());
    CHECK(icon_colour(priv) == 0x0000FF && icon_colour(copy) == 0x0000FF, "own images %06lx %06lx", icon_colour(priv), icon_colour(copy));
    CHECK(DestroyIcon(priv) && DestroyIcon(copy), "DestroyIcon %lu", GetLastError());
    /* the same DLL again and again: no image more each time (that the handle is the same one is Titania's way, not recorded) */
    HICON first = NULL; int others = 0;
    PROCESS_MEMORY_COUNTERS a = { .cb = sizeof a }, b = a;
    for (int r = 0; r < 200; r++) {
        HMODULE m = LoadLibraryExW(red, NULL, LOAD_LIBRARY_AS_DATAFILE);
        HICON h = LoadImageW(m, id, IMAGE_ICON, 256, 256, LR_SHARED);
        if (!r) { first = h; K32GetProcessMemoryInfo(GetCurrentProcess(), &a, sizeof a); }
        others += h != first;
        FreeLibrary(m);
    }
    K32GetProcessMemoryInfo(GetCurrentProcess(), &b, sizeof b);
    CHECK(first && !others && icon_colour(first) == 0xFF0000, "%d of 200 loads gave another handle, %06lx", others, icon_colour(first));
    CHECK(b.PagefileUsage < a.PagefileUsage + (16u << 20), "%lu KB more after 200 loads", (unsigned long)((b.PagefileUsage - a.PagefileUsage) >> 10));
    DeleteFileW(red); DeleteFileW(blue);
}

/* ---- crlf */
static const IID IID_Factory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static void part_crlf(void)
{
    static const struct { const WCHAR *s; UINT32 pos; BOOL rtl, split; } t[] = {
        { L"ab\r\ncd", 2 }, { L"line1\r\nline2", 5 }, { L"\r\nx", 0 }, { L"ab\ncd", 2 }, { L"ab\r\ncd", 2, TRUE }, { L"ab\r\ncd", 2, FALSE, TRUE },
    };
    IDWriteFactory *f = NULL; IDWriteTextFormat *fmt = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_Factory, (IUnknown **)&f) == S_OK, "DWriteCreateFactory");
    if (!f) return;
    IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt);
    for (int i = 0; fmt && i < (int)(sizeof t / sizeof *t); i++) {
        IDWriteTextLayout *l = NULL;
        IDWriteFactory_CreateTextLayout(f, t[i].s, (UINT32)wcslen(t[i].s), fmt, 300.0f, 100.0f, &l);
        CHECK(l != NULL, "layout %d", i);
        if (!l) continue;
        if (t[i].rtl) IDWriteTextLayout_SetReadingDirection(l, DWRITE_READING_DIRECTION_RIGHT_TO_LEFT);
        if (t[i].split) { DWRITE_TEXT_RANGE r = { 0, 3 }; IDWriteTextLayout_SetFontWeight(l, DWRITE_FONT_WEIGHT_BOLD, r); }
        FLOAT x = -1, y = -1; BOOL tr = 9, in = 9; DWRITE_HIT_TEST_METRICS a, m;
        CHECK(IDWriteTextLayout_HitTestTextPosition(l, t[i].pos, FALSE, &x, &y, &a) == S_OK, "position %d", i);
        if (t[i].rtl) {   /* the line's end is its left edge (inferred from the left-to-right rows, no recorded data) */
            CHECK(IDWriteTextLayout_HitTestPoint(l, -1.0e5f, 1.0f, &tr, &in, &m) == S_OK && m.textPosition == t[i].pos && m.length == 1 && !in,
                  "%d past the line's left end: position %u length %u inside %d", i, m.textPosition, m.length, in);
            IDWriteTextLayout_Release(l);
            continue;
        }
        CHECK(IDWriteTextLayout_HitTestPoint(l, x, y + 1, &tr, &in, &m) == S_OK && m.textPosition == t[i].pos && m.length == 1 && !tr,
              "%d at the line's end: position %u length %u trailing %d", i, m.textPosition, m.length, tr);
        CHECK(IDWriteTextLayout_HitTestPoint(l, 1.0e5f, 1.0f, &tr, &in, &m) == S_OK && m.textPosition == t[i].pos && m.length == 1 && !tr && !in,
              "%d past the line's end: position %u length %u trailing %d inside %d", i, m.textPosition, m.length, tr, in);
        IDWriteTextLayout_Release(l);
    }
    if (fmt) IDWriteTextFormat_Release(fmt);
    IDWriteFactory_Release(f);
}

/* ---- cwd */
static WCHAR g_cwd[3][MAX_PATH];
static volatile LONG g_torn, g_cwd_stop;
static BOOL whole_cwd(WCHAR *now)   /* the current directory is one of g_cwd */
{
    DWORD n = GetCurrentDirectoryW(MAX_PATH, now);
    for (int i = 0; i < 3; i++) if (n == wcslen(g_cwd[i]) && !lstrcmpiW(now, g_cwd[i])) return TRUE;
    return FALSE;
}
static DWORD WINAPI cwd_reader(void *p)
{
    WCHAR now[MAX_PATH]; (void)p;
    while (!g_cwd_stop) if (!whole_cwd(now)) InterlockedIncrement(&g_torn);
    return 0;
}
static void part_cwd(void)
{
    /* What SetCurrentDirectory returns here on Windows is not recorded: only that the process goes on is checked */
    static const DWORD prot[] = { PAGE_READONLY, PAGE_NOACCESS };
    BYTE **slot = (BYTE **)((BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock + (sizeof(void *) == 8 ? 0x20 : 0x10)), *real = *slot;
    WCHAR d[2][MAX_PATH], old[MAX_PATH], now[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, old);
    wcscpy(d[0], in_tmp(L"cwd0")); wcscpy(d[1], in_tmp(L"cwd1"));
    while (wcslen(d[1]) < 200) wcscat(d[1], L"x");
    for (int i = 0; i < 2; i++) { CHECK(CreateDirectoryW(d[i], NULL), "%ls %lu", d[i], GetLastError()); wcscpy(g_cwd[i], d[i]); }
    wcscpy(g_cwd[2], old);
    for (int i = 0; i < 2; i++) {
        DWORD o;
        BYTE *copy = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        memcpy(copy, real, *(ULONG *)(real + 4) < 8192 ? *(ULONG *)(real + 4) : 8192);
        VirtualProtect(copy, 8192, prot[i], &o);
        *slot = copy;
        SetCurrentDirectoryW(d[0]);
        BOOL w0 = whole_cwd(now);
        SetCurrentDirectoryW(d[1]);
        BOOL w1 = whole_cwd(now);
        *slot = real;
        CHECK(w0 && w1, "protection %#lx: half a name (%d %d): %ls", prot[i], w0, w1, now);
        VirtualFree(copy, 0, MEM_RELEASE);
        /* with the parameters back everything works as before, no lock stayed taken */
        CHECK(SetCurrentDirectoryW(d[i]) && GetCurrentDirectoryW(MAX_PATH, now) && !lstrcmpiW(now, d[i]), "%ls, not %ls (%lu)", now, d[i], GetLastError());
        UNICODE_STRING *u = (UNICODE_STRING *)(real + (sizeof(void *) == 8 ? 0x38 : 0x24));
        int n = (int)wcslen(d[i]);
        CHECK(u->Length == (n + 1) * 2 && !_wcsnicmp(u->Buffer, d[i], n) && u->Buffer[n] == '\\' && !u->Buffer[n + 1] && u->MaximumLength > u->Length,
              "the PEB names %.*ls", u->Length / 2, u->Buffer);
        HANDLE dir = *(HANDLE *)(u + 1); BY_HANDLE_FILE_INFORMATION fi;
        CHECK(GetFileInformationByHandle(dir, &fi) && (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY), "directory handle %p: %lu", dir, GetLastError());
    }
    HANDLE t[2];
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, cwd_reader, NULL, 0, NULL);
    for (DWORD k = 0, end = GetTickCount() + 1000; (LONG)(end - GetTickCount()) > 0; k++) SetCurrentDirectoryW(d[k & 1]);
    g_cwd_stop = 1;
    WaitForMultipleObjects(2, t, TRUE, INFINITE);
    CHECK(!g_torn, "%ld times GetCurrentDirectory gave parts of two names", g_torn);
    SetCurrentDirectoryW(old);
    for (int i = 0; i < 2; i++) CHECK(RemoveDirectoryW(d[i]), "%ls is still open: %lu", d[i], GetLastError());
}

/* ---- mailslot */
typedef NTSTATUS (NTAPI *create_mailslot_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
enum { BULK = 1500, ROUNDS = 100, ONE = 4 };
static HANDLE g_slot;
static OVERLAPPED g_bulk[BULK], g_one;
static volatile LONG g_gate, g_late;
static BYTE g_buf[16];
#define PENDING(o) (*(volatile ULONG_PTR *)&(o).Internal == 0x103)
static DWORD WINAPI cancel_one(void *p)
{
    if (p) {   /* a read that starts while the others are being cancelled */
        while (PENDING(g_bulk[0]) && PENDING(g_bulk[BULK - 1])) YieldProcessor();
        CHECK(!ReadFile(g_slot, g_buf, sizeof g_buf, NULL, &g_one) && GetLastError() == ERROR_IO_PENDING, "ReadFile %lu", GetLastError());
    }
    InterlockedDecrement(&g_gate);
    while (g_gate) YieldProcessor();
    CancelIoEx(g_slot, &g_one);   /* one of the threads takes the read, the others find nothing: it is over for all of them */
    if (PENDING(g_one)) InterlockedIncrement(&g_late);
    return 0;
}
static void part_mailslot(void)
{
    create_mailslot_t create = (create_mailslot_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtCreateMailslotFile");
    WCHAR name[] = L"\\Device\\Mailslot\\small_batch1_1440";
    UNICODE_STRING us = { .Length = sizeof name - 2, .MaximumLength = sizeof name, .Buffer = name };
    OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .ObjectName = &us, .Attributes = OBJ_CASE_INSENSITIVE };
    IO_STATUS_BLOCK io; LARGE_INTEGER to = { .QuadPart = -1 };
    NTSTATUS st = create(&g_slot, GENERIC_READ | SYNCHRONIZE, &oa, &io, 0, 0, 0, &to);
    CHECK(!st, "NtCreateMailslotFile %#lx", (unsigned long)st);
    if (st) return;
    DWORD start = GetTickCount(); int r = 0;
    for (; r < ROUNDS && GetTickCount() - start < 2500; r++) {
        for (int i = 0; i < BULK; i++) { memset(&g_bulk[i], 0, sizeof g_bulk[i]); ReadFile(g_slot, g_buf, sizeof g_buf, NULL, &g_bulk[i]); }
        memset(&g_one, 0, sizeof g_one);
        g_gate = ONE;
        HANDLE t[ONE];
        for (int i = 0; i < ONE; i++) t[i] = CreateThread(NULL, 0, cancel_one, (void *)(INT_PTR)!i, 0, NULL);
        while (g_gate > 1) YieldProcessor();   /* all but the one that waits for the cancellation to begin */
        CancelIoEx(g_slot, NULL);
        WaitForMultipleObjects(ONE, t, TRUE, INFINITE);
        for (int i = 0; i < ONE; i++) CloseHandle(t[i]);
        CHECK((DWORD)g_one.Internal == 0xC0000120, "status %#lx", (DWORD)g_one.Internal);
    }
    CHECK(!g_late, "%ld times CancelIoEx returned before the read was complete (%d rounds)", g_late, r);
    CloseHandle(g_slot);
}

/* ---- wnf (needs TITANIA_TEST_HOOKS=1) */
typedef void (WINAPI *wnf_adopt_t)(void *table, DWORD cookie);
static wnf_adopt_t g_adopt;
struct wnf_table_test { DWORD magic, seq; volatile DWORD cookie; DWORD pad; volatile ULONG64 fg, fg_win; };
_Static_assert(sizeof(struct wnf_table_test) == 32 && offsetof(struct wnf_table_test, fg) == 16 && offsetof(struct wnf_table_test, fg_win) == 24, "wnf page layout");
static struct wnf_table_test g_table __attribute__((aligned(64)));
static volatile LONG g_round, g_done, g_stale;
static DWORD WINAPI adopter(void *p)
{
    (void)p;
    for (LONG r = 1; r <= 200000; r++) {
        while (g_round != r) YieldProcessor();
        g_adopt(&g_table, 7);
        if (g_table.cookie != 7 || (DWORD)g_table.fg || g_table.fg_win) InterlockedIncrement(&g_stale);
        InterlockedIncrement(&g_done);
    }
    return 0;
}
static void part_wnf(void)
{
    g_adopt = (wnf_adopt_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "TitaniaWnfAdoptTest");
    CHECK(g_adopt != NULL, "no test hook (TITANIA_TEST_HOOKS=1)");
    if (!g_adopt) return;
    HANDLE t[2];
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, adopter, NULL, 0, NULL);
    for (LONG r = 1; r <= 200000; r++) {   /* the table of an earlier session: its foreground process means nobody here */
        g_table.cookie = 5; g_table.fg = 0x100001234ull; g_table.fg_win = 0x567800000001ull; g_done = 0;
        InterlockedExchange(&g_round, r);
        while (g_done != 2) YieldProcessor();
    }
    WaitForMultipleObjects(2, t, TRUE, INFINITE);
    CHECK(!g_stale, "%ld times the table was taken over with the previous session's foreground process", g_stale);
}

/* ---- console */
static BYTE *g_params;
static volatile LONG g_flip_stop;
static DWORD WINAPI flipper(void *p)
{
    DWORD o; (void)p;
    while (!g_flip_stop) { VirtualProtect(g_params, 8192, PAGE_READONLY, &o); VirtualProtect(g_params, 8192, PAGE_READWRITE, &o); }
    return 0;
}
static void part_console(void)
{
    BYTE **slot = (BYTE **)((BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock + (sizeof(void *) == 8 ? 0x20 : 0x10)), *real = *slot;
    HANDLE std[3]; static const DWORD id[3] = { STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE };
    for (int i = 0; i < 3; i++) std[i] = GetStdHandle(id[i]);
    g_params = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memcpy(g_params, real, *(ULONG *)(real + 4) < 8192 ? *(ULONG *)(real + 4) : 8192);
    *slot = g_params;
    HANDLE t = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
    for (DWORD end = GetTickCount() + 700; (LONG)(end - GetTickCount()) > 0; ) { FreeConsole(); AllocConsole(); }
    g_flip_stop = 1;
    WaitForSingleObject(t, INFINITE);
    *slot = real;
    VirtualFree(g_params, 0, MEM_RELEASE);
    for (int i = 0; i < 3; i++) SetStdHandle(id[i], std[i]);
}

/* ---- addr */
static volatile LONG g_hold;
static HANDLE g_let_go;
static void NTAPI hold_new_thread(void *mod, DWORD why, void *res)   /* the runtime's address monitor thread, too: it starts through here */
{
    (void)mod; (void)res;
    if (why == DLL_THREAD_ATTACH && g_hold) WaitForSingleObject(g_let_go, 20000);
}
static PIMAGE_TLS_CALLBACK hold_entry __attribute__((section(".CRT$XLB"), used)) = (PIMAGE_TLS_CALLBACK)hold_new_thread;
static void part_addr(const WCHAR *dir)   /* tests/addr_first_change.sh adds an address when it sees the file "ready" */
{
    OVERLAPPED ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE nh = NULL; WCHAR f[MAX_PATH]; int k = 0;
    g_let_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_hold = 1;
    CHECK(NotifyAddrChange(&nh, &ov) == ERROR_IO_PENDING, "NotifyAddrChange %lu", GetLastError());
    _snwprintf(f, MAX_PATH, L"%ls\\ready", dir); make_file(f);
    _snwprintf(f, MAX_PATH, L"%ls\\changed", dir);
    while (GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES && ++k < 1500) Sleep(10);
    CHECK(k < 1500, "the script did not add the address");
    SetEvent(g_let_go);
    DWORD w = WaitForSingleObject(ov.hEvent, 3000);
    CHECK(w == WAIT_OBJECT_0, "the change after NotifyAddrChange was not reported (%lu)", w);
}

int main(void)
{
    int argc; WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    static const struct { const WCHAR *name; void (*fn)(void); } parts[] = {
        { L"sec", part_sec }, { L"images", part_images }, { L"crlf", part_crlf }, { L"cwd", part_cwd }, { L"mailslot", part_mailslot }, { L"wnf", part_wnf }, { L"console", part_console }, { L"title", part_title },
    };
    const WCHAR *only = argc > 1 ? argv[1] : NULL;
    WCHAR base[MAX_PATH]; int ran = 0;
    GetTempPathW(MAX_PATH, base);
    _snwprintf(g_tmp, MAX_PATH, L"%lssb1_%lu", base, GetCurrentProcessId());
    CreateDirectoryW(g_tmp, NULL);
    if (only && !wcscmp(only, L"addr") && argc > 2) { part_addr(argv[2]); ran++; }
    for (int i = 0; i < (int)(sizeof parts / sizeof *parts); i++) {
        if (only ? wcscmp(only, parts[i].name) : !wcscmp(parts[i].name, L"title")) continue;
        parts[i].fn(); ran++;
        printf("%ls: %s\n", parts[i].name, fails ? "failed" : "ok"); fflush(stdout);
    }
    RemoveDirectoryW(g_tmp);
    if (!ran) { printf("unknown part\n"); return 2; }
    if (!fails) printf("TEST_SMALL_BATCH1_1440 OK\n");
    return fails != 0;
}
