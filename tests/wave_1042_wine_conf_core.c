/* wave_1042_wine_conf_core: the Windows behaviour Wine's ntdll:wow64 and user32:cursoricon conformance units showed
 * missing (advapi32:security left only design gaps). ntdll: NtMapViewOfSectionEx's MemExtendedParameterImageMachine
 * (src/ntdll_vm.cpp), ThreadQuerySetWin32StartAddress of another process's thread (src/ntdll.cpp, src/spawn.cpp),
 * RtlWow64GetProcessMachines(NULL). user32 (src/cursoricon.cpp, src/user32_input.cpp, src/ansi_compat.cpp):
 * CreateIconFromResource / LR_SHARED icons survive DestroyIcon, GetIconInfoEx's module for system icons,
 * CreateIconIndirect without a mask, an .ico loaded as a cursor, LR_LOADFROMFILE through SearchPath, .bmp files
 * (bfOffBits, BITMAPCOREHEADER, header sizes), monochrome vs 1 bpp colour icons, core-header .ico entries,
 * DrawIconEx's XOR under the mask, DrawState's icon size, SetCursor of a non-cursor, DestroyCursor of the active
 * cursor, GetCursorFrameInfo of a one-frame animation. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

#define ST_NOT_AT_BASE    0x40000003L
#define ST_MACHINE_MISMATCH 0x4000000EL   /* STATUS_IMAGE_MACHINE_TYPE_MISMATCH */
#define ST_NOT_SUPPORTED  ((LONG)0xC00000BB)
#define ST_INVALID_PARAM  ((LONG)0xC000000D)
#define ST_LENGTH_MISMATCH ((LONG)0xC0000004)
#define ST_ACCESS_DENIED  ((LONG)0xC0000022)

/* ---- ntdll ---- */
typedef struct __attribute__((aligned(8))) { ULONG64 type, value; } EXTP;   /* MEM_EXTENDED_PARAMETER */
typedef LONG (WINAPI *map_ex_t)(HANDLE, HANDLE, void **, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, EXTP *, ULONG);
typedef LONG (WINAPI *unmap_t)(HANDLE, void *);
typedef LONG (WINAPI *qit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *qip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *machines_t)(HANDLE, USHORT *, USHORT *);
static map_ex_t pMapEx;
static unmap_t pUnmap;

static HANDLE image_section(const char *path)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ok(f != INVALID_HANDLE_VALUE, "open %s: %lu", path, GetLastError());
    if (f == INVALID_HANDLE_VALUE) return NULL;
    HANDLE s = CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    ok(s != NULL, "SEC_IMAGE section of %s: %lu", path, GetLastError());
    CloseHandle(f);
    return s;
}
/* map with n ImageMachine parameters of machine m; the view is kept in *view if asked, else unmapped */
static LONG map_machine(HANDLE sec, ULONG64 m, ULONG n, void **view)
{
    EXTP e[2] = { { 6, m }, { 6, m } };
    void *p = NULL;
    SIZE_T sz = 0;
    LARGE_INTEGER off = { { 0 } };
    LONG st = pMapEx(sec, GetCurrentProcess(), &p, &off, &sz, 0, PAGE_READONLY, e, n);
    if (view) *view = st >= 0 ? p : NULL;
    else if (st >= 0) pUnmap(GetCurrentProcess(), p);
    return st;
}
#define MAPPED(st) ((st) == 0 || (st) == ST_NOT_AT_BASE)

static void test_image_machine(void)
{
    const BOOL is64 = sizeof(void *) == 8;
    const USHORT mine = is64 ? 0x8664 : 0x14c, other = is64 ? 0x14c : 0x8664;
    LONG st;
    /* this process's own architecture's version.dll: only as itself (or no machine) */
    HANDLE s = image_section("C:\\windows\\system32\\version.dll");
    if (s) {
        st = map_machine(s, mine, 1, NULL);   ok(MAPPED(st), "own machine: %#lx", st);
        st = map_machine(s, 0, 1, NULL);      ok(MAPPED(st), "machine 0: %#lx", st);
        st = map_machine(s, other, 1, NULL);  ok(st == ST_NOT_SUPPORTED, "the other x86 machine: %#lx", st);
        st = map_machine(s, 0xAA64, 1, NULL); ok(st == ST_NOT_SUPPORTED, "ARM64: %#lx", st);
        st = map_machine(s, 0x162, 1, NULL);  ok(st == ST_NOT_SUPPORTED, "R3000: %#lx", st);
        st = map_machine(s, mine, 2, NULL);   ok(st == ST_INVALID_PARAM, "ImageMachine twice: %#lx", st);
        st = map_machine(s, 0x10000 | mine, 1, NULL); ok(st == ST_NOT_SUPPORTED, "no 16-bit truncation: %#lx", st);
        CloseHandle(s);
    }
    /* the other architecture's copy (a prefix has it once a program of that architecture ran) */
    const char *other_dll = is64 ? "C:\\windows\\syswow64\\version.dll" : "C:\\windows\\sysnative\\version.dll";
    if (GetFileAttributesA(other_dll) == INVALID_FILE_ATTRIBUTES) { printf("skipped: no %s in this prefix\n", other_dll); return; }
    s = image_section(other_dll);
    if (!s) return;
    /* only as its own machine (Wine wow64.c test_image_mappings) */
    st = map_machine(s, mine, 1, NULL);
    ok(st == ST_NOT_SUPPORTED, "other image as %#x: %#lx", mine, st);
    void *v = NULL;
    st = map_machine(s, other, 1, &v);
    if (is64)   /* an i386 image in a 64-bit process: mapped, with the mismatch status */
        ok(st == ST_MACHINE_MISMATCH && v && *(WORD *)v == 0x5A4D, "i386 image as i386: %#lx %p", st, v);
    else ok(MAPPED(st) && v && *(WORD *)v == 0x5A4D, "x64 image as x64: %#lx %p", st, v);
    if (v) ok(pUnmap(GetCurrentProcess(), v) == 0, "unmap the other image's view");
    /* MapViewOfFile3: a positive status is a mapped view, not a failure (nor a leaked view) */
    typedef void *(WINAPI *mv3_t)(HANDLE, HANDLE, void *, ULONG64, SIZE_T, ULONG, ULONG, EXTP *, ULONG);
    mv3_t mv3 = (mv3_t)GetProcAddress(LoadLibraryA("kernelbase.dll"), "MapViewOfFile3");
    if (mv3) {
        EXTP e = { 6, other };
        v = mv3(s, GetCurrentProcess(), NULL, 0, 0, 0, PAGE_READONLY, &e, 1);
        ok(v && *(WORD *)v == 0x5A4D, "MapViewOfFile3 as %#x: %p %lu", other, v, GetLastError());
        if (v) ok(UnmapViewOfFile(v), "unmap the MapViewOfFile3 view");
        e.value = mine;
        SetLastError(0xdeadbeef);
        ok(!mv3(s, GetCurrentProcess(), NULL, 0, 0, 0, PAGE_READONLY, &e, 1) && GetLastError() == ERROR_NOT_SUPPORTED,
           "MapViewOfFile3 as %#x: %lu", mine, GetLastError());
    }
    CloseHandle(s);
}

static void test_remote_start(const char *self)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    qit_t qit = (qit_t)GetProcAddress(nt, "NtQueryInformationThread");
    qip_t qip = (qip_t)GetProcAddress(nt, "NtQueryInformationProcess");
    char cmd[MAX_PATH + 16];
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(self, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { ok(0, "CreateProcess: %lu", GetLastError()); return; }
    /* the child's entry point, from its PEB's ImageBaseAddress and its headers */
    struct { LONG exit; void *peb; ULONG_PTR mask; LONG prio; ULONG_PTR pid, ppid; } pbi;
    void *base = NULL, *entry = NULL;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS nth;
    SIZE_T got;
    if (!qip(pi.hProcess, 0, &pbi, sizeof pbi, NULL) &&
        ReadProcessMemory(pi.hProcess, (char *)pbi.peb + 2 * sizeof(void *), &base, sizeof base, &got) &&
        ReadProcessMemory(pi.hProcess, base, &dos, sizeof dos, &got) &&
        ReadProcessMemory(pi.hProcess, (char *)base + dos.e_lfanew, &nth, sizeof nth, &got))
        entry = (char *)base + nth.OptionalHeader.AddressOfEntryPoint;
    ok(entry != NULL, "the child's entry point");
    void *sa = NULL;
    ULONG len = 0;
    LONG st = qit(pi.hThread, 9 /* ThreadQuerySetWin32StartAddress */, &sa, sizeof sa, &len);
    ok(st == 0 && len == sizeof sa && sa == entry, "child's Win32StartAddress: %#lx %lu %p / %p", st, len, sa, entry);
    st = qit(pi.hThread, 9, &sa, sizeof sa + 1, &len);
    ok(st == ST_LENGTH_MISMATCH, "wrong length: %#lx", st);
    HANDLE lim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId);
    ok(lim != NULL, "OpenThread(limited): %lu", GetLastError());
    if (lim) {
        st = qit(lim, 9, &sa, sizeof sa, NULL);
        ok(st == ST_ACCESS_DENIED, "limited handle: %#lx", st);
        CloseHandle(lim);
    }
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

static void test_process_machines(void)
{
    machines_t f = (machines_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlWow64GetProcessMachines");
    ok(f != NULL, "RtlWow64GetProcessMachines");
    if (!f) return;
    USHORT cur = 0xdead, nat = 0xbeef;
    LONG st = f(NULL, &cur, &nat);   /* no process: no current machine */
    ok(st == 0 && cur == 0 && nat == 0x8664, "NULL process: %#lx %#x %#x", st, cur, nat);
    cur = 0xdead; nat = 0xbeef;
    st = f(GetCurrentProcess(), &cur, &nat);
    ok(st == 0 && cur == (sizeof(void *) == 8 ? 0 : 0x14c) && nat == 0x8664, "this process: %#lx %#x %#x", st, cur, nat);
    st = f((HANDLE)(ULONG_PTR)0xdead0, &cur, &nat);
    ok(st != 0, "a bogus handle: %#lx", st);
}

/* ---- icons and cursors ---- */
static BYTE buf[65536], dib[16384];
/* a w x w icon DIB of 32 bpp (one ARGB value) with an AND mask of andv bytes */
static DWORD dib32(BYTE *out, int w, DWORD argb, BYTE andv)
{
    BITMAPINFOHEADER bh = { sizeof bh, w, 2 * w, 1, 32 };
    memcpy(out, &bh, sizeof bh);
    DWORD *px = (DWORD *)(out + sizeof bh);
    for (int i = 0; i < w * w; i++) px[i] = argb;
    DWORD astride = ((w + 31) / 32) * 4;
    memset(out + sizeof bh + 4 * w * w, andv, astride * w);
    return sizeof bh + 4 * w * w + astride * w;
}
/* an .ico (type 1) / .cur (2) file of one entry; planes and bpp are the hotspot in .cur files */
static DWORD ico_file(BYTE *out, WORD type, int w, WORD planes, WORD bpp, const BYTE *dib, DWORD dibsz)
{
    WORD hdr[3] = { 0, type, 1 };
    BYTE e[16] = { (BYTE)w, (BYTE)w };
    DWORD off = 22;
    memcpy(e + 4, &planes, 2); memcpy(e + 6, &bpp, 2); memcpy(e + 8, &dibsz, 4); memcpy(e + 12, &off, 4);
    memcpy(out, hdr, 6); memcpy(out + 6, e, 16); memcpy(out + 22, dib, dibsz);
    return 22 + dibsz;
}
static BOOL write_file(const char *path, const void *d, DWORD n)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    BOOL r = f != INVALID_HANDLE_VALUE && WriteFile(f, d, n, &w, NULL) && w == n;
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    ok(r, "write %s", path);
    return r;
}
static BOOL alive(HICON h)
{
    ICONINFO ii;
    if (!GetIconInfo(h, &ii)) return FALSE;
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    return TRUE;
}

static void test_shared(void)
{
    DWORD n = dib32(buf, 32, 0x00A0B0C0, 0);
    HICON h = CreateIconFromResource(buf, n, TRUE, 0x30000);   /* LR_SHARED: DestroyIcon leaves it */
    ok(h && DestroyIcon(h) && alive(h), "CreateIconFromResource icon survives DestroyIcon");
    ICONINFOEXW ix = { sizeof ix };
    ok(GetIconInfoExW(h, &ix) && ix.wResID == 0 && !ix.szModName[0] && !ix.szResName[0], "no module or name");
    if (ix.hbmColor) DeleteObject(ix.hbmColor);
    if (ix.hbmMask) DeleteObject(ix.hbmMask);
    h = CreateIconFromResourceEx(buf, n, TRUE, 0x30000, 0, 0, LR_SHARED);
    ok(h && DestroyIcon(h) && alive(h), "LR_SHARED icon survives DestroyIcon");
    h = CreateIconFromResourceEx(buf, n, TRUE, 0x30000, 0, 0, 0);   /* not shared: gone */
    SetLastError(0xdeadbeef);
    ok(h && DestroyIcon(h) && !alive(h) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE, "an unshared icon is destroyed");
}

static void test_system_icon_module(void)
{
    HICON h = LoadIconW(NULL, (LPCWSTR)IDI_HAND);
    ICONINFOEXW ix = { sizeof ix };
    ok(h && GetIconInfoExW(h, &ix), "GetIconInfoExW(IDI_HAND): %lu", GetLastError());
    ok(ix.wResID == (WORD)(ULONG_PTR)IDI_HAND && !ix.szResName[0], "resource id %u", ix.wResID);
    ok(GetModuleHandleW(ix.szModName) == GetModuleHandleW(L"user32.dll"), "module %ls", ix.szModName);
    if (ix.hbmColor) DeleteObject(ix.hbmColor);
    if (ix.hbmMask) DeleteObject(ix.hbmMask);
    ICONINFOEXA ia = { sizeof ia };
    ok(GetIconInfoExA(h, &ia) && ia.wResID == (WORD)(ULONG_PTR)IDI_HAND && ia.szModName[0], "GetIconInfoExA module");
    if (ia.hbmColor) DeleteObject(ia.hbmColor);
    if (ia.hbmMask) DeleteObject(ia.hbmMask);
}

static void test_indirect_no_mask(void)
{
    static BYTE bits[8 * 8 * 4];
    HBITMAP color = CreateBitmap(8, 8, 1, 32, bits);
    ICONINFO ii = { TRUE, 8, 8, NULL, NULL };
    SetLastError(0xdeadbeef);
    ok(!CreateIconIndirect(&ii) && GetLastError() == 0xdeadbeef, "no bitmaps: last error %lu", GetLastError());
    ii.hbmColor = color;
    SetLastError(0xdeadbeef);
    ok(!CreateIconIndirect(&ii) && GetLastError() == 0xdeadbeef, "no mask: last error %lu", GetLastError());
    HBITMAP mask = CreateBitmap(8, 8, 1, 1, NULL);
    ii.hbmMask = mask;
    HICON h = CreateIconIndirect(&ii);
    ok(h != NULL, "colour and mask: %lu", GetLastError());
    DestroyIcon(h);
    DeleteObject(mask); DeleteObject(color);
}

static void test_files(const char *dir, const char *exedir)
{
    char path[MAX_PATH];
    ICONINFO ii;
    DWORD n = dib32(dib, 32, 0x00A0B0C0, 0);
    DWORD fn = ico_file(buf, 1, 32, 3, 5, dib, n);
    /* an .ico loaded as a cursor takes its hotspot from the entry; as an icon it is centred */
    snprintf(path, sizeof path, "%s\\w1042.ico", dir);
    if (write_file(path, buf, fn)) {
        HCURSOR c = LoadImageA(NULL, path, IMAGE_CURSOR, 0, 0, LR_LOADFROMFILE);
        ok(c && GetIconInfo(c, &ii) && !ii.fIcon && ii.xHotspot == 3 && ii.yHotspot == 5, "cursor from .ico: hotspot %lu,%lu", ii.xHotspot, ii.yHotspot);
        if (c) { DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask); DestroyCursor(c); }
        HICON i = LoadImageA(NULL, path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
        ok(i && GetIconInfo(i, &ii) && ii.fIcon && ii.xHotspot == 16 && ii.yHotspot == 16, "icon from .ico: hotspot %lu,%lu", ii.xHotspot, ii.yHotspot);
        if (i) { DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask); DestroyIcon(i); }
        DeleteFileA(path);
    }
    /* LR_LOADFROMFILE finds a bare name where SearchPath does: here the program's directory */
    char cwd[MAX_PATH];
    GetCurrentDirectoryA(sizeof cwd, cwd);
    snprintf(path, sizeof path, "%s\\w1042_sp.ico", exedir);
    if (write_file(path, buf, fn) && SetCurrentDirectoryA(dir)) {
        HCURSOR c = LoadImageA(NULL, "w1042_sp.ico", IMAGE_CURSOR, 0, 0, LR_LOADFROMFILE);
        ok(c != NULL, "bare name from the program's directory: %lu", GetLastError());
        DestroyCursor(c);
        ok(!LoadImageA(NULL, "w1042_none.ico", IMAGE_CURSOR, 0, 0, LR_LOADFROMFILE), "a missing file");
        SetCurrentDirectoryA(cwd);
    }
    DeleteFileA(path);
    /* a BITMAPCOREHEADER entry in an .ico file does not load */
    BYTE core[12 + 6 + 4 + 4] = { 12, 0, 0, 0, 1, 0, 2, 0, 1, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF };
    fn = ico_file(buf, 1, 1, 0, 0, core, sizeof core);
    snprintf(path, sizeof path, "%s\\w1042_core.ico", dir);
    if (write_file(path, buf, fn)) {
        HICON i = LoadImageA(NULL, path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
        ok(i == NULL, "core-header .ico loaded");
        DestroyIcon(i);
    }
    /* 1 bpp, 1x1, XOR row only: black/white is monochrome (needs its AND mask: fails), other colours load as colour */
    BYTE mono[40 + 8 + 4] = { 40, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0 };
    for (int m = 0; m < 2; m++) {
        mono[40] = m ? 0x00 : 0xFF;   /* colour 0: black or blue */
        mono[44] = mono[45] = mono[46] = 0xFF;
        fn = ico_file(buf, 1, 1, 0, 0, mono, sizeof mono);
        if (!write_file(path, buf, fn)) continue;
        HICON i = LoadImageA(NULL, path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
        if (m) ok(i == NULL, "truncated monochrome icon loaded");
        else {
            ok(i && GetIconInfo(i, &ii) && ii.hbmColor && ii.hbmMask, "1 bpp colour icon: %lu", GetLastError());
            if (i) { DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask); }
        }
        DestroyIcon(i);
    }
    DeleteFileA(path);
}

/* 1x1 .bmp files: the pixel (white) is where bfOffBits says, past a gap of index 1 (grey) */
static const BYTE bmp_gap[70] = {
    'B','M',70,0,0,0, 0,0,0,0, 66,0,0,0, 40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 1,0, 0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0,
    2,0,0,0, 2,0,0,0, 0xFF,0xFF,0xFF,0, 0x55,0x55,0x55,0, 0xFF,0xFF,0xFF,0xFF, 0,0,0,0 };
static const BYTE bmp_core24[30] = {
    'B','M',30,0,0,0, 0,0,0,0, 26,0,0,0, 12,0,0,0, 1,0, 1,0, 1,0, 24,0, 0xFF,0xFF,0xFF,0 };
static DWORD bmp_pixel(HBITMAP b)
{
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 1, 1, 1, 24 } };
    DWORD px = 0;
    HDC dc = GetDC(NULL);
    int r = GetDIBits(dc, b, 0, 1, &px, &bi, DIB_RGB_COLORS);
    ReleaseDC(NULL, dc);
    return r == 1 ? px & 0xFFFFFF : 0xDEAD;
}
static HBITMAP load_bmp(const char *path, const BYTE *d, DWORD n)
{
    if (!write_file(path, d, n)) return NULL;
    SetLastError(0xdeadbeef);
    HBITMAP b = LoadImageA(NULL, path, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
    ok(GetLastError() == 0, "LoadImage(bmp) last error %lu", GetLastError());
    DeleteFileA(path);
    return b;
}
static void test_bmp(const char *dir)
{
    char path[MAX_PATH];
    snprintf(path, sizeof path, "%s\\w1042.bmp", dir);
    HBITMAP b = load_bmp(path, bmp_gap, sizeof bmp_gap);
    ok(b && bmp_pixel(b) == 0xFFFFFF, "pixels at bfOffBits: %#lx", b ? bmp_pixel(b) : 0);
    DeleteObject(b);
    b = load_bmp(path, bmp_core24, sizeof bmp_core24);
    ok(b && bmp_pixel(b) == 0xFFFFFF, "24 bpp BITMAPCOREHEADER: %#lx", b ? bmp_pixel(b) : 0);
    DeleteObject(b);
    static const DWORD bad[] = { 0, 11, 13, 39, 41, 107, 109, 123, 125, 26, 116, 0xdeadbeef, 0xffffffff };
    BYTE d[sizeof bmp_gap];
    for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
        memcpy(d, bmp_gap, sizeof d);
        memcpy(d + 14, &bad[i], 4);
        b = load_bmp(path, d, sizeof d);
        ok(b == NULL, "biSize %lu loaded", bad[i]);
        DeleteObject(b);
    }
    /* 8 bpp, 256 colours, yet the file ends after 4 of them: bfOffBits inside the table does not make it fit */
    memcpy(d, bmp_gap, sizeof d);
    d[28] = 8;
    memset(d + 46, 0, 4);
    b = load_bmp(path, d, sizeof d);
    ok(b == NULL, "truncated colour table loaded");
    DeleteObject(b);
}

static HICON icon_1x1(DWORD argb, BOOL keep)
{
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 1, 1, 1, 32 } };
    void *bits;
    HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    *(DWORD *)bits = argb;
    BYTE m[4] = { keep ? 0xFF : 0, 0, 0, 0 };
    HBITMAP mask = CreateBitmap(1, 1, 1, 1, m);
    ICONINFO ii = { TRUE, 0, 0, mask, color };
    HICON h = CreateIconIndirect(&ii);
    DeleteObject(mask); DeleteObject(color);
    return h;
}
static void test_draw(void)
{
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 8, -8, 1, 32 } };
    DWORD *px;
    HBITMAP target = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, target);
    /* no alpha: a coloured pixel where the mask keeps the background inverts it */
    HICON h = icon_1x1(0x00A0B0C0, TRUE);
    for (int i = 0; i < 64; i++) px[i] = 0xFFFFFF;
    ok(h && DrawIconEx(dc, 0, 0, h, 1, 1, 0, NULL, DI_NORMAL) && (px[0] & 0xFFFFFF) == 0x5F4F3F, "XOR under the mask: %#lx", px[0]);
    DestroyIcon(h);
    /* opaque under the mask: no XOR (unchanged path) */
    h = icon_1x1(0x00A0B0C0, FALSE);
    for (int i = 0; i < 64; i++) px[i] = 0xFFFFFF;
    ok(h && DrawIconEx(dc, 0, 0, h, 1, 1, 0, NULL, DI_NORMAL) && (px[0] & 0xFFFFFF) == 0xA0B0C0, "opaque: %#lx", px[0]);
    /* DrawState draws an icon at its own size, whatever cx/cy say */
    for (int i = 0; i < 64; i++) px[i] = 0xFFFFFF;
    ok(DrawStateA(dc, NULL, NULL, (LPARAM)h, 0, 1, 1, 2, 2, DST_ICON), "DrawState");
    ok((px[8 + 1] & 0xFFFFFF) == 0xA0B0C0 && (px[16 + 2] & 0xFFFFFF) == 0xFFFFFF && (px[8 + 2] & 0xFFFFFF) == 0xFFFFFF,
       "DrawState size: %#lx %#lx %#lx", px[9], px[18], px[10]);
    DestroyIcon(h);
    SelectObject(dc, old);
    DeleteDC(dc); DeleteObject(target);
}

static void test_set_cursor(void)
{
    HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), orig = GetCursor();
    SetCursor(arrow);
    SetLastError(0xdeadbeef);
    ok(SetCursor((HCURSOR)0xbadbad) == NULL && GetLastError() == ERROR_INVALID_CURSOR_HANDLE && GetCursor() == arrow,
       "SetCursor of a non-cursor: %lu", GetLastError());
    HCURSOR c = (HCURSOR)icon_1x1(0xFF102030, FALSE);
    SetLastError(0xdeadbeef);
    ok(c && SetCursor(c) == arrow && GetCursor() == c && GetLastError() == 0xdeadbeef, "SetCursor of a cursor");
    /* the active cursor: destroyed, yet FALSE without an error; GetCursor keeps the dead handle */
    SetLastError(0xdeadbeef);
    ok(!DestroyCursor(c) && GetLastError() == 0xdeadbeef, "DestroyCursor(active): %lu", GetLastError());
    ok(!alive((HICON)c) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE && GetCursor() == c, "the active cursor is gone");
    SetLastError(0xdeadbeef);
    ok(!CopyIcon((HICON)c) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE, "CopyIcon of it");
    SetLastError(0xdeadbeef);
    ok(SetCursor(c) == NULL && GetLastError() == 0xdeadbeef && GetCursor() == c, "SetCursor of the dead current one");
    ok(SetCursor(NULL) == NULL && GetCursor() == NULL, "SetCursor(NULL) after it");
    ok(!DestroyCursor(c), "DestroyCursor again");
    /* the dead active cursor's slot taken by a new icon: that one is no active cursor */
    c = (HCURSOR)icon_1x1(0xFF102030, FALSE);
    SetCursor(c);
    ok(!DestroyCursor(c), "DestroyCursor(active) once more");
    HICON n = icon_1x1(0xFF405060, FALSE);
    ShowCursor(FALSE); ShowCursor(TRUE);   /* reapply must not adopt the reused slot as the active cursor */
    SetLastError(0xdeadbeef);
    ok(n && DestroyIcon(n) && !alive(n), "a new icon (slot of the dead cursor) is destroyed: %lu", GetLastError());
    n = icon_1x1(0xFF405060, FALSE);
    ShowCursor(FALSE); ShowCursor(TRUE);
    ok(n && SetCursor(arrow) == NULL && GetCursor() == arrow, "SetCursor: the dead cursor, not the new icon");
    DestroyIcon(n);
    /* an active shared cursor: DestroyCursor leaves it and says TRUE */
    DWORD sz = dib32(dib, 32, 0xFF102030, 0);
    c = (HCURSOR)CreateIconFromResourceEx(dib, sz, TRUE, 0x30000, 0, 0, LR_SHARED);   /* an icon is a cursor too */
    ok(c && SetCursor(c) == arrow, "SetCursor of a shared cursor");
    SetLastError(0xdeadbeef);
    ok(DestroyCursor(c) && alive((HICON)c) && GetCursor() == c && GetLastError() == 0xdeadbeef, "DestroyCursor(active shared): %lu", GetLastError());
    SetCursor(orig ? orig : arrow);
}

/* a RIFF ACON of one frame (the ico file in d), one step, rate r */
static DWORD make_ani(BYTE *out, const BYTE *ico, DWORD ico_n, DWORD rate)
{
    DWORD anih[9] = { 36, 1, 1, 0, 0, 0, 0, rate, 1 /* AF_ICON */ };
    DWORD pad = ico_n & 1, list = 4 + 8 + ico_n + pad, total = 4 + 8 + 36 + 8 + list, v;
    BYTE *p = out;
    memcpy(p, "RIFF", 4); memcpy(p + 4, &total, 4); memcpy(p + 8, "ACON", 4); p += 12;
    memcpy(p, "anih", 4); v = 36; memcpy(p + 4, &v, 4); memcpy(p + 8, anih, 36); p += 44;
    memcpy(p, "LIST", 4); memcpy(p + 4, &list, 4); memcpy(p + 8, "fram", 4); p += 12;
    memcpy(p, "icon", 4); memcpy(p + 4, &ico_n, 4); memcpy(p + 8, ico, ico_n); p += 8 + ico_n + pad;
    return (DWORD)(p - out);
}
static void test_frame_info(void)
{
    typedef HCURSOR (WINAPI *gcfi_t)(HCURSOR, DWORD, DWORD, DWORD *, DWORD *);
    gcfi_t f = (gcfi_t)GetProcAddress(GetModuleHandleA("user32.dll"), "GetCursorFrameInfo");
    ok(f != NULL, "GetCursorFrameInfo");
    if (!f) return;
    DWORD n = dib32(dib, 32, 0xFF102030, 0);
    DWORD in = ico_file(buf + 16384, 2, 32, 3, 3, dib, n);
    n = make_ani(buf, buf + 16384, in, 10);
    HCURSOR c = (HCURSOR)CreateIconFromResource(buf, n, FALSE, 0x30000);
    ok(c != NULL, "one-frame animated cursor: %lu", GetLastError());
    if (!c) return;
    DWORD rate = 0xdead, steps = 0xdead;
    HCURSOR fr = f(c, 0xdead, 0, &rate, &steps);
    ok(fr == c && rate == 0 && steps == 1, "frame 0: %p/%p rate %lu steps %lu", fr, c, rate, steps);
    ok(f(c, 0, 0, NULL, &steps) == NULL && f(c, 0, 0, &rate, NULL) == NULL, "NULL outputs");
    DestroyCursor(c);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return 0;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pMapEx = (map_ex_t)GetProcAddress(nt, "NtMapViewOfSectionEx");
    pUnmap = (unmap_t)GetProcAddress(nt, "NtUnmapViewOfSection");
    ok(pMapEx && pUnmap, "NtMapViewOfSectionEx");
    char self[MAX_PATH], exedir[MAX_PATH], tmp[MAX_PATH], dir[MAX_PATH];
    GetModuleFileNameA(NULL, self, sizeof self);
    strcpy(exedir, self);
    char *slash = strrchr(exedir, '\\');
    if (slash) *slash = 0;
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%sw1042_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    if (pMapEx && pUnmap) test_image_machine();
    test_remote_start(self);
    test_process_machines();
    test_shared();
    test_system_icon_module();
    test_indirect_no_mask();
    test_files(dir, exedir);
    test_bmp(dir);
    test_draw();
    test_set_cursor();
    test_frame_info();
    RemoveDirectoryA(dir);
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "WAVE_1042 FAIL" : "WAVE_1042 OK");
    return failures ? 1 : 0;
}
