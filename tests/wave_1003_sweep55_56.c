/* Wave 1003: Win11 26100 parity for Sweep Packs 55 and 56 (tools/win_probe/sweep5{5,6}_oracle.c):
 *   DDE (errors with no valid instance land on the thread's instances, DdeQueryString of a NULL HSZ),
 *   clipboard (a re-set format keeps its slot, OleSetClipboard(NULL) empties with OLE's window as owner),
 *   winspool/comdlg (OpenPrinter(""), AddForm level before handle, driver directory "x64" also under WoW64,
 *   PrintDlgEx size/NULL), GDI paths (GetPath of an open path, PolyBezier counts, EMF records failing path
 *   calls), ChoosePixelFormat(NULL), d3dcompiler on a chunkless DXBC container, RPC string bindings,
 *   NetApiBufferReallocate(NULL, 0), IdnToAscii flags/label length, CreateConsoleScreenBuffer(GENERIC_ALL),
 *   psapi/toolhelp (KERNEL32.DLL casing, bad module handle, entry sizes, System's modules, WoW64 filter).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ddeml.h>
#include <ole2.h>
#include <commdlg.h>
#include <cderr.h>
#include <winspool.h>
#include <rpc.h>
#include <tlhelp32.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* ------------------------------------------------------------------ DDE */
static HDDEDATA CALLBACK dde_cb(UINT t, UINT f, HCONV c, HSZ a, HSZ b, HDDEDATA d, ULONG_PTR x, ULONG_PTR y) { return 0; }

static void test_dde(void)
{
    DWORD id = 0;
    CHECK(DdeInitializeW(&id, dde_cb, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR, "DdeInitializeW");
    if (!id) return;
    WCHAR buf[8]; memset(buf, 0xCC, sizeof buf);
    CHECK(DdeQueryStringW(id, NULL, NULL, 0, CP_WINUNICODE) == 2, "QueryStringW(NULL hsz) size in bytes");
    CHECK(DdeQueryStringW(id, NULL, buf, 8, CP_WINUNICODE) == 2 && buf[0] == 0, "QueryStringW(NULL hsz) empty string");
    DdeGetLastError(id);   /* (reads and clears) */
    CHECK(!DdeCreateStringHandleW(0x0BAD0BADu, L"q", CP_WINUNICODE), "CreateStringHandle on a bad instance");
    CHECK(DdeGetLastError(id) == DMLERR_INVALIDPARAMETER, "bad idInst: error on the thread's instance");
    CHECK(DdeGetLastError(id) == DMLERR_NO_ERROR, "DdeGetLastError clears");
    BYTE b[16];
    CHECK(DdeGetData(NULL, b, sizeof b, 0) == 0, "DdeGetData(NULL)");
    CHECK(DdeGetLastError(id) == DMLERR_INVALIDPARAMETER, "bad HDDEDATA: error on the thread's instance");
    HDDEDATA bad = (HDDEDATA)(ULONG_PTR)0x1234;
    CHECK(!DdeAddData(bad, b, sizeof b, 0) && DdeGetLastError(id) == DMLERR_INVALIDPARAMETER, "DdeAddData(bad)");
    CHECK(!DdeAccessData(bad, NULL) && DdeGetLastError(id) == DMLERR_INVALIDPARAMETER, "DdeAccessData(bad)");
    CHECK(!DdeUnaccessData(bad) && DdeGetLastError(id) == DMLERR_INVALIDPARAMETER, "DdeUnaccessData(bad)");
    CHECK(!DdeFreeDataHandle(bad) && DdeGetLastError(id) == DMLERR_INVALIDPARAMETER, "DdeFreeDataHandle(bad)");
    DdeUninitialize(id);
}

/* ------------------------------------------------------------------ clipboard */
static HGLOBAL gmem(const char *s)
{
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, strlen(s) + 1);
    char *p = h ? (char *)GlobalLock(h) : NULL;
    if (p) { strcpy(p, s); GlobalUnlock(h); }
    return h;
}

static void test_clipboard(void)
{
    UINT fa = RegisterClipboardFormatA("Titania.Sw1003.A"), fb = RegisterClipboardFormatA("Titania.Sw1003.B");
    CHECK(fa && fb, "RegisterClipboardFormat");
    CHECK(OpenClipboard(NULL) && EmptyClipboard(), "open+empty");
    CHECK(SetClipboardData(fa, gmem("a1")) && SetClipboardData(fb, gmem("b1")) && SetClipboardData(fa, gmem("a2")), "set A, B, A");
    UINT f1 = EnumClipboardFormats(0), f2 = f1 ? EnumClipboardFormats(f1) : 0;
    CHECK(f1 == fa && f2 == fb, "re-set format keeps its slot: %u %u", f1, f2);
    HANDLE h = GetClipboardData(fa);
    const char *p = h ? (const char *)GlobalLock(h) : NULL;
    CHECK(p && !strcmp(p, "a2"), "re-set format holds the new data");
    if (p) GlobalUnlock(h);
    CloseClipboard();

    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");
    CHECK(OleSetClipboard(NULL) == S_OK, "OleSetClipboard(NULL)");
    CHECK(GetClipboardOwner() != NULL, "OleSetClipboard(NULL) leaves OLE's window as owner");
    CHECK(CountClipboardFormats() == 0, "OleSetClipboard(NULL) empties");
    /* (take ownership back so OleUninitialize does not wait for the OLE window's WM_DESTROYCLIPBOARD) */
    CHECK(OpenClipboard(NULL) && EmptyClipboard() && CloseClipboard(), "release");
    OleUninitialize();
}

/* ------------------------------------------------------------------ printing */
static jmp_buf g_jmp;
static volatile LONG g_in_probe;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_in_probe && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) { g_in_probe = 0; longjmp(g_jmp, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_printing(void)
{
    HANDLE h = (HANDLE)1;
    SetLastError(0);
    CHECK(!OpenPrinterW(L"", &h, NULL) && GetLastError() == ERROR_INVALID_PRINTER_NAME, "OpenPrinterW(\"\")");

    FORM_INFO_1W fi; memset(&fi, 0, sizeof fi);
    fi.pName = L"Sw1003Form"; fi.Size.cx = fi.Size.cy = 100000; fi.ImageableArea.right = fi.ImageableArea.bottom = 100000;
    SetLastError(0);
    CHECK(!AddFormW((HANDLE)(ULONG_PTR)0xDEAD0u, 9, (LPBYTE)&fi) && GetLastError() == ERROR_INVALID_LEVEL, "AddFormW level before handle");
    SetLastError(0);
    CHECK(!AddFormW(NULL, 9, (LPBYTE)&fi) && GetLastError() == ERROR_INVALID_LEVEL, "AddFormW(NULL, 9)");
    SetLastError(0);
    CHECK(!AddFormW(NULL, 1, (LPBYTE)&fi) && GetLastError() == ERROR_INVALID_HANDLE, "AddFormW(NULL, 1)");

    WCHAR dir[MAX_PATH]; DWORD need = 0;
    CHECK(GetPrinterDriverDirectoryW(NULL, NULL, 1, (LPBYTE)dir, sizeof dir, &need), "GetPrinterDriverDirectoryW");
    const WCHAR *leaf = wcsrchr(dir, L'\\');
    CHECK(leaf && !_wcsicmp(leaf + 1, L"x64"), "the spooler's native environment, also for a 32-bit caller: %ls", dir);

    PRINTDLGEXW px; memset(&px, 0, sizeof px);
    px.lStructSize = 7;
    CHECK(PrintDlgExW(&px) == E_INVALIDARG && CommDlgExtendedError() == CDERR_STRUCTSIZE, "PrintDlgExW bad size");
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    volatile int raised = 0;
    if (setjmp(g_jmp) == 0) {
        g_in_probe = 1;
        PrintDlgExW(NULL);
        g_in_probe = 0;
    } else {
        raised = 1;
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(raised, "PrintDlgExW(NULL) raises an access violation");
}

/* ------------------------------------------------------------------ GDI */
static int emf_has(HENHMETAFILE mf, DWORD type)
{
    UINT n = GetEnhMetaFileBits(mf, 0, NULL);
    BYTE *b = n ? (BYTE *)HeapAlloc(GetProcessHeap(), 0, n) : NULL;
    int found = 0;
    if (b && GetEnhMetaFileBits(mf, n, b) == n) {
        for (UINT o = 0; o + 8 <= n;) {
            const ENHMETARECORD *r = (const ENHMETARECORD *)(b + o);
            if (r->iType == type) found = 1;
            if (r->nSize < 8) break;
            o += r->nSize;
        }
    }
    HeapFree(GetProcessHeap(), 0, b);
    return found;
}

/* PlayEnhMetaFile: path records play back; a failing record (a lone EndPath) makes it FALSE but
 * playback goes on to the next record. */
static void test_emf_path_playback(void)
{
    HDC scr = GetDC(NULL), dst = CreateCompatibleDC(scr);
    HBITMAP bmp = CreateCompatibleBitmap(scr, 32, 32);
    ReleaseDC(NULL, scr);
    HGDIOBJ old = SelectObject(dst, bmp);
    RECT r = { 0, 0, 32, 32 };
    PatBlt(dst, 0, 0, 32, 32, BLACKNESS);

    RECT frame = { 0, 0, 1000, 1000 };
    HDC mdc = CreateEnhMetaFileW(NULL, NULL, &frame, NULL);
    CHECK(BeginPath(mdc) && MoveToEx(mdc, 0, 0, NULL) && LineTo(mdc, 31, 0) && LineTo(mdc, 31, 31), "record path");
    CHECK(EndPath(mdc) && FlattenPath(mdc) && WidenPath(mdc) && AbortPath(mdc), "record End/Flatten/WidenPath");
    HENHMETAFILE mf = CloseEnhMetaFile(mdc);
    CHECK(mf && PlayEnhMetaFile(dst, mf, &r), "PlayEnhMetaFile of a valid path");
    DeleteEnhMetaFile(mf);

    mdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(!EndPath(mdc), "lone EndPath fails while recording");
    CHECK(Rectangle(mdc, 0, 0, 32, 32), "record Rectangle");
    mf = CloseEnhMetaFile(mdc);
    CHECK(mf && emf_has(mf, EMR_ENDPATH), "lone EndPath recorded");
    CHECK(mf && !PlayEnhMetaFile(dst, mf, &r), "PlayEnhMetaFile with a failing EndPath is FALSE");
    CHECK(GetPixel(dst, 16, 16) == RGB(255, 255, 255), "records after the failing one still play");
    DeleteEnhMetaFile(mf);

    SelectObject(dst, old);
    DeleteObject(bmp);
    DeleteDC(dst);
}

static void test_gdi(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    POINT pts[4] = { { 0, 0 }, { 10, 10 }, { 20, 0 }, { 30, 10 } };
    CHECK(BeginPath(dc) && MoveToEx(dc, 1, 1, NULL) && LineTo(dc, 5, 5), "open path");
    SetLastError(0);
    CHECK(GetPath(dc, NULL, NULL, 0) == -1, "GetPath of an open path");
    /* win32k's error: WoW64 leaves the 32-bit TEB's alone */
    CHECK(GetLastError() == (sizeof(void *) == 8 ? ERROR_CAN_NOT_COMPLETE : 0u), "GetPath open-path GLE");
    CHECK(EndPath(dc) && GetPath(dc, NULL, NULL, 0) == 2, "GetPath of a closed path");
    AbortPath(dc);
    SetLastError(0);
    CHECK(!PolyBezierTo(dc, pts, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "PolyBezierTo count not a multiple of 3");
    SetLastError(0);
    CHECK(!PolyBezier(dc, pts, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "PolyBezier count not 3n+1");
    CHECK(PolyBezierTo(dc, pts, 3) && PolyBezier(dc, pts, 4), "valid bezier counts");
    DeleteDC(dc);

    HDC mdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(mdc != NULL, "CreateEnhMetaFileW");
    if (mdc) {
        CHECK(!FlattenPath(mdc), "FlattenPath without a path fails");
        CHECK(!StrokePath(mdc), "StrokePath without a path fails");
        HENHMETAFILE mf = CloseEnhMetaFile(mdc);
        CHECK(mf && emf_has(mf, EMR_FLATTENPATH) && emf_has(mf, EMR_STROKEPATH), "failing path calls are still recorded");
        DeleteEnhMetaFile(mf);
    }
    test_emf_path_playback();

    PIXELFORMATDESCRIPTOR pfd; memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd; pfd.nVersion = 1; pfd.dwFlags = PFD_SUPPORT_OPENGL | PFD_DRAW_TO_WINDOW;
    SetLastError(0);
    CHECK(ChoosePixelFormat(NULL, &pfd) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "ChoosePixelFormat(NULL)");
}

/* ------------------------------------------------------------------ d3dcompiler */
typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, void **);
typedef HRESULT (WINAPI *refl_t)(const void *, SIZE_T, REFIID, void **);
typedef HRESULT (WINAPI *dis_t)(const void *, SIZE_T, UINT, const char *, void **);

static void test_d3dcompiler(void)
{
    /* a DXBC container with no chunks (the oracle's kGarbage) */
    static const BYTE kEmpty[32] = { 'D', 'X', 'B', 'C', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                     13, 14, 15, 16, 1, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0 };
    static const GUID iid_refl = { 0x8d536ca1, 0x0cca, 0x4956, { 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };
    strip_t strip = (strip_t)gp("d3dcompiler_47.dll", "D3DStripShader");
    refl_t refl = (refl_t)gp("d3dcompiler_47.dll", "D3DReflect");
    dis_t dis = (dis_t)gp("d3dcompiler_47.dll", "D3DDisassemble");
    CHECK(strip && refl && dis, "d3dcompiler_47 exports");
    if (!strip || !refl || !dis) return;
    void *out = (void *)1;
    CHECK(strip(kEmpty, sizeof kEmpty, 0, &out) == E_FAIL && !out, "D3DStripShader of a chunkless container");
    out = (void *)1;
    CHECK(refl(kEmpty, sizeof kEmpty, &iid_refl, &out) == E_FAIL && !out, "D3DReflect of a chunkless container");
    out = NULL;
    CHECK(dis(kEmpty, sizeof kEmpty, 0, NULL, &out) == E_FAIL, "D3DDisassemble of a chunkless container");
}

/* ------------------------------------------------------------------ RPC, netapi, IDN, console */
typedef DWORD (WINAPI *nabr_t)(void *, DWORD, void **);

static void test_misc(void)
{
    RPC_WSTR s = NULL;
    CHECK(RpcStringBindingComposeW((RPC_WSTR)L"00000000-0000-0000-0000-000000000000", (RPC_WSTR)L"ncacn_ip_tcp", (RPC_WSTR)L"host",
                                   (RPC_WSTR)L"1234", NULL, &s) == RPC_S_OK && s && !wcscmp((WCHAR *)s, L"ncacn_ip_tcp:host[1234]"),
          "compose leaves the nil UUID out: %ls", s ? (WCHAR *)s : L"(null)");
    if (s) RpcStringFreeW(&s);
    RPC_BINDING_HANDLE b = NULL;
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"ncacn_np:[sw56ep]", &b) == RPC_S_OK, "named pipe endpoint without \\pipe\\");
    if (b) RpcBindingFree(&b);
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"ncacn_bogus:[x]", &b) == RPC_S_PROTSEQ_NOT_SUPPORTED, "unknown ncacn_ protseq");
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"bogus:[x]", &b) == RPC_S_INVALID_RPC_PROTSEQ, "malformed protseq");

    nabr_t nabr = (nabr_t)gp("netapi32.dll", "NetApiBufferReallocate");
    void *nb = (void *)1;
    CHECK(nabr && nabr(NULL, 0, &nb) == 0 && nb == NULL, "NetApiBufferReallocate(NULL, 0)");

    WCHAR out[128], label[80];
    SetLastError(0);
    CHECK(IdnToAscii(0x100, L"a", -1, out, 128) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "IdnToAscii bad flags");
    for (int i = 0; i < 64; i++) label[i] = L'a';
    label[64] = 0;
    SetLastError(0);
    CHECK(IdnToAscii(0, label, -1, out, 128) == 0 && GetLastError() == ERROR_INVALID_NAME, "IdnToAscii 64-char label");
    label[63] = 0;
    CHECK(IdnToAscii(0, label, -1, out, 128) == 64, "IdnToAscii 63-char label");

    SetLastError(0);
    CHECK(CreateConsoleScreenBuffer(GENERIC_ALL, FILE_SHARE_READ, NULL, CONSOLE_TEXTMODE_BUFFER, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_ACCESS_DENIED, "CreateConsoleScreenBuffer(GENERIC_ALL)");
}

/* ------------------------------------------------------------------ psapi / toolhelp */
typedef DWORD (WINAPI *modname_t)(HANDLE, HMODULE, LPWSTR, DWORD);
typedef BOOL (WINAPI *enummods_t)(HANDLE, HMODULE *, DWORD, DWORD *, DWORD);

static int system_listed(void)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
    int found = 0;
    for (BOOL ok = s != INVALID_HANDLE_VALUE && Process32FirstW(s, &pe); ok; ok = Process32NextW(s, &pe))
        if (pe.th32ProcessID == 4 && !wcscmp(pe.szExeFile, L"System")) found = 1;
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    return found;
}

static void test_psapi(void)
{
    HANDLE self = GetCurrentProcess();
    modname_t base = (modname_t)gp("psapi.dll", "GetModuleBaseNameW");
    modname_t fileex = (modname_t)gp("psapi.dll", "GetModuleFileNameExW");
    enummods_t enummods = (enummods_t)gp("psapi.dll", "EnumProcessModulesEx");
    CHECK(base && fileex && enummods, "psapi exports");
    if (!base || !fileex || !enummods) return;
    WCHAR buf[MAX_PATH];
    CHECK(base(self, GetModuleHandleW(L"kernel32.dll"), buf, MAX_PATH) == 12 && !wcscmp(buf, L"KERNEL32.DLL"), "kernel32's name: %ls", buf);
    SetLastError(0);
    CHECK(fileex(self, (HMODULE)(ULONG_PTR)0x10000u, buf, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetModuleFileNameExW bad module");
    HMODULE mods[256]; DWORD need = 0;
    SetLastError(0);
    BOOL r = enummods(self, mods, sizeof mods, &need, 0x10);
    if (sizeof(void *) == 8) CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "EnumProcessModulesEx bad filter");
    else CHECK(r && need >= sizeof(HMODULE), "EnumProcessModulesEx: WoW64 does not check the filter");

    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD | TH32CS_SNAPHEAPLIST, 0);
    CHECK(s != INVALID_HANDLE_VALUE, "snapshot");
    if (s != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe; memset(&pe, 0, sizeof pe);
        SetLastError(0);
        CHECK(!Process32FirstW(s, &pe) && GetLastError() == ERROR_BAD_LENGTH, "Process32FirstW dwSize 0");
        THREADENTRY32 te; memset(&te, 0, sizeof te); te.dwSize = 4;
        SetLastError(0);
        CHECK(!Thread32First(s, &te) && GetLastError() == ERROR_BAD_LENGTH, "Thread32First dwSize 4");
        HEAPLIST32 hl; memset(&hl, 0, sizeof hl); hl.dwSize = 4;
        SetLastError(0);
        CHECK(!Heap32ListFirst(s, &hl) && GetLastError() == ERROR_BAD_LENGTH, "Heap32ListFirst dwSize 4");
        pe.dwSize = sizeof pe;
        CHECK(Process32FirstW(s, &pe), "Process32FirstW with the right size");
        CloseHandle(s);
    }
    if (GetCurrentProcessId() != 4 && system_listed()) {
        SetLastError(0);
        CHECK(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 4) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "System's modules");
    }
    SetLastError(0);
    CHECK(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0xFFFFFFF0u) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "no such process");
}

int main(void)
{
    test_dde();
    test_clipboard();
    test_printing();
    test_gdi();
    test_d3dcompiler();
    test_misc();
    test_psapi();
    if (g_fail) { printf("WAVE_1003 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1003 OK\n");
    return 0;
}
