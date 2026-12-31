/* What a program gets for a fault that Windows passes on to its handlers. One group per run:
 *   view FILE  a page of a file view that cannot be read or written any more (the file is made shorter by the host, tests/faults_1440.sh:
 *              the case of a disk error or a lost network drive on Windows): STATUS_IN_PAGE_ERROR with three values, read, write and
 *              inside an API; the program goes on. What is an access violation stays one (F-T6)
 *   lock FILE  the same inside a GDI call that holds the runtime's lock: no end of the process, and the lock is free afterwards (L6)
 *   com FILE   the same in the last Release of a program's object, which COM makes: swallowed like an access violation there (FLR-2)
 *   held       a fault under two locks of which only one is given back by an unwind stays the end of the process (hook)
 *   stack      a C++ throw takes at most 16 KB of the program's stack, and with 60 to 24 KB left it reaches its catch: that is recorded,
 *              q1440.deep.no_API.cxx_throw.* (SE-4) */
#include <windows.h>
#include <objbase.h>
#include <malloc.h>
#include <csetjmp>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static jmp_buf jb;
static EXCEPTION_RECORD seen;
static int watching, repair;   /* watching 2: only look; repair: the handler makes the file long again and goes on */
static HANDLE file;
static char cut_name[MAX_PATH], map_name[MAX_PATH];
enum { LEN = 0x40000, KEPT = 0x1000 };

static LONG CALLBACK handler(EXCEPTION_POINTERS *ep)
{
    if (!watching) return EXCEPTION_CONTINUE_SEARCH;
    seen = *ep->ExceptionRecord;
    if (watching == 2) return EXCEPTION_CONTINUE_SEARCH;
    if (repair) {
        repair = 0;
        SetFilePointer(file, LEN, nullptr, FILE_BEGIN);
        if (SetEndOfFile(file)) return EXCEPTION_CONTINUE_EXECUTION;
    }
    watching = 0;
    longjmp(jb, 1);
}
/* fn's exception, or 0 */
template <class F> static DWORD code_of(F fn)
{
    memset(&seen, 0, sizeof seen);
    watching = 1;
    if (!setjmp(jb)) fn();
    watching = 0;
    return seen.ExceptionCode;
}
static bool in_page(const volatile void *at, ULONG_PTR how)
{
    /* the third value, recorded for a read and a write alike: C000007F on a full volume (q1440.volume.full.sparse.view.*), C000026E on one that
     * is gone (q1440.volume.gone.*). Linux does not tell them apart, and a full disk shows at a write only. A file made shorter: not recorded */
    return seen.ExceptionCode == 0xC0000006 && seen.NumberParameters == 3 && seen.ExceptionInformation[0] == how && seen.ExceptionInformation[1] == (ULONG_PTR)at &&
           (DWORD)seen.ExceptionInformation[2] == (how ? 0xC000007F : 0xC000026E);
}
#define SHOW_FMT "code %lx, %lu values %Ix %Ix %Ix"
#define SHOW_ARGS seen.ExceptionCode, seen.NumberParameters, seen.ExceptionInformation[0], seen.ExceptionInformation[1], seen.ExceptionInformation[2]
#define SHOW SHOW_FMT, SHOW_ARGS

static void open_file(const char *name)
{
    static char data[LEN];
    DWORD n;
    memset(data, 'd', sizeof data);
    snprintf(map_name, sizeof map_name, "%s.mapped", name);
    snprintf(cut_name, sizeof cut_name, "%s.cut", name);
    file = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS, 0, nullptr);
    CHECK(file != INVALID_HANDLE_VALUE && WriteFile(file, data, sizeof data, &n, nullptr) && n == LEN, "file %s: %lu", name, GetLastError());
}
/* the host makes the file KEPT bytes long */
static bool cut(void)
{
    CloseHandle(CreateFileA(map_name, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr));
    for (int i = 0; i < 300; i++) {
        if (GetFileAttributesA(cut_name) != INVALID_FILE_ATTRIBUTES) return true;
        Sleep(10);
    }
    CHECK(0, "the host did not cut the file");
    return false;
}

static void test_view(const char *name)
{
    open_file(name);
    HANDLE map = CreateFileMappingA(file, nullptr, PAGE_READWRITE, 0, 0, nullptr);
    volatile char *rw = (volatile char *)MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0), *ro = (volatile char *)MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    volatile char *own = (volatile char *)MapViewOfFile(map, FILE_MAP_COPY, 0, 0, 0);
    CHECK(rw && ro && own, "views: %lu", GetLastError());
    if (!rw || !ro || !own || !cut()) return;
    char c = 0, copy[64];
    CHECK(!code_of([&] { c = rw[KEPT - 1]; rw[0] = 'x'; }) && c == 'd' && ro[0] == 'x', "the part that is left: " SHOW);
    code_of([&] { c = rw[0x5010]; });
    CHECK(in_page(rw + 0x5010, 0), "read: " SHOW);
    code_of([&] { rw[0x6020] = 1; });
    CHECK(in_page(rw + 0x6020, 1), "write: " SHOW);
    code_of([&] { c = ro[0x7030]; });
    CHECK(in_page(ro + 0x7030, 0), "read, read-only view: " SHOW);
    code_of([&] { c = own[0x7030]; });
    CHECK(in_page(own + 0x7030, 0), "read, copy-on-write view: " SHOW);
    /* inside a system DLL */
    auto move = (void (WINAPI *)(void *, const void *, SIZE_T))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlMoveMemory");
    code_of([&] { move(copy, (const void *)(rw + 0x8000), sizeof copy); });
    CHECK(seen.ExceptionCode == 0xC0000006 && seen.NumberParameters == 3 && seen.ExceptionInformation[1] - (ULONG_PTR)(rw + 0x8000) < sizeof copy, "RtlMoveMemory: " SHOW);
    /* no page of the file is asked for: access violations with two values */
    code_of([&] { const_cast<char &>(ro[0x9000]) = 1; });
    CHECK(seen.ExceptionCode == 0xC0000005 && seen.NumberParameters == 2 && seen.ExceptionInformation[0] == 1, "write, read-only view: " SHOW);
    DWORD old;
    CHECK(VirtualProtect((void *)(rw + 0xA000), 0x1000, PAGE_NOACCESS, &old), "VirtualProtect: %lu", GetLastError());
    code_of([&] { c = rw[0xA000]; });
    CHECK(seen.ExceptionCode == 0xC0000005 && seen.NumberParameters == 2, "PAGE_NOACCESS: " SHOW);
    /* a handler that repairs it goes on in the access */
    repair = 1; c = 1;
    code_of([&] { c = rw[0xB000]; });
    CHECK(in_page(rw + 0xB000, 0) && !repair && c == 0, "repaired, then read: " SHOW);
    UnmapViewOfFile((void *)ro);
    code_of([&] { c = ro[0x7030]; });
    CHECK(seen.ExceptionCode == 0xC0000005 && seen.NumberParameters == 2, "unmapped: " SHOW);
}

static HDC dc, to_dc;
static HRGN rgn_lock;
static DWORD WINAPI draw_too(void *)
{
    HDC d = CreateCompatibleDC(nullptr);
    HBITMAP b = CreateBitmap(8, 8, 1, 32, nullptr);
    SelectObject(d, b);
    RECT rc = {};
    BOOL ok = PatBlt(d, 0, 0, 8, 8, WHITENESS) && GetPixel(d, 1, 1) == 0xFFFFFF && PatBlt(dc, 0, 0, 64, 1, WHITENESS) &&
              GetTextCharacterExtra(dc) != (int)0x80000000 && GetTextCharacterExtra(to_dc) != (int)0x80000000 &&
              GetRgnBox(rgn_lock, &rc) != 0;
    DeleteDC(d); DeleteObject(b);
    return ok;
}
static void test_lock(const char *name)
{
    open_file(name);
    HANDLE map = CreateFileMappingA(file, nullptr, PAGE_READWRITE, 0, 0, nullptr);
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 64; bi.bmiHeader.biHeight = -256;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24;
    void *bits = nullptr, *bits32 = nullptr;
    dc = CreateCompatibleDC(nullptr);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, map, 0);
    BITMAPINFO bi32_sec = bi; bi32_sec.bmiHeader.biBitCount = 32;
    HBITMAP bm32 = CreateDIBSection(dc, &bi32_sec, DIB_RGB_COLORS, &bits32, map, 0);
    CHECK(bm && bits && bm32 && bits32 && SelectObject(dc, bm), "CreateDIBSection: %lu", GetLastError());
    if (!bm || !bm32 || !cut()) return;
    static BITMAPINFO bi32;
    static char out[64 * 256 * 4];
    to_dc = CreateCompatibleDC(nullptr);
    SelectObject(to_dc, CreateBitmap(64, 64, 1, 32, nullptr));
    rgn_lock = CreateRectRgn(5, 100, 50, 150);
    bi32 = bi; bi32.bmiHeader.biBitCount = 32;
    /* (Windows draws in the kernel; what these calls say there for such a bitmap is not recorded: the exception or an answer) */
    static void (*const draw[])(void) = {
        [] { GetPixel(dc, 5, 100); }, [] { SetPixel(dc, 5, 100, 0); }, [] { Ellipse(dc, 5, 100, 50, 150); }, [] { MoveToEx(dc, 5, 100, nullptr); LineTo(dc, 50, 150); },
        [] { TextOutA(dc, 5, 100, "text", 4); }, [] { PatBlt(dc, 0, 100, 64, 100, WHITENESS); }, [] { PatBlt(dc, 5, 100, 50, 50, DSTINVERT); },
        [] { BitBlt(to_dc, 0, 0, 64, 64, dc, 0, 100, SRCCOPY); }, [] { StretchBlt(to_dc, 0, 0, 64, 64, dc, 0, 100, 64, 64, SRCCOPY); },
        [] { FillRgn(dc, rgn_lock, (HBRUSH)GetStockObject(WHITE_BRUSH)); }, [] { InvertRgn(dc, rgn_lock); },
        [] { GetDIBits(dc, (HBITMAP)GetCurrentObject(dc, OBJ_BITMAP), 0, 256, out, &bi32, DIB_RGB_COLORS); } };
    int faulted = 0;
    for (unsigned pass = 0; pass < 2; pass++) {
        SelectObject(dc, pass == 0 ? bm : bm32);
        for (unsigned i = 0; i < sizeof draw / sizeof *draw; i++) {
            const DWORD code = code_of(draw[i]);
            printf("drawing call %u.%u: %lx\n", pass, i, code); fflush(stdout);
            CHECK(!code || code == 0xC0000006, "drawing call: " SHOW);
            faulted += code == 0xC0000006;
        }
    }
    SelectObject(dc, bm);
    CHECK(faulted, "no drawing call faulted: nothing was tested");
    HANDLE t = CreateThread(nullptr, 0, draw_too, nullptr, 0, nullptr);
    DWORD ok = 0;
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &ok) && ok == 1, "another thread draws: %lu", ok);
    CHECK(PatBlt(dc, 0, 0, 64, 1, BLACKNESS) && GetPixel(dc, 1, 0) == 0, "this one draws");
    DeleteObject(rgn_lock);
    if (auto region = (LONGLONG (WINAPI *)(int, DWORD))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest"))
        CHECK(region(0, 0) == 0, "a no-suspend region is left");
}

/* COM has the last reference; the destructor reads the page */
static volatile char *gone;
struct Object : IClassFactory {
    LONG refs = 1;
    STDMETHODIMP QueryInterface(REFIID iid, void **out) override
    {
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IClassFactory) return E_NOINTERFACE;
        *out = this; AddRef();
        return S_OK;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs); }
    STDMETHODIMP_(ULONG) Release() override { LONG n = InterlockedDecrement(&refs); if (!n) (void)gone[0x5010]; return n; }
    STDMETHODIMP CreateInstance(IUnknown *, REFIID, void **) override { return E_NOTIMPL; }
    STDMETHODIMP LockServer(BOOL) override { return S_OK; }
};
static void test_com(const char *name, int only)
{
    open_file(name);
    gone = (volatile char *)MapViewOfFile(CreateFileMappingA(file, nullptr, PAGE_READWRITE, 0, 0, nullptr), FILE_MAP_READ, 0, 0, 0);
    CHECK(gone && CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED) == S_OK, "start: %lu", GetLastError());
    if (!gone || !cut()) return;
    static const GUID clsid = { 0x1440fa01, 0x1440, 0x1440, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    for (int i = 1; i <= 3; i++) {
        if (only && i != only) continue;
        static Object objects[4];
        Object *o = &objects[i];
        DWORD cookie = 0;
        IStream *st = nullptr;
        HRESULT hr = i == 1 ? CoRegisterClassObject(clsid, o, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) : CreateStreamOnHGlobal(nullptr, TRUE, &st);
        if (hr == S_OK && i > 1) hr = CoMarshalInterface(st, IID_IUnknown, o, i == 2 ? MSHCTX_INPROC : MSHCTX_LOCAL, nullptr, MSHLFLAGS_NORMAL);
        CHECK(hr == S_OK && o->refs > 1, "object %d: %lx, %ld references", i, hr, o->refs);
        o->Release();
        memset(&seen, 0, sizeof seen);
        printf("object %d goes\n", i); fflush(stdout);
        watching = 2;
        if (i == 3) CoUninitialize(); else hr = i == 1 ? CoRevokeClassObject(cookie) : CoDisconnectObject(o, 0);   /* (3: for another process, held until the apartment ends) */
        watching = 0;
        CHECK(hr == S_OK && !o->refs && in_page(gone + 0x5010, 0), "object %d: %lx, %ld references, " SHOW_FMT, i, hr, o->refs, SHOW_ARGS);
    }
}

static void WINAPI copy_bad(void *bad)
{
    static char copy[16];
    ((void (WINAPI *)(void *, const void *, SIZE_T))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlMoveMemory"))(copy, bad, sizeof copy);
}
/* The font callback runs below a GDI call that would give its lock back; the lock held at the fault inside the callback nobody gives back. */
static int CALLBACK font(const LOGFONTA *, const TEXTMETRICA *, DWORD, LPARAM)
{
    auto guard_test = (DWORD (WINAPI *)(void (WINAPI *)(void *), void *, DWORD))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    printf("in the callback\n"); fflush(stdout);
    if (guard_test) guard_test(copy_bad, (void *)0x100, 0x7E570001);
    printf("it went on\n"); fflush(stdout);
    return 0;
}

static int left_kb;
static volatile LONG caught;
__attribute__((noinline)) static void throw_low(void)
{
    ULONG_PTR low = *(ULONG_PTR *)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C));   /* DeallocationStack */
    volatile char *p = (volatile char *)alloca((ULONG_PTR)__builtin_frame_address(0) - low - left_kb * 1024);
    p[0] = 1;
    throw left_kb;
}
/* what a throw and its catch use of the stack: a mark below the frames, and how much of it was written over */
static char *thrower;
__attribute__((noinline)) static void mark(void)
{
    volatile char *p = (volatile char *)alloca(100000);
    for (int i = 0; i < 100000; i++) p[i] = (char)0xA5;
}
__attribute__((noinline)) static void throw_here(void) { thrower = (char *)__builtin_frame_address(0); throw 1; }
static DWORD WINAPI used_thread(void *)
{
    char here;
    size_t used = 0;
    for (int i = 0; i < 2; i++) {   /* (the second one: what is looked up once is known) */
        mark();
        try { throw_here(); } catch (int) { }
        const volatile char *p = &here - 90000;
        while (*p == (char)0xA5) p++;
        used = thrower - (const char *)p;
    }
    return (DWORD)used;
}
static DWORD WINAPI throw_thread(void *)
{
    try { throw_low(); } catch (int kb) { caught = kb; }
    return 0;
}
static void test_stack(void)
{
    DWORD used = 0;
    HANDLE u = CreateThread(nullptr, 0x100000, used_thread, nullptr, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
    CHECK(WaitForSingleObject(u, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(u, &used), "the thread does not end");
    printf("a throw and its catch take %lu bytes of stack\n", used);
    CHECK(used > 500 && used <= 0x4000, "%lu bytes", used);   /* (Windows: 8 to 12 KB, from the rows for 24 and 20 KB left and its three guard pages) */
    for (left_kb = 60; left_kb >= 24; left_kb -= 2) {
        caught = 0;
        printf("%d KB left\n", left_kb); fflush(stdout);
        HANDLE t = CreateThread(nullptr, 0x100000, throw_thread, nullptr, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && caught == left_kb, "%d KB left: caught %ld", left_kb, caught);
        CloseHandle(t);
    }
}

int main(int argc, char **argv)
{
    const char *group = argc > 1 ? argv[1] : "";
    AddVectoredExceptionHandler(1, handler);
    if (!strcmp(group, "view") && argc > 2) test_view(argv[2]);
    else if (!strcmp(group, "lock") && argc > 2) test_lock(argv[2]);
    else if (!strcmp(group, "com") && argc > 2) test_com(argv[2], argc > 3 ? atoi(argv[3]) : 0);
    else if (!strcmp(group, "held")) { EnumFontFamiliesA(CreateCompatibleDC(nullptr), nullptr, font, 0); return 3; }
    else if (!strcmp(group, "stack")) test_stack();
    else { printf("view FILE, lock FILE, com FILE, held or stack\n"); return 2; }
    printf(failures ? "FAULTS 1440 %s: %d failures\n" : "FAULTS 1440 %s OK\n", group, failures);
    return failures != 0;
}
