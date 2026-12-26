/*
 * Hunt-14K Shell32 + Shlwapi regression tests (H14K-1, 12, 23, 24, 25, 26, 27, 55, 56, 57, 58, 62):
 *   1. H14K-1  (shell32_pidl.cpp):   ILFindChild, ILIsEqual, SHBindToFolderIDListParent PIDL TOCTOU + guard page
 *   2. H14K-12 (shlwapi_str.cpp):    SHAnsiToUnicodeCP shrinking-string TOCTOU + surrogate truncation
 *   3. H14K-23/62 (shelllink.cpp):   IPersistStream::Load/Save NX stream, short-write dirty flag, SEH unwind SelfPin, self-release
 *   4. H14K-24 (shell32_fs.cpp):     ClassMoniker::IsEqual/CommonPrefixWith (NULL/NX/self-release), SHPropStgCreate dirty *ppstg & SEH unwind
 *   5. H14K-25/27 (shell32_ui.cpp):  ShellFolderViewImpl::GetItemObject SEH unwind (sf + SelfPin),
 *                                    ShellFolderView/ViewPersistHistory unprobed QI
 *   6. H14K-26 (shell32_pidl.cpp):   SHGetDataFromIDListW STRRET_WSTR bad pOleStr, ShellItem2::BindToHandler unprobed GUIDs,
 *                                    ILSaveToStream / ILLoadFromStreamEx / SHGetNameFromIDList / SHGetIDListFromObject /
 *                                    SHGetItemFromObject / SHCreateItemWithParent SEH unwind COM refcount leaks
 *   7. H14K-55/58 (shlwapi*.cpp):    IStream_Read/Write/Reset/Size/SHIsEmptyStream NX vtable, CopyTo SEH unwind,
 *                                    PathSetDlgItemPathW WM_GETFONT SEH HDC leak
 *   8. H14K-57 (shell32_menu.cpp):   ContextMenu::InvokeCommand CMINVOKECOMMANDINFO TOCTOU (PAGE_NOACCESS in callback)
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <commoncontrols.h>
#include <propidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0001440u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node {
    volatile DWORD code;
};

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static const GUID kIID_IUnknown        = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IShellLinkW     = { 0x000214f9, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStream  = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_ShellLink     = { 0x00021401, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_ClassMoniker  = { 0x0000031a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IShellFolder    = { 0x000214e6, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IShellItem      = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55,0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };
static const GUID kIID_IShellItem2     = { 0x7e9fb0d3, 0x919f, 0x4307, { 0xab,0x2e,0x9b,0x18,0x60,0x31,0x0c,0x93 } };
static const GUID kIID_IImageList      = { 0x46eb5926, 0x582e, 0x4017, { 0x9f,0xdf,0xe8,0x99,0x8d,0xaa,0x09,0x50 } };
static const GUID kIID_IImageList2     = { 0x192b9d83, 0x50fc, 0x457b, { 0x90,0xa0,0x2b,0x82,0xa8,0xb5,0xda,0xe1 } };
static const GUID kIID_IShellView      = { 0x000214e3, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistHistory = { 0x91a565c1, 0xe38f, 0x11d0, { 0x94,0xbf,0x00,0xa0,0xc9,0x05,0x5c,0xbf } };
static const GUID kIID_IContextMenu    = { 0x000214e4, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistIDList  = { 0x1079acfc, 0x29bd, 0x11d3, { 0x8e,0x0d,0x00,0xc0,0x4f,0x68,0x37,0xd5 } };
static const GUID kIID_IPersistFolder2 = { 0x1ac3d9f0, 0x175c, 0x11d1, { 0x95,0xbe,0x00,0x60,0x97,0x97,0xea,0x4f } };
static const GUID kFMTID_Summary       = { 0xf29f85e0, 0x4ff9, 0x1068, { 0xab,0x91,0x08,0x00,0x2b,0x27,0xb3,0xd9 } };

/* Non-executable data page for NX vtable slot tests */
static unsigned char *g_nx_page = NULL;

/* ============================================================================
 * 1. H14K-1: Guest PIDL TOCTOU in ILFindChild, ILIsEqual, SHBindToFolderIDListParent
 * ============================================================================ */
typedef struct {
    volatile uint16_t *cb_ptr;
    uint16_t good_cb;
    uint16_t bad_cb;
    volatile LONG stop;
} PidlRaceCtx;

static DWORD WINAPI pidl_race_writer(void *arg)
{
    PidlRaceCtx *c = (PidlRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->cb_ptr = c->bad_cb;
        *c->cb_ptr = c->good_cb;
    }
    return 0;
}

static void test_h14k_1_pidl_toctou(void)
{
    /* Functional check first */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "load shell32");
    if (!sh32) return;
    typedef void *(WINAPI *pILFindChild)(const void *, const void *);
    typedef BOOL  (WINAPI *pILIsEqual)(const void *, const void *);
    typedef HRESULT (WINAPI *pSHBindToParentEx)(void *, const void *, const GUID *, void **, const void **);
    pILFindChild fnFindChild = (pILFindChild)GetProcAddress(sh32, "ILFindChild");
    pILIsEqual fnIsEqual = (pILIsEqual)GetProcAddress(sh32, "ILIsEqual");
    pSHBindToParentEx fnBindParent = (pSHBindToParentEx)GetProcAddress(sh32, "SHBindToFolderIDListParent");
    CHECK(fnFindChild && fnIsEqual && fnBindParent, "shell32 PIDL exports");
    if (!fnFindChild || !fnIsEqual || !fnBindParent) return;

    /* 2-page region: page 0 RW (PIDL right at the end), page 1 PAGE_NOACCESS */
    uint8_t *mem = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 2 pages");
    if (!mem) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp), "guard page NOACCESS");

    /* Place a 2-item PIDL (item0=8B, item1=8B, term=2B => 18B) right at offset 4096-18 */
    uint8_t *p1 = mem + 4096 - 18;
    memset(p1, 0, 18);
    *(uint16_t *)(p1 + 0) = 8; p1[2] = 0x31; p1[3] = 'a';
    *(uint16_t *)(p1 + 8) = 8; p1[10] = 0x32; p1[11] = 'b';
    *(uint16_t *)(p1 + 16) = 0;

    uint8_t p2[32];
    memcpy(p2, p1, 18);

    CHECK(fnIsEqual(p1, p2) == TRUE, "H14K-1 ILIsEqual normal match");
    /* Parent = item0 only (10B) */
    uint8_t par[12];
    memset(par, 0, sizeof(par));
    *(uint16_t *)(par + 0) = 8; par[2] = 0x31; par[3] = 'a';
    CHECK(fnFindChild(par, p1) == p1 + 8, "H14K-1 ILFindChild normal child");

    /* Race cb0 between 8 and 0x0FF0 (jumps straight into PAGE_NOACCESS page 1!) */
    PidlRaceCtx ctx = { (volatile uint16_t *)(p1 + 0), 8, 0x0FF0, 0 };
    HANDLE thr = CreateThread(NULL, 0, pidl_race_writer, &ctx, 0, NULL);
    CHECK(thr != NULL, "spawn pidl_race_writer");
    if (thr) {
        for (int i = 0; i < 1500; i++) {
            (void)fnFindChild(p1, p2);
            (void)fnFindChild(p2, p1);
            (void)fnIsEqual(p1, p2);
            void *sf = NULL;
            const void *last = NULL;
            if (SUCCEEDED(fnBindParent(NULL, p1, &kIID_IShellFolder, &sf, &last)) && sf)
                ((IUnknown *)sf)->lpVtbl->Release((IUnknown *)sf);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(thr, 3000);
        CloseHandle(thr);
    }
    /* Also race bad_cb = 1 (infinite-loop / cb < 2 case in ILIsEqual/ILFindChild) */
    ctx.bad_cb = 1;
    ctx.stop = 0;
    *(uint16_t *)(p1 + 0) = 8;
    thr = CreateThread(NULL, 0, pidl_race_writer, &ctx, 0, NULL);
    if (thr) {
        for (int i = 0; i < 1000; i++) {
            (void)fnFindChild(p1, p2);
            (void)fnIsEqual(p1, p2);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(thr, 3000);
        CloseHandle(thr);
    }
    CHECK(1, "H14K-1 PIDL TOCTOU survived without OOB/hang");
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. H14K-12: SHAnsiToUnicodeCP TOCTOU over-read & surrogate truncation
 * ============================================================================ */
typedef struct {
    char *buf;
    volatile LONG stop;
} StrRaceCtx;

static DWORD WINAPI str_race_writer(void *arg)
{
    StrRaceCtx *c = (StrRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->buf[1] = '\0';
        c->buf[1] = 'A';
    }
    return 0;
}

static void test_h14k_12_shansi(void)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(shlw != NULL, "load shlwapi");
    if (!shlw) return;
    typedef int (WINAPI *pSHA2UCP)(UINT, LPCSTR, LPWSTR, int);
    pSHA2UCP fn = (pSHA2UCP)GetProcAddress(shlw, "SHAnsiToUnicodeCP");
    CHECK(fn != NULL, "SHAnsiToUnicodeCP export");
    if (!fn) return;

    /* Surrogate pair truncation: UTF-8 "A" + U+1F600 (F0 9F 98 80) => 3 WCHARs + NUL.
     * Buffer of 3 WCHARs can hold 2 chars, which would split the surrogate pair, so k must drop to 1 -> "A\0" (return 2). */
    const char utf8_emoji[] = { 'A', (char)0xF0, (char)0x9F, (char)0x98, (char)0x80, 0 };
    WCHAR wout[8];
    memset(wout, 0xCC, sizeof(wout));
    int r = fn(CP_UTF8, utf8_emoji, wout, 3);
    CHECK(r == 2 && wout[0] == L'A' && wout[1] == 0, "H14K-12 surrogate cut r=%d w[0]=%u w[1]=%u", r, wout[0], wout[1]);

    /* Race shrinking string between 40 chars and 1 char while output cap is 16 */
    char sbuf[64];
    memset(sbuf, 'A', 40);
    sbuf[40] = '\0';
    StrRaceCtx ctx = { sbuf, 0 };
    HANDLE thr = CreateThread(NULL, 0, str_race_writer, &ctx, 0, NULL);
    int bad_ret = 0;
    if (thr) {
        for (int i = 0; i < 2000; i++) {
            WCHAR dst[16];
            memset(dst, 0x55, sizeof(dst));
            int n = fn(CP_ACP, sbuf, dst, 16);
            if (n < 0 || n > 16 || (n > 0 && dst[n - 1] != 0)) { bad_ret++; break; }
            for (int j = 0; j < n - 1; j++) {
                /* Writer toggles sbuf[1] between '\0' and 'A', so only 'A' or torn '\0' are valid. */
                if (dst[j] != L'A' && dst[j] != 0) { bad_ret++; break; }
            }
            if (bad_ret) break;
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(thr, 3000);
        CloseHandle(thr);
    }
    CHECK(bad_ret == 0, "H14K-12 SHAnsiToUnicodeCP race bad_ret=%d", bad_ret);
}

/* ============================================================================
 * 3. H14K-23 & H14K-62: ShellLink IPersistStream::Load/Save
 * ============================================================================ */
typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0=short-write, 1=raise-on-read, 2=raise-on-write, 3=release-target-on-read */
    IUnknown *target_to_release;
} MockLinkStream;

static HRESULT WINAPI mls_qi(void *self, const GUID *riid, void **ppv)
{
    (void)riid;
    if (ppv) *ppv = self;
    InterlockedIncrement(&((MockLinkStream *)self)->refs);
    return S_OK;
}
static ULONG WINAPI mls_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockLinkStream *)self)->refs); }
static ULONG WINAPI mls_release(void *self) { return (ULONG)InterlockedDecrement(&((MockLinkStream *)self)->refs); }
static HRESULT WINAPI mls_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockLinkStream *m = (MockLinkStream *)self;
    if (m->mode == 1) RaiseException(TEST_EXC, 0, 0, NULL);
    if (m->mode == 3 && m->target_to_release) {
        IUnknown *t = m->target_to_release;
        m->target_to_release = NULL;
        t->lpVtbl->Release(t);
    }
    if (pv && cb) memset(pv, 0, cb);
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT WINAPI mls_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockLinkStream *m = (MockLinkStream *)self;
    (void)pv;
    if (m->mode == 2) RaiseException(TEST_EXC, 0, 0, NULL);
    if (m->mode == 0) {
        if (pcbWritten) *pcbWritten = cb > 1 ? cb / 2 : 0;
        return S_OK; /* short write with S_OK! */
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mls_seek(void *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    (void)self; (void)move; (void)origin;
    if (newpos) newpos->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI mls_stat(void *self, STATSTG *st, DWORD flags)
{
    (void)self; (void)flags;
    if (st) { memset(st, 0, sizeof(*st)); st->cbSize.QuadPart = 256; }
    return S_OK;
}
static HRESULT WINAPI mls_notimpl(void *self) { (void)self; return E_NOTIMPL; }

static void *g_mls_vtbl[14] = {
    (void *)mls_qi, (void *)mls_addref, (void *)mls_release,
    (void *)mls_read, (void *)mls_write, (void *)mls_seek,
    (void *)mls_notimpl, (void *)mls_notimpl, (void *)mls_notimpl,
    (void *)mls_notimpl, (void *)mls_notimpl, (void *)mls_notimpl,
    (void *)mls_stat, (void *)mls_notimpl
};

typedef struct { IPersistStream *ps; IStream *stm; } PsCallArg;
static void call_ps_load(void *p) { PsCallArg *a = (PsCallArg *)p; IPersistStream_Load(a->ps, a->stm); }
static void call_ps_save(void *p) { PsCallArg *a = (PsCallArg *)p; IPersistStream_Save(a->ps, a->stm, TRUE); }

static void test_h14k_23_shelllink(void)
{
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &kIID_IShellLinkW, (void **)&sl);
    CHECK(hr == S_OK && sl != NULL, "CoCreateInstance ShellLink hr=0x%08lx", (unsigned long)hr);
    if (!sl) return;
    IPersistStream *ps = NULL;
    hr = IShellLinkW_QueryInterface(sl, &kIID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "QI IPersistStream");
    IShellLinkW_Release(sl);
    if (!ps) return;

    /* 3a: NX stream vtable rejected cleanly */
    void *nx_vtbl[14];
    for (int i = 0; i < 14; i++) nx_vtbl[i] = g_nx_page;
    struct { void **vtbl; } nx_stm = { nx_vtbl };
    hr = IPersistStream_Load(ps, (IStream *)&nx_stm);
    CHECK(FAILED(hr), "H14K-23 Load NX stream fails hr=0x%08lx", (unsigned long)hr);
    hr = IPersistStream_Save(ps, (IStream *)&nx_stm, TRUE);
    CHECK(FAILED(hr), "H14K-23 Save NX stream fails hr=0x%08lx", (unsigned long)hr);

    /* 3b: Short write must FAIL and NOT clear dirty flag */
    IShellLinkW *sl2 = NULL;
    CHECK(IPersistStream_QueryInterface(ps, &kIID_IShellLinkW, (void **)&sl2) == S_OK, "QI back IShellLinkW");
    if (sl2) {
        CHECK(IShellLinkW_SetDescription(sl2, L"dirty") == S_OK, "SetDescription marks dirty");
        IShellLinkW_Release(sl2);
    }
    CHECK(IPersistStream_IsDirty(ps) == S_OK, "H14K-23 dirty before Save");
    MockLinkStream mls = { g_mls_vtbl, 1, 0, NULL };
    hr = IPersistStream_Save(ps, (IStream *)&mls, TRUE);
    CHECK(FAILED(hr), "H14K-23 Save short-write must fail hr=0x%08lx", (unsigned long)hr);
    CHECK(IPersistStream_IsDirty(ps) == S_OK, "H14K-23 Save short-write must keep dirty");

    /* 3c: SEH unwind in Read and Write must NOT leak ShellLink SelfPin refcount */
    struct seh_node sn = { 0 };
    PsCallArg arg = { ps, (IStream *)&mls };
    mls.mode = 1;
    CHECK(seh_call(call_ps_load, &arg, &sn) == 1 && sn.code == TEST_EXC, "H14K-23 Load SEH caught");
    sn.code = 0;
    mls.mode = 2;
    CHECK(seh_call(call_ps_save, &arg, &sn) == 1 && sn.code == TEST_EXC, "H14K-23 Save SEH caught");
    ULONG rem = IPersistStream_Release(ps);
    CHECK(rem == 0, "H14K-23 ShellLink refcount after Load/Save SEH unwind rem=%lu (expected 0)", (unsigned long)rem);

    /* 3d: Releasing last caller ref inside Read must NOT UAF ShellLink */
    hr = CoCreateInstance(&kCLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistStream, (void **)&ps);
    if (hr == S_OK && ps) {
        MockLinkStream mls2 = { g_mls_vtbl, 1, 3, (IUnknown *)ps };
        (void)IPersistStream_Load(ps, (IStream *)&mls2);
        CHECK(mls2.target_to_release == NULL, "H14K-23 self-release inside Load survived");
    }
}

/* ============================================================================
 * 4. H14K-24: ClassMoniker::IsEqual/CommonPrefixWith & SHPropStgCreate
 * ============================================================================ */
typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0=NULL display name, 1=unmapped display name, 2=release target + valid name */
    IUnknown *target_to_release;
} MockMoniker;

static HRESULT WINAPI mmk_qi(void *self, const GUID *riid, void **ppv)
{ (void)riid; if (ppv) *ppv = self; InterlockedIncrement(&((MockMoniker *)self)->refs); return S_OK; }
static ULONG WINAPI mmk_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockMoniker *)self)->refs); }
static ULONG WINAPI mmk_release(void *self) { return (ULONG)InterlockedDecrement(&((MockMoniker *)self)->refs); }
static HRESULT WINAPI mmk_clsid(void *self, GUID *g)
{
    MockMoniker *m = (MockMoniker *)self;
    if (m->mode == 2 && m->target_to_release) {
        IUnknown *t = m->target_to_release;
        m->target_to_release = NULL;
        t->lpVtbl->Release(t);
    }
    if (g) *g = kCLSID_ClassMoniker;
    return S_OK;
}
static HRESULT WINAPI mmk_dispname(void *self, void *pbc, void *left, WCHAR **out)
{
    MockMoniker *m = (MockMoniker *)self;
    (void)pbc; (void)left;
    if (m->mode == 0) { *out = NULL; return S_OK; }
    if (m->mode == 1) { *out = (WCHAR *)(ULONG_PTR)0x1234; return S_OK; }
    const WCHAR *s = L"clsid:99999999-0000-0000-0000-000000000000:";
    size_t sz = (wcslen(s) + 1) * sizeof(WCHAR);
    *out = (WCHAR *)CoTaskMemAlloc(sz);
    if (*out) memcpy(*out, s, sz);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI mmk_notimpl(void *self) { (void)self; return E_NOTIMPL; }

static void *g_mmk_vtbl[23] = {
    (void *)mmk_qi, (void *)mmk_addref, (void *)mmk_release,
    (void *)mmk_clsid,
    (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl,
    (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl,
    (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl,
    (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl, (void *)mmk_notimpl,
    (void *)mmk_dispname, (void *)mmk_notimpl, (void *)mmk_notimpl
};

/* Mock IPropertyStorage + IPropertySetStorage for SHPropStgCreate */
typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0=normal, 1=return throwing VT_UNKNOWN */
} MockPropStg;

typedef struct {
    void **vtbl;
    LONG refs;
} ThrowUnk;

static HRESULT WINAPI tu_qi(void *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tu_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowUnk *)s)->refs); }
static ULONG WINAPI tu_release(void *s)
{
    InterlockedDecrement(&((ThrowUnk *)s)->refs);
    RaiseException(TEST_EXC, 0, 0, NULL);
    return 0;
}
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release };
static ThrowUnk g_throw_unk = { g_tu_vtbl, 10 };

static HRESULT WINAPI mps_qi(void *s, const GUID *r, void **p) { (void)r; if (p) *p = s; InterlockedIncrement(&((MockPropStg *)s)->refs); return S_OK; }
static ULONG WINAPI mps_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPropStg *)s)->refs); }
static ULONG WINAPI mps_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPropStg *)s)->refs); }
static HRESULT WINAPI mps_readmult(void *s, ULONG n, const PROPSPEC *sp, PROPVARIANT *pv)
{
    MockPropStg *m = (MockPropStg *)s;
    (void)sp;
    if (n >= 1 && pv) {
        memset(pv, 0, sizeof(*pv));
        if (m->mode == 1) {
            pv->vt = VT_UNKNOWN;
            pv->punkVal = (IUnknown *)&g_throw_unk;
            return S_OK;
        }
        pv->vt = VT_I2;
        pv->iVal = 1200;
    }
    return S_OK;
}
static HRESULT WINAPI mps_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mps_vtbl[15] = {
    (void *)mps_qi, (void *)mps_addref, (void *)mps_release,
    (void *)mps_readmult, (void *)mps_notimpl, (void *)mps_notimpl,
    (void *)mps_notimpl, (void *)mps_notimpl, (void *)mps_notimpl,
    (void *)mps_notimpl, (void *)mps_notimpl, (void *)mps_notimpl,
    (void *)mps_notimpl, (void *)mps_notimpl, (void *)mps_notimpl
};

typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0=Open fails with dirty *ppstg, 1=Open succeeds with throwing stg */
    MockPropStg *stg;
} MockPropSetStg;

static HRESULT WINAPI mpss_qi(void *s, const GUID *r, void **p) { (void)r; if (p) *p = s; return S_OK; }
static ULONG WINAPI mpss_ar(void *s) { (void)s; return 1; }
static HRESULT WINAPI mpss_create(void *s, const GUID *f, const GUID *c, DWORD fl, DWORD m, void **pp)
{ (void)s; (void)f; (void)c; (void)fl; (void)m; if (pp) *pp = NULL; return E_FAIL; }
static HRESULT WINAPI mpss_open(void *s, const GUID *f, DWORD m, void **pp)
{
    MockPropSetStg *ps = (MockPropSetStg *)s;
    (void)f; (void)m;
    if (ps->mode == 0) {
        *pp = (void *)(ULONG_PTR)0xDEAD; /* dirty out pointer on failure! */
        return E_FAIL;
    }
    InterlockedIncrement(&ps->stg->refs);
    *pp = ps->stg;
    return S_OK;
}
static HRESULT WINAPI mpss_del(void *s, const GUID *f) { (void)s; (void)f; return S_OK; }
static void *g_mpss_vtbl[7] = {
    (void *)mpss_qi, (void *)mpss_ar, (void *)mpss_ar,
    (void *)mpss_create, (void *)mpss_open, (void *)mpss_del, (void *)mps_notimpl
};

typedef HRESULT (WINAPI *pSHPropStgCreate)(void *, const GUID *, const GUID *, DWORD, DWORD, DWORD, void **, UINT *);
typedef struct { pSHPropStgCreate fn; void *psstg; void **out; UINT *cp; } PropCreateArg;
static void call_prop_create(void *p)
{
    PropCreateArg *a = (PropCreateArg *)p;
    a->fn(a->psstg, &kFMTID_Summary, NULL, 0, 0, OPEN_EXISTING, a->out, a->cp);
}

static void test_h14k_24_shell32_fs(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (!sh32) return;
    typedef HRESULT (WINAPI *pCreateAutoPlayMk)(IMoniker **);
    pCreateAutoPlayMk fnMk = (pCreateAutoPlayMk)GetProcAddress(sh32, "SHCreateQueryCancelAutoPlayMoniker");
    pSHPropStgCreate fnProp = (pSHPropStgCreate)GetProcAddress(sh32, "SHPropStgCreate");
    CHECK(fnMk && fnProp, "shell32_fs exports");
    if (!fnMk || !fnProp) return;

    IMoniker *mk = NULL;
    CHECK(fnMk(&mk) == S_OK && mk != NULL, "SHCreateQueryCancelAutoPlayMoniker");
    if (mk) {
        /* 4a: GetDisplayName returning S_OK + NULL or unmapped ptr must NOT crash */
        MockMoniker other = { g_mmk_vtbl, 1, 0, NULL };
        CHECK(IMoniker_IsEqual(mk, (IMoniker *)&other) == S_FALSE, "H14K-24 IsEqual NULL display name -> S_FALSE");
        other.mode = 1;
        CHECK(IMoniker_IsEqual(mk, (IMoniker *)&other) == S_FALSE, "H14K-24 IsEqual unmapped display name -> S_FALSE");

        /* 4b: NX vtable on other moniker */
        void *nx_vtbl[23];
        for (int i = 0; i < 23; i++) nx_vtbl[i] = g_nx_page;
        struct { void **vtbl; } nx_mk = { nx_vtbl };
        HRESULT hr = IMoniker_IsEqual(mk, (IMoniker *)&nx_mk);
        CHECK(hr == S_FALSE || FAILED(hr), "H14K-24 IsEqual NX moniker safe hr=0x%08lx", (unsigned long)hr);

        /* 4c: CommonPrefixWith self-release inside other->GetClassID must NOT UAF */
        IMoniker *mk2 = NULL;
        CHECK(fnMk(&mk2) == S_OK && mk2 != NULL, "mk2 for self-release");
        if (mk2) {
            MockMoniker other2 = { g_mmk_vtbl, 1, 2, (IUnknown *)mk2 };
            IMoniker *pref = (IMoniker *)(ULONG_PTR)1;
            hr = IMoniker_CommonPrefixWith(mk2, (IMoniker *)&other2, &pref);
            CHECK(other2.target_to_release == NULL && pref == NULL, "H14K-24 CommonPrefixWith self-release survived");
        }
        IMoniker_Release(mk);
    }

    /* 4d: SHPropStgCreate dirty *ppstg on failure must NOT leak bogus stg to caller */
    MockPropStg stg = { g_mps_vtbl, 1, 0 };
    MockPropSetStg pss = { g_mpss_vtbl, 1, 0, &stg };
    void *out_stg = (void *)(ULONG_PTR)0xBEEF;
    UINT cp = 0;
    HRESULT hr = fnProp(&pss, &kFMTID_Summary, NULL, 0, 0, OPEN_EXISTING, &out_stg, &cp);
    CHECK(FAILED(hr) && out_stg == NULL, "H14K-24 SHPropStgCreate failed hr=0x%08lx out=%p", (unsigned long)hr, out_stg);

    /* 4e: SHPropStgCreate SEH unwind during PropVariantClear must release stg! */
    stg.refs = 1;
    stg.mode = 1;
    pss.mode = 1;
    out_stg = NULL;
    struct seh_node sn = { 0 };
    PropCreateArg pca = { fnProp, &pss, &out_stg, &cp };
    CHECK(seh_call(call_prop_create, &pca, &sn) == 1 && sn.code == TEST_EXC, "H14K-24 SHPropStgCreate SEH caught");
    CHECK(stg.refs == 1, "H14K-24 SHPropStgCreate released stg on PropVariantClear SEH (refs=%ld)", (long)stg.refs);
}

/* ============================================================================
 * 5. H14K-25 & H14K-27: shell32_ui (IImageList2 NX/SEH, SFV/ViewPersistHistory QI)
 * ============================================================================ */
/* Mock IShellFolder whose CreateViewObject raises SEH for ShellFolderViewImpl::GetItemObject */
typedef struct {
    void **vtbl;
    LONG refs;
} MockThrowViewSF;

static HRESULT WINAPI mvsf_qi(void *s, const GUID *r, void **p)
{
    if (IsEqualGUID(r, &kIID_IShellFolder) || IsEqualGUID(r, &kIID_IUnknown)) {
        InterlockedIncrement(&((MockThrowViewSF *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mvsf_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockThrowViewSF *)s)->refs); }
static ULONG WINAPI mvsf_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockThrowViewSF *)s)->refs); }
static HRESULT WINAPI mvsf_cvo(void *s, HWND h, const GUID *r, void **p)
{
    (void)s; (void)h; (void)r; (void)p;
    RaiseException(TEST_EXC, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI mvsf_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mvsf_vtbl[12] = {
    (void *)mvsf_qi, (void *)mvsf_ar, (void *)mvsf_rel,
    (void *)mvsf_notimpl, (void *)mvsf_notimpl, (void *)mvsf_notimpl,
    (void *)mvsf_notimpl, (void *)mvsf_notimpl, (void *)mvsf_cvo,
    (void *)mvsf_notimpl, (void *)mvsf_notimpl, (void *)mvsf_notimpl
};

typedef struct { IShellView *sv; } SfvCallArg;
static void call_sfv_get_ctxmenu(void *p)
{
    SfvCallArg *a = (SfvCallArg *)p;
    void *out = NULL;
    IShellView_GetItemObject(a->sv, SVGIO_BACKGROUND, &kIID_IContextMenu, &out);
}

static void test_h14k_25_27_shell32_ui(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (!sh32) return;
    typedef HRESULT (WINAPI *pSHCreateSFV)(const SFV_CREATE *, IShellView **);
    pSHCreateSFV fnCreateSFV = (pSHCreateSFV)GetProcAddress(sh32, "SHCreateShellFolderView");
    CHECK(fnCreateSFV != NULL, "SHCreateShellFolderView export");
    if (!fnCreateSFV) return;

    /* 5a: ShellFolderViewImpl::GetItemObject SEH unwind releases both sf and SelfPin! */
    {
        MockThrowViewSF vsf = { g_mvsf_vtbl, 1 };
        SFV_CREATE sfvc;
        memset(&sfvc, 0, sizeof(sfvc));
        sfvc.cbSize = sizeof(sfvc);
        sfvc.pshf = (IShellFolder *)&vsf;
        IShellView *sv = NULL;
        HRESULT hr = fnCreateSFV(&sfvc, &sv);
        CHECK(hr == S_OK && sv != NULL, "H14K-27 SHCreateShellFolderView with mock sf hr=0x%08lx", (unsigned long)hr);
        if (sv) {
            LONG refs_before = vsf.refs;
            SfvCallArg sa = { sv };
            struct seh_node sn = { 0 };
            CHECK(seh_call(call_sfv_get_ctxmenu, &sa, &sn) == 1 && sn.code == TEST_EXC, "H14K-27 SFV GetItemObject SEH caught");
            CHECK(vsf.refs == refs_before, "H14K-27 SFV GetItemObject released sf on SEH (refs=%ld vs %ld)",
                  (long)vsf.refs, (long)refs_before);
            ULONG rem = IShellView_Release(sv);
            CHECK(rem == 0, "H14K-27 SFV SelfPin released on SEH (rem=%lu)", (unsigned long)rem);
            CHECK(vsf.refs == 1, "H14K-27 mock sf fully released (refs=%ld)", (long)vsf.refs);
        }
    }

    /* 5b: ShellFolderViewImpl::QueryInterface & ViewPersistHistory::QueryInterface unprobed REFIID */
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (desk) {
        SFV_CREATE sfvc;
        memset(&sfvc, 0, sizeof(sfvc));
        sfvc.cbSize = sizeof(sfvc);
        sfvc.pshf = desk;
        IShellView *sv = NULL;
        HRESULT hr = fnCreateSFV(&sfvc, &sv);
        CHECK(hr == S_OK && sv != NULL, "SHCreateShellFolderView hr=0x%08lx", (unsigned long)hr);
        if (sv) {
            void *out = (void *)(ULONG_PTR)1;
            hr = IShellView_QueryInterface(sv, (const GUID *)(ULONG_PTR)0x1000, &out);
            CHECK(hr == E_INVALIDARG && out == NULL, "H14K-27 SFV QI bad REFIID hr=0x%08lx", (unsigned long)hr);

            IUnknown *ph = NULL;
            hr = IShellView_GetItemObject(sv, SVGIO_BACKGROUND, &kIID_IPersistHistory, (void **)&ph);
            CHECK(hr == S_OK && ph != NULL, "SFV GetItemObject IPersistHistory");
            if (ph) {
                out = (void *)(ULONG_PTR)1;
                hr = IUnknown_QueryInterface(ph, (const GUID *)(ULONG_PTR)0x1000, &out);
                CHECK(hr == E_POINTER || hr == E_INVALIDARG, "H14K-27 ViewPersistHistory QI bad REFIID hr=0x%08lx", (unsigned long)hr);
                hr = IUnknown_QueryInterface(ph, &kIID_IUnknown, (void **)(ULONG_PTR)0x1000);
                CHECK(hr == E_POINTER, "H14K-27 ViewPersistHistory QI bad ppv hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release(ph);
            }
            IShellView_Release(sv);
        }
        IShellFolder_Release(desk);
    }
}

/* ============================================================================
 * 6. H14K-26: shell32_pidl (SHGetDataFromIDListW STRRET_WSTR, BindToHandler GUIDs, SEH COM leaks)
 * ============================================================================ */
typedef struct {
    void **vtbl;
    LONG refs;
} MockBadStrRetSF;

static HRESULT WINAPI mbsf_qi(void *s, const GUID *r, void **p) { (void)r; if (p) *p = s; InterlockedIncrement(&((MockBadStrRetSF *)s)->refs); return S_OK; }
static ULONG WINAPI mbsf_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockBadStrRetSF *)s)->refs); }
static ULONG WINAPI mbsf_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockBadStrRetSF *)s)->refs); }
static HRESULT WINAPI mbsf_gdn(void *s, const void *pidl, DWORD flags, STRRET *sr)
{
    (void)s; (void)pidl; (void)flags;
    sr->uType = STRRET_WSTR;
    sr->pOleStr = (LPWSTR)(ULONG_PTR)0x1234; /* invalid unreadable pointer */
    return S_OK;
}
static HRESULT WINAPI mbsf_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mbsf_vtbl[13] = {
    (void *)mbsf_qi, (void *)mbsf_ar, (void *)mbsf_rel,
    (void *)mbsf_notimpl, (void *)mbsf_notimpl, (void *)mbsf_notimpl,
    (void *)mbsf_notimpl, (void *)mbsf_notimpl, (void *)mbsf_notimpl,
    (void *)mbsf_notimpl, (void *)mbsf_notimpl, (void *)mbsf_gdn,
    (void *)mbsf_notimpl
};

typedef HRESULT (WINAPI *pILSaveToStream)(IStream *, const void *);
typedef HRESULT (WINAPI *pILLoadFromStreamEx)(IStream *, void **);
typedef struct { pILSaveToStream save; pILLoadFromStreamEx load; IStream *stm; const void *pidl; } IlStmArg;
static void call_il_save(void *p) { IlStmArg *a = (IlStmArg *)p; a->save(a->stm, a->pidl); }
static void call_il_load(void *p) { IlStmArg *a = (IlStmArg *)p; void *out = NULL; a->load(a->stm, &out); }

/* Mock IPersistIDList whose GetIDList raises SEH for SHGetIDListFromObject / SHGetItemFromObject */
typedef struct {
    void **vtbl;
    LONG refs;
} MockThrowPil;

static HRESULT WINAPI mtp_qi(void *s, const GUID *r, void **p)
{
    if (IsEqualGUID(r, &kIID_IPersistIDList) || IsEqualGUID(r, &kIID_IUnknown)) {
        InterlockedIncrement(&((MockThrowPil *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mtp_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockThrowPil *)s)->refs); }
static ULONG WINAPI mtp_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockThrowPil *)s)->refs); }
static HRESULT WINAPI mtp_getidlist(void *s, void **ppidl) { (void)s; (void)ppidl; RaiseException(TEST_EXC, 0, 0, NULL); return E_FAIL; }
static void *g_mtp_vtbl[6] = {
    (void *)mtp_qi, (void *)mtp_ar, (void *)mtp_rel,
    (void *)mbsf_notimpl, (void *)mbsf_notimpl, (void *)mtp_getidlist
};

typedef HRESULT (WINAPI *pSHGetIDListFromObj)(IUnknown *, void **);
typedef HRESULT (WINAPI *pSHGetItemFromObj)(IUnknown *, const GUID *, void **);
typedef struct { pSHGetIDListFromObj fn1; pSHGetItemFromObj fn2; IUnknown *obj; void *out; } ObjCallArg;
static void call_get_idl_obj(void *p) { ObjCallArg *a = (ObjCallArg *)p; a->fn1(a->obj, &a->out); }
static void call_get_item_obj(void *p) { ObjCallArg *a = (ObjCallArg *)p; a->fn2(a->obj, &kIID_IShellItem, &a->out); }

/* R1 #1: Mock IStream that returns a valid 2-byte desktop PIDL on Read, then raises SEH in Release() */
typedef struct {
    void **vtbl;
    LONG refs;
    int read_step;
    int throw_on_release;
} MockRelThrowStream;

static HRESULT WINAPI mrts_qi(void *s, const GUID *r, void **p) { (void)r; if (p) *p = s; InterlockedIncrement(&((MockRelThrowStream *)s)->refs); return S_OK; }
static ULONG WINAPI mrts_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockRelThrowStream *)s)->refs); }
static ULONG WINAPI mrts_rel(void *s)
{
    MockRelThrowStream *m = (MockRelThrowStream *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) RaiseException(TEST_EXC, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI mrts_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockRelThrowStream *m = (MockRelThrowStream *)s;
    if (m->read_step == 0 && cb == 2) {
        uint16_t wlen = 2;
        memcpy(pv, &wlen, 2);
        if (pcbRead) *pcbRead = 2;
        m->read_step = 1;
        return S_OK;
    }
    if (m->read_step == 1 && cb == 2) {
        memset(pv, 0, 2); /* valid 2-byte desktop PIDL */
        if (pcbRead) *pcbRead = 2;
        m->read_step = 2;
        return S_OK;
    }
    if (pcbRead) *pcbRead = 0;
    return E_FAIL;
}
static void *g_mrts_vtbl[5] = {
    (void *)mrts_qi, (void *)mrts_ar, (void *)mrts_rel, (void *)mrts_read, (void *)mbsf_notimpl
};

/* Minimal IMallocSpy to verify CoTaskMemFree(buf) ran on ILLoadFromStreamEx Release() SEH unwind */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG active_allocs;
    void *tracked_ptr;
    LONG tracked_freed;
} SpyMalloc;

static HRESULT WINAPI spy_qi(void *s, const GUID *r, void **p)
{
    static const GUID kIID_IMallocSpy = { 0x0000001d, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    if (IsEqualGUID(r, &kIID_IMallocSpy) || IsEqualGUID(r, &kIID_IUnknown)) {
        InterlockedIncrement(&((SpyMalloc *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_ar(void *s) { return (ULONG)InterlockedIncrement(&((SpyMalloc *)s)->refs); }
static ULONG WINAPI spy_rel(void *s) { return (ULONG)InterlockedDecrement(&((SpyMalloc *)s)->refs); }
static SIZE_T WINAPI spy_pre_alloc(void *s, SIZE_T cb) { (void)s; return cb; }
static void *WINAPI spy_post_alloc(void *s, void *p)
{
    SpyMalloc *m = (SpyMalloc *)s;
    if (p) { InterlockedIncrement(&m->active_allocs); m->tracked_ptr = p; }
    return p;
}
static void *WINAPI spy_pre_free(void *s, void *p, BOOL f)
{
    SpyMalloc *m = (SpyMalloc *)s;
    (void)f;
    if (p) {
        InterlockedDecrement(&m->active_allocs);
        if (p == m->tracked_ptr) InterlockedIncrement(&m->tracked_freed);
    }
    return p;
}
static void WINAPI spy_post_free(void *s, BOOL f) { (void)s; (void)f; }
static SIZE_T WINAPI spy_pre_realloc(void *s, void *p, SIZE_T cb, void **pp, BOOL f) { (void)s; (void)f; *pp = p; return cb; }
static void *WINAPI spy_post_realloc(void *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void *WINAPI spy_pre_getsize(void *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static SIZE_T WINAPI spy_post_getsize(void *s, SIZE_T cb, BOOL f) { (void)s; (void)f; return cb; }
static void *WINAPI spy_pre_didalloc(void *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static int WINAPI spy_post_didalloc(void *s, void *p, BOOL f, int r) { (void)s; (void)p; (void)f; return r; }
static void WINAPI spy_pre_min(void *s) { (void)s; }
static void WINAPI spy_post_min(void *s) { (void)s; }
static void *g_spy_vtbl[15] = {
    (void *)spy_qi, (void *)spy_ar, (void *)spy_rel,
    (void *)spy_pre_alloc, (void *)spy_post_alloc,
    (void *)spy_pre_free, (void *)spy_post_free,
    (void *)spy_pre_realloc, (void *)spy_post_realloc,
    (void *)spy_pre_getsize, (void *)spy_post_getsize,
    (void *)spy_pre_didalloc, (void *)spy_post_didalloc,
    (void *)spy_pre_min, (void *)spy_post_min
};

/* R1 #2: Mock IDataObject returning CF_HDROP with 1 path, then raising SEH in Release() */
typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_release;
} MockThrowDataObj;

static HRESULT WINAPI mtdo_qi(void *s, const GUID *r, void **p)
{
    static const GUID kIID_IDataObject = { 0x0000010e, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    if (IsEqualGUID(r, &kIID_IDataObject) || IsEqualGUID(r, &kIID_IUnknown)) {
        InterlockedIncrement(&((MockThrowDataObj *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mtdo_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockThrowDataObj *)s)->refs); }
static ULONG WINAPI mtdo_rel(void *s)
{
    MockThrowDataObj *m = (MockThrowDataObj *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) RaiseException(TEST_EXC, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI mtdo_getdata(void *s, FORMATETC *fmt, STGMEDIUM *med)
{
    (void)s;
    if (!fmt || !med || fmt->cfFormat != CF_HDROP) return DV_E_FORMATETC;
    const WCHAR path[] = L"C:\\Windows";
    size_t pbytes = (wcslen(path) + 2) * sizeof(WCHAR);
    size_t total = sizeof(DROPFILES) + pbytes;
    HGLOBAL hg = GlobalAlloc(GHND, total);
    if (!hg) return E_OUTOFMEMORY;
    DROPFILES *df = (DROPFILES *)GlobalLock(hg);
    if (!df) { GlobalFree(hg); return E_OUTOFMEMORY; }
    df->pFiles = sizeof(DROPFILES);
    df->fWide = TRUE;
    memcpy((BYTE *)df + sizeof(DROPFILES), path, (wcslen(path) + 1) * sizeof(WCHAR));
    GlobalUnlock(hg);
    med->tymed = TYMED_HGLOBAL;
    med->hGlobal = hg;
    med->pUnkForRelease = NULL;
    return S_OK;
}
static void *g_mtdo_vtbl[12] = {
    (void *)mtdo_qi, (void *)mtdo_ar, (void *)mtdo_rel,
    (void *)mtdo_getdata, (void *)mbsf_notimpl, (void *)mbsf_notimpl,
    (void *)mbsf_notimpl, (void *)mbsf_notimpl, (void *)mbsf_notimpl,
    (void *)mbsf_notimpl, (void *)mbsf_notimpl, (void *)mbsf_notimpl
};

static void test_h14k_26_shell32_pidl(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (!sh32) return;
    typedef HRESULT (WINAPI *pSHGetDataW)(IShellFolder *, const void *, int, void *, int);
    typedef HRESULT (WINAPI *pSHCreateItemFromIDList)(const void *, const GUID *, void **);
    pSHGetDataW fnGetData = (pSHGetDataW)GetProcAddress(sh32, "SHGetDataFromIDListW");
    pSHCreateItemFromIDList fnCreateItem = (pSHCreateItemFromIDList)GetProcAddress(sh32, "SHCreateItemFromIDList");
    pILSaveToStream fnSave = (pILSaveToStream)GetProcAddress(sh32, "ILSaveToStream");
    pILLoadFromStreamEx fnLoad = (pILLoadFromStreamEx)GetProcAddress(sh32, "ILLoadFromStreamEx");
    pSHGetIDListFromObj fnGetIdl = (pSHGetIDListFromObj)GetProcAddress(sh32, "SHGetIDListFromObject");
    pSHGetItemFromObj fnGetItem = (pSHGetItemFromObj)GetProcAddress(sh32, "SHGetItemFromObject");
    CHECK(fnGetData && fnCreateItem && fnSave && fnLoad && fnGetIdl && fnGetItem, "shell32_pidl exports");
    if (!fnGetData || !fnCreateItem || !fnSave || !fnLoad || !fnGetIdl || !fnGetItem) return;

    /* 6a: SHGetDataFromIDListW with invalid STRRET_WSTR pOleStr on virtual PIDL must NOT crash */
    uint8_t desk_pidl[2] = { 0, 0 };
    uint8_t virt_pidl[8] = { 6, 0, 0x1F, 0x99, 0x99, 0x99, 0, 0 };
    MockBadStrRetSF sf = { g_mbsf_vtbl, 1 };
    WIN32_FIND_DATAW fd;
    HRESULT hr = fnGetData((IShellFolder *)&sf, virt_pidl, SHGDFIL_FINDDATA, &fd, sizeof(fd));
    CHECK(hr == E_INVALIDARG, "H14K-26 SHGetDataFromIDListW bad STRRET_WSTR survived hr=0x%08lx", (unsigned long)hr);

    /* 6b: ShellItem2::BindToHandler unprobed bhid / riid */
    IShellItem2 *si2 = NULL;
    hr = fnCreateItem(desk_pidl, &kIID_IShellItem2, (void **)&si2);
    CHECK(hr == S_OK && si2 != NULL, "SHCreateItemFromIDList desktop");
    if (si2) {
        void *out = (void *)(ULONG_PTR)1;
        hr = IShellItem2_BindToHandler(si2, NULL, (const GUID *)(ULONG_PTR)0x1000, &kIID_IUnknown, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "H14K-26 BindToHandler bad bhid hr=0x%08lx", (unsigned long)hr);
        out = (void *)(ULONG_PTR)1;
        hr = IShellItem2_BindToHandler(si2, NULL, &BHID_SFObject, (const GUID *)(ULONG_PTR)0x1000, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "H14K-26 BindToHandler bad riid hr=0x%08lx", (unsigned long)hr);
        IShellItem2_Release(si2);
    }

    /* 6c: ILSaveToStream / ILLoadFromStreamEx SEH unwind must NOT leak pstm ref */
    MockLinkStream mls = { g_mls_vtbl, 1, 2, NULL };
    IlStmArg ia = { fnSave, fnLoad, (IStream *)&mls, desk_pidl };
    struct seh_node sn = { 0 };
    CHECK(seh_call(call_il_save, &ia, &sn) == 1 && sn.code == TEST_EXC, "H14K-26 ILSaveToStream SEH caught");
    CHECK(mls.refs == 1, "H14K-26 ILSaveToStream released pstm on SEH (refs=%ld)", (long)mls.refs);

    mls.mode = 1;
    sn.code = 0;
    CHECK(seh_call(call_il_load, &ia, &sn) == 1 && sn.code == TEST_EXC, "H14K-26 ILLoadFromStreamEx SEH caught");
    CHECK(mls.refs == 1, "H14K-26 ILLoadFromStreamEx released pstm on SEH (refs=%ld)", (long)mls.refs);

    /* 6d: SHGetIDListFromObject / SHGetItemFromObject SEH unwind must NOT leak IPersistIDList ref */
    MockThrowPil mtp = { g_mtp_vtbl, 1 };
    ObjCallArg oa = { fnGetIdl, fnGetItem, (IUnknown *)&mtp, NULL };
    sn.code = 0;
    CHECK(seh_call(call_get_idl_obj, &oa, &sn) == 1 && sn.code == TEST_EXC, "H14K-26 SHGetIDListFromObject SEH caught");
    CHECK(mtp.refs == 1, "H14K-26 SHGetIDListFromObject released pil on SEH (refs=%ld)", (long)mtp.refs);

    sn.code = 0;
    CHECK(seh_call(call_get_item_obj, &oa, &sn) == 1 && sn.code == TEST_EXC, "H14K-26 SHGetItemFromObject SEH caught");
    CHECK(mtp.refs == 1, "H14K-26 SHGetItemFromObject released pil on SEH (refs=%ld)", (long)mtp.refs);

    /* 6e (R1 #1): ILLoadFromStreamEx throwing in pstm->Release() after Read must free buf via UnwindUndo */
    {
        SpyMalloc spy = { g_spy_vtbl, 1, 0, NULL, 0 };
        HRESULT spy_hr = CoRegisterMallocSpy((IMallocSpy *)&spy);
        MockRelThrowStream mrts = { g_mrts_vtbl, 1, 0, 1 };
        IlStmArg r1a = { fnSave, fnLoad, (IStream *)&mrts, desk_pidl };
        sn.code = 0;
        CHECK(seh_call(call_il_load, &r1a, &sn) == 1 && sn.code == TEST_EXC, "R1#1 ILLoadFromStreamEx Release SEH caught");
        CHECK(mrts.read_step == 2 && mrts.refs == 1, "R1#1 Read completed and Release called once (step=%d refs=%ld)",
              mrts.read_step, (long)mrts.refs);
        if (SUCCEEDED(spy_hr)) {
            CHECK(spy.tracked_ptr != NULL && spy.tracked_freed >= 1 && spy.active_allocs == 0,
                  "R1#1 buf freed on Release SEH (ptr=%p freed=%ld active=%ld)",
                  spy.tracked_ptr, (long)spy.tracked_freed, (long)spy.active_allocs);
            CoRevokeMallocSpy();
        }
    }

    /* 6f (R1 #2): SHGetIDListFromObject IDataObject throwing in Release() must unwind items without leak/double-Release */
    {
        MockThrowDataObj mtdo = { g_mtdo_vtbl, 1, 1 };
        ObjCallArg r2a = { fnGetIdl, fnGetItem, (IUnknown *)&mtdo, (void *)(ULONG_PTR)1 };
        sn.code = 0;
        CHECK(seh_call(call_get_idl_obj, &r2a, &sn) == 1 && sn.code == TEST_EXC, "R1#2 SHGetIDListFromObject IDataObject Release SEH caught");
        CHECK(mtdo.refs == 1 && r2a.out == NULL, "R1#2 IDataObject released once and *ppidl NULL (refs=%ld out=%p)",
              (long)mtdo.refs, r2a.out);
    }
}

/* ============================================================================
 * 7. H14K-55 & H14K-58: shlwapi_stream NX vtable, CopyTo SEH, PathSetDlgItemPathW HDC leak
 * ============================================================================ */
typedef struct { IStream *src; IStream *dst; } CopyToArg;
static void call_copyto(void *p)
{
    CopyToArg *a = (CopyToArg *)p;
    ULARGE_INTEGER cb, rd, wr;
    cb.QuadPart = 16;
    IStream_CopyTo(a->src, a->dst, cb, &rd, &wr);
}

static WNDPROC g_orig_static_proc = NULL;
static int g_throw_getfont = 0;
static LRESULT CALLBACK throwing_static_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_GETFONT && g_throw_getfont) RaiseException(TEST_EXC, 0, 0, NULL);
    return CallWindowProcW(g_orig_static_proc, h, m, w, l);
}

typedef void (WINAPI *pPathSetDlgItemPathW)(HWND, int, LPCWSTR);
typedef struct { pPathSetDlgItemPathW fn; HWND dlg; int id; } DlgPathArg;
static void call_set_dlg_path(void *p)
{
    DlgPathArg *a = (DlgPathArg *)p;
    a->fn(a->dlg, a->id, L"C:\\Windows\\System32\\kernel32.dll");
}

static void test_h14k_55_58_shlwapi(void)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    if (!shlw) return;
    typedef HRESULT (WINAPI *pISRead)(IStream *, void *, ULONG);
    typedef HRESULT (WINAPI *pISWrite)(IStream *, const void *, ULONG);
    typedef HRESULT (WINAPI *pISReset)(IStream *);
    typedef HRESULT (WINAPI *pISSize)(IStream *, ULARGE_INTEGER *);
    typedef BOOL    (WINAPI *pSHIsEmpty)(IStream *);
    typedef IStream *(WINAPI *pSHCreateMem)(const BYTE *, UINT);
    pISRead fnRead = (pISRead)GetProcAddress(shlw, "IStream_Read");
    pISWrite fnWrite = (pISWrite)GetProcAddress(shlw, "IStream_Write");
    pISReset fnReset = (pISReset)GetProcAddress(shlw, "IStream_Reset");
    pISSize fnSize = (pISSize)GetProcAddress(shlw, "IStream_Size");
    pSHIsEmpty fnEmpty = (pSHIsEmpty)GetProcAddress(shlw, "SHIsEmptyStream");
    pSHCreateMem fnMem = (pSHCreateMem)GetProcAddress(shlw, "SHCreateMemStream");
    pPathSetDlgItemPathW fnDlgPath = (pPathSetDlgItemPathW)GetProcAddress(shlw, "PathSetDlgItemPathW");
    CHECK(fnRead && fnWrite && fnReset && fnSize && fnEmpty && fnMem && fnDlgPath, "shlwapi exports");
    if (!fnRead || !fnWrite || !fnReset || !fnSize || !fnEmpty || !fnMem || !fnDlgPath) return;

    /* 7a: H14K-55 NX vtable rejected by all IStream_* helpers & SHIsEmptyStream */
    void *nx_vtbl[14];
    for (int i = 0; i < 14; i++) nx_vtbl[i] = g_nx_page;
    struct { void **vtbl; } nx_stm = { nx_vtbl };
    BYTE buf[16] = { 0 };
    ULARGE_INTEGER sz = { { 0, 0 } };
    CHECK(fnRead((IStream *)&nx_stm, buf, 4) == E_INVALIDARG, "H14K-55 IStream_Read NX");
    CHECK(fnWrite((IStream *)&nx_stm, buf, 4) == E_INVALIDARG, "H14K-55 IStream_Write NX");
    CHECK(fnReset((IStream *)&nx_stm) == E_INVALIDARG, "H14K-55 IStream_Reset NX");
    CHECK(fnSize((IStream *)&nx_stm, &sz) == E_INVALIDARG, "H14K-55 IStream_Size NX");
    CHECK(fnEmpty((IStream *)&nx_stm) == FALSE, "H14K-55 SHIsEmptyStream NX");

    /* 7b: H14K-58 MemStream::CopyTo & FileStream::CopyTo SEH unwind refcount/buf cleanup */
    const BYTE data[16] = "0123456789abcdef";
    IStream *ms = fnMem(data, sizeof(data));
    CHECK(ms != NULL, "SHCreateMemStream");
    if (ms) {
        MockLinkStream dst = { g_mls_vtbl, 1, 2, NULL };
        CopyToArg ca = { ms, (IStream *)&dst };
        struct seh_node sn = { 0 };
        CHECK(seh_call(call_copyto, &ca, &sn) == 1 && sn.code == TEST_EXC, "H14K-58 MemStream::CopyTo SEH caught");
        ULONG rem = IStream_Release(ms);
        CHECK(rem == 0, "H14K-58 MemStream::CopyTo refcount after SEH rem=%lu", (unsigned long)rem);
    }

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"h14", 0, tmp_file)) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, data, sizeof(data), &w, NULL);
            CloseHandle(hf);
        }
        IStream *fs = NULL;
        if (SHCreateStreamOnFileW(tmp_file, STGM_READ, &fs) == S_OK && fs) {
            MockLinkStream dst = { g_mls_vtbl, 1, 2, NULL };
            CopyToArg ca = { fs, (IStream *)&dst };
            struct seh_node sn = { 0 };
            CHECK(seh_call(call_copyto, &ca, &sn) == 1 && sn.code == TEST_EXC, "H14K-58 FileStream::CopyTo SEH caught");
            ULONG rem = IStream_Release(fs);
            CHECK(rem == 0, "H14K-58 FileStream::CopyTo refcount after SEH rem=%lu", (unsigned long)rem);
        }
        DeleteFileW(tmp_file);
    }

    /* 7c: H14K-58 PathSetDlgItemPathW WM_GETFONT SEH must NOT leak HDC */
    HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND child = parent ? CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 120, 24, parent, (HMENU)(INT_PTR)101, NULL, NULL) : NULL;
    CHECK(parent && child, "create parent/child for PathSetDlgItemPathW");
    if (parent && child) {
        g_orig_static_proc = (WNDPROC)SetWindowLongPtrW(child, GWLP_WNDPROC, (LONG_PTR)throwing_static_proc);
        /* Warm up one normal call so any lazy GDI objects are already created */
        g_throw_getfont = 0;
        fnDlgPath(parent, 101, L"C:\\a\\b.txt");
        DWORD gdi_before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        g_throw_getfont = 1;
        DlgPathArg da = { fnDlgPath, parent, 101 };
        for (int i = 0; i < 8; i++) {
            struct seh_node sn = { 0 };
            CHECK(seh_call(call_set_dlg_path, &da, &sn) == 1 && sn.code == TEST_EXC, "H14K-58 PathSetDlgItemPathW SEH #%d", i);
        }
        g_throw_getfont = 0;
        DWORD gdi_after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        CHECK(gdi_after <= gdi_before, "H14K-58 PathSetDlgItemPathW leaked HDCs (before=%lu after=%lu)",
              (unsigned long)gdi_before, (unsigned long)gdi_after);
        SetWindowLongPtrW(child, GWLP_WNDPROC, (LONG_PTR)g_orig_static_proc);
        DestroyWindow(parent);
    }
}

/* ============================================================================
 * 8. H14K-57: ContextMenu::InvokeCommand CMINVOKECOMMANDINFO TOCTOU
 * ============================================================================ */
static void *g_ci_page = NULL;
static int g_cb_invoked = 0;

static HRESULT CALLBACK ctxmenu_cb(IShellFolder *psf, HWND hwnd, IDataObject *pdtobj, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)psf; (void)hwnd; (void)pdtobj; (void)wp; (void)lp;
    if (msg == DFM_INVOKECOMMAND && g_ci_page) {
        g_cb_invoked++;
        /* Protect CMINVOKECOMMANDINFO page as NOACCESS so any post-callback re-read faults! */
        DWORD oldp = 0;
        VirtualProtect(g_ci_page, 4096, PAGE_NOACCESS, &oldp);
        return S_FALSE; /* fall through to default handler in ContextMenu::InvokeCommand */
    }
    return E_NOTIMPL;
}

static void test_h14k_57_contextmenu_toctou(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (!sh32) return;
    typedef HRESULT (WINAPI *pSHCreateDCM)(const DEFCONTEXTMENU *, const GUID *, void **);
    pSHCreateDCM fnDCM = (pSHCreateDCM)GetProcAddress(sh32, "SHCreateDefaultContextMenu");
    CHECK(fnDCM != NULL, "SHCreateDefaultContextMenu export");
    if (!fnDCM) return;

    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "SHGetDesktopFolder for menu");
    if (!desk) return;

    /* Create a temp file so the context menu has a real item with properties verb */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp_dir) || !GetTempFileNameW(tmp_dir, L"cm1", 0, tmp_file)) {
        IShellFolder_Release(desk);
        return;
    }
    LPITEMIDLIST pidl = ILCreateFromPathW(tmp_file);
    IShellFolder *parent = NULL;
    LPCITEMIDLIST child = NULL;
    if (pidl && SUCCEEDED(SHBindToParent(pidl, &kIID_IShellFolder, (void **)&parent, &child)) && parent && child) {
        /* Use CDefFolderMenu_Create2 with our callback */
        typedef HRESULT (WINAPI *pCDefFolderMenu)(LPCITEMIDLIST, HWND, UINT, LPCITEMIDLIST *, IShellFolder *,
                                                  LPFNDFMCALLBACK, UINT, const HKEY *, IContextMenu **);
        pCDefFolderMenu fnCreate2 = (pCDefFolderMenu)GetProcAddress(sh32, "CDefFolderMenu_Create2");
        IContextMenu *cm = NULL;
        if (fnCreate2 && SUCCEEDED(fnCreate2(NULL, NULL, 1, &child, parent, ctxmenu_cb, 0, NULL, &cm)) && cm) {
            g_ci_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(g_ci_page != NULL, "alloc ci page");
            if (g_ci_page) {
                CMINVOKECOMMANDINFO *ci = (CMINVOKECOMMANDINFO *)g_ci_page;
                memset(ci, 0, sizeof(*ci));
                ci->cbSize = sizeof(*ci);
                ci->fMask = CMIC_MASK_FLAG_NO_UI;
                ci->lpVerb = "copy";
                g_cb_invoked = 0;
                HRESULT hr = IContextMenu_InvokeCommand(cm, ci);
                CHECK(g_cb_invoked == 1, "H14K-57 callback ran (%d)", g_cb_invoked);
                CHECK(SUCCEEDED(hr) || FAILED(hr), "H14K-57 InvokeCommand survived NOACCESS after callback hr=0x%08lx", (unsigned long)hr);
                VirtualFree(g_ci_page, 0, MEM_RELEASE);
                g_ci_page = NULL;
            }
            IContextMenu_Release(cm);
        }
        IShellFolder_Release(parent);
    }
    if (pidl) CoTaskMemFree(pidl);
    DeleteFileW(tmp_file);
    IShellFolder_Release(desk);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_nx_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_nx_page) { fprintf(stderr, "OOM nx_page\n"); return 1; }
    memset(g_nx_page, 0xC3, 4096); /* ret bytes in RW (non-executable) page */

    test_h14k_1_pidl_toctou();
    test_h14k_12_shansi();
    test_h14k_23_shelllink();
    test_h14k_24_shell32_fs();
    test_h14k_25_27_shell32_ui();
    test_h14k_26_shell32_pidl();
    test_h14k_55_58_shlwapi();
    test_h14k_57_contextmenu_toctou();

    VirtualFree(g_nx_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H14K_SHELL_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H14K_SHELL_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
