/*
 * Regression tests for Hunt-12 Wave 3C (avifil32, msvfw32, dmusic):
 *   1. H12M-6  : avifil32 EditableStreamImpl ComBoxNode off-lock AddRef/Release & CallRefs unwind
 *   2. H12M-7  : msvfw32 wildcard ICOpen(fccType, 0, wMode) & ICInfo ICM_GETINFO return/fccHandler guard
 *   3. H12M-9  : msvfw32 open_with_proc / open_dll_driver / teardown_hic AppCall + UnwindUndo cleanup
 *   4. H12M-13 : dmusic guest COM slot probes, AppCall, CallRefs, com_addref_safe/com_release_safe
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <vfw.h>
#include <initguid.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ================================================================== Shared VEH / unwind harness */

#define EX_H12_UNWIND 0xE000123Cu

static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile DWORD g_exc_code = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK h12_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    if (code == EX_H12_UNWIND || code == EXCEPTION_ACCESS_VIOLATION) {
        g_armed = 0;
        g_exc_code = code;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== H12M-9 exported DriverProc (self-as-DLL) */

static BOOL WINAPI h12m9_dllmain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

__declspec(dllexport) LRESULT WINAPI DriverProc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)h; (void)lp1; (void)lp2;
    char mode[32] = { 0 };
    GetEnvironmentVariableA("H12M9_THROW", mode, sizeof(mode));
    switch (msg) {
    case DRV_LOAD:
        if (strcmp(mode, "LOAD") == 0) RaiseException(EX_H12_UNWIND, 0, 0, NULL);
        return 1;
    case DRV_ENABLE:
        return 1;
    case DRV_OPEN:
        if (strcmp(mode, "OPEN") == 0) RaiseException(EX_H12_UNWIND, 0, 0, NULL);
        return (LRESULT)0x1290u;
    case DRV_CLOSE:
        if (strcmp(mode, "CLOSE") == 0) RaiseException(EX_H12_UNWIND, 0, 0, NULL);
        return 1;
    case DRV_DISABLE:
    case DRV_FREE:
        return 1;
    default:
        return 0;
    }
}

static BOOL make_self_dll(WCHAR *out_path, DWORD cap)
{
    WCHAR exe[MAX_PATH], tmp[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return FALSE;
    if (!GetTempPathW(MAX_PATH - 40, tmp)) return FALSE;
    _snwprintf(out_path, cap, L"%lsh12m9_drv_%lu.dll", tmp, (unsigned long)GetCurrentProcessId());
    if (!CopyFileW(exe, out_path, FALSE)) return FALSE;
    HANDLE h = CreateFileW(out_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD off = 0, n = 0;
    WORD ch = 0;
    DWORD rva = (DWORD)((BYTE *)h12m9_dllmain - (BYTE *)GetModuleHandleW(NULL));
    SetFilePointer(h, 0x3C, NULL, FILE_BEGIN);
    ReadFile(h, &off, 4, &n, NULL);
    SetFilePointer(h, (LONG)off + 22, NULL, FILE_BEGIN);
    ReadFile(h, &ch, 2, &n, NULL);
    ch |= IMAGE_FILE_DLL;
    SetFilePointer(h, (LONG)off + 22, NULL, FILE_BEGIN);
    WriteFile(h, &ch, 2, &n, NULL);
    SetFilePointer(h, (LONG)off + 40, NULL, FILE_BEGIN);
    WriteFile(h, &rva, 4, &n, NULL);
    CloseHandle(h);
    return TRUE;
}

/* ================================================================== 1. H12M-6: avifil32 EditableStreamImpl */

typedef struct {
    void **vtbl;
    LONG addrefs;
    LONG releases;
    int  throw_on_addref;
    int  throw_on_release;
    int  throw_on_readfmt;
    int  throw_on_find;
} MockAviStream;

static HRESULT WINAPI mock_avi_qi(void *self, const GUID *riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    ((MockAviStream *)self)->addrefs++;
    return S_OK;
}
static ULONG WINAPI mock_avi_addref(void *self)
{
    MockAviStream *m = (MockAviStream *)self;
    LONG n = InterlockedIncrement(&m->addrefs);
    if (m->throw_on_addref) {
        m->throw_on_addref = 0;
        RaiseException(EX_H12_UNWIND, 0, 0, NULL);
    }
    return (ULONG)n;
}
static ULONG WINAPI mock_avi_release(void *self)
{
    MockAviStream *m = (MockAviStream *)self;
    LONG n = InterlockedIncrement(&m->releases);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(EX_H12_UNWIND, 0, 0, NULL);
    }
    return (ULONG)n;
}
static HRESULT WINAPI mock_avi_create(void *self, LPARAM l1, LPARAM l2)
{
    (void)self; (void)l1; (void)l2;
    return S_OK;
}
static HRESULT WINAPI mock_avi_info(void *self, AVISTREAMINFOW *psi, LONG lSize)
{
    (void)self;
    if (!psi || lSize < (LONG)sizeof(*psi)) return AVIERR_BADSIZE;
    memset(psi, 0, sizeof(*psi));
    psi->fccType = streamtypeVIDEO;
    psi->fccHandler = mmioFOURCC('D','I','B',' ');
    psi->dwScale = 1;
    psi->dwRate = 30;
    psi->dwStart = 0;
    psi->dwLength = 10;
    psi->dwSampleSize = 4;
    return S_OK;
}
static LONG WINAPI mock_avi_find(void *self, LONG lPos, LONG lFlags)
{
    MockAviStream *m = (MockAviStream *)self;
    (void)lFlags;
    if (m->throw_on_find) {
        m->throw_on_find = 0;
        RaiseException(EX_H12_UNWIND, 0, 0, NULL);
    }
    return lPos;
}
static HRESULT WINAPI mock_avi_readfmt(void *self, LONG lPos, void *lpFmt, LONG *lpcbFmt)
{
    MockAviStream *m = (MockAviStream *)self;
    (void)lPos;
    if (m->throw_on_readfmt) {
        m->throw_on_readfmt = 0;
        RaiseException(EX_H12_UNWIND, 0, 0, NULL);
    }
    if (!lpcbFmt) return AVIERR_BADPARAM;
    if (!lpFmt) { *lpcbFmt = 4; return S_OK; }
    if (*lpcbFmt < 4) return AVIERR_BUFFERTOOSMALL;
    memset(lpFmt, 0x42, 4);
    *lpcbFmt = 4;
    return S_OK;
}
static HRESULT WINAPI mock_avi_setfmt(void *self, LONG p, void *f, LONG cb)
{
    (void)self; (void)p; (void)f; (void)cb; return AVIERR_UNSUPPORTED;
}
static HRESULT WINAPI mock_avi_read(void *self, LONG lStart, LONG lSamples, void *lpBuf, LONG cbBuf, LONG *plBytes, LONG *plSamples)
{
    (void)self; (void)lStart;
    LONG n = lSamples > 0 ? lSamples : 1;
    LONG bytes = n * 4;
    if (lpBuf) {
        if (cbBuf < bytes) return AVIERR_BUFFERTOOSMALL;
        memset(lpBuf, 0x5A, (size_t)bytes);
    }
    if (plBytes) *plBytes = bytes;
    if (plSamples) *plSamples = n;
    return S_OK;
}
static HRESULT WINAPI mock_avi_write(void *self, LONG a, LONG b, void *c, LONG d, DWORD e, LONG *f, LONG *g)
{
    (void)self; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return AVIERR_UNSUPPORTED;
}
static HRESULT WINAPI mock_avi_delete(void *self, LONG a, LONG b)
{
    (void)self; (void)a; (void)b; return AVIERR_UNSUPPORTED;
}
static HRESULT WINAPI mock_avi_readdata(void *self, DWORD fcc, void *lp, LONG *lpcb)
{
    (void)self; (void)fcc; (void)lp;
    if (lpcb) *lpcb = 0;
    return S_OK;
}
static HRESULT WINAPI mock_avi_writedata(void *self, DWORD fcc, void *lp, LONG cb)
{
    (void)self; (void)fcc; (void)lp; (void)cb; return AVIERR_UNSUPPORTED;
}
static HRESULT WINAPI mock_avi_setinfo(void *self, AVISTREAMINFOW *psi, LONG cb)
{
    (void)self; (void)psi; (void)cb; return AVIERR_UNSUPPORTED;
}

static void *g_mock_avi_vtbl[14] = {
    (void *)mock_avi_qi,
    (void *)mock_avi_addref,
    (void *)mock_avi_release,
    (void *)mock_avi_create,
    (void *)mock_avi_info,
    (void *)mock_avi_find,
    (void *)mock_avi_readfmt,
    (void *)mock_avi_setfmt,
    (void *)mock_avi_read,
    (void *)mock_avi_write,
    (void *)mock_avi_delete,
    (void *)mock_avi_readdata,
    (void *)mock_avi_writedata,
    (void *)mock_avi_setinfo,
};

typedef HRESULT (WINAPI *pfn_AVIStreamInfoW)(PAVISTREAM, AVISTREAMINFOW *, LONG);
typedef struct {
    pfn_AVIStreamInfoW fn_info;
    PAVISTREAM st;
    HRESULT hr;
} AviInfoProbe;

static DWORD WINAPI avi_info_thread(void *arg)
{
    AviInfoProbe *p = (AviInfoProbe *)arg;
    AVISTREAMINFOW si;
    memset(&si, 0, sizeof(si));
    p->hr = p->fn_info(p->st, &si, sizeof(si));
    return 0;
}

static int avi_stream_not_deadlocked(pfn_AVIStreamInfoW fn_info, PAVISTREAM st)
{
    AviInfoProbe *p = (AviInfoProbe *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p));
    p->fn_info = fn_info;
    p->st = st;
    p->hr = E_FAIL;
    HANDLE th = CreateThread(NULL, 0, avi_info_thread, p, 0, NULL);
    if (!th) { HeapFree(GetProcessHeap(), 0, p); return 0; }
    DWORD w = WaitForSingleObject(th, 1500);
    if (w == WAIT_OBJECT_0) {
        HRESULT hr = p->hr;
        CloseHandle(th);
        HeapFree(GetProcessHeap(), 0, p);
        return hr == S_OK;
    }
    /* Deadlocked thread: leak probe struct so blocked thread doesn't UAF on exit */
    CloseHandle(th);
    return 0;
}

static void test_h12m6_avifil32(void)
{
    HMODULE hm = LoadLibraryA("avifil32.dll");
    CHECK(hm != NULL, "LoadLibrary(avifil32)");
    if (!hm) return;

    void (WINAPI *pAVIFileInit)(void) = (void *)GetProcAddress(hm, "AVIFileInit");
    void (WINAPI *pAVIFileExit)(void) = (void *)GetProcAddress(hm, "AVIFileExit");
    HRESULT (WINAPI *pStreamCreate)(PAVISTREAM *, LONG, LONG, CLSID *) = (void *)GetProcAddress(hm, "AVIStreamCreate");
    HRESULT (WINAPI *pCreateEditable)(PAVISTREAM *, PAVISTREAM) = (void *)GetProcAddress(hm, "CreateEditableStream");
    HRESULT (WINAPI *pEditClone)(PAVISTREAM, PAVISTREAM *) = (void *)GetProcAddress(hm, "EditStreamClone");
    HRESULT (WINAPI *pEditCopy)(PAVISTREAM, LONG *, LONG *, PAVISTREAM *) = (void *)GetProcAddress(hm, "EditStreamCopy");
    HRESULT (WINAPI *pEditCut)(PAVISTREAM, LONG *, LONG *, PAVISTREAM *) = (void *)GetProcAddress(hm, "EditStreamCut");
    HRESULT (WINAPI *pEditPaste)(PAVISTREAM, LONG *, LONG *, PAVISTREAM, LONG, LONG) = (void *)GetProcAddress(hm, "EditStreamPaste");
    pfn_AVIStreamInfoW pInfoW = (pfn_AVIStreamInfoW)GetProcAddress(hm, "AVIStreamInfoW");
    HRESULT (WINAPI *pReadFmt)(PAVISTREAM, LONG, void *, LONG *) = (void *)GetProcAddress(hm, "AVIStreamReadFormat");
    LONG (WINAPI *pFindSample)(PAVISTREAM, LONG, LONG) = (void *)GetProcAddress(hm, "AVIStreamFindSample");
    HRESULT (WINAPI *pRead)(PAVISTREAM, LONG, LONG, void *, LONG, LONG *, LONG *) = (void *)GetProcAddress(hm, "AVIStreamRead");
    HRESULT (WINAPI *pReadData)(PAVISTREAM, DWORD, void *, LONG *) = (void *)GetProcAddress(hm, "AVIStreamReadData");
    ULONG (WINAPI *pRelease)(PAVISTREAM) = (void *)GetProcAddress(hm, "AVIStreamRelease");

    CHECK(pAVIFileInit && pAVIFileExit && pCreateEditable && pEditClone && pEditCopy && pEditCut &&
          pEditPaste && pInfoW && pReadFmt && pFindSample && pRead && pReadData && pRelease,
          "avifil32 exports present");
    if (!pCreateEditable || !pInfoW || !pRelease) return;

    pAVIFileInit();

    MockAviStream mock;
    memset(&mock, 0, sizeof(mock));
    mock.vtbl = g_mock_avi_vtbl;

    PAVISTREAM ed = NULL;
    HRESULT hr = pCreateEditable(&ed, (PAVISTREAM)&mock);
    CHECK(hr == S_OK && ed != NULL, "CreateEditableStream hr=0x%lx", (unsigned long)hr);
    CHECK(mock.addrefs == 1 && mock.releases == 0, "initial addrefs=%ld releases=%ld",
          (long)mock.addrefs, (long)mock.releases);

    if (ed) {
        /* 1a. Arm throw_on_addref: with ComBoxNode, ReadFormat/FindSample/Read/ReadData/Clone/Copy/Cut
         * only atomically pin the box under ScopedLock and NEVER call guest AddRef() under lock.
         * On unpatched golden, ReadFormat calls AddRef() under MutexGuard -> unwinds & deadlocks mutex_! */
        mock.throw_on_addref = 1;
        LONG cb = 4;
        BYTE fmt[4] = { 0 };
        int unwound = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = pReadFmt(ed, 0, fmt, &cb);
            g_armed = 0;
        } else {
            unwound = 1;
        }
        CHECK(!unwound && hr == S_OK && fmt[0] == 0x42,
              "H12M-6 ReadFormat must not invoke guest AddRef under lock (unwound=%d hr=0x%lx)",
              unwound, (unsigned long)hr);
        CHECK(avi_stream_not_deadlocked(pInfoW, ed), "H12M-6 EditableStream mutex_ deadlocked after ReadFormat!");

        /* Verify FindSample, Read, ReadData, Clone, Copy, Cut also never call guest AddRef under lock */
        mock.throw_on_addref = 1;
        if (avi_stream_not_deadlocked(pInfoW, ed)) {
            LONG fpos = -1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                fpos = pFindSample(ed, 0, FIND_NEXT | FIND_ANY);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(!unwound && fpos == 0, "H12M-6 FindSample unwound=%d fpos=%ld", unwound, (long)fpos);

            BYTE rbuf[16] = { 0 };
            LONG got_b = 0, got_s = 0;
            mock.throw_on_addref = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = pRead(ed, 0, 2, rbuf, sizeof(rbuf), &got_b, &got_s);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(!unwound && hr == S_OK && got_b == 8 && got_s == 2,
                  "H12M-6 Read unwound=%d hr=0x%lx", unwound, (unsigned long)hr);

            LONG dcb = 0;
            mock.throw_on_addref = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = pReadData(ed, 0, NULL, &dcb);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(!unwound && hr == S_OK, "H12M-6 ReadData unwound=%d hr=0x%lx", unwound, (unsigned long)hr);

            PAVISTREAM cloned = NULL, copied = NULL, cut_out = NULL;
            mock.throw_on_addref = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = pEditClone(ed, &cloned);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(!unwound && hr == S_OK && cloned != NULL,
                  "H12M-6 EditStreamClone unwound=%d hr=0x%lx", unwound, (unsigned long)hr);

            LONG cs = 2, cl = 3;
            mock.throw_on_addref = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = pEditCopy(ed, &cs, &cl, &copied);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(!unwound && hr == S_OK && copied != NULL,
                  "H12M-6 EditStreamCopy unwound=%d hr=0x%lx", unwound, (unsigned long)hr);

            /* EditStreamCut with throw_on_addref=1: AddRef runs OFF-LOCK -> unwinds cleanly without deadlocking mutex_ */
            LONG ks = 3, kl = 2;
            mock.throw_on_addref = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = pEditCut(ed, &ks, &kl, &cut_out);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_exc_code == EX_H12_UNWIND && cut_out == NULL,
                  "H12M-6 EditStreamCut off-lock AddRef unwind (unwound=%d code=0x%lx)", unwound, (unsigned long)g_exc_code);
            CHECK(avi_stream_not_deadlocked(pInfoW, ed),
                  "H12M-6 EditableStream mutex_ deadlocked after EditStreamCut AddRef unwind!");
            /* Undo the addref increment that happened right before RaiseException in mock_avi_addref */
            InterlockedDecrement(&mock.addrefs);
            ks = 3; kl = 2;
            hr = pEditCut(ed, &ks, &kl, &cut_out);
            CHECK(hr == S_OK && cut_out != NULL,
                  "H12M-6 EditStreamCut retry after unwind hr=0x%lx", (unsigned long)hr);

            /* Also flatten via CreateEditableStream(cloned) and EditStreamPaste(ed, copied) */
            PAVISTREAM ed_from_clone = NULL;
            mock.throw_on_addref = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = pCreateEditable(&ed_from_clone, cloned);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(!unwound && hr == S_OK && ed_from_clone != NULL,
                  "H12M-6 CreateEditableStream(editable) unwound=%d hr=0x%lx", unwound, (unsigned long)hr);

            LONG ppos = 1, plen = 0;
            mock.throw_on_addref = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = pEditPaste(ed, &ppos, &plen, copied, 0, 2);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(!unwound && hr == S_OK && plen == 2,
                  "H12M-6 EditStreamPaste(editable) unwound=%d hr=0x%lx", unwound, (unsigned long)hr);

            /* 1b. Unwind inside guest ReadFormat & FindSample must unpin ComBoxNode via CallRefs */
            mock.throw_on_addref = 0;
            mock.throw_on_readfmt = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                (void)pReadFmt(ed, 0, fmt, &cb);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_exc_code == EX_H12_UNWIND, "H12M-6 ReadFormat unwind triggered");
            CHECK(avi_stream_not_deadlocked(pInfoW, ed), "H12M-6 stream live after ReadFormat unwind");

            mock.throw_on_find = 1;
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                (void)pFindSample(ed, 0, FIND_NEXT | FIND_ANY);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_exc_code == EX_H12_UNWIND, "H12M-6 FindSample unwind triggered");

            if (ed_from_clone) pRelease(ed_from_clone);
            if (cut_out) pRelease(cut_out);
            if (copied) pRelease(copied);
            if (cloned) pRelease(cloned);
            pRelease(ed);

            /* All pins must have been dropped cleanly (including across unwinds!) */
            CHECK(mock.addrefs == mock.releases,
                  "H12M-6 ref leak on EditableStream teardown/unwind (addrefs=%ld releases=%ld)",
                  (long)mock.addrefs, (long)mock.releases);
        }
    }

    /* 1c. CreateEditableStream with AddRef() throwing during initial retain must unwind cleanly */
    MockAviStream mock2;
    memset(&mock2, 0, sizeof(mock2));
    mock2.vtbl = g_mock_avi_vtbl;
    mock2.throw_on_addref = 1;
    PAVISTREAM ed2 = NULL;
    int unwound2 = 0;
    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        (void)pCreateEditable(&ed2, (PAVISTREAM)&mock2);
        g_armed = 0;
    } else {
        unwound2 = 1;
    }
    CHECK(unwound2 && g_exc_code == EX_H12_UNWIND && ed2 == NULL,
          "H12M-6 CreateEditableStream AddRef unwind clean");

    /* 1d. R1-1: EditStreamCut unwind in coalesced segment Release() must unpin cut_slice via CallRefs */
    if (pStreamCreate) {
        MockAviStream mock_a, mock_b;
        memset(&mock_a, 0, sizeof(mock_a)); mock_a.vtbl = g_mock_avi_vtbl;
        memset(&mock_b, 0, sizeof(mock_b)); mock_b.vtbl = g_mock_avi_vtbl;
        PAVISTREAM ed3 = NULL;
        hr = pStreamCreate(&ed3, 0, 0, NULL);
        CHECK(hr == S_OK && ed3 != NULL, "R1-1 AVIStreamCreate ed3");
        if (ed3) {
            LONG p = 0, l = 0;
            CHECK(pEditPaste(ed3, &p, &l, (PAVISTREAM)&mock_a, 0, 2) == S_OK, "R1-1 paste a1");
            p = 2; CHECK(pEditPaste(ed3, &p, &l, (PAVISTREAM)&mock_b, 0, 2) == S_OK, "R1-1 paste b");
            p = 4; CHECK(pEditPaste(ed3, &p, &l, (PAVISTREAM)&mock_a, 2, 8) == S_OK, "R1-1 paste a2");
            /* Cutting [2..4) removes b into cut_slice and coalesces a1+a2 -> drops a2's ComBoxNode to 0 -> Release() unwinds! */
            LONG cs = 2, cl = 2;
            PAVISTREAM cut_out3 = NULL;
            mock_a.throw_on_release = 1;
            int unwound3 = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                (void)pEditCut(ed3, &cs, &cl, &cut_out3);
                g_armed = 0;
            } else {
                unwound3 = 1;
            }
            CHECK(unwound3 && g_exc_code == EX_H12_UNWIND && cut_out3 == NULL,
                  "R1-1 EditStreamCut coalesce Release unwind (unwound=%d code=0x%lx)",
                  unwound3, (unsigned long)g_exc_code);
            CHECK(avi_stream_not_deadlocked(pInfoW, ed3), "R1-1 ed3 not deadlocked after Release unwind");
            CHECK(mock_b.addrefs == 1 && mock_b.releases == 1,
                  "R1-1 EditStreamCut unwind leaked cut_slice pin on mock_b (addrefs=%ld releases=%ld)",
                  (long)mock_b.addrefs, (long)mock_b.releases);
            pRelease(ed3);
            CHECK(mock_a.addrefs == mock_a.releases,
                  "R1-1 mock_a refs balanced (addrefs=%ld releases=%ld)",
                  (long)mock_a.addrefs, (long)mock_a.releases);
        }
    }

    pAVIFileExit();
}

/* ================================================================== 2. H12M-7 & H12M-9: msvfw32 */

static LRESULT CALLBACK h12m7_fail_getinfo_proc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)h; (void)lp1; (void)lp2;
    if (msg == ICM_GETINFO) return 0; /* failure: leaves fccHandler == 0 */
    return 0;
}

static LRESULT CALLBACK h12m7_zero_fcc_proc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)h;
    if (msg == ICM_GETINFO) {
        ICINFO *ii = (ICINFO *)lp1;
        if (ii && (size_t)lp2 >= sizeof(*ii)) {
            ii->dwFlags = 1;
            /* intentionally leave ii->fccHandler == 0 */
        }
        return (LRESULT)sizeof(ICINFO);
    }
    if (msg == DRV_LOAD || msg == DRV_ENABLE || msg == DRV_DISABLE || msg == DRV_FREE) return 1;
    if (msg == DRV_OPEN) return 0; /* decline open so wildcard moves to next codec */
    return 0;
}

static void test_h12m7_and_h12m9_msvfw32(void)
{
    HMODULE hm = LoadLibraryA("msvfw32.dll");
    CHECK(hm != NULL, "LoadLibrary(msvfw32)");
    if (!hm) return;

    BOOL (WINAPI *pICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT) = (void *)GetProcAddress(hm, "ICInstall");
    BOOL (WINAPI *pICRemove)(DWORD, DWORD, UINT) = (void *)GetProcAddress(hm, "ICRemove");
    BOOL (WINAPI *pICInfo)(DWORD, DWORD, ICINFO *) = (void *)GetProcAddress(hm, "ICInfo");
    HIC  (WINAPI *pICOpen)(DWORD, DWORD, UINT) = (void *)GetProcAddress(hm, "ICOpen");
    LRESULT (WINAPI *pICClose)(HIC) = (void *)GetProcAddress(hm, "ICClose");

    CHECK(pICInstall && pICRemove && pICInfo && pICOpen && pICClose, "msvfw32 exports present");
    if (!pICInstall || !pICRemove || !pICInfo || !pICOpen || !pICClose) return;

    /* --- H12M-7a: failing ICM_GETINFO (returns 0) must make ICInfo return FALSE and not crash ICOpen(ft, 0) --- */
    DWORD fcc7 = mmioFOURCC('h','1','2','7');
    CHECK(pICInstall(ICTYPE_VIDEO, fcc7, (LPARAM)h12m7_fail_getinfo_proc, NULL, ICINSTALL_FUNCTION),
          "ICInstall h127");
    ICINFO ii;
    memset(&ii, 0xAA, sizeof(ii));
    BOOL ok7 = pICInfo(ICTYPE_VIDEO, fcc7, &ii);
    CHECK(ok7 == FALSE, "H12M-7 ICInfo must return FALSE when ICM_GETINFO returns 0 (got %d)", ok7);

    /* Wildcard ICOpen(ICTYPE_VIDEO, 0, ...) must not recurse infinitely / stack-overflow! */
    HIC h_wild = pICOpen(ICTYPE_VIDEO, 0, ICMODE_DECOMPRESS);
    if (h_wild) pICClose(h_wild);
    CHECK(1, "H12M-7a wildcard ICOpen survived failing ICM_GETINFO codec");
    pICRemove(ICTYPE_VIDEO, fcc7, 0);

    /* --- H12M-7b: ICM_GETINFO returning sizeof(ICINFO) with fccHandler==0 must backfill & not recurse --- */
    DWORD fcc8 = mmioFOURCC('h','1','2','8');
    CHECK(pICInstall(ICTYPE_VIDEO, fcc8, (LPARAM)h12m7_zero_fcc_proc, NULL, ICINSTALL_FUNCTION),
          "ICInstall h128");
    memset(&ii, 0xAA, sizeof(ii));
    BOOL ok8 = pICInfo(ICTYPE_VIDEO, fcc8, &ii);
    CHECK(ok8 == TRUE && ii.fccHandler == fcc8,
          "H12M-7b ICInfo backfills fccHandler (ok=%d fcc=0x%08lx want=0x%08lx)",
          ok8, (unsigned long)ii.fccHandler, (unsigned long)fcc8);
    HIC h_wild2 = pICOpen(ICTYPE_VIDEO, 0, ICMODE_DECOMPRESS);
    CHECK(h_wild2 != NULL, "H12M-7b wildcard ICOpen falls through to builtin codec");
    if (h_wild2) pICClose(h_wild2);
    pICRemove(ICTYPE_VIDEO, fcc8, 0);

    /* --- H12M-9: open_dll_driver / open_with_proc / teardown_hic UnwindUndo FreeLibrary cleanup --- */
    CHECK(GetProcAddress(GetModuleHandleW(NULL), "DriverProc") != NULL,
          "H12M-9 test exe exports DriverProc");
    WCHAR dll_path[MAX_PATH] = { 0 };
    CHECK(make_self_dll(dll_path, MAX_PATH), "H12M-9 make_self_dll");
    if (dll_path[0]) {
        DWORD fcc9 = mmioFOURCC('h','1','2','9');
        CHECK(pICInstall(ICTYPE_VIDEO, fcc9, (LPARAM)dll_path, NULL, ICINSTALL_DRIVER | ICINSTALL_UNICODE),
              "H12M-9 ICInstall DLL driver");

        /* 9a: unwind in DRV_OPEN during open_dll_driver -> HMODULE must be unloaded! */
        SetEnvironmentVariableA("H12M9_THROW", "OPEN");
        int unwound = 0;
        HIC h9 = NULL;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            h9 = pICOpen(ICTYPE_VIDEO, fcc9, ICMODE_DECOMPRESS);
            g_armed = 0;
        } else {
            unwound = 1;
        }
        CHECK(unwound && g_exc_code == EX_H12_UNWIND && h9 == NULL,
              "H12M-9a DRV_OPEN unwound (unwound=%d code=0x%lx)", unwound, (unsigned long)g_exc_code);
        CHECK(GetModuleHandleW(dll_path) == NULL,
              "H12M-9a open_dll_driver leaked HMODULE on DRV_OPEN unwind!");

        /* 9b: unwind in DRV_CLOSE during teardown_hic -> HMODULE must be unloaded! */
        SetEnvironmentVariableA("H12M9_THROW", "CLOSE");
        h9 = pICOpen(ICTYPE_VIDEO, fcc9, ICMODE_DECOMPRESS);
        CHECK(h9 != NULL, "H12M-9b ICOpen DLL driver succeeded");
        CHECK(GetModuleHandleW(dll_path) != NULL, "H12M-9b DLL loaded while HIC open");
        if (h9) {
            unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                (void)pICClose(h9);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_exc_code == EX_H12_UNWIND,
                  "H12M-9b DRV_CLOSE unwound (unwound=%d code=0x%lx)", unwound, (unsigned long)g_exc_code);
            CHECK(GetModuleHandleW(dll_path) == NULL,
                  "H12M-9b teardown_hic leaked HMODULE on DRV_CLOSE unwind!");
        }

        SetEnvironmentVariableA("H12M9_THROW", NULL);
        pICRemove(ICTYPE_VIDEO, fcc9, 0);
        DeleteFileW(dll_path);
    }
}

/* ================================================================== 3. H12M-13: dmusic COM probes + AppCall + CallRefs */

DEFINE_GUID(T_CLSID_DMPerf,   0xD2AC2881, 0xB39B, 0x11D1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD);
DEFINE_GUID(T_IID_DMPerf8,    0x679C4137, 0xC62E, 0x4147, 0xB2, 0xB4, 0x9D, 0x56, 0x9A, 0xCB, 0x25, 0x4C);
DEFINE_GUID(T_CLSID_DMLoader, 0xD2AC2892, 0xB39B, 0x11D1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD);
DEFINE_GUID(T_IID_DMLoader8,  0x19E7C08C, 0x0A44, 0x4E6A, 0xA1, 0x16, 0x59, 0x5A, 0x7C, 0xD5, 0xDE, 0x8C);
DEFINE_GUID(T_CLSID_DMSeg,    0xD2AC2882, 0xB39B, 0x11D1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD);
DEFINE_GUID(T_IID_DMSeg8,     0xC6784488, 0x41A3, 0x418F, 0xAA, 0x15, 0xB3, 0x50, 0x93, 0xBA, 0x42, 0xD4);
DEFINE_GUID(T_CLSID_DMSynth,  0x58C2B4D0, 0x46E7, 0x11D1, 0x89, 0xAC, 0x00, 0xA0, 0xC9, 0x05, 0x41, 0x29);
DEFINE_GUID(T_IID_DMSynth8,   0x53CAB625, 0x2711, 0x4C9F, 0x9D, 0xE7, 0x1B, 0x7F, 0x92, 0x5F, 0x6F, 0xC8);
DEFINE_GUID(T_CLSID_DMSink,   0xAEC17CE3, 0xA514, 0x11D1, 0xAF, 0xA6, 0x00, 0xAA, 0x00, 0x24, 0xD8, 0xB6);
DEFINE_GUID(T_IID_DMSink,     0x09823663, 0x5C85, 0x11D2, 0xAF, 0xA6, 0x00, 0xAA, 0x00, 0x24, 0xD8, 0xB6);
DEFINE_GUID(T_CLSID_DMCol,    0x480FF4B0, 0x28B2, 0x11D1, 0xBE, 0xF7, 0x00, 0xC0, 0x4F, 0xBF, 0x8F, 0xEF);
DEFINE_GUID(T_IID_DMCol,      0xD2AC287C, 0xB39B, 0x11D1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD);
DEFINE_GUID(T_CLSID_DM8,      0x636B9F10, 0x0C7D, 0x11D1, 0x95, 0xB2, 0x00, 0x20, 0xAF, 0xDC, 0x74, 0x21);
DEFINE_GUID(T_IID_DM8,        0x2D3629F7, 0x813D, 0x4939, 0x85, 0x08, 0xF0, 0x5C, 0x6B, 0x75, 0xFD, 0x97);
DEFINE_GUID(T_CLSID_DMGraph,  0xD2AC2884, 0xB39B, 0x11D1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD);
DEFINE_GUID(T_IID_DMGraph,    0x2BEFC277, 0x5497, 0x11D2, 0xBC, 0xCB, 0x00, 0xA0, 0xC9, 0x22, 0xE6, 0xEB);
DEFINE_GUID(T_CLSID_DMComp,   0xD2AC2890, 0xB39B, 0x11D1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD);
DEFINE_GUID(T_IID_DMComp,     0xD2AC28BF, 0xB39B, 0x11D1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD);
DEFINE_GUID(T_CLSID_DMScript, 0x810B5013, 0xE88D, 0x11D2, 0x8B, 0xC1, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xB6);
DEFINE_GUID(T_IID_DMScript,   0x2252373A, 0x5814, 0x489B, 0x82, 0x09, 0x31, 0xFE, 0xDE, 0xBA, 0xF1, 0x37);

typedef struct {
    DWORD      dwSize;
    int64_t    rtTime;
    int32_t    mtTime;
    DWORD      dwFlags;
    DWORD      dwPChannel;
    DWORD      dwVirtualTrackID;
    void      *pTool;
    void      *pGraph;
    DWORD      dwType;
    DWORD      dwVoiceID;
    DWORD      dwGroupID;
    void      *punkUser;
} T_DMUS_PMSG;

typedef struct {
    DWORD  dwSize;
    DWORD  dwValidData;
    GUID   guidObject;
    GUID   guidClass;
    FILETIME ftDate;
    DWORD  vVersionMS;
    DWORD  vVersionLS;
    WCHAR  wszName[64];
    WCHAR  wszCategory[64];
    WCHAR  wszFileName[MAX_PATH];
    int64_t llMemLength;
    BYTE  *pbMemData;
    void  *pStream;
} T_DMUS_OBJECTDESC;

typedef struct {
    void **vtbl;
    LONG addrefs;
    LONG releases;
    int  throw_in_process;
    int  throw_in_addref;
    int  throw_in_init;
} MockDMTool;

static HRESULT WINAPI mock_tool_qi(void *self, const GUID *riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&((MockDMTool *)self)->addrefs);
    return S_OK;
}
static ULONG WINAPI mock_tool_ar(void *self)
{
    MockDMTool *t = (MockDMTool *)self;
    if (t->throw_in_addref) {
        t->throw_in_addref = 0;
        RaiseException(EX_H12_UNWIND, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&t->addrefs);
}
static ULONG WINAPI mock_tool_rel(void *self)
{
    return (ULONG)InterlockedIncrement(&((MockDMTool *)self)->releases);
}
static HRESULT WINAPI mock_tool_init(void *self, void *g)
{
    MockDMTool *t = (MockDMTool *)self;
    (void)g;
    if (t->throw_in_init) {
        t->throw_in_init = 0;
        RaiseException(EX_H12_UNWIND, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mock_tool_stub1(void *self, void *a) { (void)self; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mock_tool_stub2(void *self, void *a, DWORD b) { (void)self; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mock_tool_process(void *self, void *perf, T_DMUS_PMSG *msg)
{
    MockDMTool *t = (MockDMTool *)self;
    (void)perf; (void)msg;
    if (t->throw_in_process) {
        t->throw_in_process = 0;
        RaiseException(EX_H12_UNWIND, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mock_tool_flush(void *self, void *p, T_DMUS_PMSG *m, int64_t rt)
{
    (void)self; (void)p; (void)m; (void)rt; return S_OK;
}

static void *g_mock_tool_vtbl[10] = {
    (void *)mock_tool_qi,
    (void *)mock_tool_ar,
    (void *)mock_tool_rel,
    (void *)mock_tool_init,
    (void *)mock_tool_stub1,
    (void *)mock_tool_stub1,
    (void *)mock_tool_stub2,
    (void *)mock_tool_process,
    (void *)mock_tool_flush,
    (void *)mock_tool_stub1,
};

/* Tool with readable 8-slot vtable but unmapped slot 7 (ProcessPMsg) */
static void *g_bad_slot7_tool_vtbl[8] = {
    (void *)mock_tool_qi,
    (void *)mock_tool_ar,
    (void *)mock_tool_rel,
    (void *)mock_tool_init,
    (void *)mock_tool_stub1,
    (void *)mock_tool_stub1,
    (void *)mock_tool_stub2,
    (void *)(uintptr_t)0x1234u, /* unmapped code pointer */
};

typedef struct { void *vtbl; } BadComObj;

/* Direct vtable callers for IDirectMusicPerformance8 / Loader8 / Segment8 / Synth8 */
static void test_h12m13_dmusic(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    BadComObj bad_obj = { (void *)(uintptr_t)0x1234u };

#ifndef _WIN64
    /* dmime.dll (DirectMusicPerformance, DirectMusicSegment) is 32-bit only on Windows 11 */
    void **perf = NULL;
    hr = CoCreateInstance(&T_CLSID_DMPerf, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMPerf8, (void **)&perf);
    CHECK(hr == S_OK && perf != NULL, "CoCreateInstance(DirectMusicPerformance8) hr=0x%lx", (unsigned long)hr);

    if (perf) {
        void **vt = (void **)*perf;
        typedef HRESULT (WINAPI *pInit)(void *, void **, void *, HWND);
        typedef HRESULT (WINAPI *pAllocPMsg)(void *, ULONG, T_DMUS_PMSG **);
        typedef HRESULT (WINAPI *pFreePMsg)(void *, T_DMUS_PMSG *);
        typedef HRESULT (WINAPI *pSendPMsg)(void *, T_DMUS_PMSG *);
        typedef HRESULT (WINAPI *pPlaySegmentEx)(void *, void *, WCHAR *, void *, DWORD, int64_t, void **, void *, void *);
        typedef HRESULT (WINAPI *pStopEx)(void *, void *, int64_t, DWORD);
        typedef HRESULT (WINAPI *pClonePMsg)(void *, T_DMUS_PMSG *, T_DMUS_PMSG **);
        typedef HRESULT (WINAPI *pCloseDown)(void *);
        typedef ULONG   (WINAPI *pRelease)(void *);

        /* IDirectMusicPerformance8 vtable slots:
         * 2=Release, 3=Init, 11=SendPMsg, 16=AllocPMsg, 17=FreePMsg,
         * 38=CloseDown, 45=PlaySegmentEx, 46=StopEx, 47=ClonePMsg */
        hr = ((pInit)vt[3])(perf, NULL, NULL, NULL);
        CHECK(hr == S_OK, "Perf::Init hr=0x%lx", (unsigned long)hr);

        /* 13a. ClonePMsg & FreePMsg with bogus vtable in pTool/pGraph/punkUser must not crash */
        T_DMUS_PMSG *msg = NULL;
        hr = ((pAllocPMsg)vt[16])(perf, sizeof(T_DMUS_PMSG), &msg);
        CHECK(hr == S_OK && msg != NULL, "AllocPMsg hr=0x%lx", (unsigned long)hr);
        if (msg) {
            msg->pTool = &bad_obj;
            msg->pGraph = &bad_obj;
            msg->punkUser = &bad_obj;
            T_DMUS_PMSG *copy = NULL;
            int av = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = ((pClonePMsg)vt[47])(perf, msg, &copy);
                g_armed = 0;
            } else {
                av = 1;
            }
            CHECK(!av && hr == S_OK && copy != NULL,
                  "H12M-13a ClonePMsg bad vtable must not fault (av=%d hr=0x%lx)", av, (unsigned long)hr);
            if (copy) {
                av = 0;
                if (setjmp(g_jb) == 0) {
                    g_armed = 1;
                    hr = ((pFreePMsg)vt[17])(perf, copy);
                    g_armed = 0;
                } else {
                    av = 1;
                }
                CHECK(!av && hr == S_OK, "H12M-13a FreePMsg(copy) bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);
            }
            av = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = ((pFreePMsg)vt[17])(perf, msg);
                g_armed = 0;
            } else {
                av = 1;
            }
            CHECK(!av && hr == S_OK, "H12M-13a FreePMsg(msg) bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);
        }

        /* 13b. SendPMsg unwind inside tool->ProcessPMsg must release tool via CallRefs */
        T_DMUS_PMSG *tmsg = NULL;
        hr = ((pAllocPMsg)vt[16])(perf, sizeof(T_DMUS_PMSG), &tmsg);
        CHECK(hr == S_OK && tmsg != NULL, "AllocPMsg for SendPMsg unwind");
        if (tmsg) {
            MockDMTool mtool = { g_mock_tool_vtbl, 0, 0, 1, 0, 0 };
            tmsg->dwFlags = 2u /* DMUS_PMSGF_MUSICTIME */;
            tmsg->pTool = &mtool;
            int unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                (void)((pSendPMsg)vt[11])(perf, tmsg);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_exc_code == EX_H12_UNWIND,
                  "H12M-13b SendPMsg unwound (unwound=%d code=0x%lx)", unwound, (unsigned long)g_exc_code);
            CHECK(mtool.addrefs == 1 && mtool.releases == 1,
                  "H12M-13b SendPMsg leaked tool ref on unwind (addrefs=%ld releases=%ld)",
                  (long)mtool.addrefs, (long)mtool.releases);
            tmsg->pTool = NULL;
            ((pFreePMsg)vt[17])(perf, tmsg);
        }

        /* 13c. SendPMsg with unmapped ProcessPMsg code pointer (slot 7) must not fault */
        T_DMUS_PMSG *bmsg = NULL;
        hr = ((pAllocPMsg)vt[16])(perf, sizeof(T_DMUS_PMSG), &bmsg);
        if (bmsg) {
            MockDMTool btool = { g_bad_slot7_tool_vtbl, 0, 0, 0, 0, 0 };
            bmsg->dwFlags = 2u;
            bmsg->pTool = &btool;
            int av = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = ((pSendPMsg)vt[11])(perf, bmsg);
                g_armed = 0;
            } else {
                av = 1;
            }
            CHECK(!av && hr == S_OK, "H12M-13c SendPMsg bad slot7 code ptr must not fault (av=%d hr=0x%lx)",
                  av, (unsigned long)hr);
            bmsg->pTool = NULL;
            ((pFreePMsg)vt[17])(perf, bmsg);
        }

        /* 13d. PlaySegmentEx & StopEx with bogus vtable object must return E_POINTER without crashing */
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pPlaySegmentEx)vt[45])(perf, &bad_obj, NULL, NULL, 0, 0, NULL, NULL, NULL);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "H12M-13d PlaySegmentEx bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);

        av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pStopEx)vt[46])(perf, &bad_obj, 0, 0);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "H12M-13d StopEx bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);

        /* R1-2: ClonePMsg unwind in second AddRef() (pGraph) must release already-AddRef'd pTool */
        T_DMUS_PMSG *cmsg = NULL;
        hr = ((pAllocPMsg)vt[16])(perf, sizeof(T_DMUS_PMSG), &cmsg);
        if (cmsg) {
            MockDMTool t_ok  = { g_mock_tool_vtbl, 0, 0, 0, 0, 0 };
            MockDMTool t_thr = { g_mock_tool_vtbl, 0, 0, 0, 1, 0 };
            cmsg->pTool = &t_ok;
            cmsg->pGraph = &t_thr;
            T_DMUS_PMSG *copy2 = NULL;
            int unwound = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                (void)((pClonePMsg)vt[47])(perf, cmsg, &copy2);
                g_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_exc_code == EX_H12_UNWIND && copy2 == NULL,
                  "R1-2 ClonePMsg pGraph AddRef unwind (unwound=%d code=0x%lx)", unwound, (unsigned long)g_exc_code);
            CHECK(t_ok.addrefs == 1 && t_ok.releases == 1,
                  "R1-2 ClonePMsg leaked pTool on pGraph AddRef unwind (addrefs=%ld releases=%ld)",
                  (long)t_ok.addrefs, (long)t_ok.releases);
            cmsg->pTool = NULL;
            cmsg->pGraph = NULL;
            ((pFreePMsg)vt[17])(perf, cmsg);
        }

        ((pCloseDown)vt[38])(perf);
        ((pRelease)vt[2])(perf);
    }

    /* R1-3: Graph::InsertTool unwind in pTool->Init() must not leak local ref pin */
    void **graph = NULL;
    hr = CoCreateInstance(&T_CLSID_DMGraph, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMGraph, (void **)&graph);
    CHECK(hr == S_OK && graph != NULL, "CoCreateInstance(DirectMusicGraph) hr=0x%lx", (unsigned long)hr);
    if (graph) {
        void **gvt = (void **)*graph;
        typedef HRESULT (WINAPI *pInsertTool)(void *, void *, DWORD *, DWORD, LONG);
        typedef HRESULT (WINAPI *pRemoveTool)(void *, void *);
        typedef ULONG   (WINAPI *pRelease)(void *);
        MockDMTool itool = { g_mock_tool_vtbl, 0, 0, 0, 0, 1 };
        int unwound = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            (void)((pInsertTool)gvt[4])(graph, &itool, NULL, 0, 0);
            g_armed = 0;
        } else {
            unwound = 1;
        }
        CHECK(unwound && g_exc_code == EX_H12_UNWIND, "R1-3 Graph::InsertTool Init() unwind");
        ((pRemoveTool)gvt[6])(graph, &itool);
        ((pRelease)gvt[2])(graph);
        CHECK(itool.addrefs == 1 && itool.releases == 1,
              "R1-3 Graph::InsertTool leaked ref on Init() unwind (addrefs=%ld releases=%ld)",
              (long)itool.addrefs, (long)itool.releases);
    }

    /* R1-4 (i386): Composer::AutoTransition & Script::SetVariableObject & Segment::SetGraph bad vtable */
    void **comp = NULL;
    hr = CoCreateInstance(&T_CLSID_DMComp, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMComp, (void **)&comp);
    CHECK(hr == S_OK && comp != NULL, "CoCreateInstance(DirectMusicComposer) hr=0x%lx", (unsigned long)hr);
    if (comp) {
        void **cvt = (void **)*comp;
        typedef HRESULT (WINAPI *pAutoTrans)(void *, void *, void *, WORD, DWORD, void *, void **, void **, void **);
        typedef ULONG   (WINAPI *pRelease)(void *);
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pAutoTrans)cvt[6])(comp, &bad_obj, NULL, 0, 0, NULL, NULL, NULL, NULL);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "R1-4 Composer::AutoTransition bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);
        ((pRelease)cvt[2])(comp);
    }

    void **scr = NULL;
    hr = CoCreateInstance(&T_CLSID_DMScript, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMScript, (void **)&scr);
    CHECK(hr == S_OK && scr != NULL, "CoCreateInstance(DirectMusicScript) hr=0x%lx", (unsigned long)hr);
    if (scr) {
        void **rvt = (void **)*scr;
        typedef HRESULT (WINAPI *pSetVarObj)(void *, WCHAR *, void *, void *);
        typedef ULONG   (WINAPI *pRelease)(void *);
        WCHAR vname[] = L"badobj";
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pSetVarObj)rvt[9])(scr, vname, &bad_obj, NULL);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "R1-4 Script::SetVariableObject bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);
        ((pRelease)rvt[2])(scr);
    }

    void **seg = NULL;
    hr = CoCreateInstance(&T_CLSID_DMSeg, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSeg8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "CoCreateInstance(DirectMusicSegment8) hr=0x%lx", (unsigned long)hr);
    if (seg) {
        void **svt = (void **)*seg;
        typedef HRESULT (WINAPI *pInsertTrack)(void *, void *, DWORD);
        typedef HRESULT (WINAPI *pSetGraph)(void *, void *);
        typedef ULONG   (WINAPI *pRelease)(void *);
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pInsertTrack)svt[11])(seg, &bad_obj, 1);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "H12M-13f Segment::InsertTrack bad vtable (av=%d hr=0x%lx)",
              av, (unsigned long)hr);
        av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pSetGraph)svt[15])(seg, &bad_obj);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "R1-4 Segment::SetGraph bad vtable (av=%d hr=0x%lx)",
              av, (unsigned long)hr);
        ((pRelease)svt[2])(seg);
    }
#endif

    /* R1-4 (both arches): DirectMusic8::SetExternalMasterClock & Port::PlayBuffer bad vtable */
    void **dm8 = NULL;
    hr = CoCreateInstance(&T_CLSID_DM8, NULL, CLSCTX_INPROC_SERVER, &T_IID_DM8, (void **)&dm8);
    CHECK(hr == S_OK && dm8 != NULL, "CoCreateInstance(DirectMusic8) hr=0x%lx", (unsigned long)hr);
    if (dm8) {
        void **dvt = (void **)*dm8;
        typedef HRESULT (WINAPI *pCreatePort)(void *, const GUID *, void *, void **, void *);
        typedef HRESULT (WINAPI *pSetDS)(void *, void *, HWND);
        typedef HRESULT (WINAPI *pSetExtClk)(void *, void *);
        typedef ULONG   (WINAPI *pRelease)(void *);
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pSetExtClk)dvt[12])(dm8, &bad_obj);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "R1-4 DirectMusic::SetExternalMasterClock bad vtable (av=%d hr=0x%lx)",
              av, (unsigned long)hr);

        (void)((pSetDS)dvt[11])(dm8, NULL, NULL);
        struct { DWORD dwSize; DWORD dwValidParams; DWORD rest[8]; } pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        void **port = NULL;
        hr = ((pCreatePort)dvt[5])(dm8, &T_CLSID_DMSynth, &pp, (void **)&port, NULL);
        CHECK(hr == S_OK && port != NULL, "DirectMusic::CreatePort hr=0x%lx", (unsigned long)hr);
        if (port) {
            void **pvt = (void **)*port;
            typedef HRESULT (WINAPI *pPlayBuf)(void *, void *);
            av = 0;
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                hr = ((pPlayBuf)pvt[3])(port, &bad_obj);
                g_armed = 0;
            } else {
                av = 1;
            }
            CHECK(!av && hr == E_POINTER, "R1-4 Port::PlayBuffer bad vtable (av=%d hr=0x%lx)",
                  av, (unsigned long)hr);
            ((pRelease)pvt[2])(port);
        }
        ((pRelease)dvt[2])(dm8);
    }

    /* 13e. Loader8::GetObject (DMUS_OBJ_STREAM=0x800), CacheObject, ReleaseObjectByUnknown with bogus vtable */
    void **loader = NULL;
    hr = CoCreateInstance(&T_CLSID_DMLoader, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMLoader8, (void **)&loader);
    CHECK(hr == S_OK && loader != NULL, "CoCreateInstance(DirectMusicLoader8) hr=0x%lx", (unsigned long)hr);
    if (loader) {
        void **lvt = (void **)*loader;
        typedef HRESULT (WINAPI *pGetObject)(void *, T_DMUS_OBJECTDESC *, const GUID *, void **);
        typedef HRESULT (WINAPI *pCacheObject)(void *, void *);
        typedef HRESULT (WINAPI *pReleaseByUnk)(void *, void *);
        typedef ULONG   (WINAPI *pRelease)(void *);
        T_DMUS_OBJECTDESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwValidData = 0x2u /* DMUS_OBJ_CLASS */ | 0x800u /* DMUS_OBJ_STREAM */;
        desc.guidClass = T_CLSID_DMCol;
        desc.pStream = &bad_obj;
        void *out = NULL;
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pGetObject)lvt[3])(loader, &desc, &T_IID_DMCol, &out);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER && out == NULL,
              "H12M-13e Loader::GetObject bad pStream vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);

        av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pCacheObject)lvt[7])(loader, &bad_obj);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER,
              "H12M-13e Loader::CacheObject bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);

        av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pReleaseByUnk)lvt[13])(loader, &bad_obj);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER,
              "H12M-13e Loader::ReleaseObjectByUnknown bad vtable (av=%d hr=0x%lx)", av, (unsigned long)hr);
        ((pRelease)lvt[2])(loader);
    }

    /* 13f. Synth8::SetSynthSink & SynthSink::Init with bogus vtable must return E_POINTER */
    void **synth = NULL;
    hr = CoCreateInstance(&T_CLSID_DMSynth, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSynth8, (void **)&synth);
    CHECK(hr == S_OK && synth != NULL, "CoCreateInstance(DirectMusicSynth8) hr=0x%lx", (unsigned long)hr);
    if (synth) {
        void **yvt = (void **)*synth;
        typedef HRESULT (WINAPI *pSetSink)(void *, void *);
        typedef ULONG   (WINAPI *pRelease)(void *);
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pSetSink)yvt[14])(synth, &bad_obj);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "H12M-13f Synth::SetSynthSink bad vtable (av=%d hr=0x%lx)",
              av, (unsigned long)hr);
        ((pRelease)yvt[2])(synth);
    }

    void **sink = NULL;
    hr = CoCreateInstance(&T_CLSID_DMSink, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSink, (void **)&sink);
    CHECK(hr == S_OK && sink != NULL, "CoCreateInstance(DirectMusicSynthSink) hr=0x%lx", (unsigned long)hr);
    if (sink) {
        void **kvt = (void **)*sink;
        typedef HRESULT (WINAPI *pInit)(void *, void *);
        typedef ULONG   (WINAPI *pRelease)(void *);
        int av = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            hr = ((pInit)kvt[3])(sink, &bad_obj);
            g_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && hr == E_POINTER, "H12M-13f SynthSink::Init bad vtable (av=%d hr=0x%lx)",
              av, (unsigned long)hr);
        ((pRelease)kvt[2])(sink);
    }

    CoUninitialize();
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, h12_veh);

    test_h12m6_avifil32();
    test_h12m7_and_h12m9_msvfw32();
    test_h12m13_dmusic();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_H12_W3C_AVI_DMUS_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H12_W3C_AVI_DMUS_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
