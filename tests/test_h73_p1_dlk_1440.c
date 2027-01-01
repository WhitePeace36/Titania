/*
 * Bug Hunt 73 Domain-1 regression test (H73-DLK-01..05 + P3 notes):
 *   1. H73-DLK-03 (gdiplus.cpp / gdiplus_metafile.cpp):
 *      - GdipCreateBitmapFromStream + GdipDisposeImage where guest IStream::Release()
 *        raises SEH: verifies GpBitmap is deleted & unregistered (gp_obj_unreg +
 *        g_live_imgs->erase) BEFORE guest IStream::Release() runs!
 *      - GdipRecordMetafileStream + GdipDisposeImage where guest IStream::Release()
 *        raises SEH: same post-delete & gp_obj_unreg guarantee!
 *   2. H73-DLK-02 (wldap32.cpp):
 *      - Isolated retire drain (no global TT_RETIRE_DRAIN_HOOK running SSPI/CloseHandle
 *        on unrelated threads) + off-lock session teardown / TerminateThread recovery.
 *   3. H73-DLK-05 (msi_ext.cpp):
 *      - MsiBeginTransactionW / MsiJoinTransaction / MsiEndTransaction off-lock
 *        owner_event close & Transaction release + LastError hygiene.
 *   4. H73-DLK-01 (ddraw.cpp):
 *      - DirectDrawCreate + primary complex flip chain + Flip(DDFLIP_WAIT) loop
 *        without stack-pointer UnwindUndo or leaks.
 *   5. H73-DLK-04 (p2_web_mshtml_classes.cpp):
 *      - MonProtSink via custom registered URL protocol namespace + IPersistMoniker::Load
 *        where guest IInternetProtocolEx::Release() raises SEH: verifies ~MonProtSink()
 *        is host-only and subsequent loads + retired sink drain stay clean.
 *   6. P3 #3 (cabinet.cpp):
 *      - CreateCompressor / CloseCompressor with custom guest Free callback raising SEH:
 *        verifies CompObj is destroyed BEFORE guest Free runs and subsequent calls succeed.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <mshtml.h>
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Custom SEH trap via VEH + setjmp/longjmp ---- */
#define H73_SEH_CODE 0xE0731440u
static jmp_buf g_seh_jb;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_caught = 0;

static LONG CALLBACK h73_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == H73_SEH_CODE &&
        g_seh_tid == GetCurrentThreadId()) {
        g_seh_tid = 0;
        g_seh_caught++;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ==================================================================
 * 1. H73-DLK-03: GDI+ GpBitmap / GpMetafile IStream::Release() SEH
 * ================================================================== */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GpStartupInput_;

typedef int (WINAPI *pGdiplusStartup_t)(ULONG_PTR *, const GpStartupInput_ *, void *);
typedef void (WINAPI *pGdiplusShutdown_t)(ULONG_PTR);
typedef int (WINAPI *pGdipCreateBitmapFromStream_t)(IStream *, void **);
typedef int (WINAPI *pGdipRecordMetafileStream_t)(IStream *, HDC, int, const void *, int, const WCHAR *, void **);
typedef int (WINAPI *pGdipDisposeImage_t)(void *);
typedef int (WINAPI *pGdipSetImagePalette_t)(void *, const void *);
typedef int (WINAPI *pGdipGetImageGraphicsContext_t)(void *, void **);
typedef int (WINAPI *pGdipDeleteGraphics_t)(void *);
typedef int (WINAPI *pGdipCreateBitmapFromScan0_t)(INT, INT, INT, INT, BYTE *, void **);

/* Minimal valid 1x1 24-bpp BMP (58 bytes) */
static const BYTE kBmp1x1[58] = {
    'B','M', 58,0,0,0, 0,0, 0,0, 54,0,0,0,
    40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 24,0,
    0,0,0,0, 4,0,0,0, 0x13,0x0B,0,0, 0x13,0x0B,0,0,
    0,0,0,0, 0,0,0,0,
    0x40, 0x80, 0xC0, 0x00
};

typedef struct {
    IStream iface;
    LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
    volatile int arm_throw_on_release;
    volatile LONG release_calls;
} SehStream;

static HRESULT STDMETHODCALLTYPE ss_qi(IStream *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = This;
        InterlockedIncrement(&((SehStream *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ss_addref(IStream *This)
{
    return (ULONG)InterlockedIncrement(&((SehStream *)This)->refs);
}
static ULONG STDMETHODCALLTYPE ss_release(IStream *This)
{
    SehStream *s = (SehStream *)This;
    LONG r = InterlockedDecrement(&s->refs);
    InterlockedIncrement(&s->release_calls);
    if (s->arm_throw_on_release) {
        s->arm_throw_on_release = 0;
        RaiseException(H73_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE ss_read(IStream *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    SehStream *s = (SehStream *)This;
    ULONG avail = s->pos < s->size ? (s->size - s->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n && pv) memcpy(pv, s->data + s->pos, n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return (n < cb) ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_write(IStream *This, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)This; (void)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_seek(IStream *This, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    SehStream *s = (SehStream *)This;
    LONGLONG base = 0;
    if (dwOrigin == STREAM_SEEK_CUR) base = (LONGLONG)s->pos;
    else if (dwOrigin == STREAM_SEEK_END) base = (LONGLONG)s->size;
    LONGLONG np = base + dlibMove.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)np;
    if (plibNewPosition) plibNewPosition->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_setsize(IStream *This, ULARGE_INTEGER libNewSize) { (void)This; (void)libNewSize; return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_copyto(IStream *This, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *pcbRead, ULARGE_INTEGER *pcbWritten)
{ (void)This; (void)pstm; (void)cb; (void)pcbRead; (void)pcbWritten; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_commit(IStream *This, DWORD grfCommitFlags) { (void)This; (void)grfCommitFlags; return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_revert(IStream *This) { (void)This; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_lock(IStream *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_unlock(IStream *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_stat(IStream *This, STATSTG *pstatstg, DWORD grfStatFlag)
{
    SehStream *s = (SehStream *)This;
    (void)grfStatFlag;
    if (!pstatstg) return STG_E_INVALIDPOINTER;
    memset(pstatstg, 0, sizeof(*pstatstg));
    pstatstg->type = STGTY_STREAM;
    pstatstg->cbSize.QuadPart = s->size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_clone(IStream *This, IStream **ppstm) { (void)This; (void)ppstm; return E_NOTIMPL; }

static IStreamVtbl kSehStreamVtbl = {
    ss_qi, ss_addref, ss_release,
    ss_read, ss_write, ss_seek, ss_setsize,
    ss_copyto, ss_commit, ss_revert,
    ss_lock, ss_unlock, ss_stat, ss_clone
};

static void test_gdiplus_seh_dispose(void)
{
    HMODULE hm = LoadLibraryA("gdiplus.dll");
    CHECK(hm != NULL, "LoadLibraryA(gdiplus.dll) failed (%lu)", GetLastError());
    if (!hm) return;

    pGdiplusStartup_t pStartup = (pGdiplusStartup_t)(void *)GetProcAddress(hm, "GdiplusStartup");
    pGdiplusShutdown_t pShutdown = (pGdiplusShutdown_t)(void *)GetProcAddress(hm, "GdiplusShutdown");
    pGdipCreateBitmapFromStream_t pFromStream = (pGdipCreateBitmapFromStream_t)(void *)GetProcAddress(hm, "GdipCreateBitmapFromStream");
    pGdipRecordMetafileStream_t pRecMeta = (pGdipRecordMetafileStream_t)(void *)GetProcAddress(hm, "GdipRecordMetafileStream");
    pGdipDisposeImage_t pDispose = (pGdipDisposeImage_t)(void *)GetProcAddress(hm, "GdipDisposeImage");
    pGdipSetImagePalette_t pSetPal = (pGdipSetImagePalette_t)(void *)GetProcAddress(hm, "GdipSetImagePalette");
    pGdipGetImageGraphicsContext_t pGetGfx = (pGdipGetImageGraphicsContext_t)(void *)GetProcAddress(hm, "GdipGetImageGraphicsContext");
    pGdipDeleteGraphics_t pDelGfx = (pGdipDeleteGraphics_t)(void *)GetProcAddress(hm, "GdipDeleteGraphics");
    pGdipCreateBitmapFromScan0_t pFromScan0 = (pGdipCreateBitmapFromScan0_t)(void *)GetProcAddress(hm, "GdipCreateBitmapFromScan0");
    CHECK(pStartup && pShutdown && pFromStream && pRecMeta && pDispose && pSetPal && pGetGfx && pDelGfx && pFromScan0,
          "gdiplus exports missing");
    if (!pStartup || !pShutdown || !pFromStream || !pDispose || !pSetPal || !pGetGfx || !pFromScan0) return;

    ULONG_PTR tok = 0;
    GpStartupInput_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    void *veh = AddVectoredExceptionHandler(1, h73_veh);

    /* Subtest 1a: GdipCreateBitmapFromStream + SEH inside IStream::Release() */
    SehStream st;
    memset(&st, 0, sizeof(st));
    st.iface.lpVtbl = &kSehStreamVtbl;
    st.refs = 1;
    st.data = kBmp1x1;
    st.size = sizeof(kBmp1x1);

    void *bmp = NULL;
    int gp = pFromStream(&st.iface, &bmp);
    CHECK(gp == 0 && bmp != NULL, "GdipCreateBitmapFromStream failed (st=%d)", gp);
    if (gp == 0 && bmp) {
        DWORD before = g_seh_caught;
        st.arm_throw_on_release = 1;
        if (!setjmp(g_seh_jb)) {
            g_seh_tid = GetCurrentThreadId();
            pDispose(bmp);
            g_seh_tid = 0;
        }
        CHECK(g_seh_caught == before + 1, "expected SEH unwind inside GdipDisposeImage->IStream::Release");
        /* GpBitmap must already be unregistered from gp_obj_reg AND g_live_imgs! */
        struct { UINT flags; UINT count; DWORD entries[1]; } dummy_pal = { 0, 1, { 0xFF000000u } };
        int st_pal = pSetPal(bmp, &dummy_pal);
        CHECK(st_pal == 2 /* InvalidParameter */, "stale GpBitmap still registered in gp_obj_reg (st=%d)", st_pal);
        int st_dup = pDispose(bmp);
        CHECK(st_dup != 0, "stale GpBitmap still accepted by second GdipDisposeImage (st=%d)", st_dup);
    }

    /* Subtest 1b: GdipRecordMetafileStream + SEH inside IStream::Release() */
    SehStream mst;
    memset(&mst, 0, sizeof(mst));
    mst.iface.lpVtbl = &kSehStreamVtbl;
    mst.refs = 1;
    HDC hdc = CreateCompatibleDC(NULL);
    void *meta = NULL;
    int mgp = pRecMeta(&mst.iface, hdc, 3 /* EmfTypeEmfOnly */, NULL, 2 /* UnitPixel */, NULL, &meta);
    CHECK(mgp == 0 && meta != NULL, "GdipRecordMetafileStream failed (st=%d)", mgp);
    if (mgp == 0 && meta) {
        DWORD before = g_seh_caught;
        mst.arm_throw_on_release = 1;
        if (!setjmp(g_seh_jb)) {
            g_seh_tid = GetCurrentThreadId();
            pDispose(meta);
            g_seh_tid = 0;
        }
        CHECK(g_seh_caught == before + 1, "expected SEH unwind inside metafile GdipDisposeImage->IStream::Release");
        struct { UINT flags; UINT count; DWORD entries[1]; } dummy_pal = { 0, 1, { 0xFF000000u } };
        CHECK(pSetPal(meta, &dummy_pal) == 2 /* InvalidParameter */, "stale GpMetafile still registered in gp_obj_reg");
        int st_dup = pDispose(meta);
        CHECK(st_dup != 0, "stale GpMetafile still accepted by second GdipDisposeImage (st=%d)", st_dup);
    }
    if (hdc) DeleteDC(hdc);

    /* Subsequent normal bitmap creation/graphics/dispose must work cleanly */
    void *bmp2 = NULL;
    CHECK(pFromScan0(4, 4, 16, 0x26200A /* 32bppARGB */, NULL, &bmp2) == 0 && bmp2 != NULL,
          "post-SEH GdipCreateBitmapFromScan0 failed");
    if (bmp2) {
        void *g2 = NULL;
        CHECK(pGetGfx(bmp2, &g2) == 0 && g2 != NULL, "post-SEH GdipGetImageGraphicsContext failed");
        if (g2) pDelGfx(g2);
        CHECK(pDispose(bmp2) == 0, "post-SEH GdipDisposeImage failed");
    }

    RemoveVectoredExceptionHandler(veh);
    pShutdown(tok);
}

/* ==================================================================
 * 2. H73-DLK-02: wldap32 isolated retire drain & off-lock teardown
 * ================================================================== */
typedef void *LDAP_HANDLE;
typedef struct { LONG tv_sec; LONG tv_usec; } LDAP_TV_;
typedef LDAP_HANDLE (__cdecl *p_ldap_initA_t)(char *, ULONG);
typedef ULONG (__cdecl *p_ldap_connect_t)(LDAP_HANDLE, LDAP_TV_ *);
typedef ULONG (__cdecl *p_ldap_unbind_t)(LDAP_HANDLE);
typedef ULONG (__cdecl *p_ldap_startup_t)(void *, HANDLE *);

typedef struct {
    p_ldap_connect_t pConnect;
    LDAP_HANDLE ld;
    HANDLE ready_ev;
} LdapWaitArgs;

static DWORD WINAPI ldap_connect_thread(void *arg)
{
    LdapWaitArgs *a = (LdapWaitArgs *)arg;
    LDAP_TV_ tv = { 30, 0 };
    SetEvent(a->ready_ev);
    a->pConnect(a->ld, &tv);
    return 0;
}

static void run_unrelated_io(void)
{
    for (int i = 0; i < 8; i++) {
        HANDLE r = NULL, w = NULL;
        if (CreatePipe(&r, &w, NULL, 0)) {
            char b = 'z', o = 0;
            DWORD n = 0;
            WriteFile(w, &b, 1, &n, NULL);
            ReadFile(r, &o, 1, &n, NULL);
            CloseHandle(w);
            CloseHandle(r);
        }
    }
}

static void test_wldap32_retire_isolation(void)
{
    HMODULE hm = LoadLibraryA("wldap32.dll");
    CHECK(hm != NULL, "LoadLibraryA(wldap32.dll) failed (%lu)", GetLastError());
    if (!hm) return;

    p_ldap_initA_t pInitA = (p_ldap_initA_t)(void *)GetProcAddress(hm, "ldap_initA");
    p_ldap_connect_t pConnect = (p_ldap_connect_t)(void *)GetProcAddress(hm, "ldap_connect");
    p_ldap_unbind_t pUnbind = (p_ldap_unbind_t)(void *)GetProcAddress(hm, "ldap_unbind");
    p_ldap_startup_t pStartup = (p_ldap_startup_t)(void *)GetProcAddress(hm, "ldap_startup");
    CHECK(pInitA && pConnect && pUnbind && pStartup, "wldap32 exports missing");
    if (!pInitA || !pConnect || !pUnbind || !pStartup) return;

    /* Create a loopback listening socket that accepts TCP connections */
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket failed");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind failed");
    int slen = (int)sizeof(sa);
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname failed");
    CHECK(listen(ls, 4) == 0, "listen failed");
    ULONG port = (ULONG)ntohs(sa.sin_port);

    /* Normal init -> connect -> unbind cycle */
    LDAP_HANDLE ld = pInitA("127.0.0.1", port);
    CHECK(ld != NULL, "ldap_initA failed");
    if (ld) {
        LDAP_TV_ tv = { 2, 0 };
        CHECK(pConnect(ld, &tv) == 0, "ldap_connect failed");
        CHECK(pUnbind(ld) == 0, "ldap_unbind failed");
    }

    /* Terminate a thread holding UnwindSessionRef while unbind drops table ref -> session retired */
    LDAP_HANDLE ld2 = pInitA("127.0.0.1", port);
    CHECK(ld2 != NULL, "ldap_initA(2) failed");
    if (ld2) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        LdapWaitArgs wa = { pConnect, ld2, ev };
        HANDLE th = CreateThread(NULL, 0, ldap_connect_thread, &wa, 0, NULL);
        CHECK(th != NULL, "CreateThread(ldap_connect) failed");
        if (th) {
            WaitForSingleObject(ev, 2000);
            Sleep(5);
            TerminateThread(th, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        CloseHandle(ev);
        pUnbind(ld2);
    }

    /* Unrelated I/O triggers global tt_retire_obj_drain (must stay isolated from wldap32) */
    run_unrelated_io();

    /* Unlocked wldap32 entry points drain retired sessions cleanly */
    HANDLE inst = NULL;
    CHECK(pStartup(NULL, &inst) == 0, "ldap_startup failed");
    LDAP_HANDLE ld3 = pInitA("127.0.0.1", port);
    CHECK(ld3 != NULL, "ldap_initA(3) failed");
    if (ld3) CHECK(pUnbind(ld3) == 0, "ldap_unbind(3) failed");

    closesocket(ls);
    WSACleanup();
}

/* ==================================================================
 * 3. H73-DLK-05: msi_ext MsiBeginTransaction / MsiEndTransaction
 * ================================================================== */
typedef UINT (WINAPI *pMsiBeginTransactionW_t)(LPCWSTR, DWORD, DWORD *, HANDLE *);
typedef UINT (WINAPI *pMsiJoinTransaction_t)(DWORD, DWORD, HANDLE *);
typedef UINT (WINAPI *pMsiEndTransaction_t)(DWORD);
typedef UINT (WINAPI *pMsiCloseHandle_t)(DWORD);

static void test_msi_transactions(void)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL, "LoadLibraryA(msi.dll) failed (%lu)", GetLastError());
    if (!hm) return;

    pMsiBeginTransactionW_t pBegin = (pMsiBeginTransactionW_t)(void *)GetProcAddress(hm, "MsiBeginTransactionW");
    pMsiJoinTransaction_t pJoin = (pMsiJoinTransaction_t)(void *)GetProcAddress(hm, "MsiJoinTransaction");
    pMsiEndTransaction_t pEnd = (pMsiEndTransaction_t)(void *)GetProcAddress(hm, "MsiEndTransaction");
    pMsiCloseHandle_t pClose = (pMsiCloseHandle_t)(void *)GetProcAddress(hm, "MsiCloseHandle");
    CHECK(pBegin && pJoin && pEnd && pClose, "msi transaction exports missing");
    if (!pBegin || !pJoin || !pEnd || !pClose) return;

    for (int i = 0; i < 8; i++) {
        DWORD htx = 0;
        HANDLE hev = NULL, hev2 = NULL;
        UINT rc = pBegin(L"H73Tx", 0, &htx, &hev);
        CHECK(rc == ERROR_SUCCESS && htx != 0 && hev != NULL, "MsiBeginTransactionW failed (%u)", rc);
        if (rc == ERROR_SUCCESS) {
            /* Second begin while active must fail cleanly */
            DWORD htx2 = 0;
            HANDLE hev_bad = NULL;
            CHECK(pBegin(L"H73Tx2", 0, &htx2, &hev_bad) == 1618 /* ERROR_INSTALL_ALREADY_RUNNING */,
                  "duplicate MsiBeginTransactionW should return 1618");
            UINT jrc = pJoin(htx, 0, &hev2);
            CHECK(jrc == ERROR_SUCCESS && hev2 != NULL, "MsiJoinTransaction failed (%u)", jrc);
            UINT erc = pEnd(i & 1); /* alternate ROLLBACK / COMMIT */
            CHECK(erc == ERROR_SUCCESS, "MsiEndTransaction failed (%u)", erc);
            CHECK(pEnd(0) == 1609 /* ERROR_INVALID_HANDLE_STATE */, "double MsiEndTransaction should return 1609");
            if (hev2) CloseHandle(hev2);
            if (hev) CloseHandle(hev);
            pClose(htx);
        }
    }
}

/* ==================================================================
 * 4. H73-DLK-01: ddraw primary Flip
 * ================================================================== */
typedef HRESULT (WINAPI *pDirectDrawCreate_t)(void *, void **, void *);

/* Minimal DirectDraw / DirectDrawSurface vtable layouts (IDirectDraw, IDirectDrawSurface) */
typedef struct { DWORD dwSize; DWORD dwFlags; DWORD dwFourCC; DWORD dwRGBBitCount; DWORD dwR; DWORD dwG; DWORD dwB; DWORD dwA; } DDPIXELFORMAT_;
typedef struct { DWORD dwColorSpaceLowValue; DWORD dwColorSpaceHighValue; } DDCOLORKEY_;
typedef struct { DWORD dwCaps; } DDSCAPS_;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount;
    DWORD dwMipMapCount;
    DWORD dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DDCOLORKEY_ ckDestOverlay, ckDestBlt, ckSrcOverlay, ckSrcBlt;
    DDPIXELFORMAT_ ddpfPixelFormat;
    DDSCAPS_ ddsCaps;
} DDSURFACEDESC_;

typedef struct IDD_ IDD_;
typedef struct IDDS_ IDDS_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDD_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDD_ *);
    ULONG   (WINAPI *Release)(IDD_ *);
    HRESULT (WINAPI *Compact)(IDD_ *);
    HRESULT (WINAPI *CreateClipper)(IDD_ *, DWORD, void **, void *);
    HRESULT (WINAPI *CreatePalette)(IDD_ *, DWORD, void *, void **, void *);
    HRESULT (WINAPI *CreateSurface)(IDD_ *, DDSURFACEDESC_ *, IDDS_ **, void *);
    HRESULT (WINAPI *DuplicateSurface)(IDD_ *, IDDS_ *, IDDS_ **);
    HRESULT (WINAPI *EnumDisplayModes)(IDD_ *, DWORD, DDSURFACEDESC_ *, void *, void *);
    HRESULT (WINAPI *EnumSurfaces)(IDD_ *, DWORD, DDSURFACEDESC_ *, void *, void *);
    HRESULT (WINAPI *FlipToGDISurface)(IDD_ *);
    HRESULT (WINAPI *GetCaps)(IDD_ *, void *, void *);
    HRESULT (WINAPI *GetDisplayMode)(IDD_ *, DDSURFACEDESC_ *);
    HRESULT (WINAPI *GetFourCCCodes)(IDD_ *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetGDISurface)(IDD_ *, IDDS_ **);
    HRESULT (WINAPI *GetMonitorFrequency)(IDD_ *, DWORD *);
    HRESULT (WINAPI *GetScanLine)(IDD_ *, DWORD *);
    HRESULT (WINAPI *GetVerticalBlankStatus)(IDD_ *, BOOL *);
    HRESULT (WINAPI *Initialize)(IDD_ *, void *);
    HRESULT (WINAPI *RestoreDisplayMode)(IDD_ *);
    HRESULT (WINAPI *SetCooperativeLevel)(IDD_ *, HWND, DWORD);
    HRESULT (WINAPI *SetDisplayMode)(IDD_ *, DWORD, DWORD, DWORD);
} IDD_Vtbl_;
struct IDD_ { IDD_Vtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDDS_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDDS_ *);
    ULONG   (WINAPI *Release)(IDDS_ *);
    void *m3, *m4, *m5, *m6, *m7, *m8, *m9, *m10;
    HRESULT (WINAPI *Flip)(IDDS_ *, IDDS_ *, DWORD);
} IDDS_Vtbl_;
struct IDDS_ { IDDS_Vtbl_ *lpVtbl; };

static void test_ddraw_flip(void)
{
    HMODULE hm = LoadLibraryA("ddraw.dll");
    CHECK(hm != NULL, "LoadLibraryA(ddraw.dll) failed (%lu)", GetLastError());
    if (!hm) return;

    pDirectDrawCreate_t pCreate = (pDirectDrawCreate_t)(void *)GetProcAddress(hm, "DirectDrawCreate");
    CHECK(pCreate != NULL, "DirectDrawCreate missing");
    if (!pCreate) return;

    HWND hwnd = CreateWindowExA(0, "STATIC", "h73dd", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA failed");

    IDD_ *dd = NULL;
    HRESULT hr = pCreate(NULL, (void **)&dd, NULL);
    CHECK(SUCCEEDED(hr) && dd != NULL, "DirectDrawCreate failed (hr=0x%08lx)", (unsigned long)hr);
    if (SUCCEEDED(hr) && dd) {
        /* DDSCL_EXCLUSIVE (0x10) | DDSCL_FULLSCREEN (0x01) */
        hr = dd->lpVtbl->SetCooperativeLevel(dd, hwnd, 0x11u);
        CHECK(SUCCEEDED(hr), "SetCooperativeLevel(EXCLUSIVE|FULLSCREEN) failed (hr=0x%08lx)", (unsigned long)hr);
        DDSURFACEDESC_ desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        /* DDSD_CAPS (0x1) | DDSD_BACKBUFFERCOUNT (0x20) */
        desc.dwFlags = 0x21u;
        desc.dwBackBufferCount = 1;
        /* DDSCAPS_PRIMARYSURFACE (0x200) | DDSCAPS_FLIP (0x10) | DDSCAPS_COMPLEX (0x08) */
        desc.ddsCaps.dwCaps = 0x218u;
        IDDS_ *prim = NULL;
        hr = dd->lpVtbl->CreateSurface(dd, &desc, &prim, NULL);
        CHECK(SUCCEEDED(hr) && prim != NULL, "CreateSurface(primary flip chain) failed (hr=0x%08lx)", (unsigned long)hr);
        if (SUCCEEDED(hr) && prim) {
            /* Rapid consecutive Flip(DDFLIP_WAIT=1) calls exercise the vblank wait path */
            for (int i = 0; i < 4; i++) {
                hr = prim->lpVtbl->Flip(prim, NULL, 1u /* DDFLIP_WAIT */);
                CHECK(SUCCEEDED(hr), "Flip(%d) failed (hr=0x%08lx)", i, (unsigned long)hr);
            }
            prim->lpVtbl->Release(prim);
        }
        dd->lpVtbl->Release(dd);
    }
    if (hwnd) DestroyWindow(hwnd);
}

/* ==================================================================
 * 5. H73-DLK-04: p2_web_mshtml_classes MonProtSink guest Release SEH
 * ================================================================== */
DEFINE_GUID(CLSID_H73Proto, 0x73144001, 0x1440, 0x4730, 0x90,0x73, 0x14,0x40,0x00,0x00,0x00,0x01);
DEFINE_GUID(CLSID_HTMLDoc_H73, 0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13);

typedef struct {
    IInternetProtocolEx iface;
    LONG refs;
    int throw_on_detach;
    int started;
    int read_done;
} H73Proto;

static volatile int g_proto_throw_next = 0;
static volatile LONG g_proto_destroyed = 0;

static HRESULT STDMETHODCALLTYPE hp_qi(IInternetProtocolEx *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolRoot) ||
        IsEqualIID(riid, &IID_IInternetProtocol) || IsEqualIID(riid, &IID_IInternetProtocolEx)) {
        *ppv = This;
        InterlockedIncrement(&((H73Proto *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hp_addref(IInternetProtocolEx *This)
{
    return (ULONG)InterlockedIncrement(&((H73Proto *)This)->refs);
}
static ULONG STDMETHODCALLTYPE hp_release(IInternetProtocolEx *This)
{
    H73Proto *p = (H73Proto *)This;
    LONG r = InterlockedDecrement(&p->refs);
    if (p->throw_on_detach && p->started) {
        /* Raising SEH inside MonProtSink::detach_proto() / destroy() */
        p->throw_on_detach = 0;
        RaiseException(H73_SEH_CODE, 0, 0, NULL);
    }
    if (r == 0) {
        InterlockedIncrement(&g_proto_destroyed);
        free(p);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE hp_start(IInternetProtocolEx *This, LPCWSTR szUrl, IInternetProtocolSink *pSink,
                                          IInternetBindInfo *pBI, DWORD grfPI, HANDLE_PTR dwReserved)
{
    H73Proto *p = (H73Proto *)This;
    (void)szUrl; (void)pBI; (void)grfPI; (void)dwReserved;
    p->started = 1;
    if (pSink) {
        IInternetProtocolSink_ReportData(pSink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION | BSCF_DATAFULLYAVAILABLE, 28, 28);
        IInternetProtocolSink_ReportResult(pSink, S_OK, 0, NULL);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hp_continue(IInternetProtocolEx *This, PROTOCOLDATA *pd) { (void)This; (void)pd; return S_OK; }
static HRESULT STDMETHODCALLTYPE hp_abort(IInternetProtocolEx *This, HRESULT hr, DWORD opt) { (void)This; (void)hr; (void)opt; return S_OK; }
static HRESULT STDMETHODCALLTYPE hp_terminate(IInternetProtocolEx *This, DWORD opt) { (void)This; (void)opt; return S_OK; }
static HRESULT STDMETHODCALLTYPE hp_suspend(IInternetProtocolEx *This) { (void)This; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hp_resume(IInternetProtocolEx *This) { (void)This; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hp_read(IInternetProtocolEx *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    H73Proto *p = (H73Proto *)This;
    static const char kHtml[] = "<html><body>ok</body></html>";
    if (p->read_done) {
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    p->read_done = 1;
    ULONG n = (ULONG)(sizeof(kHtml) - 1);
    if (n > cb) n = cb;
    if (pv && n) memcpy(pv, kHtml, n);
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hp_seek(IInternetProtocolEx *This, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np)
{ (void)This; (void)m; (void)o; (void)np; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hp_lockreq(IInternetProtocolEx *This, DWORD opt) { (void)This; (void)opt; return S_OK; }
static HRESULT STDMETHODCALLTYPE hp_unlockreq(IInternetProtocolEx *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE hp_startex(IInternetProtocolEx *This, IUri *pUri, IInternetProtocolSink *pSink,
                                            IInternetBindInfo *pBI, DWORD grfPI, HANDLE_PTR dwReserved)
{
    (void)pUri;
    return hp_start(This, L"http://h73.test/doc.html", pSink, pBI, grfPI, dwReserved);
}

static IInternetProtocolExVtbl kH73ProtoVtbl = {
    hp_qi, hp_addref, hp_release,
    hp_start, hp_continue, hp_abort, hp_terminate, hp_suspend, hp_resume,
    hp_read, hp_seek, hp_lockreq, hp_unlockreq, hp_startex
};

typedef struct {
    IClassFactory iface;
} H73CF;
static HRESULT STDMETHODCALLTYPE cf_qi(IClassFactory *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) { *ppv = This; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cf_addref(IClassFactory *This) { (void)This; return 2; }
static ULONG STDMETHODCALLTYPE cf_release(IClassFactory *This) { (void)This; return 1; }
static HRESULT STDMETHODCALLTYPE cf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)This;
    if (outer) return CLASS_E_NOAGGREGATION;
    H73Proto *p = (H73Proto *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->iface.lpVtbl = &kH73ProtoVtbl;
    p->refs = 1;
    p->throw_on_detach = g_proto_throw_next;
    HRESULT hr = hp_qi(&p->iface, riid, ppv);
    hp_release(&p->iface);
    return hr;
}
static HRESULT STDMETHODCALLTYPE cf_lock(IClassFactory *This, BOOL fLock) { (void)This; (void)fLock; return S_OK; }
static IClassFactoryVtbl kH73CFVtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static H73CF g_h73_cf = { { &kH73CFVtbl } };

static void test_mshtml_monprotsink_seh(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx failed (0x%08lx)", (unsigned long)hr);

    IInternetSession *sess = NULL;
    hr = CoInternetGetSession(0, &sess, 0);
    CHECK(SUCCEEDED(hr) && sess != NULL, "CoInternetGetSession failed (0x%08lx)", (unsigned long)hr);
    if (!SUCCEEDED(hr) || !sess) return;

    hr = IInternetSession_RegisterNameSpace(sess, &g_h73_cf.iface, &CLSID_H73Proto, L"http", 0, NULL, 0);
    CHECK(SUCCEEDED(hr), "RegisterNameSpace failed (0x%08lx)", (unsigned long)hr);

    IMoniker *mk = NULL;
    hr = CreateURLMonikerEx(NULL, L"http://h73.test/doc.html", &mk, URL_MK_UNIFORM);
    CHECK(SUCCEEDED(hr) && mk != NULL, "CreateURLMonikerEx failed (0x%08lx)", (unsigned long)hr);

    IUnknown *doc = NULL;
    hr = CoCreateInstance(&CLSID_HTMLDoc_H73, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) failed (0x%08lx)", (unsigned long)hr);

    IPersistMoniker *pm = NULL;
    if (doc) {
        hr = IUnknown_QueryInterface(doc, &IID_IPersistMoniker, (void **)&pm);
        CHECK(SUCCEEDED(hr) && pm != NULL, "QI(IPersistMoniker) failed (0x%08lx)", (unsigned long)hr);
    }

    if (pm && mk) {
        void *veh = AddVectoredExceptionHandler(1, h73_veh);
        DWORD before = g_seh_caught;
        g_proto_throw_next = 1;
        if (!setjmp(g_seh_jb)) {
            g_seh_tid = GetCurrentThreadId();
            IPersistMoniker_Load(pm, TRUE, mk, NULL, 0);
            g_seh_tid = 0;
        }
        CHECK(g_seh_caught == before + 1, "expected SEH unwind inside MonProtSink proto_->Release()");
        RemoveVectoredExceptionHandler(veh);

        /* Follow-up clean Load must succeed with zero deadlock or corruption */
        g_proto_throw_next = 0;
        hr = IPersistMoniker_Load(pm, TRUE, mk, NULL, 0);
        CHECK(SUCCEEDED(hr), "post-SEH IPersistMoniker::Load failed (0x%08lx)", (unsigned long)hr);
    }

    if (pm) IPersistMoniker_Release(pm);
    if (doc) IUnknown_Release(doc);
    if (mk) IMoniker_Release(mk);
    IInternetSession_UnregisterNameSpace(sess, &g_h73_cf.iface, L"http");
    IInternetSession_Release(sess);
    CoUninitialize();
}

/* ==================================================================
 * 6. P3 #3: cabinet.dll CompObj post-delete guest Free callback SEH
 * ================================================================== */
typedef struct {
    void *(WINAPI *Allocate)(void *ctx, SIZE_T size);
    void  (WINAPI *Free)(void *ctx, void *addr);
    void  *UserContext;
} COMP_ALLOC_ROUTINES_;

typedef BOOL (WINAPI *pCreateCompressor_t)(DWORD, const COMP_ALLOC_ROUTINES_ *, void **);
typedef BOOL (WINAPI *pCloseCompressor_t)(void *);

static volatile int g_comp_free_throw = 0;
static volatile LONG g_comp_free_calls = 0;

static void *WINAPI comp_alloc_cb(void *ctx, SIZE_T sz)
{
    (void)ctx;
    return malloc(sz ? sz : 1);
}
static void WINAPI comp_free_cb(void *ctx, void *addr)
{
    (void)ctx;
    free(addr);
    InterlockedIncrement(&g_comp_free_calls);
    if (g_comp_free_throw) {
        g_comp_free_throw = 0;
        RaiseException(H73_SEH_CODE, 0, 0, NULL);
    }
}

static void test_cabinet_compobj_seh(void)
{
    HMODULE hm = LoadLibraryA("cabinet.dll");
    CHECK(hm != NULL, "LoadLibraryA(cabinet.dll) failed (%lu)", GetLastError());
    if (!hm) return;

    pCreateCompressor_t pCreate = (pCreateCompressor_t)(void *)GetProcAddress(hm, "CreateCompressor");
    pCloseCompressor_t pClose = (pCloseCompressor_t)(void *)GetProcAddress(hm, "CloseCompressor");
    CHECK(pCreate && pClose, "cabinet CreateCompressor/CloseCompressor missing");
    if (!pCreate || !pClose) return;

    COMP_ALLOC_ROUTINES_ ar = { comp_alloc_cb, comp_free_cb, NULL };
    void *h = NULL;
    CHECK(pCreate(2 /* COMPRESS_ALGORITHM_MSZIP */, &ar, &h) && h != NULL, "CreateCompressor failed");
    if (h) {
        void *veh = AddVectoredExceptionHandler(1, h73_veh);
        DWORD before = g_seh_caught;
        g_comp_free_throw = 1;
        if (!setjmp(g_seh_jb)) {
            g_seh_tid = GetCurrentThreadId();
            pClose(h);
            g_seh_tid = 0;
        }
        CHECK(g_seh_caught == before + 1, "expected SEH inside CompObj guest Free callback");
        RemoveVectoredExceptionHandler(veh);
        CHECK(!pClose(h), "second CloseCompressor on freed handle should fail");
    }

    /* Post-SEH create/close must succeed cleanly */
    void *h2 = NULL;
    CHECK(pCreate(2, &ar, &h2) && h2 != NULL, "post-SEH CreateCompressor failed");
    if (h2) CHECK(pClose(h2), "post-SEH CloseCompressor failed");
}

int main(void)
{
    test_gdiplus_seh_dispose();
    test_wldap32_retire_isolation();
    test_msi_transactions();
    test_ddraw_flip();
    test_mshtml_monprotsink_seh();
    test_cabinet_compobj_seh();

    if (g_fails == 0) {
        printf("TEST_H73_P1_DLK_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H73_P1_DLK_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
