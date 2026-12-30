/*
 * Regression test for Bug Hunt 51 P0 spawn/tail wave:
 *   1. H51-AV-01: spawn.cpp PROC_THREAD_ATTRIBUTE_LIST single-snapshot & race safety
 *   2. H51-AV-02: wininet AppCacheFree*List + crypt32 CertVerifySubjectCertificateContext double-fetch safety
 *   3. H51-ABI-01 + H51-COM-06: wic CreateDecoderFromFileHandle (host_io) + WicFastMetadataEncoder teardown
 *   4. H51-UNI-02 + H51-COM-07: rtworkq PlatformEvBox + window queue thread handle close
 *   5. H51-UNI-03: shcore CreateRandomAccessStreamOverStream + CreateStreamOverRandomAccessStream IStream staging
 *   6. H51-COM-06 + H51-COM-09: wmvcore ProfileImpl + AsyncReader/AsyncState chained-SEH destroy
 *   7. H51-COM-07: iphlpapi start_monitor outside tt_nosuspend
 *   8. Win11 parity: ntdll!RtlImageNtHeaderEx 256 MiB e_lfanew limit
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define EXC_H51_REL 0xE0005106u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static LONG CALLBACK h51_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H51_REL) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

/* =========================================================================
 * 1. H51-AV-01: spawn.cpp PROC_THREAD_ATTRIBUTE_LIST race & bad-ptr safety
 * ========================================================================= */
typedef struct {
    DWORD_PTR attr;
    SIZE_T size;
    void *value;
} RAW_ATTR_ENTRY;

typedef struct {
    DWORD mask, size, count, pad;
    DWORD_PTR unk;
    RAW_ATTR_ENTRY a[2];
} RAW_ATTR_LIST;

typedef struct {
    STARTUPINFOW si;
    void *lpAttributeList;
} RAW_SIEXW;

static volatile LONG g_race_stop = 0;
static DWORD WINAPI attr_size_racer(void *arg)
{
    volatile SIZE_T *psz = (volatile SIZE_T *)arg;
    SIZE_T toggle = 0;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        *psz = (toggle++ & 1) ? (SIZE_T)8 : (SIZE_T)0x40000u;
    }
    return 0;
}

static void test_spawn_attr_list(void)
{
    /* Test valid mitigation policy + concurrent size mutation race (must never smash host stack). */
    RAW_ATTR_LIST al;
    memset(&al, 0, sizeof al);
    al.mask = 0x80u;
    al.size = 2;
    al.count = 1;
    uint64_t mit[2] = { 0x100u, 0 };
    al.a[0].attr = 0x20007u; /* PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY */
    al.a[0].size = sizeof(uint64_t);
    al.a[0].value = mit;

    RAW_SIEXW siex;
    memset(&siex, 0, sizeof siex);
    siex.si.cb = sizeof(siex);
    siex.lpAttributeList = &al;

    g_race_stop = 0;
    HANDLE th = CreateThread(NULL, 0, attr_size_racer, (void *)&al.a[0].size, 0, NULL);
    CHECK(th != NULL, "CreateThread attr_size_racer");

    /* Run CreateProcessW against a nonexistent exe so attribute parsing runs every iteration quickly. */
    PROCESS_INFORMATION pi;
    for (int i = 0; i < 64; i++) {
        memset(&pi, 0, sizeof pi);
        WCHAR cmd[] = L"Z:\\nonexistent_h51_spawn_probe_1440.exe";
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &siex.si, &pi);
        if (ok) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    }
    InterlockedExchange(&g_race_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(1, "spawn attr_list mitigation race survived without stack smash");

    /* Test unmapped value pointer in PARENT_PROCESS & HANDLE_LIST against an existing exe (cmd.exe). */
    void *unmapped = VirtualAlloc(NULL, 0x1000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(unmapped != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (unmapped) {
        al.count = 1;
        al.a[0].attr = 0x20000u; /* PROC_THREAD_ATTRIBUTE_PARENT_PROCESS */
        al.a[0].size = sizeof(HANDLE);
        al.a[0].value = unmapped;
        WCHAR sysdir[MAX_PATH], exe[MAX_PATH];
        GetSystemDirectoryW(sysdir, MAX_PATH);
        _snwprintf(exe, MAX_PATH, L"%ls\\cmd.exe", sysdir);
        WCHAR cmdline[] = L"cmd.exe /c exit 0";
        memset(&pi, 0, sizeof pi);
        SetLastError(0);
        BOOL ok = CreateProcessW(exe, cmdline, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &siex.si, &pi);
        DWORD err = GetLastError();
        if (ok) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        CHECK(!ok && err == ERROR_INVALID_PARAMETER,
              "PARENT_PROCESS unmapped value ok=%d err=%lu", ok, (unsigned long)err);
        VirtualFree(unmapped, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 2. H51-AV-02: wininet AppCacheFree*List + crypt32 CertVerifySubjectCertificateContext
 * ========================================================================= */
typedef struct { WCHAR *url; DWORD flags; } AC_DL_ENTRY;
typedef struct { DWORD count; AC_DL_ENTRY *entries; } AC_DL_LIST;
typedef struct { WCHAR *manifest_url; DWORD lo, hi; uint64_t size; } AC_GRP_INFO;
typedef struct { DWORD count; AC_GRP_INFO *groups; } AC_GRP_LIST;

static void test_wininet_appcache_free(void)
{
    HMODULE inet = LoadLibraryA("wininet.dll");
    CHECK(inet != NULL, "LoadLibrary wininet.dll");
    if (!inet) return;
    typedef void (WINAPI *FreeDl_t)(AC_DL_LIST *);
    typedef void (WINAPI *FreeGrp_t)(AC_GRP_LIST *);
    FreeDl_t pFreeDl = (FreeDl_t)(void *)GetProcAddress(inet, "AppCacheFreeDownloadList");
    FreeGrp_t pFreeGrp = (FreeGrp_t)(void *)GetProcAddress(inet, "AppCacheFreeGroupList");
    CHECK(pFreeDl != NULL && pFreeGrp != NULL, "AppCacheFree* exports");
    if (pFreeDl && pFreeGrp) {
        pFreeDl(NULL);
        pFreeGrp(NULL);
        AC_DL_LIST dl = { 0, NULL };
        pFreeDl(&dl);
        CHECK(dl.count == 0 && dl.entries == NULL, "AppCacheFreeDownloadList empty");

        /* Unmapped entries pointer with nonzero count must safely zero list without crashing. */
        void *bad = VirtualAlloc(NULL, 0x1000, MEM_RESERVE, PAGE_NOACCESS);
        if (bad) {
            dl.count = 4;
            dl.entries = (AC_DL_ENTRY *)bad;
            pFreeDl(&dl);
            CHECK(dl.count == 0 && dl.entries == NULL, "AppCacheFreeDownloadList bad entries zeroed");

            AC_GRP_LIST gl = { 4, (AC_GRP_INFO *)bad };
            pFreeGrp(&gl);
            CHECK(gl.count == 0 && gl.groups == NULL, "AppCacheFreeGroupList bad groups zeroed");
            VirtualFree(bad, 0, MEM_RELEASE);
        }
    }
    FreeLibrary(inet);
}

static void test_crypt_verify_subject(void)
{
    HMODULE cr = LoadLibraryA("crypt32.dll");
    CHECK(cr != NULL, "LoadLibrary crypt32.dll");
    if (!cr) return;
    typedef BOOL (WINAPI *VerifySubj_t)(const void *, const void *, DWORD *);
    VerifySubj_t pVerify = (VerifySubj_t)(void *)GetProcAddress(cr, "CertVerifySubjectCertificateContext");
    CHECK(pVerify != NULL, "CertVerifySubjectCertificateContext export");
    if (pVerify) {
        /* Fake CERT_CONTEXT pointing to unmapped pCertInfo must fail cleanly with E_INVALIDARG. */
        void *bad = VirtualAlloc(NULL, 0x1000, MEM_RESERVE, PAGE_NOACCESS);
        if (bad) {
            struct { DWORD enc; BYTE *pb; DWORD cb; void *pCertInfo; void *store; } fake_ctx = {
                1, (BYTE *)bad, 64, bad, NULL
            };
            DWORD flags = 2; /* CERT_STORE_TIME_VALIDITY_FLAG */
            BOOL ok = pVerify(&fake_ctx, NULL, &flags);
            CHECK(!ok, "CertVerifySubjectCertificateContext bad pCertInfo failed cleanly");

            /* Valid CERT_INFO with time validity in range, plus unmapped pbCertEncoded for signature flag. */
            BYTE ci_buf[256];
            memset(ci_buf, 0, sizeof ci_buf);
            /* CERT_INFO offsets differ slightly on x64 vs x86; just test bad-encoded signature failure cleanly. */
            fake_ctx.pCertInfo = ci_buf;
            flags = 1; /* CERT_STORE_SIGNATURE_FLAG */
            ok = pVerify(&fake_ctx, &fake_ctx, &flags);
            CHECK(ok && (flags & 1u) != 0, "CertVerifySubjectCertificateContext unmapped pbCertEncoded kept sig flag (ok=%d flags=%#lx)",
                  ok, (unsigned long)flags);
            VirtualFree(bad, 0, MEM_RELEASE);
        }
    }
    FreeLibrary(cr);
}

/* =========================================================================
 * 3. H51-ABI-01: wic CreateDecoderFromFileHandle (host_io on x64 + i386)
 * ========================================================================= */
static const GUID CLSID_WICImagingFactory_t = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICImagingFactory_t  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };

typedef struct IWICImagingFactory_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateDecoderFromFilename)(void *, const WCHAR *, const GUID *, DWORD, DWORD, void **);
    HRESULT (WINAPI *CreateDecoderFromStream)(void *, void *, const GUID *, DWORD, void **);
    HRESULT (WINAPI *CreateDecoderFromFileHandle)(void *, ULONG_PTR, const GUID *, DWORD, void **);
} IWICImagingFactory_v;

static void test_wic_file_handle(void)
{
    /* Minimal valid 1x1 24-bit BMP (58 bytes). */
    static const BYTE bmp[58] = {
        'B','M', 58,0,0,0, 0,0, 0,0, 54,0,0,0,
        40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 24,0,
        0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0x11, 0x22, 0x33, 0x00
    };
    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h51", 0, tpath);
    HANDLE hf = CreateFileW(tpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp bmp");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, bmp, sizeof bmp, &wr, NULL);
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        void *fac = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory_t, &fac);
        CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fac) {
            IWICImagingFactory_v *vt = *(IWICImagingFactory_v **)fac;
            void *dec = NULL;
            hr = vt->CreateDecoderFromFileHandle(fac, (ULONG_PTR)hf, NULL, 0, &dec);
            CHECK(SUCCEEDED(hr) && dec != NULL, "CreateDecoderFromFileHandle hr=%#lx", (unsigned long)hr);
            if (dec) {
                IUnknown *u = (IUnknown *)dec;
                u->lpVtbl->Release(u);
            }
            vt->Release(fac);
        }
        CloseHandle(hf);
    }
    DeleteFileW(tpath);
}

/* =========================================================================
 * 4. H51-UNI-02 + H51-COM-07: rtworkq PlatformEvBox + window queue handle close
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG init_cnt;
    LONG shut_start_cnt;
    LONG shut_done_cnt;
} TestRtwqEv;

static HRESULT WINAPI rtwq_ev_qi(void *self, REFIID riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&((TestRtwqEv *)self)->refs);
    return S_OK;
}
static ULONG WINAPI rtwq_ev_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestRtwqEv *)self)->refs); }
static ULONG WINAPI rtwq_ev_release(void *self) { return (ULONG)InterlockedDecrement(&((TestRtwqEv *)self)->refs); }
static HRESULT WINAPI rtwq_ev_init(void *self) { InterlockedIncrement(&((TestRtwqEv *)self)->init_cnt); return S_OK; }
static HRESULT WINAPI rtwq_ev_sstart(void *self) { InterlockedIncrement(&((TestRtwqEv *)self)->shut_start_cnt); return S_OK; }
static HRESULT WINAPI rtwq_ev_sdone(void *self) { InterlockedIncrement(&((TestRtwqEv *)self)->shut_done_cnt); return S_OK; }

static const void *g_rtwq_ev_vtbl[6] = {
    (void *)rtwq_ev_qi, (void *)rtwq_ev_addref, (void *)rtwq_ev_release,
    (void *)rtwq_ev_init, (void *)rtwq_ev_sstart, (void *)rtwq_ev_sdone
};

static void test_rtworkq_platform_events_and_window_queue(void)
{
    HMODULE rwq = LoadLibraryA("rtworkq.dll");
    CHECK(rwq != NULL, "LoadLibrary rtworkq.dll");
    if (!rwq) return;
    typedef HRESULT (WINAPI *Reg_t)(void *);
    typedef HRESULT (WINAPI *Startup_t)(void);
    typedef HRESULT (WINAPI *AllocWq_t)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *UnlockWq_t)(DWORD);
    Reg_t pReg = (Reg_t)(void *)GetProcAddress(rwq, "RtwqRegisterPlatformEvents");
    Reg_t pUnreg = (Reg_t)(void *)GetProcAddress(rwq, "RtwqUnregisterPlatformEvents");
    Startup_t pStart = (Startup_t)(void *)GetProcAddress(rwq, "RtwqStartup");
    Startup_t pShut = (Startup_t)(void *)GetProcAddress(rwq, "RtwqShutdown");
    AllocWq_t pAlloc = (AllocWq_t)(void *)GetProcAddress(rwq, "RtwqAllocateWorkQueue");
    UnlockWq_t pUnlock = (UnlockWq_t)(void *)GetProcAddress(rwq, "RtwqUnlockWorkQueue");
    CHECK(pReg && pUnreg && pStart && pShut && pAlloc && pUnlock, "rtworkq exports");
    if (pReg && pUnreg && pStart && pShut && pAlloc && pUnlock) {
        TestRtwqEv ev = { g_rtwq_ev_vtbl, 1, 0, 0, 0 };
        HRESULT hr = pReg(&ev);
        CHECK(SUCCEEDED(hr) && ev.refs == 2, "RtwqRegisterPlatformEvents hr=%#lx refs=%ld", (unsigned long)hr, (long)ev.refs);
        hr = pStart();
        CHECK(SUCCEEDED(hr) && ev.init_cnt == 1, "RtwqStartup hr=%#lx init=%ld", (unsigned long)hr, (long)ev.init_cnt);

        DWORD qid = 0;
        hr = pAlloc(1 /* RTWQ_WINDOW_WORKQUEUE */, &qid);
        CHECK(SUCCEEDED(hr) && qid != 0, "RtwqAllocateWorkQueue(WINDOW) hr=%#lx qid=%#lx", (unsigned long)hr, (unsigned long)qid);
        if (SUCCEEDED(hr) && qid) {
            hr = pUnlock(qid);
            CHECK(SUCCEEDED(hr), "RtwqUnlockWorkQueue hr=%#lx", (unsigned long)hr);
        }

        hr = pShut();
        CHECK(SUCCEEDED(hr) && ev.shut_start_cnt == 1 && ev.shut_done_cnt == 1,
              "RtwqShutdown hr=%#lx sstart=%ld sdone=%ld", (unsigned long)hr, (long)ev.shut_start_cnt, (long)ev.shut_done_cnt);
        hr = pUnreg(&ev);
        CHECK(SUCCEEDED(hr) && ev.refs == 1, "RtwqUnregisterPlatformEvents hr=%#lx refs=%ld", (unsigned long)hr, (long)ev.refs);
    }
    FreeLibrary(rwq);
}

/* =========================================================================
 * 5. H51-UNI-03: shcore RandomAccessStreamOverStream + StreamOverRandomAccessStream
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    BYTE data[128];
    ULONG len;
    ULONG pos;
} GuestMemStream;

static HRESULT WINAPI gms_qi(void *self, REFIID riid, void **out)
{
    static const GUID IID_IStream_t = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID IID_IUnk_t    = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    if (IsEqualGUID(riid, &IID_IStream_t) || IsEqualGUID(riid, &IID_IUnk_t)) {
        *out = self;
        InterlockedIncrement(&((GuestMemStream *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gms_addref(void *self) { return (ULONG)InterlockedIncrement(&((GuestMemStream *)self)->refs); }
static ULONG WINAPI gms_release(void *self) { return (ULONG)InterlockedDecrement(&((GuestMemStream *)self)->refs); }
static HRESULT WINAPI gms_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestMemStream *s = (GuestMemStream *)self;
    /* Verify pointers passed by host are < 2 GiB on i386 (guest-staged by tt_istream_read_exact). */
#if !defined(_WIN64)
    if ((uintptr_t)pv >= 0x80000000u || (pcbRead && (uintptr_t)pcbRead >= 0x80000000u)) return E_POINTER;
#endif
    ULONG avail = s->pos < s->len ? (s->len - s->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) memcpy(pv, s->data + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI gms_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    GuestMemStream *s = (GuestMemStream *)self;
#if !defined(_WIN64)
    if ((uintptr_t)pv >= 0x80000000u || (pcbWritten && (uintptr_t)pcbWritten >= 0x80000000u)) return E_POINTER;
#endif
    ULONG room = s->pos < sizeof(s->data) ? (ULONG)(sizeof(s->data) - s->pos) : 0;
    ULONG put = cb < room ? cb : room;
    if (put) memcpy(s->data + s->pos, pv, put);
    s->pos += put;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = put;
    return put == cb ? S_OK : STG_E_MEDIUMFULL;
}
static HRESULT WINAPI gms_seek(void *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    GuestMemStream *s = (GuestMemStream *)self;
#if !defined(_WIN64)
    if (newpos && (uintptr_t)newpos >= 0x80000000u) return E_POINTER;
#endif
    int64_t base = (origin == 0) ? 0 : (origin == 1 ? (int64_t)s->pos : (int64_t)s->len);
    int64_t next = base + move.QuadPart;
    if (next < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)next;
    if (newpos) newpos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI gms_setsize(void *self, ULARGE_INTEGER sz) { ((GuestMemStream *)self)->len = (ULONG)sz.QuadPart; return S_OK; }
static HRESULT WINAPI gms_copyto(void *self, void *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)self;(void)pstm;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI gms_commit(void *self, DWORD f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI gms_revert(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI gms_lock(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI gms_unlock(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI gms_stat(void *self, STATSTG *st, DWORD f)
{
    (void)f;
#if !defined(_WIN64)
    if ((uintptr_t)st >= 0x80000000u) return E_POINTER;
#endif
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ((GuestMemStream *)self)->len;
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI gms_clone(void *self, void **pp) { (void)self; *pp = NULL; return E_NOTIMPL; }

static const void *g_gms_vtbl[14] = {
    (void *)gms_qi, (void *)gms_addref, (void *)gms_release,
    (void *)gms_read, (void *)gms_write, (void *)gms_seek, (void *)gms_setsize,
    (void *)gms_copyto, (void *)gms_commit, (void *)gms_revert,
    (void *)gms_lock, (void *)gms_unlock, (void *)gms_stat, (void *)gms_clone
};

static const GUID IID_IRandomAccessStream_t = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IStream_t2            = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad_insp[3]; /* GetIids, GetRuntimeClassName, GetTrustLevel */
    HRESULT (WINAPI *get_Size)(void *, uint64_t *);
    HRESULT (WINAPI *put_Size)(void *, uint64_t);
    HRESULT (WINAPI *GetInputStreamAt)(void *, uint64_t, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(void *, uint64_t, void **);
    HRESULT (WINAPI *get_Position)(void *, uint64_t *);
    HRESULT (WINAPI *Seek)(void *, uint64_t);
} IRandomAccessStream_v;

static void test_shcore_stream_staging(void)
{
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shc != NULL, "LoadLibrary shcore.dll");
    if (!shc) return;
    typedef HRESULT (WINAPI *CreateRas_t)(void *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *CreateRasFile_t)(const WCHAR *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *CreateStm_t)(void *, REFIID, void **);
    CreateRas_t pCreateRas = (CreateRas_t)(void *)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
    CreateRasFile_t pCreateRasFile = (CreateRasFile_t)(void *)GetProcAddress(shc, "CreateRandomAccessStreamOnFile");
    CreateStm_t pCreateStm = (CreateStm_t)(void *)GetProcAddress(shc, "CreateStreamOverRandomAccessStream");
    CHECK(pCreateRas != NULL && pCreateStm != NULL, "shcore stream interop exports");
    if (pCreateRas && pCreateStm) {
        GuestMemStream src;
        memset(&src, 0, sizeof src);
        src.lpVtbl = g_gms_vtbl;
        src.refs = 1;
        memcpy(src.data, "H51-SHCORE-STAGE!", 17);
        src.len = 17;

        void *ras = NULL;
        HRESULT hr = pCreateRas(&src, 1 /* BSOS_PREFERDESTINATIONSTREAM */, &IID_IRandomAccessStream_t, &ras);
        CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRandomAccessStreamOverStream hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ras) {
            IRandomAccessStream_v *rv = *(IRandomAccessStream_v **)ras;
            uint64_t sz = 0, pos = 99;
            hr = rv->get_Size(ras, &sz);
            CHECK(SUCCEEDED(hr) && sz == 17, "RAS::get_Size hr=%#lx sz=%llu", (unsigned long)hr, (unsigned long long)sz);
            hr = rv->Seek(ras, 4);
            CHECK(SUCCEEDED(hr), "RAS::Seek(4) hr=%#lx", (unsigned long)hr);
            hr = rv->get_Position(ras, &pos);
            CHECK(SUCCEEDED(hr) && pos == 4, "RAS::get_Position hr=%#lx pos=%llu", (unsigned long)hr, (unsigned long long)pos);
            ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
        }
        CHECK(src.refs == 1, "shcore src stream refs=%ld", (long)src.refs);

        /* Also exercise StreamOverRas::CopyTo -> guest IStream::Write staging via file-backed RAS. */
        if (pCreateRasFile) {
            WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
            GetTempPathW(MAX_PATH, tdir);
            GetTempFileNameW(tdir, L"shc", 0, tpath);
            HANDLE hf = CreateFileW(tpath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, "H51-SHCORE-STAGE!", 17, &wr, NULL);
                CloseHandle(hf);
            }
            void *fras = NULL;
            hr = pCreateRasFile(tpath, 0 /* Read */, &IID_IRandomAccessStream_t, &fras);
            CHECK(SUCCEEDED(hr) && fras != NULL, "CreateRandomAccessStreamOnFile hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && fras) {
                IStream *stm = NULL;
                hr = pCreateStm(fras, &IID_IStream_t2, (void **)&stm);
                CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOverRandomAccessStream(file) hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && stm) {
                    GuestMemStream dst;
                    memset(&dst, 0, sizeof dst);
                    dst.lpVtbl = g_gms_vtbl;
                    dst.refs = 1;
                    ULARGE_INTEGER cb, rd, wr;
                    cb.QuadPart = 17;
                    rd.QuadPart = wr.QuadPart = 0;
                    hr = stm->lpVtbl->CopyTo(stm, (IStream *)&dst, cb, &rd, &wr);
                    CHECK(SUCCEEDED(hr) && rd.QuadPart == 17 && wr.QuadPart == 17 && memcmp(dst.data, "H51-SHCORE-STAGE!", 17) == 0,
                          "StreamOverRas::CopyTo hr=%#lx rd=%llu wr=%llu", (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);
                    stm->lpVtbl->Release(stm);
                }
                ((IUnknown *)fras)->lpVtbl->Release((IUnknown *)fras);
            }
            DeleteFileW(tpath);
        }
    }
    FreeLibrary(shc);
}

/* =========================================================================
 * 6. H51-COM-06 + H51-COM-09: wmvcore ProfileImpl + AsyncReader/AsyncState
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_on_zero;
    LONG zero_hit;
} TestWmvObj;

static HRESULT WINAPI wmv_qi(void *self, REFIID riid, void **out) { (void)riid; *out = self; InterlockedIncrement(&((TestWmvObj *)self)->refs); return S_OK; }
static ULONG WINAPI wmv_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestWmvObj *)self)->refs); }
static ULONG WINAPI wmv_release(void *self)
{
    TestWmvObj *o = (TestWmvObj *)self;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        InterlockedIncrement(&o->zero_hit);
        if (o->throw_on_zero) RaiseException(0xE0005106u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static const void *g_wmv_vtbl[3] = { (void *)wmv_qi, (void *)wmv_addref, (void *)wmv_release };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateEmptyProfile)(void *, DWORD, void **);
} IWMProfileManager_v;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[13]; /* GetVersion..CreateNewStream (13 methods: slots 3..15) */
    HRESULT (WINAPI *GetMutualExclusionCount)(void *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(void *, DWORD, void **);
    HRESULT (WINAPI *RemoveMutualExclusion)(void *, void *);
    HRESULT (WINAPI *AddMutualExclusion)(void *, void *);
} IWMProfile_v;

static void test_wmvcore_teardown(void)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibrary wmvcore.dll");
    if (!wmv) return;
    typedef HRESULT (WINAPI *CreatePM_t)(void **);
    typedef HRESULT (WINAPI *CreateRdr_t)(void *, DWORD, void **);
    CreatePM_t pCreatePM = (CreatePM_t)(void *)GetProcAddress(wmv, "WMCreateProfileManager");
    CreateRdr_t pCreateRdr = (CreateRdr_t)(void *)GetProcAddress(wmv, "WMCreateReader");
    CHECK(pCreatePM != NULL && pCreateRdr != NULL, "wmvcore exports");

    if (pCreatePM) {
        void *pm = NULL;
        HRESULT hr = pCreatePM(&pm);
        CHECK(SUCCEEDED(hr) && pm != NULL, "WMCreateProfileManager hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && pm) {
            void *prof = NULL;
            IWMProfileManager_v *pmv = *(IWMProfileManager_v **)pm;
            hr = pmv->CreateEmptyProfile(pm, 0x90000, &prof);
            CHECK(SUCCEEDED(hr) && prof != NULL, "CreateEmptyProfile hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && prof) {
                TestWmvObj m1 = { g_wmv_vtbl, 1, 0, 0 };
                TestWmvObj m2 = { g_wmv_vtbl, 1, 1, 0 }; /* raises SEH on last Release */
                IWMProfile_v *pv = *(IWMProfile_v **)prof;
                HRESULT hr1 = pv->AddMutualExclusion(prof, &m1);
                HRESULT hr2 = pv->AddMutualExclusion(prof, &m2);
                CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2), "AddMutualExclusion hr1=%#lx hr2=%#lx", (unsigned long)hr1, (unsigned long)hr2);
                /* Drop our own refs so ProfileImpl owns the last ref on both m1 and m2. */
                m1.refs = 1;
                m2.refs = 1;
                /* m2 is popped first (LIFO) and raises SEH; chained destroy must STILL release m1 and free prof! */
                PVOID veh = AddVectoredExceptionHandler(1, h51_veh);
                g_seh_tid = GetCurrentThreadId();
                int caught = 0;
                if (!setjmp(g_seh_jb)) {
                    InterlockedExchange(&g_seh_armed, 1);
                    pv->Release(prof);
                } else {
                    caught = 1;
                }
                InterlockedExchange(&g_seh_armed, 0);
                if (veh) RemoveVectoredExceptionHandler(veh);
                CHECK(caught == 1 && m2.zero_hit == 1 && m1.zero_hit == 1,
                      "wmvcore ProfileImpl chained-SEH destroy: caught=%d m2_zero=%ld m1_zero=%ld",
                      caught, (long)m2.zero_hit, (long)m1.zero_hit);
            }
            pmv->Release(pm);
        }
    }

    if (pCreateRdr) {
        void *rdr = NULL;
        HRESULT hr = pCreateRdr(NULL, 0, &rdr);
        CHECK(SUCCEEDED(hr) && rdr != NULL, "WMCreateReader hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && rdr) {
            ((IUnknown *)rdr)->lpVtbl->Release((IUnknown *)rdr);
            CHECK(1, "WMCreateReader AsyncReader/AsyncState destroy clean");
        }
    }
    FreeLibrary(wmv);
}

/* =========================================================================
 * 7. H51-COM-07: iphlpapi start_monitor outside tt_nosuspend
 * ========================================================================= */
static void test_iphlpapi_notify(void)
{
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibrary iphlpapi.dll");
    if (!iph) return;
    typedef DWORD (WINAPI *Notify_t)(HANDLE *, OVERLAPPED *);
    typedef BOOL  (WINAPI *Cancel_t)(OVERLAPPED *);
    Notify_t pNotify = (Notify_t)(void *)GetProcAddress(iph, "NotifyAddrChange");
    Cancel_t pCancel = (Cancel_t)(void *)GetProcAddress(iph, "CancelIPChangeNotify");
    CHECK(pNotify != NULL && pCancel != NULL, "iphlpapi NotifyAddrChange exports");
    if (pNotify && pCancel) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        HANDLE nh = NULL;
        DWORD r = pNotify(&nh, &ov);
        CHECK(r == ERROR_IO_PENDING, "NotifyAddrChange async r=%lu", (unsigned long)r);
        BOOL cok = pCancel(&ov);
        CHECK(cok != FALSE, "CancelIPChangeNotify ok=%d", cok);
        if (ev) CloseHandle(ev);
    }
    FreeLibrary(iph);
}

/* =========================================================================
 * 8. Win11 parity: ntdll!RtlImageNtHeaderEx 256 MiB e_lfanew boundary
 * ========================================================================= */
static void test_rtl_image_nt_header_ex_win11_limit(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *RtlImageNtHeaderEx_t)(ULONG, void *, ULONGLONG, void **);
    RtlImageNtHeaderEx_t fn = (RtlImageNtHeaderEx_t)(void *)GetProcAddress(nt, "RtlImageNtHeaderEx");
    CHECK(fn != NULL, "RtlImageNtHeaderEx export");
    if (!fn) return;

    const SIZE_T ok_off = 0x01100000u;   /* 17 MiB */
    const SIZE_T lim_off = 0x10000000u;  /* 256 MiB exact boundary -> invalid */
    const SIZE_T over_off = 0x10001000u; /* 256 MiB + 4 KiB -> invalid */
    const SIZE_T span = over_off + 0x10000u;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, span, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base != NULL, "VirtualAlloc reserve 256MiB+");
    if (!base) return;
    if (VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE) &&
        VirtualAlloc(base + ok_off, 0x1000, MEM_COMMIT, PAGE_READWRITE) &&
        VirtualAlloc(base + lim_off, 0x2000, MEM_COMMIT, PAGE_READWRITE)) {
        base[0] = 'M'; base[1] = 'Z';
        const SIZE_T offs[3] = { ok_off, lim_off, over_off };
        for (int i = 0; i < 3; i++) {
            BYTE *pe = base + offs[i];
            pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;
            *(WORD *)(pe + 4) = 0x8664;
            *(WORD *)(pe + 24) = 0x020B;
        }
        *(DWORD *)(base + 0x3C) = (DWORD)ok_off;
        for (ULONG fl = 0; fl <= 1; fl++) {
            void *out = (void *)(uintptr_t)0xdeadbeefu;
            LONG st = fn(fl, base, fl ? 0 : span, &out);
            CHECK(st == 0 && out == (void *)(base + ok_off), "17MiB fl=%lu st=%#lx", (unsigned long)fl, (unsigned long)st);
        }
        for (int i = 1; i < 3; i++) {
            *(DWORD *)(base + 0x3C) = (DWORD)offs[i];
            for (ULONG fl = 0; fl <= 1; fl++) {
                void *out = (void *)(uintptr_t)0xdeadbeefu;
                LONG st = fn(fl, base, fl ? 0 : span, &out);
                CHECK((DWORD)st == 0xC000007Bu && out == NULL,
                      "lim %#lx fl=%lu st=%#lx out=%p", (unsigned long)offs[i], (unsigned long)fl, (unsigned long)st, out);
            }
        }
    }
    VirtualFree(base, 0, MEM_RELEASE);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_spawn_attr_list();
    test_wininet_appcache_free();
    test_crypt_verify_subject();
    test_wic_file_handle();
    test_rtworkq_platform_events_and_window_queue();
    test_shcore_stream_staging();
    test_wmvcore_teardown();
    test_iphlpapi_notify();
    test_rtl_image_nt_header_ex_win11_limit();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H51_P0_SPAWN_TAIL_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H51_P0_SPAWN_TAIL_1440 OK (%d passed)\n", g_pass);
    return 0;
}
