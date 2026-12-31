/* Hunt 63 P1/P2 -O3 codegen, XMM6-15 spill & pool regression test (H63-PRF-01..06):
 *  - H63-PRF-01: Regular-file ReadFile/WriteFile/NtReadFile/NtWriteFile (fast path, EOF, 0-byte, errors)
 *  - H63-PRF-02: tt::CallRefs TLS/global pool reuse, >4-ref heap overflow (IMFSample 8-buffer concat), thread-exit drain
 *  - H63-PRF-03: Hot COM ::Release() fast paths (IMFSample, IErrorInfo/CreateErrorInfo, SHCreateMemStream,
 *                DXCore, FTM, ComContext, CoreMessaging, MF PresentationClock)
 *  - H63-PRF-04: GetModuleHandleExW/A (UNCHANGED_REFCOUNT NULL + FROM_ADDRESS + bad out ptr)
 *  - H63-PRF-05: DirectStorage GDeflate multi-tile (2 tiles, 12 tiles MT burst + concurrent callers, 70 tiles >64 heap offsets, corrupt)
 *  - H63-PRF-06: Threadpool QueueUserWorkItem (500x), TrySubmitThreadpoolCallback (500x), BindIoCompletionCallback (200x)
 *  - Verifies Win64 callee-saved XMM6-15 preservation across hot paths on x86_64.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <winternl.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static void xmm_seed_begin(xmm_val out[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x2468ACE013579B00ULL + (uint64_t)i * 0x0101010101010101ULL;
        out[i].hi = 0xFEDCBA9876543210ULL ^ ((uint64_t)(i + 1) * 0x1122334455667788ULL);
    }
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n"
        "movdqu 0x10(%0), %%xmm7\n"
        "movdqu 0x20(%0), %%xmm8\n"
        "movdqu 0x30(%0), %%xmm9\n"
        "movdqu 0x40(%0), %%xmm10\n"
        "movdqu 0x50(%0), %%xmm11\n"
        "movdqu 0x60(%0), %%xmm12\n"
        "movdqu 0x70(%0), %%xmm13\n"
        "movdqu 0x80(%0), %%xmm14\n"
        "movdqu 0x90(%0), %%xmm15\n"
        :: "r"(out) : "memory");
}
static int xmm_seed_end(const xmm_val expect[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n"
        "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n"
        "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n"
        "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n"
        "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n"
        "movdqu %%xmm15, 0x90(%0)\n"
        :: "r"(got) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
static xmm_val g_xmm[10];
#define XMM_BEGIN() xmm_seed_begin(g_xmm)
#define XMM_END(tag) CHECK(xmm_seed_end(g_xmm), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

/* ---- 1. H63-PRF-01: Regular-file ReadFile/WriteFile/NtReadFile/NtWriteFile ---- */
typedef NTSTATUS (NTAPI *pfn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *pfn_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);

static void test_file_io_fast(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtReadFile pNtRead = (pfn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
    pfn_NtWriteFile pNtWrite = (pfn_NtWriteFile)(void *)GetProcAddress(nt, "NtWriteFile");
    CHECK(pNtRead && pNtWrite, "resolve NtReadFile/NtWriteFile");
    if (!pNtRead || !pNtWrite) return;

    char tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tdir);
    snprintf(path, sizeof(path), "%s\\h63_prf01_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());

    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA rw");
    if (h == INVALID_HANDLE_VALUE) return;

    uint8_t wbuf[4096], rbuf[4096];
    for (size_t i = 0; i < sizeof(wbuf); i++) wbuf[i] = (uint8_t)((i * 37u + 13u) & 0xffu);

    /* Burst WriteFile + ReadFile with XMM guard */
    for (int iter = 0; iter < 32; iter++) {
        DWORD wr = 0, rd = 0;
        SetFilePointer(h, 0, NULL, FILE_BEGIN);
        XMM_BEGIN();
        BOOL wok = WriteFile(h, wbuf, sizeof(wbuf), &wr, NULL);
        XMM_END("WriteFile");
        CHECK(wok && wr == sizeof(wbuf), "WriteFile iter=%d wr=%lu", iter, (unsigned long)wr);

        SetFilePointer(h, 0, NULL, FILE_BEGIN);
        memset(rbuf, 0, sizeof(rbuf));
        XMM_BEGIN();
        BOOL rok = ReadFile(h, rbuf, sizeof(rbuf), &rd, NULL);
        XMM_END("ReadFile");
        CHECK(rok && rd == sizeof(rbuf) && memcmp(wbuf, rbuf, sizeof(wbuf)) == 0,
              "ReadFile iter=%d rd=%lu", iter, (unsigned long)rd);
    }

    /* 0-byte WriteFile/ReadFile and EOF short read */
    {
        DWORD n = 123;
        XMM_BEGIN();
        BOOL ok = WriteFile(h, wbuf, 0, &n, NULL);
        XMM_END("WriteFile-0");
        CHECK(ok && n == 0, "WriteFile 0-byte n=%lu", (unsigned long)n);

        n = 123;
        XMM_BEGIN();
        ok = ReadFile(h, rbuf, 0, &n, NULL);
        XMM_END("ReadFile-0");
        CHECK(ok && n == 0, "ReadFile 0-byte n=%lu", (unsigned long)n);

        /* Seek near EOF -> short read */
        SetFilePointer(h, sizeof(wbuf) - 77, NULL, FILE_BEGIN);
        ok = ReadFile(h, rbuf, 512, &n, NULL);
        CHECK(ok && n == 77 && memcmp(rbuf, wbuf + sizeof(wbuf) - 77, 77) == 0,
              "ReadFile short EOF n=%lu", (unsigned long)n);
        /* At EOF -> 0 bytes, TRUE */
        ok = ReadFile(h, rbuf, 512, &n, NULL);
        CHECK(ok && n == 0, "ReadFile at EOF n=%lu", (unsigned long)n);
    }

    /* NtWriteFile + NtReadFile burst with XMM guard */
    for (int iter = 0; iter < 32; iter++) {
        IO_STATUS_BLOCK iosb;
        SetFilePointer(h, 0, NULL, FILE_BEGIN);
        memset(&iosb, 0xaa, sizeof(iosb));
        XMM_BEGIN();
        NTSTATUS st = pNtWrite(h, NULL, NULL, NULL, &iosb, wbuf, sizeof(wbuf), NULL, NULL);
        XMM_END("NtWriteFile");
        CHECK(st == 0 && iosb.Status == 0 && iosb.Information == sizeof(wbuf),
              "NtWriteFile iter=%d st=0x%lx info=%lu", iter, (unsigned long)st, (unsigned long)iosb.Information);

        SetFilePointer(h, 0, NULL, FILE_BEGIN);
        memset(rbuf, 0, sizeof(rbuf));
        memset(&iosb, 0xaa, sizeof(iosb));
        XMM_BEGIN();
        st = pNtRead(h, NULL, NULL, NULL, &iosb, rbuf, sizeof(rbuf), NULL, NULL);
        XMM_END("NtReadFile");
        CHECK(st == 0 && iosb.Status == 0 && iosb.Information == sizeof(rbuf) && memcmp(wbuf, rbuf, sizeof(wbuf)) == 0,
              "NtReadFile iter=%d st=0x%lx info=%lu", iter, (unsigned long)st, (unsigned long)iosb.Information);
    }

    /* NtReadFile at EOF -> STATUS_END_OF_FILE (0xC0000011) */
    {
        IO_STATUS_BLOCK iosb = { 0 };
        NTSTATUS st = pNtRead(h, NULL, NULL, NULL, &iosb, rbuf, 64, NULL, NULL);
        CHECK(st == (NTSTATUS)0xC0000011u && iosb.Status == (NTSTATUS)0xC0000011u && iosb.Information == 0,
              "NtReadFile EOF st=0x%lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);

        /* 0-byte NtWriteFile / NtReadFile */
        st = pNtWrite(h, NULL, NULL, NULL, &iosb, wbuf, 0, NULL, NULL);
        CHECK(st == 0 && iosb.Information == 0, "NtWriteFile 0-byte st=0x%lx", (unsigned long)st);
        st = pNtRead(h, NULL, NULL, NULL, &iosb, rbuf, 0, NULL, NULL);
        CHECK(st == 0 && iosb.Information == 0, "NtReadFile 0-byte st=0x%lx", (unsigned long)st);
    }

    /* Bad-buffer / access-denied error paths */
    {
        DWORD n = 99;
        SetLastError(0);
        BOOL ok = ReadFile(h, (void *)(uintptr_t)0x1000, 16, &n, NULL);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS && n == 0, "ReadFile bad buf gle=%lu", (unsigned long)GetLastError());

        HANDLE hro = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hro != INVALID_HANDLE_VALUE, "CreateFileA ro");
        if (hro != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            n = 99;
            ok = WriteFile(hro, wbuf, 16, &n, NULL);
            CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED && n == 0,
                  "WriteFile ro gle=%lu", (unsigned long)GetLastError());

            IO_STATUS_BLOCK iosb = { 0 };
            NTSTATUS st = pNtWrite(hro, NULL, NULL, NULL, &iosb, wbuf, 16, NULL, NULL);
            CHECK(st == (NTSTATUS)0xC0000022u, "NtWriteFile ro st=0x%lx", (unsigned long)st);
            CloseHandle(hro);
        }
    }

    CloseHandle(h);
    DeleteFileA(path);
}

/* ---- 2. H63-PRF-04: GetModuleHandleExW / GetModuleHandleExA ---- */
static void test_loader_gmhe(void)
{
    HMODULE main_mod = GetModuleHandleW(NULL);
    CHECK(main_mod != NULL, "GetModuleHandleW(NULL)");

    for (int i = 0; i < 64; i++) {
        HMODULE out = NULL;
        XMM_BEGIN();
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &out);
        XMM_END("GetModuleHandleExW(NULL)");
        CHECK(ok && out == main_mod, "GMHEW(NULL) ok=%d out=%p", ok, (void *)out);

        out = NULL;
        XMM_BEGIN();
        ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &out);
        XMM_END("GetModuleHandleExA(NULL)");
        CHECK(ok && out == main_mod, "GMHEA(NULL) ok=%d out=%p", ok, (void *)out);

        out = NULL;
        XMM_BEGIN();
        ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCWSTR)(const void *)&test_loader_gmhe, &out);
        XMM_END("GetModuleHandleExW(FROM_ADDR)");
        CHECK(ok && out == main_mod, "GMHEW(FROM_ADDR) ok=%d out=%p", ok, (void *)out);

        out = NULL;
        XMM_BEGIN();
        ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCSTR)(const void *)&test_loader_gmhe, &out);
        XMM_END("GetModuleHandleExA(FROM_ADDR)");
        CHECK(ok && out == main_mod, "GMHEA(FROM_ADDR) ok=%d out=%p", ok, (void *)out);
    }

    SetLastError(0);
    BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, (HMODULE *)(uintptr_t)0x1000);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GMHEW bad out gle=%lu", (unsigned long)GetLastError());
}

/* ---- 3. H63-PRF-02 & H63-PRF-03: CallRefs pool + overflow (>4 refs) + hot COM Release() ---- */
typedef struct IMFMediaBuffer_T {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct IMFMediaBuffer_T *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct IMFMediaBuffer_T *);
        ULONG   (WINAPI *Release)(struct IMFMediaBuffer_T *);
        HRESULT (WINAPI *Lock)(struct IMFMediaBuffer_T *, BYTE **, DWORD *, DWORD *);
        HRESULT (WINAPI *Unlock)(struct IMFMediaBuffer_T *);
        HRESULT (WINAPI *GetCurrentLength)(struct IMFMediaBuffer_T *, DWORD *);
        HRESULT (WINAPI *SetCurrentLength)(struct IMFMediaBuffer_T *, DWORD);
        HRESULT (WINAPI *GetMaxLength)(struct IMFMediaBuffer_T *, DWORD *);
    } *lpVtbl;
} IMFMediaBuffer_T;

typedef struct IMFSample_T {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct IMFSample_T *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct IMFSample_T *);
        ULONG   (WINAPI *Release)(struct IMFSample_T *);
        /* 30 IMFAttributes methods (slots 3..32) */
        void *attr[30];
        /* IMFSample methods starting at slot 33 */
        HRESULT (WINAPI *GetSampleFlags)(struct IMFSample_T *, DWORD *);
        HRESULT (WINAPI *SetSampleFlags)(struct IMFSample_T *, DWORD);
        HRESULT (WINAPI *GetSampleTime)(struct IMFSample_T *, LONGLONG *);
        HRESULT (WINAPI *SetSampleTime)(struct IMFSample_T *, LONGLONG);
        HRESULT (WINAPI *GetSampleDuration)(struct IMFSample_T *, LONGLONG *);
        HRESULT (WINAPI *SetSampleDuration)(struct IMFSample_T *, LONGLONG);
        HRESULT (WINAPI *GetBufferCount)(struct IMFSample_T *, DWORD *);
        HRESULT (WINAPI *GetBufferByIndex)(struct IMFSample_T *, DWORD, IMFMediaBuffer_T **);
        HRESULT (WINAPI *ConvertToContiguousBuffer)(struct IMFSample_T *, IMFMediaBuffer_T **);
        HRESULT (WINAPI *AddBuffer)(struct IMFSample_T *, IMFMediaBuffer_T *);
    } *lpVtbl;
} IMFSample_T;

typedef struct {
    HRESULT (WINAPI *pCreateSample)(IMFSample_T **);
    HRESULT (WINAPI *pCreateBuf)(DWORD, IMFMediaBuffer_T **);
} mf_fns_t;

static DWORD WINAPI callrefs_worker_thread(void *arg)
{
    mf_fns_t *f = (mf_fns_t *)arg;
    /* Repeatedly exercise CallRefs normal (<=4) and heap-overflow (>4: 8 buffers) then exit thread
     * so CallRefs::tls_dtor drains TLS cache back to global pool without leaking. */
    for (int iter = 0; iter < 20; iter++) {
        IMFSample_T *s = NULL;
        if (f->pCreateSample(&s) != S_OK || !s) return 1;
        for (int b = 0; b < 8; b++) {
            IMFMediaBuffer_T *mb = NULL;
            if (f->pCreateBuf(16, &mb) != S_OK || !mb) { s->lpVtbl->Release(s); return 2; }
            BYTE *p = NULL;
            if (mb->lpVtbl->Lock(mb, &p, NULL, NULL) == S_OK && p) {
                memset(p, (BYTE)(0x40 + b), 16);
                mb->lpVtbl->Unlock(mb);
                mb->lpVtbl->SetCurrentLength(mb, 16);
            }
            s->lpVtbl->AddBuffer(s, mb);
            mb->lpVtbl->Release(mb);
        }
        IMFMediaBuffer_T *contig = NULL;
        HRESULT hr = s->lpVtbl->ConvertToContiguousBuffer(s, &contig);
        if (hr != S_OK || !contig) { s->lpVtbl->Release(s); return 3; }
        DWORD len = 0;
        contig->lpVtbl->GetCurrentLength(contig, &len);
        BYTE *p = NULL;
        int bad = (len != 128);
        if (!bad && contig->lpVtbl->Lock(contig, &p, NULL, NULL) == S_OK && p) {
            for (int b = 0; b < 8; b++) {
                if (p[b * 16] != (BYTE)(0x40 + b) || p[b * 16 + 15] != (BYTE)(0x40 + b)) bad = 1;
            }
            contig->lpVtbl->Unlock(contig);
        }
        contig->lpVtbl->Release(contig);
        s->lpVtbl->Release(s);
        if (bad) return 4;
    }
    return 0;
}

static void test_callrefs_and_com_release(void)
{
    /* 3a. MFPlat Sample::Release() + CallRefs pool & >4-ref heap overflow */
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "load mfplat.dll");
    if (mfp) {
        mf_fns_t fns;
        fns.pCreateSample = (HRESULT (WINAPI *)(IMFSample_T **))(void *)GetProcAddress(mfp, "MFCreateSample");
        fns.pCreateBuf = (HRESULT (WINAPI *)(DWORD, IMFMediaBuffer_T **))(void *)GetProcAddress(mfp, "MFCreateMemoryBuffer");
        CHECK(fns.pCreateSample && fns.pCreateBuf, "resolve MFCreateSample/MFCreateMemoryBuffer");
        if (fns.pCreateSample && fns.pCreateBuf) {
            IMFSample_T *s = NULL;
            HRESULT hr = fns.pCreateSample(&s);
            CHECK(hr == S_OK && s != NULL, "MFCreateSample hr=0x%lx", (unsigned long)hr);
            if (s) {
                for (int i = 0; i < 64; i++) {
                    s->lpVtbl->AddRef(s);
                    XMM_BEGIN();
                    ULONG r = s->lpVtbl->Release(s);
                    XMM_END("IMFSample::Release");
                    CHECK(r == 1, "IMFSample::Release r=%lu", (unsigned long)r);
                }
                s->lpVtbl->Release(s);
            }
            /* Multi-threaded CallRefs burst + thread-exit TLS drain */
            HANDLE ths[4];
            for (int t = 0; t < 4; t++) ths[t] = CreateThread(NULL, 0, callrefs_worker_thread, &fns, 0, NULL);
            for (int t = 0; t < 4; t++) {
                CHECK(ths[t] != NULL, "CreateThread callrefs %d", t);
                if (ths[t]) {
                    WaitForSingleObject(ths[t], 10000);
                    DWORD ec = 99;
                    GetExitCodeThread(ths[t], &ec);
                    CHECK(ec == 0, "callrefs worker %d ec=%lu", t, (unsigned long)ec);
                    CloseHandle(ths[t]);
                }
            }
        }
    }

    /* 3b. oleaut32 ErrorInfoImpl & CreateErrorInfoTearOff::Release() */
    {
        ICreateErrorInfo *cei = NULL;
        HRESULT hr = CreateErrorInfo(&cei);
        CHECK(hr == S_OK && cei != NULL, "CreateErrorInfo hr=0x%lx", (unsigned long)hr);
        if (cei) {
            IErrorInfo *ei = NULL;
            hr = cei->lpVtbl->QueryInterface(cei, &IID_IErrorInfo, (void **)&ei);
            CHECK(hr == S_OK && ei != NULL, "QI IErrorInfo hr=0x%lx", (unsigned long)hr);
            for (int i = 0; i < 16; i++) {
                cei->lpVtbl->AddRef(cei);
                XMM_BEGIN();
                ULONG r = cei->lpVtbl->Release(cei);
                XMM_END("CreateErrorInfoTearOff::Release");
                CHECK(r >= 1, "CEI Release r=%lu", (unsigned long)r);
            }
            if (ei) {
                ei->lpVtbl->AddRef(ei);
                XMM_BEGIN();
                ULONG r = ei->lpVtbl->Release(ei);
                XMM_END("ErrorInfoImpl::Release");
                CHECK(r >= 1, "EI Release r=%lu", (unsigned long)r);
                ei->lpVtbl->Release(ei);
            }
            cei->lpVtbl->Release(cei);
        }
    }

    /* 3c. shlwapi Stream::Release() */
    {
        HMODULE shl = LoadLibraryA("shlwapi.dll");
        if (shl) {
            IStream *(WINAPI *pCreateMem)(const BYTE *, UINT) =
                (IStream *(WINAPI *)(const BYTE *, UINT))(void *)GetProcAddress(shl, "SHCreateMemStream");
            if (pCreateMem) {
                const BYTE data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
                IStream *st = pCreateMem(data, sizeof(data));
                CHECK(st != NULL, "SHCreateMemStream");
                if (st) {
                    st->lpVtbl->AddRef(st);
                    XMM_BEGIN();
                    ULONG r = st->lpVtbl->Release(st);
                    XMM_END("shlwapi Stream::Release");
                    CHECK(r == 1, "Stream::Release r=%lu", (unsigned long)r);
                    st->lpVtbl->Release(st);
                }
            }
        }
    }

    /* 3d. marshal FtmMarshal/FtmAgile::Release() + misc ComContext::Release() */
    {
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        int did_init = SUCCEEDED(hr);
        IUnknown *ftm = NULL;
        hr = CoCreateFreeThreadedMarshaler(NULL, &ftm);
        CHECK(hr == S_OK && ftm != NULL, "CoCreateFreeThreadedMarshaler hr=0x%lx", (unsigned long)hr);
        if (ftm) {
            IMarshal *im = NULL;
            if (ftm->lpVtbl->QueryInterface(ftm, &IID_IMarshal, (void **)&im) == S_OK && im) {
                im->lpVtbl->AddRef(im);
                XMM_BEGIN();
                ULONG r = im->lpVtbl->Release(im);
                XMM_END("FtmMarshal::Release");
                CHECK(r >= 1, "FtmMarshal::Release r=%lu", (unsigned long)r);
                im->lpVtbl->Release(im);
            }
            ftm->lpVtbl->Release(ftm);
        }

        HMODULE ole = GetModuleHandleA("ole32.dll");
        if (ole) {
            HRESULT (WINAPI *pGetCtx)(REFIID, void **) =
                (HRESULT (WINAPI *)(REFIID, void **))(void *)GetProcAddress(ole, "CoGetObjectContext");
            if (pGetCtx) {
                IUnknown *ctx = NULL;
                if (pGetCtx(&IID_IUnknown, (void **)&ctx) == S_OK && ctx) {
                    ctx->lpVtbl->AddRef(ctx);
                    XMM_BEGIN();
                    ULONG r = ctx->lpVtbl->Release(ctx);
                    XMM_END("ComContext::Release");
                    CHECK(r >= 1, "ComContext::Release r=%lu", (unsigned long)r);
                    ctx->lpVtbl->Release(ctx);
                }
            }
        }
        if (did_init) CoUninitialize();
    }

    /* 3e. dxcore DXCoreAdapterFactoryImpl & DXCoreAdapterListImpl::Release() */
    {
        HMODULE dxc = LoadLibraryA("dxcore.dll");
        if (dxc) {
            HRESULT (WINAPI *pCreate)(REFIID, void **) =
                (HRESULT (WINAPI *)(REFIID, void **))(void *)GetProcAddress(dxc, "DXCoreCreateAdapterFactory");
            if (pCreate) {
                static const GUID IID_IDXCoreAdapterFactory_L =
                    { 0x78ee5945, 0xc36e, 0x4b13, { 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06 } };
                IUnknown *fac = NULL;
                if (pCreate(&IID_IDXCoreAdapterFactory_L, (void **)&fac) == S_OK && fac) {
                    fac->lpVtbl->AddRef(fac);
                    XMM_BEGIN();
                    ULONG r = fac->lpVtbl->Release(fac);
                    XMM_END("DXCoreAdapterFactory::Release");
                    CHECK(r >= 1, "DXCoreFactory Release r=%lu", (unsigned long)r);
                    fac->lpVtbl->Release(fac);
                }
            }
        }
    }

    /* 3f. mfsession PresentationClock::Release() */
    {
        HMODULE mf = LoadLibraryA("mf.dll");
        if (mf) {
            HRESULT (WINAPI *pCreateClk)(IUnknown **) =
                (HRESULT (WINAPI *)(IUnknown **))(void *)GetProcAddress(mf, "MFCreatePresentationClock");
            if (pCreateClk) {
                IUnknown *clk = NULL;
                if (pCreateClk(&clk) == S_OK && clk) {
                    clk->lpVtbl->AddRef(clk);
                    XMM_BEGIN();
                    ULONG r = clk->lpVtbl->Release(clk);
                    XMM_END("PresentationClock::Release");
                    CHECK(r == 1, "PresentationClock Release r=%lu", (unsigned long)r);
                    clk->lpVtbl->Release(clk);
                }
            }
        }
    }
}

/* ---- 4. H63-PRF-05: DirectStorage GDeflate persistent pool + >64-tile + concurrent ---- */
typedef struct IDStorageCompressionCodec_T {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct IDStorageCompressionCodec_T *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct IDStorageCompressionCodec_T *);
        ULONG   (WINAPI *Release)(struct IDStorageCompressionCodec_T *);
        HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec_T *, const void *, size_t, INT32, void *, size_t, size_t *);
        HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec_T *, const void *, size_t, void *, size_t, size_t *);
        size_t  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec_T *, size_t);
    } *lpVtbl;
} IDStorageCompressionCodec_T;

typedef struct {
    IDStorageCompressionCodec_T *codec;
    const uint8_t *cmp;
    size_t cmp_sz;
    const uint8_t *expect;
    size_t expect_sz;
    int iters;
} gdeflate_mt_arg_t;

static DWORD WINAPI gdeflate_concurrent_worker(void *p)
{
    gdeflate_mt_arg_t *a = (gdeflate_mt_arg_t *)p;
    uint8_t *out = (uint8_t *)malloc(a->expect_sz);
    if (!out) return 1;
    for (int i = 0; i < a->iters; i++) {
        memset(out, 0, a->expect_sz);
        size_t got = 0;
        HRESULT hr = a->codec->lpVtbl->DecompressBuffer(a->codec, a->cmp, a->cmp_sz, out, a->expect_sz, &got);
        if (hr != S_OK || got != a->expect_sz || memcmp(out, a->expect, a->expect_sz) != 0) {
            free(out);
            return 2 + (DWORD)i;
        }
    }
    free(out);
    return 0;
}

static void test_gdeflate_pool(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "load dstorage.dll");
    if (!ds) return;
    HRESULT (WINAPI *pCreate)(UINT8, UINT32, REFIID, void **) =
        (HRESULT (WINAPI *)(UINT8, UINT32, REFIID, void **))(void *)GetProcAddress(ds, "DStorageCreateCompressionCodec");
    CHECK(pCreate != NULL, "resolve DStorageCreateCompressionCodec");
    if (!pCreate) return;

    static const GUID iid = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };
    IDStorageCompressionCodec_T *codec = NULL;
    HRESULT hr = pCreate(1 /* GDEFLATE */, 4, &iid, (void **)&codec);
    CHECK(hr == S_OK && codec != NULL, "DStorageCreateCompressionCodec hr=0x%lx", (unsigned long)hr);
    if (!codec) return;

    /* 4a. 2 tiles (single-threaded, stack_offsets, DecompScratch cache reuse) */
    {
        const size_t len = 2u * 65536u + 333u;
        uint8_t *src = (uint8_t *)malloc(len), *dec = (uint8_t *)malloc(len);
        size_t bnd = codec->lpVtbl->CompressBufferBound(codec, len);
        uint8_t *cmp = (uint8_t *)malloc(bnd);
        CHECK(src && dec && cmp, "alloc 2-tile");
        if (src && dec && cmp) {
            for (size_t i = 0; i < len; i++) src[i] = (uint8_t)((i / 13u) ^ (i & 31u));
            size_t csz = 0, dsz = 0;
            hr = codec->lpVtbl->CompressBuffer(codec, src, len, 0, cmp, bnd, &csz);
            CHECK(hr == S_OK && csz > 8, "2-tile compress hr=0x%lx", (unsigned long)hr);
            for (int r = 0; r < 4 && hr == S_OK; r++) {
                memset(dec, 0, len);
                hr = codec->lpVtbl->DecompressBuffer(codec, cmp, csz, dec, len, &dsz);
                CHECK(hr == S_OK && dsz == len && memcmp(src, dec, len) == 0, "2-tile decomp #%d", r);
            }
        }
        free(src); free(dec); free(cmp);
    }

    /* 4b. 12 tiles (~780 KiB, MT persistent pool, 2 concurrent caller threads x 6 iters each) */
    {
        const size_t len = 12u * 65536u + 511u;
        uint8_t *src = (uint8_t *)malloc(len);
        size_t bnd = codec->lpVtbl->CompressBufferBound(codec, len);
        uint8_t *cmp = (uint8_t *)malloc(bnd);
        CHECK(src && cmp, "alloc 12-tile");
        if (src && cmp) {
            uint32_t rng = 0xCAFEBABEu;
            for (size_t i = 0; i < len; i++) {
                if ((i / 65536u) % 3u == 0u) { rng = rng * 1664525u + 1013904223u; src[i] = (uint8_t)(rng >> 24); }
                else src[i] = (uint8_t)(((i / 19u) + (i % 37u)) & 0xffu);
            }
            size_t csz = 0;
            hr = codec->lpVtbl->CompressBuffer(codec, src, len, 0, cmp, bnd, &csz);
            CHECK(hr == S_OK && csz > 8, "12-tile compress hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                gdeflate_mt_arg_t arg = { codec, cmp, csz, src, len, 6 };
                HANDLE t1 = CreateThread(NULL, 0, gdeflate_concurrent_worker, &arg, 0, NULL);
                DWORD r0 = gdeflate_concurrent_worker(&arg);
                DWORD r1 = 99;
                if (t1) {
                    WaitForSingleObject(t1, 15000);
                    GetExitCodeThread(t1, &r1);
                    CloseHandle(t1);
                }
                CHECK(r0 == 0 && r1 == 0, "12-tile concurrent MT r0=%lu r1=%lu", (unsigned long)r0, (unsigned long)r1);

                /* Corrupt stream must fail cleanly */
                cmp[csz - 1] ^= 0xffu;
                cmp[8] ^= 0x55u;
                uint8_t *dec = (uint8_t *)malloc(len);
                size_t dsz = 0;
                if (dec) {
                    hr = codec->lpVtbl->DecompressBuffer(codec, cmp, csz, dec, len, &dsz);
                    CHECK(FAILED(hr), "corrupt 12-tile should fail hr=0x%lx", (unsigned long)hr);
                    free(dec);
                }
            }
        }
        free(src); free(cmp);
    }

    /* 4c. 70 tiles (~4.5 MiB -> exercises >64 heap offsets fallback + multi-tile scratch reuse) */
    {
        const size_t len = 70u * 65536u + 17u;
        uint8_t *src = (uint8_t *)malloc(len), *dec = (uint8_t *)malloc(len);
        size_t bnd = codec->lpVtbl->CompressBufferBound(codec, len);
        uint8_t *cmp = (uint8_t *)malloc(bnd);
        CHECK(src && dec && cmp, "alloc 70-tile");
        if (src && dec && cmp) {
            for (size_t i = 0; i < len; i++) src[i] = (uint8_t)(((i >> 8) ^ (i & 0x3fu)) + (i / 65536u));
            size_t csz = 0, dsz = 0;
            hr = codec->lpVtbl->CompressBuffer(codec, src, len, 0, cmp, bnd, &csz);
            CHECK(hr == S_OK && csz > 8, "70-tile compress hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                memset(dec, 0, len);
                hr = codec->lpVtbl->DecompressBuffer(codec, cmp, csz, dec, len, &dsz);
                CHECK(hr == S_OK && dsz == len && memcmp(src, dec, len) == 0,
                      "70-tile decomp hr=0x%lx dsz=%lu", (unsigned long)hr, (unsigned long)dsz);
            }
        }
        free(src); free(dec); free(cmp);
    }

    codec->lpVtbl->Release(codec);
}

/* ---- 5. H63-PRF-06: Threadpool simple_pair (cap 128) + legacy_io_packet (cap 64) bursts ---- */
static volatile LONG g_quwi_done = 0;
static volatile LONG g_ts_done = 0;
static volatile LONG g_io_done = 0;
static volatile LONG g_io_bad = 0;
static HANDLE g_ev_quwi = NULL, g_ev_ts = NULL, g_ev_io = NULL;
#define TP_BURST_N 500
#define IO_BURST_N 200

static DWORD WINAPI quwi_cb(LPVOID p)
{
    (void)p;
    if (InterlockedIncrement(&g_quwi_done) == TP_BURST_N) SetEvent(g_ev_quwi);
    return 0;
}

static VOID CALLBACK ts_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    if (InterlockedIncrement(&g_ts_done) == TP_BURST_N) SetEvent(g_ev_ts);
}

static VOID CALLBACK bind_io_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    if (err != 0 || bytes != 16) InterlockedIncrement(&g_io_bad);
    if (InterlockedIncrement(&g_io_done) == IO_BURST_N) SetEvent(g_ev_io);
}

static void test_threadpool_pools(void)
{
    g_ev_quwi = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_ts = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_io = CreateEventA(NULL, TRUE, FALSE, NULL);

    for (int i = 0; i < TP_BURST_N; i++) {
        CHECK(QueueUserWorkItem(quwi_cb, (void *)(uintptr_t)i, WT_EXECUTEDEFAULT), "QueueUserWorkItem %d", i);
    }
    CHECK(WaitForSingleObject(g_ev_quwi, 15000) == WAIT_OBJECT_0 && g_quwi_done == TP_BURST_N,
          "QUWI burst done=%ld", (long)g_quwi_done);

    for (int i = 0; i < TP_BURST_N; i++) {
        CHECK(TrySubmitThreadpoolCallback(ts_cb, (void *)(uintptr_t)i, NULL), "TrySubmitThreadpoolCallback %d", i);
    }
    CHECK(WaitForSingleObject(g_ev_ts, 15000) == WAIT_OBJECT_0 && g_ts_done == TP_BURST_N,
          "TrySubmit burst done=%ld", (long)g_ts_done);

    /* BindIoCompletionCallback burst (200 async writes > 64-slot legacy_io_packet cap) */
    char tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tdir);
    snprintf(path, sizeof(path), "%s\\h63_prf06_io_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA overlapped");
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(BindIoCompletionCallback(hf, bind_io_cb, 0), "BindIoCompletionCallback");
        OVERLAPPED *ovs = (OVERLAPPED *)calloc(IO_BURST_N, sizeof(OVERLAPPED));
        uint8_t payload[16];
        memset(payload, 0x5A, sizeof(payload));
        if (ovs) {
            for (int i = 0; i < IO_BURST_N; i++) {
                ovs[i].Offset = (DWORD)(i * 16);
                DWORD wr = 0;
                BOOL ok = WriteFile(hf, payload, sizeof(payload), &wr, &ovs[i]);
                CHECK(ok || GetLastError() == ERROR_IO_PENDING, "overlapped WriteFile %d", i);
            }
            CHECK(WaitForSingleObject(g_ev_io, 15000) == WAIT_OBJECT_0 && g_io_done == IO_BURST_N && g_io_bad == 0,
                  "BindIoCompletionCallback burst done=%ld bad=%ld", (long)g_io_done, (long)g_io_bad);
            free(ovs);
        }
        CloseHandle(hf);
        DeleteFileA(path);
    }

    CloseHandle(g_ev_quwi);
    CloseHandle(g_ev_ts);
    CloseHandle(g_ev_io);
}

int main(void)
{
    test_file_io_fast();
    test_loader_gmhe();
    test_callrefs_and_com_release();
    test_gdeflate_pool();
    test_threadpool_pools();

    if (g_fail) {
        printf("TEST_H63_P1_PERF_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H63_P1_PERF_1440 OK\n");
    return 0;
}
