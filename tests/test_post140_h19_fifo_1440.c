/*
 * Post-140 Hunt-19 & Sibling FIFO/Elided-Malloc/MTA Regression Test:
 *   - SIB-FIFO-OPEN-8/9/10/11 (src/spawn.cpp): CreateProcessW on FIFO must not hang (ERROR_BAD_EXE_FORMAT),
 *     directory preserves ERROR_ACCESS_DENIED, real PE spawns cleanly
 *   - SIB-FIFO-OPEN-24 (src/ntdll_ktm_syscalls.cpp): NtCreateTransaction tx_recover on FIFO .log must not hang
 *   - SIB-FIFO-OPEN-5 + H19D-3/4 (src/mfreader.cpp): WavSourceReader::open on FIFO must not hang,
 *     WavSourceReader::SetCurrentMediaType stack GUIDs + SelfPin + SEH clone cleanup,
 *     GenericSourceReader stack GUIDs (QI, native GetGUID, SetCurrentMediaType, source->Start)
 *   - H19D-3/4 (src/mftransform.cpp): VideoProcessorMFT GetInputCurrentType / GetOutputAvailableType
 *     off-lock in_ pin + SelfPin across reentrant SetInputType(NULL) & self-Release, plus stack GUIDs
 *     in read_aperture, ProcessInput, lock_2d_buf
 *   - H19B-9 + H19D-3 + SIB-MTA-3 (src/audio.cpp): EndpointTopology ConnectTo/GetSignalPath stack IIDs,
 *     Register/UnregisterEndpointNotificationCallback
 *   - SIB-ELIDED-MALLOC-15 (src/gdiplus_image.cpp) & SIB-ELIDED-MALLOC-20 (src/rpc_rt.cpp):
 *     GdipSetPropertyItem + RpcServerInqIfIds functional roundtrip (pair with objdump -dr relocation proof)
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <mmdeviceapi.h>
#include <devicetopology.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int is_stack_addr(const void *p)
{
    volatile char local = 0;
    uintptr_t a = (uintptr_t)p;
    uintptr_t b = (uintptr_t)&local;
    uintptr_t diff = a >= b ? a - b : b - a;
    return p != NULL && diff < (256u * 1024u);
}

/* ---- Cross-arch real SEH unwind helper ---- */
#define TEST_SEH_CODE 0xE0140440u
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct seh_frame32 f;
    int caught = 0;
    f.handler = (void *)seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) fn(arg);
    else caught = 1;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

static const GUID L_CLSID_VideoProcessorMFT = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82 } };
static const GUID L_CLSID_MMDeviceEnum      = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e } };
static const GUID L_IID_IMMDeviceEnum       = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7,0x46,0xde,0x8d,0xb6,0x36,0x17,0xe6 } };
static const GUID L_IID_IDeviceTopology     = { 0x2a07407e, 0x6497, 0x4a18, { 0x97,0x87,0x32,0xf7,0x9b,0xd0,0xd9,0x8f } };
static const GUID L_IID_IConnector          = { 0x9c2c4058, 0x23f5, 0x41de, { 0x87,0x7a,0xdf,0x3a,0xf2,0x36,0xa0,0x9e } };
static const GUID L_IID_IPart               = { 0xae2de0e4, 0x5bca, 0x4f2d, { 0xaa,0x46,0x5d,0x13,0xf8,0xfd,0xb3,0xa9 } };
static const GUID L_MFAudioFormat_PCM       = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID L_MFVideoFormat_NV12      = { 0x3231564e, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID L_MFVideoFormat_RGB32     = { 0x00000016, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };

typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown_t)(void);
typedef HRESULT (WINAPI *pMFCreateMediaType_t)(IMFMediaType **);
typedef HRESULT (WINAPI *pMFCreateSample_t)(IMFSample **);
typedef HRESULT (WINAPI *pMFCreateStreamDesc_t)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
typedef HRESULT (WINAPI *pMFCreatePresDesc_t)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *pMFCreateSRFromUrl_t)(LPCWSTR, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *pMFCreateSRFromSrc_t)(IMFMediaSource *, IMFAttributes *, IMFSourceReader **);

static pMFStartup_t          g_MFStartup;
static pMFShutdown_t         g_MFShutdown;
static pMFCreateMediaType_t  g_MFCreateMediaType;
static pMFCreateSample_t     g_MFCreateSample;
static pMFCreateStreamDesc_t g_MFCreateStreamDesc;
static pMFCreatePresDesc_t   g_MFCreatePresDesc;
static pMFCreateSRFromUrl_t  g_MFCreateSRFromUrl;
static pMFCreateSRFromSrc_t  g_MFCreateSRFromSrc;

static void init_mf_procs(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    if (mfp) {
        g_MFStartup = (pMFStartup_t)GetProcAddress(mfp, "MFStartup");
        g_MFShutdown = (pMFShutdown_t)GetProcAddress(mfp, "MFShutdown");
        g_MFCreateMediaType = (pMFCreateMediaType_t)GetProcAddress(mfp, "MFCreateMediaType");
        g_MFCreateSample = (pMFCreateSample_t)GetProcAddress(mfp, "MFCreateSample");
        g_MFCreateStreamDesc = (pMFCreateStreamDesc_t)GetProcAddress(mfp, "MFCreateStreamDescriptor");
        g_MFCreatePresDesc = (pMFCreatePresDesc_t)GetProcAddress(mfp, "MFCreatePresentationDescriptor");
    }
    if (mfrw) {
        g_MFCreateSRFromUrl = (pMFCreateSRFromUrl_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromURL");
        g_MFCreateSRFromSrc = (pMFCreateSRFromSrc_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
    }
}

/* ============================================================================
 * 1. SIB-FIFO-OPEN-8/9/10/11 (src/spawn.cpp)
 * ============================================================================ */
struct spawn_fifo_arg {
    WCHAR path[MAX_PATH];
    BOOL ok;
    DWORD err;
};

static DWORD WINAPI spawn_fifo_worker(LPVOID p)
{
    struct spawn_fifo_arg *a = (struct spawn_fifo_arg *)p;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    a->ok = CreateProcessW(a->path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    a->err = GetLastError();
    if (a->ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return 0;
}

static void test_spawn_fifo(const WCHAR *dir)
{
    struct spawn_fifo_arg arg;
    memset(&arg, 0, sizeof arg);
    _snwprintf(arg.path, MAX_PATH - 1, L"%s\\fake.exe", dir);
    HANDLE th = CreateThread(NULL, 0, spawn_fifo_worker, &arg, 0, NULL);
    CHECK(th != NULL, "spawn_fifo CreateThread");
    if (th) {
        DWORD w = WaitForSingleObject(th, 1500);
        CHECK(w == WAIT_OBJECT_0, "SIB-FIFO-OPEN-8..11: CreateProcessW on FIFO hung (w=%lu)", (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            CHECK(!arg.ok, "CreateProcessW on FIFO must fail");
            CHECK(arg.err == ERROR_FILE_NOT_FOUND || arg.err == ERROR_BAD_EXE_FORMAT,
                  "CreateProcessW on FIFO err=%lu want 2 or 193", (unsigned long)arg.err);
        }
        CloseHandle(th);
    }

    /* Directory error parity: ERROR_ACCESS_DENIED (5) */
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(dir, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    DWORD err = GetLastError();
    CHECK(!ok && err == ERROR_ACCESS_DENIED, "CreateProcessW on dir ok=%d err=%lu want 5", ok, (unsigned long)err);

    /* Real PE spawn sanity check (exe_fg tt_open_regular_ro + O_NONBLOCK clear) */
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    _snwprintf(cmd, MAX_PATH + 31, L"\"%s\" --child-ok", self);
    memset(&pi, 0, sizeof pi);
    ok = CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW self --child-ok failed err=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "self child wait=%lu exit=%lu", (unsigned long)w, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ============================================================================
 * 2. SIB-FIFO-OPEN-24 (src/ntdll_ktm_syscalls.cpp)
 * ============================================================================ */
typedef LONG (NTAPI *pNtCreateTransaction_t)(PHANDLE, ACCESS_MASK, PVOID, LPGUID, HANDLE, ULONG, ULONG, ULONG, PLARGE_INTEGER, PVOID);
struct ktm_arg {
    LONG st;
    HANDLE h;
};

static DWORD WINAPI ktm_worker(LPVOID p)
{
    struct ktm_arg *a = (struct ktm_arg *)p;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateTransaction_t fn = (pNtCreateTransaction_t)GetProcAddress(nt, "NtCreateTransaction");
    if (!fn) { a->st = -1; return 0; }
    a->h = NULL;
    a->st = fn(&a->h, 0x12003F /* TRANSACTION_ALL_ACCESS */, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    return 0;
}

static void test_ktm_fifo(void)
{
    struct ktm_arg arg = { -1, NULL };
    HANDLE th = CreateThread(NULL, 0, ktm_worker, &arg, 0, NULL);
    CHECK(th != NULL, "ktm CreateThread");
    if (th) {
        DWORD w = WaitForSingleObject(th, 1500);
        CHECK(w == WAIT_OBJECT_0, "SIB-FIFO-OPEN-24: NtCreateTransaction tx_recover hung on FIFO .log (w=%lu)", (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            CHECK(arg.st == 0 && arg.h != NULL, "NtCreateTransaction st=0x%lx h=%p", (unsigned long)arg.st, arg.h);
            if (arg.h) CloseHandle(arg.h);
        }
        CloseHandle(th);
    }
}

/* ============================================================================
 * Custom Guest IMFMediaType for H19D-3 & H19D-4
 * ============================================================================ */
typedef struct FakeMT {
    IMFMediaType iface;
    LONG refs;
    IMFMediaType *inner;
    int saw_guid_key;
    int bad_guid_key;
    int saw_blob_key;
    int bad_blob_key;
    int copy_count;
    int release_reader_on_copy;
    IMFSourceReader *reader_to_release;
    int raise_on_copy;
    int reenter_mft_on_copy;
    IMFTransform *mft_to_reenter;
} FakeMT;

static HRESULT WINAPI fmt_QI(IMFMediaType *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFMediaType)) {
        *ppv = This;
        InterlockedIncrement(&((FakeMT *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fmt_AddRef(IMFMediaType *This) { return (ULONG)InterlockedIncrement(&((FakeMT *)This)->refs); }
static ULONG WINAPI fmt_Release(IMFMediaType *This)
{
    FakeMT *s = (FakeMT *)This;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        if (s->inner) IMFMediaType_Release(s->inner);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fmt_GetItem(IMFMediaType *This, REFGUID k, PROPVARIANT *v) { return IMFMediaType_GetItem(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_GetItemType(IMFMediaType *This, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFMediaType_GetItemType(((FakeMT *)This)->inner, k, t); }
static HRESULT WINAPI fmt_CompareItem(IMFMediaType *This, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFMediaType_CompareItem(((FakeMT *)This)->inner, k, v, r); }
static HRESULT WINAPI fmt_Compare(IMFMediaType *This, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFMediaType_Compare(((FakeMT *)This)->inner, o, m, r); }
static HRESULT WINAPI fmt_GetUINT32(IMFMediaType *This, REFGUID k, UINT32 *v)
{
    FakeMT *s = (FakeMT *)This;
    s->saw_guid_key++;
    if (!is_stack_addr(k)) s->bad_guid_key++;
    return IMFMediaType_GetUINT32(s->inner, k, v);
}
static HRESULT WINAPI fmt_GetUINT64(IMFMediaType *This, REFGUID k, UINT64 *v)
{
    FakeMT *s = (FakeMT *)This;
    s->saw_guid_key++;
    if (!is_stack_addr(k)) s->bad_guid_key++;
    return IMFMediaType_GetUINT64(s->inner, k, v);
}
static HRESULT WINAPI fmt_GetDouble(IMFMediaType *This, REFGUID k, double *v) { return IMFMediaType_GetDouble(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_GetGUID(IMFMediaType *This, REFGUID k, GUID *v)
{
    FakeMT *s = (FakeMT *)This;
    s->saw_guid_key++;
    if (!is_stack_addr(k)) s->bad_guid_key++;
    return IMFMediaType_GetGUID(s->inner, k, v);
}
static HRESULT WINAPI fmt_GetStringLength(IMFMediaType *This, REFGUID k, UINT32 *l) { return IMFMediaType_GetStringLength(((FakeMT *)This)->inner, k, l); }
static HRESULT WINAPI fmt_GetString(IMFMediaType *This, REFGUID k, LPWSTR w, UINT32 c, UINT32 *l) { return IMFMediaType_GetString(((FakeMT *)This)->inner, k, w, c, l); }
static HRESULT WINAPI fmt_GetAllocatedString(IMFMediaType *This, REFGUID k, LPWSTR *w, UINT32 *l) { return IMFMediaType_GetAllocatedString(((FakeMT *)This)->inner, k, w, l); }
static HRESULT WINAPI fmt_GetBlobSize(IMFMediaType *This, REFGUID k, UINT32 *l) { return IMFMediaType_GetBlobSize(((FakeMT *)This)->inner, k, l); }
static HRESULT WINAPI fmt_GetBlob(IMFMediaType *This, REFGUID k, UINT8 *b, UINT32 sz, UINT32 *got)
{
    FakeMT *s = (FakeMT *)This;
    s->saw_blob_key++;
    if (!is_stack_addr(k)) s->bad_blob_key++;
    return IMFMediaType_GetBlob(s->inner, k, b, sz, got);
}
static HRESULT WINAPI fmt_GetAllocatedBlob(IMFMediaType *This, REFGUID k, UINT8 **b, UINT32 *sz) { return IMFMediaType_GetAllocatedBlob(((FakeMT *)This)->inner, k, b, sz); }
static HRESULT WINAPI fmt_GetUnknown(IMFMediaType *This, REFGUID k, REFIID riid, LPVOID *o) { return IMFMediaType_GetUnknown(((FakeMT *)This)->inner, k, riid, o); }
static HRESULT WINAPI fmt_SetItem(IMFMediaType *This, REFGUID k, REFPROPVARIANT v) { return IMFMediaType_SetItem(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_DeleteItem(IMFMediaType *This, REFGUID k) { return IMFMediaType_DeleteItem(((FakeMT *)This)->inner, k); }
static HRESULT WINAPI fmt_DeleteAllItems(IMFMediaType *This) { return IMFMediaType_DeleteAllItems(((FakeMT *)This)->inner); }
static HRESULT WINAPI fmt_SetUINT32(IMFMediaType *This, REFGUID k, UINT32 v) { return IMFMediaType_SetUINT32(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_SetUINT64(IMFMediaType *This, REFGUID k, UINT64 v) { return IMFMediaType_SetUINT64(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_SetDouble(IMFMediaType *This, REFGUID k, double v) { return IMFMediaType_SetDouble(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_SetGUID(IMFMediaType *This, REFGUID k, REFGUID v) { return IMFMediaType_SetGUID(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_SetString(IMFMediaType *This, REFGUID k, LPCWSTR v) { return IMFMediaType_SetString(((FakeMT *)This)->inner, k, v); }
static HRESULT WINAPI fmt_SetBlob(IMFMediaType *This, REFGUID k, const UINT8 *b, UINT32 sz) { return IMFMediaType_SetBlob(((FakeMT *)This)->inner, k, b, sz); }
static HRESULT WINAPI fmt_SetUnknown(IMFMediaType *This, REFGUID k, IUnknown *u) { return IMFMediaType_SetUnknown(((FakeMT *)This)->inner, k, u); }
static HRESULT WINAPI fmt_LockStore(IMFMediaType *This) { return IMFMediaType_LockStore(((FakeMT *)This)->inner); }
static HRESULT WINAPI fmt_UnlockStore(IMFMediaType *This) { return IMFMediaType_UnlockStore(((FakeMT *)This)->inner); }
static HRESULT WINAPI fmt_GetCount(IMFMediaType *This, UINT32 *c) { return IMFMediaType_GetCount(((FakeMT *)This)->inner, c); }
static HRESULT WINAPI fmt_GetItemByIndex(IMFMediaType *This, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFMediaType_GetItemByIndex(((FakeMT *)This)->inner, i, k, v); }
static HRESULT WINAPI fmt_CopyAllItems(IMFMediaType *This, IMFAttributes *dest)
{
    FakeMT *s = (FakeMT *)This;
    s->copy_count++;
    if (s->raise_on_copy) {
        s->raise_on_copy = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (s->release_reader_on_copy && s->reader_to_release) {
        IMFSourceReader *r = s->reader_to_release;
        s->reader_to_release = NULL;
        s->release_reader_on_copy = 0;
        IMFSourceReader_Release(r);
    }
    if (s->reenter_mft_on_copy && s->mft_to_reenter) {
        IMFTransform *m = s->mft_to_reenter;
        s->mft_to_reenter = NULL;
        s->reenter_mft_on_copy = 0;
        /* Drop input type AND drop caller's last ref to the transform while CopyAllItems runs */
        IMFTransform_SetInputType(m, 0, NULL, 0);
        IMFTransform_Release(m);
    }
    /* Verify our object is still alive and copy from inner */
    return IMFMediaType_CopyAllItems(s->inner, dest);
}
static HRESULT WINAPI fmt_GetMajorType(IMFMediaType *This, GUID *g) { return IMFMediaType_GetMajorType(((FakeMT *)This)->inner, g); }
static HRESULT WINAPI fmt_IsCompressedFormat(IMFMediaType *This, BOOL *b) { return IMFMediaType_IsCompressedFormat(((FakeMT *)This)->inner, b); }
static HRESULT WINAPI fmt_IsEqual(IMFMediaType *This, IMFMediaType *o, DWORD *f) { return IMFMediaType_IsEqual(((FakeMT *)This)->inner, o, f); }
static HRESULT WINAPI fmt_GetRepresentation(IMFMediaType *This, GUID g, LPVOID *p) { return IMFMediaType_GetRepresentation(((FakeMT *)This)->inner, g, p); }
static HRESULT WINAPI fmt_FreeRepresentation(IMFMediaType *This, GUID g, LPVOID p) { return IMFMediaType_FreeRepresentation(((FakeMT *)This)->inner, g, p); }

static IMFMediaTypeVtbl g_fmt_vtbl = {
    fmt_QI, fmt_AddRef, fmt_Release,
    fmt_GetItem, fmt_GetItemType, fmt_CompareItem, fmt_Compare,
    fmt_GetUINT32, fmt_GetUINT64, fmt_GetDouble, fmt_GetGUID,
    fmt_GetStringLength, fmt_GetString, fmt_GetAllocatedString,
    fmt_GetBlobSize, fmt_GetBlob, fmt_GetAllocatedBlob, fmt_GetUnknown,
    fmt_SetItem, fmt_DeleteItem, fmt_DeleteAllItems,
    fmt_SetUINT32, fmt_SetUINT64, fmt_SetDouble, fmt_SetGUID,
    fmt_SetString, fmt_SetBlob, fmt_SetUnknown,
    fmt_LockStore, fmt_UnlockStore, fmt_GetCount, fmt_GetItemByIndex, fmt_CopyAllItems,
    fmt_GetMajorType, fmt_IsCompressedFormat, fmt_IsEqual, fmt_GetRepresentation, fmt_FreeRepresentation
};

static FakeMT *make_fake_mt(const GUID *major, const GUID *sub, UINT32 w, UINT32 h)
{
    FakeMT *s = (FakeMT *)calloc(1, sizeof *s);
    s->iface.lpVtbl = &g_fmt_vtbl;
    s->refs = 1;
    g_MFCreateMediaType(&s->inner);
    IMFMediaType_SetGUID(s->inner, &MF_MT_MAJOR_TYPE, major);
    IMFMediaType_SetGUID(s->inner, &MF_MT_SUBTYPE, sub);
    if (w && h) {
        UINT64 fs = ((UINT64)w << 32) | h;
        IMFMediaType_SetUINT64(s->inner, &MF_MT_FRAME_SIZE, fs);
    }
    return s;
}

/* ============================================================================
 * 3. --wav-mode: SIB-FIFO-OPEN-5 + H19D-3 + H19D-4 on WavSourceReader
 * ============================================================================ */
struct wav_fifo_arg {
    WCHAR url[MAX_PATH];
    HRESULT hr;
    IMFSourceReader *sr;
};

static DWORD WINAPI wav_fifo_worker(LPVOID p)
{
    struct wav_fifo_arg *a = (struct wav_fifo_arg *)p;
    a->sr = NULL;
    a->hr = g_MFCreateSRFromUrl(a->url, NULL, &a->sr);
    return 0;
}

static void write_min_wav(const WCHAR *path)
{
    unsigned char wav[60];
    memset(wav, 0, sizeof wav);
    memcpy(wav + 0, "RIFF", 4);
    *(uint32_t *)(wav + 4) = 52;
    memcpy(wav + 8, "WAVE", 4);
    memcpy(wav + 12, "fmt ", 4);
    *(uint32_t *)(wav + 16) = 16;
    *(uint16_t *)(wav + 20) = 1;     /* PCM */
    *(uint16_t *)(wav + 22) = 1;     /* 1 ch */
    *(uint32_t *)(wav + 24) = 44100; /* rate */
    *(uint32_t *)(wav + 28) = 88200; /* avg bps */
    *(uint16_t *)(wav + 32) = 2;     /* block align */
    *(uint16_t *)(wav + 34) = 16;    /* bits */
    memcpy(wav + 36, "data", 4);
    *(uint32_t *)(wav + 40) = 16;
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wav, sizeof wav, &wr, NULL);
        CloseHandle(hf);
    }
}

struct wav_seh_arg {
    IMFSourceReader *sr;
    IMFMediaType *mt;
};
static void wav_set_mt_call(void *p)
{
    struct wav_seh_arg *a = (struct wav_seh_arg *)p;
    IMFSourceReader_SetCurrentMediaType(a->sr, 0, NULL, a->mt);
}

static void test_wav_mode(const WCHAR *dir)
{
    CHECK(g_MFStartup && g_MFCreateSRFromUrl && g_MFCreateMediaType, "MF procs loaded");
    if (!g_MFStartup || !g_MFCreateSRFromUrl || !g_MFCreateMediaType) return;
    CHECK(SUCCEEDED(g_MFStartup(MF_VERSION, MFSTARTUP_LITE)), "MFStartup");

    /* SIB-FIFO-OPEN-5: WavSourceReader::open on FIFO must not hang */
    struct wav_fifo_arg wa;
    memset(&wa, 0, sizeof wa);
    _snwprintf(wa.url, MAX_PATH - 1, L"%s\\fake.wav", dir);
    HANDLE th = CreateThread(NULL, 0, wav_fifo_worker, &wa, 0, NULL);
    CHECK(th != NULL, "wav_fifo CreateThread");
    if (th) {
        DWORD w = WaitForSingleObject(th, 1500);
        CHECK(w == WAIT_OBJECT_0, "SIB-FIFO-OPEN-5: WavSourceReader::open hung on FIFO (w=%lu)", (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            CHECK(FAILED(wa.hr) && wa.sr == NULL, "WavSourceReader::open FIFO hr=0x%lx", (unsigned long)wa.hr);
            if (wa.sr) IMFSourceReader_Release(wa.sr);
        }
        CloseHandle(th);
    }

    /* H19D-3 + H19D-4 on WavSourceReader::SetCurrentMediaType */
    WCHAR good_wav[MAX_PATH];
    _snwprintf(good_wav, MAX_PATH - 1, L"%s\\valid.wav", dir);
    write_min_wav(good_wav);

    IMFSourceReader *sr = NULL;
    HRESULT hr = g_MFCreateSRFromUrl(good_wav, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "WavSourceReader valid.wav hr=0x%lx", (unsigned long)hr);
    if (sr) {
        FakeMT *mt = make_fake_mt(&MFMediaType_Audio, &L_MFAudioFormat_PCM, 0, 0);
        mt->release_reader_on_copy = 1;
        mt->reader_to_release = sr; /* drops caller's last ref inside CopyAllItems! */
        hr = IMFSourceReader_SetCurrentMediaType(sr, 0, NULL, &mt->iface);
        CHECK(SUCCEEDED(hr), "H19D-4 WavSourceReader SelfPin hr=0x%lx", (unsigned long)hr);
        CHECK(mt->saw_guid_key >= 2 && mt->bad_guid_key == 0,
              "H19D-3 WavSourceReader SetCurrentMediaType saw=%d bad=%d", mt->saw_guid_key, mt->bad_guid_key);
        IMFMediaType_Release(&mt->iface);
    }

    /* SEH unwind inside WavSourceReader::SetCurrentMediaType (clone held in CallRefs) */
    sr = NULL;
    hr = g_MFCreateSRFromUrl(good_wav, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "WavSourceReader #2 hr=0x%lx", (unsigned long)hr);
    if (sr) {
        FakeMT *mt = make_fake_mt(&MFMediaType_Audio, &L_MFAudioFormat_PCM, 0, 0);
        mt->raise_on_copy = 1;
        struct wav_seh_arg sa = { sr, &mt->iface };
        struct seh_ctx ctx = { 0 };
        int caught = seh_call(wav_set_mt_call, &sa, &ctx);
        CHECK(caught == 1 && ctx.code == TEST_SEH_CODE, "WavSourceReader SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
        IMFSourceReader_Release(sr);
        IMFMediaType_Release(&mt->iface);
    }
    g_MFShutdown();
}

/* ============================================================================
 * 4. H19D-3 on GenericSourceReader (src/mfreader.cpp)
 * ============================================================================ */
typedef struct FakeMediaSource {
    IMFMediaSource iface;
    LONG refs;
    IMFPresentationDescriptor *pd;
    int saw_qi, bad_qi;
    int saw_start, bad_start_fmt;
} FakeMediaSource;

static HRESULT WINAPI fms_QI(IMFMediaSource *This, REFIID riid, void **ppv)
{
    FakeMediaSource *s = (FakeMediaSource *)This;
    if (IsEqualIID(riid, &IID_IMFMediaSource)) {
        s->saw_qi++;
        if (!is_stack_addr(riid)) s->bad_qi++;
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) || IsEqualIID(riid, &IID_IMFMediaSource)) {
        *ppv = This;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fms_AddRef(IMFMediaSource *This) { return (ULONG)InterlockedIncrement(&((FakeMediaSource *)This)->refs); }
static ULONG WINAPI fms_Release(IMFMediaSource *This)
{
    FakeMediaSource *s = (FakeMediaSource *)This;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        if (s->pd) IMFPresentationDescriptor_Release(s->pd);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fms_GetEvent(IMFMediaSource *This, DWORD f, IMFMediaEvent **ev) { (void)This; (void)f; *ev = NULL; return MF_E_NO_EVENTS_AVAILABLE; }
static HRESULT WINAPI fms_BeginGetEvent(IMFMediaSource *This, IMFAsyncCallback *cb, IUnknown *st) { (void)This; (void)cb; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI fms_EndGetEvent(IMFMediaSource *This, IMFAsyncResult *r, IMFMediaEvent **ev) { (void)This; (void)r; *ev = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fms_QueueEvent(IMFMediaSource *This, MediaEventType t, REFGUID g, HRESULT h, const PROPVARIANT *v) { (void)This; (void)t; (void)g; (void)h; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fms_GetChars(IMFMediaSource *This, DWORD *c) { (void)This; *c = 0; return S_OK; }
static HRESULT WINAPI fms_CreatePD(IMFMediaSource *This, IMFPresentationDescriptor **pd)
{
    FakeMediaSource *s = (FakeMediaSource *)This;
    *pd = s->pd;
    IMFPresentationDescriptor_AddRef(s->pd);
    return S_OK;
}
static HRESULT WINAPI fms_Start(IMFMediaSource *This, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)pd; (void)pos;
    FakeMediaSource *s = (FakeMediaSource *)This;
    s->saw_start++;
    if (!is_stack_addr(fmt)) s->bad_start_fmt++;
    return E_FAIL;
}
static HRESULT WINAPI fms_Stop(IMFMediaSource *This) { (void)This; return S_OK; }
static HRESULT WINAPI fms_Pause(IMFMediaSource *This) { (void)This; return S_OK; }
static HRESULT WINAPI fms_Shutdown(IMFMediaSource *This) { (void)This; return S_OK; }

static IMFMediaSourceVtbl g_fms_vtbl = {
    fms_QI, fms_AddRef, fms_Release,
    fms_GetEvent, fms_BeginGetEvent, fms_EndGetEvent, fms_QueueEvent,
    fms_GetChars, fms_CreatePD, fms_Start, fms_Stop, fms_Pause, fms_Shutdown
};

static void test_generic_reader_h19d3(void)
{
    IMFMediaType *nat = NULL;
    g_MFCreateMediaType(&nat);
    IMFMediaType_SetGUID(nat, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(nat, &MF_MT_SUBTYPE, &L_MFAudioFormat_PCM);
    IMFStreamDescriptor *sd = NULL;
    g_MFCreateStreamDesc(0, 1, &nat, &sd);
    IMFPresentationDescriptor *pd = NULL;
    g_MFCreatePresDesc(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    FakeMediaSource *ms = (FakeMediaSource *)calloc(1, sizeof *ms);
    ms->iface.lpVtbl = &g_fms_vtbl;
    ms->refs = 1;
    ms->pd = pd;

    IMFSourceReader *sr = NULL;
    HRESULT hr = g_MFCreateSRFromSrc(&ms->iface, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "GenericSourceReader create hr=0x%lx", (unsigned long)hr);
    CHECK(ms->saw_qi >= 1 && ms->bad_qi == 0, "H19D-3 MFCreateSRFromSrc QI saw=%d bad=%d", ms->saw_qi, ms->bad_qi);
    if (sr) {
        FakeMT *req = make_fake_mt(&MFMediaType_Audio, &L_MFAudioFormat_PCM, 0, 0);
        hr = IMFSourceReader_SetCurrentMediaType(sr, 0, NULL, &req->iface);
        CHECK(SUCCEEDED(hr), "GenericSourceReader SetCurrentMediaType hr=0x%lx", (unsigned long)hr);
        CHECK(req->saw_guid_key >= 2 && req->bad_guid_key == 0,
              "H19D-3 GenericSourceReader SetCurrentMediaType saw=%d bad=%d", req->saw_guid_key, req->bad_guid_key);
        IMFMediaType_Release(&req->iface);

        DWORD act = 0, fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        IMFSourceReader_ReadSample(sr, 0, 0, &act, &fl, &ts, &smp);
        CHECK(ms->saw_start >= 1 && ms->bad_start_fmt == 0,
              "H19D-3 GenericSourceReader start_source fmt saw=%d bad=%d", ms->saw_start, ms->bad_start_fmt);
        IMFSourceReader_Release(sr);
    }
    IMFMediaSource_Release(&ms->iface);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(nat);
}

/* ============================================================================
 * 5. H19D-3 + H19D-4 on VideoProcessorMFT (src/mftransform.cpp)
 * ============================================================================ */
typedef struct FakeBuf {
    IMFMediaBuffer iface;
    LONG refs;
    int saw_qi, bad_qi;
    BYTE data[16 * 16 * 4];
} FakeBuf;

static HRESULT WINAPI fb_QI(IMFMediaBuffer *This, REFIID riid, void **ppv)
{
    FakeBuf *s = (FakeBuf *)This;
    s->saw_qi++;
    if (!is_stack_addr(riid)) s->bad_qi++;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaBuffer)) {
        *ppv = This;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fb_AddRef(IMFMediaBuffer *This) { return (ULONG)InterlockedIncrement(&((FakeBuf *)This)->refs); }
static ULONG WINAPI fb_Release(IMFMediaBuffer *This)
{
    FakeBuf *s = (FakeBuf *)This;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI fb_Lock(IMFMediaBuffer *This, BYTE **p, DWORD *mx, DWORD *cur)
{
    FakeBuf *s = (FakeBuf *)This;
    if (p) *p = s->data;
    if (mx) *mx = sizeof s->data;
    if (cur) *cur = sizeof s->data;
    return S_OK;
}
static HRESULT WINAPI fb_Unlock(IMFMediaBuffer *This) { (void)This; return S_OK; }
static HRESULT WINAPI fb_GetCurLen(IMFMediaBuffer *This, DWORD *l) { *l = sizeof(((FakeBuf *)This)->data); return S_OK; }
static HRESULT WINAPI fb_SetCurLen(IMFMediaBuffer *This, DWORD l) { (void)This; (void)l; return S_OK; }
static HRESULT WINAPI fb_GetMaxLen(IMFMediaBuffer *This, DWORD *l) { *l = sizeof(((FakeBuf *)This)->data); return S_OK; }

static IMFMediaBufferVtbl g_fb_vtbl = {
    fb_QI, fb_AddRef, fb_Release, fb_Lock, fb_Unlock, fb_GetCurLen, fb_SetCurLen, fb_GetMaxLen
};

typedef struct FakeSample {
    IMFSample iface;
    LONG refs;
    IMFSample *inner;
    int saw_key, bad_key;
    int saw_set_key, bad_set_key;
} FakeSample;

static HRESULT WINAPI fs_QI(IMFSample *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFSample)) {
        *ppv = This;
        InterlockedIncrement(&((FakeSample *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_AddRef(IMFSample *This) { return (ULONG)InterlockedIncrement(&((FakeSample *)This)->refs); }
static ULONG WINAPI fs_Release(IMFSample *This)
{
    FakeSample *s = (FakeSample *)This;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) { if (s->inner) IMFSample_Release(s->inner); free(s); }
    return (ULONG)r;
}
static HRESULT WINAPI fs_GetItem(IMFSample *This, REFGUID k, PROPVARIANT *v) { return IMFSample_GetItem(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_GetItemType(IMFSample *This, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFSample_GetItemType(((FakeSample *)This)->inner, k, t); }
static HRESULT WINAPI fs_CompareItem(IMFSample *This, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFSample_CompareItem(((FakeSample *)This)->inner, k, v, r); }
static HRESULT WINAPI fs_Compare(IMFSample *This, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFSample_Compare(((FakeSample *)This)->inner, o, m, r); }
static HRESULT WINAPI fs_GetUINT32(IMFSample *This, REFGUID k, UINT32 *v)
{
    FakeSample *s = (FakeSample *)This;
    s->saw_key++;
    if (!is_stack_addr(k)) s->bad_key++;
    return IMFSample_GetUINT32(s->inner, k, v);
}
static HRESULT WINAPI fs_GetUINT64(IMFSample *This, REFGUID k, UINT64 *v) { return IMFSample_GetUINT64(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_GetDouble(IMFSample *This, REFGUID k, double *v) { return IMFSample_GetDouble(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_GetGUID(IMFSample *This, REFGUID k, GUID *v) { return IMFSample_GetGUID(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_GetStringLength(IMFSample *This, REFGUID k, UINT32 *l) { return IMFSample_GetStringLength(((FakeSample *)This)->inner, k, l); }
static HRESULT WINAPI fs_GetString(IMFSample *This, REFGUID k, LPWSTR w, UINT32 c, UINT32 *l) { return IMFSample_GetString(((FakeSample *)This)->inner, k, w, c, l); }
static HRESULT WINAPI fs_GetAllocatedString(IMFSample *This, REFGUID k, LPWSTR *w, UINT32 *l) { return IMFSample_GetAllocatedString(((FakeSample *)This)->inner, k, w, l); }
static HRESULT WINAPI fs_GetBlobSize(IMFSample *This, REFGUID k, UINT32 *l) { return IMFSample_GetBlobSize(((FakeSample *)This)->inner, k, l); }
static HRESULT WINAPI fs_GetBlob(IMFSample *This, REFGUID k, UINT8 *b, UINT32 sz, UINT32 *g) { return IMFSample_GetBlob(((FakeSample *)This)->inner, k, b, sz, g); }
static HRESULT WINAPI fs_GetAllocatedBlob(IMFSample *This, REFGUID k, UINT8 **b, UINT32 *sz) { return IMFSample_GetAllocatedBlob(((FakeSample *)This)->inner, k, b, sz); }
static HRESULT WINAPI fs_GetUnknown(IMFSample *This, REFGUID k, REFIID riid, LPVOID *o) { return IMFSample_GetUnknown(((FakeSample *)This)->inner, k, riid, o); }
static HRESULT WINAPI fs_SetItem(IMFSample *This, REFGUID k, REFPROPVARIANT v) { return IMFSample_SetItem(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_DeleteItem(IMFSample *This, REFGUID k) { return IMFSample_DeleteItem(((FakeSample *)This)->inner, k); }
static HRESULT WINAPI fs_DeleteAllItems(IMFSample *This) { return IMFSample_DeleteAllItems(((FakeSample *)This)->inner); }
static HRESULT WINAPI fs_SetUINT32(IMFSample *This, REFGUID k, UINT32 v)
{
    FakeSample *s = (FakeSample *)This;
    s->saw_set_key++;
    if (!is_stack_addr(k)) s->bad_set_key++;
    return IMFSample_SetUINT32(s->inner, k, v);
}
static HRESULT WINAPI fs_SetUINT64(IMFSample *This, REFGUID k, UINT64 v) { return IMFSample_SetUINT64(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_SetDouble(IMFSample *This, REFGUID k, double v) { return IMFSample_SetDouble(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_SetGUID(IMFSample *This, REFGUID k, REFGUID v) { return IMFSample_SetGUID(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_SetString(IMFSample *This, REFGUID k, LPCWSTR v) { return IMFSample_SetString(((FakeSample *)This)->inner, k, v); }
static HRESULT WINAPI fs_SetBlob(IMFSample *This, REFGUID k, const UINT8 *b, UINT32 sz) { return IMFSample_SetBlob(((FakeSample *)This)->inner, k, b, sz); }
static HRESULT WINAPI fs_SetUnknown(IMFSample *This, REFGUID k, IUnknown *u) { return IMFSample_SetUnknown(((FakeSample *)This)->inner, k, u); }
static HRESULT WINAPI fs_LockStore(IMFSample *This) { return IMFSample_LockStore(((FakeSample *)This)->inner); }
static HRESULT WINAPI fs_UnlockStore(IMFSample *This) { return IMFSample_UnlockStore(((FakeSample *)This)->inner); }
static HRESULT WINAPI fs_GetCount(IMFSample *This, UINT32 *c) { return IMFSample_GetCount(((FakeSample *)This)->inner, c); }
static HRESULT WINAPI fs_GetItemByIndex(IMFSample *This, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFSample_GetItemByIndex(((FakeSample *)This)->inner, i, k, v); }
static HRESULT WINAPI fs_CopyAllItems(IMFSample *This, IMFAttributes *d) { return IMFSample_CopyAllItems(((FakeSample *)This)->inner, d); }
static HRESULT WINAPI fs_GetSampleFlags(IMFSample *This, DWORD *f) { return IMFSample_GetSampleFlags(((FakeSample *)This)->inner, f); }
static HRESULT WINAPI fs_SetSampleFlags(IMFSample *This, DWORD f) { return IMFSample_SetSampleFlags(((FakeSample *)This)->inner, f); }
static HRESULT WINAPI fs_GetSampleTime(IMFSample *This, LONGLONG *t) { return IMFSample_GetSampleTime(((FakeSample *)This)->inner, t); }
static HRESULT WINAPI fs_SetSampleTime(IMFSample *This, LONGLONG t) { return IMFSample_SetSampleTime(((FakeSample *)This)->inner, t); }
static HRESULT WINAPI fs_GetSampleDuration(IMFSample *This, LONGLONG *d) { return IMFSample_GetSampleDuration(((FakeSample *)This)->inner, d); }
static HRESULT WINAPI fs_SetSampleDuration(IMFSample *This, LONGLONG d) { return IMFSample_SetSampleDuration(((FakeSample *)This)->inner, d); }
static HRESULT WINAPI fs_GetBufferCount(IMFSample *This, DWORD *c) { return IMFSample_GetBufferCount(((FakeSample *)This)->inner, c); }
static HRESULT WINAPI fs_GetBufferByIndex(IMFSample *This, DWORD i, IMFMediaBuffer **b) { return IMFSample_GetBufferByIndex(((FakeSample *)This)->inner, i, b); }
static HRESULT WINAPI fs_ConvertToContig(IMFSample *This, IMFMediaBuffer **b) { return IMFSample_ConvertToContiguousBuffer(((FakeSample *)This)->inner, b); }
static HRESULT WINAPI fs_AddBuffer(IMFSample *This, IMFMediaBuffer *b) { return IMFSample_AddBuffer(((FakeSample *)This)->inner, b); }
static HRESULT WINAPI fs_RemoveBufferByIndex(IMFSample *This, DWORD i) { return IMFSample_RemoveBufferByIndex(((FakeSample *)This)->inner, i); }
static HRESULT WINAPI fs_RemoveAllBuffers(IMFSample *This) { return IMFSample_RemoveAllBuffers(((FakeSample *)This)->inner); }
static HRESULT WINAPI fs_GetTotalLength(IMFSample *This, DWORD *l) { return IMFSample_GetTotalLength(((FakeSample *)This)->inner, l); }
static HRESULT WINAPI fs_CopyToBuffer(IMFSample *This, IMFMediaBuffer *b) { return IMFSample_CopyToBuffer(((FakeSample *)This)->inner, b); }

static IMFSampleVtbl g_fs_vtbl = {
    fs_QI, fs_AddRef, fs_Release,
    fs_GetItem, fs_GetItemType, fs_CompareItem, fs_Compare,
    fs_GetUINT32, fs_GetUINT64, fs_GetDouble, fs_GetGUID,
    fs_GetStringLength, fs_GetString, fs_GetAllocatedString,
    fs_GetBlobSize, fs_GetBlob, fs_GetAllocatedBlob, fs_GetUnknown,
    fs_SetItem, fs_DeleteItem, fs_DeleteAllItems,
    fs_SetUINT32, fs_SetUINT64, fs_SetDouble, fs_SetGUID,
    fs_SetString, fs_SetBlob, fs_SetUnknown,
    fs_LockStore, fs_UnlockStore, fs_GetCount, fs_GetItemByIndex, fs_CopyAllItems,
    fs_GetSampleFlags, fs_SetSampleFlags, fs_GetSampleTime, fs_SetSampleTime,
    fs_GetSampleDuration, fs_SetSampleDuration, fs_GetBufferCount, fs_GetBufferByIndex,
    fs_ConvertToContig, fs_AddBuffer, fs_RemoveBufferByIndex, fs_RemoveAllBuffers,
    fs_GetTotalLength, fs_CopyToBuffer
};

static void test_mftransform_h19d3_d4(void)
{
    /* H19D-4: GetInputCurrentType reentrant SetInputType(NULL) + self-Release */
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance VideoProcessorMFT #1 hr=0x%lx", (unsigned long)hr);
    if (mft) {
        FakeMT *in_mt = make_fake_mt(&MFMediaType_Video, &L_MFVideoFormat_NV12, 16, 16);
        hr = IMFTransform_SetInputType(mft, 0, &in_mt->iface, 0);
        CHECK(SUCCEEDED(hr), "VP SetInputType #1 hr=0x%lx", (unsigned long)hr);
        in_mt->reenter_mft_on_copy = 1;
        in_mt->mft_to_reenter = mft;
        IMFMediaType *got = NULL;
        hr = IMFTransform_GetInputCurrentType(mft, 0, &got);
        CHECK(SUCCEEDED(hr) && got != NULL, "H19D-4 GetInputCurrentType reentrant+self-Release hr=0x%lx", (unsigned long)hr);
        if (got) IMFMediaType_Release(got);
        IMFMediaType_Release(&in_mt->iface);
    }

    /* H19D-4: GetOutputAvailableType(0, 0) reentrant SetInputType(NULL) + self-Release */
    mft = NULL;
    hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance VideoProcessorMFT #2 hr=0x%lx", (unsigned long)hr);
    if (mft) {
        FakeMT *in_mt = make_fake_mt(&MFMediaType_Video, &L_MFVideoFormat_NV12, 16, 16);
        hr = IMFTransform_SetInputType(mft, 0, &in_mt->iface, 0);
        CHECK(SUCCEEDED(hr), "VP SetInputType #2 hr=0x%lx", (unsigned long)hr);
        in_mt->reenter_mft_on_copy = 1;
        in_mt->mft_to_reenter = mft;
        IMFMediaType *got = NULL;
        hr = IMFTransform_GetOutputAvailableType(mft, 0, 0, &got);
        CHECK(SUCCEEDED(hr) && got != NULL, "H19D-4 GetOutputAvailableType reentrant+self-Release hr=0x%lx", (unsigned long)hr);
        if (got) IMFMediaType_Release(got);
        IMFMediaType_Release(&in_mt->iface);
    }

    /* H19D-3: read_aperture + ProcessInput + lock_2d_buf stack GUIDs/IIDs */
    mft = NULL;
    hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance VideoProcessorMFT #3 hr=0x%lx", (unsigned long)hr);
    if (mft) {
        FakeMT *in_mt = make_fake_mt(&MFMediaType_Video, &L_MFVideoFormat_NV12, 16, 16);
        IMFMediaType *out_mt = NULL;
        g_MFCreateMediaType(&out_mt);
        IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &L_MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(out_mt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
        CHECK(SUCCEEDED(IMFTransform_SetInputType(mft, 0, &in_mt->iface, 0)), "VP SetInputType #3");
        CHECK(SUCCEEDED(IMFTransform_SetOutputType(mft, 0, out_mt, 0)), "VP SetOutputType #3");
        CHECK(in_mt->saw_blob_key >= 1 && in_mt->bad_blob_key == 0,
              "H19D-3 VP read_aperture GetBlob saw=%d bad=%d", in_mt->saw_blob_key, in_mt->bad_blob_key);

        FakeSample *fs = (FakeSample *)calloc(1, sizeof *fs);
        fs->iface.lpVtbl = &g_fs_vtbl;
        fs->refs = 1;
        g_MFCreateSample(&fs->inner);
        IMFSample_SetSampleTime(fs->inner, 0);
        IMFSample_SetSampleDuration(fs->inner, 333333);
        IMFSample_SetUINT32(fs->inner, &MFSampleExtension_Discontinuity, 1);
        FakeBuf *in_buf = (FakeBuf *)calloc(1, sizeof *in_buf);
        in_buf->iface.lpVtbl = &g_fb_vtbl;
        in_buf->refs = 1;
        IMFSample_AddBuffer(fs->inner, &in_buf->iface);
        hr = IMFTransform_ProcessInput(mft, 0, &fs->iface, 0);
        CHECK(SUCCEEDED(hr), "VP ProcessInput hr=0x%lx", (unsigned long)hr);
        CHECK(fs->saw_key >= 1 && fs->bad_key == 0,
              "H19D-3 VP ProcessInput GetUINT32 saw=%d bad=%d", fs->saw_key, fs->bad_key);

        /* Reset FakeMT counters to pin wrap_input / vp_sw_convert GetGUID/GetUINT64/GetUINT32
         * and use a guest FakeSample dst to pin ProcessOutput dst->SetUINT32(CleanPoint/Discontinuity). */
        in_mt->saw_guid_key = 0;
        in_mt->bad_guid_key = 0;
        FakeSample *out_fs = (FakeSample *)calloc(1, sizeof *out_fs);
        out_fs->iface.lpVtbl = &g_fs_vtbl;
        out_fs->refs = 1;
        g_MFCreateSample(&out_fs->inner);
        FakeBuf *out_buf = (FakeBuf *)calloc(1, sizeof *out_buf);
        out_buf->iface.lpVtbl = &g_fb_vtbl;
        out_buf->refs = 1;
        IMFSample_AddBuffer(out_fs->inner, &out_buf->iface);
        MFT_OUTPUT_DATA_BUFFER odb = { 0, &out_fs->iface, 0, NULL };
        DWORD st = 0;
        hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
        CHECK(SUCCEEDED(hr), "VP ProcessOutput hr=0x%lx", (unsigned long)hr);
        CHECK(out_buf->saw_qi >= 2 && out_buf->bad_qi == 0,
              "H19D-3 VP lock_2d_buf QI saw=%d bad=%d", out_buf->saw_qi, out_buf->bad_qi);
        CHECK(in_mt->saw_guid_key >= 2 && in_mt->bad_guid_key == 0,
              "H19D-3 VP wrap_input/vp_sw_convert in_ saw=%d bad=%d", in_mt->saw_guid_key, in_mt->bad_guid_key);
        CHECK(out_fs->saw_set_key >= 2 && out_fs->bad_set_key == 0,
              "H19D-3 VP ProcessOutput dst SetUINT32 saw=%d bad=%d", out_fs->saw_set_key, out_fs->bad_set_key);

        IMFMediaBuffer_Release(&out_buf->iface);
        IMFSample_Release(&out_fs->iface);
        IMFMediaBuffer_Release(&in_buf->iface);
        IMFSample_Release(&fs->iface);
        IMFMediaType_Release(out_mt);
        IMFMediaType_Release(&in_mt->iface);
        IMFTransform_Release(mft);
    }
}

/* ============================================================================
 * 6. H19D-3 + H19B-9 on audio.cpp (EndpointTopology QI + NotificationClient)
 * ============================================================================ */
typedef struct FakeConn {
    IConnector iface;
    LONG refs;
    int saw_qi, bad_qi;
} FakeConn;

static HRESULT WINAPI fc_QI(IConnector *This, REFIID riid, void **ppv)
{
    FakeConn *s = (FakeConn *)This;
    s->saw_qi++;
    if (!is_stack_addr(riid)) s->bad_qi++;
    if (IsEqualIID(riid, &L_IID_IConnector) || IsEqualIID(riid, &L_IID_IPart) || IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = This;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fc_AddRef(IConnector *This) { return (ULONG)InterlockedIncrement(&((FakeConn *)This)->refs); }
static ULONG WINAPI fc_Release(IConnector *This) { return (ULONG)InterlockedDecrement(&((FakeConn *)This)->refs); }
static HRESULT WINAPI fc_GetType(IConnector *This, ConnectorType *t) { (void)This; *t = Unknown_Connector; return S_OK; }
static HRESULT WINAPI fc_GetDataFlow(IConnector *This, DataFlow *f) { (void)This; *f = In; return S_OK; }
static HRESULT WINAPI fc_ConnectTo(IConnector *This, IConnector *c) { (void)This; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fc_Disconnect(IConnector *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI fc_IsConnected(IConnector *This, BOOL *b) { (void)This; *b = FALSE; return S_OK; }
static HRESULT WINAPI fc_GetConnectedTo(IConnector *This, IConnector **c) { (void)This; *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fc_GetConnId(IConnector *This, LPWSTR *w) { (void)This; *w = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fc_GetDevId(IConnector *This, LPWSTR *w) { (void)This; *w = NULL; return E_NOTIMPL; }

static IConnectorVtbl g_fc_vtbl = {
    fc_QI, fc_AddRef, fc_Release,
    fc_GetType, fc_GetDataFlow, fc_ConnectTo, fc_Disconnect,
    fc_IsConnected, fc_GetConnectedTo, fc_GetConnId, fc_GetDevId
};

typedef struct DummyNotif {
    IMMNotificationClient iface;
    LONG refs;
} DummyNotif;
static HRESULT WINAPI dn_QI(IMMNotificationClient *This, REFIID riid, void **ppv) { (void)riid; *ppv = This; return S_OK; }
static ULONG WINAPI dn_AddRef(IMMNotificationClient *This) { return (ULONG)InterlockedIncrement(&((DummyNotif *)This)->refs); }
static ULONG WINAPI dn_Release(IMMNotificationClient *This) { return (ULONG)InterlockedDecrement(&((DummyNotif *)This)->refs); }
static HRESULT WINAPI dn_State(IMMNotificationClient *This, LPCWSTR id, DWORD st) { (void)This; (void)id; (void)st; return S_OK; }
static HRESULT WINAPI dn_Added(IMMNotificationClient *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT WINAPI dn_Removed(IMMNotificationClient *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT WINAPI dn_Default(IMMNotificationClient *This, EDataFlow f, ERole r, LPCWSTR id) { (void)This; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT WINAPI dn_Prop(IMMNotificationClient *This, LPCWSTR id, const PROPERTYKEY k) { (void)This; (void)id; (void)k; return S_OK; }
static IMMNotificationClientVtbl g_dn_vtbl = { dn_QI, dn_AddRef, dn_Release, dn_State, dn_Added, dn_Removed, dn_Default, dn_Prop };

static void test_audio_h19(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_MMDeviceEnum, NULL, CLSCTX_ALL, &L_IID_IMMDeviceEnum, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (!en) return;

    DummyNotif dn = { { &g_dn_vtbl }, 1 };
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &dn.iface) == S_OK, "RegNotif");
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &dn.iface) == S_OK, "UnregNotif");

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
    if (dev) {
        IDeviceTopology *topo = NULL;
        hr = IMMDevice_Activate(dev, &L_IID_IDeviceTopology, CLSCTX_ALL, NULL, (void **)&topo);
        CHECK(SUCCEEDED(hr) && topo != NULL, "Activate IDeviceTopology hr=0x%lx", (unsigned long)hr);
        if (topo) {
            IConnector *con = NULL;
            hr = IDeviceTopology_GetConnector(topo, 0, &con);
            CHECK(SUCCEEDED(hr) && con != NULL, "GetConnector(0) hr=0x%lx", (unsigned long)hr);
            if (con) {
                FakeConn fc = { { &g_fc_vtbl }, 1, 0, 0 };
                IConnector_ConnectTo(con, &fc.iface);
                CHECK(fc.saw_qi >= 1 && fc.bad_qi == 0,
                      "H19D-3 audio ConnectTo QI saw=%d bad=%d", fc.saw_qi, fc.bad_qi);
                IConnector_Release(con);
            }
            FakeConn fp = { { &g_fc_vtbl }, 1, 0, 0 };
            IPartsList *pl = NULL;
            IDeviceTopology_GetSignalPath(topo, (IPart *)&fp.iface, (IPart *)&fp.iface, FALSE, &pl);
            CHECK(fp.saw_qi >= 2 && fp.bad_qi == 0,
                  "H19D-3 audio GetSignalPath QI saw=%d bad=%d", fp.saw_qi, fp.bad_qi);
            if (pl) IPartsList_Release(pl);
            IDeviceTopology_Release(topo);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ============================================================================
 * 7. SIB-ELIDED-MALLOC-15 (gdiplus_image.cpp) & SIB-ELIDED-MALLOC-20 (rpc_rt.cpp)
 * ============================================================================ */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { UINT id; ULONG length; WORD type; void *value; } PropertyItem_;
typedef int (WINAPI *pGdiplusStartup_t)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *pGdiplusShutdown_t)(ULONG_PTR);
typedef int (WINAPI *pGdipCreateBitmapFromScan0_t)(INT, INT, INT, INT, BYTE *, void **);
typedef int (WINAPI *pGdipSetPropertyItem_t)(void *, const PropertyItem_ *);
typedef int (WINAPI *pGdipGetPropertyItemSize_t)(void *, UINT, UINT *);
typedef int (WINAPI *pGdipDisposeImage_t)(void *);

typedef LONG (WINAPI *pRpcMgmtInqIfIds_t)(void *, void **);
typedef LONG (WINAPI *pRpcIfIdVectorFree_t)(void **);

static void test_gdip_rpc(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary gdiplus.dll");
    if (gp) {
        pGdiplusStartup_t pStart = (pGdiplusStartup_t)GetProcAddress(gp, "GdiplusStartup");
        pGdiplusShutdown_t pShut = (pGdiplusShutdown_t)GetProcAddress(gp, "GdiplusShutdown");
        pGdipCreateBitmapFromScan0_t pBmp = (pGdipCreateBitmapFromScan0_t)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
        pGdipSetPropertyItem_t pSet = (pGdipSetPropertyItem_t)GetProcAddress(gp, "GdipSetPropertyItem");
        pGdipGetPropertyItemSize_t pSz = (pGdipGetPropertyItemSize_t)GetProcAddress(gp, "GdipGetPropertyItemSize");
        pGdipDisposeImage_t pDisp = (pGdipDisposeImage_t)GetProcAddress(gp, "GdipDisposeImage");
        ULONG_PTR tok = 0;
        GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
        if (pStart && pStart(&tok, &in, NULL) == 0) {
            void *bmp = NULL;
            CHECK(pBmp && pBmp(4, 4, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
            if (bmp) {
                char val[8] = "TITANIA";
                PropertyItem_ it = { 0x010E, 8, 2 /* ASCII */, val };
                CHECK(pSet(bmp, &it) == 0, "GdipSetPropertyItem ok");
                UINT sz = 0;
                CHECK(pSz(bmp, 0x010E, &sz) == 0 && sz == sizeof(PropertyItem_) + 8, "GdipGetPropertyItemSize sz=%u", sz);
                pDisp(bmp);
            }
            pShut(tok);
        }
    }

    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4.dll");
    if (rpc) {
        pRpcMgmtInqIfIds_t pInq = (pRpcMgmtInqIfIds_t)GetProcAddress(rpc, "RpcMgmtInqIfIds");
        pRpcIfIdVectorFree_t pFree = (pRpcIfIdVectorFree_t)GetProcAddress(rpc, "RpcIfIdVectorFree");
        void *vec = NULL;
        LONG r = pInq ? pInq(NULL, &vec) : -1;
        CHECK(r == 0 || r == 1717 /* RPC_S_NO_INTERFACES */, "RpcMgmtInqIfIds r=%ld", (long)r);
        if (r == 0 && vec && pFree) pFree(&vec);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-ok") == 0)
        return 0;

    int wav_mode = 0;
    const char *dir_a = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--wav-mode") == 0) wav_mode = 1;
        else dir_a = argv[i];
    }
    if (!dir_a) {
        fprintf(stderr, "usage: %s [--wav-mode] <Z:dir>\n", argv[0]);
        return 2;
    }
    WCHAR dir_w[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, dir_a, -1, dir_w, MAX_PATH);

    init_mf_procs();

    if (wav_mode) {
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        test_wav_mode(dir_w);
        CoUninitialize();
        printf("WAV pass=%ld fail=%ld\n", g_pass, g_fail);
        fflush(stdout);
        ExitProcess(g_fail ? 1 : 0);
    }

    test_spawn_fifo(dir_w);
    test_ktm_fifo();

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (g_MFStartup && SUCCEEDED(g_MFStartup(MF_VERSION, MFSTARTUP_LITE))) {
        test_generic_reader_h19d3();
        test_mftransform_h19d3_d4();
        g_MFShutdown();
    } else {
        CHECK(0, "MFStartup failed");
    }
    test_audio_h19();
    test_gdip_rpc();
    CoUninitialize();

    printf("MAIN pass=%ld fail=%ld\n", g_pass, g_fail);
    if (g_fail == 0) puts("TEST_POST140_H19_FIFO_1440 OK");
    fflush(stdout);
    ExitProcess(g_fail ? 1 : 0);
}
