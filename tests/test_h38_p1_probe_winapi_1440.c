/* Regression test for H38-PU-01: WINAPI (ms_abi / __stdcall) probe leaves
 * tt_mem_readable, tt_mem_writable, tt_probe_peek_copy, and tt_probe_poke_copy.
 * Verifies valid & faulting (NULL, wraparound, PAGE_NOACCESS, PAGE_READONLY,
 * PAGE_GUARD, multi-page RW|RO, RW|NOACCESS, RW|GUARD) behavior and x64 XMM6-15
 * callee-saved register preservation across all 4 probe paths. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct IMFAttributesVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *GetItem)(void *This, const GUID *key, void *value);
    HRESULT (WINAPI *GetItemType)(void *This, const GUID *key, DWORD *type);
    HRESULT (WINAPI *CompareItem)(void *This, const GUID *key, const void *value, BOOL *result);
    HRESULT (WINAPI *Compare)(void *This, void *theirs, int match, BOOL *result);
    HRESULT (WINAPI *GetUINT32)(void *This, const GUID *key, UINT *value);
    HRESULT (WINAPI *GetUINT64)(void *This, const GUID *key, ULONGLONG *value);
    HRESULT (WINAPI *GetDouble)(void *This, const GUID *key, double *value);
    HRESULT (WINAPI *GetGUID)(void *This, const GUID *key, GUID *value);
    HRESULT (WINAPI *GetStringLength)(void *This, const GUID *key, UINT *length);
    HRESULT (WINAPI *GetString)(void *This, const GUID *key, WCHAR *value, UINT size, UINT *length);
    HRESULT (WINAPI *GetAllocatedString)(void *This, const GUID *key, WCHAR **value, UINT *length);
    HRESULT (WINAPI *GetBlobSize)(void *This, const GUID *key, UINT *size);
    HRESULT (WINAPI *GetBlob)(void *This, const GUID *key, BYTE *buf, UINT size, UINT *got);
    HRESULT (WINAPI *GetAllocatedBlob)(void *This, const GUID *key, BYTE **buf, UINT *size);
    HRESULT (WINAPI *GetUnknown)(void *This, const GUID *key, const GUID *iid, void **out);
    HRESULT (WINAPI *SetItem)(void *This, const GUID *key, const void *value);
    HRESULT (WINAPI *DeleteItem)(void *This, const GUID *key);
    HRESULT (WINAPI *DeleteAllItems)(void *This);
    HRESULT (WINAPI *SetUINT32)(void *This, const GUID *key, UINT value);
    HRESULT (WINAPI *SetUINT64)(void *This, const GUID *key, ULONGLONG value);
    HRESULT (WINAPI *SetDouble)(void *This, const GUID *key, double value);
    HRESULT (WINAPI *SetGUID)(void *This, const GUID *key, const GUID *value);
    HRESULT (WINAPI *SetString)(void *This, const GUID *key, const WCHAR *value);
    HRESULT (WINAPI *SetBlob)(void *This, const GUID *key, const BYTE *buf, UINT size);
    HRESULT (WINAPI *SetUnknown)(void *This, const GUID *key, void *unk);
    HRESULT (WINAPI *LockStore)(void *This);
    HRESULT (WINAPI *UnlockStore)(void *This);
    HRESULT (WINAPI *GetCount)(void *This, UINT *count);
    HRESULT (WINAPI *GetItemByIndex)(void *This, UINT index, GUID *key, void *value);
    HRESULT (WINAPI *CopyAllItems)(void *This, void *dest);
} IMFAttributesVtbl_;

typedef struct IMFAttributes_ {
    const IMFAttributesVtbl_ *lpVtbl;
} IMFAttributes_;

typedef HRESULT (WINAPI *pMFCreateAttributes)(IMFAttributes_ **out, UINT32 initial_size);

static const GUID kBlobKey = {
    0x14403801, 0xCAFE, 0x4001, { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 }
};

static DWORD query_prot(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.Protect;
}

static void set_prot(void *p, DWORD prot)
{
    DWORD old = 0;
    CHECK(VirtualProtect(p, 4096, prot, &old), "VirtualProtect(%p, 0x%lx)", p, (unsigned long)prot);
}

static int check_sentinel(const BYTE *p, size_t n, BYTE val)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] != val) return 0;
    }
    return 1;
}

static void test_mem_readable_writable(BYTE *arena)
{
    BYTE *p0 = arena;
    BYTE *p1 = arena + 4096;

    /* Zero-length probes always succeed even for NULL / bad address */
    CHECK(!IsBadReadPtr(NULL, 0), "IsBadReadPtr(NULL, 0) == FALSE");
    CHECK(!IsBadWritePtr(NULL, 0), "IsBadWritePtr(NULL, 0) == FALSE");

    /* NULL & address wraparound fail */
    CHECK(IsBadReadPtr(NULL, 1), "IsBadReadPtr(NULL, 1) == TRUE");
    CHECK(IsBadWritePtr(NULL, 1), "IsBadWritePtr(NULL, 1) == TRUE");
    CHECK(IsBadReadPtr((const void *)(uintptr_t)(-(intptr_t)4), 16), "IsBadReadPtr(wrap) == TRUE");
    CHECK(IsBadWritePtr((void *)(uintptr_t)(-(intptr_t)4), 16), "IsBadWritePtr(wrap) == TRUE");
    CHECK(IsBadCodePtr((FARPROC)(uintptr_t)0), "IsBadCodePtr(NULL) == TRUE");

    /* Valid RW 2-page span */
    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_READWRITE);
    memset(p0, 0x3A, 4096);
    memset(p1, 0xC5, 4096);
    CHECK(!IsBadReadPtr(p0, 8192), "IsBadReadPtr(RW|RW 8192) == FALSE");
    CHECK(!IsBadWritePtr(p0, 8192), "IsBadWritePtr(RW|RW 8192) == FALSE");
    CHECK(!IsBadCodePtr((FARPROC)(uintptr_t)p0), "IsBadCodePtr(RW) == FALSE");
    CHECK(check_sentinel(p0, 64, 0x3A) && check_sentinel(p1, 64, 0xC5), "IsBadWritePtr preserved contents");

    /* RW | RO straddle: readable passes, writable fails without touching either page */
    set_prot(p1, PAGE_READONLY);
    CHECK(!IsBadReadPtr(p1, 4096), "IsBadReadPtr(RO) == FALSE");
    CHECK(!IsBadReadPtr(p0 + 4090, 16), "IsBadReadPtr(RW|RO straddle) == FALSE");
    CHECK(IsBadWritePtr(p1, 1), "IsBadWritePtr(RO) == TRUE");
    CHECK(IsBadWritePtr(p0 + 4090, 16), "IsBadWritePtr(RW|RO straddle) == TRUE");
    CHECK(check_sentinel(p0 + 4090, 6, 0x3A) && check_sentinel(p1, 16, 0xC5), "RW|RO untouched");

    /* RW | NOACCESS straddle */
    set_prot(p1, PAGE_NOACCESS);
    CHECK(IsBadReadPtr(p1, 1), "IsBadReadPtr(NOACCESS) == TRUE");
    CHECK(IsBadWritePtr(p1, 1), "IsBadWritePtr(NOACCESS) == TRUE");
    CHECK(IsBadReadPtr(p0 + 4090, 16), "IsBadReadPtr(RW|NOACCESS straddle) == TRUE");
    CHECK(IsBadWritePtr(p0 + 4090, 16), "IsBadWritePtr(RW|NOACCESS straddle) == TRUE");

    /* PAGE_GUARD on read: fails, consumes guard, retry succeeds */
    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0x77, 64);
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(IsBadReadPtr(p0 + 4090, 16), "IsBadReadPtr(RW|GUARD straddle) == TRUE");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "read PAGE_GUARD consumed");
    CHECK(!IsBadReadPtr(p0 + 4090, 16), "IsBadReadPtr after consumed GUARD == FALSE");

    /* PAGE_GUARD on write: fails, consumes guard, contents untouched, retry succeeds */
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(IsBadWritePtr(p0 + 4090, 16), "IsBadWritePtr(RW|GUARD straddle) == TRUE");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "write PAGE_GUARD consumed");
    CHECK(check_sentinel(p1, 64, 0x77), "write PAGE_GUARD sentinel untouched");
    CHECK(!IsBadWritePtr(p0 + 4090, 16), "IsBadWritePtr after consumed GUARD == FALSE");
}

static void test_peek_poke_copy(BYTE *arena, IMFAttributes_ *attr)
{
    BYTE *p0 = arena;
    BYTE *p1 = arena + 4096;
    const UINT blob_len = 5120; /* straddles page boundary (4096 + 1024) */
    BYTE expected[5120];
    for (UINT i = 0; i < blob_len; i++) expected[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    /* Multi-page valid SetBlob (tt_mem_readable + tt_probe_peek_copy) */
    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_READWRITE);
    memcpy(p0, expected, blob_len);
    CHECK(attr->lpVtbl->SetBlob(attr, &kBlobKey, p0, blob_len) == S_OK, "SetBlob 5120B valid");

    /* Faulting SetBlob on RW|NOACCESS */
    set_prot(p1, PAGE_NOACCESS);
    CHECK(attr->lpVtbl->SetBlob(attr, &kBlobKey, p0, blob_len) == E_POINTER, "SetBlob RW|NOACCESS == E_POINTER");

    /* Faulting SetBlob on RW|GUARD consumes guard, retry succeeds */
    set_prot(p1, PAGE_READWRITE);
    memcpy(p0, expected, blob_len);
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(attr->lpVtbl->SetBlob(attr, &kBlobKey, p0, blob_len) == E_POINTER, "SetBlob RW|GUARD == E_POINTER");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "SetBlob PAGE_GUARD consumed");
    CHECK(attr->lpVtbl->SetBlob(attr, &kBlobKey, p0, blob_len) == S_OK, "SetBlob after GUARD succeeds");

    /* Faulting GetBlob (tt_mem_writable + tt_probe_poke_copy) on RW|RO: ZERO partial write to page 0 */
    UINT got = 0xDEADBEEFu;
    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_READWRITE);
    memset(p0, 0xA5, 4096);
    memset(p1, 0x5A, 4096);
    set_prot(p1, PAGE_READONLY);
    CHECK(attr->lpVtbl->GetBlob(attr, &kBlobKey, p0, blob_len, &got) == E_POINTER, "GetBlob RW|RO == E_POINTER");
    CHECK(check_sentinel(p0, 4096, 0xA5), "GetBlob RW|RO zero partial write on page 0");
    CHECK(check_sentinel(p1, 1024, 0x5A), "GetBlob RW|RO page 1 untouched");

    /* Faulting GetBlob on RW|NOACCESS: ZERO partial write to page 0 */
    set_prot(p1, PAGE_NOACCESS);
    CHECK(attr->lpVtbl->GetBlob(attr, &kBlobKey, p0, blob_len, &got) == E_POINTER, "GetBlob RW|NOACCESS == E_POINTER");
    CHECK(check_sentinel(p0, 4096, 0xA5), "GetBlob RW|NOACCESS zero partial write on page 0");

    /* Faulting GetBlob on RW|GUARD: ZERO partial write, consumes guard, retry succeeds with exact bytes */
    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0x5A, 4096);
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(attr->lpVtbl->GetBlob(attr, &kBlobKey, p0, blob_len, &got) == E_POINTER, "GetBlob RW|GUARD == E_POINTER");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "GetBlob PAGE_GUARD consumed");
    CHECK(check_sentinel(p0, 4096, 0xA5), "GetBlob RW|GUARD zero partial write on page 0");
    CHECK(attr->lpVtbl->GetBlob(attr, &kBlobKey, p0, blob_len, &got) == S_OK, "GetBlob after GUARD succeeds");
    CHECK(got == blob_len, "GetBlob returned exact length %u", got);
    CHECK(memcmp(p0, expected, blob_len) == 0, "GetBlob round-trip bytes match");

    /* GetCount on RO, NOACCESS, and valid out pointer */
    UINT count = 0;
    set_prot(p1, PAGE_READONLY);
    CHECK(attr->lpVtbl->GetCount(attr, (UINT *)p1) == E_POINTER, "GetCount(RO) == E_POINTER");
    set_prot(p1, PAGE_NOACCESS);
    CHECK(attr->lpVtbl->GetCount(attr, (UINT *)p1) == E_POINTER, "GetCount(NOACCESS) == E_POINTER");
    CHECK(attr->lpVtbl->GetCount(attr, &count) == S_OK && count == 1, "GetCount(valid) == 1");
}

#ifdef __x86_64__
static void test_xmm6_15_preserved(BYTE *arena, IMFAttributes_ *attr)
{
    BYTE *p0 = arena;
    BYTE *p1 = arena + 4096;
    BYTE small_in[32];
    BYTE small_out[32];
    UINT got = 0, count = 0;
    memset(small_in, 0x42, sizeof(small_in));
    memset(small_out, 0, sizeof(small_out));

    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_READONLY);

    uint64_t expected[20];
    uint64_t observed[20];
    for (int i = 0; i < 20; i++) expected[i] = 0x1440380100000000ULL + (uint64_t)i * 0x010203040506ULL;

    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(expected) : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
    );

    /* Valid and faulting calls covering tt_mem_readable, tt_mem_writable, tt_probe_peek_copy, tt_probe_poke_copy */
    (void)IsBadReadPtr(p0, 4096);
    (void)IsBadReadPtr(p0 + 4090, 16);
    (void)IsBadReadPtr(NULL, 16);
    (void)IsBadCodePtr((FARPROC)(uintptr_t)p0);
    (void)IsBadWritePtr(p0, 4096);
    (void)IsBadWritePtr(p1, 16);
    (void)IsBadWritePtr(p0 + 4090, 16);
    (void)attr->lpVtbl->SetBlob(attr, &kBlobKey, small_in, sizeof(small_in));
    (void)attr->lpVtbl->GetBlob(attr, &kBlobKey, small_out, sizeof(small_out), &got);
    (void)attr->lpVtbl->GetBlob(attr, &kBlobKey, p0 + 4090, sizeof(small_out), &got);
    (void)attr->lpVtbl->GetCount(attr, &count);
    (void)attr->lpVtbl->GetCount(attr, (UINT *)p1);

    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(observed) : "memory"
    );

    CHECK(memcmp(expected, observed, sizeof(expected)) == 0, "XMM6-15 preserved across all 4 WINAPI probe helpers");
    CHECK(got == sizeof(small_in) && memcmp(small_in, small_out, sizeof(small_in)) == 0, "small SetBlob/GetBlob ok");

    /* Also test XMM6-15 preservation across PAGE_NOACCESS and PAGE_GUARD faults */
    set_prot(p1, PAGE_NOACCESS);
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(expected) : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
    );
    (void)IsBadReadPtr(p1, 16);
    (void)IsBadWritePtr(p1, 16);
    (void)attr->lpVtbl->SetBlob(attr, &kBlobKey, p1, 32);
    (void)attr->lpVtbl->GetBlob(attr, &kBlobKey, p1, 32, &got);
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(observed) : "memory"
    );
    CHECK(memcmp(expected, observed, sizeof(expected)) == 0, "XMM6-15 preserved across PAGE_NOACCESS probe faults");
}
#endif

int main(void)
{
    BYTE *arena = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(arena != NULL, "VirtualAlloc 2-page arena");
    if (!arena) return 1;

    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibrary mfplat.dll");
    if (!mfplat) return 1;
    pMFCreateAttributes fn_create = (pMFCreateAttributes)GetProcAddress(mfplat, "MFCreateAttributes");
    CHECK(fn_create != NULL, "GetProcAddress MFCreateAttributes");
    if (!fn_create) return 1;

    IMFAttributes_ *attr = NULL;
    CHECK(fn_create(&attr, 4) == S_OK && attr != NULL, "MFCreateAttributes");
    if (!attr) return 1;

    test_mem_readable_writable(arena);
    test_peek_poke_copy(arena, attr);
#ifdef __x86_64__
    test_xmm6_15_preserved(arena, attr);
#endif

    attr->lpVtbl->Release(attr);
    VirtualFree(arena, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H38_P1_PROBE_WINAPI_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H38_P1_PROBE_WINAPI_1440 OK\n");
    return 0;
}
