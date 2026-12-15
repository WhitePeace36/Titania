/* Topic 525: Signal-safe manual-mapped x64 builtin DLL support.
 * Verifies:
 *   1. Manually reading system32\gdi32.dll via NtCreateFile/NtReadFile into VirtualAlloc(RWX)
 *      and calling GdiDllInitialize succeeds, preserves PAGE_EXECUTE_READWRITE on .data, fills
 *      slots atomically, and contains zero ASCII "Titania"/"ATITANIA" privacy leaks on disk.
 *   2. Same manual-mapped gdi32.dll with .data set to PAGE_READONLY before first call: succeeds
 *      and restores PAGE_READONLY on .data afterwards.
 *   3. Manually mapped kernel32.dll: GetProcAddress (k32_body_code + caller r8) and GetLastError
 *      (preserving caller TEB->LastErrorValue across the very first sentinel-fill fault).
 *   4. Manually mapped ntdll.dll: RtlNtStatusToDosError(STATUS_ACCESS_VIOLATION) == ERROR_NOACCESS.
 *   5. XMM6..XMM15 (Win64 non-volatile) and XMM0..XMM3 (Win64 float args) preservation across the
 *      very first fill fault on manually mapped gdiplus.dll!GdipCreateMatrix2.
 *   6. Concurrent multi-thread first call (8 threads hitting the same unfilled manual-mapped copy).
 *   7. Pre-hooked thunk (bytes 0..23 overwritten with a 5-byte E9 rel32 detour trampoline jumping
 *      back to thunk+24) before first call still triggers fill and runs both hook and target.
 *   8. Forged sentinel (0x4B7E1D93A5C04B7E) in non-builtin RWX memory raises real Windows SEH/VEH
 *      STATUS_ACCESS_VIOLATION ({0, ~0}) without infinite loop. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#ifdef _WIN64

static const uint64_t SENTINEL = 0x4B7E1D93A5C04B7EULL;

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS (NTAPI *fn_NtCreateFile)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
                                          PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *,
                                        PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);

typedef struct {
    BYTE *base;
    SIZE_T size;
    BYTE *data_ptr;
    SIZE_T data_size;
    BYTE *file_buf;
    DWORD file_size;
} manual_img;

static void manual_img_free(manual_img *img)
{
    if (img->base) VirtualFree(img->base, 0, MEM_RELEASE);
    if (img->file_buf) VirtualFree(img->file_buf, 0, MEM_RELEASE);
    memset(img, 0, sizeof *img);
}

/* Read system32\<dll> from disk (using NtCreateFile+NtReadFile when use_nt != 0, else CreateFileA+ReadFile)
 * and lay out headers + sections into a VirtualAlloc(RWX) buffer, never calling LoadLibrary or SEC_IMAGE. */
static int manual_map_sys_dll(const char *dll, int use_nt, int data_ro, manual_img *out)
{
    memset(out, 0, sizeof *out);
    char sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryA(sysdir, sizeof sysdir);
    if (!n || n + strlen(dll) + 2 >= sizeof sysdir) return 0;
    char path[MAX_PATH];
    snprintf(path, sizeof path, "%s\\%s", sysdir, dll);

    HANDLE hf = INVALID_HANDLE_VALUE;
    if (use_nt) {
        HMODULE hnt = GetModuleHandleA("ntdll.dll");
        fn_NtCreateFile pNtCreateFile = (fn_NtCreateFile)(void *)GetProcAddress(hnt, "NtCreateFile");
        fn_NtReadFile pNtReadFile = (fn_NtReadFile)(void *)GetProcAddress(hnt, "NtReadFile");
        fn_NtClose pNtClose = (fn_NtClose)(void *)GetProcAddress(hnt, "NtClose");
        if (!pNtCreateFile || !pNtReadFile || !pNtClose) return 0;

        WCHAR ntpath[MAX_PATH + 8];
        int len = snprintf(NULL, 0, "\\??\\%s", path);
        if (len <= 0 || len >= MAX_PATH + 8) return 0;
        char full[MAX_PATH + 8];
        snprintf(full, sizeof full, "\\??\\%s", path);
        for (int i = 0; i <= len; i++) ntpath[i] = (WCHAR)(unsigned char)full[i];

        UNICODE_STRING_ us = { (USHORT)(len * 2), (USHORT)((len + 1) * 2), ntpath };
        OBJECT_ATTRIBUTES_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.ObjectName = &us;
        oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
        IO_STATUS_BLOCK_ iosb;
        memset(&iosb, 0, sizeof iosb);

        NTSTATUS st = pNtCreateFile(&hf, FILE_GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL,
                                    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    1 /* FILE_OPEN */, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
        if (st < 0 || hf == INVALID_HANDLE_VALUE || !hf) return 0;

        DWORD fsz = GetFileSize(hf, NULL);
        if (fsz == INVALID_FILE_SIZE || fsz < 0x1000) { pNtClose(hf); return 0; }
        BYTE *fbuf = (BYTE *)VirtualAlloc(NULL, fsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fbuf) { pNtClose(hf); return 0; }
        DWORD got = 0;
        while (got < fsz) {
            memset(&iosb, 0, sizeof iosb);
            st = pNtReadFile(hf, NULL, NULL, NULL, &iosb, fbuf + got, fsz - got, NULL, NULL);
            if (st < 0 || iosb.Information == 0) break;
            got += (DWORD)iosb.Information;
        }
        pNtClose(hf);
        if (got != fsz) { VirtualFree(fbuf, 0, MEM_RELEASE); return 0; }
        out->file_buf = fbuf;
        out->file_size = fsz;
    } else {
        hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) return 0;
        DWORD fsz = GetFileSize(hf, NULL);
        if (fsz == INVALID_FILE_SIZE || fsz < 0x1000) { CloseHandle(hf); return 0; }
        BYTE *fbuf = (BYTE *)VirtualAlloc(NULL, fsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fbuf) { CloseHandle(hf); return 0; }
        DWORD got = 0;
        BOOL ok = ReadFile(hf, fbuf, fsz, &got, NULL);
        CloseHandle(hf);
        if (!ok || got != fsz) { VirtualFree(fbuf, 0, MEM_RELEASE); return 0; }
        out->file_buf = fbuf;
        out->file_size = fsz;
    }

    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)out->file_buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > out->file_size) {
        manual_img_free(out);
        return 0;
    }
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(out->file_buf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.SizeOfImage < 0x2000) {
        manual_img_free(out);
        return 0;
    }

    SIZE_T img_sz = nt->OptionalHeader.SizeOfImage;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, img_sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!base) { manual_img_free(out); return 0; }

    DWORD hdr_sz = nt->OptionalHeader.SizeOfHeaders;
    if (hdr_sz > out->file_size || hdr_sz > img_sz) hdr_sz = 0x1000;
    memcpy(base, out->file_buf, hdr_sz);

    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD raw = sec[i].SizeOfRawData;
        DWORD ptr = sec[i].PointerToRawData;
        DWORD rva = sec[i].VirtualAddress;
        DWORD vsz = sec[i].Misc.VirtualSize;
        if (raw && ptr + raw <= out->file_size && rva + raw <= img_sz)
            memcpy(base + rva, out->file_buf + ptr, raw);
        if (!memcmp(sec[i].Name, ".data", 6)) {
            out->data_ptr = base + rva;
            out->data_size = vsz;
        }
    }
    if (data_ro && out->data_ptr && out->data_size) {
        DWORD oldp = 0;
        if (!VirtualProtect(out->data_ptr, out->data_size, PAGE_READONLY, &oldp)) {
            VirtualFree(base, 0, MEM_RELEASE);
            manual_img_free(out);
            return 0;
        }
    }
    out->base = base;
    out->size = img_sz;
    return 1;
}

static void *manual_find_export(const manual_img *img, const char *name)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)img->base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(img->base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || dd->VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > img->size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(img->base + dd->VirtualAddress);
    const DWORD *names = (const DWORD *)(img->base + ed->AddressOfNames);
    const DWORD *funcs = (const DWORD *)(img->base + ed->AddressOfFunctions);
    const WORD *ords = (const WORD *)(img->base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (!strcmp((const char *)(img->base + names[i]), name))
            return img->base + funcs[ords[i]];
    }
    return NULL;
}

static int has_ci_substr(const BYTE *buf, size_t n, const char *needle)
{
    size_t nl = strlen(needle);
    if (!nl || n < nl) return 0;
    for (size_t i = 0; i <= n - nl; i++) {
        size_t j = 0;
        for (; j < nl; j++) {
            unsigned char a = buf[i + j], b = (unsigned char)needle[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
            if (a != b) break;
        }
        if (j == nl) return 1;
    }
    return 0;
}

static const uint64_t *manual_thunk_slot(const BYTE *th)
{
    if (th[24] == 0xFF && th[25] == 0x25) {
        int32_t disp = 0;
        memcpy(&disp, th + 26, 4);
        return (const uint64_t *)(const void *)(th + 30 + disp);
    }
    if (th[24] == 0xE8) {
        int32_t rel = 0;
        memcpy(&rel, th + 25, 4);
        const BYTE *dp = th + 29 + rel;
        int32_t d1 = 0, d2 = 0;
        memcpy(&d1, dp + 5, 4);
        memcpy(&d2, dp + 19, 4);
        const BYTE *base_ret = dp + 9 + d1;
        const BYTE *tbl = dp + 23 + d2;
        return (const uint64_t *)(const void *)(tbl + (((th + 29) - base_ret) >> 2));
    }
    return NULL;
}

/* 1 & 2: Black Ops Cold War path — NtCreateFile+NtReadFile of gdi32.dll -> VirtualAlloc(RWX) & PAGE_READONLY .data */
static void test_gdi32_manual(void)
{
    printf("gdi32\n");
    manual_img img;
    CHECK(manual_map_sys_dll("gdi32.dll", 1, 0, &img));
    if (!img.base) return;

    /* Privacy check: zero "Titania" substring anywhere in the on-disk DLL file */
    CHECK(!has_ci_substr(img.file_buf, img.file_size, "titania"));
    CHECK(img.data_ptr != NULL && img.data_size >= 8);

    typedef BOOL (WINAPI *fn_GdiDllInitialize)(HANDLE, DWORD);
    fn_GdiDllInitialize pGdiInit = (fn_GdiDllInitialize)manual_find_export(&img, "GdiDllInitialize");
    CHECK(pGdiInit != NULL);
    if (pGdiInit) {
        /* Verify thunk slot holds opaque non-canonical sentinel before first call */
        const BYTE *th = (const BYTE *)(void *)pGdiInit;
        CHECK(th[24] == 0xE8);
        const uint64_t *slot = manual_thunk_slot(th);
        CHECK(slot != NULL && *slot == SENTINEL);

        BOOL r1 = pGdiInit(img.base, DLL_PROCESS_ATTACH);
        CHECK(r1 != FALSE);
        /* Slot is now filled with a real host pointer, no longer the sentinel */
        CHECK(slot && *slot != SENTINEL && *slot != 0);

        /* RWX protection on .data must be preserved (not downgraded to RW or RO) */
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(img.data_ptr, &mbi, sizeof mbi) == sizeof mbi);
        CHECK(mbi.Protect == PAGE_EXECUTE_READWRITE);

        /* Second call takes the fast path cleanly */
        BOOL r2 = pGdiInit(img.base, DLL_THREAD_ATTACH);
        CHECK(r2 != FALSE);
    }
    manual_img_free(&img);

    /* Now test gdi32.dll with PAGE_READONLY .data before first call */
    CHECK(manual_map_sys_dll("gdi32.dll", 1, 1, &img));
    if (!img.base) return;
    pGdiInit = (fn_GdiDllInitialize)manual_find_export(&img, "GdiDllInitialize");
    CHECK(pGdiInit != NULL);
    if (pGdiInit) {
        const BYTE *th = (const BYTE *)(void *)pGdiInit;
        const uint64_t *slot = manual_thunk_slot(th);
        CHECK(slot != NULL && *slot == SENTINEL);

        BOOL r1 = pGdiInit(img.base, DLL_PROCESS_ATTACH);
        CHECK(r1 != FALSE);
        CHECK(slot && *slot != SENTINEL && *slot != 0);

        /* PAGE_READONLY on .data must be restored after fill */
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(img.data_ptr, &mbi, sizeof mbi) == sizeof mbi);
        CHECK(mbi.Protect == PAGE_READONLY);

        BOOL r2 = pGdiInit(img.base, DLL_THREAD_DETACH);
        CHECK(r2 != FALSE);
    }
    manual_img_free(&img);
}

/* 3: Manually mapped kernel32.dll — GetLastError preserving caller error on first fill + GetProcAddress (k32_body) */
static void test_kernel32_manual(void)
{
    printf("kernel32\n");
    manual_img img;
    CHECK(manual_map_sys_dll("kernel32.dll", 0, 0, &img));
    if (!img.base) return;

    typedef DWORD (WINAPI *fn_GetLastError)(void);
    typedef FARPROC (WINAPI *fn_GetProcAddress)(HMODULE, LPCSTR);
    fn_GetLastError pGLE = (fn_GetLastError)manual_find_export(&img, "GetLastError");
    fn_GetProcAddress pGPA = (fn_GetProcAddress)manual_find_export(&img, "GetProcAddress");
    CHECK(pGLE != NULL && pGPA != NULL);
    if (pGLE) {
        /* First call on this manual-mapped copy MUST preserve caller LastError across the fill */
        SetLastError(0x1337C0DEu);
        DWORD got = pGLE();
        CHECK(got == 0x1337C0DEu);
    }
    if (pGPA) {
        FARPROC fp = pGPA(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId");
        CHECK(fp != NULL);
        if (fp) CHECK(((DWORD (WINAPI *)(void))fp)() == GetCurrentProcessId());
    }
    manual_img_free(&img);

    /* Fresh copy: call GetProcAddress FIRST (triggers fill directly from k32_body_code!) */
    CHECK(manual_map_sys_dll("kernel32.dll", 0, 1, &img));
    if (!img.base) return;
    pGPA = (fn_GetProcAddress)manual_find_export(&img, "GetProcAddress");
    CHECK(pGPA != NULL);
    if (pGPA) {
        FARPROC fp = pGPA(GetModuleHandleA("kernel32.dll"), "GetCurrentThreadId");
        CHECK(fp != NULL);
        if (fp) CHECK(((DWORD (WINAPI *)(void))fp)() == GetCurrentThreadId());
    }
    manual_img_free(&img);
}

/* 4: Manually mapped ntdll.dll — RtlNtStatusToDosError + nt_body threadpool slots (relocated off .data+0) */
static void test_ntdll_manual(void)
{
    printf("ntdll\n");
    manual_img img;
    CHECK(manual_map_sys_dll("ntdll.dll", 0, 0, &img));
    if (!img.base) return;

    const uint8_t *pUts = (const uint8_t *)manual_find_export(&img, "RtlUserThreadStart");
    CHECK(pUts != NULL && pUts[24] == 0xFF && pUts[25] == 0x25);
    if (!pUts || pUts[24] != 0xFF || pUts[25] != 0x25) { manual_img_free(&img); return; }
    int32_t disp = 0;
    memcpy(&disp, pUts + 26, 4);
    const uint8_t *slot_base = pUts + 30 + (intptr_t)disp;
    CHECK(img.data_ptr != NULL && slot_base >= img.data_ptr + 0x200 &&
          (size_t)(slot_base - img.data_ptr) + 0x30 <= img.data_size);
    const uint64_t *nt_slots = (const uint64_t *)(const void *)slot_base;
    /* Before fill, all 6 nt_body pointer slots, including TppWorkerThread (+0x08) & TppWaiterpThread (+0x10), hold SENTINEL */
    for (int i = 0; i < 6; i++) CHECK(nt_slots[i] == SENTINEL);

    typedef ULONG (NTAPI *fn_RtlNtStatusToDosError)(NTSTATUS);
    fn_RtlNtStatusToDosError pConv = (fn_RtlNtStatusToDosError)manual_find_export(&img, "RtlNtStatusToDosError");
    CHECK(pConv != NULL);
    if (pConv) {
        CHECK(pConv((NTSTATUS)0xC0000005) == ERROR_NOACCESS);
        CHECK(pConv((NTSTATUS)0x00000000) == ERROR_SUCCESS);
        /* After fill, all 6 nt_body slots including TppWorkerThread (+0x08) and TppWaiterpThread (+0x10) are populated */
        for (int i = 0; i < 6; i++) CHECK(nt_slots[i] != SENTINEL && nt_slots[i] != 0);
    }
    manual_img_free(&img);
}

/* 5: XMM6..XMM15 (Win64 non-volatile) and XMM0..XMM3 (Win64 float args) preservation across first-call fill */
typedef struct { uint64_t lo, hi; } xmm128_t;
typedef int (WINAPI *fn_GdipCreateMatrix2)(float a, float b, float c, float d, float e, float f, void **out);
typedef int (WINAPI *fn_GdipGetMatrixElements)(const void *m, float *out);
typedef int (WINAPI *fn_GdipDeleteMatrix)(void *m);

/* Calls fn(a,b,c,d,e,f,&out_mat) with XMM6..XMM15 loaded from `in_xmm`, storing post-call XMM6..XMM15 into `out_xmm`. */
__attribute__((noinline))
static int call_matrix2_check_xmm(fn_GdipCreateMatrix2 fn, const float vals[6], void **out_mat,
                                  const xmm128_t in_xmm[10], xmm128_t out_xmm[10])
{
    int status = -1;
    __asm__ __volatile__(
        "subq $0x150, %%rsp\n\t"
        /* Preserve compiler's real XMM6..XMM15 */
        "movdqu %%xmm6,  0x40(%%rsp)\n\t"
        "movdqu %%xmm7,  0x50(%%rsp)\n\t"
        "movdqu %%xmm8,  0x60(%%rsp)\n\t"
        "movdqu %%xmm9,  0x70(%%rsp)\n\t"
        "movdqu %%xmm10, 0x80(%%rsp)\n\t"
        "movdqu %%xmm11, 0x90(%%rsp)\n\t"
        "movdqu %%xmm12, 0xa0(%%rsp)\n\t"
        "movdqu %%xmm13, 0xb0(%%rsp)\n\t"
        "movdqu %%xmm14, 0xc0(%%rsp)\n\t"
        "movdqu %%xmm15, 0xd0(%%rsp)\n\t"
        /* Load sentinel patterns into XMM6..XMM15 */
        "movdqu 0x00(%[in]), %%xmm6\n\t"
        "movdqu 0x10(%[in]), %%xmm7\n\t"
        "movdqu 0x20(%[in]), %%xmm8\n\t"
        "movdqu 0x30(%[in]), %%xmm9\n\t"
        "movdqu 0x40(%[in]), %%xmm10\n\t"
        "movdqu 0x50(%[in]), %%xmm11\n\t"
        "movdqu 0x60(%[in]), %%xmm12\n\t"
        "movdqu 0x70(%[in]), %%xmm13\n\t"
        "movdqu 0x80(%[in]), %%xmm14\n\t"
        "movdqu 0x90(%[in]), %%xmm15\n\t"
        /* Win64 args: XMM0..XMM3 = vals[0..3], [rsp+0x20]=vals[4], [rsp+0x28]=vals[5], [rsp+0x30]=out_mat */
        "movss  0x00(%[v]), %%xmm0\n\t"
        "movss  0x04(%[v]), %%xmm1\n\t"
        "movss  0x08(%[v]), %%xmm2\n\t"
        "movss  0x0c(%[v]), %%xmm3\n\t"
        "movl   0x10(%[v]), %%eax\n\t"
        "movl   %%eax, 0x20(%%rsp)\n\t"
        "movl   0x14(%[v]), %%eax\n\t"
        "movl   %%eax, 0x28(%%rsp)\n\t"
        "movq   %[om], 0x30(%%rsp)\n\t"
        "call   *%[fn]\n\t"
        /* Capture XMM6..XMM15 immediately after first-call fill return */
        "movdqu %%xmm6,  0x00(%[out])\n\t"
        "movdqu %%xmm7,  0x10(%[out])\n\t"
        "movdqu %%xmm8,  0x20(%[out])\n\t"
        "movdqu %%xmm9,  0x30(%[out])\n\t"
        "movdqu %%xmm10, 0x40(%[out])\n\t"
        "movdqu %%xmm11, 0x50(%[out])\n\t"
        "movdqu %%xmm12, 0x60(%[out])\n\t"
        "movdqu %%xmm13, 0x70(%[out])\n\t"
        "movdqu %%xmm14, 0x80(%[out])\n\t"
        "movdqu %%xmm15, 0x90(%[out])\n\t"
        /* Restore compiler's XMM6..XMM15 */
        "movdqu 0x40(%%rsp), %%xmm6\n\t"
        "movdqu 0x50(%%rsp), %%xmm7\n\t"
        "movdqu 0x60(%%rsp), %%xmm8\n\t"
        "movdqu 0x70(%%rsp), %%xmm9\n\t"
        "movdqu 0x80(%%rsp), %%xmm10\n\t"
        "movdqu 0x90(%%rsp), %%xmm11\n\t"
        "movdqu 0xa0(%%rsp), %%xmm12\n\t"
        "movdqu 0xb0(%%rsp), %%xmm13\n\t"
        "movdqu 0xc0(%%rsp), %%xmm14\n\t"
        "movdqu 0xd0(%%rsp), %%xmm15\n\t"
        "addq $0x150, %%rsp\n\t"
        : "=&a"(status)
        : [fn] "r"(fn), [v] "r"(vals), [om] "r"(out_mat), [in] "r"(in_xmm), [out] "r"(out_xmm)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "memory", "cc"
    );
    return status;
}

static void test_xmm_preservation(void)
{
    printf("xmm\n");
    manual_img img;
    CHECK(manual_map_sys_dll("gdiplus.dll", 0, 0, &img));
    if (!img.base) return;

    fn_GdipCreateMatrix2 pCreate = (fn_GdipCreateMatrix2)manual_find_export(&img, "GdipCreateMatrix2");
    fn_GdipGetMatrixElements pGet = (fn_GdipGetMatrixElements)manual_find_export(&img, "GdipGetMatrixElements");
    fn_GdipDeleteMatrix pDel = (fn_GdipDeleteMatrix)manual_find_export(&img, "GdipDeleteMatrix");
    /* every GDI+ constructor needs GdiplusStartup first (else GdiplusNotInitialized, as on Windows) */
    typedef int (WINAPI *fn_GdiplusStartup)(ULONG_PTR *tok, const void *in, void *out);
    typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR tok);
    fn_GdiplusStartup pStart = (fn_GdiplusStartup)manual_find_export(&img, "GdiplusStartup");
    fn_GdiplusShutdown pStop = (fn_GdiplusShutdown)manual_find_export(&img, "GdiplusShutdown");
    struct { UINT32 ver; void *cb; BOOL no_thread, no_codecs; } gsi = { 1, NULL, FALSE, FALSE };
    ULONG_PTR gtok = 0;
    CHECK(pStart != NULL && pStop != NULL && pStart(&gtok, &gsi, NULL) == 0);
    CHECK(pCreate != NULL && pGet != NULL && pDel != NULL);
    if (pCreate && pGet && pDel) {
        const float vals[6] = { 1.25f, -2.5f, 3.75f, -4.125f, 5.5f, -6.25f };
        xmm128_t in_xmm[10], out_xmm[10];
        for (int i = 0; i < 10; i++) {
            in_xmm[i].lo = 0x1111222233334400ULL | (uint64_t)(i + 6);
            in_xmm[i].hi = 0xAABBCCDDEEFF0000ULL | ((uint64_t)(i + 6) << 8);
            out_xmm[i].lo = 0;
            out_xmm[i].hi = 0;
        }
        void *mat = NULL;
        int st = call_matrix2_check_xmm(pCreate, vals, &mat, in_xmm, out_xmm);
        CHECK(st == 0 && mat != NULL);
        for (int i = 0; i < 10; i++) {
            CHECK(out_xmm[i].lo == in_xmm[i].lo && out_xmm[i].hi == in_xmm[i].hi);
        }
        if (mat) {
            float got[6] = { 0 };
            CHECK(pGet(mat, got) == 0);
            for (int i = 0; i < 6; i++) CHECK(got[i] == vals[i]);
            CHECK(pDel(mat) == 0);
        }
    }
    if (pStop && gtok) pStop(gtok);
    manual_img_free(&img);
}

/* 6: Concurrent multi-thread first call on the exact same unfilled manual-mapped copy */
typedef struct {
    HANDLE ready_sem;
    HANDLE go_evt;
    DWORD (WINAPI *pGetCurrentProcessId)(void);
    DWORD (WINAPI *pGetCurrentThreadId)(void);
    DWORD want_pid;
    volatile LONG ok_count;
} mt_ctx;

static DWORD WINAPI mt_worker(LPVOID arg)
{
    mt_ctx *c = (mt_ctx *)arg;
    ReleaseSemaphore(c->ready_sem, 1, NULL);
    WaitForSingleObject(c->go_evt, INFINITE);
    DWORD pid = c->pGetCurrentProcessId();
    DWORD tid = c->pGetCurrentThreadId();
    if (pid == c->want_pid && tid == GetCurrentThreadId())
        InterlockedIncrement(&c->ok_count);
    return 0;
}

static void test_concurrent_first_call(void)
{
    printf("concurrent\n");
    manual_img img;
    CHECK(manual_map_sys_dll("kernel32.dll", 0, 1, &img));
    if (!img.base) return;

    mt_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ready_sem = CreateSemaphoreA(NULL, 0, 8, NULL);
    ctx.go_evt = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.pGetCurrentProcessId = (DWORD (WINAPI *)(void))manual_find_export(&img, "GetCurrentProcessId");
    ctx.pGetCurrentThreadId = (DWORD (WINAPI *)(void))manual_find_export(&img, "GetCurrentThreadId");
    ctx.want_pid = GetCurrentProcessId();
    CHECK(ctx.ready_sem && ctx.go_evt && ctx.pGetCurrentProcessId && ctx.pGetCurrentThreadId);

    HANDLE th[8] = { 0 };
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, mt_worker, &ctx, 0, NULL);
    for (int i = 0; i < 8; i++) WaitForSingleObject(ctx.ready_sem, 5000);
    SetEvent(ctx.go_evt);
    WaitForMultipleObjects(8, th, TRUE, 10000);
    for (int i = 0; i < 8; i++) if (th[i]) CloseHandle(th[i]);
    CloseHandle(ctx.ready_sem);
    CloseHandle(ctx.go_evt);

    CHECK(ctx.ok_count == 8);
    manual_img_free(&img);
}

/* 7: Pre-hooked thunk (bytes 0..23 overwritten with a 5-byte E9 rel32 detour before first call) */
static volatile LONG g_hook_hits;
static void test_prehooked_thunk(void)
{
    printf("prehook\n");
    manual_img img;
    CHECK(manual_map_sys_dll("kernel32.dll", 0, 0, &img));
    if (!img.base) return;

    BYTE *fn = (BYTE *)manual_find_export(&img, "GetCurrentProcessId");
    CHECK(fn != NULL);
    if (fn) {
        /* Allocate a trampoline within +-2 GiB of fn (search above img.base + img.size) */
        BYTE *tramp = NULL;
        uintptr_t hint = ((uintptr_t)img.base + img.size + 0xFFFFu) & ~(uintptr_t)0xFFFFu;
        for (int tries = 0; tries < 64 && !tramp; tries++, hint += 0x10000u)
            tramp = (BYTE *)VirtualAlloc((void *)hint, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(tramp != NULL);
        if (tramp) {
            /* Trampoline:
             *   48 B8 <imm64 &g_hook_hits>   mov rax, &g_hook_hits
             *   F0 FF 00                     lock incl (%rax)
             *   E9 <rel32 to fn+24>          jmp fn+24 (hits the FF 25 disp32 directly!) */
            BYTE *p = tramp;
            *p++ = 0x48; *p++ = 0xB8;
            uintptr_t addr = (uintptr_t)&g_hook_hits;
            memcpy(p, &addr, 8); p += 8;
            *p++ = 0xF0; *p++ = 0xFF; *p++ = 0x00;
            *p++ = 0xE9;
            int64_t back = (int64_t)(uintptr_t)(fn + 24) - (int64_t)(uintptr_t)(p + 4);
            CHECK(back >= INT32_MIN && back <= INT32_MAX);
            int32_t back32 = (int32_t)back;
            memcpy(p, &back32, 4);

            /* Overwrite bytes 0..23 of fn with E9 rel32 to tramp + 19 NOPs */
            int64_t to_tramp = (int64_t)(uintptr_t)tramp - (int64_t)(uintptr_t)(fn + 5);
            CHECK(to_tramp >= INT32_MIN && to_tramp <= INT32_MAX);
            int32_t rel = (int32_t)to_tramp;
            fn[0] = 0xE9;
            memcpy(fn + 1, &rel, 4);
            memset(fn + 5, 0x90, 19);

            g_hook_hits = 0;
            DWORD pid = ((DWORD (WINAPI *)(void))(void *)fn)();
            CHECK(g_hook_hits == 1);
            CHECK(pid == GetCurrentProcessId());
            /* Second call also runs hook + filled slot */
            pid = ((DWORD (WINAPI *)(void))(void *)fn)();
            CHECK(g_hook_hits == 2);
            CHECK(pid == GetCurrentProcessId());

            VirtualFree(tramp, 0, MEM_RELEASE);
        }
    }
    manual_img_free(&img);
}

/* 8: Forged sentinel in non-builtin RWX memory raises real Windows SEH/VEH STATUS_ACCESS_VIOLATION (no loop!) */
static BYTE *g_forged_jmp;
static BYTE *g_forged_recover;
static volatile LONG g_forged_hits;
static DWORD g_forged_code;
static ULONG_PTR g_forged_info0, g_forged_info1;

static LONG CALLBACK forged_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionAddress == g_forged_jmp) {
        InterlockedIncrement(&g_forged_hits);
        g_forged_code = ep->ExceptionRecord->ExceptionCode;
        g_forged_info0 = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 99;
        g_forged_info1 = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 99;
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)g_forged_recover;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_forged_sentinel_seh(void)
{
    printf("forged-seh\n");
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(page != NULL);
    if (!page) return;

    /* Put forged sentinel at page + 0x100; code at page + 0x00:
     *   0x00: FF 25 FA 00 00 00   jmp qword ptr [rip + 0xFA]  -> reads page + 0x100
     *   0x06: B8 2A 00 00 00      mov eax, 42
     *   0x0B: C3                  ret */
    memcpy(page + 0x100, &SENTINEL, 8);
    page[0] = 0xFF; page[1] = 0x25;
    int32_t disp = 0x100 - 6;
    memcpy(page + 2, &disp, 4);
    page[6] = 0xB8; page[7] = 42; page[8] = 0; page[9] = 0; page[10] = 0;
    page[11] = 0xC3;

    g_forged_jmp = page;
    g_forged_recover = page + 6;
    g_forged_hits = 0;
    g_forged_code = 0;
    g_forged_info0 = 99;
    g_forged_info1 = 99;

    PVOID h = AddVectoredExceptionHandler(1, forged_veh);
    CHECK(h != NULL);
    int r = ((int (WINAPI *)(void))(void *)page)();
    RemoveVectoredExceptionHandler(h);

    CHECK(r == 42);
    CHECK(g_forged_hits == 1);
    CHECK(g_forged_code == (DWORD)STATUS_ACCESS_VIOLATION);
    CHECK(g_forged_info0 == 0);
    CHECK(g_forged_info1 == ~(ULONG_PTR)0);

    VirtualFree(page, 0, MEM_RELEASE);
}

#endif /* _WIN64 */

int main(void)
{
#ifdef _WIN64
    test_gdi32_manual();
    test_kernel32_manual();
    test_ntdll_manual();
    test_xmm_preservation();
    test_concurrent_first_call();
    test_prehooked_thunk();
    test_forged_sentinel_seh();
#else
    printf("i386: x64-only feature skipped cleanly\n");
#endif
    if (fails) {
        printf("MANUAL_MAP_BUILTIN_525 FAILED (%d)\n", fails);
        return 1;
    }
    printf("MANUAL_MAP_BUILTIN_525 OK\n");
    return 0;
}
