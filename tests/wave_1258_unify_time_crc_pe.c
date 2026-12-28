/*
 * Regression test for Wave 1258: unified CRC32, FILETIME, and bounds-checked PE helpers.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef DWORD (WINAPI *pRtlComputeCrc32)(DWORD, const void *, LONG);
typedef ULONG (WINAPI *pRtlCrc32)(const void *, SIZE_T, ULONG);
typedef BOOLEAN (WINAPI *pRtlTimeToSecondsSince1970)(const LARGE_INTEGER *, ULONG *);
typedef void (WINAPI *pRtlSecondsSince1970ToTime)(ULONG, LARGE_INTEGER *);
typedef void *(WINAPI *pRtlImageDirectoryEntryToData)(HMODULE, BOOLEAN, USHORT, ULONG *);
typedef void *(WINAPI *pRtlImageRvaToSection)(const void *, HMODULE, ULONG);

typedef IMAGE_NT_HEADERS *(WINAPI *pImageNtHeader)(void *);
typedef IMAGE_SECTION_HEADER *(WINAPI *pImageRvaToSection)(IMAGE_NT_HEADERS *, void *, ULONG);
typedef void *(WINAPI *pImageRvaToVa)(IMAGE_NT_HEADERS *, void *, ULONG, IMAGE_SECTION_HEADER **);
typedef void *(WINAPI *pImageDirectoryEntryToDataEx)(void *, BOOLEAN, USHORT, ULONG *, IMAGE_SECTION_HEADER **);

static ULONGLONG ft_to_u64(FILETIME ft)
{
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static FILETIME u64_to_ft(ULONGLONG v)
{
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)v;
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

static void test_crc32(HMODULE ntdll)
{
    pRtlComputeCrc32 fnCompute = (pRtlComputeCrc32)GetProcAddress(ntdll, "RtlComputeCrc32");
    pRtlCrc32 fnCrc32 = (pRtlCrc32)GetProcAddress(ntdll, "RtlCrc32");
    CHECK(fnCompute != NULL, "RtlComputeCrc32 missing");
    CHECK(fnCrc32 != NULL, "RtlCrc32 missing");
    if (!fnCompute || !fnCrc32) return;

    const char *vec = "123456789";
    DWORD c1 = fnCompute(0, vec, 9);
    CHECK(c1 == 0xCBF43926u, "RtlComputeCrc32(\"123456789\") = 0x%08lx, want 0xCBF43926", (unsigned long)c1);

    DWORD p1 = fnCompute(0, vec, 4);
    DWORD c2 = fnCompute(p1, vec + 4, 5);
    CHECK(c2 == 0xCBF43926u, "incremental RtlComputeCrc32 = 0x%08lx, want 0xCBF43926", (unsigned long)c2);

    DWORD c_empty = fnCompute(0x12345678u, vec, 0);
    CHECK(c_empty == 0x12345678u, "RtlComputeCrc32 len=0 = 0x%08lx", (unsigned long)c_empty);

    DWORD c_null = fnCompute(0x12345678u, NULL, 9);
    CHECK(c_null == 0u, "RtlComputeCrc32(NULL) = 0x%08lx, want 0 (Win11 26100)", (unsigned long)c_null);

    ULONG r1 = fnCrc32(vec, 9, 0);
    CHECK(r1 == 0xCBF43926u, "RtlCrc32(\"123456789\") = 0x%08lx", (unsigned long)r1);
    ULONG r2 = fnCrc32(vec + 4, 5, fnCrc32(vec, 4, 0));
    CHECK(r2 == 0xCBF43926u, "incremental RtlCrc32 = 0x%08lx", (unsigned long)r2);
    ULONG r_null = fnCrc32(NULL, 9, 0xABCD1234u);
    CHECK(r_null == 0xABCD1234u, "RtlCrc32(NULL) = 0x%08lx", (unsigned long)r_null);
}

static void test_filetime(HMODULE ntdll)
{
    pRtlTimeToSecondsSince1970 fnToSec = (pRtlTimeToSecondsSince1970)GetProcAddress(ntdll, "RtlTimeToSecondsSince1970");
    pRtlSecondsSince1970ToTime fnFromSec = (pRtlSecondsSince1970ToTime)GetProcAddress(ntdll, "RtlSecondsSince1970ToTime");
    CHECK(fnToSec && fnFromSec, "RtlTime*SecondsSince1970 missing");

    /* 1970-01-01 00:00:00.000 */
    SYSTEMTIME st1970 = { 1970, 1, 0, 1, 0, 0, 0, 0 }, st_out = {};
    FILETIME ft1970 = {};
    CHECK(SystemTimeToFileTime(&st1970, &ft1970), "SystemTimeToFileTime(1970) failed");
    CHECK(ft_to_u64(ft1970) == 116444736000000000ULL, "1970 ft = %llu", (unsigned long long)ft_to_u64(ft1970));
    CHECK(FileTimeToSystemTime(&ft1970, &st_out) && st_out.wYear == 1970 && st_out.wMonth == 1 && st_out.wDay == 1,
          "FileTimeToSystemTime(1970) mismatch");

    if (fnToSec && fnFromSec) {
        LARGE_INTEGER li; ULONG sec = 99;
        li.QuadPart = 116444736000000000LL;
        CHECK(fnToSec(&li, &sec) && sec == 0, "RtlTimeToSecondsSince1970(1970) = %lu", (unsigned long)sec);

        /* Post-2038: 2050-01-01 00:00:00 UTC = 2524608000s */
        LARGE_INTEGER li2050 = {};
        fnFromSec(2524608000u, &li2050);
        CHECK(li2050.QuadPart == (11644473600LL + 2524608000LL) * 10000000LL, "RtlSecondsSince1970ToTime(2050) mismatch");
        ULONG sec2 = 0;
        CHECK(fnToSec(&li2050, &sec2) && sec2 == 2524608000u, "RtlTimeToSecondsSince1970(2050) = %lu", (unsigned long)sec2);
    }

    /* Pre-1970: 1969-12-31 23:59:59.500 */
    SYSTEMTIME st1969 = { 1969, 12, 0, 31, 23, 59, 59, 500 };
    FILETIME ft1969 = {};
    CHECK(SystemTimeToFileTime(&st1969, &ft1969), "SystemTimeToFileTime(1969) failed");
    CHECK(ft_to_u64(ft1969) == 116444735995000000ULL, "1969 ft = %llu", (unsigned long long)ft_to_u64(ft1969));
    CHECK(FileTimeToSystemTime(&ft1969, &st_out) && st_out.wYear == 1969 && st_out.wMonth == 12 &&
          st_out.wDay == 31 && st_out.wHour == 23 && st_out.wMilliseconds == 500, "1969 roundtrip failed");

    /* Post-2038 SystemTime <-> FileTime */
    SYSTEMTIME st2050 = { 2050, 6, 0, 15, 12, 34, 56, 789 };
    FILETIME ft2050 = {};
    CHECK(SystemTimeToFileTime(&st2050, &ft2050), "SystemTimeToFileTime(2050) failed");
    CHECK(FileTimeToSystemTime(&ft2050, &st_out) && st_out.wYear == 2050 && st_out.wMonth == 6 &&
          st_out.wDay == 15 && st_out.wMilliseconds == 789, "2050 roundtrip failed");

    /* SetFileTime + GetFileTime: 1970 + sub-second 100ns, pre-1970, post-2038 */
    char tmp_dir[MAX_PATH] = {}, tmp_file[MAX_PATH] = {};
    CHECK(GetTempPathA(sizeof(tmp_dir), tmp_dir) > 0, "GetTempPathA failed");
    CHECK(GetTempFileNameA(tmp_dir, "w58", 0, tmp_file) != 0, "GetTempFileNameA failed");
    HANDLE hf = CreateFileA(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA failed gle=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        /* 1970 + 123.4567 ms (1234567 100ns ticks) */
        FILETIME ft_sub = u64_to_ft(116444736000000000ULL + 1234567ULL);
        FILETIME got_c = {}, got_a = {}, got_w = {};
        CHECK(SetFileTime(hf, NULL, NULL, &ft_sub), "SetFileTime(subsec) failed gle=%lu", (unsigned long)GetLastError());
        CHECK(GetFileTime(hf, &got_c, &got_a, &got_w), "GetFileTime(subsec) failed");
        /* Allow 1000ns (1us) filesystem granularity on older FS while verifying sub-second retention */
        ULONGLONG diff_sub = ft_to_u64(got_w) > ft_to_u64(ft_sub)
            ? ft_to_u64(got_w) - ft_to_u64(ft_sub) : ft_to_u64(ft_sub) - ft_to_u64(got_w);
        CHECK(diff_sub <= 10ULL, "subsec mtime drift=%llu (got=%llu want=%llu)",
              (unsigned long long)diff_sub, (unsigned long long)ft_to_u64(got_w), (unsigned long long)ft_to_u64(ft_sub));

        /* Pre-1970: 1969-12-31 23:59:59.500 (must not fail with negative tv_nsec) */
        CHECK(SetFileTime(hf, NULL, NULL, &ft1969), "SetFileTime(1969) failed gle=%lu", (unsigned long)GetLastError());
        CHECK(GetFileTime(hf, &got_c, &got_a, &got_w), "GetFileTime(1969) failed");
        ULONGLONG diff69 = ft_to_u64(got_w) > ft_to_u64(ft1969)
            ? ft_to_u64(got_w) - ft_to_u64(ft1969) : ft_to_u64(ft1969) - ft_to_u64(got_w);
        CHECK(diff69 <= 10ULL, "pre-1970 mtime drift=%llu (got=%llu want=%llu)",
              (unsigned long long)diff69, (unsigned long long)ft_to_u64(got_w), (unsigned long long)ft_to_u64(ft1969));

        /* Post-2038: must succeed and not wrap before 2038 */
        CHECK(SetFileTime(hf, NULL, NULL, &ft2050), "SetFileTime(2050) failed gle=%lu", (unsigned long)GetLastError());
        CHECK(GetFileTime(hf, &got_c, &got_a, &got_w), "GetFileTime(2050) failed");
        ULONGLONG ft_2038_floor = (11644473600ULL + 0x7FFFFFF0ULL) * 10000000ULL;
        CHECK(ft_to_u64(got_w) >= ft_2038_floor, "post-2038 wrapped! got=%llu", (unsigned long long)ft_to_u64(got_w));

        CloseHandle(hf);
    }
    DeleteFileA(tmp_file);
}

static void test_pe(HMODULE ntdll)
{
    HMODULE dbghelp = LoadLibraryA("dbghelp.dll");
    CHECK(dbghelp != NULL, "LoadLibraryA(dbghelp) failed");
    if (!dbghelp) return;

    pImageNtHeader fnNt = (pImageNtHeader)GetProcAddress(dbghelp, "ImageNtHeader");
    pImageRvaToSection fnRvaSec = (pImageRvaToSection)GetProcAddress(dbghelp, "ImageRvaToSection");
    pImageRvaToVa fnRvaVa = (pImageRvaToVa)GetProcAddress(dbghelp, "ImageRvaToVa");
    pImageDirectoryEntryToDataEx fnDirEx = (pImageDirectoryEntryToDataEx)GetProcAddress(dbghelp, "ImageDirectoryEntryToDataEx");
    pRtlImageDirectoryEntryToData fnRtlDir = (pRtlImageDirectoryEntryToData)GetProcAddress(ntdll, "RtlImageDirectoryEntryToData");
    pRtlImageRvaToSection fnRtlSec = (pRtlImageRvaToSection)GetProcAddress(ntdll, "RtlImageRvaToSection");
    CHECK(fnNt && fnRvaSec && fnRvaVa && fnDirEx && fnRtlDir && fnRtlSec, "PE helper exports missing");
    if (!fnNt || !fnRvaSec || !fnRvaVa || !fnDirEx || !fnRtlDir || !fnRtlSec) return;

    /* 1. Valid loaded main module */
    HMODULE self = GetModuleHandleA(NULL);
    IMAGE_NT_HEADERS *nt = fnNt(self);
    CHECK(nt != NULL && nt->Signature == IMAGE_NT_SIGNATURE, "ImageNtHeader(self) invalid");
    ULONG dir_sz = 0;
    IMAGE_SECTION_HEADER *found = (IMAGE_SECTION_HEADER *)(uintptr_t)0xDEAD;
    void *imp = fnDirEx(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &dir_sz, &found);
    CHECK(imp != NULL && dir_sz > 0 && found == NULL, "ImageDirectoryEntryToDataEx(self, IMPORT) failed");

    if (nt && nt->FileHeader.NumberOfSections > 0) {
        IMAGE_SECTION_HEADER *first = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            if (first[i].SizeOfRawData > 0) {
                IMAGE_SECTION_HEADER *s = fnRvaSec(nt, self, first[i].VirtualAddress);
                CHECK(s == &first[i], "ImageRvaToSection(self) mismatch");
                void *rs = fnRtlSec(nt, self, first[i].VirtualAddress);
                CHECK(rs == &first[i], "RtlImageRvaToSection(self) mismatch");
                break;
            }
        }
    }

    /* 2. Synthetic valid file-layout PE buffer + hostile/truncated buffers adjacent to PAGE_NOACCESS */
    uint8_t *arena = (uint8_t *)VirtualAlloc(NULL, 2 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(arena != NULL, "VirtualAlloc failed");
    if (!arena) return;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(arena + 4096, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect guard failed");

    /* Valid minimal PE in arena[0..4095] */
    memset(arena, 0, 4096);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)arena;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *snt = (IMAGE_NT_HEADERS *)(arena + 0x80);
    snt->Signature = IMAGE_NT_SIGNATURE;
    snt->FileHeader.Machine = sizeof(void *) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    snt->FileHeader.NumberOfSections = 1;
    snt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    snt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    snt->OptionalHeader.SizeOfHeaders = 0x200;
    snt->OptionalHeader.SizeOfImage = 0x3000;
    snt->OptionalHeader.NumberOfRvaAndSizes = 16;
    snt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1010;
    snt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x40;
    IMAGE_SECTION_HEADER *ssec = IMAGE_FIRST_SECTION(snt);
    memcpy(ssec->Name, ".text\0\0\0", 8);
    ssec->VirtualAddress = 0x1000;
    ssec->Misc.VirtualSize = 0x200;
    ssec->SizeOfRawData = 0x200;
    ssec->PointerToRawData = 0x400;

    CHECK(fnNt(arena) == snt, "ImageNtHeader(synthetic) failed");
    CHECK(fnRvaSec(snt, arena, 0x1010) == ssec, "ImageRvaToSection(synthetic) failed");
    IMAGE_SECTION_HEADER *last = NULL;
    void *va = fnRvaVa(snt, arena, 0x1010, &last);
    CHECK(va == arena + 0x410 && last == ssec, "ImageRvaToVa(synthetic) = %p want %p", va, arena + 0x410);
    dir_sz = 0; found = NULL;
    void *exp_file = fnDirEx(arena, FALSE, IMAGE_DIRECTORY_ENTRY_EXPORT, &dir_sz, &found);
    CHECK(exp_file == arena + 0x410 && dir_sz == 0x40 && found == ssec, "ImageDirectoryEntryToDataEx(file) mismatch");
    ULONG rsz = 0;
    void *rtl_exp = fnRtlDir((HMODULE)arena, FALSE, IMAGE_DIRECTORY_ENTRY_EXPORT, &rsz);
    CHECK(rtl_exp == arena + 0x410 && rsz == 0x40, "RtlImageDirectoryEntryToData(file) mismatch");

    /* 3. Hostile: NumberOfRvaAndSizes = 0xFFFFFFFF, entry = 60000 -> must return NULL, zero crash;
     * Win11 26100 (db4044398 / S131-WO-36): RtlImageDirectoryEntryToData leaves *size untouched when dir >= NumberOfRvaAndSizes */
    snt->OptionalHeader.NumberOfRvaAndSizes = 0xFFFFFFFFu;
    CHECK(fnDirEx(arena, TRUE, 60000, &dir_sz, &found) == NULL && dir_sz == 0, "huge entry did not return NULL");
    CHECK(fnRtlDir((HMODULE)arena, TRUE, 60000, &rsz) == NULL && rsz == 0x40, "Rtl huge entry did not return NULL / preserve *size");

    /* 4. Hostile: NumberOfSections = 0xFFFF extending into PAGE_NOACCESS -> must return NULL, zero crash */
    snt->FileHeader.NumberOfSections = 0xFFFF;
    CHECK(fnRvaSec(snt, arena, 0x1010) == NULL, "OOB NumberOfSections did not return NULL");
    CHECK(fnRtlSec(snt, (HMODULE)arena, 0x1010) == NULL, "Rtl OOB NumberOfSections did not return NULL");

    /* 5. Hostile: e_lfanew edge cases (0, negative, huge, pointing into PAGE_NOACCESS) */
    LONG bad_lfanew[] = { 0, -1, 0x7FFFFFFF, 0x10000000, 4096, 4092 };
    for (size_t i = 0; i < sizeof(bad_lfanew) / sizeof(bad_lfanew[0]); i++) {
        dos->e_lfanew = bad_lfanew[i];
        CHECK(fnNt(arena) == NULL, "bad e_lfanew=%ld returned non-NULL", (long)bad_lfanew[i]);
        CHECK(fnDirEx(arena, TRUE, 0, &dir_sz, &found) == NULL, "bad e_lfanew=%ld DirEx non-NULL", (long)bad_lfanew[i]);
        CHECK(fnRtlDir((HMODULE)arena, TRUE, 0, &rsz) == NULL, "bad e_lfanew=%ld RtlDir non-NULL", (long)bad_lfanew[i]);
    }

    /* 6. Hostile: truncated DOS header right before PAGE_NOACCESS + bogus NT pointer into PAGE_NOACCESS */
    uint8_t *trunc = arena + 4096 - 16;
    trunc[0] = 'M'; trunc[1] = 'Z';
    CHECK(fnNt(trunc) == NULL, "truncated DOS header returned non-NULL");
    CHECK(fnRvaSec((IMAGE_NT_HEADERS *)(arena + 4096), arena, 0x1000) == NULL, "PAGE_NOACCESS nt did not return NULL");
    CHECK(fnRtlSec(arena + 4096, (HMODULE)arena, 0x1000) == NULL, "Rtl PAGE_NOACCESS nt did not return NULL");

    VirtualFree(arena, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll missing");
    if (ntdll) {
        test_crc32(ntdll);
        test_filetime(ntdll);
        test_pe(ntdll);
    }
    if (g_fail) {
        fprintf(stderr, "WAVE_1258 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1258_UNIFY_TIME_CRC_PE OK\n");
    return 0;
}
