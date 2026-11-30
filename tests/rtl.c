/* ntdll runtime-library helpers and small kernel32 conversions (src/rtl.cpp): every function with
 * an error case and a success case. Expected values are Windows' (CRC32 check value, RtlUniform's
 * documented generator, the IPv4 forms Windows accepts, en-US number formats). */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_OK 0
#define ST_INVALID ((NTSTATUS)0xC000000D)
#define ST_OVERFLOW ((NTSTATUS)0x80000005)
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ASTR;
typedef struct { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } TFIELDS;
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } BITMAP_;

static HMODULE nt;
static void *get(const char *dll, const char *n)
{
    void *p = (void *)GetProcAddress(GetModuleHandleA(dll), n);
    if (!p) { printf("FAIL missing %s!%s\n", dll, n); fails++; }
    return p;
}
#define NTFN(ret, name, ...) typedef ret (WINAPI *name##_t)(__VA_ARGS__); name##_t p##name = (name##_t)get("ntdll.dll", #name)
#define K32FN(ret, name, ...) typedef ret (WINAPI *name##_t)(__VA_ARGS__); name##_t p##name = (name##_t)get("kernel32.dll", #name)

static void us(USTR *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = u->Length + 2; }

int main(void)
{
    nt = GetModuleHandleA("ntdll.dll");
    LoadLibraryA("advapi32.dll");
    NTFN(NTSTATUS, LdrGetDllHandle, const WCHAR *, ULONG *, const USTR *, HMODULE *);
    NTFN(NTSTATUS, LdrGetDllHandleEx, ULONG, const WCHAR *, ULONG *, const USTR *, HMODULE *);
    NTFN(NTSTATUS, LdrLoadDll, const WCHAR *, ULONG *, const USTR *, HMODULE *);
    NTFN(NTSTATUS, LdrGetProcedureAddress, HMODULE, const ASTR *, ULONG, void **);
    NTFN(void *, RtlFindExportedRoutineByName, HMODULE, const char *);
    NTFN(BOOLEAN, RtlCreateUnicodeStringFromAsciiz, USTR *, const char *);
    NTFN(void, RtlFreeUnicodeString, USTR *);
    NTFN(NTSTATUS, RtlUpcaseUnicodeString, USTR *, const USTR *, BOOLEAN);
    NTFN(NTSTATUS, RtlHashUnicodeString, const USTR *, BOOLEAN, ULONG, ULONG *);
    NTFN(NTSTATUS, RtlUnicodeToMultiByteN, char *, ULONG, ULONG *, const WCHAR *, ULONG);
    NTFN(NTSTATUS, RtlMultiByteToUnicodeN, WCHAR *, ULONG, ULONG *, const char *, ULONG);
    NTFN(DWORD, RtlComputeCrc32, DWORD, const BYTE *, LONG);
    NTFN(NTSTATUS, RtlGUIDFromString, const USTR *, GUID *);
    NTFN(NTSTATUS, RtlStringFromGUID, const GUID *, USTR *);
    NTFN(BOOLEAN, RtlTimeToSecondsSince1970, const LARGE_INTEGER *, ULONG *);
    NTFN(BOOLEAN, RtlTimeToSecondsSince1980, const LARGE_INTEGER *, ULONG *);
    NTFN(void, RtlSecondsSince1970ToTime, ULONG, LARGE_INTEGER *);
    NTFN(void, RtlSecondsSince1980ToTime, ULONG, LARGE_INTEGER *);
    NTFN(void, RtlTimeToTimeFields, const LARGE_INTEGER *, TFIELDS *);
    NTFN(BOOLEAN, RtlTimeFieldsToTime, const TFIELDS *, LARGE_INTEGER *);
    NTFN(void *, RtlImageDirectoryEntryToData, HMODULE, BOOLEAN, USHORT, ULONG *);
    NTFN(void *, RtlImageNtHeader, HMODULE);
    NTFN(void *, RtlImageRvaToSection, const void *, HMODULE, ULONG);
    NTFN(void *, RtlImageRvaToVa, const void *, HMODULE, ULONG, void **);
    NTFN(void, RtlInitializeBitMap, BITMAP_ *, ULONG *, ULONG);
    NTFN(void, RtlSetAllBits, BITMAP_ *);
    NTFN(void, RtlClearAllBits, BITMAP_ *);
    NTFN(void, RtlSetBits, BITMAP_ *, ULONG, ULONG);
    NTFN(void, RtlClearBits, BITMAP_ *, ULONG, ULONG);
    NTFN(BOOLEAN, RtlAreBitsSet, const BITMAP_ *, ULONG, ULONG);
    NTFN(BOOLEAN, RtlAreBitsClear, const BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindSetBits, const BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindClearBits, const BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindSetBitsAndClear, BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindClearBitsAndSet, BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlNumberOfSetBits, const BITMAP_ *);
    NTFN(ULONG, RtlNumberOfClearBits, const BITMAP_ *);
    NTFN(signed char, RtlFindLeastSignificantBit, ULONGLONG);
    NTFN(signed char, RtlFindMostSignificantBit, ULONGLONG);
    NTFN(ULONG, RtlUniform, ULONG *);
    NTFN(ULONG, RtlRandom, ULONG *);
    NTFN(ULONG, RtlRandomEx, ULONG *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressA, const char *, BOOLEAN, const char **, BYTE *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressW, const WCHAR *, BOOLEAN, const WCHAR **, BYTE *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressExA, const char *, BOOLEAN, BYTE *, USHORT *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressExW, const WCHAR *, BOOLEAN, BYTE *, USHORT *);
    NTFN(char *, RtlIpv4AddressToStringA, const BYTE *, char *);
    NTFN(WCHAR *, RtlIpv4AddressToStringW, const BYTE *, WCHAR *);
    NTFN(NTSTATUS, RtlIpv4AddressToStringExA, const BYTE *, USHORT, char *, ULONG *);
    NTFN(NTSTATUS, RtlIpv4AddressToStringExW, const BYTE *, USHORT, WCHAR *, ULONG *);
    NTFN(BOOLEAN, RtlIsTextUnicode, const void *, INT, INT *);
    typedef BOOL (WINAPI *IsTextUnicode_t)(const void *, INT, INT *); IsTextUnicode_t pIsTextUnicode = (IsTextUnicode_t)get("advapi32.dll", "IsTextUnicode");
    K32FN(BOOL, FileTimeToDosDateTime, const FILETIME *, WORD *, WORD *);
    K32FN(BOOL, DosDateTimeToFileTime, WORD, WORD, FILETIME *);
    K32FN(BOOL, LocalFileTimeToFileTime, const FILETIME *, FILETIME *);
    K32FN(BOOL, HeapWalk, HANDLE, PROCESS_HEAP_ENTRY *);
    K32FN(BOOL, GetComputerNameExA, COMPUTER_NAME_FORMAT, char *, DWORD *);
    K32FN(BOOL, GetCPInfoExW, UINT, DWORD, CPINFOEXW *);
    K32FN(BOOL, GetCPInfoExA, UINT, DWORD, CPINFOEXA *);
    K32FN(BOOL, GetProcessWorkingSetSize, HANDLE, SIZE_T *, SIZE_T *);
    K32FN(BOOL, GetProcessWorkingSetSizeEx, HANDLE, SIZE_T *, SIZE_T *, DWORD *);
    K32FN(int, GetNumberFormatW, LCID, DWORD, const WCHAR *, const NUMBERFMTW *, WCHAR *, int);
    K32FN(int, GetNumberFormatEx, const WCHAR *, DWORD, const WCHAR *, const NUMBERFMTW *, WCHAR *, int);
    K32FN(int, GetCurrencyFormatW, LCID, DWORD, const WCHAR *, const CURRENCYFMTW *, WCHAR *, int);
    K32FN(int, GetCurrencyFormatEx, const WCHAR *, DWORD, const WCHAR *, const CURRENCYFMTW *, WCHAR *, int);
    if (fails) { printf("RTL FAIL\n"); return 1; }

    /* ---- Ldr ---- */
    {
        USTR n; HMODULE m = (HMODULE)1; void *proc = (void *)1; ASTR an;
        us(&n, L"no_such_module.dll");
        CHECK(pLdrGetDllHandle(NULL, NULL, &n, &m) == (NTSTATUS)0xC0000135 && m == NULL);
        CHECK(pLdrGetDllHandle(NULL, NULL, NULL, &m) == ST_INVALID);
        us(&n, L"kernel32.dll");
        CHECK(pLdrGetDllHandle(NULL, NULL, &n, &m) == ST_OK && m == GetModuleHandleW(L"kernel32.dll"));
        CHECK(pLdrGetDllHandleEx(0x80, NULL, NULL, &n, &m) == ST_INVALID);
        CHECK(pLdrGetDllHandleEx(1, NULL, NULL, &n, &m) == ST_OK && m == GetModuleHandleW(L"kernel32.dll"));
        us(&n, L"no_such_module.dll");
        CHECK(pLdrLoadDll(NULL, NULL, &n, &m) == (NTSTATUS)0xC0000135);
        us(&n, L"version.dll");
        CHECK(pLdrLoadDll(NULL, NULL, &n, &m) == ST_OK && m && m == GetModuleHandleW(L"version.dll"));
        an.Buffer = "NoSuchFunction"; an.Length = (USHORT)strlen(an.Buffer); an.MaximumLength = an.Length + 1;
        CHECK(pLdrGetProcedureAddress(GetModuleHandleW(L"kernel32.dll"), &an, 0, &proc) == (NTSTATUS)0xC000007A && proc == NULL);
        CHECK(pLdrGetProcedureAddress(GetModuleHandleW(L"kernel32.dll"), &an, 0, NULL) == ST_INVALID);
        an.Buffer = "GetTickCount"; an.Length = (USHORT)strlen(an.Buffer); an.MaximumLength = an.Length + 1;
        CHECK(pLdrGetProcedureAddress(GetModuleHandleW(L"kernel32.dll"), &an, 0, &proc) == ST_OK && proc == (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount"));
        CHECK(pRtlFindExportedRoutineByName(GetModuleHandleW(L"kernel32.dll"), "NoSuchFunction") == NULL);
        CHECK(pRtlFindExportedRoutineByName(NULL, "GetTickCount") == NULL);
        CHECK(pRtlFindExportedRoutineByName(GetModuleHandleW(L"kernel32.dll"), "GetTickCount") == (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount"));
    }

    /* ---- strings ---- */
    {
        USTR s = { 0 }, d = { 0 }; WCHAR small[2]; ULONG h1 = 0, h2 = 0, w = 0; char mb[16]; WCHAR wc[16];
        CHECK(!pRtlCreateUnicodeStringFromAsciiz(&s, NULL));
        CHECK(pRtlCreateUnicodeStringFromAsciiz(&s, "Hello") && s.Length == 10 && s.MaximumLength == 12 && !wcscmp(s.Buffer, L"Hello"));
        d.Buffer = small; d.MaximumLength = sizeof small;
        CHECK(pRtlUpcaseUnicodeString(&d, &s, FALSE) == ST_OVERFLOW);
        CHECK(pRtlUpcaseUnicodeString(&d, &s, TRUE) == ST_OK && d.Length == 10 && !wcsncmp(d.Buffer, L"HELLO", 5));
        CHECK(pRtlHashUnicodeString(&s, FALSE, 7, &h1) == ST_INVALID);
        CHECK(pRtlHashUnicodeString(&s, TRUE, 0, &h1) == ST_OK && pRtlHashUnicodeString(&d, FALSE, 0, &h2) == ST_OK && h1 == h2);
        { USTR a; us(&a, L"A"); CHECK(pRtlHashUnicodeString(&a, FALSE, 1, &h1) == ST_OK && h1 == 'A'); }
        pRtlFreeUnicodeString(&d);
        CHECK(pRtlUnicodeToMultiByteN(mb, 3, &w, L"Hello", 10) == ST_OVERFLOW && w == 3 && !memcmp(mb, "Hel", 3));
        CHECK(pRtlUnicodeToMultiByteN(mb, sizeof mb, &w, L"Hello", 10) == ST_OK && w == 5 && !memcmp(mb, "Hello", 5));
        CHECK(pRtlMultiByteToUnicodeN(wc, 4, &w, "Hello", 5) == ST_OVERFLOW && w == 4 && wc[0] == 'H' && wc[1] == 'e');
        CHECK(pRtlMultiByteToUnicodeN(wc, sizeof wc, &w, "Hello", 5) == ST_OK && w == 10 && !wcsncmp(wc, L"Hello", 5));
        pRtlFreeUnicodeString(&s);
        CHECK(s.Buffer == NULL);
    }

    /* ---- CRC32 and GUIDs ---- */
    {
        CHECK(pRtlComputeCrc32(0, (const BYTE *)"123456789", 0) == 0);
        CHECK(pRtlComputeCrc32(0, (const BYTE *)"123456789", 9) == 0xCBF43926);                    /* the CRC-32 check value */
        CHECK(pRtlComputeCrc32(pRtlComputeCrc32(0, (const BYTE *)"1234", 4), (const BYTE *)"56789", 5) == 0xCBF43926);   /* chained */
        USTR s; GUID g; memset(&g, 0x55, sizeof g);
        us(&s, L"{12345678-9abc-DEF0-1234-56789ABCDEF}");                                       /* one digit short */
        CHECK(pRtlGUIDFromString(&s, &g) == ST_INVALID);
        us(&s, L"12345678-9abc-DEF0-1234-56789ABCDEF0");                                        /* no braces */
        CHECK(pRtlGUIDFromString(&s, &g) == ST_INVALID);
        us(&s, L"{12345678-9abc-DEF0-1234-56789ABCDEFG}");
        CHECK(pRtlGUIDFromString(&s, &g) == ST_INVALID);
        us(&s, L"{12345678-9abc-DEF0-1234-56789ABCDEF0}");
        CHECK(pRtlGUIDFromString(&s, &g) == ST_OK && g.Data1 == 0x12345678 && g.Data2 == 0x9ABC && g.Data3 == 0xDEF0 && g.Data4[0] == 0x12 && g.Data4[7] == 0xF0);
        USTR o = { 0 };
        CHECK(pRtlStringFromGUID(NULL, &o) == ST_INVALID);
        CHECK(pRtlStringFromGUID(&g, &o) == ST_OK && o.Length == 76 && !wcscmp(o.Buffer, L"{12345678-9ABC-DEF0-1234-56789ABCDEF0}"));
        pRtlFreeUnicodeString(&o);
    }

    /* ---- NT time ---- */
    {
        LARGE_INTEGER t; ULONG s = 7; TFIELDS f;
        t.QuadPart = 116444736000000000LL - 1;                                                 /* just before 1970 */
        CHECK(!pRtlTimeToSecondsSince1970(&t, &s));
        t.QuadPart = 116444736000000000LL + 10 * 10000000LL;
        CHECK(pRtlTimeToSecondsSince1970(&t, &s) && s == 10);
        t.QuadPart = 0;
        CHECK(!pRtlTimeToSecondsSince1980(&t, &s));
        pRtlSecondsSince1980ToTime(1, &t);
        CHECK(t.QuadPart == 119600064000000000LL + 10000000LL && pRtlTimeToSecondsSince1980(&t, &s) && s == 1);
        pRtlSecondsSince1970ToTime(86400, &t);
        CHECK(t.QuadPart == 116444736000000000LL + 864000000000LL);
        pRtlTimeToTimeFields(&t, &f);
        CHECK(f.Year == 1970 && f.Month == 1 && f.Day == 2 && f.Hour == 0 && f.Weekday == 5);    /* a Friday */
        TFIELDS bad = { 2023, 2, 29, 0, 0, 0, 0, 0 };                                           /* not a leap year */
        CHECK(!pRtlTimeFieldsToTime(&bad, &t));
        TFIELDS good = { 2024, 2, 29, 13, 14, 15, 16, 0 };
        CHECK(pRtlTimeFieldsToTime(&good, &t));
        pRtlTimeToTimeFields(&t, &f);
        CHECK(f.Year == 2024 && f.Month == 2 && f.Day == 29 && f.Hour == 13 && f.Minute == 14 && f.Second == 15 && f.Milliseconds == 16 && f.Weekday == 4);
    }

    /* ---- PE image helpers (on this executable) ---- */
    {
        HMODULE self = GetModuleHandleW(NULL); ULONG size = 0xdead; void *sec = NULL;
        CHECK(pRtlImageDirectoryEntryToData(self, TRUE, 200, &size) == NULL && size == 0);
        IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)pRtlImageNtHeader(self);
        DWORD irva = nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        CHECK(pRtlImageDirectoryEntryToData(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &size) == (BYTE *)self + irva && size);
        CHECK(pRtlImageDirectoryEntryToData((HMODULE)"not an image", TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &size) == NULL);
        CHECK(pRtlImageRvaToSection(nh, self, 0x7FFFFFF0) == NULL);
        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER *)pRtlImageRvaToSection(nh, self, irva);
        CHECK(s && irva >= s->VirtualAddress && irva < s->VirtualAddress + s->Misc.VirtualSize);
        CHECK(pRtlImageRvaToVa(nh, self, 0x7FFFFFF0, &sec) == NULL);
        CHECK(pRtlImageRvaToVa(nh, self, irva, &sec) == (BYTE *)self + irva - s->VirtualAddress + s->PointerToRawData && sec == s);
    }

    /* ---- bitmaps ---- */
    {
        ULONG buf[3] = { 0, 0, 0xFFFFFFFF }; BITMAP_ b;
        pRtlInitializeBitMap(&b, buf, 70);
        CHECK(b.SizeOfBitMap == 70 && b.Buffer == buf);
        pRtlSetAllBits(&b);
        CHECK(buf[0] == 0xFFFFFFFF && buf[1] == 0xFFFFFFFF && pRtlNumberOfSetBits(&b) == 70 && pRtlNumberOfClearBits(&b) == 0);
        pRtlClearAllBits(&b);
        CHECK(buf[0] == 0 && buf[1] == 0 && pRtlNumberOfSetBits(&b) == 0 && pRtlNumberOfClearBits(&b) == 70);
        pRtlSetBits(&b, 60, 20);                                   /* past the end: ignored */
        CHECK(pRtlNumberOfSetBits(&b) == 0);
        CHECK(!pRtlAreBitsSet(&b, 0, 0) && !pRtlAreBitsClear(&b, 65, 10));    /* empty or out-of-range ranges are false */
        pRtlSetBits(&b, 30, 5);
        CHECK(buf[0] == 0xC0000000 && buf[1] == 0x7 && pRtlNumberOfSetBits(&b) == 5);
        CHECK(pRtlAreBitsSet(&b, 30, 5) && !pRtlAreBitsSet(&b, 29, 5) && pRtlAreBitsClear(&b, 35, 35) && !pRtlAreBitsClear(&b, 34, 2));
        CHECK(pRtlFindSetBits(&b, 6, 0) == 0xFFFFFFFF && pRtlFindSetBits(&b, 100, 0) == 0xFFFFFFFF);
        CHECK(pRtlFindSetBits(&b, 5, 0) == 30 && pRtlFindSetBits(&b, 2, 40) == 30);              /* the search wraps */
        CHECK(pRtlFindClearBits(&b, 31, 0) == 35 && pRtlFindClearBits(&b, 30, 0) == 0 && pRtlFindClearBits(&b, 36, 0) == 0xFFFFFFFF);
        CHECK(pRtlFindClearBitsAndSet(&b, 36, 0) == 0xFFFFFFFF && pRtlNumberOfSetBits(&b) == 5);
        CHECK(pRtlFindClearBitsAndSet(&b, 4, 0) == 0 && pRtlAreBitsSet(&b, 0, 4));
        CHECK(pRtlFindSetBitsAndClear(&b, 9, 0) == 0xFFFFFFFF);
        CHECK(pRtlFindSetBitsAndClear(&b, 5, 0) == 30 && pRtlNumberOfSetBits(&b) == 4);
        pRtlClearBits(&b, 0, 4);
        CHECK(pRtlNumberOfSetBits(&b) == 0);
        CHECK(pRtlFindLeastSignificantBit(0) == -1 && pRtlFindMostSignificantBit(0) == -1);
        CHECK(pRtlFindLeastSignificantBit(0x10100) == 8 && pRtlFindMostSignificantBit(0x8000000000000001ull) == 63);
    }

    /* ---- random numbers ---- */
    {
        ULONG seed = 0;
        CHECK(pRtlUniform(&seed) == 0x7fffffc3 && seed == 0x7fffffc3);                          /* Windows' value */
        seed = 1;
        CHECK(pRtlUniform(&seed) == (ULONG)((0x7fffffedULL + 0x7fffffc3ULL) % 0x7fffffff));
        ULONG r[32]; int dup = 0; seed = 0;
        for (int i = 0; i < 32; i++) { r[i] = pRtlRandom(&seed); for (int j = 0; j < i; j++) dup += r[i] == r[j]; CHECK(r[i] <= 0x7fffffff); }
        CHECK(dup == 0);
        seed = 0;
        CHECK(pRtlRandomEx(&seed) <= 0x7fffffff && seed != 0);
    }

    /* ---- IPv4 text ---- */
    {
        BYTE a[4]; const char *t; const WCHAR *tw; USHORT port;
        static const struct { const char *s; BOOLEAN strict; NTSTATUS st; int term; BYTE a[4]; } cases[] = {
            { "", 0, ST_INVALID, 0 }, { "a", 0, ST_INVALID, 0 }, { "-1", 0, ST_INVALID, 0 },
            { "1.1.1.1", 0, ST_OK, 7, { 1, 1, 1, 1 } }, { "255.255.255.255:123", 0, ST_OK, 15, { 255, 255, 255, 255 } },
            { "255.255.255.256", 0, ST_INVALID, 15 }, { "255.255.255.4294967296", 0, ST_INVALID, 21 },
            { "1.1.1.0xaA", 0, ST_OK, 10, { 1, 1, 1, 170 } }, { "1.1.1.0xaA", 1, ST_INVALID, 8 },
            { "1.1.1.0x", 0, ST_INVALID, 8 }, { "1.1.1.010", 0, ST_OK, 9, { 1, 1, 1, 8 } }, { "1.1.1.010", 1, ST_INVALID, 7 },
            { "1.1.1.08", 0, ST_INVALID, 7 }, { "1.1.1.008", 0, ST_OK, 8, { 1, 1, 1, 0 } }, { "1.1.1.0a", 0, ST_OK, 7, { 1, 1, 1, 0 } },
            { "1", 0, ST_OK, 1, { 0, 0, 0, 1 } }, { "1", 1, ST_INVALID, 1 }, { "1.2", 0, ST_OK, 3, { 1, 0, 0, 2 } },
            { "1.2.", 0, ST_INVALID, 4 }, { "1..2", 0, ST_INVALID, 3 }, { "1000.2000", 0, ST_INVALID, 9 },
            { "203569230", 0, ST_OK, 9, { 12, 34, 56, 78 } }, { "1.223756", 0, ST_OK, 8, { 1, 3, 106, 12 } }, { "3.4.756", 0, ST_OK, 7, { 3, 4, 2, 244 } },
            { "3.4.65536", 0, ST_INVALID, 9 },
        };
        for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            memset(a, 0xEE, 4); t = NULL;
            NTSTATUS st = pRtlIpv4StringToAddressA(cases[i].s, cases[i].strict, &t, a);
            if (st != cases[i].st || t != cases[i].s + cases[i].term || (st == ST_OK && memcmp(a, cases[i].a, 4))) {
                printf("FAIL ipv4 case %u \"%s\" strict=%d: st %lx term %d\n", i, cases[i].s, cases[i].strict, (unsigned long)st, t ? (int)(t - cases[i].s) : -1);
                fails++;
            }
        }
        CHECK(pRtlIpv4StringToAddressW(L"1.2.3.4x", TRUE, NULL, a) == ST_INVALID);
        CHECK(pRtlIpv4StringToAddressW(L"1.2.3.4x", TRUE, &tw, a) == ST_OK && *tw == 'x' && a[0] == 1 && a[3] == 4);
        CHECK(pRtlIpv4StringToAddressExA("1.2.3.4:65536", FALSE, a, &port) == ST_INVALID);
        CHECK(pRtlIpv4StringToAddressExA("1.1.1.0a", FALSE, a, &port) == ST_INVALID);                 /* trailing text */
        CHECK(pRtlIpv4StringToAddressExA("1.2.3.4:0xffff", FALSE, a, &port) == ST_OK && port == 0xFFFF);
        CHECK(pRtlIpv4StringToAddressExA("1.2.3.4:011064", FALSE, a, &port) == ST_OK && port == 0x3412);   /* network order */
        CHECK(pRtlIpv4StringToAddressExW(L"1.2.3.4: 1", FALSE, a, &port) == ST_INVALID);
        CHECK(pRtlIpv4StringToAddressExW(L"10.0.0.1", TRUE, a, &port) == ST_OK && port == 0 && a[0] == 10 && a[3] == 1);
        BYTE ip[4] = { 192, 168, 0, 1 }; char out[32]; WCHAR wout[32]; ULONG len;
        CHECK(pRtlIpv4AddressToStringA(NULL, out) == NULL);
        CHECK(pRtlIpv4AddressToStringA(ip, out) == out + 11 && !strcmp(out, "192.168.0.1"));
        CHECK(pRtlIpv4AddressToStringW(ip, wout) == wout + 11 && !wcscmp(wout, L"192.168.0.1"));
        len = 5;
        CHECK(pRtlIpv4AddressToStringExA(ip, 0x5000 /* 80 */, out, &len) == ST_INVALID && len == 15);
        CHECK(pRtlIpv4AddressToStringExA(ip, 0x5000, out, &len) == ST_OK && len == 15 && !strcmp(out, "192.168.0.1:80"));
        len = 32;
        CHECK(pRtlIpv4AddressToStringExW(ip, 0, wout, &len) == ST_OK && len == 12 && !wcscmp(wout, L"192.168.0.1"));
        CHECK(pRtlIpv4AddressToStringExW(NULL, 0, wout, &len) == ST_INVALID);
    }

    /* ---- IsTextUnicode ---- */
    {
        INT f;
        f = IS_TEXT_UNICODE_UNICODE_MASK;
        CHECK(!pIsTextUnicode("a", 1, &f) && f == 0);                                       /* too short */
        f = IS_TEXT_UNICODE_UNICODE_MASK;
        CHECK(!pIsTextUnicode("abcdefgh", 8, &f) && !(f & IS_TEXT_UNICODE_ASCII16));       /* 8-bit text */
        f = IS_TEXT_UNICODE_UNICODE_MASK;
        CHECK(pIsTextUnicode(L"Hello world", 22, &f) && (f & IS_TEXT_UNICODE_ASCII16) && (f & IS_TEXT_UNICODE_STATISTICS));
        f = IS_TEXT_UNICODE_SIGNATURE;
        CHECK(pRtlIsTextUnicode(L"\xFEFFtext", 10, &f) && f == IS_TEXT_UNICODE_SIGNATURE);
        f = IS_TEXT_UNICODE_REVERSE_SIGNATURE;
        CHECK(!pRtlIsTextUnicode(L"\xFFFEtext", 10, &f) && f == IS_TEXT_UNICODE_REVERSE_SIGNATURE);
        CHECK(pIsTextUnicode(L"plain", 10, NULL));
    }

    /* ---- DOS date/time ---- */
    {
        FILETIME ft, back; WORD d = 0, t = 0; SYSTEMTIME st = { 2021, 7, 0, 15, 13, 45, 31, 0 };
        SystemTimeToFileTime(&st, &ft);
        CHECK(!pFileTimeToDosDateTime(&ft, NULL, &t) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(pFileTimeToDosDateTime(&ft, &d, &t) && d == ((41 << 9) | (7 << 5) | 15) && t == ((13 << 11) | (45 << 5) | 15));
        SYSTEMTIME old = { 1979, 12, 0, 31, 0, 0, 0, 0 }; FILETIME oft; SystemTimeToFileTime(&old, &oft);
        SetLastError(0);
        CHECK(!pFileTimeToDosDateTime(&oft, &d, &t) && GetLastError() == ERROR_INVALID_PARAMETER);    /* before 1980 */
        SetLastError(0);
        CHECK(!pDosDateTimeToFileTime((41 << 9) | (13 << 5) | 1, 0, &back) && GetLastError() == ERROR_INVALID_PARAMETER);   /* month 13 */
        CHECK(pDosDateTimeToFileTime((41 << 9) | (7 << 5) | 15, (13 << 11) | (45 << 5) | 15, &back));
        SystemTimeToFileTime(&(SYSTEMTIME){ 2021, 7, 0, 15, 13, 45, 30, 0 }, &ft);
        CHECK(CompareFileTime(&back, &ft) == 0);                                                    /* 2-second resolution */
        FILETIME loc, utc;
        CHECK(!pLocalFileTimeToFileTime(NULL, &utc) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(FileTimeToLocalFileTime(&ft, &loc) && pLocalFileTimeToFileTime(&loc, &utc) && CompareFileTime(&utc, &ft) == 0);
    }

    /* ---- HeapWalk, GetComputerNameExA, GetCPInfoEx, working set ---- */
    {
        PROCESS_HEAP_ENTRY e; memset(&e, 0, sizeof e);
        SetLastError(0);
        CHECK(!pHeapWalk(GetProcessHeap(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pHeapWalk(GetProcessHeap(), &e) && GetLastError() == ERROR_NO_MORE_ITEMS);          /* the walk ends cleanly */

        char name[256]; DWORD n = 1, n2;
        SetLastError(0);
        CHECK(!pGetComputerNameExA(ComputerNameNetBIOS, name, &n) && GetLastError() == ERROR_MORE_DATA && n > 1);
        n2 = sizeof name;
        CHECK(pGetComputerNameExA(ComputerNameNetBIOS, name, &n2) && n2 == n - 1 && strlen(name) == n2);

        CPINFOEXW ci; CPINFOEXA ca;
        SetLastError(0);
        CHECK(!pGetCPInfoExW(12345, 0, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pGetCPInfoExW(65001, 1, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);         /* reserved flags */
        CHECK(pGetCPInfoExW(65001, 0, &ci) && ci.CodePage == 65001 && ci.MaxCharSize == 4 && !wcscmp(ci.CodePageName, L"65001 (UTF-8)"));
        CHECK(pGetCPInfoExA(1252, 0, &ca) && ca.CodePage == 1252 && ca.MaxCharSize == 1 && ca.DefaultChar[0] == '?');
        CHECK(pGetCPInfoExA(CP_ACP, 0, &ca) && ca.CodePage == GetACP());
        CHECK(!pGetCPInfoExA(1, 1, &ca));

        SIZE_T mn = 0, mx = 0; DWORD fl = 0;
        SetLastError(0);
        CHECK(!pGetProcessWorkingSetSize((HANDLE)(ULONG_PTR)0xdead0, &mn, &mx) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(pGetProcessWorkingSetSize(GetCurrentProcess(), &mn, &mx) && mn == 200 * 1024 && mx == 1380 * 1024);
        CHECK(!pGetProcessWorkingSetSizeEx(GetCurrentProcess(), &mn, &mx, NULL));
        CHECK(pGetProcessWorkingSetSizeEx(GetCurrentProcess(), &mn, &mx, &fl) && fl == (QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE));
    }

    /* ---- GetNumberFormat / GetCurrencyFormat (en-US) ---- */
    {
        WCHAR b[64]; LCID us_ = MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT);
        int r;
#define EXPECT_ERR(call, err) do { SetLastError(0); r = (call); CHECK(r == 0 && GetLastError() == (err)); } while (0)
#define EXPECT_STR(call, s) do { r = (call); CHECK(r == (int)wcslen(s) + 1 && !wcscmp(b, s)); if (wcscmp(b, s)) printf("    got \"%ls\"\n", b); } while (0)
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"23", NULL, NULL, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"23,53", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"--", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"0-", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L" 0.1", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"1234", NULL, b, 2), ERROR_INSUFFICIENT_BUFFER);
        EXPECT_ERR(pGetNumberFormatW(0x1000 /* LOCALE_CUSTOM_UNSPECIFIED: no locale */, 0, L"1", NULL, b, 64), ERROR_INVALID_PARAMETER);
        /* the locale's own separators and grouping (de-DE had no data before) */
        EXPECT_STR(pGetNumberFormatW(0x0407, 0, L"1234567.891", NULL, b, 64), L"1.234.567,89");
        EXPECT_STR(pGetNumberFormatEx(L"de-CH", 0, L"-1234.5", NULL, b, 64), L"-1'234.50");
        EXPECT_STR(pGetNumberFormatEx(L"hi-IN", 0, L"12345678", NULL, b, 64), L"1,23,45,678.00");   /* 3, then groups of 2 */
        CHECK(pGetNumberFormatW(us_, 0, L"1234567.891", NULL, NULL, 0) == 13);
        EXPECT_STR(pGetNumberFormatW(us_, LOCALE_NOUSEROVERRIDE, L"1234567.891", NULL, b, 64), L"1,234,567.89");
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"-2353.119", NULL, b, 64), L"-2,353.12");
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"9.999", NULL, b, 64), L"10.00");
        EXPECT_STR(pGetNumberFormatEx(L"en-US", 0, L".5", NULL, b, 64), L"0.50");
        EXPECT_ERR(pGetNumberFormatEx(L"xx-YY", 0, L"1", NULL, b, 64), ERROR_INVALID_PARAMETER);
        NUMBERFMTW nf = { 0 };
        EXPECT_ERR(pGetNumberFormatW(us_, LOCALE_NOUSEROVERRIDE, L"1", &nf, b, 64), ERROR_INVALID_FLAGS);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"1", &nf, b, 64), ERROR_INVALID_PARAMETER);          /* no separators */
        nf.NumDigits = 1; nf.LeadingZero = 0; nf.Grouping = 32; nf.lpDecimalSep = L","; nf.lpThousandSep = L"."; nf.NegativeOrder = 3;
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"-12345678.25", &nf, b, 64), L"1.23.45.678,3-");     /* 3, then groups of 2 */
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"0.25", &nf, b, 64), L",3");                        /* no leading zero */
        nf.Grouping = 320; nf.NegativeOrder = 0;
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"-12345678", &nf, b, 64), L"(123.45.678,0)");       /* 3, 2, then none */
        /* bug: a 0 between sizes stopped the grouping; it is an empty group (Wine's locale test, Windows-verified) */
        nf.lpThousandSep = L","; nf.lpDecimalSep = L".";
        nf.Grouping = 203; EXPECT_STR(pGetNumberFormatW(us_, 0, L"123456789", &nf, b, 64), L"1,234,567,,89.0");
        nf.Grouping = 2003; EXPECT_STR(pGetNumberFormatW(us_, 0, L"123456789", &nf, b, 64), L"1,234,567,,,89.0");
        nf.Grouping = 1200; EXPECT_STR(pGetNumberFormatW(us_, 0, L"123456789", &nf, b, 64), L"123456,,78,9.0");

        EXPECT_ERR(pGetCurrencyFormatW(us_, 0, L"0..", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_STR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"2353", NULL, b, 64), L"$2,353.00");
        EXPECT_STR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"-2353", NULL, b, 64), L"($2,353.00)");
        EXPECT_STR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"2353.119", NULL, b, 64), L"$2,353.12");
        CURRENCYFMTW cf = { 0 };
        EXPECT_ERR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"2353", &cf, b, 64), ERROR_INVALID_FLAGS);
        EXPECT_ERR(pGetCurrencyFormatW(us_, 0, L"2353", &cf, b, 64), ERROR_INVALID_PARAMETER);
        cf.NumDigits = 1; cf.Grouping = 2; cf.lpDecimalSep = L"."; cf.lpThousandSep = L","; cf.lpCurrencySymbol = L"$";
        EXPECT_STR(pGetCurrencyFormatW(us_, 0, L"2353", &cf, b, 64), L"$23,53.0");
        static const WCHAR *const neg[16] = { L"($1.0)", L"-$1.0", L"$-1.0", L"$1.0-", L"(1.0$)", L"-1.0$", L"1.0-$", L"1.0$-",
            L"-1.0 $", L"-$ 1.0", L"1.0 $-", L"$ 1.0-", L"$ -1.0", L"1.0- $", L"($ 1.0)", L"(1.0 $)" };
        for (UINT o = 0; o < 16; o++) { cf.NegativeOrder = o; EXPECT_STR(pGetCurrencyFormatW(us_, 0, L"-1", &cf, b, 64), neg[o]); }
        cf.NegativeOrder = 16;
        EXPECT_ERR(pGetCurrencyFormatW(us_, 0, L"-1", &cf, b, 64), ERROR_INVALID_PARAMETER);
        cf.NegativeOrder = 0; cf.PositiveOrder = 3;
        EXPECT_STR(pGetCurrencyFormatEx(L"en-US", 0, L"1", &cf, b, 64), L"1.0 $");
        EXPECT_ERR(pGetCurrencyFormatEx(L"xx-YY", 0, L"1", &cf, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_STR(pGetCurrencyFormatEx(L"de-DE", 0, L"1234.5", NULL, b, 64), L"1.234,50 \x20ac");     /* ICURRENCY 3 */
        EXPECT_STR(pGetCurrencyFormatEx(L"de-DE", 0, L"-1234.5", NULL, b, 64), L"-1.234,50 \x20ac");   /* INEGCURR 8 */
        EXPECT_STR(pGetCurrencyFormatEx(L"ja-JP", 0, L"-1234.5", NULL, b, 64), L"-\xffe5" L"1,235");        /* no fraction digits */
    }

    if (!fails) printf("RTL OK\n");
    return fails;
}
