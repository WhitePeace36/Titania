/* Wave 1067: SymFromAddr names functions from the PDB (Abseil absl_symbolize_test on Windows 11 26100).
 * An MSVC image whose RSDS record names its build path (D:\a\...\x.pdb) with the PDB next to the image: the PDB is
 * found there, S_PUB32 (symbol record stream) and S_[GL]PROC32[_ID] (module streams; static functions are only
 * there) become symbols, a function hides the public at its address, SYMOPT_UNDNAME undecorates publics (MSVC C++
 * names to their name only; i386 _cdecl/_stdcall@N decoration), names are cut at MaxNameLen. Bug: dbghelp read only
 * types and lines from a PDB, so SymFromAddr gave export names or failed. Also: the CodeView path itself is a
 * candidate (not under SYMOPT_IGNORE_CVREC), and crafted symbol records do not read past their streams. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#ifdef _WIN64
#define MACHINE IMAGE_FILE_MACHINE_AMD64
#else
#define MACHINE IMAGE_FILE_MACHINE_I386
#endif
static const GUID g_guid = { 0x7d2c7991, 0x8efb, 0x4b1e, { 0xbb, 0x7e, 0xa1, 0xc2, 0x1a, 0x83, 0xc6, 0xac } };
enum { BS = 512, NBLK = 10 };

static size_t put16(BYTE *b, size_t o, WORD v) { memcpy(b + o, &v, 2); return o + 2; }
static size_t put32(BYTE *b, size_t o, DWORD v) { memcpy(b + o, &v, 4); return o + 4; }
static size_t putstr(BYTE *b, size_t o, const char *s) { size_t n = strlen(s) + 1; memcpy(b + o, s, n); return o + n; }
/* a CodeView record: length word, kind, body, zero padding to 4 bytes */
static size_t rec_end(BYTE *b, size_t start, size_t o)
{
    while ((o - start) & 3) b[o++] = 0;
    put16(b, start, (WORD)(o - start - 2));
    return o;
}
static size_t pub32(BYTE *b, size_t o, DWORD flags, DWORD off, WORD seg, const char *name)
{
    size_t s = o;
    o = put16(b, o, 0); o = put16(b, o, 0x110E);
    o = put32(b, o, flags); o = put32(b, o, off); o = put16(b, o, seg);
    return rec_end(b, s, putstr(b, o, name));
}
static size_t proc32(BYTE *b, size_t o, WORD kind, DWORD len, DWORD off, WORD seg, const char *name)
{
    size_t s = o;
    o = put16(b, o, 0); o = put16(b, o, kind);
    for (int i = 0; i < 7; i++) o = put32(b, o, i == 3 ? len : 0);   /* parent end next len dbgstart dbgend type */
    o = put32(b, o, off); o = put16(b, o, seg); b[o++] = 0;
    o = rec_end(b, s, putstr(b, o, name));
    return put32(b, o, 0x00060002);   /* S_END */
}

/* MSF 7.00: 1 info, 3 DBI, 4 symbol records, 5 module, 6 section headers (when sections) */
static BOOL write_pdb(const char *path, BOOL sections, BOOL corrupt)
{
    static BYTE f[NBLK * BS];
    memset(f, 0, sizeof f);
    memcpy(f, "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0", 32);
    put32(f, 32, BS); put32(f, 36, 1); put32(f, 40, NBLK); put32(f, 48, 0); put32(f, 52, 3);
    BYTE *s1 = f + 5 * BS, *s3 = f + 6 * BS, *s4 = f + 7 * BS, *s5 = f + 8 * BS, *s6 = f + 9 * BS;
    size_t n1 = put32(s1, 0, 20000404); n1 = put32(s1, n1, 0x12345678); n1 = put32(s1, n1, 1);
    memcpy(s1 + n1, &g_guid, 16); n1 += 16;
    for (int i = 0; i < 5; i++) n1 = put32(s1, n1, 0);   /* no named streams */

    size_t n4 = 0;
#ifdef _WIN64
    n4 = pub32(s4, n4, 2, 0x10, 1, "nonstatic_func");
#else
    n4 = pub32(s4, n4, 2, 0x10, 1, "_nonstatic_func");
#endif
    n4 = pub32(s4, n4, 2, 0x40, 1, "?func@Foo@@SAXH@Z");
    n4 = pub32(s4, n4, 2, 0x80, 1, "?pubonly@Foo@@SAXH@Z");
    n4 = pub32(s4, n4, 2, 0xA0, 1, "_cpub");
    n4 = pub32(s4, n4, 2, 0xC0, 1, "_stdpub@8");
    n4 = pub32(s4, n4, 0, 0x10, 2, "?gdata@@3HA");
    n4 = pub32(s4, n4, 2, 0x20, 9, "bad_seg");   /* no such section */
    if (corrupt) {
        size_t s = n4;   /* a name without its terminator, then a record running past the stream */
        n4 = put16(s4, n4, 0); n4 = put16(s4, n4, 0x110E); n4 = put32(s4, n4, 2); n4 = put32(s4, n4, 0xE0); n4 = put16(s4, n4, 1);
        memcpy(s4 + n4, "nonul", 6); n4 += 5; s4[n4++] = 'x'; put16(s4, s, (WORD)(n4 - s - 2));
        n4 = put16(s4, n4, 0xFFF0); n4 = put16(s4, n4, 0x110E); n4 = put32(s4, n4, 2);
    }

    size_t n5 = put32(s5, 0, 4);   /* CV_SIGNATURE_C13 */
    n5 = proc32(s5, n5, 0x1147 /* S_GPROC32_ID */, 0x20, 0x10, 1, "nonstatic_func");
    n5 = proc32(s5, n5, 0x1146 /* S_LPROC32_ID */, 0x08, 0x30, 1, "static_func");
    n5 = proc32(s5, n5, 0x1110 /* S_GPROC32 */, 0x10, 0x40, 1, "Foo::func");
    n5 = proc32(s5, n5, 0x110F /* S_LPROC32 */, 0x04, 0x60, 1, "lproc_plain");
    if (corrupt) {
        n5 = put16(s5, n5, 20); n5 = put16(s5, n5, 0x1110);   /* too short for a procedure: skipped */
        memset(s5 + n5, 'A', 20 - 2); n5 += 18;
        n5 = put16(s5, n5, 0x7FF0); n5 = put16(s5, n5, 0x1110);
    }
    DWORD sym_sz = corrupt ? 0x7FFFFFF0u : (DWORD)n5;

    size_t n6 = 0;
    if (sections) {
        IMAGE_SECTION_HEADER sh[2];
        memset(sh, 0, sizeof sh);
        memcpy(sh[0].Name, ".text", 5); sh[0].VirtualAddress = 0x1000; sh[0].Misc.VirtualSize = 0x1000;
        memcpy(sh[1].Name, ".rdata", 6); sh[1].VirtualAddress = 0x2000; sh[1].Misc.VirtualSize = 0x1000;
        memcpy(s6, sh, sizeof sh); n6 = sizeof sh;
    }

    BYTE mod[128];
    memset(mod, 0, sizeof mod);
    put16(mod, 34, 5); put32(mod, 36, sym_sz);
    size_t nm = putstr(mod, 64, "tt1067.obj"); nm = putstr(mod, nm, "tt1067.obj");
    nm = (nm + 3) & ~(size_t)3;
    size_t n3 = put32(s3, 0, 0xFFFFFFFFu); n3 = put32(s3, n3, 19990903); n3 = put32(s3, n3, 1);
    n3 = put16(s3, n3, 0xFFFF); n3 = put16(s3, n3, 0); n3 = put16(s3, n3, 0xFFFF); n3 = put16(s3, n3, 0);
    n3 = put16(s3, n3, 4 /* symbol records */); n3 = put16(s3, n3, 0);
    n3 = put32(s3, n3, (DWORD)nm);
    for (int i = 0; i < 5; i++) n3 = put32(s3, n3, 0);
    n3 = put32(s3, n3, 22 /* optional debug header */); n3 = put32(s3, n3, 0);
    n3 = put16(s3, n3, 0); n3 = put16(s3, n3, MACHINE); n3 = put32(s3, n3, 0);
    memcpy(s3 + n3, mod, nm); n3 += nm;
    for (int i = 0; i < 11; i++) n3 = put16(s3, n3, i == 5 && sections ? 6 : 0xFFFF);

    BYTE *dir = f + 4 * BS;
    DWORD sizes[7] = { 0, (DWORD)n1, 0, (DWORD)n3, (DWORD)n4, (DWORD)n5, (DWORD)n6 };
    size_t nd = put32(dir, 0, 7);
    for (int i = 0; i < 7; i++) nd = put32(dir, nd, sizes[i]);
    static const DWORD blk[7] = { 0, 5, 0, 6, 7, 8, 9 };
    for (int i = 0; i < 7; i++) if (sizes[i]) nd = put32(dir, nd, blk[i]);
    put32(f, 44, (DWORD)nd);
    put32(f + 3 * BS, 0, 4);

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, f, sizeof f, &wr, NULL) && wr == sizeof f;
    CloseHandle(h);
    return ok;
}

/* a PE image (file layout == memory layout): .text at 0x1000, .rdata at 0x2000 with an RSDS record naming cv_path */
static void build_pe(BYTE *f, const char *cv_path)
{
    memset(f, 0, 0x3000);
    f[0] = 'M'; f[1] = 'Z'; *(LONG *)(f + 0x3C) = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(f + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = MACHINE;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt->OptionalHeader.SectionAlignment = nt->OptionalHeader.FileAlignment = 0x1000;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);
    IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nt);
    memcpy(sh[0].Name, ".text", 5); sh[0].VirtualAddress = sh[0].PointerToRawData = 0x1000;
    sh[0].Misc.VirtualSize = sh[0].SizeOfRawData = 0x1000; sh[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    memcpy(sh[1].Name, ".rdata", 6); sh[1].VirtualAddress = sh[1].PointerToRawData = 0x2000;
    sh[1].Misc.VirtualSize = sh[1].SizeOfRawData = 0x1000; sh[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    IMAGE_DEBUG_DIRECTORY *dd = (IMAGE_DEBUG_DIRECTORY *)(f + 0x2000);
    dd->Type = IMAGE_DEBUG_TYPE_CODEVIEW;
    dd->SizeOfData = (DWORD)(24 + strlen(cv_path) + 1);
    dd->AddressOfRawData = dd->PointerToRawData = 0x2100;
    DWORD age = 1;
    memcpy(f + 0x2100, "RSDS", 4); memcpy(f + 0x2104, &g_guid, 16); memcpy(f + 0x2114, &age, 4);
    strcpy((char *)f + 0x2118, cv_path);
}
static BOOL write_pe(const char *path, const char *cv_path)
{
    static BYTE f[0x3000];
    build_pe(f, cv_path);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, f, sizeof f, &wr, NULL) && wr == sizeof f;
    CloseHandle(h);
    return ok;
}

static struct { SYMBOL_INFO si; char more[MAX_SYM_NAME]; } g_buf;
/* Name through the whole buffer: GCC folds string calls on the declared Name[1] */
#define NAME ((char *)&g_buf + offsetof(SYMBOL_INFO, Name))
static SYMBOL_INFO *from_addr(HANDLE proc, DWORD64 addr, DWORD64 *disp, ULONG max)
{
    memset(&g_buf, 0xcc, sizeof g_buf);
    g_buf.si.SizeOfStruct = sizeof(SYMBOL_INFO);
    g_buf.si.MaxNameLen = max;
    return SymFromAddr(proc, addr, disp, &g_buf.si) ? &g_buf.si : NULL;
}
static const char *name_at(HANDLE proc, DWORD64 addr)
{
    DWORD64 disp = 0;
    SYMBOL_INFO *si = from_addr(proc, addr, &disp, MAX_SYM_NAME);
    return si ? NAME : "(none)";
}

static const DWORD64 BASE = 0x50000000;
static HANDLE g_proc = (HANDLE)(ULONG_PTR)0x1067;

static void test_symbols(const char *exe, BOOL undname)
{
    SymSetOptions(SYMOPT_DEFERRED_LOADS | (undname ? SYMOPT_UNDNAME : 0));
    CHECK(SymInitialize(g_proc, NULL, FALSE), "SymInitialize: %lu", GetLastError());
    CHECK(SymLoadModuleEx(g_proc, NULL, exe, NULL, BASE, 0x3000, NULL, 0) == BASE, "SymLoadModuleEx: %lu", GetLastError());

    DWORD64 disp = 0;
    SYMBOL_INFO *si = from_addr(g_proc, BASE + 0x1013, &disp, MAX_SYM_NAME);
    CHECK(si && !strcmp(NAME, "nonstatic_func") && disp == 3 && si->Address == BASE + 0x1010 && si->ModBase == BASE &&
          si->Tag == 5 /* SymTagFunction */ && si->Size == 0x20 && si->NameLen == 14,
          "nonstatic_func: %s disp %llu tag %lu size %lu", si ? NAME : "(fail)", (unsigned long long)disp, si ? si->Tag : 0, si ? si->Size : 0);
    CHECK(!strcmp(name_at(g_proc, BASE + 0x1030), "static_func"), "static (S_LPROC32_ID): %s", name_at(g_proc, BASE + 0x1030));
    CHECK(!strcmp(name_at(g_proc, BASE + 0x1045), "Foo::func"), "S_GPROC32 hides its public: %s", name_at(g_proc, BASE + 0x1045));
    CHECK(!strcmp(name_at(g_proc, BASE + 0x1060), "lproc_plain"), "S_LPROC32: %s", name_at(g_proc, BASE + 0x1060));

    si = from_addr(g_proc, BASE + 0x1080, &disp, MAX_SYM_NAME);
    CHECK(si && si->Tag == 10 /* SymTagPublicSymbol */ && disp == 0 &&
          !strcmp(NAME, undname ? "Foo::pubonly" : "?pubonly@Foo@@SAXH@Z"), "C++ public: %s", si ? NAME : "(fail)");
#ifdef _WIN64
    const char *cpub = "_cpub", *stdpub = "_stdpub@8";
#else
    const char *cpub = undname ? "cpub" : "_cpub", *stdpub = undname ? "stdpub" : "_stdpub@8";
#endif
    CHECK(!strcmp(name_at(g_proc, BASE + 0x10A4), cpub), "C public: %s", name_at(g_proc, BASE + 0x10A4));
    CHECK(!strcmp(name_at(g_proc, BASE + 0x10C0), stdpub), "stdcall public: %s", name_at(g_proc, BASE + 0x10C0));
    CHECK(!strcmp(name_at(g_proc, BASE + 0x2010), undname ? "gdata" : "?gdata@@3HA"), "data public: %s", name_at(g_proc, BASE + 0x2010));

    /* MaxNameLen (Win11 26100 S139-RP-02): NameLen clamped to MaxNameLen, copies MaxNameLen chars + NUL */
    si = from_addr(g_proc, BASE + 0x1010, &disp, 5);
    CHECK(si && !strcmp(NAME, "nonst") && si->NameLen == 5 && (BYTE)NAME[6] == 0xcc, "MaxNameLen 5: %s", si ? NAME : "(fail)");
    si = from_addr(g_proc, BASE + 0x1010, &disp, 1);
    CHECK(si && !strcmp(NAME, "n") && si->NameLen == 1 && (BYTE)NAME[2] == 0xcc, "MaxNameLen 1");
    /* the wide form terminates a cut name too */
    struct { SYMBOL_INFOW si; WCHAR more[16]; } wb;
    WCHAR *wname = (WCHAR *)((char *)&wb + offsetof(SYMBOL_INFOW, Name));
    memset(&wb, 0xcc, sizeof wb);
    wb.si.SizeOfStruct = sizeof(SYMBOL_INFOW); wb.si.MaxNameLen = 5;
    CHECK(SymFromAddrW(g_proc, BASE + 0x1010, &disp, &wb.si) && !wcscmp(wname, L"nonst") && wb.si.NameLen == 5 && wname[6] == 0xcccc,
          "SymFromAddrW MaxNameLen 5: %lu", GetLastError());

    /* SYMOPT_UNDNAME switched after the PDB is loaded applies at once (bug: publics were undecorated at load) */
    DWORD opts = SymGetOptions();
    const char *cxx_now = undname ? "?pubonly@Foo@@SAXH@Z" : "Foo::pubonly";
    SymSetOptions(opts ^ SYMOPT_UNDNAME);
    CHECK(!strcmp(name_at(g_proc, BASE + 0x1080), cxx_now), "toggled C++ public: %s", name_at(g_proc, BASE + 0x1080));
#ifndef _WIN64
    CHECK(!strcmp(name_at(g_proc, BASE + 0x10C0), undname ? "_stdpub@8" : "stdpub"), "toggled stdcall public: %s", name_at(g_proc, BASE + 0x10C0));
#endif
    memset(&g_buf, 0, sizeof g_buf);
    g_buf.si.SizeOfStruct = sizeof(SYMBOL_INFO); g_buf.si.MaxNameLen = MAX_SYM_NAME;
    CHECK(SymFromName(g_proc, cxx_now, &g_buf.si) && g_buf.si.Address == BASE + 0x1080 && g_buf.si.Tag == 10, "SymFromName toggled %s", cxx_now);
    SymSetOptions(opts);
    CHECK(!strcmp(name_at(g_proc, BASE + 0x1080), undname ? "Foo::pubonly" : "?pubonly@Foo@@SAXH@Z"), "restored C++ public: %s", name_at(g_proc, BASE + 0x1080));

    /* by name: functions and publics, a public in an unknown section is not a symbol */
    memset(&g_buf, 0, sizeof g_buf);
    g_buf.si.SizeOfStruct = sizeof(SYMBOL_INFO); g_buf.si.MaxNameLen = MAX_SYM_NAME;
    CHECK(SymFromName(g_proc, "static_func", &g_buf.si) && g_buf.si.Address == BASE + 0x1030 && g_buf.si.Tag == 5 && g_buf.si.Size == 0x08,
          "SymFromName static_func: tag %lu size %lu", g_buf.si.Tag, g_buf.si.Size);
    CHECK(!SymFromName(g_proc, "bad_seg", &g_buf.si), "SymFromName bad_seg");

    /* misuse: a wrong SizeOfStruct, an address before the first symbol, outside any module */
    memset(&g_buf, 0, sizeof g_buf);
    g_buf.si.SizeOfStruct = sizeof(SYMBOL_INFO) + 1; g_buf.si.MaxNameLen = MAX_SYM_NAME;
    CHECK(!SymFromAddr(g_proc, BASE + 0x1010, &disp, &g_buf.si) && GetLastError() == ERROR_INVALID_PARAMETER, "bad SizeOfStruct: %lu", GetLastError());
    CHECK(!from_addr(g_proc, BASE + 0x100, &disp, MAX_SYM_NAME) && GetLastError() == ERROR_INVALID_ADDRESS, "before the first symbol: %lu", GetLastError());
    CHECK(!from_addr(g_proc, BASE + 0x10000, &disp, MAX_SYM_NAME) && GetLastError() == ERROR_MOD_NOT_FOUND, "outside the module: %lu", GetLastError());
    CHECK(SymCleanup(g_proc), "SymCleanup");
}

int main(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH], exe[MAX_PATH], pdb[MAX_PATH], sub[MAX_PATH], cv[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%stt1067_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    snprintf(exe, sizeof exe, "%s\\tt1067.exe", dir);
    snprintf(pdb, sizeof pdb, "%s\\tt1067.pdb", dir);

    /* the build path of the RSDS record does not exist; the PDB lies next to the image */
    CHECK(write_pe(exe, "D:\\a\\Titania\\Titania\\abb\\bin\\Release\\tt1067.pdb") && write_pdb(pdb, TRUE, FALSE), "write files");
    test_symbols(exe, TRUE);
    test_symbols(exe, FALSE);

    /* the image mapped at its load base and a PDB without a section header stream: sections from the image */
    BYTE *m = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(m && write_pdb(pdb, FALSE, FALSE), "mapped image");
    if (m) {
        build_pe(m, "D:\\a\\Titania\\Titania\\abb\\bin\\Release\\tt1067.pdb");
        SymSetOptions(SYMOPT_UNDNAME);
        CHECK(SymInitialize(g_proc, NULL, FALSE), "SymInitialize");
        CHECK(SymLoadModuleEx(g_proc, NULL, exe, NULL, (DWORD64)(ULONG_PTR)m, 0x3000, NULL, 0) == (DWORD64)(ULONG_PTR)m, "load mapped");
        CHECK(!strcmp(name_at(g_proc, (DWORD64)(ULONG_PTR)m + 0x1031), "static_func"), "mapped: %s", name_at(g_proc, (DWORD64)(ULONG_PTR)m + 0x1031));
        CHECK(!strcmp(name_at(g_proc, (DWORD64)(ULONG_PTR)m + 0x2010), "gdata"), "mapped data: %s", name_at(g_proc, (DWORD64)(ULONG_PTR)m + 0x2010));
        SymCleanup(g_proc);
        VirtualFree(m, 0, MEM_RELEASE);
    }

    /* crafted records (no terminator, too short, past the stream, a symbol size past the module stream): skipped */
    CHECK(write_pdb(pdb, TRUE, TRUE), "corrupt pdb");
    SymSetOptions(SYMOPT_UNDNAME);
    CHECK(SymInitialize(g_proc, NULL, FALSE), "SymInitialize");
    CHECK(SymLoadModuleEx(g_proc, NULL, exe, NULL, BASE, 0x3000, NULL, 0) == BASE, "load corrupt");
    CHECK(!strcmp(name_at(g_proc, BASE + 0x1061), "lproc_plain"), "corrupt: %s", name_at(g_proc, BASE + 0x1061));
    CHECK(!strcmp(name_at(g_proc, BASE + 0x1080), "Foo::pubonly"), "corrupt: %s", name_at(g_proc, BASE + 0x1080));
    char before[64];
    snprintf(before, sizeof before, "%s", name_at(g_proc, BASE + 0x10C0));
    CHECK(!strcmp(name_at(g_proc, BASE + 0x10E4), before), "unterminated public skipped: %s", name_at(g_proc, BASE + 0x10E4));
    SymCleanup(g_proc);

    /* the PDB only at the CodeView path: found there (SymPdb), not under SYMOPT_IGNORE_CVREC */
    snprintf(sub, sizeof sub, "%s\\build", dir);
    CreateDirectoryA(sub, NULL);
    snprintf(cv, sizeof cv, "%s\\tt1067cv.pdb", sub);
    snprintf(exe, sizeof exe, "%s\\tt1067cv.exe", dir);
    DeleteFileA(pdb);
    CHECK(write_pe(exe, cv) && write_pdb(cv, TRUE, FALSE), "cv files");
    for (int ignore = 0; ignore < 2; ignore++) {
        SymSetOptions(SYMOPT_UNDNAME | (ignore ? SYMOPT_IGNORE_CVREC : 0));
        CHECK(SymInitialize(g_proc, NULL, FALSE), "SymInitialize");
        CHECK(SymLoadModuleEx(g_proc, NULL, exe, NULL, BASE, 0x3000, NULL, 0) == BASE, "load cv");
        IMAGEHLP_MODULE64 im;
        memset(&im, 0, sizeof im);
        im.SizeOfStruct = sizeof im;
        CHECK(SymGetModuleInfo64(g_proc, BASE, &im), "SymGetModuleInfo64: %lu", GetLastError());
        if (!ignore) {
            CHECK(im.SymType == SymPdb && !_stricmp(im.LoadedPdbName, cv), "cv path: type %d pdb %s", im.SymType, im.LoadedPdbName);
            CHECK(!strcmp(name_at(g_proc, BASE + 0x1010), "nonstatic_func"), "cv path: %s", name_at(g_proc, BASE + 0x1010));
        } else {
            CHECK(im.SymType != SymPdb && !im.LoadedPdbName[0], "ignore cvrec: type %d pdb %s", im.SymType, im.LoadedPdbName);
            CHECK(!from_addr(g_proc, BASE + 0x1010, NULL, MAX_SYM_NAME), "ignore cvrec: %s", NAME);
        }
        SymCleanup(g_proc);
    }

    /* UnDecorateSymbolName: the name only, and the full declaration */
    char und[256];
    CHECK(UnDecorateSymbolName("?func@Foo@@SAXH@Z", und, sizeof und, UNDNAME_NAME_ONLY) && !strcmp(und, "Foo::func"), "name only: %s", und);
    CHECK(UnDecorateSymbolName("?func@Foo@@SAXH@Z", und, sizeof und, UNDNAME_COMPLETE) &&
          !strcmp(und, "public: static void __cdecl Foo::func(int)"), "complete: %s", und);
    CHECK(UnDecorateSymbolName("_nonstatic_func", und, sizeof und, UNDNAME_NAME_ONLY) && !strcmp(und, "_nonstatic_func"), "C name kept: %s", und);
    SetLastError(0);
    CHECK(!UnDecorateSymbolName("?func@Foo@@SAXH@Z", und, 1, UNDNAME_NAME_ONLY) && GetLastError() == ERROR_INVALID_PARAMETER, "n 1: %lu", GetLastError());

    DeleteFileA(cv); DeleteFileA(exe); RemoveDirectoryA(sub);
    snprintf(exe, sizeof exe, "%s\\tt1067.exe", dir); DeleteFileA(exe);
    RemoveDirectoryA(dir);
    if (g_fails) {
        fprintf(stderr, "WAVE_1067 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1067 OK\n");
    return 0;
}
