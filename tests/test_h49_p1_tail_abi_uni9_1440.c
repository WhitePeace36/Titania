/*
 * Dual-arch regression test for Bug Hunt 49 Tail Wave B:
 *   H49-ABI-01/02 (dbghelp <2 GiB i386 line filenames & version structs),
 *   H49-DLK-01 (mftransform UnwindLock),
 *   H49-AV-05 (ws2_32_ext ProcessSocketNotifications hash probe),
 *   H49-AV-06 (imagehlp/winmm_driver locked STL OOM guard),
 *   H49-COM-03 (avifil32 AVIMakeFileFromStreams chained-SEH BoxVec),
 *   H49-UNI-09 (imagehlp/kernelbase_p3_ext >4 GiB PE overlay, gdiplus/uxtheme/oleaut32/dwrite probes),
 *   H48-UNI-09 (etw EnumerateTraceGuidsEx >64 KiB guard/unmapped tail probe, user32 cross-A/W WM_GETTEXT).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <dbghelp.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness ---- */
#define EXC_H49_T1 0xE049B001u
#define EXC_H49_T2 0xE049B002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static DWORD g_seh_code = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != EXC_H49_T1 && c != EXC_H49_T2) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    g_seh_code = c;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* =========================================================================
 * 1. dbghelp: H49-ABI-01 (SymGetLine* <2 GiB FileName) &
 *             H49-ABI-02 (ImagehlpApiVersion{,Ex} / ExtensionApiVersion <2 GiB)
 * ========================================================================= */
static size_t pdb_u16(BYTE *b, size_t off, WORD v) { memcpy(b + off, &v, 2); return off + 2; }
static size_t pdb_u32(BYTE *b, size_t off, DWORD v) { memcpy(b + off, &v, 4); return off + 4; }
static size_t pdb_str(BYTE *b, size_t off, const char *s)
{
    size_t n = strlen(s) + 1;
    memcpy(b + off, s, n);
    return off + n;
}

static BOOL write_test_pdb(const char *path)
{
    BYTE *img = (BYTE *)calloc(10, 4096);
    if (!img) return FALSE;
    static const GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };

    BYTE *s1 = img + 4 * 4096;
    size_t o1 = 0;
    o1 = pdb_u32(s1, o1, 20000404);
    o1 = pdb_u32(s1, o1, 0x55667788u);
    o1 = pdb_u32(s1, o1, 1);
    memcpy(s1 + o1, &g, 16); o1 += 16;
    o1 = pdb_u32(s1, o1, 7);
    o1 = pdb_str(s1, o1, "/names");
    o1 = pdb_u32(s1, o1, 1);
    o1 = pdb_u32(s1, o1, 2);
    o1 = pdb_u32(s1, o1, 1);
    o1 = pdb_u32(s1, o1, 1);
    o1 = pdb_u32(s1, o1, 0);
    o1 = pdb_u32(s1, o1, 0);
    o1 = pdb_u32(s1, o1, 4);

    BYTE *s4 = img + 6 * 4096;
    size_t o4 = 0;
    o4 = pdb_u32(s4, o4, 0xEFFEEFFEu);
    o4 = pdb_u32(s4, o4, 1);
    size_t nsz_off = o4; o4 += 4;
    size_t nstart = o4;
    s4[o4++] = 0;
    DWORD off_main = (DWORD)(o4 - nstart);
    o4 = pdb_str(s4, o4, "C:\\src\\h49_main.c");
    DWORD off_util = (DWORD)(o4 - nstart);
    o4 = pdb_str(s4, o4, "C:\\src\\h49_util.c");
    pdb_u32(s4, nsz_off, (DWORD)(o4 - nstart));

    BYTE *s5 = img + 7 * 4096;
    size_t o5 = 0;
    o5 = pdb_u32(s5, o5, 0xF4u);
    size_t fchk_len_off = o5; o5 += 4;
    size_t fchk_start = o5;
    DWORD fid_main = 0;
    o5 = pdb_u32(s5, o5, off_main);
    o5 += 4;
    DWORD fid_util = (DWORD)(o5 - fchk_start);
    o5 = pdb_u32(s5, o5, off_util);
    o5 += 4;
    pdb_u32(s5, fchk_len_off, (DWORD)(o5 - fchk_start));

    o5 = pdb_u32(s5, o5, 0xF2u);
    size_t lines_len_off = o5; o5 += 4;
    size_t lines_start = o5;
    o5 = pdb_u32(s5, o5, 0x100);
    o5 = pdb_u16(s5, o5, 1);
    o5 = pdb_u16(s5, o5, 0);
    o5 = pdb_u32(s5, o5, 0x80);
    o5 = pdb_u32(s5, o5, fid_main);
    o5 = pdb_u32(s5, o5, 2);
    o5 = pdb_u32(s5, o5, 12 + 2 * 8);
    o5 = pdb_u32(s5, o5, 0x00); o5 = pdb_u32(s5, o5, 10u | 0x80000000u);
    o5 = pdb_u32(s5, o5, 0x10); o5 = pdb_u32(s5, o5, 20u | 0x80000000u);
    o5 = pdb_u32(s5, o5, fid_util);
    o5 = pdb_u32(s5, o5, 1);
    o5 = pdb_u32(s5, o5, 12 + 1 * 8);
    o5 = pdb_u32(s5, o5, 0x30); o5 = pdb_u32(s5, o5, 42u | 0x80000000u);
    pdb_u32(s5, lines_len_off, (DWORD)(o5 - lines_start));

    BYTE *s3 = img + 5 * 4096;
    size_t mp = 64;
    pdb_u16(s3, mp + 34, 5);
    pdb_u32(s3, mp + 44, (DWORD)o5);
    mp += 64;
    mp = pdb_str(s3, mp, "h49_main.obj");
    mp = pdb_str(s3, mp, "h49_main.obj");
    while (mp & 3) s3[mp++] = 0;
    pdb_u32(s3, 0, 0xFFFFFFFFu);
    pdb_u32(s3, 4, 19990903u);
    pdb_u32(s3, 8, 1);
    pdb_u32(s3, 24, (DWORD)(mp - 64));

    BYTE *dir = img + 3 * 4096;
    size_t od = 0;
    od = pdb_u32(dir, od, 6);
    od = pdb_u32(dir, od, 0);
    od = pdb_u32(dir, od, (DWORD)o1);
    od = pdb_u32(dir, od, 0);
    od = pdb_u32(dir, od, (DWORD)mp);
    od = pdb_u32(dir, od, (DWORD)o4);
    od = pdb_u32(dir, od, (DWORD)o5);
    od = pdb_u32(dir, od, 4);
    od = pdb_u32(dir, od, 5);
    od = pdb_u32(dir, od, 6);
    od = pdb_u32(dir, od, 7);

    pdb_u32(img + 2 * 4096, 0, 3);
    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    memcpy(img, magic, 32);
    size_t os = 32;
    os = pdb_u32(img, os, 4096);
    os = pdb_u32(img, os, 1);
    os = pdb_u32(img, os, 8);
    os = pdb_u32(img, os, (DWORD)od);
    os = pdb_u32(img, os, 0);
    os = pdb_u32(img, os, 2);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, 8 * 4096, &wr, NULL) && wr == 8 * 4096;
    CloseHandle(hf);
    free(img);
    return ok;
}

typedef struct { WORD MajorVersion, MinorVersion, Revision, Reserved; } EXT_API_VER_T;
typedef struct { USHORT MajorVersion, MinorVersion, Revision, Reserved; } API_VER_T;

static void check_guest_ptr(const void *p, const char *label)
{
    CHECK(p != NULL, "%s non-null", label);
#ifndef _WIN64
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s < 2 GiB on i386 (got %p)", label, p);
#endif
}

static void test_dbghelp_abi(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!dh) return;

    typedef EXT_API_VER_T *(WINAPI *ext_ver_fn)(void);
    typedef API_VER_T *(WINAPI *api_ver_fn)(void);
    typedef API_VER_T *(WINAPI *api_ver_ex_fn)(API_VER_T *);
    ext_ver_fn pExt = (ext_ver_fn)(void *)GetProcAddress(dh, "ExtensionApiVersion");
    api_ver_fn pApi = (api_ver_fn)(void *)GetProcAddress(dh, "ImagehlpApiVersion");
    api_ver_ex_fn pApiEx = (api_ver_ex_fn)(void *)GetProcAddress(dh, "ImagehlpApiVersionEx");
    CHECK(pExt && pApi && pApiEx, "dbghelp version exports");
    if (pExt && pApi && pApiEx) {
        EXT_API_VER_T *ev = pExt();
        check_guest_ptr(ev, "ExtensionApiVersion");
        if (ev) CHECK(ev->MajorVersion == 5 && ev->MinorVersion == 5, "ExtensionApiVersion fields");

        API_VER_T *av = pApi();
        check_guest_ptr(av, "ImagehlpApiVersion");
        if (av) CHECK(av->MajorVersion >= 4, "ImagehlpApiVersion major=%u", av->MajorVersion);

        /* Bad pointer to ImagehlpApiVersionEx must not crash and must return <2 GiB pointer */
        API_VER_T *av_bad = pApiEx((API_VER_T *)(uintptr_t)0x1234);
        check_guest_ptr(av_bad, "ImagehlpApiVersionEx(bad)");

        API_VER_T want = { 6, 4, 0, 0 };
        API_VER_T *av_ex = pApiEx(&want);
        check_guest_ptr(av_ex, "ImagehlpApiVersionEx(valid)");
        if (av_ex) CHECK(av_ex->MajorVersion == 6 && av_ex->MinorVersion == 4, "ImagehlpApiVersionEx updated");
    }

    typedef BOOL    (WINAPI *sym_init_fn)(HANDLE, PCSTR, BOOL);
    typedef BOOL    (WINAPI *sym_clean_fn)(HANDLE);
    typedef DWORD64 (WINAPI *sym_load64_fn)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD);
    typedef BOOL    (WINAPI *sym_la64_fn)(HANDLE, DWORD64, PDWORD, PIMAGEHLP_LINE64);
    typedef BOOL    (WINAPI *sym_ln64_fn)(HANDLE, PIMAGEHLP_LINE64);
    typedef BOOL    (WINAPI *sym_law64_fn)(HANDLE, DWORD64, PDWORD, PIMAGEHLP_LINEW64);
    typedef BOOL    (WINAPI *sym_lfn64_fn)(HANDLE, PCSTR, PCSTR, DWORD, PLONG, PIMAGEHLP_LINE64);

    sym_init_fn   pInit   = (sym_init_fn)(void *)GetProcAddress(dh, "SymInitialize");
    sym_clean_fn  pClean  = (sym_clean_fn)(void *)GetProcAddress(dh, "SymCleanup");
    sym_load64_fn pLoad64 = (sym_load64_fn)(void *)GetProcAddress(dh, "SymLoadModule64");
    sym_la64_fn   pLA64   = (sym_la64_fn)(void *)GetProcAddress(dh, "SymGetLineFromAddr64");
    sym_ln64_fn   pLN64   = (sym_ln64_fn)(void *)GetProcAddress(dh, "SymGetLineNext64");
    sym_law64_fn  pLAW64  = (sym_law64_fn)(void *)GetProcAddress(dh, "SymGetLineFromAddrW64");
    sym_lfn64_fn  pLFN64  = (sym_lfn64_fn)(void *)GetProcAddress(dh, "SymGetLineFromName64");
    CHECK(pInit && pClean && pLoad64 && pLA64 && pLN64 && pLAW64 && pLFN64, "dbghelp Sym* exports");
    if (!pInit || !pClean || !pLoad64 || !pLA64 || !pLN64 || !pLAW64 || !pLFN64) return;

    char tmpdir[MAX_PATH] = {}, pdb[MAX_PATH] = {};
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(pdb, sizeof(pdb), "%sh49_abi_%lu.pdb", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(write_test_pdb(pdb), "write_test_pdb");

    HANDLE proc = (HANDLE)(uintptr_t)0x491440;
    CHECK(pInit(proc, NULL, FALSE), "SymInitialize");
    DWORD64 base = 0x54000000ULL;
    CHECK(pLoad64(proc, NULL, pdb, "h49_mod", base, 0x10000) == base, "SymLoadModule64");

    IMAGEHLP_LINE64 l64 = { sizeof(l64) };
    DWORD disp = 99;
    CHECK(pLA64(proc, base + 0x1104, &disp, &l64), "SymGetLineFromAddr64");
    check_guest_ptr(l64.FileName, "IMAGEHLP_LINE64::FileName");
    if (l64.FileName) CHECK(strcmp(l64.FileName, "C:\\src\\h49_main.c") == 0, "LINE64 FileName=%s", l64.FileName);

    CHECK(pLN64(proc, &l64), "SymGetLineNext64(1)");
    check_guest_ptr(l64.FileName, "LINE64 Next(1) FileName");
    CHECK(pLN64(proc, &l64), "SymGetLineNext64(2)");
    check_guest_ptr(l64.FileName, "LINE64 Next(2) FileName");
    if (l64.FileName) CHECK(strcmp(l64.FileName, "C:\\src\\h49_util.c") == 0, "LINE64 Next(2) util");

    IMAGEHLP_LINEW64 lw64 = { sizeof(lw64) };
    disp = 99;
    CHECK(pLAW64(proc, base + 0x1110, &disp, &lw64), "SymGetLineFromAddrW64");
    check_guest_ptr(lw64.FileName, "IMAGEHLP_LINEW64::FileName");
    if (lw64.FileName) CHECK(wcscmp(lw64.FileName, L"C:\\src\\h49_main.c") == 0, "LINEW64 FileName");

    LONG ndisp = 0;
    memset(&l64, 0, sizeof(l64)); l64.SizeOfStruct = sizeof(l64);
    CHECK(pLFN64(proc, NULL, "h49_util.c", 40, &ndisp, &l64), "SymGetLineFromName64");
    check_guest_ptr(l64.FileName, "LINE64 FromName FileName");

#ifndef _WIN64
    typedef BOOL (WINAPI *line32_a_fn)(HANDLE, DWORD, DWORD *, PIMAGEHLP_LINE);
    typedef BOOL (WINAPI *line32_w_fn)(HANDLE, DWORD, DWORD *, PIMAGEHLP_LINEW);
    line32_a_fn pL32A = (line32_a_fn)(void *)GetProcAddress(dh, "SymGetLineFromAddr");
    line32_w_fn pL32W = (line32_w_fn)(void *)GetProcAddress(dh, "SymGetLineFromAddrW");
    if (pL32A) {
        IMAGEHLP_LINE l32 = { sizeof(l32) };
        disp = 99;
        CHECK(pL32A(proc, (DWORD)(base + 0x1104), &disp, &l32), "SymGetLineFromAddr(32)");
        check_guest_ptr(l32.FileName, "IMAGEHLP_LINE::FileName");
    }
    if (pL32W) {
        IMAGEHLP_LINEW lw32 = { sizeof(lw32) };
        disp = 99;
        CHECK(pL32W(proc, (DWORD)(base + 0x1110), &disp, &lw32), "SymGetLineFromAddrW(32)");
        check_guest_ptr(lw32.FileName, "IMAGEHLP_LINEW::FileName");
    }
#endif

    pClean(proc);
    DeleteFileA(pdb);
}

/* =========================================================================
 * 2. etw: H48-UNI-09 EnumerateTraceGuidsEx >64 KiB tail probe
 * ========================================================================= */
static void test_etw_probe(void)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!hAdv) return;

    typedef ULONG (WINAPI *etge_fn)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
    etge_fn pEtge = (etge_fn)(void *)GetProcAddress(hAdv, "EnumerateTraceGuidsEx");
    CHECK(pEtge != NULL, "EnumerateTraceGuidsEx export");
    if (!pEtge) return;

    /* Reserve 128 KiB, commit ONLY first 64 KiB -> tail [64 KiB, 128 KiB) is unmapped! */
    BYTE *rgn = (BYTE *)VirtualAlloc(NULL, 128 * 1024, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(rgn != NULL, "VirtualAlloc reserve 128 KiB");
    if (!rgn) return;
    CHECK(VirtualAlloc(rgn, 64 * 1024, MEM_COMMIT, PAGE_READWRITE) == rgn, "commit first 64 KiB");

    ULONG ret = 0xDEADBEEFu;
    ULONG rc = pEtge(0 /* TraceGuidQueryList */, NULL, 0, rgn, 128 * 1024, &ret);
    CHECK(rc == ERROR_INVALID_PARAMETER, "EnumerateTraceGuidsEx >64 KiB unmapped out tail rc=%lu", (unsigned long)rc);

    BYTE ok_out[64] = {};
    ret = 0xDEADBEEFu;
    rc = pEtge(1 /* TraceGuidQueryInfo */, rgn, 128 * 1024, ok_out, sizeof(ok_out), &ret);
    CHECK(rc == ERROR_INVALID_PARAMETER, "EnumerateTraceGuidsEx >64 KiB unmapped in tail rc=%lu", (unsigned long)rc);

    /* Commit tail with PAGE_GUARD -> must also reject tail past 64 KiB */
    CHECK(VirtualAlloc(rgn + 64 * 1024, 64 * 1024, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD) != NULL, "commit guard tail");
    ret = 0xDEADBEEFu;
    rc = pEtge(0, NULL, 0, rgn, 128 * 1024, &ret);
    CHECK(rc == ERROR_INVALID_PARAMETER, "EnumerateTraceGuidsEx >64 KiB guard tail rc=%lu", (unsigned long)rc);

    /* Now make tail RW -> full 128 KiB succeeds */
    DWORD oldp = 0;
    CHECK(VirtualProtect(rgn + 64 * 1024, 64 * 1024, PAGE_READWRITE, &oldp), "VirtualProtect tail RW");
    ret = 0xDEADBEEFu;
    rc = pEtge(0, NULL, 0, rgn, 128 * 1024, &ret);
    CHECK(rc == ERROR_SUCCESS, "EnumerateTraceGuidsEx valid 128 KiB rc=%lu", (unsigned long)rc);

    VirtualFree(rgn, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. imagehlp & kernelbase_p3_ext: H49-AV-06 + H49-UNI-09 (>4 GiB PE overlay)
 * ========================================================================= */
static void test_pe_overlay_and_imagehlp(void)
{
    HMODULE hImg = LoadLibraryA("imagehlp.dll");
    CHECK(hImg != NULL, "LoadLibraryA(imagehlp.dll)");
    if (!hImg) return;

    typedef BOOL (WINAPI *enum_certs_fn)(HANDLE, WORD, DWORD *, DWORD *, DWORD);
    typedef void *(WINAPI *img_load_fn)(const char *, const char *);
    typedef BOOL (WINAPI *img_unload_fn)(void *);
    enum_certs_fn pEnumCerts = (enum_certs_fn)(void *)GetProcAddress(hImg, "ImageEnumerateCertificates");
    img_load_fn pImgLoad = (img_load_fn)(void *)GetProcAddress(hImg, "ImageLoad");
    img_unload_fn pImgUnload = (img_unload_fn)(void *)GetProcAddress(hImg, "ImageUnload");
    CHECK(pEnumCerts && pImgLoad && pImgUnload, "imagehlp exports");

    /* Copy our own executable to a temp file */
    char self_path[MAX_PATH] = {}, tmpdir[MAX_PATH] = {}, big_pe[MAX_PATH] = {};
    DWORD n = GetModuleFileNameA(NULL, self_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA");
    if (!n) return;

    /* Smoke ImageLoad / ImageUnload (H49-AV-06 g_image_cache push_back) */
    if (pImgLoad && pImgUnload) {
        void *li = pImgLoad(self_path, NULL);
        CHECK(li != NULL, "ImageLoad(self) err=%lu", (unsigned long)GetLastError());
        if (li) CHECK(pImgUnload(li), "ImageUnload(self)");
    }

    /* Create sparse >4 GiB PE with trailing overlay */
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(big_pe, sizeof(big_pe), "%sh49_bigpe_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(CopyFileA(self_path, big_pe, FALSE), "CopyFileA to big_pe");

    HANDLE hf = CreateFileA(big_pe, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open big_pe");
    if (hf != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz;
        sz.QuadPart = 0x100001000LL; /* 4 GiB + 4 KiB sparse overlay */
        BOOL grew = SetFilePointerEx(hf, sz, NULL, FILE_BEGIN) && SetEndOfFile(hf);
        CHECK(grew, "extend sparse PE >4 GiB");
        if (grew && pEnumCerts) {
            DWORD cnt = 99;
            BOOL ok = pEnumCerts(hf, 0xFF /* CERT_SECTION_TYPE_ANY */, &cnt, NULL, 0);
            CHECK(ok && cnt == 0, "ImageEnumerateCertificates on >4 GiB PE ok=%d cnt=%lu err=%lu",
                  ok, (unsigned long)cnt, (unsigned long)GetLastError());
        }
        CloseHandle(hf);

        if (grew) {
            WCHAR wbig[MAX_PATH] = {};
            MultiByteToWideChar(CP_ACP, 0, big_pe, -1, wbig, MAX_PATH);
            HANDLE hupd = BeginUpdateResourceW(wbig, FALSE);
            CHECK(hupd != NULL, "BeginUpdateResourceW on >4 GiB PE err=%lu", (unsigned long)GetLastError());
            if (hupd) CHECK(EndUpdateResourceW(hupd, TRUE), "EndUpdateResourceW(discard) >4 GiB PE");
        }
    }
    DeleteFileA(big_pe);
}

/* =========================================================================
 * 4. avifil32: H49-COM-03 chained-SEH BoxVec in AVIMakeFileFromStreams
 * ========================================================================= */
typedef struct FakeAviStream FakeAviStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeAviStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeAviStream *);
    ULONG   (WINAPI *Release)(FakeAviStream *);
    HRESULT (WINAPI *Create)(FakeAviStream *, LPARAM, LPARAM);
    HRESULT (WINAPI *Info)(FakeAviStream *, void *, LONG);
} FakeAviStreamVtbl;

struct FakeAviStream {
    const FakeAviStreamVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD addref_exc;
    DWORD release_exc;
};

static HRESULT WINAPI fas_qi(FakeAviStream *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&s->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI fas_addref(FakeAviStream *s)
{
    if (s->addref_exc) RaiseException(s->addref_exc, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI fas_release(FakeAviStream *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->release_exc) RaiseException(s->release_exc, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI fas_create(FakeAviStream *s, LPARAM a, LPARAM b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI fas_info(FakeAviStream *s, void *p, LONG sz) { (void)s; (void)p; (void)sz; return S_OK; }
static const FakeAviStreamVtbl g_fas_vtbl = { fas_qi, fas_addref, fas_release, fas_create, fas_info };

static void test_avifil32_seh(void)
{
    HMODULE hAvi = LoadLibraryA("avifil32.dll");
    CHECK(hAvi != NULL, "LoadLibraryA(avifil32.dll)");
    if (!hAvi) return;

    typedef void (WINAPI *init_fn)(void);
    typedef HRESULT (WINAPI *mk_fn)(IUnknown **, int, void **);
    init_fn pInit = (init_fn)(void *)GetProcAddress(hAvi, "AVIFileInit");
    init_fn pExit = (init_fn)(void *)GetProcAddress(hAvi, "AVIFileExit");
    mk_fn pMake = (mk_fn)(void *)GetProcAddress(hAvi, "AVIMakeFileFromStreams");
    CHECK(pInit && pExit && pMake, "avifil32 exports");
    if (!pInit || !pExit || !pMake) return;

    pInit();
    /* 0 streams normal smoke */
    IUnknown *f0 = NULL;
    CHECK(pMake(&f0, 0, NULL) == S_OK && f0 != NULL, "AVIMakeFileFromStreams(0)");
    if (f0) IUnknown_Release(f0);

    /* Chained SEH during unwind: s0 & s1 succeed AddRef; s2 throws in AddRef;
     * during BoxVec unwind, s1 throws in Release -> BoxVec MUST re-arm and STILL release s0! */
    FakeAviStream s0 = { &g_fas_vtbl, 1, 0, 0, 0 };
    FakeAviStream s1 = { &g_fas_vtbl, 1, 0, 0, EXC_H49_T2 };
    FakeAviStream s2 = { &g_fas_vtbl, 1, 0, EXC_H49_T1, 0 };
    void *arr[3] = { &s0, &s1, &s2 };
    IUnknown *f1 = NULL;
    int caught = 0;
    RUN_CATCH(caught, { pMake(&f1, 3, arr); });
    CHECK(caught == 1, "AVIMakeFileFromStreams SEH caught");
    CHECK(s1.rel_calls == 1 && s1.refs == 1, "s1 released during unwind (rel=%ld refs=%ld)", s1.rel_calls, s1.refs);
    CHECK(s0.rel_calls == 1 && s0.refs == 1, "s0 released after s1 chained-SEH (rel=%ld refs=%ld)", s0.rel_calls, s0.refs);
    pExit();
}

/* =========================================================================
 * 5. mftransform (H49-DLK-01), ws2_32_ext (H49-AV-05),
 *    uxtheme_ext / oleaut32_var / gdiplus / dwrite_layout / user32 smoke
 * ========================================================================= */
static void test_subsystems_smoke(void *ro_page)
{
    /* mftransform: instantiate ColorConvertDMO & exercise recursive lock */
    HMODULE hMf = LoadLibraryA("mfplat.dll");
    if (hMf) {
        typedef HRESULT (WINAPI *mfs_fn)(ULONG, DWORD);
        typedef HRESULT (WINAPI *mfc_fn)(void);
        mfs_fn pStart = (mfs_fn)(void *)GetProcAddress(hMf, "MFStartup");
        mfc_fn pShut = (mfc_fn)(void *)GetProcAddress(hMf, "MFShutdown");
        if (pStart && SUCCEEDED(pStart(0x00020070u, 0))) {
            static const GUID clsid_cc = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
            static const GUID iid_mft  = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
            static const GUID iid_dmo  = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
            IUnknown *mft = NULL;
            HRESULT hr = CoCreateInstance(&clsid_cc, NULL, CLSCTX_INPROC_SERVER, &iid_mft, (void **)&mft);
            CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance(ColorConvertDMO) hr=0x%08lx", (unsigned long)hr);
            if (mft) {
                IUnknown *dmo = NULL;
                hr = IUnknown_QueryInterface(mft, &iid_dmo, (void **)&dmo);
                CHECK(SUCCEEDED(hr) && dmo != NULL, "ColorConvertDMO QI(IMediaObject) hr=0x%08lx", (unsigned long)hr);
                if (dmo) IUnknown_Release(dmo);
                IUnknown_Release(mft);
            }
            if (pShut) pShut();
        }
    }

    /* ws2_32_ext: ProcessSocketNotifications smoke (psn_ensure_port_locked / psn_insert_queued_locked) */
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        HMODULE hWs = GetModuleHandleA("ws2_32.dll");
        typedef struct {
            UINT_PTR Socket;
            ULONG EventMask;
            void *Context;
            UINT32 RegistrationResult;
        } SOCK_NOTIFY_REG_;
        typedef DWORD (WINAPI *psn_fn)(HANDLE, UINT32, SOCK_NOTIFY_REG_ *, UINT32, UINT32, void *, UINT32 *);
        psn_fn pPsn = hWs ? (psn_fn)(void *)GetProcAddress(hWs, "ProcessSocketNotifications") : NULL;
        if (pPsn) {
            HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            SOCKET sk = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (iocp && sk != INVALID_SOCKET) {
                SOCK_NOTIFY_REG_ reg = { (UINT_PTR)sk, 1u /* SOCK_NOTIFY_EVENT_IN */, (void *)(uintptr_t)0x1234, 0 };
                DWORD rc = pPsn(iocp, 1, &reg, 0, 0, NULL, NULL);
                CHECK(rc == ERROR_SUCCESS, "ProcessSocketNotifications register rc=%lu", (unsigned long)rc);
                reg.EventMask = 0; /* deregister */
                rc = pPsn(iocp, 1, &reg, 0, 0, NULL, NULL);
                CHECK(rc == ERROR_SUCCESS, "ProcessSocketNotifications deregister rc=%lu", (unsigned long)rc);
            }
            if (sk != INVALID_SOCKET) closesocket(sk);
            if (iocp) CloseHandle(iocp);
        }
        WSACleanup();
    }

    /* uxtheme_ext: tt_mem_writable probe on RO pointer with valid theme handle */
    HMODULE hUx = LoadLibraryA("uxtheme.dll");
    if (hUx) {
        typedef HANDLE  (WINAPI *otd_fn)(HWND, const WCHAR *);
        typedef HRESULT (WINAPI *ctd_fn)(HANDLE);
        typedef HRESULT (WINAPI *gtsi_fn)(HANDLE, int, int *);
        otd_fn pOpen = (otd_fn)(void *)GetProcAddress(hUx, "OpenThemeData");
        ctd_fn pClose = (ctd_fn)(void *)GetProcAddress(hUx, "CloseThemeData");
        gtsi_fn pGtsi = (gtsi_fn)(void *)GetProcAddress(hUx, "GetThemeSysInt");
        HWND htw = CreateWindowExW(0, L"BUTTON", L"btn", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (pOpen && pClose && pGtsi && htw) {
            HANDLE ht = pOpen(htw, L"BUTTON");
            CHECK(ht != NULL, "OpenThemeData(BUTTON)");
            if (ht) {
                int val = 0;
                CHECK(pGtsi(ht, 1301, &val) == S_OK && val == 16, "GetThemeSysInt valid val=%d", val);
                HRESULT hr = pGtsi(ht, 1301, (int *)ro_page);
                CHECK(hr == E_POINTER, "GetThemeSysInt(ro_page) hr=0x%08lx", (unsigned long)hr);
                pClose(ht);
            }
        }
        if (htw) DestroyWindow(htw);
    }

    /* oleaut32_var: tt_mem_readable / tt_mem_writable probes (VarNumFromParseNum & BstrFromVector) */
    {
        LONG out_i4 = 0;
        CHECK(VarI4FromStr(L"42", 0, 0, &out_i4) == S_OK && out_i4 == 42, "VarI4FromStr(42)");
        NUMPARSE np = {};
        np.cDig = 2;
        BYTE digs[2] = { 4, 2 };
        VARIANT vres; VariantInit(&vres);
        CHECK(VarNumFromParseNum(&np, digs, VTBIT_I4, &vres) == S_OK && V_I4(&vres) == 42, "VarNumFromParseNum(42)");
        CHECK(VarNumFromParseNum(&np, digs, VTBIT_I4, (VARIANT *)ro_page) == E_INVALIDARG, "VarNumFromParseNum(ro_page)");
        CHECK(BstrFromVector(NULL, (BSTR *)ro_page) == E_INVALIDARG, "BstrFromVector(ro_page)");
        VARIANT a, b, res;
        VariantInit(&a); VariantInit(&b); VariantInit(&res);
        V_VT(&a) = VT_I4; V_I4(&a) = 19;
        V_VT(&b) = VT_I4; V_I4(&b) = 23;
        CHECK(VarAdd(&a, &b, &res) == S_OK && V_I4(&res) == 42, "VarAdd(19, 23) == 42");
    }

    /* gdiplus_brush & gdiplus_path: tt_mem_readable / tt_mem_writable probes */
    HMODULE hGp = LoadLibraryA("gdiplus.dll");
    if (hGp) {
        typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } gp_in_t;
        typedef int (WINAPI *gp_start_fn)(ULONG_PTR *, const gp_in_t *, void *);
        typedef void (WINAPI *gp_shut_fn)(ULONG_PTR);
        typedef int (WINAPI *gp_mk_path_fn)(int, void **);
        typedef int (WINAPI *gp_add_line_fn)(void *, float, float, float, float);
        typedef int (WINAPI *gp_del_path_fn)(void *);
        typedef int (WINAPI *gp_pt_cnt_fn)(void *, int *);
        typedef int (WINAPI *gp_get_pts_fn)(void *, void *, int);
        gp_start_fn pSt = (gp_start_fn)(void *)GetProcAddress(hGp, "GdiplusStartup");
        gp_shut_fn pSh = (gp_shut_fn)(void *)GetProcAddress(hGp, "GdiplusShutdown");
        gp_mk_path_fn pMk = (gp_mk_path_fn)(void *)GetProcAddress(hGp, "GdipCreatePath");
        gp_add_line_fn pLn = (gp_add_line_fn)(void *)GetProcAddress(hGp, "GdipAddPathLine");
        gp_del_path_fn pDl = (gp_del_path_fn)(void *)GetProcAddress(hGp, "GdipDeletePath");
        gp_pt_cnt_fn pCnt = (gp_pt_cnt_fn)(void *)GetProcAddress(hGp, "GdipGetPointCount");
        gp_get_pts_fn pPts = (gp_get_pts_fn)(void *)GetProcAddress(hGp, "GdipGetPathPoints");
        ULONG_PTR tok = 0;
        gp_in_t in = { 1, NULL, FALSE, FALSE };
        if (pSt && pSh && pMk && pLn && pDl && pCnt && pPts && pSt(&tok, &in, NULL) == 0) {
            void *path = NULL;
            CHECK(pMk(0, &path) == 0 && path != NULL, "GdipCreatePath");
            if (path) {
                CHECK(pLn(path, 0.f, 0.f, 10.f, 10.f) == 0, "GdipAddPathLine");
                int cnt = 0;
                CHECK(pCnt(path, &cnt) == 0 && cnt == 2, "GdipGetPointCount=%d", cnt);
                float pts[4] = {};
                CHECK(pPts(path, pts, 2) == 0, "GdipGetPathPoints valid");
                CHECK(pPts(path, ro_page, 2) == 2 /* InvalidParameter */, "GdipGetPathPoints(ro_page)");
                pDl(path);
            }
            pSh(tok);
        }
    }

    /* p3_zero_empty.cpp & p3_nobuiltin_a.cpp: >4096-byte NUL-terminated strings (H49-UNI-09) */
    {
        char *long_a = (char *)malloc(8193);
        WCHAR *long_w = (WCHAR *)malloc(8193 * sizeof(WCHAR));
        CHECK(long_a && long_w, "alloc 8192-char test strings");
        if (long_a && long_w) {
            memset(long_a, 'x', 8192);
            long_a[8192] = '\0';
            for (int i = 0; i < 8192; i++) long_w[i] = L'x';
            long_w[8192] = 0;

            HMODULE hIns = LoadLibraryA("inseng.dll");
            CHECK(hIns != NULL, "LoadLibraryA(inseng.dll)");
            if (hIns) {
                typedef HRESULT (WINAPI *cvc_fn)(const char *, DWORD, DWORD);
                cvc_fn pCvc = (cvc_fn)(void *)GetProcAddress(hIns, "CheckForVersionConflict");
                CHECK(pCvc != NULL, "inseng!CheckForVersionConflict export");
                if (pCvc) {
                    HRESULT hr = pCvc(long_a, 1, 0);
                    CHECK(hr == S_OK, "inseng!CheckForVersionConflict(8192B) hr=0x%08lx", (unsigned long)hr);
                }
            }

            HMODULE hBcp = LoadLibraryA("odbcbcp.dll");
            CHECK(hBcp != NULL, "LoadLibraryA(odbcbcp.dll)");
            if (hBcp) {
                typedef SHORT (WINAPI *sqlca_fn)(HANDLE, const char *, SHORT);
                typedef SHORT (WINAPI *sqlcw_fn)(HANDLE, const WCHAR *, SHORT);
                sqlca_fn pA = (sqlca_fn)(void *)GetProcAddress(hBcp, "SQLLinkedCatalogsA");
                sqlcw_fn pW = (sqlcw_fn)(void *)GetProcAddress(hBcp, "SQLLinkedCatalogsW");
                CHECK(pA && pW, "odbcbcp!SQLLinkedCatalogs{A,W} exports");
                if (pA) CHECK(pA((HANDLE)(uintptr_t)1, long_a, -3 /* SQL_NTS */) == 100, "SQLLinkedCatalogsA(8192B)");
                if (pW) CHECK(pW((HANDLE)(uintptr_t)1, long_w, -3 /* SQL_NTS */) == 100, "SQLLinkedCatalogsW(8192W)");
            }
        }
        free(long_a);
        free(long_w);
    }

    /* user32_internal.h: cross-A/W WM_GETTEXT smoke */
    {
        HWND hw = CreateWindowExW(0, L"STATIC", L"H49_Unicode_Title", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowExW(STATIC)");
        if (hw) {
            char buf[64] = {};
            int len = GetWindowTextA(hw, buf, sizeof(buf));
            CHECK(len == 17 && strcmp(buf, "H49_Unicode_Title") == 0, "cross-A/W GetWindowTextA len=%d '%s'", len, buf);
            DestroyWindow(hw);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, h49_veh);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");

    test_dbghelp_abi();
    test_etw_probe();
    test_pe_overlay_and_imagehlp();
    test_avifil32_seh();
    if (ro_page) test_subsystems_smoke(ro_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_TAIL_ABI_UNI9_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H49_P1_TAIL_ABI_UNI9_1440 OK (%d checks)\n", g_pass);
    return 0;
}
