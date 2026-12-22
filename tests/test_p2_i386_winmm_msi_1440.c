/*
 * Phase 2 Wave 2G (1440): i386 conformance burn-down regression test:
 *  1. msacm32: i386 Lost Horizon cbDstLength=(DWORD)-4 prepare+convert+unprepare,
 *     plus RO/NOACCESS fault safety and x64 PrepareHeader rejection.
 *  2. builtin_programs: i386-only prefix populates authentic PE32+ (0x8664) stubs
 *     in C:\windows\system32 (psapi.dll, iphlpapi.dll, qmgr.dll) while keeping
 *     PE32 (0x14C) in SysWOW64 and excluding x86-only DLLs (olepro32.dll, dmime.dll)
 *     from system32.
 *  3. version: WoW64 GetFileVersionInfoW prefers an already-loaded 32-bit module
 *     over an unredirected system32 file of the same name, then reads the system32
 *     file once FreeLibrary unloads the 32-bit module.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef MMRESULT (WINAPI *pAcmOpen_t)(LPHACMSTREAM, HACMDRIVER, LPWAVEFORMATEX, LPWAVEFORMATEX, LPWAVEFILTER, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *pAcmClose_t)(HACMSTREAM, DWORD);
typedef MMRESULT (WINAPI *pAcmPrep_t)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);
typedef MMRESULT (WINAPI *pAcmUnprep_t)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);
typedef MMRESULT (WINAPI *pAcmConv_t)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);

typedef BOOL (WINAPI *pIsWow64_t)(HANDLE, BOOL *);
typedef BOOL (WINAPI *pWow64Disable_t)(PVOID *);
typedef BOOL (WINAPI *pWow64Revert_t)(PVOID);

typedef DWORD (WINAPI *pGetVerSizeW_t)(LPCWSTR, LPDWORD);
typedef BOOL (WINAPI *pGetVerW_t)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef BOOL (WINAPI *pVerQueryA_t)(LPCVOID, LPCSTR, LPVOID *, PUINT);

static int read_pe_arch(const char *path, WORD *machine_out, WORD *magic_out)
{
    *machine_out = 0;
    *magic_out = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BYTE buf[0x400];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &got, NULL);
    CloseHandle(h);
    if (!ok || got < 0x40 || buf[0] != 'M' || buf[1] != 'Z') return 0;
    DWORD pe = 0;
    memcpy(&pe, buf + 0x3C, 4);
    if (pe + 26 > got || memcmp(buf + pe, "PE\0\0", 4) != 0) return 0;
    memcpy(machine_out, buf + pe + 4, 2);
    memcpy(magic_out, buf + pe + 24, 2);
    return 1;
}

static void test_msacm_huge_dst(void)
{
    HMODULE acm = LoadLibraryA("msacm32.dll");
    CHECK(acm != NULL, "LoadLibraryA(msacm32.dll) failed gle=%lu", (unsigned long)GetLastError());
    if (!acm) return;

    pAcmOpen_t pOpen = (pAcmOpen_t)GetProcAddress(acm, "acmStreamOpen");
    pAcmClose_t pClose = (pAcmClose_t)GetProcAddress(acm, "acmStreamClose");
    pAcmPrep_t pPrep = (pAcmPrep_t)GetProcAddress(acm, "acmStreamPrepareHeader");
    pAcmUnprep_t pUnprep = (pAcmUnprep_t)GetProcAddress(acm, "acmStreamUnprepareHeader");
    pAcmConv_t pConv = (pAcmConv_t)GetProcAddress(acm, "acmStreamConvert");
    CHECK(pOpen && pClose && pPrep && pUnprep && pConv, "msacm exports missing");
    if (!pOpen || !pClose || !pPrep || !pUnprep || !pConv) { FreeLibrary(acm); return; }

    BYTE fmt_buf[sizeof(WAVEFORMATEX) + 32];
    memset(fmt_buf, 0, sizeof(fmt_buf));
    ADPCMWAVEFORMAT *src = (ADPCMWAVEFORMAT *)fmt_buf;
    src->wfx.wFormatTag = WAVE_FORMAT_ADPCM;
    src->wfx.nChannels = 1;
    src->wfx.nSamplesPerSec = 22050;
    src->wfx.nAvgBytesPerSec = 11025;
    src->wfx.nBlockAlign = 512;
    src->wfx.wBitsPerSample = 4;
    src->wfx.cbSize = 32;
    src->wSamplesPerBlock = 0x3f4;
    src->wNumCoef = 7;
    static const ADPCMCOEFSET coefs[7] = {
        { 256, 0 }, { 512, -256 }, { 0, 0 }, { 192, 64 }, { 240, 0 }, { 460, -208 }, { 392, -232 }
    };
    memcpy(src->aCoef, coefs, sizeof(coefs));

    WAVEFORMATEX dst;
    memset(&dst, 0, sizeof(dst));
    dst.wFormatTag = WAVE_FORMAT_PCM;
    dst.nChannels = 1;
    dst.nSamplesPerSec = 22050;
    dst.wBitsPerSample = 8;
    dst.nBlockAlign = 1;
    dst.nAvgBytesPerSec = 22050;

    HACMSTREAM has = NULL;
    MMRESULT mr = pOpen(&has, NULL, &src->wfx, &dst, NULL, 0, 0, 0);
    CHECK(mr == MMSYSERR_NOERROR && has != NULL, "acmStreamOpen ADPCM->PCM8 mr=0x%x", (unsigned)mr);
    if (mr != MMSYSERR_NOERROR || !has) { FreeLibrary(acm); return; }

    BYTE input[512], pcm[2048];
    memset(input, 0, sizeof(input));
    memset(pcm, 0xAA, sizeof(pcm));

    ACMSTREAMHEADER hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.cbStruct = sizeof(hdr);
    hdr.pbSrc = input;
    hdr.cbSrcLength = sizeof(input);
    hdr.pbDst = pcm;
    hdr.cbDstLength = (DWORD)-4;

    mr = pPrep(has, &hdr, 0);
    if (sizeof(void *) == 4) {
        CHECK(mr == MMSYSERR_NOERROR, "i386 PrepareHeader(cbDstLength=-4) mr=0x%x", (unsigned)mr);
        CHECK(hdr.fdwStatus == ACMSTREAMHEADER_STATUSF_PREPARED, "i386 prepared status=0x%lx", (unsigned long)hdr.fdwStatus);

        hdr.cbSrcLengthUsed = 12345;
        hdr.cbDstLengthUsed = 12345;
        hdr.fdwStatus &= ~ACMSTREAMHEADER_STATUSF_DONE;
        mr = pConv(has, &hdr, ACM_STREAMCONVERTF_BLOCKALIGN);
        CHECK(mr == MMSYSERR_NOERROR, "i386 Convert(cbDstLength=-4) mr=0x%x", (unsigned)mr);
        CHECK((hdr.fdwStatus & ACMSTREAMHEADER_STATUSF_DONE) != 0, "i386 DONE not set: 0x%lx", (unsigned long)hdr.fdwStatus);
        CHECK(hdr.cbSrcLengthUsed == sizeof(input), "i386 cbSrcLengthUsed=%lu expected %u", (unsigned long)hdr.cbSrcLengthUsed, (unsigned)sizeof(input));
        CHECK(hdr.cbDstLengthUsed == 1010 || hdr.cbDstLengthUsed == 1012, "i386 cbDstLengthUsed=%lu", (unsigned long)hdr.cbDstLengthUsed);
        /* Verify convert did not corrupt guard bytes beyond the decoded block */
        CHECK(pcm[1500] == 0xAA, "i386 guard byte overwritten: 0x%02x", pcm[1500]);

        mr = pUnprep(has, &hdr, 0);
        CHECK(mr == MMSYSERR_NOERROR, "i386 UnprepareHeader mr=0x%x", (unsigned)mr);
        CHECK(hdr.fdwStatus == ACMSTREAMHEADER_STATUSF_DONE, "i386 unprepared status=0x%lx", (unsigned long)hdr.fdwStatus);

        /* Fault safety: RO pbDst with huge cbDstLength (and with cbSrcLength < nBlockAlign) must still fail cleanly */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO failed");
        if (ro) {
            memset(&hdr, 0, sizeof(hdr));
            hdr.cbStruct = sizeof(hdr);
            hdr.pbSrc = input;
            hdr.cbSrcLength = sizeof(input);
            hdr.pbDst = (LPBYTE)ro;
            hdr.cbDstLength = (DWORD)-4;
            CHECK(pPrep(has, &hdr, 0) == MMSYSERR_NOERROR, "i386 Prepare RO failed");
            CHECK(pConv(has, &hdr, ACM_STREAMCONVERTF_BLOCKALIGN) == MMSYSERR_INVALPARAM,
                  "i386 Convert RO pbDst must fail with INVALPARAM");
            hdr.cbSrcLength = 16; /* < nBlockAlign */
            CHECK(pConv(has, &hdr, ACM_STREAMCONVERTF_BLOCKALIGN) == MMSYSERR_INVALPARAM,
                  "i386 Convert RO pbDst (short src) must fail with INVALPARAM");
            pUnprep(has, &hdr, 0);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    } else {
        CHECK(mr == MMSYSERR_INVALPARAM, "x64 PrepareHeader(cbDstLength=-4) expected INVALPARAM got 0x%x", (unsigned)mr);
    }

    pClose(has, 0);
    FreeLibrary(acm);
}

static int query_orig_filename(pGetVerSizeW_t pSize, pGetVerW_t pInfo, pVerQueryA_t pQuery,
                               LPCWSTR path, char *out, size_t out_sz)
{
    out[0] = 0;
    DWORD dummy = 0;
    DWORD sz = pSize(path, &dummy);
    if (!sz) return 0;
    void *buf = malloc(sz);
    if (!buf) return 0;
    int ok = 0;
    if (pInfo(path, 0, sz, buf)) {
        void *p = NULL;
        UINT len = 0;
        if (pQuery(buf, "\\VarFileInfo\\Translation", &p, &len) && p && len >= 4) {
            DWORD tr = 0;
            memcpy(&tr, p, 4);
            char q[128];
            snprintf(q, sizeof(q), "\\StringFileInfo\\%04x%04x\\OriginalFileName",
                     (unsigned)(tr & 0xFFFF), (unsigned)((tr >> 16) & 0xFFFF));
            if (pQuery(buf, q, &p, &len) && p && len > 0) {
                snprintf(out, out_sz, "%s", (const char *)p);
                ok = 1;
            }
        }
    }
    free(buf);
    return ok;
}

static void test_wow64_system32_and_version(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pIsWow64_t pIsWow64 = (pIsWow64_t)GetProcAddress(k32, "IsWow64Process");
    pWow64Disable_t pDis = (pWow64Disable_t)GetProcAddress(k32, "Wow64DisableWow64FsRedirection");
    pWow64Revert_t pRev = (pWow64Revert_t)GetProcAddress(k32, "Wow64RevertWow64FsRedirection");

    BOOL is_wow64 = FALSE;
    if (pIsWow64) pIsWow64(GetCurrentProcess(), &is_wow64);

    if (!is_wow64) {
        /* x64 native sanity check: system32 psapi.dll & iphlpapi.dll are PE32+ */
        WORD mach = 0, magic = 0;
        CHECK(read_pe_arch("C:\\windows\\system32\\psapi.dll", &mach, &magic) && mach == 0x8664 && magic == 0x20B,
              "x64 system32\\psapi.dll arch=0x%x magic=0x%x", mach, magic);
        CHECK(read_pe_arch("C:\\windows\\system32\\iphlpapi.dll", &mach, &magic) && mach == 0x8664 && magic == 0x20B,
              "x64 system32\\iphlpapi.dll arch=0x%x magic=0x%x", mach, magic);
        return;
    }

    CHECK(pDis && pRev, "WoW64 redirection exports missing");
    if (!pDis || !pRev) return;

    PVOID cookie = NULL;
    CHECK(pDis(&cookie), "Wow64DisableWow64FsRedirection failed gle=%lu", (unsigned long)GetLastError());

    /* 1. system32 must have authentic PE32+ DLLs even on an i386-only prefix */
    WORD mach = 0, magic = 0;
    CHECK(read_pe_arch("C:\\windows\\system32\\psapi.dll", &mach, &magic) && mach == 0x8664 && magic == 0x20B,
          "i386 system32\\psapi.dll arch=0x%x magic=0x%x", mach, magic);
    CHECK(read_pe_arch("C:\\windows\\system32\\iphlpapi.dll", &mach, &magic) && mach == 0x8664 && magic == 0x20B,
          "i386 system32\\iphlpapi.dll arch=0x%x magic=0x%x", mach, magic);
    CHECK(read_pe_arch("C:\\windows\\system32\\qmgr.dll", &mach, &magic) && mach == 0x8664 && magic == 0x20B,
          "i386 system32\\qmgr.dll arch=0x%x magic=0x%x", mach, magic);
    CHECK(read_pe_arch("C:\\windows\\SysWOW64\\psapi.dll", &mach, &magic) && mach == 0x14C && magic == 0x10B,
          "i386 SysWOW64\\psapi.dll arch=0x%x magic=0x%x", mach, magic);
    /* x86-only DLLs must not be written into 64-bit system32 */
    CHECK(GetFileAttributesA("C:\\windows\\system32\\olepro32.dll") == INVALID_FILE_ATTRIBUTES,
          "x86-only olepro32.dll leaked into system32");
    CHECK(GetFileAttributesA("C:\\windows\\system32\\dmime.dll") == INVALID_FILE_ATTRIBUTES,
          "x86-only dmime.dll leaked into system32");

    /* 2. version.dll WoW64 loaded-module precedence vs unredirected disk file */
    HMODULE ver = LoadLibraryA("version.dll");
    CHECK(ver != NULL, "LoadLibraryA(version.dll) failed");
    if (ver) {
        pGetVerSizeW_t pSize = (pGetVerSizeW_t)GetProcAddress(ver, "GetFileVersionInfoSizeW");
        pGetVerW_t pInfo = (pGetVerW_t)GetProcAddress(ver, "GetFileVersionInfoW");
        pVerQueryA_t pQuery = (pVerQueryA_t)GetProcAddress(ver, "VerQueryValueA");
        CHECK(pSize && pInfo && pQuery, "version.dll exports missing");
        if (pSize && pInfo && pQuery) {
            const char *wow_dst = "C:\\windows\\SysWOW64\\tt1440_ver.dll";
            const char *sys_dst = "C:\\windows\\system32\\tt1440_ver.dll";
            CHECK(CopyFileA("C:\\windows\\SysWOW64\\psapi.dll", wow_dst, FALSE),
                  "CopyFile SysWOW64 psapi -> tt1440_ver gle=%lu", (unsigned long)GetLastError());
            CHECK(CopyFileA("C:\\windows\\system32\\iphlpapi.dll", sys_dst, FALSE),
                  "CopyFile system32 iphlpapi -> tt1440_ver gle=%lu", (unsigned long)GetLastError());

            HMODULE mod = LoadLibraryA("tt1440_ver.dll");
            CHECK(mod != NULL, "LoadLibraryA(tt1440_ver.dll) failed gle=%lu", (unsigned long)GetLastError());

            char orig[128];
            CHECK(query_orig_filename(pSize, pInfo, pQuery, L"C:\\windows\\system32\\tt1440_ver.dll", orig, sizeof(orig)),
                  "GetFileVersionInfoW(loaded) failed gle=%lu", (unsigned long)GetLastError());
            CHECK(_strnicmp(orig, "psapi", 5) == 0, "loaded version expected psapi*, got '%s'", orig);

            if (mod) FreeLibrary(mod);

            CHECK(query_orig_filename(pSize, pInfo, pQuery, L"C:\\windows\\system32\\tt1440_ver.dll", orig, sizeof(orig)),
                  "GetFileVersionInfoW(unloaded) failed gle=%lu", (unsigned long)GetLastError());
            CHECK(_strnicmp(orig, "iphlpapi", 8) == 0, "unloaded version expected iphlpapi*, got '%s'", orig);

            CHECK(DeleteFileA(wow_dst), "DeleteFile SysWOW64 tt1440_ver failed");
            CHECK(DeleteFileA(sys_dst), "DeleteFile system32 tt1440_ver failed");
        }
        FreeLibrary(ver);
    }

    CHECK(pRev(cookie), "Wow64RevertWow64FsRedirection failed gle=%lu", (unsigned long)GetLastError());
}

int main(void)
{
    test_msacm_huge_dst();
    test_wow64_system32_and_version();
    if (g_fails == 0) {
        printf("TEST_P2_I386_WINMM_MSI_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_P2_I386_WINMM_MSI_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
