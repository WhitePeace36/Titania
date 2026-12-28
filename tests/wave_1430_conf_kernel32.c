/*
 * Wave 1430: Win11 10.0.26100 Wine conformance burn-down for kernel32.
 * Pins all verified fixes across actctx, time, locale/NLS, process attribute list, and i386 thread context/stack:
 *   1. actctx: manifest schema validation (xmlns, manifestVersion, unknown attr/elem, file name/SHA1 hash,
 *      requestedExecutionLevel, winrt.v1 activatableClass), asm.v3 + undeclared prefix, section 12
 *      (ACTIVATION_CONTEXT_SECTION_WINRT_ACTIVATABLE_CLASSES), cbSize=35 rejection, non-optional dep failure
 *      (missing, wrong version, wrong lpAssemblyDirectory, missing language subdir), and private DLL RT_MANIFEST
 *      smallest numeric ID selection.
 *   2. time: SystemTimeToTzSpecificLocalTimeEx year-boundary local year resolution (Jan 1 -> Dec 31 prev year)
 *      and special Jan-1 00:00 DST date handling in SystemTimeToTzSpecificLocalTimeEx & TzSpecificLocalTimeToSystemTimeEx.
 *   3. locale/NLS: CompareStringA rejecting SORT_DIGITSASNUMBERS, CompareStringEx tr-TR U+0130 vs U+0131 order
 *      with/without NORM_LINGUISTIC_CASING, LCMapStringA/W LCMAP_SORTKEY|NORM_IGNORECASE == lowercase sortkey,
 *      LCMAP_SORTKEY short-buffer prefix + 0x01 fill, LCMAP_FULLWIDTH on U+1D400/U+1EE00 math surrogates,
 *      IsValidLocale(0/0x400/0x800)==FALSE, LCIDToLocaleName(LOCALE_CUSTOM_UNSPECIFIED),
 *      ConvertDefaultLocale(0x005d)==0x085d, ResolveLocaleName(fr-029/fr-CHXX/ia), GetNLSVersionEx("fr")->0x040c,
 *      NlsValidateLocale neutral pointer parity.
 *   4. process: InitializeProcThreadAttributeList preserves caller pad field.
 *   5. thread (i386): SetThreadContext on thread suspended inside .cold Sleep(1000) pops stdcall arg cleanly,
 *      and CreateThread stack starts in the top 4 KiB page of TEB->Tib.StackBase with StackBase[-1]==0.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

static BOOL write_text_file(const char *path, const char *text)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(text);
    BOOL ok = WriteFile(h, text, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static void put16(BYTE *p, WORD v) { memcpy(p, &v, 2); }
static void put32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }
static void put64(BYTE *p, ULONGLONG v) { memcpy(p, &v, 8); }

/* Write a minimal valid PE32/PE32+ DLL with a runnable DllMain (.text) and two RT_MANIFEST
 * resources (ID 2 = manifest_lo, ID 10 = manifest_hi) to test lock-free PE .rsrc parsing,
 * smallest numeric ID selection, NUL-padded RT_MANIFEST trimming, and LoadLibrary concurrency. */
static BOOL write_manifest_pe_dll(const char *path, const void *m_lo, DWORD len_lo,
                                  const void *m_hi, DWORD len_hi)
{
    const DWORD file_align = 0x200, sect_align = 0x1000;
    const DWORD text_rva = 0x1000, text_raw = 0x200;
    const DWORD rsrc_rva = 0x2000, rsrc_raw = 0x400;
    /* .rsrc layout:
     *   0x00: L1 dir (16B) + 1 entry (8B) -> L2 at 0x18
     *   0x18: L2 dir (16B) + 2 entries (16B) -> L3_lo at 0x38, L3_hi at 0x50
     *   0x38: L3_lo dir (16B) + 1 entry (8B) -> data_lo at 0x68
     *   0x50: L3_hi dir (16B) + 1 entry (8B) -> data_hi at 0x78
     *   0x68: data_lo entry (16B) -> payload at 0x88
     *   0x78: data_hi entry (16B) -> payload at 0x88 + align4(len_lo)
     */
    DWORD lo_off = 0x88;
    DWORD hi_off = lo_off + ((len_lo + 3u) & ~3u);
    DWORD rsrc_vsz = hi_off + len_hi;
    DWORD rsrc_rsz = (rsrc_vsz + file_align - 1u) & ~(file_align - 1u);
    DWORD total_sz = rsrc_raw + rsrc_rsz;
    BYTE *img = (BYTE *)calloc(1, total_sz);
    if (!img) return FALSE;

    /* DOS header */
    put16(img + 0, 0x5A4D);
    put32(img + 0x3C, 0x80);
    /* PE signature + COFF header */
    BYTE *nt = img + 0x80;
    put32(nt + 0, 0x00004550);
#ifdef _WIN64
    put16(nt + 4, 0x8664); /* IMAGE_FILE_MACHINE_AMD64 */
    WORD opt_sz = 0xF0;
    WORD chars = 0x2022;   /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
#else
    put16(nt + 4, 0x014C); /* IMAGE_FILE_MACHINE_I386 */
    WORD opt_sz = 0xE0;
    WORD chars = 0x2102;   /* EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL */
#endif
    put16(nt + 6, 2);      /* NumberOfSections */
    put16(nt + 20, opt_sz);
    put16(nt + 22, chars);

    BYTE *opt = nt + 24;
    DWORD img_sz = rsrc_rva + ((rsrc_vsz + sect_align - 1u) & ~(sect_align - 1u));
#ifdef _WIN64
    put16(opt + 0, 0x020B);
    put32(opt + 16, text_rva); /* AddressOfEntryPoint */
    put64(opt + 24, 0x180000000ULL);
    put32(opt + 32, sect_align);
    put32(opt + 36, file_align);
    put16(opt + 40, 6); put16(opt + 48, 6);
    put32(opt + 56, img_sz);
    put32(opt + 60, 0x200);
    put16(opt + 68, 3); /* CUI */
    put16(opt + 70, 0x0160); /* HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT */
    put32(opt + 108, 16);
    put32(opt + 112 + 2 * 8, rsrc_rva);
    put32(opt + 112 + 2 * 8 + 4, rsrc_vsz);
#else
    put16(opt + 0, 0x010B);
    put32(opt + 16, text_rva); /* AddressOfEntryPoint */
    put32(opt + 28, 0x10000000U);
    put32(opt + 32, sect_align);
    put32(opt + 36, file_align);
    put16(opt + 40, 6); put16(opt + 48, 6);
    put32(opt + 56, img_sz);
    put32(opt + 60, 0x200);
    put16(opt + 68, 3); /* CUI */
    put16(opt + 70, 0x0140); /* DYNAMIC_BASE | NX_COMPAT */
    put32(opt + 92, 16);
    put32(opt + 96 + 2 * 8, rsrc_rva);
    put32(opt + 96 + 2 * 8 + 4, rsrc_vsz);
#endif
    /* Section 0: .text */
    BYTE *s0 = opt + opt_sz;
    memcpy(s0, ".text", 5);
    put32(s0 + 8, 16); put32(s0 + 12, text_rva); put32(s0 + 16, file_align); put32(s0 + 20, text_raw);
    put32(s0 + 36, 0x60000020);
    /* Section 1: .rsrc */
    BYTE *s1 = s0 + 40;
    memcpy(s1, ".rsrc", 5);
    put32(s1 + 8, rsrc_vsz); put32(s1 + 12, rsrc_rva); put32(s1 + 16, rsrc_rsz); put32(s1 + 20, rsrc_raw);
    put32(s1 + 36, 0x40000040);

    /* .text: BOOL WINAPI DllMain(...) { return TRUE; } */
    BYTE *code = img + text_raw;
#ifdef _WIN64
    /* mov eax, 1; ret */
    code[0] = 0xB8; code[1] = 0x01; code[2] = 0x00; code[3] = 0x00; code[4] = 0x00; code[5] = 0xC3;
#else
    /* mov eax, 1; ret 12 */
    code[0] = 0xB8; code[1] = 0x01; code[2] = 0x00; code[3] = 0x00; code[4] = 0x00; code[5] = 0xC2; code[6] = 0x0C; code[7] = 0x00;
#endif

    /* .rsrc directory */
    BYTE *r = img + rsrc_raw;
    put16(r + 0x00 + 14, 1); put32(r + 0x10, 24); put32(r + 0x14, 0x80000000u | 0x18u);
    put16(r + 0x18 + 14, 2);
    put32(r + 0x28, 2);  put32(r + 0x2C, 0x80000000u | 0x38u);
    put32(r + 0x30, 10); put32(r + 0x34, 0x80000000u | 0x50u);
    put16(r + 0x38 + 14, 1); put32(r + 0x48, 0x0409); put32(r + 0x4C, 0x68u);
    put16(r + 0x50 + 14, 1); put32(r + 0x60, 0x0409); put32(r + 0x64, 0x78u);
    put32(r + 0x68, rsrc_rva + lo_off); put32(r + 0x6C, len_lo);
    put32(r + 0x78, rsrc_rva + hi_off); put32(r + 0x7C, len_hi);
    memcpy(r + lo_off, m_lo, len_lo);
    memcpy(r + hi_off, m_hi, len_hi);

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(h, img, total_sz, &wr, NULL) && wr == total_sz;
    CloseHandle(h);
    free(img);
    return ok;
}

static volatile LONG g_race_stop = 0;
static char g_race_dll_path[MAX_PATH];

static DWORD WINAPI loader_race_thread(void *p)
{
    (void)p;
    for (int i = 0; i < 60 && !InterlockedCompareExchange(&g_race_stop, 0, 0); i++) {
        HMODULE m = LoadLibraryA(g_race_dll_path);
        if (m) FreeLibrary(m);
    }
    return 0;
}

typedef struct {
    ULONG size;
    DWORD unk;
    DWORD module_len;
    DWORD module_offset;
    DWORD threading_model;
} ACTIVATABLE_CLASS_DATA_;

typedef struct {
    DWORD magic;
    ULONG size;
    DWORD unk1[3];
    ULONG count;
    ULONG index_offset;
    DWORD unk2[2];
    ULONG global_offset;
    ULONG global_len;
} STRSECTION_HDR_;

static void test_actctx(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], depdir[MAX_PATH], depfile[MAX_PATH];
    CHECK(GetTempPathA(sizeof(tmp), tmp) > 0, "GetTempPathA");
    snprintf(dir, sizeof(dir), "%swave1430_actctx_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    /* 1a. Schema-invalid manifests must fail with ERROR_SXS_CANT_GEN_ACTCTX (14001) */
    static const char *const bad_manifests[] = {
        "<assembly manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly bad=\"1\" xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><unknown/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v5\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><file name=\"a.dll\" hash=\"63c978c2b53d6cf72b42fb7308f9af12ab19ec5\" hashalg=\"SHA1\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><file/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\"><security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\"/><requestedExecutionLevel uiAccess=\"true\"/></requestedPrivileges></security></trustInfo></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><file name=\"t.dll\"><activatableClass name=\"T.C\" threadingModel=\"both\"/></file></assembly>",
    };
    snprintf(fpath, sizeof(fpath), "%s\\bad.manifest", dir);
    for (size_t i = 0; i < sizeof(bad_manifests) / sizeof(bad_manifests[0]); i++) {
        CHECK(write_text_file(fpath, bad_manifests[i]), "write bad[%u]", (unsigned)i);
        ACTCTXA ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "bad[%u] h=%p err=%lu", (unsigned)i, h, GetLastError());
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(fpath);

    /* 1b. Valid asm.v3 + undeclared asmv3:application prefix + XMLDSig <dsig:Signature> */
    static const char v3_manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"V3\" type=\"win32\"/>"
        "<asmv3:application><asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">"
        "<dpiAware>true</dpiAware></asmv3:windowsSettings></asmv3:application>"
        "<dsig:Signature xmlns:dsig=\"http://www.w3.org/2000/09/xmldsig#\"><dsig:SignedInfo/></dsig:Signature>"
        "</assembly>";
    snprintf(fpath, sizeof(fpath), "%s\\v3.manifest", dir);
    CHECK(write_text_file(fpath, v3_manifest), "write v3");
    {
        ACTCTXA ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = fpath;
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "asm.v3+XMLDSig CreateActCtxA err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    /* Non-XMLDSig <Signature> must still be rejected */
    static const char bad_sig_manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"BadSig\" type=\"win32\"/>"
        "<Signature xmlns=\"http://example.com/bad\"/></assembly>";
    CHECK(write_text_file(fpath, bad_sig_manifest), "write bad_sig");
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "non-XMLDSig Signature must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(fpath);

    /* 1c. WinRT activatableClass section 12 + cbSize=35 rejection */
    static const char winrt_manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"WinRT.Test\" type=\"win32\"/>"
        "<file name=\"testlib.dll\">"
        "<activatableClass name=\"Wave1430.ClassMTA\" threadingModel=\"mta\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>"
        "<activatableClass name=\"Wave1430.ClassBoth\" threadingModel=\"both\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>"
        "<activatableClass name=\"Wave1430.ClassSTA\" threadingModel=\"sta\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>"
        "</file></assembly>";
    snprintf(fpath, sizeof(fpath), "%s\\winrt.manifest", dir);
    CHECK(write_text_file(fpath, winrt_manifest), "write winrt");
    {
        ACTCTXA ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = fpath;
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "winrt CreateActCtxA err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            CHECK(ActivateActCtx(h, &cookie), "ActivateActCtx");
            ACTCTX_SECTION_KEYED_DATA kd;
            memset(&kd, 0, sizeof(kd));
            kd.cbSize = 35;
            SetLastError(0);
            CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"testlib.dll", &kd) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "cbSize=35 must fail with ERROR_INVALID_PARAMETER");

            static const struct { const WCHAR *cls; DWORD model; } cases[] = {
                { L"Wave1430.ClassMTA", 2 }, { L"Wave1430.ClassBoth", 0 }, { L"Wave1430.ClassSTA", 1 }
            };
            for (int i = 0; i < 3; i++) {
                memset(&kd, 0, sizeof(kd));
                kd.cbSize = sizeof(kd);
                BOOL ok = FindActCtxSectionStringW(0, NULL, 12 /* ACTIVATION_CONTEXT_SECTION_WINRT_ACTIVATABLE_CLASSES */, cases[i].cls, &kd);
                CHECK(ok, "FindActCtxSectionStringW(12, %d) err=%lu", i, GetLastError());
                if (ok) {
                    const STRSECTION_HDR_ *hdr = (const STRSECTION_HDR_ *)kd.lpSectionBase;
                    const ACTIVATABLE_CLASS_DATA_ *acd = (const ACTIVATABLE_CLASS_DATA_ *)kd.lpData;
                    CHECK(hdr && hdr->magic == 0x64487353u, "sec12 magic");
                    CHECK(kd.lpSectionGlobalData == (const BYTE *)hdr + hdr->global_offset, "sec12 global_data");
                    CHECK(acd && acd->size == sizeof(*acd) && acd->threading_model == cases[i].model, "sec12 model=%lu", acd ? acd->threading_model : 99UL);
                    const WCHAR *mod = (const WCHAR *)((const BYTE *)hdr + acd->module_offset);
                    CHECK(wcscmp(mod, L"testlib.dll") == 0 && acd->module_len == wcslen(mod) * 2, "sec12 module");
                }
            }
            DeactivateActCtx(0, cookie);
            ReleaseActCtx(h);
        }
    }
    DeleteFileA(fpath);

    /* 1d. Strict non-optional dependency resolution + version match + language subdir + lpAssemblyDirectory */
    static const char dep_exe_xml[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"Exe\" type=\"win32\"/>"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"dep1430\" version=\"2.0.0.0\" language=\"fr-FR\"/>"
        "</dependentAssembly></dependency></assembly>";
    static const char dep_badver_xml[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"dep1430\" version=\"2.0.0.1\" language=\"fr-FR\"/>"
        "</assembly>";
    static const char dep_ok_xml[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"dep1430\" version=\"2.0.0.0\" language=\"fr-FR\"/>"
        "</assembly>";
    snprintf(fpath, sizeof(fpath), "%s\\exe.manifest", dir);
    CHECK(write_text_file(fpath, dep_exe_xml), "write exe.manifest");

    /* Missing dep -> fails */
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "missing dep must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    /* Dep in root without fr-FR subdir -> must still fail */
    snprintf(depfile, sizeof(depfile), "%s\\dep1430.manifest", dir);
    CHECK(write_text_file(depfile, dep_ok_xml), "write root dep");
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "dep without lang subdir must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(depfile);

    /* Dep in fr-FR subdir with wrong version -> must fail */
    snprintf(depdir, sizeof(depdir), "%s\\fr-FR", dir);
    CreateDirectoryA(depdir, NULL);
    snprintf(depfile, sizeof(depfile), "%s\\dep1430.manifest", depdir);
    CHECK(write_text_file(depfile, dep_badver_xml), "write badver dep");
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "dep version mismatch must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    /* Dep in fr-FR subdir with matching version -> succeeds, unless lpAssemblyDirectory points elsewhere */
    CHECK(write_text_file(depfile, dep_ok_xml), "write ok dep");
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "matching lang dep err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);

        char windir[MAX_PATH];
        GetWindowsDirectoryA(windir, sizeof(windir));
        ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
        ac.lpAssemblyDirectory = windir;
        SetLastError(0);
        h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "wrong lpAssemblyDirectory must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(depfile);
    RemoveDirectoryA(depdir);
    DeleteFileA(fpath);

    /* 1e. Lock-free PE .rsrc dependency DLL: NUL-padded RT_MANIFEST ID 2 (< invalid ID 10),
     * already-loaded DLL dependency, and concurrent LoadLibrary/FreeLibrary vs CreateActCtx (no deadlock). */
    {
        char dlldep[MAX_PATH], dll_exe[MAX_PATH];
        static const char dll_dep_xml_raw[] =
            "  <assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
            "<assemblyIdentity type=\"win32\" name=\"depdll1430\" version=\"3.0.0.0\"/>"
            "<file name=\"depdll1430.dll\">"
            "<activatableClass name=\"Wave1430.FromDll\" threadingModel=\"mta\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>"
            "</file></assembly>   ";
        char dll_dep_padded[sizeof(dll_dep_xml_raw) + 8];
        memset(dll_dep_padded, 0, sizeof(dll_dep_padded));
        memcpy(dll_dep_padded + 2, dll_dep_xml_raw, sizeof(dll_dep_xml_raw) - 1);
        static const char bad_hi_xml[] = "<not-valid-manifest";
        static const char dll_exe_xml[] =
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
            "<assemblyIdentity version=\"1.0.0.0\" name=\"ExeDll\" type=\"win32\"/>"
            "<dependency><dependentAssembly>"
            "<assemblyIdentity type=\"win32\" name=\"depdll1430\" version=\"3.0.0.0\"/>"
            "</dependentAssembly></dependency></assembly>";
        snprintf(dlldep, sizeof(dlldep), "%s\\depdll1430.dll", dir);
        snprintf(dll_exe, sizeof(dll_exe), "%s\\exe_dll.manifest", dir);
        CHECK(write_manifest_pe_dll(dlldep, dll_dep_padded, (DWORD)sizeof(dll_dep_padded),
                                    bad_hi_xml, (DWORD)(sizeof(bad_hi_xml) - 1)), "write depdll1430.dll");
        CHECK(write_text_file(dll_exe, dll_exe_xml), "write exe_dll.manifest");

        /* Already-loaded DLL dependency + section 12 lookup from NUL-padded RT_MANIFEST */
        HMODULE pre = LoadLibraryA(dlldep);
        CHECK(pre != NULL, "LoadLibraryA(depdll1430.dll) err=%lu", GetLastError());
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = dll_exe;
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxA(NUL-padded PE dep DLL) err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            CHECK(ActivateActCtx(h, &cookie), "ActivateActCtx depdll");
            ACTCTX_SECTION_KEYED_DATA kd; memset(&kd, 0, sizeof(kd)); kd.cbSize = sizeof(kd);
            BOOL ok = FindActCtxSectionStringW(0, NULL, 12, L"Wave1430.FromDll", &kd);
            CHECK(ok && kd.lpData && kd.lpSectionBase, "sec12 from NUL-padded PE DLL err=%lu", GetLastError());
            const STRSECTION_HDR_ *hdr = (const STRSECTION_HDR_ *)kd.lpSectionBase;
            const ACTIVATABLE_CLASS_DATA_ *acd = (const ACTIVATABLE_CLASS_DATA_ *)kd.lpData;
            if (ok && hdr && acd) {
                CHECK(hdr->magic == 0x64487353u && acd->threading_model == 2, "sec12 dll entry valid");
                /* Re-query under another context activation and ensure earlier pointers remain valid */
                ACTCTX_SECTION_KEYED_DATA kd2; memset(&kd2, 0, sizeof(kd2)); kd2.cbSize = sizeof(kd2);
                CHECK(FindActCtxSectionStringW(0, NULL, 12, L"Wave1430.FromDll", &kd2) &&
                      hdr->magic == 0x64487353u && acd->threading_model == 2, "sec12 ptrs stable");
            }
            DeactivateActCtx(0, cookie);
            ReleaseActCtx(h);
        }
        if (pre) FreeLibrary(pre);

        /* Concurrent CreateActCtxA (sxs_lock) vs LoadLibraryA/FreeLibrary (tt_loader_lock): 0 deadlocks */
        snprintf(g_race_dll_path, sizeof(g_race_dll_path), "%s", dlldep);
        InterlockedExchange(&g_race_stop, 0);
        HANDLE rt = CreateThread(NULL, 0, loader_race_thread, NULL, 0, NULL);
        CHECK(rt != NULL, "CreateThread loader_race_thread");
        for (int i = 0; i < 60; i++) {
            HANDLE hr = CreateActCtxA(&ac);
            CHECK(hr != INVALID_HANDLE_VALUE, "race CreateActCtxA[%d] err=%lu", i, GetLastError());
            if (hr != INVALID_HANDLE_VALUE) ReleaseActCtx(hr);
        }
        InterlockedExchange(&g_race_stop, 1);
        if (rt) {
            CHECK(WaitForSingleObject(rt, 10000) == WAIT_OBJECT_0, "loader_race_thread did not deadlock");
            CloseHandle(rt);
        }
        DeleteFileA(dll_exe);
        DeleteFileA(dlldep);
    }
    RemoveDirectoryA(dir);
}

typedef BOOL (WINAPI *pSystemTimeToTzSpecificLocalTimeEx_t)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, SYSTEMTIME *);
typedef BOOL (WINAPI *pTzSpecificLocalTimeToSystemTimeEx_t)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, SYSTEMTIME *);
typedef DWORD (WINAPI *pEnumDynamicTimeZoneInformation_t)(DWORD, DYNAMIC_TIME_ZONE_INFORMATION *);

static void test_time(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    pSystemTimeToTzSpecificLocalTimeEx_t pUtc2Loc =
        (pSystemTimeToTzSpecificLocalTimeEx_t)GetProcAddress(k32, "SystemTimeToTzSpecificLocalTimeEx");
    pTzSpecificLocalTimeToSystemTimeEx_t pLoc2Utc =
        (pTzSpecificLocalTimeToSystemTimeEx_t)GetProcAddress(k32, "TzSpecificLocalTimeToSystemTimeEx");
    pEnumDynamicTimeZoneInformation_t pEnumTz =
        adv ? (pEnumDynamicTimeZoneInformation_t)GetProcAddress(adv, "EnumDynamicTimeZoneInformation") : NULL;
    CHECK(pUtc2Loc && pLoc2Utc && pEnumTz, "resolve dynamic tz APIs");
    if (!pUtc2Loc || !pLoc2Utc || !pEnumTz) return;

    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    BOOL found_alberta = FALSE, found_bd = FALSE;
    for (DWORD i = 0; pEnumTz(i, &dtzi) == 0; i++) {
        if (wcscmp(dtzi.TimeZoneKeyName, L"Alberta Standard Time") == 0) {
            found_alberta = TRUE;
            SYSTEMTIME utc = { 2026, 1, 0, 1, 0, 15, 0, 0 }, loc = {0};
            CHECK(pUtc2Loc(&dtzi, &utc, &loc), "Alberta Utc2Loc");
            CHECK(loc.wYear == 2025 && loc.wMonth == 12 && loc.wDay == 31 && loc.wHour == 17 && loc.wMinute == 15,
                  "Alberta 2026-01-01 00:15 -> %04u-%02u-%02u %02u:%02u (exp 2025-12-31 17:15)",
                  loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute);
        } else if (wcscmp(dtzi.TimeZoneKeyName, L"Bangladesh Standard Time") == 0) {
            found_bd = TRUE;
            SYSTEMTIME utc = { 2009, 1, 0, 1, 0, 15, 0, 0 }, loc = {0}, back = {0};
            CHECK(pUtc2Loc(&dtzi, &utc, &loc), "Bangladesh Utc2Loc");
            CHECK(loc.wYear == 2009 && loc.wMonth == 1 && loc.wDay == 1 && loc.wHour == 6 && loc.wMinute == 15,
                  "Bangladesh 2009-01-01 00:15 -> %04u-%02u-%02u %02u:%02u (exp 2009-01-01 06:15)",
                  loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute);
            SYSTEMTIME loc7 = { 2009, 1, 0, 1, 7, 15, 0, 0 };
            CHECK(pLoc2Utc(&dtzi, &loc7, &back), "Bangladesh Loc2Utc");
            CHECK(back.wYear == 2009 && back.wMonth == 1 && back.wDay == 1 && back.wHour == 1 && back.wMinute == 15,
                  "Bangladesh 2009-01-01 07:15 -> %04u-%02u-%02u %02u:%02u (exp 2009-01-01 01:15)",
                  back.wYear, back.wMonth, back.wDay, back.wHour, back.wMinute);
        }
    }
    CHECK(found_alberta && found_bd, "found Alberta (%d) and Bangladesh (%d)", found_alberta, found_bd);

    /* 2b. 23:59:59 transition precision (must not switch 59s early) + invalid DST rule validation */
    {
        DYNAMIC_TIME_ZONE_INFORMATION custom;
        memset(&custom, 0, sizeof(custom));
        wcscpy(custom.StandardName, L"Custom Standard Time");
        custom.Bias = 0;
        custom.StandardBias = 0;
        custom.DaylightBias = -60;
        custom.DynamicDaylightTimeDisabled = FALSE;
        /* Last Sunday of March (2026-03-29) 23:59:59 -> DST; last Sunday of Oct (2026-10-25) 23:59:59 -> STD */
        custom.DaylightDate.wMonth = 3; custom.DaylightDate.wDay = 5; custom.DaylightDate.wDayOfWeek = 0;
        custom.DaylightDate.wHour = 23; custom.DaylightDate.wMinute = 59; custom.DaylightDate.wSecond = 59;
        custom.StandardDate.wMonth = 10; custom.StandardDate.wDay = 5; custom.StandardDate.wDayOfWeek = 0;
        custom.StandardDate.wHour = 23; custom.StandardDate.wMinute = 59; custom.StandardDate.wSecond = 59;

        SYSTEMTIME before = { 2026, 3, 0, 29, 23, 59, 0, 0 }, at_sec = { 2026, 3, 0, 29, 23, 59, 59, 0 }, loc = {0};
        CHECK(pUtc2Loc(&custom, &before, &loc) &&
              loc.wDay == 29 && loc.wHour == 23 && loc.wMinute == 59 && loc.wSecond == 0,
              "23:59:00 must stay standard time, got %02u %02u:%02u:%02u", loc.wDay, loc.wHour, loc.wMinute, loc.wSecond);
        CHECK(pUtc2Loc(&custom, &at_sec, &loc) &&
              loc.wDay == 30 && loc.wHour == 0 && loc.wMinute == 59 && loc.wSecond == 59,
              "23:59:59 must enter DST, got %02u %02u:%02u:%02u", loc.wDay, loc.wHour, loc.wMinute, loc.wSecond);

        /* Invalid DaylightDate (wMonth=13) and invalid StandardDate (wDay=9) -> FALSE + ERROR_INVALID_PARAMETER */
        DYNAMIC_TIME_ZONE_INFORMATION bad_d = custom, bad_s = custom;
        bad_d.DaylightDate.wMonth = 13;
        bad_s.StandardDate.wDay = 9;
        SYSTEMTIME any_t = { 2026, 6, 0, 15, 12, 0, 0, 0 }, out_t = {0};
        SetLastError(0);
        CHECK(!pUtc2Loc(&bad_d, &any_t, &out_t) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Utc2Loc invalid DaylightDate.wMonth=13 err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!pUtc2Loc(&bad_s, &any_t, &out_t) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Utc2Loc invalid StandardDate.wDay=9 err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!pLoc2Utc(&bad_d, &any_t, &out_t) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Loc2Utc invalid DaylightDate.wMonth=13 err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!pLoc2Utc(&bad_s, &any_t, &out_t) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Loc2Utc invalid StandardDate.wDay=9 err=%lu", GetLastError());
    }
}

typedef const void *(WINAPI *pNlsValidateLocale_t)(DWORD *, ULONG);

static void test_locale_nls(void)
{
    /* CompareStringA rejects SORT_DIGITSASNUMBERS */
    SetLastError(0);
    int r = CompareStringA(LOCALE_SYSTEM_DEFAULT, 0x00000008 /* SORT_DIGITSASNUMBERS */, "a", -1, "a", -1);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_FLAGS, "CompareStringA SORT_DIGITSASNUMBERS r=%d err=%lu", r, GetLastError());

    /* CompareStringEx tr-TR U+0130 vs U+0131 with and without NORM_LINGUISTIC_CASING */
    static const WCHAR w130[2] = { 0x0130, 0 }, w131[2] = { 0x0131, 0 }, wi[2] = { 'i', 0 };
    CHECK(CompareStringEx(L"tr-TR", 0, w130, -1, w131, -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "tr-TR 0: 130 > 131");
    CHECK(CompareStringEx(L"tr-TR", NORM_IGNORECASE, w130, -1, w131, -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "tr-TR IC: 130 > 131");
    CHECK(CompareStringEx(L"tr-TR", LINGUISTIC_IGNORECASE, w130, -1, w131, -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "tr-TR LIC: 130 > 131");
    CHECK(CompareStringEx(L"tr-TR", NORM_LINGUISTIC_CASING, wi, -1, w130, -1, NULL, NULL, 0) == CSTR_LESS_THAN, "tr-TR LC: i < 130");
    CHECK(CompareStringEx(L"tr-TR", NORM_LINGUISTIC_CASING | NORM_IGNORECASE, wi, -1, w130, -1, NULL, NULL, 0) == CSTR_EQUAL, "tr-TR LC|IC: i == 130");

    /* LCMAP_SORTKEY | NORM_IGNORECASE on uppercase == LCMAP_SORTKEY on lowercase */
    BYTE k1[256], k2[256], ks[256];
    int n1 = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_SORTKEY | NORM_IGNORECASE, L"THIS IS A TEST", -1, (LPWSTR)k1, sizeof(k1));
    int n2 = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_SORTKEY, L"this is a test", -1, (LPWSTR)k2, sizeof(k2));
    CHECK(n1 > 0 && n1 == n2 && memcmp(k1, k2, n1) == 0, "LCMapStringW sortkey IC mismatch n1=%d n2=%d", n1, n2);

    int a1 = LCMapStringA(LOCALE_USER_DEFAULT, LCMAP_SORTKEY | NORM_IGNORECASE, "THIS IS A TEST", -1, (LPSTR)k1, sizeof(k1));
    int a2 = LCMapStringA(LOCALE_USER_DEFAULT, LCMAP_SORTKEY, "this is a test", -1, (LPSTR)k2, sizeof(k2));
    CHECK(a1 > 0 && a1 == a2 && memcmp(k1, k2, a1) == 0, "LCMapStringA sortkey IC mismatch a1=%d a2=%d", a1, a2);

    /* Titlecase (U+01C5 vs U+01C6) and supplementary Deseret (U+10400 vs U+10428) sortkey IC parity */
    {
        static const WCHAR tc_u[2] = { 0x01C5, 0 }, tc_l[2] = { 0x01C6, 0 };
        static const WCHAR ds_u[3] = { 0xD801, 0xDC00, 0 }, ds_l[3] = { 0xD801, 0xDC28, 0 };
        BYTE tk1[128], tk2[128];
        int tn1 = LCMapStringW(LOCALE_INVARIANT, LCMAP_SORTKEY | NORM_IGNORECASE, tc_u, -1, (LPWSTR)tk1, sizeof(tk1));
        int tn2 = LCMapStringW(LOCALE_INVARIANT, LCMAP_SORTKEY, tc_l, -1, (LPWSTR)tk2, sizeof(tk2));
        CHECK(tn1 > 0 && tn1 == tn2 && memcmp(tk1, tk2, tn1) == 0, "titlecase U+01C5/U+01C6 sortkey IC tn1=%d tn2=%d", tn1, tn2);
        int dn1 = LCMapStringW(LOCALE_INVARIANT, LCMAP_SORTKEY | NORM_IGNORECASE, ds_u, -1, (LPWSTR)tk1, sizeof(tk1));
        int dn2 = LCMapStringW(LOCALE_INVARIANT, LCMAP_SORTKEY, ds_l, -1, (LPWSTR)tk2, sizeof(tk2));
        CHECK(dn1 > 0 && dn1 == dn2 && memcmp(tk1, tk2, dn1) == 0, "Deseret U+10400/U+10428 sortkey IC dn1=%d dn2=%d", dn1, dn2);
    }

    /* LCMAP_SORTKEY short-buffer prefix + 0x01 sentinel */
    memset(ks, 0xcc, sizeof(ks));
    SetLastError(0);
    int ns = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_SORTKEY, L"this is a test", -1, (LPWSTR)ks, n2 - 1);
    CHECK(ns == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "short sortkey err=%lu", GetLastError());
    CHECK(ks[n2 - 2] == 0x01 && ks[n2 - 1] == 0xcc && memcmp(ks, k2, n2 - 2) == 0, "short sortkey prefix");

    /* LCMAP_FULLWIDTH math surrogates */
    static const WCHAR math_in[] = { 0xd835, 0xdc00, 0xd835, 0xdc01, 0xd835, 0xdd52, 0xd835, 0xdd53, 0 };
    static const WCHAR arab_in[] = { 0xd83b, 0xde00, 0xd83b, 0xde01, 0 };
    static const WCHAR arab_exp[] = { 0x0627, 0x0628, 0 };
    WCHAR wout[64];
    int mn = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_FULLWIDTH, math_in, -1, wout, 64);
    CHECK(mn == 5 && wcscmp(wout, L"ABab") == 0, "math FULLWIDTH mn=%d", mn);
    int an = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_FULLWIDTH, arab_in, -1, wout, 64);
    CHECK(an == 3 && wcscmp(wout, arab_exp) == 0, "arab FULLWIDTH an=%d", an);

    /* IsValidLocale special pseudo-LCIDs -> FALSE */
    CHECK(!IsValidLocale(LOCALE_NEUTRAL, 0), "IsValidLocale(LOCALE_NEUTRAL)");
    CHECK(!IsValidLocale(LOCALE_USER_DEFAULT, 0), "IsValidLocale(LOCALE_USER_DEFAULT)");
    CHECK(!IsValidLocale(LOCALE_SYSTEM_DEFAULT, 0), "IsValidLocale(LOCALE_SYSTEM_DEFAULT)");
    CHECK(IsValidLocale(0x0409, 0), "IsValidLocale(0x0409)");

    /* LCIDToLocaleName(LOCALE_CUSTOM_UNSPECIFIED) */
    WCHAR udef[86], cust[86];
    CHECK(LCIDToLocaleName(GetUserDefaultLCID(), udef, 86, 0) > 0, "LCIDToLocaleName user");
    CHECK(LCIDToLocaleName(0x1000 /* LOCALE_CUSTOM_UNSPECIFIED */, cust, 86, 0) > 0 && wcscmp(cust, udef) == 0,
          "LCIDToLocaleName(0x1000)");

    /* ConvertDefaultLocale(0x005d) -> 0x085d */
    CHECK(ConvertDefaultLocale(0x005d) == 0x085d, "ConvertDefaultLocale(0x005d) got %#lx", (unsigned long)ConvertDefaultLocale(0x005d));

    /* ResolveLocaleName */
    WCHAR res[86];
    CHECK(ResolveLocaleName(L"fr-029", res, 86) > 0 && wcscmp(res, L"fr-029") == 0, "ResolveLocaleName fr-029");
    CHECK(ResolveLocaleName(L"fr-CHXX", res, 86) > 0 && wcscmp(res, L"fr-FR") == 0, "ResolveLocaleName fr-CHXX");
    CHECK(ResolveLocaleName(L"ia", res, 86) > 0 && wcscmp(res, L"ia-001") == 0, "ResolveLocaleName ia");

    /* GetNLSVersionEx("fr") -> dwEffectiveId == 0x040c */
    NLSVERSIONINFOEX vi;
    memset(&vi, 0, sizeof(vi));
    vi.dwNLSVersionInfoSize = sizeof(vi);
    CHECK(GetNLSVersionEx(COMPARE_STRING, L"fr", &vi) && vi.dwEffectiveId == 0x040c,
          "GetNLSVersionEx(fr) eff=%#lx", (unsigned long)vi.dwEffectiveId);

    /* NlsValidateLocale neutral pointer parity */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pNlsValidateLocale_t pNVL = kb ? (pNlsValidateLocale_t)GetProcAddress(kb, "NlsValidateLocale") : NULL;
    if (pNVL) {
        DWORD l1 = 0x0409, l2 = 0x0009, l3 = 0x0009;
        const void *p1 = pNVL(&l1, 0);
        const void *p2 = pNVL(&l2, 0);
        const void *p3 = pNVL(&l3, LOCALE_ALLOW_NEUTRAL_NAMES);
        CHECK(p1 && p2 && p3 && p1 == p2 && p1 != p3 && l2 == 0x0009 && l3 == 0x0009,
              "NlsValidateLocale neutral parity p1=%p p2=%p p3=%p", p1, p2, p3);
    }
}

static void test_procthread_attr_pad(void)
{
    struct {
        DWORD mask, size, count, pad;
        DWORD_PTR unk;
        struct { DWORD_PTR attr; SIZE_T size; void *value; } attrs[2];
    } list;
    memset(&list, 0xcc, sizeof(list));
    SIZE_T sz = sizeof(list);
    CHECK(InitializeProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)&list, 2, 0, &sz), "InitAttrList");
    CHECK(list.mask == 0 && list.size == 2 && list.count == 0 && list.unk == 0 && list.pad == 0xccccccccu,
          "InitAttrList pad=%#lx", (unsigned long)list.pad);
    DeleteProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)&list);
}

#ifdef __i386__
static volatile int g_ctx_val = 0;
static HANDLE g_ctx_ev = NULL;

static void WINAPI redirect_target(int val)
{
    g_ctx_val += val;
    ExitThread(0);
}

static DWORD WINAPI sleep_thread(void *p)
{
    SetEvent(g_ctx_ev);
    Sleep(1000);
    g_ctx_val *= (int)(INT_PTR)p;
    return 0;
}

static DWORD WINAPI stack_check_thread(void *arg)
{
    DWORD *stack = (DWORD *)(((DWORD)(uintptr_t)&arg & ~0xfffu) + 0x1000u);
    void *teb_sb = NULL;
    __asm__ __volatile__("movl %%fs:0x4, %0" : "=r"(teb_sb));
    CHECK(stack == (DWORD *)teb_sb, "i386 StackBase mismatch stack=%p teb_sb=%p", stack, teb_sb);
    CHECK(stack[-1] == 0, "i386 StackBase[-1]=%#lx", (unsigned long)stack[-1]);
    return 0;
}

static void test_i386_thread_ctx_and_stack(void)
{
    g_ctx_val = 0;
    g_ctx_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sleep_thread, (void *)2, 0, NULL);
    CHECK(th != NULL, "CreateThread sleep_thread");
    WaitForSingleObject(g_ctx_ev, INFINITE);
    Sleep(20);
    CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread");
    CloseHandle(g_ctx_ev);

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext");
    int *sp = (int *)(uintptr_t)ctx.Esp;
    sp[-1] = 10;
    sp[-2] = (int)ctx.Eip;
    ctx.Esp -= 2 * sizeof(int *);
    ctx.Eip = (DWORD)(uintptr_t)redirect_target;
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext");
    CHECK(ResumeThread(th) == 1, "ResumeThread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "WaitForSingleObject redirected thread");
    CHECK(g_ctx_val == 10, "i386 redirected arg expected 10 got %d", (int)g_ctx_val);
    CloseHandle(th);

    HANDLE st = CreateThread(NULL, 0, stack_check_thread, (void *)0x1234, CREATE_SUSPENDED, NULL);
    CHECK(st != NULL, "CreateThread stack_check_thread (CREATE_SUSPENDED)");
    if (st) {
        CONTEXT sctx; memset(&sctx, 0, sizeof(sctx)); sctx.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(st, &sctx), "GetThreadContext suspended stack_check_thread");
        DWORD *sb = (DWORD *)(((DWORD)sctx.Esp & ~0xfffu) + 0x1000u);
        CHECK(sb[-1] == 0, "suspended i386 StackBase[-1]=%#lx before ResumeThread", (unsigned long)sb[-1]);
        CHECK(ResumeThread(st) == 1, "ResumeThread stack_check_thread");
        CHECK(WaitForSingleObject(st, 5000) == WAIT_OBJECT_0, "WaitForSingleObject stack_check_thread");
        CloseHandle(st);
    }

    /* Separate-stack SetThreadContext (< TEB->StackLimit) must not write into old stack slot */
    {
        g_ctx_val = 0;
        g_ctx_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        BYTE *alt_stk = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(alt_stk != NULL, "VirtualAlloc alt_stk");
        HANDLE th2 = CreateThread(NULL, 0, sleep_thread, (void *)2, 0, NULL);
        CHECK(th2 != NULL, "CreateThread alt_stk sleep_thread");
        WaitForSingleObject(g_ctx_ev, INFINITE);
        Sleep(20);
        CHECK(SuspendThread(th2) != (DWORD)-1, "SuspendThread alt_stk");
        CloseHandle(g_ctx_ev);
        CONTEXT ctx2; memset(&ctx2, 0, sizeof(ctx2)); ctx2.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(th2, &ctx2), "GetThreadContext alt_stk");
        int *asp = (int *)(alt_stk + 0x8000);
        asp[-1] = 23;
        asp[-2] = (int)ctx2.Eip;
        ctx2.Esp = (DWORD)(uintptr_t)(asp - 2);
        ctx2.Eip = (DWORD)(uintptr_t)redirect_target;
        CHECK(SetThreadContext(th2, &ctx2), "SetThreadContext alt_stk");
        CHECK(ResumeThread(th2) == 1, "ResumeThread alt_stk");
        CHECK(WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0, "WaitForSingleObject alt_stk");
        CHECK(g_ctx_val == 23, "i386 alt_stk redirected arg expected 23 got %d", (int)g_ctx_val);
        CloseHandle(th2);
        VirtualFree(alt_stk, 0, MEM_RELEASE);
    }
}
#endif

static jmp_buf g_deact_jmp;
static volatile DWORD g_deact_code, g_deact_flags;
static LONG CALLBACK deact_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xC015000Fu ||
        ep->ExceptionRecord->ExceptionCode == 0xC0150010u) {
        g_deact_code = ep->ExceptionRecord->ExceptionCode;
        g_deact_flags = ep->ExceptionRecord->ExceptionFlags;
        longjmp(g_deact_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_deact_early_unwind_order(void)
{
    /* DeactivateActCtx(FORCE_EARLY_DEACTIVATION) raises continuable 0xC015000F BEFORE unwinding */
    char tmp[MAX_PATH], fpath[MAX_PATH];
    CHECK(GetTempPathA(sizeof(tmp), tmp) > 0, "GetTempPathA");
    snprintf(fpath, sizeof(fpath), "%swave1430_deact_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(write_text_file(fpath,
          "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
          "<assemblyIdentity version=\"1.0.0.0\" name=\"Deact\" type=\"win32\"/></assembly>"), "write deact");
    ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
    HANDLE h = CreateActCtxA(&ac);
    DeleteFileA(fpath);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxA deact");
    if (h != INVALID_HANDLE_VALUE) {
        ULONG_PTR c1 = 0, c2 = 0;
        CHECK(ActivateActCtx(h, &c1) && ActivateActCtx(h, &c2), "ActivateActCtx x2");
        PVOID veh = AddVectoredExceptionHandler(TRUE, deact_veh);
        g_deact_code = 0; g_deact_flags = 0xFFFF;
        if (!setjmp(g_deact_jmp))
            DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, c1);
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_deact_code == 0xC015000Fu && !(g_deact_flags & EXCEPTION_NONCONTINUABLE),
              "FORCE_EARLY code=%#lx flags=%#lx", (unsigned long)g_deact_code, (unsigned long)g_deact_flags);
        CHECK(DeactivateActCtx(0, c2) && DeactivateActCtx(0, c1), "c2 & c1 still active after VEH longjmp");
        ReleaseActCtx(h);
    }
}

int main(void)
{
    test_actctx();
    test_time();
    test_locale_nls();
    test_procthread_attr_pad();
    test_deact_early_unwind_order();
#ifdef __i386__
    test_i386_thread_ctx_and_stack();
#endif
    if (g_fails) {
        fprintf(stderr, "WAVE_1430_CONF_KERNEL32 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1430_CONF_KERNEL32 OK\n");
    return 0;
}
