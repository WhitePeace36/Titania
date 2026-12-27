/*
 * Regression test for Bug Hunt 20 Slice 1 Batch C (w1440-h20-s1-core-c):
 *   - H20-S1-15 (ntdll.cpp): <4 KiB guest stack frames in NtQuery*AttributesFile,
 *                            NtQueryInformationByName, NtDeleteFile, MD5Update
 *   - H20-S1-16 (ntdll.cpp): uncapped NtQueryMultipleValueKey (>65536) and
 *                            RtlCreateProcessParametersEx env (>4 MiB WCHARs)
 *   - H20-S1-20 (kernel32_sysinfo.cpp, cpu_topo.h): <4 KiB stack frame & nothrow topo
 *   - H20-S1-43 (ssdp_upnp.h): uncapped >256 KiB UPnP XML response + <4 KiB stack + connect EINTR
 *   - H20-S1-12 (ntdll_propset.cpp): <4 KiB stack frame in rxact_add_common
 *   - H20-S1-14 (ntdll_sysinfo.cpp): <4 KiB stack frame in kmod_checksum
 *   - H20-S1-19 (codepage.cpp, kernel32.cpp): uncapped >16 MiB CharUpperA/CharLowerA/CharToOem/OemToChar
 *   - H20-S1-24 (file_lock.cpp): EINTR-safe open/ftruncate in LockFileEx
 *   - H20-S1-39 (crt_locale.cpp): nothrow crt_locinfo + unsigned-safe high-bit BCP-47 check
 *   - H20-S1-40 (threadpool.cpp): nothrow / static pool init & timer/wait/io/legacy timer thread
 *   - H20-S1-41 (anticheat.cpp): <4 KiB stack frame in tt_anticheat_launcher
 *   - H20-S1-42 (actctx.cpp): uncapped activation frames (>2^20) & PE header (>1 MiB)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS               ((NTSTATUS_)0x00000000L)
#define ST_BUFFER_OVERFLOW       ((NTSTATUS_)0x80000005L)
#define ST_OBJECT_NAME_NOT_FOUND ((NTSTATUS_)0xC0000034L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef struct {
    UNICODE_STRING_ *ValueName;
    ULONG DataLength;
    ULONG DataOffset;
    ULONG Type;
} KEY_VALUE_ENTRY_;

typedef struct {
    ULONG i[2];
    ULONG buf[4];
    unsigned char in[64];
    unsigned char digest[16];
} MD5_CTX_;

typedef NTSTATUS_ (WINAPI *pfn_NtQueryMultipleValueKey)(HANDLE, KEY_VALUE_ENTRY_ *, ULONG, void *, ULONG *, ULONG *);
typedef NTSTATUS_ (WINAPI *pfn_RtlCreateProcessParametersEx)(
    void **, const UNICODE_STRING_ *, const UNICODE_STRING_ *, const UNICODE_STRING_ *,
    const UNICODE_STRING_ *, void *, const UNICODE_STRING_ *, const UNICODE_STRING_ *,
    const UNICODE_STRING_ *, const UNICODE_STRING_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_RtlDestroyProcessParameters)(void *);
typedef NTSTATUS_ (WINAPI *pfn_NtQueryAttributesFile)(OBJECT_ATTRIBUTES_ *, void *);
typedef NTSTATUS_ (WINAPI *pfn_NtQueryFullAttributesFile)(OBJECT_ATTRIBUTES_ *, void *);
typedef NTSTATUS_ (WINAPI *pfn_NtQueryInformationByName)(OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, void *, ULONG, int);
typedef NTSTATUS_ (WINAPI *pfn_NtDeleteFile)(OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS_ (WINAPI *pfn_NtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
typedef void (WINAPI *pfn_MD5Init)(void *);
typedef void (WINAPI *pfn_MD5Update)(void *, const unsigned char *, unsigned int);
typedef void (WINAPI *pfn_MD5Final)(void *);
typedef NTSTATUS_ (WINAPI *pfn_RtlInitializeRXact)(HANDLE, BOOLEAN, void **);
typedef NTSTATUS_ (WINAPI *pfn_RtlStartRXact)(void *);
typedef NTSTATUS_ (WINAPI *pfn_RtlAddActionToRXact)(void *, ULONG, const UNICODE_STRING_ *, ULONG, const void *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_RtlAbortRXact)(void *);
typedef char *(__cdecl *pfn_setlocale)(int, const char *);

/* ========================================================================= */
/* 1. H20-S1-19: >0x1000000 strings in CharUpperA/CharLowerA/CharToOem/OemToChar */
/* ========================================================================= */
static void test_h20_s1_19_codepage_k32(void)
{
    const size_t N = 0x1000100u; /* > 16 MiB */
    char *s = (char *)VirtualAlloc(NULL, N + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *d = (char *)VirtualAlloc(NULL, N + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(s != NULL && d != NULL, "H20-S1-19: VirtualAlloc ANSI failed");
    if (s && d) {
        memset(s, 'a', N);
        s[N] = '\0';
        CharUpperA(s);
        CHECK(s[0] == 'A' && s[N - 1] == 'A' && s[N] == '\0',
              "H20-S1-19: CharUpperA(>16MiB) got '%c'/'%c'", s[0], s[N - 1]);
        CharLowerA(s);
        CHECK(s[0] == 'a' && s[N - 1] == 'a' && s[N] == '\0',
              "H20-S1-19: CharLowerA(>16MiB) got '%c'/'%c'", s[0], s[N - 1]);

        memset(d, 0, N + 1);
        SetLastError(0);
        BOOL ok1 = CharToOemA(s, d);
        CHECK(ok1 && d[0] == 'a' && d[N - 1] == 'a' && d[N] == '\0',
              "H20-S1-19: CharToOemA(>16MiB) ok=%d gle=%lu", ok1, GetLastError());

        memset(s, 0, N + 1);
        SetLastError(0);
        BOOL ok2 = OemToCharA(d, s);
        CHECK(ok2 && s[0] == 'a' && s[N - 1] == 'a' && s[N] == '\0',
              "H20-S1-19: OemToCharA(>16MiB) ok=%d gle=%lu", ok2, GetLastError());

        WCHAR *w = (WCHAR *)VirtualAlloc(NULL, (N + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(w != NULL, "H20-S1-19: VirtualAlloc WCHAR failed");
        if (w) {
            SetLastError(0);
            BOOL ok3 = OemToCharW(d, w);
            CHECK(ok3 && w[0] == L'a' && w[N - 1] == L'a' && w[N] == 0,
                  "H20-S1-19: OemToCharW(>16MiB) ok=%d gle=%lu", ok3, GetLastError());
            memset(d, 0, N + 1);
            SetLastError(0);
            BOOL ok4 = CharToOemW(w, d);
            CHECK(ok4 && d[0] == 'a' && d[N - 1] == 'a' && d[N] == '\0',
                  "H20-S1-19: CharToOemW(>16MiB) ok=%d gle=%lu", ok4, GetLastError());
            VirtualFree(w, 0, MEM_RELEASE);
        }
    }
    if (s) VirtualFree(s, 0, MEM_RELEASE);
    if (d) VirtualFree(d, 0, MEM_RELEASE);
}

/* ========================================================================= */
/* 2. H20-S1-16: uncapped NtQueryMultipleValueKey + >4 MiB WCHAR env block   */
/* ========================================================================= */
static void test_h20_s1_16_ntdll_caps(HMODULE ntdll)
{
    pfn_NtQueryMultipleValueKey qmvk = (pfn_NtQueryMultipleValueKey)(void *)GetProcAddress(ntdll, "NtQueryMultipleValueKey");
    pfn_RtlCreateProcessParametersEx create_pp = (pfn_RtlCreateProcessParametersEx)(void *)GetProcAddress(ntdll, "RtlCreateProcessParametersEx");
    pfn_RtlDestroyProcessParameters destroy_pp = (pfn_RtlDestroyProcessParameters)(void *)GetProcAddress(ntdll, "RtlDestroyProcessParameters");
    CHECK(qmvk && create_pp && destroy_pp, "H20-S1-16: exports missing");
    if (!qmvk || !create_pp || !destroy_pp) return;

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H20S1C_1440", 0, NULL, 0,
                              KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "H20-S1-16: RegCreateKeyExW rc=%ld", rc);
    if (hk) {
        DWORD v1 = 0x11223344u;
        CHECK(RegSetValueExW(hk, L"V1", 0, REG_DWORD, (const BYTE *)&v1, sizeof(v1)) == ERROR_SUCCESS,
              "H20-S1-16: RegSetValueExW");

        const ULONG cnt = 65537u;
        KEY_VALUE_ENTRY_ *list = (KEY_VALUE_ENTRY_ *)VirtualAlloc(NULL, (SIZE_T)cnt * sizeof(KEY_VALUE_ENTRY_),
                                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(list != NULL, "H20-S1-16: VirtualAlloc list failed");
        if (list) {
            /* 65537 zeroed entries (ValueName == NULL) -> STATUS_OBJECT_NAME_NOT_FOUND, not artificial cap */
            BYTE sbuf[64];
            ULONG blen = sizeof(sbuf), rlen = 0;
            NTSTATUS_ st = qmvk(hk, list, cnt, sbuf, &blen, &rlen);
            CHECK(st == ST_OBJECT_NAME_NOT_FOUND,
                  "H20-S1-16: zeroed 65537 got %#lx expected STATUS_OBJECT_NAME_NOT_FOUND", (unsigned long)st);

            /* 65537 valid entries referencing V1 -> succeeds (STATUS_BUFFER_OVERFLOW with exact total = 65537*4) */
            UNICODE_STRING_ vn = { 4, 6, (WCHAR *)L"V1" };
            for (ULONG i = 0; i < cnt; i++) list[i].ValueName = &vn;
            blen = sizeof(sbuf); rlen = 0;
            st = qmvk(hk, list, cnt, sbuf, &blen, &rlen);
            DWORD first_val = 0;
            memcpy(&first_val, sbuf, sizeof(first_val));
            CHECK(st == ST_BUFFER_OVERFLOW && rlen == cnt * 4u && blen == sizeof(sbuf) && first_val == v1,
                  "H20-S1-16: valid 65537 got st=%#lx blen=%lu rlen=%lu v=%#lx",
                  (unsigned long)st, blen, rlen, (unsigned long)first_val);

            VirtualFree(list, 0, MEM_RELEASE);
        }
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H20S1C_1440");
    }

    /* RtlCreateProcessParametersEx with >4 MiB WCHAR environment block (4194304 + 64 WCHARs) */
    const size_t env_chars = 4u * 1024u * 1024u + 64u;
    WCHAR *env = (WCHAR *)VirtualAlloc(NULL, (env_chars + 2u) * sizeof(WCHAR),
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(env != NULL, "H20-S1-16: VirtualAlloc env failed");
    if (env) {
        env[0] = L'K'; env[1] = L'=';
        for (size_t i = 2; i < env_chars - 1; i++) env[i] = L'X';
        env[env_chars - 1] = 0;
        env[env_chars] = 0;

        UNICODE_STRING_ img = { 24, 26, (WCHAR *)L"C:\\test.exe" };
        void *pp = NULL;
        NTSTATUS_ st = create_pp(&pp, &img, NULL, NULL, NULL, env, NULL, NULL, NULL, NULL, 1 /* NORMALIZED */);
        CHECK(st == ST_SUCCESS && pp != NULL,
              "H20-S1-16: RtlCreateProcessParametersEx(>4M WCHAR env) st=%#lx pp=%p", (unsigned long)st, pp);
        if (pp) destroy_pp(pp);
        VirtualFree(env, 0, MEM_RELEASE);
    }
}

/* ========================================================================= */
/* 3. H20-S1-42: actctx >2^20 activation frames & >1 MiB PE header           */
/* ========================================================================= */
static void wr16(BYTE *p, WORD v)  { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static BOOL build_big_hdr_dll(const WCHAR *path)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"H20BigHdr\" version=\"1.0.0.0\"/>"
        "<file name=\"h20_big_hdr_ok.dll\"/>"
        "</assembly>";
    const DWORD xml_len = (DWORD)(sizeof(xml) - 1);
    const DWORD pe_off = 0x100400u; /* > 1 MiB so need_hdr = pe_off + 24 + 224 + 40 > 1 MiB */
    const DWORD rsrc_file_off = 0x100800u;
    const DWORD rsrc_rva = 0x101000u;
    const DWORD total_sz = rsrc_file_off + 0x1000u;

    BYTE *img = (BYTE *)VirtualAlloc(NULL, total_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!img) return FALSE;

    /* DOS header */
    img[0] = 'M'; img[1] = 'Z';
    wr32(img + 0x3C, pe_off);

    /* PE32 signature + COFF header */
    BYTE *pe = img + pe_off;
    pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;
    wr16(pe + 4, 0x014Cu);       /* Machine: i386 */
    wr16(pe + 6, 1);             /* NumberOfSections */
    wr16(pe + 20, 224);          /* SizeOfOptionalHeader (PE32) */
    wr16(pe + 22, 0x2102u);      /* Characteristics: DLL */

    /* Optional header (PE32) */
    BYTE *opt = pe + 24;
    wr16(opt + 0, 0x010Bu);      /* PE32 magic */
    wr32(opt + 28, 0x10000000u); /* ImageBase */
    wr32(opt + 32, 0x1000u);     /* SectionAlignment */
    wr32(opt + 36, 0x200u);      /* FileAlignment */
    wr32(opt + 56, 0x103000u);   /* SizeOfImage */
    wr32(opt + 60, rsrc_file_off); /* SizeOfHeaders */
    wr32(opt + 92, 16);          /* NumberOfRvaAndSizes */
    /* DataDirectory[2] = RESOURCE */
    wr32(opt + 96 + 2 * 8, rsrc_rva);
    wr32(opt + 96 + 2 * 8 + 4, 0x1000u);

    /* Section header: .rsrc */
    BYTE *sh = opt + 224;
    memcpy(sh, ".rsrc", 5);
    wr32(sh + 8, 0x1000u);       /* VirtualSize */
    wr32(sh + 12, rsrc_rva);     /* VirtualAddress */
    wr32(sh + 16, 0x1000u);      /* SizeOfRawData */
    wr32(sh + 20, rsrc_file_off);/* PointerToRawData */
    wr32(sh + 36, 0x40000040u);  /* INITIALIZED_DATA | READ */

    /* Minimal 3-level RT_MANIFEST (24) -> ID 1 -> Lang 1033 resource tree */
    BYTE *rs = img + rsrc_file_off;
    /* Level 1 at 0x00: 1 ID entry (24 -> subdir 0x18) */
    wr16(rs + 0x00 + 14, 1);
    wr32(rs + 0x10, 24u);
    wr32(rs + 0x14, 0x80000018u);
    /* Level 2 at 0x18: 1 ID entry (1 -> subdir 0x30) */
    wr16(rs + 0x18 + 14, 1);
    wr32(rs + 0x28, 1u);
    wr32(rs + 0x2C, 0x80000030u);
    /* Level 3 at 0x30: 1 ID entry (1033 -> data entry 0x48) */
    wr16(rs + 0x30 + 14, 1);
    wr32(rs + 0x40, 1033u);
    wr32(rs + 0x44, 0x48u);
    /* Data entry at 0x48: RVA = rsrc_rva + 0x60, Size = xml_len */
    wr32(rs + 0x48, rsrc_rva + 0x60u);
    wr32(rs + 0x4C, xml_len);
    memcpy(rs + 0x60, xml, xml_len);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL ok = FALSE;
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        ok = WriteFile(hf, img, total_sz, &wr, NULL) && wr == total_sz;
        CloseHandle(hf);
    }
    VirtualFree(img, 0, MEM_RELEASE);
    return ok;
}

static void test_h20_s1_42_actctx(void)
{
    WCHAR tmpdir[MAX_PATH], dir[MAX_PATH], dll_path[MAX_PATH], man_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(dir, L"%sh20_actctx_%lu", tmpdir, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(dll_path, L"%s\\H20BigHdr.dll", dir);
    wsprintfW(man_path, L"%s\\app.manifest", dir);

    CHECK(build_big_hdr_dll(dll_path), "H20-S1-42: build_big_hdr_dll failed");
    static const char app_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"H20BigHdr\" version=\"1.0.0.0\"/>"
        "</dependentAssembly></dependency>"
        "</assembly>";
    HANDLE hf = CreateFileW(man_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, app_xml, sizeof(app_xml) - 1, &wr, NULL);
        CloseHandle(hf);
    }

    ACTCTXW ac = { 0 };
    ac.cbSize = sizeof(ac);
    ac.lpSource = man_path;
    HANDLE hCtx = CreateActCtxW(&ac);
    CHECK(hCtx != INVALID_HANDLE_VALUE,
          "H20-S1-42: CreateActCtxW(>1MiB PE header dep) failed gle=%lu", GetLastError());
    if (hCtx != INVALID_HANDLE_VALUE) {
        /* Test activation stack depth > ACT_FRAMES_MAX (1 << 20) */
        const ULONG depth = (1u << 20) + 1u;
        ULONG_PTR *cookies = (ULONG_PTR *)VirtualAlloc(NULL, (SIZE_T)depth * sizeof(ULONG_PTR),
                                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(cookies != NULL, "H20-S1-42: VirtualAlloc cookies failed");
        if (cookies) {
            ULONG pushed = 0;
            for (; pushed < depth; pushed++) {
                if (!ActivateActCtx(hCtx, &cookies[pushed])) break;
            }
            CHECK(pushed == depth,
                  "H20-S1-42: ActivateActCtx stopped at %lu (want %lu, gle=%lu)",
                  pushed, depth, GetLastError());
            for (ULONG i = pushed; i > 0; i--)
                DeactivateActCtx(0, cookies[i - 1]);
            VirtualFree(cookies, 0, MEM_RELEASE);
        }
        ReleaseActCtx(hCtx);
    }

    /* Review R1 #3: non-PE "MZ" file with large bogus e_lfanew & huge num_sections must fail cleanly */
    {
        WCHAR bad_dll[MAX_PATH], bad_man[MAX_PATH];
        wsprintfW(bad_dll, L"%s\\H20BadMz.dll", dir);
        wsprintfW(bad_man, L"%s\\bad_app.manifest", dir);
        const DWORD bogus_off = 0x100400u;
        BYTE *bimg = (BYTE *)VirtualAlloc(NULL, bogus_off + 64u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(bimg != NULL, "H20-S1-42(R1#3): VirtualAlloc");
        if (bimg) {
            bimg[0] = 'M'; bimg[1] = 'Z';
            wr32(bimg + 0x3Cu, bogus_off);
            /* Deliberately NOT "PE\0\0" + bogus max num_sections/opt_sz */
            bimg[bogus_off] = 'N'; bimg[bogus_off + 1] = 'O';
            wr16(bimg + bogus_off + 6, 0xFFFFu);
            wr16(bimg + bogus_off + 20, 0xFFFFu);
            HANDLE hb = CreateFileW(bad_dll, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hb != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hb, bimg, bogus_off + 64u, &wr, NULL);
                CloseHandle(hb);
            }
            VirtualFree(bimg, 0, MEM_RELEASE);
        }
        static const char bad_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
            "<dependency><dependentAssembly>"
            "<assemblyIdentity type=\"win32\" name=\"H20BadMz\" version=\"1.0.0.0\"/>"
            "</dependentAssembly></dependency>"
            "</assembly>";
        HANDLE hm = CreateFileW(bad_man, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hm != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hm, bad_xml, sizeof(bad_xml) - 1, &wr, NULL);
            CloseHandle(hm);
        }
        ACTCTXW bac = { 0 };
        bac.cbSize = sizeof(bac);
        bac.lpSource = bad_man;
        SetLastError(0);
        HANDLE hBad = CreateActCtxW(&bac);
        CHECK(hBad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SXS_CANT_GEN_ACTCTX,
              "H20-S1-42(R1#3): non-PE MZ with large e_lfanew got h=%p gle=%lu", hBad, GetLastError());
        if (hBad != INVALID_HANDLE_VALUE) ReleaseActCtx(hBad);
        DeleteFileW(bad_man);
        DeleteFileW(bad_dll);
    }

    DeleteFileW(man_path);
    DeleteFileW(dll_path);
    RemoveDirectoryW(dir);
}

/* ========================================================================= */
/* 4. H20-S1-43: ssdp_upnp.h >256 KiB UPnP XML response + <4 KiB stack       */
/* ========================================================================= */
static const GUID CLSID_UPnPDeviceFinder_ = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7, 0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const GUID IID_IUPnPDeviceFinder_  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9, 0x18,0x60,0x0a,0x53,0x9b,0x10 } };

typedef struct IUPnPServices_ IUPnPServices_;
typedef struct IUPnPServicesVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPServices_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPServices_ *);
    ULONG   (WINAPI *Release)(IUPnPServices_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPServices_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPServices_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPServices_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPServices_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(IUPnPServices_ *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IUPnPServices_ *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IUPnPServices_ *, BSTR, void **);
} IUPnPServicesVtbl_;
struct IUPnPServices_ { const IUPnPServicesVtbl_ *lpVtbl; };

typedef struct IUPnPDevices_ IUPnPDevices_;
typedef struct IUPnPDevice_ IUPnPDevice_;
typedef struct IUPnPDeviceVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPDevice_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDevice_ *);
    ULONG   (WINAPI *Release)(IUPnPDevice_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDevice_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDevice_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDevice_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDevice_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_IsRootDevice)(IUPnPDevice_ *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_RootDevice)(IUPnPDevice_ *, IUPnPDevice_ **);
    HRESULT (WINAPI *get_ParentDevice)(IUPnPDevice_ *, IUPnPDevice_ **);
    HRESULT (WINAPI *get_HasChildren)(IUPnPDevice_ *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Children)(IUPnPDevice_ *, IUPnPDevices_ **);
    HRESULT (WINAPI *get_UniqueDeviceName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_FriendlyName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_Type)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_PresentationURL)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ManufacturerName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ManufacturerURL)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ModelName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ModelNumber)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_Description)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ModelURL)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_UPC)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_SerialNumber)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *IconURL)(IUPnPDevice_ *, BSTR, LONG, LONG, LONG, BSTR *);
    HRESULT (WINAPI *get_Services)(IUPnPDevice_ *, IUPnPServices_ **);
} IUPnPDeviceVtbl_;
struct IUPnPDevice_ { const IUPnPDeviceVtbl_ *lpVtbl; };

typedef struct IUPnPDevicesVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPDevices_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDevices_ *);
    ULONG   (WINAPI *Release)(IUPnPDevices_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDevices_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDevices_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDevices_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDevices_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(IUPnPDevices_ *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IUPnPDevices_ *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IUPnPDevices_ *, BSTR, IUPnPDevice_ **);
} IUPnPDevicesVtbl_;
struct IUPnPDevices_ { const IUPnPDevicesVtbl_ *lpVtbl; };

typedef struct IUPnPDeviceFinder_ IUPnPDeviceFinder_;
typedef struct IUPnPDeviceFinderVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPDeviceFinder_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDeviceFinder_ *);
    ULONG   (WINAPI *Release)(IUPnPDeviceFinder_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDeviceFinder_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDeviceFinder_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDeviceFinder_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDeviceFinder_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *FindByType)(IUPnPDeviceFinder_ *, BSTR, DWORD, IUPnPDevices_ **);
    HRESULT (WINAPI *CreateAsyncFind)(IUPnPDeviceFinder_ *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(IUPnPDeviceFinder_ *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(IUPnPDeviceFinder_ *, LONG);
    HRESULT (WINAPI *FindByUDN)(IUPnPDeviceFinder_ *, BSTR, IUPnPDevice_ **);
} IUPnPDeviceFinderVtbl_;
struct IUPnPDeviceFinder_ { const IUPnPDeviceFinderVtbl_ *lpVtbl; };

typedef struct {
    SOCKET udp_sock;
    SOCKET tcp_sock;
    WORD udp_port;
    WORD tcp_port;
    volatile LONG stop;
    char *big_xml;
    int big_xml_len;
} BigUpnpServer;

static DWORD WINAPI upnp_ssdp_srv(void *arg)
{
    BigUpnpServer *s = (BigUpnpServer *)arg;
    char buf[2048];
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(s->udp_sock, &rfds);
        struct timeval tv = { 0, 30000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in from; int flen = (int)sizeof(from);
        int n = recvfrom(s->udp_sock, buf, (int)sizeof(buf) - 1, 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) continue;
        buf[n] = '\0';
        if (!strstr(buf, "M-SEARCH")) continue;
        char resp[512];
        int rn = snprintf(resp, sizeof(resp),
            "HTTP/1.1 200 OK\r\n"
            "LOCATION: http://127.0.0.1:%u/big.xml\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            "USN: uuid:h20-big-upnp::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            (unsigned)s->tcp_port);
        sendto(s->udp_sock, resp, rn, 0, (struct sockaddr *)&from, flen);
    }
    return 0;
}

static DWORD WINAPI upnp_http_srv(void *arg)
{
    BigUpnpServer *s = (BigUpnpServer *)arg;
    char req[2048];
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(s->tcp_sock, &rfds);
        struct timeval tv = { 0, 30000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->tcp_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        recv(c, req, sizeof(req) - 1, 0);
        char hdr[256];
        int hn = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
            s->big_xml_len);
        send(c, hdr, hn, 0);
        int sent = 0;
        while (sent < s->big_xml_len) {
            int n = send(c, s->big_xml + sent, s->big_xml_len - sent, 0);
            if (n <= 0) break;
            sent += n;
        }
        closesocket(c);
    }
    return 0;
}

static void test_h20_s1_43_ssdp_upnp(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup"); return; }

    BigUpnpServer srv = { INVALID_SOCKET, INVALID_SOCKET, 0, 0, 0, NULL, 0 };
    srv.udp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    srv.tcp_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int slen = (int)sizeof(sa);
    bind(srv.udp_sock, (struct sockaddr *)&sa, slen);
    getsockname(srv.udp_sock, (struct sockaddr *)&sa, &slen);
    srv.udp_port = ntohs(sa.sin_port);

    sa.sin_port = 0;
    bind(srv.tcp_sock, (struct sockaddr *)&sa, slen);
    listen(srv.tcp_sock, 4);
    getsockname(srv.tcp_sock, (struct sockaddr *)&sa, &slen);
    srv.tcp_port = ntohs(sa.sin_port);

    /* Build >256 KiB (300 KiB) XML description with <serviceList> AFTER byte 270000 */
    const int pad_len = 270000;
    srv.big_xml = (char *)malloc((size_t)pad_len + 2048u);
    CHECK(srv.big_xml != NULL, "H20-S1-43: malloc xml");
    if (srv.big_xml) {
        int pos = snprintf(srv.big_xml, 512,
            "<?xml version=\"1.0\"?><root><device>"
            "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
            "<friendlyName>H20BigRouter</friendlyName>"
            "<UDN>uuid:h20-big-upnp</UDN><!--");
        memset(srv.big_xml + pos, 'P', (size_t)pad_len);
        pos += pad_len;
        pos += snprintf(srv.big_xml + pos, 1024,
            "--><serviceList><service>"
            "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
            "<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>"
            "<controlURL>/ctl/IPConn</controlURL>"
            "</service></serviceList></device></root>");
        srv.big_xml_len = pos;

        char pbuf[32];
        snprintf(pbuf, sizeof(pbuf), "%u", (unsigned)srv.udp_port);
        SetEnvironmentVariableA("TITANIA_TEST_SSDP_PORT", pbuf);

        HANDLE hUdp = CreateThread(NULL, 0, upnp_ssdp_srv, &srv, 0, NULL);
        HANDLE hTcp = CreateThread(NULL, 0, upnp_http_srv, &srv, 0, NULL);

        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        IUPnPDeviceFinder_ *finder = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_UPnPDeviceFinder_, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IUPnPDeviceFinder_, (void **)&finder);
        CHECK(SUCCEEDED(hr) && finder != NULL, "H20-S1-43: CoCreateInstance(UPnPDeviceFinder) hr=%#lx", (unsigned long)hr);
        if (finder) {
            BSTR btype = SysAllocString(L"urn:schemas-upnp-org:device:InternetGatewayDevice:1");
            IUPnPDevices_ *devs = NULL;
            hr = finder->lpVtbl->FindByType(finder, btype, 0, &devs);
            LONG count = 0;
            if (SUCCEEDED(hr) && devs) devs->lpVtbl->get_Count(devs, &count);
            CHECK(SUCCEEDED(hr) && devs && count >= 1,
                  "H20-S1-43: FindByType(>256KiB XML) hr=%#lx count=%ld", (unsigned long)hr, count);
            if (devs && count >= 1) {
                BSTR budn = SysAllocString(L"uuid:h20-big-upnp");
                IUPnPDevice_ *dev = NULL;
                hr = devs->lpVtbl->get_Item(devs, budn, &dev);
                LONG scount = 0;
                if (SUCCEEDED(hr) && dev) {
                    IUPnPServices_ *svcs = NULL;
                    if (SUCCEEDED(dev->lpVtbl->get_Services(dev, &svcs)) && svcs) {
                        svcs->lpVtbl->get_Count(svcs, &scount);
                        svcs->lpVtbl->Release(svcs);
                    }
                    dev->lpVtbl->Release(dev);
                }
                CHECK(scount >= 1,
                      "H20-S1-43: >256KiB XML serviceList truncated! scount=%ld (want >=1)", scount);
                SysFreeString(budn);
            }
            if (devs) devs->lpVtbl->Release(devs);
            SysFreeString(btype);
            finder->lpVtbl->Release(finder);
        }
        CoUninitialize();

        InterlockedExchange(&srv.stop, 1);
        WaitForSingleObject(hUdp, 3000);
        WaitForSingleObject(hTcp, 3000);
        CloseHandle(hUdp);
        CloseHandle(hTcp);
        SetEnvironmentVariableA("TITANIA_TEST_SSDP_PORT", NULL);
        free(srv.big_xml);
    }
    closesocket(srv.udp_sock);
    closesocket(srv.tcp_sock);
    WSACleanup();
}

/* ========================================================================= */
/* 5. Guest stack <4 KiB guard-page tests (H20-S1-12/14/15/20/41)            */
/* ========================================================================= */
#define STACK_LIMIT ((ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit)
typedef DWORD (*probe_fn)(void *);
struct stk_wrap { probe_fn fn; void *arg; SIZE_T grown; };

static __attribute__((noinline)) DWORD call_near_limit(struct stk_wrap *w)
{
    volatile char pad[256];
    pad[0] = 1;
    ULONG_PTR sp = (ULONG_PTR)&pad[0];
    ULONG_PTR lim = STACK_LIMIT;
    if (sp > lim + 512) return call_near_limit(w);
    ULONG_PTR before = STACK_LIMIT;
    DWORD rc = w->fn(w->arg);
    ULONG_PTR after = STACK_LIMIT;
    w->grown = (before > after) ? (SIZE_T)(before - after) : 0;
    return rc;
}

static DWORD WINAPI stk_thr(void *p) { return call_near_limit((struct stk_wrap *)p); }

static void run_4k_thread(probe_fn fn, void *arg, const char *name)
{
    struct stk_wrap w = { fn, arg, (SIZE_T)-1 };
    HANDLE h = CreateThread(NULL, 4096, stk_thr, &w, 0, NULL);
    CHECK(h != NULL, "%s: CreateThread failed (%lu)", name, GetLastError());
    if (!h) return;
    DWORD wr = WaitForSingleObject(h, 15000);
    DWORD code = 0xDEADu;
    CHECK(wr == WAIT_OBJECT_0 && GetExitCodeThread(h, &code) && code == 0,
          "%s: wait=%lu exit=%#lx", name, wr, code);
    CloseHandle(h);
}

typedef struct {
    HMODULE ntdll;
    WCHAR nt_file[MAX_PATH + 16];
    WCHAR nt_del[MAX_PATH + 16];
    WCHAR fake_exe[MAX_PATH + 16];
} StackCtx;

static DWORD probe_ntdll_file_md5(void *arg)
{
    StackCtx *c = (StackCtx *)arg;
    pfn_NtQueryAttributesFile qaf = (pfn_NtQueryAttributesFile)(void *)GetProcAddress(c->ntdll, "NtQueryAttributesFile");
    pfn_NtQueryFullAttributesFile qfaf = (pfn_NtQueryFullAttributesFile)(void *)GetProcAddress(c->ntdll, "NtQueryFullAttributesFile");
    pfn_NtQueryInformationByName qibn = (pfn_NtQueryInformationByName)(void *)GetProcAddress(c->ntdll, "NtQueryInformationByName");
    pfn_NtDeleteFile ndf = (pfn_NtDeleteFile)(void *)GetProcAddress(c->ntdll, "NtDeleteFile");
    pfn_MD5Init mi = (pfn_MD5Init)(void *)GetProcAddress(c->ntdll, "MD5Init");
    pfn_MD5Update mu = (pfn_MD5Update)(void *)GetProcAddress(c->ntdll, "MD5Update");
    pfn_MD5Final mf = (pfn_MD5Final)(void *)GetProcAddress(c->ntdll, "MD5Final");
    if (!qaf || !qfaf || !qibn || !ndf || !mi || !mu || !mf) return 1;

    UNICODE_STRING_ us = { (USHORT)(wcslen(c->nt_file) * 2), (USHORT)((wcslen(c->nt_file) + 1) * 2), c->nt_file };
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
    BYTE info[96];
    IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
    if (qaf(&oa, info) != ST_SUCCESS) return 2;
    if (qfaf(&oa, info) != ST_SUCCESS) return 3;
    if (qibn(&oa, &iosb, info, sizeof(info), 68) != ST_SUCCESS) return 4;

    UNICODE_STRING_ dus = { (USHORT)(wcslen(c->nt_del) * 2), (USHORT)((wcslen(c->nt_del) + 1) * 2), c->nt_del };
    OBJECT_ATTRIBUTES_ doa = { sizeof(doa), NULL, &dus, 0x40, NULL, NULL };
    if (ndf(&doa) != ST_SUCCESS) return 5;

    MD5_CTX_ ctx;
    static const unsigned char msg[32] = "hello-h20-s1-15-md5-stack-check";
    mi(&ctx);
    mu(&ctx, msg, sizeof(msg) - 1);
    mf(&ctx);
    return 0;
}

static DWORD probe_rxact_sysinfo_topo_ac(void *arg)
{
    StackCtx *c = (StackCtx *)arg;
    pfn_NtQuerySystemInformation qsi = (pfn_NtQuerySystemInformation)(void *)GetProcAddress(c->ntdll, "NtQuerySystemInformation");
    pfn_RtlInitializeRXact rinit = (pfn_RtlInitializeRXact)(void *)GetProcAddress(c->ntdll, "RtlInitializeRXact");
    pfn_RtlStartRXact rstart = (pfn_RtlStartRXact)(void *)GetProcAddress(c->ntdll, "RtlStartRXact");
    pfn_RtlAddActionToRXact radd = (pfn_RtlAddActionToRXact)(void *)GetProcAddress(c->ntdll, "RtlAddActionToRXact");
    pfn_RtlAbortRXact rabort = (pfn_RtlAbortRXact)(void *)GetProcAddress(c->ntdll, "RtlAbortRXact");

    /* H20-S1-14: SystemModuleInformationEx (77) calls kmod_checksum */
    if (qsi) {
        ULONG ret = 0;
        qsi(77, NULL, 0, &ret);
        if (ret > 0) {
            void *b = HeapAlloc(GetProcessHeap(), 0, ret);
            if (b) { qsi(77, b, ret, &ret); HeapFree(GetProcessHeap(), 0, b); }
        }
    }
    /* H20-S1-20: GetLogicalProcessorInformationEx */
    DWORD lpi_len = 0;
    GetLogicalProcessorInformationEx(RelationAll, NULL, &lpi_len);
    if (lpi_len > 0) {
        void *b = HeapAlloc(GetProcessHeap(), 0, lpi_len);
        if (b) { GetLogicalProcessorInformationEx(RelationAll, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)b, &lpi_len); HeapFree(GetProcessHeap(), 0, b); }
    }
    /* H20-S1-12: rxact_add_common */
    if (rinit && rstart && radd && rabort) {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H20S1C_RX", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            void *rx = NULL;
            if (rinit(hk, FALSE, &rx) == ST_SUCCESS && rx) {
                if (rstart(rx) == ST_SUCCESS) {
                    UNICODE_STRING_ sk = { 6, 8, (WCHAR *)L"Sub" };
                    static const BYTE payload[64] = { 1, 2, 3, 4 };
                    radd(rx, 2 /* SET_VALUE */, &sk, REG_BINARY, payload, sizeof(payload));
                    rabort(rx);
                }
            }
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H20S1C_RX");
        }
    }
    /* H20-S1-41: CreateProcessW invokes tt_anticheat_launcher */
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    CreateProcessW(c->fake_exe, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    return 0;
}

static void test_stack_frames(HMODULE ntdll)
{
    WCHAR tmp[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(f1, L"%sh20_s1c_q_%lu.tmp", tmp, GetCurrentProcessId());
    wsprintfW(f2, L"%sh20_s1c_d_%lu.tmp", tmp, GetCurrentProcessId());
    HANDLE h1 = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    HANDLE h2 = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

    StackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ntdll = ntdll;
    wsprintfW(ctx.nt_file, L"\\??\\%s", f1);
    wsprintfW(ctx.nt_del,  L"\\??\\%s", f2);
    wsprintfW(ctx.fake_exe, L"%sh20_s1c_no_such_exe.exe", tmp);

    run_4k_thread(probe_ntdll_file_md5, &ctx, "H20-S1-15(ntdll file/md5)");
    run_4k_thread(probe_rxact_sysinfo_topo_ac, &ctx, "H20-S1-12/14/20/41(rxact/sysinfo/topo/ac)");

    DeleteFileW(f1);
    DeleteFileW(f2);
}

/* ========================================================================= */
/* 6. H20-S1-39 (crt_locale), H20-S1-40 (threadpool), H20-S1-24 (file_lock)  */
/* ========================================================================= */
static volatile LONG g_tp_timer_fired, g_tp_wait_fired, g_tq_fired;
static HANDLE g_tp_ev_timer, g_tp_ev_wait, g_tq_ev;

static void WINAPI tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER t)
{ (void)inst; (void)ctx; (void)t; InterlockedIncrement(&g_tp_timer_fired); SetEvent(g_tp_ev_timer); }

static void WINAPI tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT w, TP_WAIT_RESULT res)
{ (void)inst; (void)ctx; (void)w; (void)res; InterlockedIncrement(&g_tp_wait_fired); SetEvent(g_tp_ev_wait); }

static void WINAPI tq_cb(PVOID ctx, BOOLEAN fired)
{ (void)ctx; (void)fired; InterlockedIncrement(&g_tq_fired); SetEvent(g_tq_ev); }

static void test_locale_tp_lock(void)
{
    /* H20-S1-39: high-bit bytes in BCP-47-like setlocale strings */
    HMODULE hUcrt = LoadLibraryA("ucrtbase.dll");
    if (hUcrt) {
        pfn_setlocale sl = (pfn_setlocale)(void *)GetProcAddress(hUcrt, "setlocale");
        CHECK(sl != NULL, "H20-S1-39: ucrtbase!setlocale missing");
        if (sl) {
            CHECK(sl(0, "en-\x80\xff") == NULL, "H20-S1-39: high-bit BCP-47 must fail cleanly");
            CHECK(sl(0, "C") != NULL, "H20-S1-39: setlocale(C) must succeed");
        }
    }

    /* H20-S1-40: threadpool timer, wait, and WT_EXECUTEINTIMERTHREAD */
    g_tp_ev_timer = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tp_ev_wait  = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tq_ev       = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hTrig  = CreateEventW(NULL, TRUE, TRUE, NULL);

    PTP_TIMER t = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    CHECK(t != NULL, "H20-S1-40: CreateThreadpoolTimer");
    if (t) {
        FILETIME ft;
        LONGLONG rel = -10000LL; /* 1 ms */
        ft.dwLowDateTime = (DWORD)rel; ft.dwHighDateTime = (DWORD)(rel >> 32);
        SetThreadpoolTimer(t, &ft, 0, 0);
        CHECK(WaitForSingleObject(g_tp_ev_timer, 5000) == WAIT_OBJECT_0 && g_tp_timer_fired == 1,
              "H20-S1-40: tp_timer did not fire");
        WaitForThreadpoolTimerCallbacks(t, TRUE);
        CloseThreadpoolTimer(t);
    }

    PTP_WAIT w = CreateThreadpoolWait(tp_wait_cb, NULL, NULL);
    CHECK(w != NULL, "H20-S1-40: CreateThreadpoolWait");
    if (w) {
        SetThreadpoolWait(w, hTrig, NULL);
        CHECK(WaitForSingleObject(g_tp_ev_wait, 5000) == WAIT_OBJECT_0 && g_tp_wait_fired == 1,
              "H20-S1-40: tp_wait did not fire");
        WaitForThreadpoolWaitCallbacks(w, TRUE);
        CloseThreadpoolWait(w);
    }

    HANDLE hTqTimer = NULL;
    CHECK(CreateTimerQueueTimer(&hTqTimer, NULL, tq_cb, NULL, 1, 0, 0x20 /* WT_EXECUTEINTIMERTHREAD */),
          "H20-S1-40: CreateTimerQueueTimer(WT_EXECUTEINTIMERTHREAD)");
    if (hTqTimer) {
        CHECK(WaitForSingleObject(g_tq_ev, 5000) == WAIT_OBJECT_0 && g_tq_fired == 1,
              "H20-S1-40: timer_thread_pool did not fire");
        DeleteTimerQueueTimer(NULL, hTqTimer, INVALID_HANDLE_VALUE);
    }
    CloseHandle(hTrig);
    CloseHandle(g_tp_ev_timer);
    CloseHandle(g_tp_ev_wait);
    CloseHandle(g_tq_ev);

    /* H20-S1-24: LockFileEx / UnlockFileEx smoke */
    WCHAR tmp[MAX_PATH], lp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(lp, L"%sh20_s1c_lock_%lu.tmp", tmp, GetCurrentProcessId());
    HANDLE hf = CreateFileW(lp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H20-S1-24: CreateFileW");
    if (hf != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        CHECK(LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov),
              "H20-S1-24: LockFileEx");
        CHECK(UnlockFileEx(hf, 0, 64, 0, &ov), "H20-S1-24: UnlockFileEx");
        CloseHandle(hf);
        DeleteFileW(lp);
    }
}

static void test_h20_s1_45_steam_vdf(void)
{
    /* Under fake_steam_pads.py + >65536B SteamVirtualGamepadInfo hiding 0x054C:0x0CE6,
     * verify DualSense (0x054C:0x0CE6) is hidden while Steam Virtual Gamepad (0x28DE:0x11FF) remains. */
    UINT n = 0;
    CHECK(GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST)) == 0 && n > 0,
          "H20-S1-45: GetRawInputDeviceList count=%u gle=%lu", n, GetLastError());
    RAWINPUTDEVICELIST *devs = n ? (RAWINPUTDEVICELIST *)calloc(n, sizeof(*devs)) : NULL;
    CHECK(devs != NULL, "H20-S1-45: calloc");
    if (devs) {
        UINT got = n;
        CHECK(GetRawInputDeviceList(devs, &got, sizeof(RAWINPUTDEVICELIST)) != (UINT)-1,
              "H20-S1-45: GetRawInputDeviceList list gle=%lu", GetLastError());
        int saw_ds = 0, saw_svg = 0;
        for (UINT i = 0; i < got; i++) {
            if (devs[i].dwType != RIM_TYPEHID) continue;
            RID_DEVICE_INFO info;
            memset(&info, 0, sizeof(info));
            info.cbSize = sizeof(info);
            UINT cb = sizeof(info);
            if (GetRawInputDeviceInfoA(devs[i].hDevice, RIDI_DEVICEINFO, &info, &cb) != (UINT)-1) {
                if (info.hid.dwVendorId == 0x054Cu && info.hid.dwProductId == 0x0CE6u) saw_ds = 1;
                if (info.hid.dwVendorId == 0x28DEu && info.hid.dwProductId == 0x11FFu) saw_svg = 1;
            }
        }
        CHECK(saw_svg == 1 && saw_ds == 0,
              "H20-S1-45: >65536B SteamVirtualGamepadInfo truncated! saw_svg=%d saw_ds=%d (want 1, 0)",
              saw_svg, saw_ds);
        free(devs);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--vdf") == 0) {
        test_h20_s1_45_steam_vdf();
        if (fails) {
            printf("TEST_H20_S1_CORE_C_1440 VDF FAILED (%d failures)\n", fails);
            return 1;
        }
        printf("TEST_H20_S1_CORE_C_1440 VDF OK\n");
        return 0;
    }

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll missing");
    test_h20_s1_19_codepage_k32();
    test_h20_s1_16_ntdll_caps(ntdll);
    test_h20_s1_42_actctx();
    test_h20_s1_43_ssdp_upnp();
    test_stack_frames(ntdll);
    test_locale_tp_lock();

    if (fails) {
        printf("TEST_H20_S1_CORE_C_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H20_S1_CORE_C_1440 OK\n");
    return 0;
}
