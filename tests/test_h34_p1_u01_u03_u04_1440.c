/* Regression test for Bug Hunt 34 P1 fixes:
 * - H34-UNIFY-01: stream_copy.h (OOM-safe alloc), shlwapi_ext WrapperStream & opcservices PartContentStream self/clone CopyTo
 * - H34-UNIFY-03: fwpuclnt sd_probe.h migration & wnf_validate_sd bad SD/ACL handling
 * - H34-UNIFY-04: d2d1_svg, winscard (unbounded multi-sz + bad ptr), p3_com_sat, shdocvw, sensapi, security_sd guest string probes
 * - H34-AV-03: winhttp WinHttpGetProxyResultEx & user32_msg TitaniaDmabufTest faulting pointers leave locks unlocked */
#define CINTERFACE
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

/* ---- H34-UNIFY-01: SHCreateMemStream, SHCreateStreamWrapper, OPC PartContentStream ---- */
static void test_stream_self_and_clone(IStream *s, const char *label)
{
    static const char kSeed[16] = "0123456789ABCDEF";
    LARGE_INTEGER z = { 0 }, pos2 = { 0 };
    ULARGE_INTEGER cb, rd, wr, np;
    ULONG got = 0, wrote = 0;
    char buf[64];

    CHECK(SUCCEEDED(IStream_Write(s, kSeed, 16, &wrote)) && wrote == 16, "%s initial write", label);
    CHECK(SUCCEEDED(IStream_Seek(s, z, STREAM_SEEK_SET, NULL)), "%s seek 0", label);

    /* Self CopyTo with UINT64_MAX must NOT infinite-loop or corrupt */
    cb.QuadPart = (ULONGLONG)-1;
    rd.QuadPart = wr.QuadPart = 0;
    CHECK(SUCCEEDED(IStream_CopyTo(s, s, cb, &rd, &wr)), "%s self CopyTo(UINT64_MAX)", label);
    CHECK(rd.QuadPart == 16 && wr.QuadPart == 16, "%s self CopyTo counts=%llu/%llu",
          label, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);

    /* Clone overlapping CopyTo (target behind source by 4 bytes) must copy as-if atomic read-before-write */
    IStream *clone = NULL;
    CHECK(SUCCEEDED(IStream_Clone(s, &clone)) && clone != NULL, "%s Clone", label);
    if (clone) {
        CHECK(SUCCEEDED(IStream_Seek(s, z, STREAM_SEEK_SET, NULL)), "%s src seek 0", label);
        pos2.QuadPart = 4;
        CHECK(SUCCEEDED(IStream_Seek(clone, pos2, STREAM_SEEK_SET, NULL)), "%s clone seek 4", label);
        cb.QuadPart = 16;
        rd.QuadPart = wr.QuadPart = 0;
        CHECK(SUCCEEDED(IStream_CopyTo(s, clone, cb, &rd, &wr)), "%s clone overlap CopyTo", label);
        CHECK(rd.QuadPart == 16 && wr.QuadPart == 16, "%s clone overlap counts=%llu/%llu",
              label, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);

        CHECK(SUCCEEDED(IStream_Seek(clone, z, STREAM_SEEK_SET, &np)), "%s verify seek 0", label);
        memset(buf, 0, sizeof buf);
        CHECK(SUCCEEDED(IStream_Read(clone, buf, 20, &got)) && got == 20, "%s verify read got=%lu", label, (unsigned long)got);
        CHECK(memcmp(buf, "0123", 4) == 0 && memcmp(buf + 4, kSeed, 16) == 0,
              "%s clone overlap preserved bytes", label);
        IStream_Release(clone);
    }
}

static void test_unify01(void *bad, void *ro_page)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(shlw != NULL, "load shlwapi.dll");
    if (shlw) {
        typedef IStream *(WINAPI *mem_fn)(const BYTE *, UINT);
        typedef HRESULT (WINAPI *wrap_fn)(BYTE *, DWORD, DWORD, IStream **);
        mem_fn pMem = (mem_fn)GetProcAddress(shlw, "SHCreateMemStream");
        wrap_fn pWrap = (wrap_fn)GetProcAddress(shlw, "SHCreateStreamWrapper");
        CHECK(pMem != NULL && pWrap != NULL, "shlwapi stream exports");
        if (pMem) {
            IStream *ms = pMem(NULL, 0);
            CHECK(ms != NULL, "SHCreateMemStream");
            if (ms) {
                test_stream_self_and_clone(ms, "SHCreateMemStream");
                /* Exercise >64 KiB tt_copy_in_stream path on clone */
                IStream *cl = NULL;
                BYTE *big = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 70000);
                if (big && SUCCEEDED(IStream_Clone(ms, &cl)) && cl) {
                    for (int i = 0; i < 70000; i++) big[i] = (BYTE)(i * 31 + 7);
                    LARGE_INTEGER z = { 0 }, o2 = { 0 };
                    ULARGE_INTEGER cb, rd, wr;
                    ULONG w = 0, r = 0;
                    IStream_Seek(ms, z, STREAM_SEEK_SET, NULL);
                    IStream_Write(ms, big, 70000, &w);
                    IStream_Seek(ms, z, STREAM_SEEK_SET, NULL);
                    o2.QuadPart = 1024;
                    IStream_Seek(cl, o2, STREAM_SEEK_SET, NULL);
                    cb.QuadPart = 70000;
                    CHECK(SUCCEEDED(IStream_CopyTo(ms, cl, cb, &rd, &wr)) && rd.QuadPart == 70000 && wr.QuadPart == 70000,
                          "SHCreateMemStream >64KiB clone CopyTo");
                    BYTE *ver = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 70000);
                    if (ver) {
                        IStream_Seek(cl, o2, STREAM_SEEK_SET, NULL);
                        IStream_Read(cl, ver, 70000, &r);
                        CHECK(r == 70000 && memcmp(ver, big, 70000) == 0, "SHCreateMemStream >64KiB clone data intact");
                        HeapFree(GetProcessHeap(), 0, ver);
                    }
                    IStream_Release(cl);
                }
                if (big) HeapFree(GetProcessHeap(), 0, big);
                IStream_Release(ms);
            }
        }
        if (pWrap) {
            IStream *ws = NULL;
            CHECK(SUCCEEDED(pWrap(NULL, 0, 0, &ws)) && ws != NULL, "SHCreateStreamWrapper");
            if (ws) {
                void *qi_out = NULL;
                CHECK(IStream_QueryInterface(ws, &IID_IStream, (void **)ro_page) == E_POINTER,
                      "WrapperStream::QI ro out -> E_POINTER");
                CHECK(IStream_QueryInterface(ws, (const IID *)bad, &qi_out) == E_INVALIDARG,
                      "WrapperStream::QI noacc riid -> E_INVALIDARG");
                test_stream_self_and_clone(ws, "SHCreateStreamWrapper");
                IStream_Release(ws);
            }
        }
    }

    /* OPC PartContentStream via CoCreateInstance(CLSID_OpcFactory) */
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *coinit_fn)(void *, DWORD);
        typedef HRESULT (WINAPI *cocreate_fn)(const GUID *, void *, DWORD, const GUID *, void **);
        typedef void (WINAPI *couninit_fn)(void);
        coinit_fn pInit = (coinit_fn)GetProcAddress(ole, "CoInitializeEx");
        cocreate_fn pCreate = (cocreate_fn)GetProcAddress(ole, "CoCreateInstance");
        couninit_fn pUninit = (couninit_fn)GetProcAddress(ole, "CoUninitialize");
        if (pInit && pCreate && pUninit) {
            pInit(NULL, 0);
            static const GUID kClsidOpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
            static const GUID kIidOpcFactory   = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };
            void *fac = NULL;
            HRESULT hr = pCreate(&kClsidOpcFactory, NULL, 1 /* CLSCTX_INPROC_SERVER */, &kIidOpcFactory, &fac);
            CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(CLSID_OpcFactory) hr=%#lx", (unsigned long)hr);
            if (fac) {
                typedef HRESULT (WINAPI *create_uri_fn)(void *, const WCHAR *, void **);
                typedef HRESULT (WINAPI *create_pkg_fn)(void *, void **);
                typedef HRESULT (WINAPI *get_ps_fn)(void *, void **);
                typedef HRESULT (WINAPI *create_part_fn)(void *, void *, const WCHAR *, int, void **);
                typedef HRESULT (WINAPI *get_stm_fn)(void *, IStream **);
                void *pkg = NULL, *uri = NULL, *ps = NULL, *part = NULL;
                IStream *pstm = NULL;
                CHECK(SUCCEEDED(((create_pkg_fn)SLOT(fac, 6))(fac, &pkg)) && pkg, "IOpcFactory::CreatePackage");
                CHECK(SUCCEEDED(((create_uri_fn)SLOT(fac, 4))(fac, L"/part1.bin", &uri)) && uri, "IOpcFactory::CreatePartUri");
                if (pkg && uri) {
                    CHECK(SUCCEEDED(((get_ps_fn)SLOT(pkg, 3))(pkg, &ps)) && ps, "IOpcPackage::GetPartSet");
                    if (ps) {
                        CHECK(SUCCEEDED(((create_part_fn)SLOT(ps, 4))(ps, uri, L"application/octet-stream", 0, &part)) && part,
                              "IOpcPartSet::CreatePart");
                        if (part) {
                            CHECK(SUCCEEDED(((get_stm_fn)SLOT(part, 4))(part, &pstm)) && pstm, "IOpcPart::GetContentStream");
                            if (pstm) {
                                void *qi_out = NULL;
                                CHECK(IStream_QueryInterface(pstm, &IID_IStream, (void **)ro_page) == E_POINTER,
                                      "PartContentStream::QI ro out -> E_POINTER");
                                CHECK(IStream_QueryInterface(pstm, (const IID *)bad, &qi_out) == E_POINTER,
                                      "PartContentStream::QI noacc riid -> E_POINTER");
                                CHECK(IStream_QueryInterface(pstm, &IID_IStream, &qi_out) == S_OK && qi_out == pstm,
                                      "PartContentStream::QI valid IID_IStream");
                                if (qi_out) IUnknown_Release((IUnknown *)qi_out);
                                test_stream_self_and_clone(pstm, "OpcPartContentStream");
                                IStream_Release(pstm);
                            }
                            IUnknown_Release((IUnknown *)part);
                        }
                        IUnknown_Release((IUnknown *)ps);
                    }
                }
                if (uri) IUnknown_Release((IUnknown *)uri);
                if (pkg) IUnknown_Release((IUnknown *)pkg);
                IUnknown_Release((IUnknown *)fac);
            }
            pUninit();
        }
    }
}

/* ---- H34-UNIFY-03: fwpuclnt & wnf bad SD / ACL pointers ---- */
typedef struct {
    WCHAR *name;
    WCHAR *description;
} FWPM_DISPLAY_DATA0_T;

typedef struct {
    UINT32 size;
    BYTE *data;
} FWP_BYTE_BLOB_T;

typedef struct {
    GUID providerKey;
    FWPM_DISPLAY_DATA0_T displayData;
    UINT32 flags;
    FWP_BYTE_BLOB_T providerData;
    WCHAR *serviceName;
} FWPM_PROVIDER0_T;

static void test_unify03(void *bad)
{
    HMODULE fwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(fwp != NULL, "load fwpuclnt.dll");
    if (fwp) {
        typedef DWORD (WINAPI *open_fn)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *add_fn)(HANDLE, const FWPM_PROVIDER0_T *, void *);
        typedef DWORD (WINAPI *close_fn)(HANDLE);
        open_fn pOpen = (open_fn)GetProcAddress(fwp, "FwpmEngineOpen0");
        add_fn pAdd = (add_fn)GetProcAddress(fwp, "FwpmProviderAdd0");
        close_fn pClose = (close_fn)GetProcAddress(fwp, "FwpmEngineClose0");
        CHECK(pOpen && pAdd && pClose, "fwpuclnt exports");
        if (pOpen && pAdd && pClose) {
            HANDLE eng = NULL;
            CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng, "FwpmEngineOpen0");
            if (eng) {
                FWPM_PROVIDER0_T prov;
                memset(&prov, 0, sizeof prov);
                prov.providerKey.Data1 = 0x14403403u;
                prov.displayData.name = (WCHAR *)L"H34Prov";

                /* Unmapped SD pointer -> ERROR_INVALID_SECURITY_DESCR (1338) */
                CHECK(pAdd(eng, &prov, bad) == 1338u, "FwpmProviderAdd0 unmapped SD -> 1338");

                /* Self-relative SD with wrapping OOB owner offset -> 1338 */
                BYTE bad_rel_sd[20];
                memset(bad_rel_sd, 0, sizeof bad_rel_sd);
                bad_rel_sd[0] = 1; /* Revision */
                bad_rel_sd[2] = 0x00; bad_rel_sd[3] = 0x80; /* SE_SELF_RELATIVE */
                *(DWORD *)(bad_rel_sd + 4) = 0xFFFFFFF0u; /* wrapping Owner offset */
                CHECK(pAdd(eng, &prov, bad_rel_sd) == 1338u, "FwpmProviderAdd0 wrapping rel SD -> 1338");

                /* Absolute SD with unmapped Owner SID -> 1338 */
                SECURITY_DESCRIPTOR abs_sd;
                InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
                abs_sd.Owner = bad;
                CHECK(pAdd(eng, &prov, &abs_sd) == 1338u, "FwpmProviderAdd0 bad abs Owner -> 1338");

                /* Valid empty absolute SD -> succeeds */
                InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
                CHECK(pAdd(eng, &prov, &abs_sd) == 0, "FwpmProviderAdd0 valid SD");
                pClose(eng);
            }
        }
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll");
    if (nt) {
        typedef LONG (WINAPI *wnf_create_fn)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
        wnf_create_fn pCreateWnf = (wnf_create_fn)GetProcAddress(nt, "NtCreateWnfStateName");
        CHECK(pCreateWnf != NULL, "NtCreateWnfStateName");
        if (pCreateWnf) {
            uint64_t st_name = 0;
            LONG st = pCreateWnf(&st_name, 3 /* Temporary */, 0 /* System */, FALSE, NULL, 64, bad);
            CHECK(st == (LONG)0xC0000005u, "NtCreateWnfStateName unmapped SD -> STATUS_ACCESS_VIOLATION (got %#lx)", (unsigned long)st);

            SECURITY_DESCRIPTOR sd;
            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
            sd.Control |= SE_DACL_PRESENT;
            sd.Dacl = (PACL)bad;
            st = pCreateWnf(&st_name, 3, 0, FALSE, NULL, 64, &sd);
            CHECK(st == (LONG)0xC0000005u, "NtCreateWnfStateName unmapped DACL -> STATUS_ACCESS_VIOLATION (got %#lx)", (unsigned long)st);

            BYTE bad_acl[8] = { 2, 0, 4, 0, 0, 0, 0, 0 }; /* AclSize < 8 */
            sd.Dacl = (PACL)bad_acl;
            st = pCreateWnf(&st_name, 3, 0, FALSE, NULL, 64, &sd);
            CHECK(st == (LONG)0xC0000077u, "NtCreateWnfStateName bad ACL -> STATUS_INVALID_ACL (got %#lx)", (unsigned long)st);

            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
            st = pCreateWnf(&st_name, 3, 0, FALSE, NULL, 64, &sd);
            CHECK(st == 0 && st_name != 0, "NtCreateWnfStateName valid SD -> STATUS_SUCCESS (got %#lx)", (unsigned long)st);
        }
    }
}

/* ---- H34-UNIFY-04: winscard, p3_com_sat, shdocvw, sensapi, security_sd, d2d1_svg ---- */
static void test_unify04(void *bad)
{
    /* 1. winscard: bad multi-string pointers + >4096-char multi-string (no artificial cap) */
    HMODULE sc = LoadLibraryA("winscard.dll");
    CHECK(sc != NULL, "load winscard.dll");
    if (sc) {
        typedef LONG (WINAPI *est_fn)(DWORD, LPCVOID, LPCVOID, ULONG_PTR *);
        typedef LONG (WINAPI *rel_fn)(ULONG_PTR);
        typedef LONG (WINAPI *lra_fn)(ULONG_PTR, LPCSTR, LPSTR, DWORD *);
        typedef LONG (WINAPI *lrw_fn)(ULONG_PTR, LPCWSTR, LPWSTR, DWORD *);
        est_fn pEst = (est_fn)GetProcAddress(sc, "SCardEstablishContext");
        rel_fn pRel = (rel_fn)GetProcAddress(sc, "SCardReleaseContext");
        lra_fn pListA = (lra_fn)GetProcAddress(sc, "SCardListReadersA");
        lrw_fn pListW = (lrw_fn)GetProcAddress(sc, "SCardListReadersW");
        CHECK(pEst && pRel && pListA && pListW, "winscard exports");
        if (pEst && pRel && pListA && pListW) {
            ULONG_PTR ctx = 0;
            CHECK(pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx) == 0, "SCardEstablishContext");
            DWORD ch = 0;
            CHECK(pListA(ctx, (LPCSTR)bad, NULL, &ch) == (LONG)0x80100004u /* SCARD_E_INVALID_PARAMETER */,
                  "SCardListReadersA bad mszGroups");
            CHECK(pListW(ctx, (LPCWSTR)bad, NULL, &ch) == (LONG)0x80100004u,
                  "SCardListReadersW bad mszGroups");

            /* >4096-char multi-string must NOT fail with SCARD_E_INVALID_PARAMETER */
            char *long_a = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 5002);
            WCHAR *long_w = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 5002 * sizeof(WCHAR));
            if (long_a && long_w) {
                memset(long_a, 'G', 5000);
                for (int i = 0; i < 5000; i++) long_w[i] = L'G';
                LONG ra = pListA(ctx, long_a, NULL, &ch);
                LONG rw = pListW(ctx, long_w, NULL, &ch);
                CHECK(ra != (LONG)0x80100004u, "SCardListReadersA >4096 group not capped (rc=%#lx)", (unsigned long)ra);
                CHECK(rw != (LONG)0x80100004u, "SCardListReadersW >4096 group not capped (rc=%#lx)", (unsigned long)rw);
            }
            if (long_a) HeapFree(GetProcessHeap(), 0, long_a);
            if (long_w) HeapFree(GetProcessHeap(), 0, long_w);
            pRel(ctx);
        }
    }

    /* 2. p3_com_sat: wintypes RoIsApiContractPresent + rometadata MetaDataGetDispenser */
    HMODULE wt = LoadLibraryA("wintypes.dll");
    if (wt) {
        typedef HRESULT (WINAPI *ro_contract_fn)(const WCHAR *, UINT16, UINT16, BOOL *);
        ro_contract_fn pRo = (ro_contract_fn)GetProcAddress(wt, "RoIsApiContractPresent");
        CHECK(pRo != NULL, "RoIsApiContractPresent export");
        if (pRo) {
            BOOL pres = TRUE;
            CHECK(pRo((const WCHAR *)bad, 1, 0, &pres) == E_INVALIDARG, "RoIsApiContractPresent bad name");
            CHECK(pRo(L"Windows.Foundation.UniversalApiContract", 1, 0, &pres) == S_OK && pres == TRUE,
                  "RoIsApiContractPresent valid");
            WCHAR long_contract[602];
            for (int i = 0; i < 600; i++) long_contract[i] = L'A';
            long_contract[600] = 0;
            pres = TRUE;
            CHECK(pRo(long_contract, 1, 0, &pres) == S_OK && pres == FALSE,
                  "RoIsApiContractPresent >511-char contract returns S_OK + FALSE");
        }
    }

    /* 3. shdocvw: DoFileDownload, DoOrganizeFavDlgA/W, InternetShortcut WriteMultiple/SaveCompleted/SetURL/SetDescription */
    HMODULE shd = LoadLibraryA("shdocvw.dll");
    CHECK(shd != NULL, "load shdocvw.dll");
    if (shd) {
        typedef BOOL (WINAPI *dfd_fn)(LPWSTR);
        typedef BOOL (WINAPI *favw_fn)(HWND, LPCWSTR);
        typedef BOOL (WINAPI *fava_fn)(HWND, LPCSTR);
        dfd_fn pDfd = (dfd_fn)GetProcAddress(shd, "DoFileDownload");
        favw_fn pFavW = (favw_fn)GetProcAddress(shd, "DoOrganizeFavDlgW");
        fava_fn pFavA = (fava_fn)GetProcAddress(shd, "DoOrganizeFavDlg");
        if (pDfd) CHECK(pDfd((LPWSTR)bad) == FALSE, "DoFileDownload bad ptr");
        if (pFavW) CHECK(pFavW(NULL, (LPCWSTR)bad) == FALSE, "DoOrganizeFavDlgW bad ptr");
        if (pFavA) CHECK(pFavA(NULL, (LPCSTR)bad) == FALSE, "DoOrganizeFavDlgA bad ptr");
    }
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *coinit_fn)(void *, DWORD);
        typedef HRESULT (WINAPI *cocreate_fn)(const GUID *, void *, DWORD, const GUID *, void **);
        typedef void (WINAPI *couninit_fn)(void);
        typedef void (WINAPI *cofree_fn)(void *);
        coinit_fn pInit = (coinit_fn)GetProcAddress(ole, "CoInitializeEx");
        cocreate_fn pCreate = (cocreate_fn)GetProcAddress(ole, "CoCreateInstance");
        couninit_fn pUninit = (couninit_fn)GetProcAddress(ole, "CoUninitialize");
        cofree_fn pFree = (cofree_fn)GetProcAddress(ole, "CoTaskMemFree");
        if (pInit && pCreate && pUninit && pFree) {
            pInit(NULL, 0);
            static const GUID kClsidIS = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } };
            static const GUID kIidUrlW = { 0xcabb0da0, 0xda57, 0x11cf, { 0x99, 0x74, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x62 } };
            static const GUID kIidPF   = { 0x0000010b, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            static const GUID kIidPSS  = { 0x0000013a, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            static const GUID kFmtInt  = { 0x000214a0, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            void *urlw = NULL;
            if (SUCCEEDED(pCreate(&kClsidIS, NULL, 1, &kIidUrlW, &urlw)) && urlw) {
                typedef HRESULT (WINAPI *seturl_fn)(void *, LPCWSTR, DWORD);
                typedef HRESULT (WINAPI *geturl_fn)(void *, LPWSTR *);
                CHECK(((seturl_fn)SLOT(urlw, 3))(urlw, (LPCWSTR)bad, 0) == E_INVALIDARG, "InternetShortcut::SetURL bad ptr");
                void *pf = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)urlw, &kIidPF, &pf)) && pf) {
                    typedef HRESULT (WINAPI *savecomp_fn)(void *, LPCWSTR);
                    /* SaveCompleted is slot 7 on IPersistFile */
                    CHECK(((savecomp_fn)SLOT(pf, 7))(pf, (LPCWSTR)bad) == E_INVALIDARG, "IPersistFile::SaveCompleted bad ptr");
                    IUnknown_Release((IUnknown *)pf);
                }
                void *pss = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)urlw, &kIidPSS, &pss)) && pss) {
                    typedef HRESULT (WINAPI *openps_fn)(void *, const GUID *, DWORD, void **);
                    void *pstg = NULL;
                    if (SUCCEEDED(((openps_fn)SLOT(pss, 4))(pss, &kFmtInt, 2 /* STGM_READWRITE */, &pstg)) && pstg) {
                        typedef HRESULT (WINAPI *wm_fn)(void *, ULONG, const PROPSPEC *, const PROPVARIANT *, PROPID);
                        PROPSPEC sp;
                        PROPVARIANT pv;
                        memset(&sp, 0, sizeof sp);
                        memset(&pv, 0, sizeof pv);
                        sp.ulKind = PRSPEC_PROPID;
                        sp.propid = 2; /* PID_IS_URL */
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = (LPWSTR)bad;
                        CHECK(((wm_fn)SLOT(pstg, 4))(pstg, 1, &sp, &pv, 2) == E_INVALIDARG,
                              "IPropertyStorage::WriteMultiple bad VT_LPWSTR");
                        pv.vt = VT_LPSTR;
                        pv.pszVal = (LPSTR)bad;
                        CHECK(((wm_fn)SLOT(pstg, 4))(pstg, 1, &sp, &pv, 2) == E_INVALIDARG,
                              "IPropertyStorage::WriteMultiple bad VT_LPSTR");
                        IUnknown_Release((IUnknown *)pstg);
                    }
                    IUnknown_Release((IUnknown *)pss);
                }
                /* Verify lock was NOT left held */
                CHECK(((seturl_fn)SLOT(urlw, 3))(urlw, L"https://example.test/", 0) == S_OK,
                      "InternetShortcut::SetURL valid after bad ptrs");
                LPWSTR got_url = NULL;
                CHECK(((geturl_fn)SLOT(urlw, 4))(urlw, &got_url) == S_OK && got_url && wcscmp(got_url, L"https://example.test/") == 0,
                      "InternetShortcut::GetURL matches");
                if (got_url) pFree(got_url);
                IUnknown_Release((IUnknown *)urlw);
            }
            pUninit();
        }
    }

    /* 4. sensapi: IsDestinationReachableA/W bad ptr & valid loopback */
    HMODULE sens = LoadLibraryA("sensapi.dll");
    CHECK(sens != NULL, "load sensapi.dll");
    if (sens) {
        typedef BOOL (WINAPI *ra_fn)(LPCSTR, void *);
        typedef BOOL (WINAPI *rw_fn)(LPCWSTR, void *);
        ra_fn pRa = (ra_fn)GetProcAddress(sens, "IsDestinationReachableA");
        rw_fn pRw = (rw_fn)GetProcAddress(sens, "IsDestinationReachableW");
        CHECK(pRa && pRw, "sensapi exports");
        if (pRa && pRw) {
            SetLastError(0);
            CHECK(!pRa((LPCSTR)bad, NULL) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "IsDestinationReachableA bad");
            SetLastError(0);
            CHECK(!pRw((LPCWSTR)bad, NULL) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "IsDestinationReachableW bad");
            CHECK(pRa("127.0.0.1", NULL) == TRUE, "IsDestinationReachableA 127.0.0.1");
            CHECK(pRw(L"127.0.0.1", NULL) == TRUE, "IsDestinationReachableW 127.0.0.1");
        }
    }

    /* 5. security_sd: ConvertStringSidToSidA/W & LookupAccountNameA/W bad ptrs + valid */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "advapi32.dll");
    if (adv) {
        typedef BOOL (WINAPI *csa_fn)(LPCSTR, PSID *);
        typedef BOOL (WINAPI *csw_fn)(LPCWSTR, PSID *);
        csa_fn pCsa = (csa_fn)GetProcAddress(adv, "ConvertStringSidToSidA");
        csw_fn pCsw = (csw_fn)GetProcAddress(adv, "ConvertStringSidToSidW");
        CHECK(pCsa && pCsw, "ConvertStringSidToSidA/W exports");
        if (pCsa && pCsw) {
            PSID sid = NULL;
            SetLastError(0);
            CHECK(!pCsa((LPCSTR)bad, &sid) && GetLastError() == ERROR_NOACCESS, "ConvertStringSidToSidA bad");
            SetLastError(0);
            CHECK(!pCsw((LPCWSTR)bad, &sid) && GetLastError() == ERROR_NOACCESS, "ConvertStringSidToSidW bad");
            CHECK(pCsa("S-1-1-0", &sid) && sid != NULL, "ConvertStringSidToSidA valid");
            if (sid) { LocalFree(sid); sid = NULL; }
            CHECK(pCsw(L"S-1-1-0", &sid) && sid != NULL, "ConvertStringSidToSidW valid");
            if (sid) { LocalFree(sid); sid = NULL; }
        }
        BYTE sid_buf[68];
        DWORD ssz = sizeof sid_buf, dsz = 64;
        char dom_a[64];
        WCHAR dom_w[64];
        SID_NAME_USE use = 0;
        SetLastError(0);
        CHECK(!LookupAccountNameA((LPCSTR)bad, "Everyone", sid_buf, &ssz, dom_a, &dsz, &use) && GetLastError() == ERROR_NOACCESS,
              "LookupAccountNameA bad sys");
        SetLastError(0);
        CHECK(!LookupAccountNameA(NULL, (LPCSTR)bad, sid_buf, &ssz, dom_a, &dsz, &use) && GetLastError() == ERROR_NOACCESS,
              "LookupAccountNameA bad acct");
        SetLastError(0);
        CHECK(!LookupAccountNameW((LPCWSTR)bad, L"Everyone", sid_buf, &ssz, dom_w, &dsz, &use) && GetLastError() == ERROR_NOACCESS,
              "LookupAccountNameW bad sys");
        SetLastError(0);
        CHECK(!LookupAccountNameW(NULL, (LPCWSTR)bad, sid_buf, &ssz, dom_w, &dsz, &use) && GetLastError() == ERROR_NOACCESS,
              "LookupAccountNameW bad acct");
        ssz = sizeof sid_buf; dsz = 64;
        CHECK(LookupAccountNameW(NULL, L"Everyone", sid_buf, &ssz, dom_w, &dsz, &use) == TRUE, "LookupAccountNameW valid");
    }
}

/* ---- H34-AV-03: winhttp WinHttpGetProxyResultEx & user32_msg TitaniaDmabufTest ---- */
static HANDLE g_wh_ev = NULL;
static void CALLBACK wh_cb(void *h, DWORD_PTR ctx, DWORD st, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (st == 0x01000000u /* WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE */ && g_wh_ev)
        SetEvent(g_wh_ev);
}

typedef struct {
    DWORD dwFlags;
    DWORD dwAutoDetectFlags;
    LPCWSTR lpszAutoConfigUrl;
    LPVOID lpvReserved;
    DWORD dwReserved;
    BOOL fAutoLogonIfChallenged;
} WH_AUTOPROXY_OPTS_T;

typedef struct {
    BOOL fProxy;
    BOOL fBypass;
    int ProxyScheme;
    PWSTR pwszProxy;
    WORD ProxyPort;
} WH_PROXY_ENTRY_T;

typedef struct {
    DWORD cEntries;
    WH_PROXY_ENTRY_T *pEntries;
    HANDLE hProxyDetectionHandle;
    DWORD dwProxyInterfaceAffinity;
} WH_PROXY_RESULT_EX_T;

static void test_av03(void *bad, void *ro_page)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "load winhttp.dll");
    if (wh) {
        typedef void *(WINAPI *open_fn)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL (WINAPI *close_fn)(void *);
        typedef void *(WINAPI *setcb_fn)(void *, void *, DWORD, DWORD_PTR);
        typedef DWORD (WINAPI *cres_fn)(void *, void **);
        typedef DWORD (WINAPI *gex2_fn)(void *, LPCWSTR, WH_AUTOPROXY_OPTS_T *, DWORD, BYTE *, DWORD_PTR);
        typedef DWORD (WINAPI *grex_fn)(void *, WH_PROXY_RESULT_EX_T *);
        typedef void (WINAPI *frex_fn)(WH_PROXY_RESULT_EX_T *);
        open_fn pOpen = (open_fn)GetProcAddress(wh, "WinHttpOpen");
        close_fn pClose = (close_fn)GetProcAddress(wh, "WinHttpCloseHandle");
        setcb_fn pSetCb = (setcb_fn)GetProcAddress(wh, "WinHttpSetStatusCallback");
        cres_fn pCreateRes = (cres_fn)GetProcAddress(wh, "WinHttpCreateProxyResolver");
        gex2_fn pGetEx2 = (gex2_fn)GetProcAddress(wh, "WinHttpGetProxyForUrlEx2");
        grex_fn pGetResEx = (grex_fn)GetProcAddress(wh, "WinHttpGetProxyResultEx");
        frex_fn pFreeResEx = (frex_fn)GetProcAddress(wh, "WinHttpFreeProxyResultEx");
        CHECK(pOpen && pClose && pSetCb && pCreateRes && pGetEx2 && pGetResEx && pFreeResEx, "winhttp exports");
        if (pOpen && pClose && pSetCb && pCreateRes && pGetEx2 && pGetResEx && pFreeResEx) {
            void *s = pOpen(L"H34Test/1.0", 3 /* WINHTTP_ACCESS_TYPE_NAMED_PROXY */, L"http=127.0.0.1:8080", NULL, 0x10000000u /* ASYNC */);
            CHECK(s != NULL, "WinHttpOpen");
            if (s) {
                pSetCb(s, (void *)wh_cb, 0xFFFFFFFFu, 0);
                void *res = NULL;
                CHECK(pCreateRes(s, &res) == 0 && res != NULL, "WinHttpCreateProxyResolver");
                if (res) {
                    g_wh_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    WH_AUTOPROXY_OPTS_T opts;
                    memset(&opts, 0, sizeof opts);
                    opts.dwFlags = 1; /* WINHTTP_AUTOPROXY_AUTO_DETECT */
                    opts.dwAutoDetectFlags = 3;
                    CHECK(pGetEx2(res, L"http://example.test/", &opts, 0, NULL, 1) == 997 /* ERROR_IO_PENDING */,
                          "WinHttpGetProxyForUrlEx2");
                    CHECK(WaitForSingleObject(g_wh_ev, 5000) == WAIT_OBJECT_0, "WinHttp callback fired");

                    /* Faulting/read-only result buffer must return ERROR_INVALID_PARAMETER and leave w->mu UNLOCKED */
                    CHECK(pGetResEx(res, (WH_PROXY_RESULT_EX_T *)ro_page) == ERROR_INVALID_PARAMETER,
                          "WinHttpGetProxyResultEx ro_page -> ERROR_INVALID_PARAMETER");
                    CHECK(pGetResEx(res, (WH_PROXY_RESULT_EX_T *)bad) == ERROR_INVALID_PARAMETER,
                          "WinHttpGetProxyResultEx bad -> ERROR_INVALID_PARAMETER");

                    /* Subsequent valid call must succeed (proving w->mu was not leaked/deadlocked) */
                    WH_PROXY_RESULT_EX_T ok_res;
                    memset(&ok_res, 0, sizeof ok_res);
                    CHECK(pGetResEx(res, &ok_res) == 0 && ok_res.cEntries == 1 && ok_res.pEntries != NULL,
                          "WinHttpGetProxyResultEx valid after fault");
                    pFreeResEx(&ok_res);
                    CloseHandle(g_wh_ev);
                    g_wh_ev = NULL;
                    pClose(res);
                }
                pClose(s);
            }
        }
    }

    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "user32.dll");
    if (u32) {
        typedef int (WINAPI *dmabuf_fn)(int, const void *, UINT, const void *, UINT, const void *, UINT, void *, int);
        dmabuf_fn pDma = (dmabuf_fn)GetProcAddress(u32, "TitaniaDmabufTest");
        CHECK(pDma != NULL, "TitaniaDmabufTest export");
        if (pDma) {
            /* Only runs assertions if TITANIA_TEST_HOOKS=1 is active */
            if (pDma(7, NULL, 0, NULL, 0, NULL, 0, NULL, 0) >= 0) {
                uint64_t tbl[2] = { 0x34325241u, 0 }; /* 16 bytes = 1 tt_dmabuf_fmt */
                uint64_t mods[1] = { 0 };
                uint64_t out[1] = { 0x1234 };
                CHECK(pDma(1, bad, 1, mods, 1, NULL, 0x34325241u, out, 1) == -1, "TitaniaDmabufTest(1) bad table");
                CHECK(pDma(1, tbl, 1, bad, 1, NULL, 0x34325241u, out, 1) == -1, "TitaniaDmabufTest(1) bad a");
                CHECK(pDma(1, tbl, 1, mods, 1, NULL, 0x34325241u, ro_page, 1) == -1, "TitaniaDmabufTest(1) ro out");
                CHECK(pDma(3, tbl, 1, mods, 1, bad, 0x34325241u, NULL, 0) == -1, "TitaniaDmabufTest(3) bad b");
                /* Subsequent valid call must succeed (proving static mutex l is NOT deadlocked) */
                int rc = pDma(1, tbl, 1, mods, 1, NULL, 0x34325241u, out, 1);
                CHECK(rc >= 0, "TitaniaDmabufTest(1) valid after faults rc=%d", rc);
            }
        }
    }
}

int main(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro    = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "VirtualAlloc guards");
    if (!noacc || !ro) return 1;

    test_unify01(noacc, ro);
    test_unify03(noacc);
    test_unify04(noacc);
    test_av03(noacc, ro);

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H34_P1_U01_U03_U04_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H34_P1_U01_U03_U04_1440 OK (%d checks)\n", g_checks);
    return 0;
}
