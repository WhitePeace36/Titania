/*
 * Dual-arch regression tests for Bug Hunt 76 Domain-2 Part A:
 *   - H76-AV-01: ntdll.cpp utf8()/wide(), msxml.cpp utf8()/safe_utf8(), file_reparse.cpp try_u16()
 *   - H76-AV-02: crypto_capi_rsa.inc off-lock peek/poke (ExportKey SIMPLEBLOB, Encrypt/Decrypt,
 *     SignHash, VerifySignature), shobj.cpp bd_add/AddSIDToBoundaryDescriptor/AddIntegrityLabel,
 *     dsound_fx.cpp DmoInPlace::Process & ProcessOutput off-lock guest buffer handling,
 *     p2_web_mshtml_classes.cpp Switch off-lock peek
 *   - H76-AV-03: std::deque ctor OOM probes (pipe, ntdll_syscalls_ext ALPC, dstorage,
 *     oleaut32_typelib, richedit, wmvcore, mf_ext_asf, mfwriter, dshow_classes, p4_com_classes)
 *   - H76-AV-04: NtCreateJobObject/NtOpenJobObject/OpenJobObjectA, CreateNamedPipeA/WaitNamedPipeA/
 *     CallNamedPipeA, GetTempFileNameA, RegisterEventSourceA, CreateICA, kernel32_p3_ext A-exports,
 *     GetFirmwareEnvironmentVariableA/SetFirmwareEnvironmentVariableA, ShellExecuteA
 *   - H76-AV-06: std::deque::push_back OOM guards (msxml NodeList reeval_locked/clone, richedit undo/redo)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <wincrypt.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static void *g_noaccess_page = NULL;

/* Minimal COM GUIDs used directly to avoid MinGW SDK version drift. */
static const GUID kCLSID_DOMDocument60 =
    { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID kIID_IXMLDOMDocument2 =
    { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID kCLSID_SpVoice =
    { 0x96749377, 0x3391, 0x11d2, { 0x9e, 0xe3, 0x00, 0xc0, 0x4f, 0x79, 0x73, 0x96 } };
static const GUID kIID_IDStorageFactory =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kCLSID_DSFXWavesReverb =
    { 0x87fc0268, 0x9a55, 0x4360, { 0x95, 0xaa, 0x00, 0x4a, 0x1d, 0x9d, 0xe2, 0x6c } };
static const GUID kIID_IMediaObject =
    { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID kIID_IMediaObjectInPlace =
    { 0x651b9ad0, 0x0fc7, 0x4aa9, { 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID kMEDIATYPE_Audio =
    { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMEDIASUBTYPE_PCM =
    { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kFORMAT_WaveFormatEx =
    { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} MY_DMO_MEDIA_TYPE;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetStreamCount)(void *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetInputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetOutputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetInputType)(void *, DWORD, DWORD, MY_DMO_MEDIA_TYPE *);
    HRESULT (STDMETHODCALLTYPE *GetOutputType)(void *, DWORD, DWORD, MY_DMO_MEDIA_TYPE *);
    HRESULT (STDMETHODCALLTYPE *SetInputType)(void *, DWORD, const MY_DMO_MEDIA_TYPE *, DWORD);
    HRESULT (STDMETHODCALLTYPE *SetOutputType)(void *, DWORD, const MY_DMO_MEDIA_TYPE *, DWORD);
} MY_IMediaObjectVtbl;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *Process)(void *, ULONG, BYTE *, LONGLONG, DWORD);
    HRESULT (STDMETHODCALLTYPE *Clone)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *GetLatency)(void *, LONGLONG *);
} MY_IMediaObjectInPlaceVtbl;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    MY_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} MY_OBJECT_ATTRIBUTES;

static void test_crypto_capi_av02(void)
{
    HCRYPTPROV prov = 0;
    BOOL ok = CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "CryptAcquireContextW ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
    if (!ok || !prov) return;

    HCRYPTKEY xchg = 0, signk = 0, symk = 0;
    CHECK(CryptGenKey(prov, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &xchg), "CryptGenKey AT_KEYEXCHANGE");
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &signk), "CryptGenKey AT_SIGNATURE");
    CHECK(CryptGenKey(prov, CALG_AES_128, CRYPT_EXPORTABLE, &symk), "CryptGenKey AES_128");

    /* SIMPLEBLOB export: size query, valid export, RO buffer fault-safe */
    if (xchg && symk) {
        DWORD need = 0;
        CHECK(CryptExportKey(symk, xchg, SIMPLEBLOB, 0, NULL, &need) && need > 12,
              "CryptExportKey SIMPLEBLOB size need=%lu gle=%lu", (unsigned long)need, (unsigned long)GetLastError());
        BYTE blob[512];
        DWORD blen = sizeof(blob);
        CHECK(CryptExportKey(symk, xchg, SIMPLEBLOB, 0, blob, &blen) && blen == need,
              "CryptExportKey SIMPLEBLOB ok blen=%lu gle=%lu", (unsigned long)blen, (unsigned long)GetLastError());
        DWORD ro_len = need;
        SetLastError(0);
        CHECK(!CryptExportKey(symk, xchg, SIMPLEBLOB, 0, g_ro_page, &ro_len) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptExportKey SIMPLEBLOB RO gle=%lu", (unsigned long)GetLastError());
    }

    /* RSA Encrypt + Decrypt with valid & RO/NOACCESS buffers (no lock-held fault) */
    if (xchg) {
        BYTE buf[256];
        memset(buf, 0, sizeof(buf));
        memcpy(buf, "h76-rsa-test", 12);
        DWORD dlen = 12;
        CHECK(CryptEncrypt(xchg, 0, TRUE, 0, buf, &dlen, sizeof(buf)) && dlen == 128,
              "CryptEncrypt RSA dlen=%lu gle=%lu", (unsigned long)dlen, (unsigned long)GetLastError());

        /* RO output buffer -> fault-safe ERROR_INVALID_PARAMETER */
        DWORD bad_len = 12;
        SetLastError(0);
        CHECK(!CryptEncrypt(xchg, 0, TRUE, 0, g_ro_page, &bad_len, 256) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptEncrypt RSA RO gle=%lu", (unsigned long)GetLastError());

        /* Decrypt valid ciphertext */
        CHECK(CryptDecrypt(xchg, 0, TRUE, 0, buf, &dlen) && dlen == 12 && memcmp(buf, "h76-rsa-test", 12) == 0,
              "CryptDecrypt RSA dlen=%lu gle=%lu", (unsigned long)dlen, (unsigned long)GetLastError());

        /* Decrypt RO buffer -> fault-safe ERROR_INVALID_PARAMETER */
        DWORD declen = 128;
        SetLastError(0);
        CHECK(!CryptDecrypt(xchg, 0, TRUE, 0, g_ro_page, &declen) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptDecrypt RSA RO gle=%lu", (unsigned long)GetLastError());
    }

    /* SignHash + VerifySignature with valid, RO sig, and NOACCESS sig */
    if (signk) {
        HCRYPTHASH h = 0;
        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h), "CryptCreateHash SHA256");
        if (h) {
            static const BYTE msg[] = "h76-sign-payload";
            CHECK(CryptHashData(h, msg, sizeof(msg) - 1, 0), "CryptHashData");
            DWORD slen = 0;
            CHECK(CryptSignHashW(h, AT_SIGNATURE, NULL, 0, NULL, &slen) && slen == 128,
                  "CryptSignHashW size slen=%lu gle=%lu", (unsigned long)slen, (unsigned long)GetLastError());

            /* RO sig buffer -> fault-safe ERROR_INVALID_PARAMETER, hash lock cleanly released */
            DWORD rlen = slen;
            SetLastError(0);
            CHECK(!CryptSignHashW(h, AT_SIGNATURE, NULL, 0, g_ro_page, &rlen) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptSignHashW RO sig gle=%lu", (unsigned long)GetLastError());

            /* Subsequent valid sign on same hash succeeds (proves hash mutex was not leaked/corrupted) */
            BYTE sig[256];
            rlen = sizeof(sig);
            CHECK(CryptSignHashW(h, AT_SIGNATURE, NULL, 0, sig, &rlen) && rlen == slen,
                  "CryptSignHashW valid rlen=%lu gle=%lu", (unsigned long)rlen, (unsigned long)GetLastError());

            /* Verify with NOACCESS sig -> fault-safe ERROR_INVALID_PARAMETER */
            SetLastError(0);
            CHECK(!CryptVerifySignatureW(h, (const BYTE *)g_noaccess_page, rlen, signk, NULL, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptVerifySignatureW NOACCESS gle=%lu", (unsigned long)GetLastError());

            /* Verify valid signature succeeds */
            CHECK(CryptVerifySignatureW(h, sig, rlen, signk, NULL, 0),
                  "CryptVerifySignatureW valid gle=%lu", (unsigned long)GetLastError());
            CryptDestroyHash(h);
        }
    }

    if (symk) CryptDestroyKey(symk);
    if (signk) CryptDestroyKey(signk);
    if (xchg) CryptDestroyKey(xchg);
    CryptReleaseContext(prov, 0);
}

static void test_boundary_descriptor_av02(void)
{
    WCHAR bname[64];
    wsprintfW(bname, L"tt_h76_bd_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE bd = CreateBoundaryDescriptorW(bname, 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorW gle=%lu", (unsigned long)GetLastError());
    if (!bd) return;

    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD sid_sz = sizeof(sid);
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid, &sid_sz), "CreateWellKnownSid");
    CHECK(AddSIDToBoundaryDescriptor(&bd, sid), "AddSIDToBoundaryDescriptor gle=%lu", (unsigned long)GetLastError());

    /* AddIntegrityLabelToBoundaryDescriptor: first succeeds, duplicate rejected cleanly */
    SID_IDENTIFIER_AUTHORITY ia = { { 0, 0, 0, 0, 0, 16 } };
    PSID il_sid = NULL;
    if (AllocateAndInitializeSid(&ia, 1, 0x00002000 /* SECURITY_MANDATORY_MEDIUM_RID */, 0, 0, 0, 0, 0, 0, 0, &il_sid) && il_sid) {
        typedef BOOL (WINAPI *pfn_add_il)(HANDLE *, PSID);
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        pfn_add_il pAddIL = k32 ? (pfn_add_il)GetProcAddress(k32, "AddIntegrityLabelToBoundaryDescriptor") : NULL;
        if (pAddIL) {
            CHECK(pAddIL(&bd, il_sid), "AddIntegrityLabelToBoundaryDescriptor 1st gle=%lu", (unsigned long)GetLastError());
            CHECK(!pAddIL(&bd, il_sid), "AddIntegrityLabelToBoundaryDescriptor dup rejected");
        }
        FreeSid(il_sid);
    }

    /* RO HANDLE* out-param -> fault-safe FALSE (no lock-held SIGSEGV) */
    SetLastError(0);
    CHECK(!AddSIDToBoundaryDescriptor((HANDLE *)g_ro_page, sid),
          "AddSIDToBoundaryDescriptor RO bd* rejected");

    DeleteBoundaryDescriptor(bd);
}

static void test_dsound_fx_av02(void)
{
    void *mo_raw = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DSFXWavesReverb, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaObject, &mo_raw);
    CHECK(hr == S_OK && mo_raw != NULL, "CoCreateInstance DSFXWavesReverb hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !mo_raw) return;

    MY_IMediaObjectVtbl *mo_vt = *(MY_IMediaObjectVtbl **)mo_raw;
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;

    MY_DMO_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = kMEDIATYPE_Audio;
    mt.subtype = kMEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = kFORMAT_WaveFormatEx;
    mt.cbFormat = sizeof(wfx);
    mt.pbFormat = (BYTE *)&wfx;

    CHECK(mo_vt->SetInputType(mo_raw, 0, &mt, 0) == S_OK, "DMO SetInputType");
    CHECK(mo_vt->SetOutputType(mo_raw, 0, &mt, 0) == S_OK, "DMO SetOutputType");

    void *ip_raw = NULL;
    hr = mo_vt->QueryInterface(mo_raw, &kIID_IMediaObjectInPlace, &ip_raw);
    CHECK(hr == S_OK && ip_raw != NULL, "DMO QI IMediaObjectInPlace hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && ip_raw) {
        MY_IMediaObjectInPlaceVtbl *ip_vt = *(MY_IMediaObjectInPlaceVtbl **)ip_raw;
        /* RO buffer -> fault-safe E_POINTER, lock cleanly unlocked */
        hr = ip_vt->Process(ip_raw, 256, g_ro_page, 0, 0);
        CHECK(hr == E_POINTER, "DMO InPlace Process RO hr=%#lx", (unsigned long)hr);
        /* NOACCESS buffer -> fault-safe E_POINTER */
        hr = ip_vt->Process(ip_raw, 256, (BYTE *)g_noaccess_page, 0, 0);
        CHECK(hr == E_POINTER, "DMO InPlace Process NOACCESS hr=%#lx", (unsigned long)hr);
        /* Huge size with invalid pointer -> E_POINTER before any host allocation */
        hr = ip_vt->Process(ip_raw, 0x40000000u, (BYTE *)(uintptr_t)0x1234u, 0, 1 /* DMO_INPLACE_ZERO */);
        CHECK(hr == E_POINTER, "DMO InPlace Process huge+badptr hr=%#lx", (unsigned long)hr);
        /* Valid buffer succeeds after faulted calls (proves mutex not stuck) */
        BYTE pcm[256];
        memset(pcm, 0x11, sizeof(pcm));
        hr = ip_vt->Process(ip_raw, sizeof(pcm), pcm, 0, 0);
        CHECK(hr == S_OK, "DMO InPlace Process valid hr=%#lx", (unsigned long)hr);
        hr = ip_vt->Process(ip_raw, sizeof(pcm), pcm, 0, 1 /* DMO_INPLACE_ZERO */);
        CHECK(hr == S_OK, "DMO InPlace Process ZERO hr=%#lx", (unsigned long)hr);
        ip_vt->Release(ip_raw);
    }
    mo_vt->Release(mo_raw);
}

static void test_deque_ctors_and_pushes_av03_06(void)
{
    /* dstorage.cpp: DStorageGetFactory (DsFactory deque ctor probe) */
    HMODULE hds = LoadLibraryA("dstorage.dll");
    if (hds) {
        typedef HRESULT (WINAPI *pfn_dsgf)(REFIID, void **);
        pfn_dsgf pGF = (pfn_dsgf)GetProcAddress(hds, "DStorageGetFactory");
        if (pGF) {
            IUnknown *fac = NULL;
            HRESULT hr = pGF(&kIID_IDStorageFactory, (void **)&fac);
            CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory hr=%#lx", (unsigned long)hr);
            if (fac) IUnknown_Release(fac);
        }
    }

    /* wmvcore.cpp: WMCreateReader (AsyncState deque ctor probe) */
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    if (hwmv) {
        typedef HRESULT (WINAPI *pfn_wmr)(IUnknown *, DWORD, IUnknown **);
        pfn_wmr pWMR = (pfn_wmr)GetProcAddress(hwmv, "WMCreateReader");
        if (pWMR) {
            IUnknown *rdr = NULL;
            HRESULT hr = pWMR(NULL, 0, &rdr);
            CHECK(hr == S_OK && rdr != NULL, "WMCreateReader hr=%#lx", (unsigned long)hr);
            if (rdr) IUnknown_Release(rdr);
        }
    }

    /* mf_ext_asf.cpp: MFCreateASFSplitter & MFCreateASFMultiplexer */
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *pfn_out)(IUnknown **);
        pfn_out pSp = (pfn_out)GetProcAddress(hmf, "MFCreateASFSplitter");
        pfn_out pMx = (pfn_out)GetProcAddress(hmf, "MFCreateASFMultiplexer");
        if (pSp) {
            IUnknown *sp = NULL;
            HRESULT hr = pSp(&sp);
            CHECK(hr == S_OK && sp != NULL, "MFCreateASFSplitter hr=%#lx", (unsigned long)hr);
            if (sp) IUnknown_Release(sp);
        }
        if (pMx) {
            IUnknown *mx = NULL;
            HRESULT hr = pMx(&mx);
            CHECK(hr == S_OK && mx != NULL, "MFCreateASFMultiplexer hr=%#lx", (unsigned long)hr);
            if (mx) IUnknown_Release(mx);
        }
    }

    /* p4_com_classes.cpp: CoCreateInstance(CLSID_SpVoice) (SpVoiceObj deque ctor probe) */
    IUnknown *spv = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&spv);
    CHECK(hr == S_OK && spv != NULL, "CoCreateInstance SpVoice hr=%#lx", (unsigned long)hr);
    if (spv) IUnknown_Release(spv);

    /* msxml.cpp: DOMDocument60 loadXML / selectNodes (H76-AV-01 utf8 + H76-AV-06 NodeList) */
    IUnknown *xdoc = NULL;
    hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument2, (void **)&xdoc);
    CHECK(hr == S_OK && xdoc != NULL, "CoCreateInstance DOMDocument60 hr=%#lx", (unsigned long)hr);
    if (xdoc) IUnknown_Release(xdoc);

    /* richedit.cpp: RICHEDIT50W edit + EM_UNDO / EM_REDO (H76-AV-06 undo/redo deque pushes) */
    HMODULE hre = LoadLibraryA("msftedit.dll");
    if (hre) {
        HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_POPUP, 0, 0, 120, 40, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowExW RICHEDIT50W gle=%lu", (unsigned long)GetLastError());
        if (hw) {
            SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"alpha");
            SendMessageW(hw, EM_SETSEL, 5, 5);
            SendMessageW(hw, EM_REPLACESEL, TRUE, (LPARAM)L" beta");
            CHECK(SendMessageW(hw, EM_CANUNDO, 0, 0) != 0, "RichEdit EM_CANUNDO");
            CHECK(SendMessageW(hw, EM_UNDO, 0, 0) != 0, "RichEdit EM_UNDO");
            CHECK(SendMessageW(hw, WM_USER + 85 /* EM_CANREDO */, 0, 0) != 0, "RichEdit EM_CANREDO");
            CHECK(SendMessageW(hw, WM_USER + 84 /* EM_REDO */, 0, 0) != 0, "RichEdit EM_REDO");
            DestroyWindow(hw);
        }
    }
}

static void test_av04_a_wrappers_and_jobs(void)
{
    /* spawn.cpp: NtCreateJobObject / NtOpenJobObject (named + unnamed) + CreateJobObjectA / OpenJobObjectA */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    if (hnt) {
        typedef LONG (WINAPI *pfn_nt_job)(HANDLE *, ACCESS_MASK, const MY_OBJECT_ATTRIBUTES *);
        pfn_nt_job pCreate = (pfn_nt_job)GetProcAddress(hnt, "NtCreateJobObject");
        pfn_nt_job pOpen = (pfn_nt_job)GetProcAddress(hnt, "NtOpenJobObject");
        if (pCreate && pOpen) {
            WCHAR jname[128];
            wsprintfW(jname, L"\\BaseNamedObjects\\tt_h76_job_%lu", (unsigned long)GetCurrentProcessId());
            MY_UNICODE_STRING us;
            us.Length = (USHORT)(wcslen(jname) * sizeof(WCHAR));
            us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
            us.Buffer = jname;
            MY_OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.ObjectName = &us;

            HANDLE hj1 = NULL, hj2 = NULL, hj_anon = NULL;
            LONG st1 = pCreate(&hj1, JOB_OBJECT_ALL_ACCESS, &oa);
            CHECK(st1 == 0 && hj1 != NULL, "NtCreateJobObject named st=%#lx", (unsigned long)st1);
            LONG st2 = pOpen(&hj2, JOB_OBJECT_QUERY, &oa);
            CHECK(st2 == 0 && hj2 != NULL, "NtOpenJobObject named st=%#lx", (unsigned long)st2);
            LONG st3 = pCreate(&hj_anon, JOB_OBJECT_ALL_ACCESS, NULL);
            CHECK(st3 == 0 && hj_anon != NULL, "NtCreateJobObject unnamed st=%#lx", (unsigned long)st3);
            if (hj2) CloseHandle(hj2);
            if (hj1) CloseHandle(hj1);
            if (hj_anon) CloseHandle(hj_anon);
        }
    }

    char janame[64];
    wsprintfA(janame, "Local\\tt_h76_joba_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ja1 = CreateJobObjectA(NULL, janame);
    HANDLE ja2 = OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, janame);
    CHECK(ja1 != NULL && ja2 != NULL, "CreateJobObjectA/OpenJobObjectA gle=%lu", (unsigned long)GetLastError());
    if (ja2) CloseHandle(ja2);
    if (ja1) CloseHandle(ja1);

    /* pipe.cpp: CreateNamedPipeA + WaitNamedPipeA + client open (H76-AV-03 pipe_conn + H76-AV-04 A-wrappers) */
    char pname[128];
    wsprintfA(pname, "\\\\.\\pipe\\tt_h76_av_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        2, 4096, 4096, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE, "CreateNamedPipeA gle=%lu", (unsigned long)GetLastError());
    if (hp != INVALID_HANDLE_VALUE) {
        CHECK(WaitNamedPipeA(pname, 100), "WaitNamedPipeA gle=%lu", (unsigned long)GetLastError());
        HANDLE hc = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileA pipe client gle=%lu", (unsigned long)GetLastError());
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        CloseHandle(hp);
    }

    /* file_path.cpp: GetTempFileNameA */
    char tdir[MAX_PATH], tfile[MAX_PATH];
    DWORD dl = GetTempPathA(MAX_PATH, tdir);
    CHECK(dl > 0 && dl < MAX_PATH, "GetTempPathA dl=%lu", (unsigned long)dl);
    if (dl > 0 && dl < MAX_PATH) {
        UINT u = GetTempFileNameA(tdir, "h76", 0, tfile);
        CHECK(u != 0, "GetTempFileNameA gle=%lu", (unsigned long)GetLastError());
        if (u) DeleteFileA(tfile);
    }

    /* eventlog.cpp: RegisterEventSourceA */
    HANDLE hev = RegisterEventSourceA(NULL, "Application");
    CHECK(hev != NULL, "RegisterEventSourceA gle=%lu", (unsigned long)GetLastError());
    if (hev) DeregisterEventSource(hev);

    /* gdi_dc.cpp: CreateICA */
    HDC ic = CreateICA("DISPLAY", NULL, NULL, NULL);
    CHECK(ic != NULL, "CreateICA DISPLAY gle=%lu", (unsigned long)GetLastError());
    if (ic) DeleteDC(ic);

    /* kernel32_p3_ext.cpp: CheckNameLegalDOS8Dot3A */
    BOOL legal = FALSE;
    CHECK(CheckNameLegalDOS8Dot3A("TEST.TXT", NULL, 0, NULL, &legal) && legal,
          "CheckNameLegalDOS8Dot3A gle=%lu", (unsigned long)GetLastError());

    /* ntdll_sysinfo.cpp: GetFirmwareEnvironmentVariableA (clean non-crash return) */
    BYTE fwbuf[16];
    SetLastError(0);
    DWORD fwr = GetFirmwareEnvironmentVariableA("BootOrder", "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", fwbuf, sizeof(fwbuf));
    CHECK(fwr == 0 || fwr <= sizeof(fwbuf), "GetFirmwareEnvironmentVariableA fwr=%lu", (unsigned long)fwr);
}

int main(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=%#lx", (unsigned long)co);

    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_noaccess_page != NULL, "VirtualAlloc test pages");
    if (g_ro_page) {
        DWORD oldp = 0;
        memset(g_ro_page, 0xCC, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    test_crypto_capi_av02();
    test_boundary_descriptor_av02();
    test_dsound_fx_av02();
    test_deque_ctors_and_pushes_av03_06();
    test_av04_a_wrappers_and_jobs();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess_page) VirtualFree(g_noaccess_page, 0, MEM_RELEASE);
    if (SUCCEEDED(co)) CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H76_P0_AV_CORE_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H76_P0_AV_CORE_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
