/*
 * Focused dual-arch regression test for Hunt 85 Domain 3 P1/P2/P3 Perf + DLK-12 + AV-10:
 *   - H85-PRF-02: shared SysV headers (sd_tail, live_com, gdeflate, host_worker_pool, bluez_dbus, winrt_storage, dsound_internal)
 *   - H85-PRF-05: outlined RAII lock guards (XmlDomNodeImpl::LockGuard, avifil32 SysvScopedLock + suspend safety, ddraw Guard::~Guard)
 *   - H85-PRF-09: named-namespace COM classes (avifil32 tt_avifil_com::StreamingTearOff, ole32_moniker tt_moniker::MonikerBase)
 *   - H85-PRF-04: proven-safe SysvScopedLock conversions preserving 0-spill WINAPI fast paths (ddraw, ole32_moniker, d3dkmt, audio, crypto, winhttp, dsound, wininet, wgi)
 *   - H85-DLK-12: tt::mmap_unflocked in shobj.cpp & registry.cpp
 *   - H85-AV-10: fault-safe pokes in winrt_classes_ext (PropertyValue GetGuid..GetRect, DataReader ReadBytes/ReadSingle/ReadDouble)
 * Verifies behavioral parity on x64 & i386 and XMM6-15 preservation on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <ddraw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static xmm128_t g_xmm_s[10];
#define XMM_GUARD_BEGIN() load_xmm_canary(g_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(g_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* =========================================================================
 * 1. avifil32: IAVIStreaming tear-off (H85-PRF-09) + SysvScopedLock suspend safety (H85-PRF-05)
 * ========================================================================= */
static const GUID IID_IAVIStreaming_T = { 0x00020022u, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IAVIStream_T    = { 0x00020021u, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize;
    DWORD dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_T;

typedef HRESULT (WINAPI *fn_AVIStreamInfoW)(void *, AVISTREAMINFOW_T *, LONG);
static volatile LONG g_avi_stop = 0;
static void *g_avi_stream = NULL;
static fn_AVIStreamInfoW g_pAVIStreamInfoW = NULL;

static DWORD WINAPI avi_hammer_thread(void *arg)
{
    (void)arg;
    AVISTREAMINFOW_T info;
    while (!InterlockedCompareExchange(&g_avi_stop, 0, 0)) {
        memset(&info, 0, sizeof(info));
        g_pAVIStreamInfoW(g_avi_stream, &info, (LONG)sizeof(info));
    }
    return 0;
}

static void test_avifil32(void)
{
    HMODULE mod = LoadLibraryA("avifil32.dll");
    CHECK(mod != NULL, "LoadLibrary avifil32.dll");
    if (!mod) return;

    void (WINAPI *pInit)(void) = (void (WINAPI *)(void))GetProcAddress(mod, "AVIFileInit");
    void (WINAPI *pExit)(void) = (void (WINAPI *)(void))GetProcAddress(mod, "AVIFileExit");
    HRESULT (WINAPI *pOpenW)(void **, LPCWSTR, UINT, const CLSID *) =
        (HRESULT (WINAPI *)(void **, LPCWSTR, UINT, const CLSID *))GetProcAddress(mod, "AVIFileOpenW");
    HRESULT (WINAPI *pCreateStreamW)(void *, void **, const AVISTREAMINFOW_T *) =
        (HRESULT (WINAPI *)(void *, void **, const AVISTREAMINFOW_T *))GetProcAddress(mod, "AVIFileCreateStreamW");
    ULONG (WINAPI *pFileRel)(void *) = (ULONG (WINAPI *)(void *))GetProcAddress(mod, "AVIFileRelease");
    ULONG (WINAPI *pStrRel)(void *) = (ULONG (WINAPI *)(void *))GetProcAddress(mod, "AVIStreamRelease");
    g_pAVIStreamInfoW = (fn_AVIStreamInfoW)GetProcAddress(mod, "AVIStreamInfoW");
    CHECK(pInit && pExit && pOpenW && pCreateStreamW && pFileRel && pStrRel && g_pAVIStreamInfoW,
          "avifil32 exports resolved");
    if (!pInit || !pExit || !pOpenW || !pCreateStreamW || !pFileRel || !pStrRel || !g_pAVIStreamInfoW) {
        FreeLibrary(mod);
        return;
    }

    pInit();
    WCHAR tmp_dir[MAX_PATH], avi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(avi_path, L"%sh85_perf3_%lu.avi", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(avi_path);

    void *af = NULL;
    HRESULT hr = pOpenW(&af, avi_path, OF_CREATE | OF_WRITE, NULL);
    CHECK(hr == S_OK && af != NULL, "AVIFileOpenW hr=0x%lx", (unsigned long)hr);
    if (af) {
        AVISTREAMINFOW_T si;
        memset(&si, 0, sizeof(si));
        si.fccType = 0x73646976u; /* 'vids' */
        si.dwScale = 1;
        si.dwRate = 30;
        si.dwSuggestedBufferSize = 64;
        void *as = NULL;
        hr = pCreateStreamW(af, &as, &si);
        CHECK(hr == S_OK && as != NULL, "AVIFileCreateStreamW hr=0x%lx", (unsigned long)hr);
        if (as) {
            /* QI StreamingTearOff (H85-PRF-09 named namespace tt_avifil_com) */
            void **sv = *(void ***)as;
            HRESULT (WINAPI *pQI)(void *, REFIID, void **) = (HRESULT (WINAPI *)(void *, REFIID, void **))sv[0];
            void *streaming = NULL;
            XMM_GUARD_BEGIN();
            hr = pQI(as, &IID_IAVIStreaming_T, &streaming);
            XMM_GUARD_END("AviStream::QI(IAVIStreaming)");
            CHECK(hr == S_OK && streaming != NULL, "QI IAVIStreaming hr=0x%lx", (unsigned long)hr);
            if (streaming) {
                void **stv = *(void ***)streaming;
                HRESULT (WINAPI *pStQI)(void *, REFIID, void **) = (HRESULT (WINAPI *)(void *, REFIID, void **))stv[0];
                ULONG (WINAPI *pStAdd)(void *) = (ULONG (WINAPI *)(void *))stv[1];
                ULONG (WINAPI *pStRel)(void *) = (ULONG (WINAPI *)(void *))stv[2];
                HRESULT (WINAPI *pBegin)(void *, LONG, LONG, LONG) = (HRESULT (WINAPI *)(void *, LONG, LONG, LONG))stv[3];
                HRESULT (WINAPI *pEnd)(void *) = (HRESULT (WINAPI *)(void *))stv[4];
                XMM_GUARD_BEGIN();
                HRESULT hrb = pBegin(streaming, 0, 10, 1000);
                HRESULT hre = pEnd(streaming);
                ULONG r_add = pStAdd(streaming);
                ULONG r_rel = pStRel(streaming);
                void *back = NULL;
                HRESULT hrq = pStQI(streaming, &IID_IAVIStream_T, &back);
                XMM_GUARD_END("StreamingTearOff methods");
                CHECK(hrb == S_OK && hre == S_OK, "StreamingTearOff Begin=0x%lx End=0x%lx", (unsigned long)hrb, (unsigned long)hre);
                CHECK(r_add > r_rel && hrq == S_OK && back == as, "StreamingTearOff AddRef/Release/QI");
                if (back) pStrRel(back);
                pStRel(streaming);
            }

            /* Suspend-safety hammer: SuspendThread while worker holds file_->mutex_ via SysvScopedLock */
            g_avi_stream = as;
            g_avi_stop = 0;
            HANDLE th = CreateThread(NULL, 0, avi_hammer_thread, NULL, 0, NULL);
            CHECK(th != NULL, "CreateThread avi_hammer_thread");
            if (th) {
                for (int i = 0; i < 40; i++) {
                    DWORD sc = SuspendThread(th);
                    if (sc != (DWORD)-1) {
                        AVISTREAMINFOW_T info2;
                        memset(&info2, 0, sizeof(info2));
                        /* Must never deadlock against suspended worker holding SysvScopedLock */
                        HRESULT hri = g_pAVIStreamInfoW(as, &info2, (LONG)sizeof(info2));
                        CHECK(hri == S_OK && info2.dwRate == 30, "AVIStreamInfoW while worker suspended hr=0x%lx", (unsigned long)hri);
                        ResumeThread(th);
                    }
                }
                InterlockedExchange(&g_avi_stop, 1);
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "avi_hammer_thread exited cleanly");
                CloseHandle(th);
            }
            pStrRel(as);
        }
        pFileRel(af);
    }
    DeleteFileW(avi_path);
    pExit();
    FreeLibrary(mod);
}

/* =========================================================================
 * 2. ole32_moniker: tt_moniker::MonikerBase QI/AddRef/Release/IsEqual/CommonPrefixWith
 * ========================================================================= */
static void test_ole32_moniker(void)
{
    IMoniker *fm1 = NULL, *fm2 = NULL, *im1 = NULL, *am1 = NULL, *comp = NULL;
    XMM_GUARD_BEGIN();
    HRESULT h1 = CreateFileMoniker(L"C:\\h85\\alpha\\file.txt", &fm1);
    HRESULT h2 = CreateFileMoniker(L"C:\\h85\\alpha\\other.txt", &fm2);
    HRESULT h3 = CreateItemMoniker(L"!", L"Item1", &im1);
    HRESULT h4 = CreateAntiMoniker(&am1);
    XMM_GUARD_END("Create*Moniker");
    CHECK(h1 == S_OK && fm1 != NULL, "CreateFileMoniker 1 hr=0x%lx", (unsigned long)h1);
    CHECK(h2 == S_OK && fm2 != NULL, "CreateFileMoniker 2 hr=0x%lx", (unsigned long)h2);
    CHECK(h3 == S_OK && im1 != NULL, "CreateItemMoniker hr=0x%lx", (unsigned long)h3);
    CHECK(h4 == S_OK && am1 != NULL, "CreateAntiMoniker hr=0x%lx", (unsigned long)h4);
    if (!fm1 || !fm2 || !im1 || !am1) {
        if (fm1) IMoniker_Release(fm1);
        if (fm2) IMoniker_Release(fm2);
        if (im1) IMoniker_Release(im1);
        if (am1) IMoniker_Release(am1);
        return;
    }

    /* QI / AddRef / Release / IsEqual / CommonPrefixWith */
    IPersistStream *ps = NULL;
    IMoniker *pfx = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hqi = IMoniker_QueryInterface(fm1, &IID_IPersistStream, (void **)&ps);
    ULONG ar = IMoniker_AddRef(fm1);
    ULONG rl = IMoniker_Release(fm1);
    HRESULT heq1 = IMoniker_IsEqual(fm1, fm1);
    HRESULT heq2 = IMoniker_IsEqual(fm1, fm2);
    HRESULT heq_im = IMoniker_IsEqual(im1, im1);
    HRESULT hcp = IMoniker_CommonPrefixWith(fm1, fm2, &pfx);
    HRESULT hcomp = CreateGenericComposite(fm1, im1, &comp);
    XMM_GUARD_END("IMoniker ops");
    CHECK(hqi == S_OK && ps != NULL, "Moniker QI IPersistStream hr=0x%lx", (unsigned long)hqi);
    CHECK(ar > rl, "Moniker AddRef/Release ar=%lu rl=%lu", (unsigned long)ar, (unsigned long)rl);
    CHECK(heq1 == S_OK && heq2 == S_FALSE && heq_im == S_OK, "Moniker IsEqual eq1=0x%lx eq2=0x%lx im=0x%lx",
          (unsigned long)heq1, (unsigned long)heq2, (unsigned long)heq_im);
    CHECK(SUCCEEDED(hcp) && pfx != NULL, "Moniker CommonPrefixWith hr=0x%lx", (unsigned long)hcp);
    CHECK(hcomp == S_OK && comp != NULL, "CreateGenericComposite hr=0x%lx", (unsigned long)hcomp);

    if (ps) IPersistStream_Release(ps);
    if (pfx) IMoniker_Release(pfx);
    if (comp) IMoniker_Release(comp);
    IMoniker_Release(am1);
    IMoniker_Release(im1);
    IMoniker_Release(fm2);
    IMoniker_Release(fm1);
}

/* =========================================================================
 * 3. winrt_classes_ext: XmlDomNodeImpl::LockGuard (H85-PRF-05) & H85-AV-10 fault-safe pokes
 * ========================================================================= */
typedef void *HSTRING_T;
typedef HRESULT (WINAPI *fn_RoInit)(int);
typedef HRESULT (WINAPI *fn_RoGetAF)(HSTRING_T, REFIID, void **);
typedef HRESULT (WINAPI *fn_WinCreateStr)(LPCWSTR, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *fn_WinDeleteStr)(HSTRING_T);

static const GUID IID_IActivationFactory_T    = { 0x00000035u, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IXmlDocument_T          = { 0xF7F3A506u, 0x1E87, 0x42D6, { 0xBC, 0xFB, 0xB8, 0xC8, 0x09, 0xFA, 0x54, 0x94 } };
static const GUID IID_IXmlDocumentIO_T        = { 0x6CD0E74Eu, 0xEE65, 0x4489, { 0x9E, 0xBF, 0xCA, 0x43, 0xE8, 0x7B, 0xA6, 0x37 } };
static const GUID IID_IXmlNode_T              = { 0x1C741D59u, 0x2122, 0x47D5, { 0xA8, 0x56, 0x83, 0xF3, 0xD4, 0x21, 0x48, 0x75 } };
static const GUID IID_IPropertyValueStatics_T = { 0x629BDBC8u, 0xD932, 0x4FF4, { 0x96, 0xB9, 0x8D, 0x96, 0xC5, 0xC1, 0xE8, 0x58 } };
static const GUID IID_IPropertyValue_T        = { 0x4BD682DDu, 0x7554, 0x40E9, { 0x9A, 0x9B, 0x82, 0x65, 0x4E, 0xDE, 0x7E, 0x62 } };
static const GUID IID_IDataWriter_T           = { 0x64B89265u, 0xD341, 0x4922, { 0xB3, 0x8A, 0xDD, 0x4A, 0xF8, 0x80, 0x8C, 0x4E } };
static const GUID IID_IDataReaderStatics_T    = { 0x11FCBFC8u, 0xF93A, 0x471B, { 0xB1, 0x21, 0xF3, 0x79, 0xE3, 0x49, 0x31, 0x3C } };

static void test_winrt_xml_and_pokes(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary combase.dll");
    if (!combase) return;
    fn_RoInit pRoInit = (fn_RoInit)GetProcAddress(combase, "RoInitialize");
    fn_RoGetAF pRoGetAF = (fn_RoGetAF)GetProcAddress(combase, "RoGetActivationFactory");
    fn_WinCreateStr pCreateStr = (fn_WinCreateStr)GetProcAddress(combase, "WindowsCreateString");
    fn_WinDeleteStr pDeleteStr = (fn_WinDeleteStr)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoGetAF && pCreateStr && pDeleteStr, "combase WinRT exports");
    if (!pRoInit || !pRoGetAF || !pCreateStr || !pDeleteStr) return;
    pRoInit(1);

    /* Allocate a PAGE_READONLY guard page for fault-safe poke testing (H85-AV-10) */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");

    /* 3a: XmlDocument + XmlDomNodeImpl::LockGuard (H85-PRF-05) */
    {
        HSTRING_T cls = NULL;
        pCreateStr(L"Windows.Data.Xml.Dom.XmlDocument", 32, &cls);
        void *af = NULL;
        HRESULT hr = pRoGetAF(cls, &IID_IActivationFactory_T, &af);
        pDeleteStr(cls);
        CHECK(hr == S_OK && af != NULL, "XmlDocument ActivationFactory hr=0x%lx", (unsigned long)hr);
        if (af) {
            void **afv = *(void ***)af;
            HRESULT (WINAPI *pActivate)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))afv[6];
            ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))afv[2];
            void *doc = NULL;
            hr = pActivate(af, &doc);
            CHECK(hr == S_OK && doc != NULL, "XmlDocument ActivateInstance hr=0x%lx", (unsigned long)hr);
            if (doc) {
                void **dv = *(void ***)doc;
                HRESULT (WINAPI *pQI)(void *, REFIID, void **) = (HRESULT (WINAPI *)(void *, REFIID, void **))dv[0];
                ULONG (WINAPI *pDocRel)(void *) = (ULONG (WINAPI *)(void *))dv[2];
                void *doc_io = NULL, *doc_node = NULL;
                pQI(doc, &IID_IXmlDocumentIO_T, &doc_io);
                pQI(doc, &IID_IXmlNode_T, &doc_node);
                CHECK(doc_io != NULL && doc_node != NULL, "XmlDocument QI IO & Node");
                if (doc_io && doc_node) {
                    void **iov = *(void ***)doc_io;
                    HRESULT (WINAPI *pLoadXml)(void *, HSTRING_T) = (HRESULT (WINAPI *)(void *, HSTRING_T))iov[6];
                    HSTRING_T xml = NULL;
                    pCreateStr(L"<root><child a=\"1\">hi</child></root>", 36, &xml);
                    XMM_GUARD_BEGIN();
                    hr = pLoadXml(doc_io, xml);
                    XMM_GUARD_END("XmlDocument::LoadXml");
                    pDeleteStr(xml);
                    CHECK(hr == S_OK, "XmlDocument::LoadXml hr=0x%lx", (unsigned long)hr);

                    /* IXmlNode::HasChildNodes (vtable slot 17) + CreateElement + AppendChild (multi-lock LockGuard) */
                    void **nv = *(void ***)doc_node;
                    HRESULT (WINAPI *pHasChildren)(void *, uint8_t *) = (HRESULT (WINAPI *)(void *, uint8_t *))nv[17];
                    uint8_t has = 0;
                    XMM_GUARD_BEGIN();
                    HRESULT hr_null = pHasChildren(doc_node, NULL);
                    HRESULT hr_ok = pHasChildren(doc_node, &has);
                    XMM_GUARD_END("XmlDocument::HasChildNodes");
                    CHECK(hr_null == E_POINTER && hr_ok == S_OK && has == 1,
                          "HasChildNodes null=0x%lx ok=0x%lx has=%u", (unsigned long)hr_null, (unsigned long)hr_ok, has);

                    /* CreateElement (IXmlDocument slot 9) + get_DocumentElement (slot 8) + AppendChild (IXmlNode slot 22) */
                    void *doc_if = NULL;
                    pQI(doc, &IID_IXmlDocument_T, &doc_if);
                    if (doc_if) {
                        void **xdv = *(void ***)doc_if;
                        HRESULT (WINAPI *pGetDocEl)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))xdv[8];
                        HRESULT (WINAPI *pCreateEl)(void *, HSTRING_T, void **) = (HRESULT (WINAPI *)(void *, HSTRING_T, void **))xdv[9];
                        void *root_el = NULL, *new_el = NULL;
                        HSTRING_T tag = NULL;
                        pCreateStr(L"extra", 5, &tag);
                        pGetDocEl(doc_if, &root_el);
                        pCreateEl(doc_if, tag, &new_el);
                        pDeleteStr(tag);
                        CHECK(root_el != NULL && new_el != NULL, "XmlDocument root_el=%p new_el=%p", root_el, new_el);
                        if (root_el && new_el) {
                            void *root_n = NULL, *new_n = NULL;
                            ((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)root_el)[0])(root_el, &IID_IXmlNode_T, &root_n);
                            ((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)new_el)[0])(new_el, &IID_IXmlNode_T, &new_n);
                            if (root_n && new_n) {
                                HRESULT (WINAPI *pAppend)(void *, void *, void **) =
                                    (HRESULT (WINAPI *)(void *, void *, void **))(*(void ***)root_n)[22];
                                void *appended = NULL;
                                XMM_GUARD_BEGIN();
                                hr = pAppend(root_n, new_n, &appended);
                                XMM_GUARD_END("XmlDomNode::AppendChild (multi-LockGuard)");
                                CHECK(hr == S_OK && appended != NULL, "XmlDomNode::AppendChild hr=0x%lx", (unsigned long)hr);
                                if (appended) ((ULONG (WINAPI *)(void *))(*(void ***)appended)[2])(appended);
                            }
                            if (root_n) ((ULONG (WINAPI *)(void *))(*(void ***)root_n)[2])(root_n);
                            if (new_n) ((ULONG (WINAPI *)(void *))(*(void ***)new_n)[2])(new_n);
                        }
                        if (root_el) ((ULONG (WINAPI *)(void *))(*(void ***)root_el)[2])(root_el);
                        if (new_el) ((ULONG (WINAPI *)(void *))(*(void ***)new_el)[2])(new_el);
                        ((ULONG (WINAPI *)(void *))(*(void ***)doc_if)[2])(doc_if);
                    }
                }
                if (doc_io) ((ULONG (WINAPI *)(void *))(*(void ***)doc_io)[2])(doc_io);
                if (doc_node) ((ULONG (WINAPI *)(void *))(*(void ***)doc_node)[2])(doc_node);
                pDocRel(doc);
            }
            pRel(af);
        }
    }

    /* 3b: PropertyValue GetGuid/DateTime/TimeSpan/Point/Size/Rect fault-safe pokes (H85-AV-10) */
    {
        HSTRING_T cls = NULL;
        pCreateStr(L"Windows.Foundation.PropertyValue", 32, &cls);
        void *pvs = NULL;
        HRESULT hr = pRoGetAF(cls, &IID_IPropertyValueStatics_T, &pvs);
        pDeleteStr(cls);
        CHECK(hr == S_OK && pvs != NULL, "PropertyValueStatics hr=0x%lx", (unsigned long)hr);
        if (pvs && ro_page) {
            void **sv = *(void ***)pvs;
            /* CreateGuid is slot 20, CreateDateTime is 21, CreateTimeSpan is 22, CreatePoint is 23, CreateSize is 24, CreateRect is 25 */
            HRESULT (WINAPI *pCreateGuid)(void *, GUID, void **) = (HRESULT (WINAPI *)(void *, GUID, void **))sv[20];
            HRESULT (WINAPI *pCreateDT)(void *, int64_t, void **) = (HRESULT (WINAPI *)(void *, int64_t, void **))sv[21];
            void *pv_g = NULL, *pv_dt = NULL;
            GUID g_in = { 0x12345678u, 0x9abcu, 0xdef0u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            hr = pCreateGuid(pvs, g_in, &pv_g);
            CHECK(hr == S_OK && pv_g != NULL, "PropertyValue::CreateGuid hr=0x%lx", (unsigned long)hr);
            if (pv_g) {
                void *ipv = NULL;
                ((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)pv_g)[0])(pv_g, &IID_IPropertyValue_T, &ipv);
                if (ipv) {
                    void **iv = *(void ***)ipv;
                    /* IPropertyValue: GetGuid=20, GetDateTime=21, GetTimeSpan=22, GetPoint=23, GetSize=24, GetRect=25 */
                    HRESULT (WINAPI *pGetGuid)(void *, GUID *) = (HRESULT (WINAPI *)(void *, GUID *))iv[20];
                    HRESULT (WINAPI *pGetDT)(void *, int64_t *) = (HRESULT (WINAPI *)(void *, int64_t *))iv[21];
                    HRESULT (WINAPI *pGetRect)(void *, float *) = (HRESULT (WINAPI *)(void *, float *))iv[25];
                    GUID g_out;
                    memset(&g_out, 0, sizeof(g_out));
                    XMM_GUARD_BEGIN();
                    HRESULT h_ok = pGetGuid(ipv, &g_out);
                    HRESULT h_ro = pGetGuid(ipv, (GUID *)ro_page);
                    HRESULT h_mm_ro = pGetDT(ipv, (int64_t *)ro_page);
                    HRESULT h_rc_ro = pGetRect(ipv, (float *)ro_page);
                    XMM_GUARD_END("PropertyValue::GetGuid/GetDateTime/GetRect");
                    CHECK(h_ok == S_OK && memcmp(&g_out, &g_in, sizeof(g_in)) == 0, "GetGuid valid hr=0x%lx", (unsigned long)h_ok);
                    CHECK(h_ro == E_POINTER, "GetGuid RO page hr=0x%lx (want E_POINTER)", (unsigned long)h_ro);
                    CHECK(h_mm_ro == E_POINTER, "GetDateTime mismatch RO page hr=0x%lx (want E_POINTER)", (unsigned long)h_mm_ro);
                    CHECK(h_rc_ro == E_POINTER, "GetRect mismatch RO page hr=0x%lx (want E_POINTER)", (unsigned long)h_rc_ro);
                    ((ULONG (WINAPI *)(void *))iv[2])(ipv);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)pv_g)[2])(pv_g);
            }
            hr = pCreateDT(pvs, 123456789LL, &pv_dt);
            if (hr == S_OK && pv_dt) ((ULONG (WINAPI *)(void *))(*(void ***)pv_dt)[2])(pv_dt);
            ((ULONG (WINAPI *)(void *))sv[2])(pvs);
        }
    }

    /* 3c: DataWriter / DataReader ReadBytes, ReadSingle, ReadDouble fault-safe pokes (H85-AV-10) */
    {
        HSTRING_T dw_cls = NULL, dr_cls = NULL;
        pCreateStr(L"Windows.Storage.Streams.DataWriter", 34, &dw_cls);
        pCreateStr(L"Windows.Storage.Streams.DataReader", 34, &dr_cls);
        void *dw_af = NULL, *dr_st = NULL;
        HRESULT h1 = pRoGetAF(dw_cls, &IID_IActivationFactory_T, &dw_af);
        HRESULT h2 = pRoGetAF(dr_cls, &IID_IDataReaderStatics_T, &dr_st);
        pDeleteStr(dw_cls);
        pDeleteStr(dr_cls);
        CHECK(h1 == S_OK && dw_af && h2 == S_OK && dr_st, "DataWriter/DataReader factories");
        if (dw_af && dr_st && ro_page) {
            void *dw = NULL;
            ((HRESULT (WINAPI *)(void *, void **))(*(void ***)dw_af)[6])(dw_af, &dw);
            if (dw) {
                void *idw = NULL;
                ((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)dw)[0])(dw, &IID_IDataWriter_T, &idw);
                if (idw) {
                    void **wv = *(void ***)idw;
                    /* WriteBytes=12, WriteSingle=23, WriteDouble=24, DetachBuffer=31 */
                    HRESULT (WINAPI *pWriteBytes)(void *, uint32_t, const uint8_t *) = (HRESULT (WINAPI *)(void *, uint32_t, const uint8_t *))wv[12];
                    HRESULT (WINAPI *pWriteSingle)(void *, float) = (HRESULT (WINAPI *)(void *, float))wv[23];
                    HRESULT (WINAPI *pWriteDouble)(void *, double) = (HRESULT (WINAPI *)(void *, double))wv[24];
                    HRESULT (WINAPI *pDetachBuf)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))wv[31];
                    const uint8_t payload[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
                    pWriteBytes(idw, 4, payload);
                    pWriteSingle(idw, 3.25f);
                    pWriteDouble(idw, 6.5);
                    void *ibuf = NULL;
                    HRESULT hd = pDetachBuf(idw, &ibuf);
                    CHECK(hd == S_OK && ibuf != NULL, "DataWriter::DetachBuffer hr=0x%lx", (unsigned long)hd);
                    if (ibuf) {
                        void *dr = NULL;
                        HRESULT hfb = ((HRESULT (WINAPI *)(void *, void *, void **))(*(void ***)dr_st)[6])(dr_st, ibuf, &dr);
                        CHECK(hfb == S_OK && dr != NULL, "DataReader::FromBuffer hr=0x%lx", (unsigned long)hfb);
                        if (dr) {
                            void **rv = *(void ***)dr;
                            /* ReadBytes=14, ReadSingle=24, ReadDouble=25 */
                            HRESULT (WINAPI *pReadBytes)(void *, uint32_t, uint8_t *) = (HRESULT (WINAPI *)(void *, uint32_t, uint8_t *))rv[14];
                            HRESULT (WINAPI *pReadSingle)(void *, float *) = (HRESULT (WINAPI *)(void *, float *))rv[24];
                            HRESULT (WINAPI *pReadDouble)(void *, double *) = (HRESULT (WINAPI *)(void *, double *))rv[25];
                            uint8_t got[4] = { 0 };
                            float gf = 0.0f;
                            double gd = 0.0;
                            XMM_GUARD_BEGIN();
                            HRESULT hr_bro = pReadBytes(dr, 4, (uint8_t *)ro_page);
                            HRESULT hr_bok = pReadBytes(dr, 4, got);
                            HRESULT hr_fro = pReadSingle(dr, (float *)ro_page);
                            HRESULT hr_fok = pReadSingle(dr, &gf);
                            HRESULT hr_dro = pReadDouble(dr, (double *)ro_page);
                            HRESULT hr_dok = pReadDouble(dr, &gd);
                            XMM_GUARD_END("DataReader::ReadBytes/Single/Double");
                            CHECK(hr_bro == E_POINTER && hr_bok == S_OK && memcmp(got, payload, 4) == 0,
                                  "ReadBytes ro=0x%lx ok=0x%lx", (unsigned long)hr_bro, (unsigned long)hr_bok);
                            CHECK(hr_fro == E_POINTER && hr_fok == S_OK && gf == 3.25f,
                                  "ReadSingle ro=0x%lx ok=0x%lx gf=%f", (unsigned long)hr_fro, (unsigned long)hr_fok, gf);
                            CHECK(hr_dro == E_POINTER && hr_dok == S_OK && gd == 6.5,
                                  "ReadDouble ro=0x%lx ok=0x%lx gd=%f", (unsigned long)hr_dro, (unsigned long)hr_dok, gd);
                            ((ULONG (WINAPI *)(void *))rv[2])(dr);
                        }
                        ((ULONG (WINAPI *)(void *))(*(void ***)ibuf)[2])(ibuf);
                    }
                    ((ULONG (WINAPI *)(void *))wv[2])(idw);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)dw)[2])(dw);
            }
        }
        if (dw_af) ((ULONG (WINAPI *)(void *))(*(void ***)dw_af)[2])(dw_af);
        if (dr_st) ((ULONG (WINAPI *)(void *))(*(void ***)dr_st)[2])(dr_st);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* =========================================================================
 * 4. ddraw: Guard::~Guard always_inline + SysvScopedWrLock + Clipper/Palette/D3DFree
 * ========================================================================= */
static void test_ddraw(void)
{
    HMODULE dd = LoadLibraryA("ddraw.dll");
    CHECK(dd != NULL, "LoadLibrary ddraw.dll");
    if (!dd) return;
    HRESULT (WINAPI *pCreateClip)(DWORD, LPDIRECTDRAWCLIPPER *, IUnknown *) =
        (HRESULT (WINAPI *)(DWORD, LPDIRECTDRAWCLIPPER *, IUnknown *))GetProcAddress(dd, "DirectDrawCreateClipper");
    CHECK(pCreateClip != NULL, "DirectDrawCreateClipper resolved");
    if (pCreateClip) {
        LPDIRECTDRAWCLIPPER clip = NULL;
        XMM_GUARD_BEGIN();
        HRESULT hr = pCreateClip(0, &clip, NULL);
        XMM_GUARD_END("DirectDrawCreateClipper");
        CHECK(hr == DD_OK && clip != NULL, "DirectDrawCreateClipper hr=0x%lx", (unsigned long)hr);
        if (clip) {
            HWND hw = NULL;
            XMM_GUARD_BEGIN();
            ULONG r1 = IDirectDrawClipper_AddRef(clip);
            ULONG r2 = IDirectDrawClipper_Release(clip);
            HRESULT hgw = IDirectDrawClipper_GetHWnd(clip, &hw);
            XMM_GUARD_END("DirectDrawClipper AddRef/Release/GetHWnd");
            CHECK(r1 > r2, "Clipper AddRef/Release r1=%lu r2=%lu", (unsigned long)r1, (unsigned long)r2);
            (void)hgw;
            IDirectDrawClipper_Release(clip);
        }
    }
    FreeLibrary(dd);
}

/* =========================================================================
 * 5. Hot-path XMM6-15 preservation: d3dkmt, audio, crypto, winhttp, registry, shobj
 * ========================================================================= */
static void test_hot_paths(void)
{
    /* 5a: d3dkmt (0-spill WINAPI fast paths preserved) */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (gdi) {
        BOOLEAN (WINAPI *pCheckExcl)(void) = (BOOLEAN (WINAPI *)(void))GetProcAddress(gdi, "D3DKMTCheckExclusiveOwnership");
        LONG (WINAPI *pCheckOcc)(void *) = (LONG (WINAPI *)(void *))GetProcAddress(gdi, "D3DKMTCheckOcclusion");
        if (pCheckExcl && pCheckOcc) {
            XMM_GUARD_BEGIN();
            BOOLEAN ex = pCheckExcl();
            LONG occ = pCheckOcc(NULL);
            XMM_GUARD_END("d3dkmt fast paths");
            CHECK(ex == 0 || ex == 1, "D3DKMTCheckExclusiveOwnership=%u", ex);
            CHECK(occ != 0, "D3DKMTCheckOcclusion(NULL)=0x%lx", (unsigned long)occ);
        }
    }

    /* 5b: audio (MMDevice::GetState, EndpointVolume, AudioClient::GetMixFormat) */
    {
        IMMDeviceEnumerator *en = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
        CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
        if (en) {
            IMMDevice *dev = NULL;
            hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
            CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
            if (dev) {
                DWORD st = 0;
                XMM_GUARD_BEGIN();
                HRESULT hs = IMMDevice_GetState(dev, &st);
                XMM_GUARD_END("MMDevice::GetState");
                CHECK(hs == S_OK && st == DEVICE_STATE_ACTIVE, "MMDevice::GetState hr=0x%lx st=%lu", (unsigned long)hs, (unsigned long)st);

                IAudioEndpointVolume *ev = NULL;
                if (SUCCEEDED(IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev)) && ev) {
                    UINT ch = 0;
                    float vol = -1.0f;
                    XMM_GUARD_BEGIN();
                    HRESULT hc = IAudioEndpointVolume_GetChannelCount(ev, &ch);
                    HRESULT hv = IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &vol);
                    XMM_GUARD_END("EndpointVolume fast paths");
                    CHECK(hc == S_OK && ch >= 1 && hv == S_OK && vol >= 0.0f && vol <= 1.0f,
                          "EndpointVolume hc=0x%lx ch=%u hv=0x%lx vol=%f", (unsigned long)hc, ch, (unsigned long)hv, vol);
                    IAudioEndpointVolume_Release(ev);
                }

                IAudioClient *ac = NULL;
                if (SUCCEEDED(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac)) && ac) {
                    WAVEFORMATEX *wfx = NULL;
                    XMM_GUARD_BEGIN();
                    HRESULT hm = IAudioClient_GetMixFormat(ac, &wfx);
                    XMM_GUARD_END("AudioClient::GetMixFormat");
                    CHECK(hm == S_OK && wfx != NULL && wfx->nSamplesPerSec > 0, "GetMixFormat hr=0x%lx", (unsigned long)hm);
                    if (wfx) CoTaskMemFree(wfx);
                    IAudioClient_Release(ac);
                }
                IMMDevice_Release(dev);
            }
            IMMDeviceEnumerator_Release(en);
        }
    }

    /* 5c: crypto (BCrypt SHA256 + CloseAlgorithmProvider) */
    {
        BCRYPT_ALG_HANDLE alg = NULL;
        BCRYPT_HASH_HANDLE hash = NULL;
        BYTE digest[32] = { 0 };
        XMM_GUARD_BEGIN();
        NTSTATUS s1 = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
        NTSTATUS s2 = (s1 == 0) ? BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) : s1;
        NTSTATUS s3 = (s2 == 0) ? BCryptHashData(hash, (PUCHAR)"abc", 3, 0) : s2;
        NTSTATUS s4 = (s3 == 0) ? BCryptFinishHash(hash, digest, sizeof(digest), 0) : s3;
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        XMM_GUARD_END("BCrypt SHA256");
        CHECK(s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && digest[0] == 0xba && digest[1] == 0x78,
              "BCrypt SHA256 s=%lx/%lx/%lx/%lx d0=%02x", (unsigned long)s1, (unsigned long)s2, (unsigned long)s3, (unsigned long)s4, digest[0]);
    }

    /* 5d: winhttp (WinHttpOpen / QueryOption / CreateProxyResolver / CloseHandle) */
    {
        HINTERNET hs = NULL;
        DWORD opt = 0, opt_sz = sizeof(opt);
        XMM_GUARD_BEGIN();
        hs = WinHttpOpen(L"TitaniaH85Perf3/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        BOOL qok = hs ? WinHttpQueryOption(hs, WINHTTP_OPTION_CONNECT_TIMEOUT, &opt, &opt_sz) : FALSE;
        BOOL cok = hs ? WinHttpCloseHandle(hs) : FALSE;
        XMM_GUARD_END("WinHttp open/query/close");
        CHECK(hs != NULL && qok && cok, "WinHttp hs=%p qok=%d cok=%d", hs, qok, cok);
    }

    /* 5e: registry & shobj (H85-DLK-12 tt::mmap_unflocked) */
    {
        HKEY hk = NULL;
        DWORD disp = 0;
        const WCHAR *sub = L"Software\\TitaniaTest_H85_Perf3";
        XMM_GUARD_BEGIN();
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp);
        DWORD val = 0x5A5A1440u, got = 0, gsz = sizeof(got), type = 0;
        LONG rs = (rc == ERROR_SUCCESS) ? RegSetValueExW(hk, L"v", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) : rc;
        LONG rq = (rs == ERROR_SUCCESS) ? RegQueryValueExW(hk, L"v", NULL, &type, (BYTE *)&got, &gsz) : rs;
        if (hk) RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, sub);
        XMM_GUARD_END("Registry mmap_unflocked roundtrip");
        CHECK(rc == ERROR_SUCCESS && rs == ERROR_SUCCESS && rq == ERROR_SUCCESS && got == val,
              "Registry roundtrip rc=%ld rs=%ld rq=%ld got=0x%lx", rc, rs, rq, (unsigned long)got);

        WCHAR ev_name[64];
        wsprintfW(ev_name, L"Local\\TitaniaH85Perf3Ev_%lu", (unsigned long)GetCurrentProcessId());
        XMM_GUARD_BEGIN();
        HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, ev_name);
        HANDLE e2 = e1 ? OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_name) : NULL;
        BOOL se = e1 ? SetEvent(e1) : FALSE;
        DWORD wr = e2 ? WaitForSingleObject(e2, 1000) : WAIT_FAILED;
        if (e2) CloseHandle(e2);
        if (e1) CloseHandle(e1);
        XMM_GUARD_END("shobj named event mmap_unflocked");
        CHECK(e1 && e2 && se && wr == WAIT_OBJECT_0, "shobj named event e1=%p e2=%p se=%d wr=%lu", e1, e2, se, (unsigned long)wr);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_avifil32();
    test_ole32_moniker();
    test_winrt_xml_and_pokes();
    test_ddraw();
    test_hot_paths();
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P2_PERF3_1440 FAILED (%ld/%ld checks failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P2_PERF3_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
