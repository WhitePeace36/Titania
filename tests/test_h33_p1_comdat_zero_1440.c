/*
 * test_h33_p1_comdat_zero_1440.c — Bug Hunt 33 P1 (H33-DLK-03, H33-AV-05) & final 5 COMDAT
 * tt_peek_table elimination regression test (dual-arch x86_64 & i386):
 *   1. p4_com_classes: SpVoice::Speak(SPF_ASYNC) normal + RO out-pointer + TerminateThread during
 *      async spawn recovery (H33-DLK-03: no deadlock in WaitUntilDone / Speak / Release), plus
 *      SpVoice::GetInfo/GetVoice, SpStream::Read/Write/GetBaseStream, DataConvert::GetConversionSize
 *      bad-pointer fault recovery.
 *   2. p2_web_ifaces: XMLDSOControl::get_XMLDocument, VBSAXXMLReader::getProperty/Invoke, and
 *      MXXMLFilter::getFeature/getProperty/get_contentHandler bad-pointer fault recovery + valid paths.
 *   3. shell_ext: SHGetThreadUndoManager -> UndoUnitsEnum::Next RO/NOACCESS fault recovery (refcount
 *      conserved) + valid enumeration.
 *   4. d2d1: PrintControl::AddPage bad ticket pointer fault recovery (non-COMDAT safe_com_vtable) +
 *      valid AddPage.
 *   5. mfsinks: Sink::GetPresentationClock & ArchiveMediaSink::GetPresentationClock RO/NOACCESS fault
 *      recovery + H33-AV-05 ArchiveMediaSink::Shutdown SEH unwind across RemoveClockStateSink AppCall
 *      (zero COM ref leaks on byte stream / clock / sink).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0144033u

static jmp_buf g_jb;
static volatile LONG g_armed = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (!g_armed || ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CATCH_EXC(call) __extension__({ int caught_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else caught_ = 1; g_armed = 0; caught_; })

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static ULONG com_refcnt(void *p) { com_addref(p); return com_rel(p); }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }
static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* =========================================================================
 * 1. p4_com_classes: H33-DLK-03 (SpVoice SPF_ASYNC TerminateThread) + COMDAT probes
 * ========================================================================= */
static const GUID CLSID_SpVoice_               = { 0x96749377, 0x3391, 0x11D2, { 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const GUID IID_ISpVoice_                = { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4 } };
static const GUID CLSID_SpStream_              = { 0x715D9C59, 0x4442, 0x11D2, { 0x96, 0x05, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28 } };
static const GUID IID_ISpStream_               = { 0x12E3CCA9, 0x7518, 0x44C5, { 0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E } };
static const GUID CLSID_OLEDB_CONVERSIONLIB_   = { 0xC8B522D1, 0x5CF3, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID IID_IDataConvert_            = { 0x0C733A8D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };

typedef struct {
    void *voice;
    HANDLE started_ev;
    volatile LONG iters;
} SpKillCtx;

static DWORD WINAPI sp_async_spammer(void *arg)
{
    SpKillCtx *c = (SpKillCtx *)arg;
    typedef HRESULT (WINAPI *speak_t)(void *, const WCHAR *, DWORD, ULONG *);
    speak_t pSpeak = (speak_t)vt_slot(c->voice, 20);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    SetEvent(c->started_ev);
    for (;;) {
        ULONG sn = 0;
        pSpeak(c->voice, L"async speak", 1u /* SPF_ASYNC */, &sn);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_p4_com_classes(void *ro_page, void *na_page)
{
    void *voice = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SpVoice_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpVoice_, &voice);
    CHECK(SUCCEEDED(hr) && voice != NULL, "CoCreate SpVoice hr=%#lx", (unsigned long)hr);
    if (voice) {
        typedef HRESULT (WINAPI *get_info_t)(void *, void *);
        typedef HRESULT (WINAPI *get_voice_t)(void *, void **);
        typedef HRESULT (WINAPI *speak_t)(void *, const WCHAR *, DWORD, ULONG *);
        typedef HRESULT (WINAPI *wait_t)(void *, ULONG);

        /* COMDAT bad-pointer fault checks */
        hr = ((get_info_t)vt_slot(voice, 12))(voice, ro_page);
        CHECK(hr == E_POINTER, "SpVoice::GetInfo(ro) hr=%#lx", (unsigned long)hr);
        BYTE evinfo[32];
        memset(evinfo, 0, sizeof(evinfo));
        hr = ((get_info_t)vt_slot(voice, 12))(voice, evinfo);
        CHECK(SUCCEEDED(hr), "SpVoice::GetInfo(valid) hr=%#lx", (unsigned long)hr);

        hr = ((get_voice_t)vt_slot(voice, 19))(voice, (void **)ro_page);
        CHECK(hr == E_POINTER, "SpVoice::GetVoice(ro) hr=%#lx", (unsigned long)hr);
        void *vtok = NULL;
        hr = ((get_voice_t)vt_slot(voice, 19))(voice, &vtok);
        CHECK(SUCCEEDED(hr) && vtok != NULL, "SpVoice::GetVoice(valid) hr=%#lx", (unsigned long)hr);
        if (vtok) com_rel(vtok);

        /* Normal SPF_ASYNC + WaitUntilDone */
        ULONG sn1 = 0;
        hr = ((speak_t)vt_slot(voice, 20))(voice, L"hello world", 1u /* SPF_ASYNC */, &sn1);
        CHECK(SUCCEEDED(hr) && sn1 >= 1, "SpVoice::Speak(SPF_ASYNC) hr=%#lx sn=%lu", (unsigned long)hr, (unsigned long)sn1);
        hr = ((wait_t)vt_slot(voice, 32))(voice, 5000);
        CHECK(hr == S_OK, "SpVoice::WaitUntilDone(normal) hr=%#lx", (unsigned long)hr);

        /* SPF_ASYNC with RO stream-number out pointer (p4_poke fault safety) */
        hr = ((speak_t)vt_slot(voice, 20))(voice, L"ro out", 1u /* SPF_ASYNC */, (ULONG *)ro_page);
        CHECK(hr == E_POINTER, "SpVoice::Speak(SPF_ASYNC, ro) hr=%#lx", (unsigned long)hr);
        hr = ((wait_t)vt_slot(voice, 32))(voice, 5000);
        CHECK(hr == S_OK, "SpVoice::WaitUntilDone(after ro) hr=%#lx", (unsigned long)hr);

        /* H33-DLK-03: TerminateThread during SPF_ASYNC spawn must never stick spawning_/speaking_ */
        for (int round = 0; round < 10; round++) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            SpKillCtx kctx = { voice, ev, 0 };
            HANDLE th = CreateThread(NULL, 0, sp_async_spammer, &kctx, 0, NULL);
            CHECK(th != NULL, "CreateThread sp_async_spammer round=%d", round);
            if (th) {
                WaitForSingleObject(ev, 2000);
                Sleep((DWORD)(round % 3));
                BOOL ok = TerminateThread(th, 0xDEADu);
                CHECK(ok, "TerminateThread sp_async_spammer round=%d", round);
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
            }
            CloseHandle(ev);

            /* Must NOT deadlock in WaitUntilDone or subsequent Speak! */
            hr = ((wait_t)vt_slot(voice, 32))(voice, 3000);
            CHECK(hr == S_OK, "H33-DLK-03 WaitUntilDone after TerminateThread round=%d hr=%#lx", round, (unsigned long)hr);
            ULONG sn_after = 0;
            hr = ((speak_t)vt_slot(voice, 20))(voice, L"recovered", 1u /* SPF_ASYNC */, &sn_after);
            CHECK(SUCCEEDED(hr) && sn_after > 0, "H33-DLK-03 Speak after TerminateThread round=%d hr=%#lx", round, (unsigned long)hr);
            hr = ((wait_t)vt_slot(voice, 32))(voice, 3000);
            CHECK(hr == S_OK, "H33-DLK-03 WaitUntilDone(recovered) round=%d hr=%#lx", round, (unsigned long)hr);
        }
        com_rel(voice);
    }

    /* SpStream COMDAT fault checks */
    void *stm = NULL;
    hr = CoCreateInstance(&CLSID_SpStream_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CoCreate SpStream hr=%#lx", (unsigned long)hr);
    if (stm) {
        typedef HRESULT (WINAPI *read_t)(void *, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *write_t)(void *, const void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *get_base_t)(void *, void **);
        ULONG got = 0;
        BYTE buf[8] = {0};
        hr = ((read_t)vt_slot(stm, 3))(stm, ro_page, 4, &got);
        CHECK(FAILED(hr), "SpStream::Read(ro buf) hr=%#lx", (unsigned long)hr);
        hr = ((read_t)vt_slot(stm, 3))(stm, buf, 4, (ULONG *)ro_page);
        CHECK(FAILED(hr), "SpStream::Read(ro pcb) hr=%#lx", (unsigned long)hr);
        hr = ((write_t)vt_slot(stm, 4))(stm, na_page, 4, &got);
        CHECK(FAILED(hr), "SpStream::Write(na buf) hr=%#lx", (unsigned long)hr);
        hr = ((get_base_t)vt_slot(stm, 16))(stm, (void **)ro_page);
        CHECK(hr == E_POINTER, "SpStream::GetBaseStream(ro) hr=%#lx", (unsigned long)hr);
        com_rel(stm);
    }

    /* DataConvert COMDAT fault checks (p4_peek_len + tt_probe_poke_copy) */
    void *dc = NULL;
    hr = CoCreateInstance(&CLSID_OLEDB_CONVERSIONLIB_, NULL, CLSCTX_INPROC_SERVER, &IID_IDataConvert_, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "CoCreate DataConvert hr=%#lx", (unsigned long)hr);
    if (dc) {
        typedef HRESULT (WINAPI *gcs_t)(void *, WORD, WORD, SIZE_T *, SIZE_T *, void *);
        SIZE_T slen = 0, dlen = 0;
        /* p4_peek_len catches NOACCESS fault safely and falls back to 110 bytes */
        hr = ((gcs_t)vt_slot(dc, 5))(dc, 130 /* DBTYPE_WSTR */, 129 /* DBTYPE_STR */, NULL, &dlen, na_page);
        CHECK(hr == S_OK && dlen == 110, "DataConvert::GetConversionSize(na_page WSTR) hr=%#lx dlen=%lu",
              (unsigned long)hr, (unsigned long)dlen);
        hr = ((gcs_t)vt_slot(dc, 5))(dc, 130 /* DBTYPE_WSTR */, 129 /* DBTYPE_STR */, &slen, (SIZE_T *)ro_page, (void *)L"abc");
        CHECK(hr == E_INVALIDARG || hr == E_POINTER, "DataConvert::GetConversionSize(ro dst_len) hr=%#lx", (unsigned long)hr);
        slen = 6;
        dlen = 0;
        hr = ((gcs_t)vt_slot(dc, 5))(dc, 130 /* DBTYPE_WSTR */, 129 /* DBTYPE_STR */, &slen, &dlen, (void *)L"abc");
        CHECK(SUCCEEDED(hr) && dlen >= 3, "DataConvert::GetConversionSize(valid) hr=%#lx dlen=%lu", (unsigned long)hr, (unsigned long)dlen);
        com_rel(dc);
    }
}

/* =========================================================================
 * 2. p2_web_ifaces: XMLDSOControl + VBSAXXMLReader + MXXMLFilter COMDAT probes
 * ========================================================================= */
static const GUID CLSID_XMLDSOControl_   = { 0x550DDA30, 0x0541, 0x11D2, { 0x9C, 0xA9, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39 } };
static const GUID IID_IDSOControl_       = { 0x310AFA62, 0x0575, 0x11D2, { 0x9C, 0xA9, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39 } };
static const GUID CLSID_SAXXMLReader60_  = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID IID_IVBSAXXMLReader_   = { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7, 0x28, 0x45, 0x31, 0xAF, 0x74, 0x94, 0x5F } };
static const GUID IID_IMXXMLFilter_      = { 0xC90352F7, 0x643C, 0x4FBC, { 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD } };

static void test_p2_web_ifaces(void *ro_page, void *na_page)
{
    void *dso = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLDSOControl_, NULL, CLSCTX_INPROC_SERVER, &IID_IDSOControl_, &dso);
    CHECK(SUCCEEDED(hr) && dso != NULL, "CoCreate XMLDSOControl hr=%#lx", (unsigned long)hr);
    if (dso) {
        typedef HRESULT (WINAPI *get_doc_t)(void *, void **);
        hr = ((get_doc_t)vt_slot(dso, 7))(dso, (void **)ro_page);
        CHECK(hr == E_POINTER, "DSOControl::get_XMLDocument(ro) hr=%#lx", (unsigned long)hr);
        hr = ((get_doc_t)vt_slot(dso, 7))(dso, (void **)na_page);
        CHECK(hr == E_POINTER, "DSOControl::get_XMLDocument(na) hr=%#lx", (unsigned long)hr);
        void *doc = NULL;
        hr = ((get_doc_t)vt_slot(dso, 7))(dso, &doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "DSOControl::get_XMLDocument(valid) hr=%#lx", (unsigned long)hr);
        if (doc) com_rel(doc);
        com_rel(dso);
    }

    void *vb = NULL;
    hr = CoCreateInstance(&CLSID_SAXXMLReader60_, NULL, CLSCTX_INPROC_SERVER, &IID_IVBSAXXMLReader_, &vb);
    CHECK(SUCCEEDED(hr) && vb != NULL, "CoCreate SAXXMLReader60(IVBSAXXMLReader) hr=%#lx", (unsigned long)hr);
    if (vb) {
        typedef HRESULT (WINAPI *invoke_t)(void *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
        typedef HRESULT (WINAPI *get_prop_t)(void *, BSTR, VARIANT *);
        BSTR prop = SysAllocString(L"http://xml.org/sax/properties/lexical-handler");
        hr = ((get_prop_t)vt_slot(vb, 9))(vb, prop, (VARIANT *)ro_page);
        CHECK(hr == E_POINTER, "VBSAXXMLReader::getProperty(ro) hr=%#lx", (unsigned long)hr);

        /* Invoke with NOACCESS DISPPARAMS (tt_probe_peek_copy) and RO result (tt_probe_poke_copy) */
        static const GUID kGUID_NULL = { 0 };
        hr = ((invoke_t)vt_slot(vb, 6))(vb, 0x507, &kGUID_NULL, 0, DISPATCH_PROPERTYPUTREF, (DISPPARAMS *)na_page, NULL, NULL, NULL);
        CHECK(hr == DISP_E_BADPARAMCOUNT, "VBSAXXMLReader::Invoke(put na dp) hr=%#lx", (unsigned long)hr);
        DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
        hr = ((invoke_t)vt_slot(vb, 6))(vb, 0x507, &kGUID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, (VARIANT *)ro_page, NULL, NULL);
        CHECK(hr == E_POINTER, "VBSAXXMLReader::Invoke(get ro res) hr=%#lx", (unsigned long)hr);
        VARIANT rv;
        VariantInit(&rv);
        hr = ((invoke_t)vt_slot(vb, 6))(vb, 0x507, &kGUID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &rv, NULL, NULL);
        CHECK(SUCCEEDED(hr), "VBSAXXMLReader::Invoke(get valid) hr=%#lx", (unsigned long)hr);
        VariantClear(&rv);

        void *flt = NULL;
        hr = com_qi(vb, &IID_IMXXMLFilter_, &flt);
        if (SUCCEEDED(hr) && flt) {
            typedef HRESULT (WINAPI *get_feat_t)(void *, BSTR, VARIANT_BOOL *);
            typedef HRESULT (WINAPI *get_ch_t)(void *, void **);
            BSTR fname = SysAllocString(L"http://xml.org/sax/features/namespaces");
            hr = ((get_feat_t)vt_slot(flt, 7))(flt, fname, (VARIANT_BOOL *)ro_page);
            CHECK(hr == E_POINTER, "MXXMLFilter::getFeature(ro) hr=%#lx", (unsigned long)hr);
            hr = ((get_prop_t)vt_slot(flt, 9))(flt, prop, (VARIANT *)ro_page);
            CHECK(hr == E_POINTER, "MXXMLFilter::getProperty(ro) hr=%#lx", (unsigned long)hr);
            hr = ((get_ch_t)vt_slot(flt, 13))(flt, (void **)ro_page);
            CHECK(hr == E_POINTER, "MXXMLFilter::get_contentHandler(ro) hr=%#lx", (unsigned long)hr);
            SysFreeString(fname);
            com_rel(flt);
        }
        SysFreeString(prop);
        com_rel(vb);
    }
}

/* =========================================================================
 * 3. shell_ext: UndoUnitsEnum::Next COMDAT probe
 * ========================================================================= */
typedef struct MockUndoUnit {
    void **vt;
    LONG refs;
} MockUndoUnit;

static HRESULT WINAPI uu_qi(MockUndoUnit *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI uu_addref(MockUndoUnit *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI uu_release(MockUndoUnit *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI uu_do(MockUndoUnit *o, void *m) { (void)o; (void)m; return S_OK; }
static HRESULT WINAPI uu_desc(MockUndoUnit *o, WCHAR **b) { (void)o; if (b) *b = SysAllocString(L"mock"); return S_OK; }
static HRESULT WINAPI uu_type(MockUndoUnit *o, GUID *g, LONG *id) { (void)o; if (g) memset(g, 0, sizeof(*g)); if (id) *id = 1; return S_OK; }
static HRESULT WINAPI uu_nextadd(MockUndoUnit *o) { (void)o; return S_OK; }
static void *g_uu_vt[7] = {
    (void *)uu_qi, (void *)uu_addref, (void *)uu_release,
    (void *)uu_do, (void *)uu_desc, (void *)uu_type, (void *)uu_nextadd
};

static void test_shell_ext(void *ro_page, void *na_page)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibrary shell32.dll");
    if (!hsh) return;
    typedef HRESULT (WINAPI *get_um_t)(void **, BOOL);
    get_um_t pGetUM = (get_um_t)(void *)GetProcAddress(hsh, "SHELL32_SHGetThreadUndoManager");
    CHECK(pGetUM != NULL, "SHELL32_SHGetThreadUndoManager export");
    if (!pGetUM) { FreeLibrary(hsh); return; }

    void *um = NULL;
    HRESULT hr = pGetUM(&um, TRUE);
    CHECK(SUCCEEDED(hr) && um != NULL, "SHGetThreadUndoManager hr=%#lx", (unsigned long)hr);
    if (um) {
        typedef HRESULT (WINAPI *add_t)(void *, void *);
        typedef HRESULT (WINAPI *enum_t)(void *, void **);
        typedef HRESULT (WINAPI *next_t)(void *, ULONG, void **, ULONG *);
        typedef HRESULT (WINAPI *reset_t)(void *);

        MockUndoUnit unit = { g_uu_vt, 1 };
        hr = ((add_t)vt_slot(um, 5))(um, &unit);
        CHECK(SUCCEEDED(hr) && unit.refs >= 2, "UndoManager::Add hr=%#lx refs=%ld", (unsigned long)hr, (long)unit.refs);

        void *en = NULL;
        hr = ((enum_t)vt_slot(um, 10))(um, &en);
        CHECK(SUCCEEDED(hr) && en != NULL, "UndoManager::EnumUndoable hr=%#lx", (unsigned long)hr);
        if (en) {
            LONG refs_before = unit.refs;
            ULONG fetched = 0x99;
            hr = ((next_t)vt_slot(en, 3))(en, 1, (void **)ro_page, &fetched);
            CHECK(hr == E_POINTER && unit.refs == refs_before, "UndoUnitsEnum::Next(ro) hr=%#lx refs=%ld vs %ld",
                  (unsigned long)hr, (long)unit.refs, (long)refs_before);
            hr = ((reset_t)vt_slot(en, 5))(en);
            CHECK(SUCCEEDED(hr), "UndoUnitsEnum::Reset hr=%#lx", (unsigned long)hr);
            hr = ((next_t)vt_slot(en, 3))(en, 1, (void **)na_page, &fetched);
            CHECK(hr == E_POINTER && unit.refs == refs_before, "UndoUnitsEnum::Next(na) hr=%#lx refs=%ld vs %ld",
                  (unsigned long)hr, (long)unit.refs, (long)refs_before);

            hr = ((reset_t)vt_slot(en, 5))(en);
            void *got_u = NULL;
            fetched = 0;
            hr = ((next_t)vt_slot(en, 3))(en, 1, &got_u, &fetched);
            CHECK(hr == S_OK && fetched == 1 && got_u == &unit, "UndoUnitsEnum::Next(valid) hr=%#lx fetched=%lu",
                  (unsigned long)hr, (unsigned long)fetched);
            if (got_u) com_rel(got_u);
            com_rel(en);
        }
        /* Discard unit from thread undo manager before stack MockUndoUnit goes out of scope */
        typedef HRESULT (WINAPI *disc_t)(void *, void *);
        ((disc_t)vt_slot(um, 7))(um, NULL);
        CHECK(unit.refs == 1, "UndoManager::DiscardFrom released unit (refs=%ld)", (long)unit.refs);
        com_rel(um);
    }
    FreeLibrary(hsh);
}

/* =========================================================================
 * 4. d2d1: PrintControl::AddPage non-COMDAT safe_com_vtable probe
 * ========================================================================= */
static const GUID IID_ID2D1Factory1_        = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID3D11Device_         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_ = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind;
    struct MockD3D *dev;
} MockD3D;

static void *g_d3d_dev_vt[56];
static void *g_d3d_ctx_vt[120];
static void *g_d3d_res_vt[16];

static MockD3D *d3d_new(void **vt, int kind, MockD3D *dev)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof(*o));
    o->vt = vt; o->refs = 1; o->kind = kind; o->dev = dev;
    return o;
}
static ULONG WINAPI d3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI d3d_release(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI d3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown) ||
        (o->kind == 0 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) ||
        (o->kind == 1 && guid_eq(iid, &IID_ID3D11DeviceContext1_))) {
        d3d_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI d3d_create_obj(MockD3D *d, const void *a, const void *b, void **out) { (void)a; (void)b; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static HRESULT WINAPI d3d_create_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **out) { (void)a; (void)b; (void)c; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static HRESULT WINAPI d3d_create_st(MockD3D *d, const void *a, void **out) { (void)a; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static UINT WINAPI d3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI d3d_rem(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI d3d_imm_ctx(MockD3D *d, void **out) { *out = d3d_new(g_d3d_ctx_vt, 1, d); }
static HRESULT WINAPI d3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{ (void)f; (void)fl; (void)n; (void)sdk; (void)iid; if (ch) *ch = 0xb000; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }

static void init_d3d_vt(void)
{
    g_d3d_res_vt[0] = (void *)d3d_qi; g_d3d_res_vt[1] = (void *)d3d_addref; g_d3d_res_vt[2] = (void *)d3d_release;
    g_d3d_ctx_vt[0] = (void *)d3d_qi; g_d3d_ctx_vt[1] = (void *)d3d_addref; g_d3d_ctx_vt[2] = (void *)d3d_release;
    g_d3d_dev_vt[0] = (void *)d3d_qi; g_d3d_dev_vt[1] = (void *)d3d_addref; g_d3d_dev_vt[2] = (void *)d3d_release;
    g_d3d_dev_vt[3] = (void *)d3d_create_obj; g_d3d_dev_vt[5] = (void *)d3d_create_obj;
    g_d3d_dev_vt[7] = (void *)d3d_create_obj; g_d3d_dev_vt[9] = (void *)d3d_create_obj;
    g_d3d_dev_vt[12] = (void *)d3d_create_sh; g_d3d_dev_vt[15] = (void *)d3d_create_sh;
    g_d3d_dev_vt[20] = (void *)d3d_create_st; g_d3d_dev_vt[22] = (void *)d3d_create_st;
    g_d3d_dev_vt[23] = (void *)d3d_create_st;
    g_d3d_dev_vt[37] = (void *)d3d_fl; g_d3d_dev_vt[39] = (void *)d3d_rem;
    g_d3d_dev_vt[40] = (void *)d3d_imm_ctx; g_d3d_dev_vt[47] = (void *)d3d_ctx_state;
}

typedef struct SimpleUnk { void **vt; LONG refs; } SimpleUnk;
static HRESULT WINAPI su_qi(SimpleUnk *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(SimpleUnk *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI su_release(SimpleUnk *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static void *g_su_vt[3] = { (void *)su_qi, (void *)su_addref, (void *)su_release };

static void test_d2d1(void *ro_page, void *na_page)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary d2d1.dll");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *cfac_t)(UINT32, const GUID *, const void *, void **);
    cfac_t pCreateFactory = (cfac_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory export");
    if (!pCreateFactory) { FreeLibrary(hd2d); return; }

    void *fac = NULL;
    HRESULT hr = pCreateFactory(1, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    init_d3d_vt();
    MockD3D *mdev = d3d_new(g_d3d_dev_vt, 0, NULL);
    void *dev = NULL;
    typedef HRESULT (WINAPI *cdev_t)(void *, void *, void **);
    hr = ((cdev_t)vt_slot(fac, 17))(fac, mdev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "ID2D1Factory1::CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) {
        typedef HRESULT (WINAPI *cdc_t)(void *, UINT32, ID2D1DeviceContext **);
        typedef HRESULT (WINAPI *cpc_t)(void *, void *, void *, const void *, ID2D1PrintControl **);
        ID2D1DeviceContext *dc = NULL;
        hr = ((cdc_t)vt_slot(dev, 4))(dev, 0, &dc);
        CHECK(SUCCEEDED(hr) && dc != NULL, "ID2D1Device::CreateDeviceContext hr=%#lx", (unsigned long)hr);

        SimpleUnk wic = { g_su_vt, 1 };
        SimpleUnk tgt = { g_su_vt, 1 };
        ID2D1PrintControl *pc = NULL;
        hr = ((cpc_t)vt_slot(dev, 5))(dev, &wic, &tgt, NULL, &pc);
        CHECK(SUCCEEDED(hr) && pc != NULL, "ID2D1Device::CreatePrintControl hr=%#lx", (unsigned long)hr);

        if (dc && pc) {
            ID2D1CommandList *cl = NULL;
            hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
            CHECK(SUCCEEDED(hr) && cl != NULL, "CreateCommandList hr=%#lx", (unsigned long)hr);
            if (cl) {
                typedef HRESULT (WINAPI *cl_close_t)(void *);
                typedef HRESULT (WINAPI *pc_addpage_t)(void *, void *, D2D1_SIZE_F, void *, D2D1_TAG *, D2D1_TAG *);
                hr = ((cl_close_t)vt_slot(cl, 5))(cl);
                CHECK(SUCCEEDED(hr), "CommandList::Close hr=%#lx", (unsigned long)hr);

                D2D1_SIZE_F sz = { 100.0f, 100.0f };
                D2D1_TAG t1 = 1, t2 = 2;
                /* Non-COMDAT PrintControl::AddPage live safe_com_vtable fault recovery */
                hr = ((pc_addpage_t)vt_slot(pc, 3))(pc, cl, sz, na_page, &t1, &t2);
                CHECK(hr == E_INVALIDARG, "PrintControl::AddPage(na ticket) hr=%#lx", (unsigned long)hr);
                hr = ((pc_addpage_t)vt_slot(pc, 3))(pc, cl, sz, NULL, (D2D1_TAG *)ro_page, &t2);
                CHECK(hr == E_INVALIDARG, "PrintControl::AddPage(ro tag1) hr=%#lx", (unsigned long)hr);
                hr = ((pc_addpage_t)vt_slot(pc, 3))(pc, cl, sz, NULL, &t1, &t2);
                CHECK(SUCCEEDED(hr), "PrintControl::AddPage(valid) hr=%#lx", (unsigned long)hr);
                com_rel(cl);
            }
        }
        if (pc) {
            typedef HRESULT (WINAPI *pc_close_t)(void *);
            ((pc_close_t)vt_slot(pc, 4))(pc);
            com_rel(pc);
        }
        if (dc) com_rel(dc);
        CHECK(wic.refs == 1 && tgt.refs == 1, "PrintControl released wic/tgt (wic=%ld tgt=%ld)", (long)wic.refs, (long)tgt.refs);
        com_rel(dev);
    }
    com_rel(mdev);
    com_rel(fac);
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 5. mfsinks: Sink::GetPresentationClock COMDAT probe + H33-AV-05 ArchiveSink::Shutdown SEH unwind
 * ========================================================================= */
typedef struct MockClock {
    void **vt;
    LONG refs;
    int throw_on_remove;
    int remove_calls;
} MockClock;

static HRESULT WINAPI mc_qi(MockClock *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mc_addref(MockClock *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI mc_release(MockClock *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI mc_get_caps(MockClock *o, DWORD *c) { (void)o; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI mc_get_corr(MockClock *o, DWORD r, LONGLONG *c, LONGLONG *s) { (void)o; (void)r; if (c) *c = 0; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI mc_get_ckey(MockClock *o, DWORD *k) { (void)o; if (k) *k = 0; return S_OK; }
static HRESULT WINAPI mc_get_state(MockClock *o, DWORD r, DWORD *s) { (void)o; (void)r; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI mc_get_props(MockClock *o, void *p) { (void)o; (void)p; return S_OK; }
static HRESULT WINAPI mc_set_ts(MockClock *o, void *s) { (void)o; (void)s; return S_OK; }
static HRESULT WINAPI mc_get_ts(MockClock *o, void **s) { if (!s) return E_POINTER; InterlockedIncrement(&o->refs); *s = o; return S_OK; }
static HRESULT WINAPI mc_get_time(MockClock *o, LONGLONG *t) { (void)o; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI mc_add_sink(MockClock *o, void *s) { (void)o; (void)s; return S_OK; }
static HRESULT WINAPI mc_rem_sink(MockClock *o, void *s)
{
    (void)s;
    o->remove_calls++;
    if (o->throw_on_remove) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mc_start(MockClock *o, LONGLONG off) { (void)o; (void)off; return S_OK; }
static HRESULT WINAPI mc_stop(MockClock *o) { (void)o; return S_OK; }
static HRESULT WINAPI mc_pause(MockClock *o) { (void)o; return S_OK; }

static void *g_mc_vt[16] = {
    (void *)mc_qi, (void *)mc_addref, (void *)mc_release,
    (void *)mc_get_caps, (void *)mc_get_corr, (void *)mc_get_ckey, (void *)mc_get_state, (void *)mc_get_props,
    (void *)mc_set_ts, (void *)mc_get_ts, (void *)mc_get_time, (void *)mc_add_sink, (void *)mc_rem_sink,
    (void *)mc_start, (void *)mc_stop, (void *)mc_pause
};

typedef struct MockByteStream {
    void **vt;
    LONG refs;
} MockByteStream;

static HRESULT WINAPI mbs_qi(MockByteStream *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbs_addref(MockByteStream *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI mbs_release(MockByteStream *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI mbs_caps(MockByteStream *o, DWORD *c) { (void)o; if (c) *c = 0x6u; return S_OK; }
static HRESULT WINAPI mbs_qword_out(MockByteStream *o, ULONGLONG *v) { (void)o; if (v) *v = 0; return S_OK; }
static HRESULT WINAPI mbs_qword_in(MockByteStream *o, ULONGLONG v) { (void)o; (void)v; return S_OK; }
static HRESULT WINAPI mbs_eos(MockByteStream *o, BOOL *b) { (void)o; if (b) *b = FALSE; return S_OK; }
static HRESULT WINAPI mbs_rw(MockByteStream *o, void *buf, ULONG n, ULONG *done) { (void)o; (void)buf; if (done) *done = n; return S_OK; }
static HRESULT WINAPI mbs_beg(MockByteStream *o, void *buf, ULONG n, void *cb, void *st) { (void)o; (void)buf; (void)n; (void)cb; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_end(MockByteStream *o, void *r, ULONG *done) { (void)o; (void)r; (void)done; return E_NOTIMPL; }
static HRESULT WINAPI mbs_seek(MockByteStream *o, int org, LONGLONG off, DWORD f, ULONGLONG *pos) { (void)o; (void)org; (void)off; (void)f; if (pos) *pos = 0; return S_OK; }
static HRESULT WINAPI mbs_void(MockByteStream *o) { (void)o; return S_OK; }

static void *g_mbs_vt[18] = {
    (void *)mbs_qi, (void *)mbs_addref, (void *)mbs_release,
    (void *)mbs_caps, (void *)mbs_qword_out, (void *)mbs_qword_in, (void *)mbs_qword_out, (void *)mbs_qword_in,
    (void *)mbs_eos, (void *)mbs_rw, (void *)mbs_beg, (void *)mbs_end,
    (void *)mbs_rw, (void *)mbs_beg, (void *)mbs_end, (void *)mbs_seek, (void *)mbs_void, (void *)mbs_void
};

static void test_mfsinks(void *ro_page, void *na_page)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary mf.dll");
    if (!hmf) return;

    typedef HRESULT (WINAPI *mf_ar_t)(void *, void **);
    typedef HRESULT (WINAPI *mf_mp3_t)(void *, void **);
    typedef HRESULT (WINAPI *set_clk_t)(void *, void *);
    typedef HRESULT (WINAPI *get_clk_t)(void *, void **);
    typedef HRESULT (WINAPI *shut_t)(void *);

    /* 5a. Sink::GetPresentationClock COMDAT tt_peek_table elimination check */
    mf_ar_t pAR = (mf_ar_t)(void *)GetProcAddress(hmf, "MFCreateAudioRenderer");
    CHECK(pAR != NULL, "MFCreateAudioRenderer export");
    if (pAR) {
        void *asink = NULL;
        HRESULT hr = pAR(NULL, &asink);
        CHECK(SUCCEEDED(hr) && asink != NULL, "MFCreateAudioRenderer hr=%#lx", (unsigned long)hr);
        if (asink) {
            MockClock clk = { g_mc_vt, 1, 0, 0 };
            hr = ((set_clk_t)vt_slot(asink, 9))(asink, &clk);
            CHECK(SUCCEEDED(hr) && clk.refs == 2, "AudioRenderer::SetPresentationClock hr=%#lx refs=%ld",
                  (unsigned long)hr, (long)clk.refs);
            hr = ((get_clk_t)vt_slot(asink, 10))(asink, (void **)ro_page);
            CHECK(hr == E_POINTER && clk.refs == 2, "Sink::GetPresentationClock(ro) hr=%#lx refs=%ld",
                  (unsigned long)hr, (long)clk.refs);
            hr = ((get_clk_t)vt_slot(asink, 10))(asink, (void **)na_page);
            CHECK(hr == E_POINTER && clk.refs == 2, "Sink::GetPresentationClock(na) hr=%#lx refs=%ld",
                  (unsigned long)hr, (long)clk.refs);
            void *got_clk = NULL;
            hr = ((get_clk_t)vt_slot(asink, 10))(asink, &got_clk);
            CHECK(SUCCEEDED(hr) && got_clk == &clk && clk.refs == 3, "Sink::GetPresentationClock(valid) hr=%#lx refs=%ld",
                  (unsigned long)hr, (long)clk.refs);
            if (got_clk) com_rel(got_clk);
            hr = ((shut_t)vt_slot(asink, 11))(asink);
            CHECK(SUCCEEDED(hr), "AudioRenderer::Shutdown hr=%#lx", (unsigned long)hr);
            com_rel(asink);
            CHECK(clk.refs == 1, "AudioRenderer released clock (refs=%ld)", (long)clk.refs);
        }
    }

    /* 5b. H33-AV-05: ArchiveMediaSink::Shutdown SEH unwind across RemoveClockStateSink AppCall + RO GetPresentationClock */
    mf_mp3_t pMP3 = (mf_mp3_t)(void *)GetProcAddress(hmf, "MFCreateMP3MediaSink");
    CHECK(pMP3 != NULL, "MFCreateMP3MediaSink export");
    if (pMP3) {
        MockByteStream bs = { g_mbs_vt, 1 };
        void *msink = NULL;
        HRESULT hr = pMP3(&bs, &msink);
        CHECK(SUCCEEDED(hr) && msink != NULL, "MFCreateMP3MediaSink hr=%#lx", (unsigned long)hr);
        if (msink) {
            MockClock clk = { g_mc_vt, 1, 1 /* throw_on_remove */, 0 };
            hr = ((set_clk_t)vt_slot(msink, 9))(msink, &clk);
            CHECK(SUCCEEDED(hr) && clk.refs == 2, "ArchiveSink::SetPresentationClock hr=%#lx refs=%ld",
                  (unsigned long)hr, (long)clk.refs);

            hr = ((get_clk_t)vt_slot(msink, 10))(msink, (void **)ro_page);
            CHECK(hr == E_POINTER && clk.refs == 2, "ArchiveSink::GetPresentationClock(ro) hr=%#lx refs=%ld",
                  (unsigned long)hr, (long)clk.refs);

            ULONG sink_refs0 = com_refcnt(msink);
            int caught = CATCH_EXC(((shut_t)vt_slot(msink, 11))(msink));
            CHECK(caught == 1 && clk.remove_calls == 1, "H33-AV-05 ArchiveSink::Shutdown SEH throw caught (caught=%d calls=%d)",
                  caught, clk.remove_calls);
            CHECK(clk.refs == 1, "H33-AV-05 ArchiveSink::Shutdown SEH released clock (refs=%ld)", (long)clk.refs);
            CHECK(bs.refs == 1, "H33-AV-05 ArchiveSink::Shutdown SEH released bs (refs=%ld)", (long)bs.refs);
            CHECK(com_refcnt(msink) == sink_refs0, "H33-AV-05 ArchiveSink::Shutdown SEH conserved self pin (%lu vs %lu)",
                  (unsigned long)com_refcnt(msink), (unsigned long)sink_refs0);
            ULONG rem = com_rel(msink);
            CHECK(rem == 0, "ArchiveSink::Release after SEH Shutdown rem=%lu", (unsigned long)rem);
        }
    }

    FreeLibrary(hmf);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr_co), "CoInitializeEx hr=%#lx", (unsigned long)hr_co);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");

    if (ro_page && na_page) {
        test_p4_com_classes(ro_page, na_page);
        test_p2_web_ifaces(ro_page, na_page);
        test_shell_ext(ro_page, na_page);
        test_d2d1(ro_page, na_page);
        test_mfsinks(ro_page, na_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    if (SUCCEEDED(hr_co)) CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H33_P1_COMDAT_ZERO_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H33_P1_COMDAT_ZERO_1440 OK (%d checks)\n", g_checks);
    return 0;
}
