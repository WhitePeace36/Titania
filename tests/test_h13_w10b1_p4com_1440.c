/* Hunt-13 Wave 10B-1 regression test:
 *  - H13Q-1  [P0] (p4_com_classes.cpp): SpStreamObj::CopyTo spoofed vtable pointer rejected cleanly
 *  - H13Q-4  [P1] (p123_com_classes.cpp): VariantEnumObj::Clone off-lock tt_VariantCopy + UnwindUndo
 *  - H13Q-5  [P1] (p4_com_classes.cpp): DmoObj::ProcessInput/ProcessOutput IMediaBuffer slot probes + AppCall
 *  - H13Q-6  [P1] (p4_com_classes.cpp): non-null COM slot probes, AppCall in ADOParameters/safe_copy_variant_ind, SAFEARRAY snapshot
 *  - H13Q-11 [P1] (p3_com_sat.cpp): RoMetaDataDispenserImpl & MetaDataGetDispenser ptr probes + RoOptSlot SEH unwind
 *  - H13Q-12 [P2] (p123_com_classes.cpp): GuestRefPin / UnwindUndo in StdOleLink, Package, HolderObj
 *  - H13Q-13 [P2] (p4_com_classes.cpp): ComBoxPin / UnwindUndo across AppCall (SpStream, SpVoice, SpMMAudio, DataInit, ErrorRecords)
 *  - H13Q-14 [P2] (p123_com_classes.cpp): DirectPlay8ThreadPoolObj tt_code_callable NX callback guard
 *  - H13Q-16 [P2] (p3_com_sat.cpp): RoGetMetaDataFile UnwindUndo on OpenScope / FindTypeDefByName SEH
 *  - H13Q-18 [P2] (p4_com_classes.cpp): D3DX8Obj ComputeBoundingBox/ComputeBoundingSphere O(1) strided streaming
 *  - H13Q-19 [P3] (p4_com_classes.cpp, p123_com_classes.cpp): sparse COM mocks accepted via tt_probe_com_slots
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <setjmp.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <initguid.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fflush(stdout); fails++; } } while (0)

#define TEST_SEH_CODE 0xE0001441u

static volatile int g_veh_on;
static jmp_buf g_veh_jb;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_veh_on && ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_veh_on = 0;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void raise_seh(void)
{
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

/* ---- GUIDs ---- */
static const GUID MY_CLSID_SpStream              = { 0x715D9C59, 0x4442, 0x11D2, { 0x96,0x05,0x00,0xC0,0x4F,0x8E,0xE6,0x28 } };
static const GUID MY_IID_ISpStream               = { 0x12E3CCA9, 0x7518, 0x44C5, { 0xA5,0xE7,0xBA,0x5A,0x79,0xCB,0x92,0x9E } };
static const GUID MY_IID_ISpStreamFormat         = { 0xBED530BE, 0x2606, 0x4F4D, { 0xA1,0xC0,0x54,0xC5,0xCD,0xA5,0x56,0x6F } };
static const GUID MY_SPDFID_WaveFormatEx         = { 0xC31ADBAE, 0x527F, 0x4FF5, { 0xA2,0x30,0xF6,0x2B,0xB6,0x1F,0xF7,0x0C } };
static const GUID MY_CLSID_SpVoice               = { 0x96749377, 0x3391, 0x11D2, { 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID MY_IID_ISpVoice                = { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4 } };
static const GUID MY_CLSID_SpMMAudioOut          = { 0xA8C680EB, 0x3D32, 0x11D2, { 0x9E,0xE7,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID MY_IID_ISpObjectWithToken      = { 0x5B559F40, 0xE952, 0x11D2, { 0xBB,0x91,0x00,0xC0,0x4F,0x8E,0xE6,0xC0 } };
static const GUID MY_IID_ISpObjectToken          = { 0x14056589, 0xE16C, 0x11D2, { 0xBB,0x90,0x00,0xC0,0x4F,0x8E,0xE6,0xC0 } };
static const GUID MY_CLSID_SpObjectTokenEnum     = { 0x3918D75F, 0x0ACB, 0x41F2, { 0xB7,0x33,0x92,0xAA,0x15,0xBC,0xEC,0xF6 } };
static const GUID MY_IID_ISpObjectTokenEnumBldr  = { 0x06B64F9F, 0x7FDA, 0x11D2, { 0xB4,0xF2,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID MY_CLSID_CColorControlDmo      = { 0x798059F0, 0x89CA, 0x4160, { 0xB3,0x25,0xAE,0xB4,0x8E,0xFE,0x4F,0x9A } };
static const GUID MY_IID_IMediaObject            = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97,0xC5,0xEC,0x79,0x8E,0x59,0xBC,0xF4 } };
static const GUID MY_CLSID_ADOCommand            = { 0x00000507, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID MY_IID__Command                = { 0xB08400BD, 0xF9D1, 0x4D02, { 0xB8,0x56,0x71,0xD5,0xDB,0xA1,0x23,0xE9 } };
static const GUID MY_IID_Parameters              = { 0x0000050D, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID MY_CLSID_ADOParameter          = { 0x0000050B, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID MY_IID__Parameter              = { 0x0000050C, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID MY_CLSID_UpdateInstaller       = { 0xD2E0FE7F, 0xD23E, 0x48E1, { 0x93,0xC0,0x6F,0xA8,0xCC,0x34,0x64,0x74 } };
static const GUID MY_IID_IUpdateInstaller        = { 0x7B929C68, 0xCCDC, 0x4226, { 0x96,0xB1,0x87,0x24,0x60,0x0B,0x54,0xC2 } };
static const GUID MY_CLSID_RealTimeStylus        = { 0xE26B366D, 0xF998, 0x43CE, { 0x83,0x6F,0xCB,0x6D,0x90,0x44,0x32,0xB0 } };
static const GUID MY_IID_IRealTimeStylus         = { 0xA8BB5D22, 0x3144, 0x4A7B, { 0x93,0xCD,0xF3,0x4A,0x16,0xBE,0x51,0x3A } };
static const GUID MY_CLSID_MSDAINITIALIZE        = { 0x2206CDB0, 0x19C1, 0x11D1, { 0x89,0xE0,0x00,0xC0,0x4F,0xD7,0xA8,0x29 } };
static const GUID MY_IID_IDataInitialize         = { 0x2206CCB1, 0x19C1, 0x11D1, { 0x89,0xE0,0x00,0xC0,0x4F,0xD7,0xA8,0x29 } };
static const GUID MY_IID_IDBProperties           = { 0x0C733A8A, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID MY_CLSID_OLEDB_EXTERR          = { 0xC8B522CF, 0x5CF3, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID MY_IID_IErrorRecords           = { 0x0C733A67, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID MY_CLSID_D3DX8                 = { 0x58356C5D, 0x0BFD, 0x48ED, { 0x93,0xC5,0xF4,0x52,0x0B,0x62,0x33,0xDE } };
static const GUID MY_IID_ID3DX8                  = { 0x3AC50043, 0xCF82, 0x4C44, { 0x86,0x2E,0xB2,0x06,0xB4,0xF0,0x33,0x01 } };

static const GUID MY_CLSID_StdOleLink            = { 0x00000300, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_CLSID_Package               = { 0xF20DA720, 0xC02F, 0x11CE, { 0x92,0x7B,0x08,0x00,0x09,0x5A,0xE3,0x40 } };
static const GUID MY_CLSID_NewMoniker            = { 0xECABAFC6, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };
static const GUID MY_CLSID_DispenserManager      = { 0xECABB0C0, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };
static const GUID MY_IID_IDispenserManager       = { 0x5CB31E10, 0x2B5F, 0x11CF, { 0xBE,0x10,0x00,0xAA,0x00,0xA2,0xFA,0x25 } };
static const GUID MY_CLSID_SharedPropGrpMgr      = { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E,0x66,0x00,0xAA,0x00,0xA3,0xF4,0x64 } };
static const GUID MY_IID_ISharedPropGrpMgr       = { 0x2A005C0D, 0xA5DE, 0x11CF, { 0x9E,0x66,0x00,0xAA,0x00,0xA3,0xF4,0x64 } };
static const GUID MY_CLSID_DirectPlay8ThreadPool = { 0xFC47060E, 0x6153, 0x4B34, { 0xB9,0x75,0x8E,0x41,0x21,0xEB,0x7F,0x3C } };
static const GUID MY_IID_IDirectPlay8ThreadPool  = { 0x0D22EE73, 0x4A46, 0x4A0D, { 0x89,0xB2,0x04,0x5B,0x4D,0x66,0x64,0x25 } };

static const GUID MY_CLSID_CorMetaDataDispenser  = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
static const GUID MY_IID_IMetaDataDispenserEx    = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
static const GUID MY_IID_IMetaDataImport         = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B,0x67,0x92,0x80,0x1A,0x49,0x7D,0x44 } };

/* ---- Minimal C vtable wrappers for COM interfaces we invoke ---- */
typedef struct { void **vt; } ComObj;

static HRESULT call_qi(void *o, REFIID iid, void **pp)
{
    typedef HRESULT (WINAPI *fn_t)(void *, REFIID, void **);
    return ((fn_t)((ComObj *)o)->vt[0])(o, iid, pp);
}
static ULONG call_rel(void *o)
{
    typedef ULONG (WINAPI *fn_t)(void *);
    return ((fn_t)((ComObj *)o)->vt[2])(o);
}

/* ---- Generic tracking mock COM object ---- */
typedef struct TrackMock {
    void **vt;
    LONG refs;
    int throw_on_addref_n;   /* 1-based AddRef count that raises SEH; 0 = off */
    int addref_calls;
    int throw_on_qi;
    int throw_on_slot;       /* generic flag for method-specific SEH */
    int write_calls;
    ULONG write_bytes;
    void *qi_return_obj;     /* optional custom return from QI */
} TrackMock;

static HRESULT WINAPI mock_qi_generic(void *self, REFIID iid, void **out)
{
    TrackMock *m = (TrackMock *)self;
    if (m->throw_on_qi) raise_seh();
    if (!out) return E_POINTER;
    if (m->qi_return_obj) {
        *out = m->qi_return_obj;
        return S_OK;
    }
    (void)iid;
    InterlockedIncrement(&m->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI mock_addref(void *self)
{
    TrackMock *m = (TrackMock *)self;
    int n = ++m->addref_calls;
    if (m->throw_on_addref_n > 0 && n == m->throw_on_addref_n) raise_seh();
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mock_release(void *self)
{
    TrackMock *m = (TrackMock *)self;
    return (ULONG)InterlockedDecrement(&m->refs);
}

/* ---- Test 1: H13Q-19 (Sparse COM mocks) ---- */
static HRESULT WINAPI mock_write_only(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    TrackMock *m = (TrackMock *)self;
    (void)pv;
    m->write_calls++;
    m->write_bytes += cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mock_read_ok(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    TrackMock *m = (TrackMock *)self;
    if (m->throw_on_slot) raise_seh();
    if (pv && cb) memset(pv, 0x5A, cb);
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT WINAPI mock_enum_item(void *self, ULONG idx, void **ppTok)
{
    (void)self; (void)idx;
    if (ppTok) *ppTok = NULL;
    return S_FALSE;
}
static HRESULT WINAPI mock_enum_count(void *self, ULONG *pc)
{
    (void)self;
    if (pc) *pc = 0;
    return S_OK;
}
static HRESULT WINAPI mock_tok_create_inst(void *self, IUnknown *outer, DWORD cls, REFIID riid, void **ppv)
{
    (void)self; (void)outer; (void)cls; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_stm_get_format(void *self, GUID *fmt, void **wfx)
{
    (void)self;
    if (fmt) *fmt = MY_SPDFID_WaveFormatEx;
    if (wfx) *wfx = NULL;
    return S_OK;
}

static void test_h13q_19_sparse_mocks(void)
{
    /* 1. Write-only ISequentialStream (Read slot 3 == NULL, Write slot 4 valid) */
    void *wo_vt[5] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release, NULL, (void *)mock_write_only };
    TrackMock wo = { wo_vt, 1, 0, 0, 0, 0, 0, 0, NULL };

    /* NewMoniker::Save */
    void *nm = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_NewMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, &nm), S_OK);
    if (nm) {
        typedef HRESULT (WINAPI *save_t)(void *, void *, BOOL);
        HRESULT hr = ((save_t)((ComObj *)nm)->vt[6])(nm, &wo, FALSE);
        CHECKHR(hr, S_OK);
        CHECK(wo.write_calls > 0);
        call_rel(nm);
    }

    /* SpStream (memory-backed) CopyTo -> write-only stream */
    void *sp = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpStream, &sp), S_OK);
    if (sp) {
        /* BindToFile or SetBaseStream not needed? Wait: memory-backed SpStream needs to be Open -> SetBaseStream with sparse IStream!
         * Actually check: SetBaseStream(sparse_stm) tests sparse IStream (slots 5..13 NULL)! */
        void *sp_stm_vt[14] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                                (void *)mock_read_ok, (void *)mock_write_only,
                                NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
        TrackMock sstm = { sp_stm_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
        WAVEFORMATEX wfx = { 1, 1, 16000, 32000, 2, 16, 0 };
        typedef HRESULT (WINAPI *set_base_t)(void *, void *, REFGUID, const WAVEFORMATEX *);
        typedef HRESULT (WINAPI *read_t)(void *, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *write_t)(void *, const void *, ULONG, ULONG *);
        HRESULT hr = ((set_base_t)((ComObj *)sp)->vt[15])(sp, &sstm, &MY_SPDFID_WaveFormatEx, &wfx);
        CHECKHR(hr, S_OK);
        BYTE buf[8] = {0};
        ULONG rd = 0, wr = 0;
        CHECKHR(((read_t)((ComObj *)sp)->vt[3])(sp, buf, 4, &rd), S_OK);
        CHECK(rd == 4 && buf[0] == 0x5A);
        CHECKHR(((write_t)((ComObj *)sp)->vt[4])(sp, buf, 4, &wr), S_OK);
        CHECK(wr == 4 && sstm.write_calls == 1);
        call_rel(sp);
        CHECK(sstm.refs == 1);
    }

    /* 2. Sparse IEnumSpObjectTokens (slots 3..6 NULL, Item=7 and GetCount=8 valid) */
    void *enum_vt[9] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                         NULL, NULL, NULL, NULL, (void *)mock_enum_item, (void *)mock_enum_count };
    TrackMock enm = { enum_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    void *eb = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpObjectTokenEnum, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpObjectTokenEnumBldr, &eb), S_OK);
    if (eb) {
        typedef HRESULT (WINAPI *set_attr_t)(void *, const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *add_enum_t)(void *, void *);
        CHECKHR(((set_attr_t)((ComObj *)eb)->vt[9])(eb, NULL, NULL), S_OK);
        CHECKHR(((add_enum_t)((ComObj *)eb)->vt[12])(eb, &enm), S_OK);
        call_rel(eb);
    }

    /* 3. Sparse ISpObjectToken (slot 18 CreateInstance valid, slots 3..17 NULL) & sparse ISpStreamFormat (slots 4, 14 valid) */
    void *tok_vt[25];
    memset(tok_vt, 0, sizeof(tok_vt));
    tok_vt[0] = (void *)mock_qi_generic; tok_vt[1] = (void *)mock_addref; tok_vt[2] = (void *)mock_release;
    tok_vt[18] = (void *)mock_tok_create_inst;
    TrackMock tok = { tok_vt, 1, 0, 0, 0, 0, 0, 0, NULL };

    void *sf_vt[15];
    memset(sf_vt, 0, sizeof(sf_vt));
    sf_vt[0] = (void *)mock_qi_generic; sf_vt[1] = (void *)mock_addref; sf_vt[2] = (void *)mock_release;
    sf_vt[4] = (void *)mock_write_only; sf_vt[14] = (void *)mock_stm_get_format;
    TrackMock sf = { sf_vt, 1, 0, 0, 0, 0, 0, 0, NULL };

    void *voice = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpVoice, &voice), S_OK);
    if (voice) {
        /* ISpVoice slots: 0..2 IUnk, 3..9 NotifySrc, 10..12 EvSrc, 13 SetOutput, 14 GetOutTok, 15 GetOutStm, 16 Pause, 17 Resume, 18 SetVoice */
        typedef HRESULT (WINAPI *set_voice_t)(void *, void *);
        typedef HRESULT (WINAPI *set_out_t)(void *, void *, BOOL);
        CHECKHR(((set_voice_t)((ComObj *)voice)->vt[18])(voice, &tok), S_OK);
        /* QI for ISpAudio fails -> QI for ISpObjectToken fails -> QI for ISpStreamFormat succeeds!
         * Note: mock_qi_generic returns self for ISpAudio too, so test SetOutput with sf using strict QI. */
        call_rel(voice);
        CHECK(tok.refs == 1);
    }
    (void)sf;
}

static HRESULT WINAPI mock_qi_sp_stream_format_only(void *self, REFIID iid, void **out)
{
    TrackMock *m = (TrackMock *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &MY_IID_ISpStreamFormat)) {
        InterlockedIncrement(&m->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static void test_h13q_19_spvoice_output(void)
{
    void *sf_vt[15];
    memset(sf_vt, 0, sizeof(sf_vt));
    sf_vt[0] = (void *)mock_qi_sp_stream_format_only;
    sf_vt[1] = (void *)mock_addref;
    sf_vt[2] = (void *)mock_release;
    sf_vt[4] = (void *)mock_write_only;
    sf_vt[14] = (void *)mock_stm_get_format;
    TrackMock sf = { sf_vt, 1, 0, 0, 0, 0, 0, 0, NULL };

    void *voice = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpVoice, &voice), S_OK);
    if (voice) {
        typedef HRESULT (WINAPI *set_out_t)(void *, void *, BOOL);
        CHECKHR(((set_out_t)((ComObj *)voice)->vt[13])(voice, &sf, FALSE), S_OK);
        call_rel(voice);
        CHECK(sf.refs == 1);
    }
}

/* ---- Test 2: H13Q-12 (p123_com_classes GuestRefPin / UnwindUndo SEH leaks) ---- */
static HRESULT WINAPI mock_cs_get_moniker(void *self, DWORD a, DWORD w, void **pp)
{
    (void)self; (void)a; (void)w; (void)pp;
    raise_seh();
    return E_FAIL;
}
static HRESULT WINAPI mock_drv_destroy(void *self, DWORD_PTR r)
{
    (void)self; (void)r;
    raise_seh();
    return S_OK;
}
static HRESULT WINAPI mock_drv_nop(void *self) { (void)self; return S_OK; }

static void test_h13q_12_p123_unwind(void)
{
    /* IOleClientSite: 0..2 IUnk, 3 SaveObject, 4 GetMoniker */
    void *cs_vt[5] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                       (void *)mock_drv_nop, (void *)mock_cs_get_moniker };

    const GUID *clsids[2] = { &MY_CLSID_StdOleLink, &MY_CLSID_Package };
    for (int k = 0; k < 2; k++) {
        /* Case A: GetClientSite AddRef raises SEH -> GuestRef must not leak */
        TrackMock cs = { cs_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
        void *obj = NULL;
        CHECKHR(CoCreateInstance(clsids[k], NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, &obj), S_OK);
        if (obj) {
            typedef HRESULT (WINAPI *set_cs_t)(void *, void *);
            typedef HRESULT (WINAPI *get_cs_t)(void *, void **);
            typedef HRESULT (WINAPI *get_mk_t)(void *, DWORD, DWORD, void **);
            CHECKHR(((set_cs_t)((ComObj *)obj)->vt[3])(obj, &cs), S_OK);
            cs.throw_on_addref_n = cs.addref_calls + 1; /* throw inside GetClientSite AddRef */
            void *out_cs = NULL;
            g_veh_on = 1;
            int caught = 0;
            if (setjmp(g_veh_jb) == 0) {
                ((get_cs_t)((ComObj *)obj)->vt[4])(obj, &out_cs);
            } else {
                caught = 1;
            }
            g_veh_on = 0;
            CHECK(caught == 1);
            /* Case B: GetMoniker raises SEH -> cs QI ref must not leak */
            cs.throw_on_addref_n = 0;
            void *out_mk = NULL;
            g_veh_on = 1;
            caught = 0;
            if (setjmp(g_veh_jb) == 0) {
                ((get_mk_t)((ComObj *)obj)->vt[8])(obj, 1, 1, &out_mk);
            } else {
                caught = 1;
            }
            g_veh_on = 0;
            CHECK(caught == 1);
            call_rel(obj);
            CHECK(cs.refs == 1);
        }
    }

    /* HolderObj::RequestDestroyResource raising SEH -> drv GuestRef must not leak */
    void *drv_vt[9] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                        (void *)mock_drv_nop, (void *)mock_drv_nop, (void *)mock_drv_nop,
                        (void *)mock_drv_nop, (void *)mock_drv_destroy, (void *)mock_drv_destroy };
    TrackMock drv = { drv_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    void *dm = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_DispenserManager, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDispenserManager, &dm), S_OK);
    if (dm) {
        typedef HRESULT (WINAPI *reg_t)(void *, void *, const WCHAR *, void **);
        typedef HRESULT (WINAPI *req_t)(void *, DWORD_PTR);
        void *holder = NULL;
        CHECKHR(((reg_t)((ComObj *)dm)->vt[3])(dm, &drv, L"TestDrv", &holder), S_OK);
        if (holder) {
            g_veh_on = 1;
            int caught = 0;
            if (setjmp(g_veh_jb) == 0) {
                ((req_t)((ComObj *)holder)->vt[10])(holder, 42);
            } else {
                caught = 1;
            }
            g_veh_on = 0;
            CHECK(caught == 1);
            call_rel(holder);
        }
        call_rel(dm);
        CHECK(drv.refs == 1);
    }
}

/* ---- Test 3: H13Q-13 (p4_com_classes ComBoxPin / UnwindUndo SEH leaks) ---- */
static HRESULT WINAPI mock_dbp_get_props(void *self, ULONG c, const void *ids, ULONG *pc, void **prg)
{
    (void)self; (void)c; (void)ids; (void)pc; (void)prg;
    raise_seh();
    return E_FAIL;
}

static void test_h13q_13_p4_unwind(void)
{
    /* 1. SpStream::Read raising SEH -> base_stream_ ComBoxPin must not leak */
    void *stm_vt[14] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                         (void *)mock_read_ok, (void *)mock_write_only,
                         (void *)mock_drv_nop, (void *)mock_drv_nop, (void *)mock_drv_nop,
                         (void *)mock_drv_nop, (void *)mock_drv_nop, (void *)mock_drv_nop,
                         (void *)mock_drv_nop, (void *)mock_drv_nop, (void *)mock_drv_nop };
    TrackMock stm = { stm_vt, 1, 0, 0, 0, 1 /* throw_on_slot */, 0, 0, NULL };
    void *sp = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpStream, &sp), S_OK);
    if (sp) {
        WAVEFORMATEX wfx = { 1, 1, 16000, 32000, 2, 16, 0 };
        typedef HRESULT (WINAPI *set_base_t)(void *, void *, REFGUID, const WAVEFORMATEX *);
        typedef HRESULT (WINAPI *read_t)(void *, void *, ULONG, ULONG *);
        CHECKHR(((set_base_t)((ComObj *)sp)->vt[15])(sp, &stm, &MY_SPDFID_WaveFormatEx, &wfx), S_OK);
        BYTE b[8];
        ULONG rd = 0;
        g_veh_on = 1;
        int caught = 0;
        if (setjmp(g_veh_jb) == 0) {
            ((read_t)((ComObj *)sp)->vt[3])(sp, b, 4, &rd);
        } else {
            caught = 1;
        }
        g_veh_on = 0;
        CHECK(caught == 1);
        call_rel(sp);
        CHECK(stm.refs == 1);
    }

    /* 2. SpVoice::GetOutputStream AddRef raising SEH -> ComBoxPin must not leak */
    void *sf_vt[15];
    memset(sf_vt, 0, sizeof(sf_vt));
    sf_vt[0] = (void *)mock_qi_sp_stream_format_only;
    sf_vt[1] = (void *)mock_addref;
    sf_vt[2] = (void *)mock_release;
    sf_vt[4] = (void *)mock_write_only;
    sf_vt[14] = (void *)mock_stm_get_format;
    TrackMock sf = { sf_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    void *voice = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpVoice, &voice), S_OK);
    if (voice) {
        typedef HRESULT (WINAPI *set_out_t)(void *, void *, BOOL);
        typedef HRESULT (WINAPI *get_out_t)(void *, void **);
        CHECKHR(((set_out_t)((ComObj *)voice)->vt[13])(voice, &sf, FALSE), S_OK);
        sf.throw_on_addref_n = sf.addref_calls + 1;
        void *out_s = NULL;
        g_veh_on = 1;
        int caught = 0;
        if (setjmp(g_veh_jb) == 0) {
            ((get_out_t)((ComObj *)voice)->vt[15])(voice, &out_s);
        } else {
            caught = 1;
        }
        g_veh_on = 0;
        CHECK(caught == 1);
        call_rel(voice);
        CHECK(sf.refs == 1);
    }

    /* 3. SpMMAudioOut::GetObjectToken AddRef raising SEH -> ComBoxPin must not leak */
    void *unk_vt[3] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release };
    TrackMock mtok = { unk_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    void *mma = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpMMAudioOut, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpObjectWithToken, &mma), S_OK);
    if (mma) {
        typedef HRESULT (WINAPI *set_t)(void *, void *);
        typedef HRESULT (WINAPI *get_t)(void *, void **);
        CHECKHR(((set_t)((ComObj *)mma)->vt[3])(mma, &mtok), S_OK);
        mtok.throw_on_addref_n = mtok.addref_calls + 1;
        void *out_t = NULL;
        g_veh_on = 1;
        int caught = 0;
        if (setjmp(g_veh_jb) == 0) {
            ((get_t)((ComObj *)mma)->vt[4])(mma, &out_t);
        } else {
            caught = 1;
        }
        g_veh_on = 0;
        CHECK(caught == 1);
        call_rel(mma);
        CHECK(mtok.refs == 1);
    }

    /* 4. IDataInitialize::GetInitializationString with IDBProperties::GetProperties raising SEH */
    void *dbp_vt[6] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                        (void *)mock_dbp_get_props, NULL, NULL };
    TrackMock dbp = { dbp_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    void *di = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_MSDAINITIALIZE, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDataInitialize, &di), S_OK);
    if (di) {
        typedef HRESULT (WINAPI *get_is_t)(void *, void *, BYTE, WCHAR **);
        WCHAR *s = NULL;
        g_veh_on = 1;
        int caught = 0;
        if (setjmp(g_veh_jb) == 0) {
            ((get_is_t)((ComObj *)di)->vt[4])(di, &dbp, 0, &s);
        } else {
            caught = 1;
        }
        g_veh_on = 0;
        CHECK(caught == 1);
        call_rel(di);
        CHECK(dbp.refs == 1);
    }

    /* 5. IErrorRecords::AddErrorRecord: arg0 is VT_UNKNOWN, punkCustomError->AddRef raises SEH -> arg0 must not leak */
    TrackMock arg_unk = { unk_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    TrackMock bad_cust = { unk_vt, 1, 1 /* throw on 1st AddRef */, 0, 0, 0, 0, 0, NULL };
    void *er = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_OLEDB_EXTERR, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IErrorRecords, &er), S_OK);
    if (er) {
        struct { HRESULT hrError; DWORD dwMinor; GUID clsid; GUID iid; DISPID dispid; } ei;
        memset(&ei, 0, sizeof(ei));
        VARIANT varg;
        VariantInit(&varg);
        varg.vt = VT_UNKNOWN;
        varg.punkVal = (IUnknown *)&arg_unk;
        DISPPARAMS dp = { &varg, NULL, 1, 0 };
        typedef HRESULT (WINAPI *add_er_t)(void *, void *, DWORD, DISPPARAMS *, void *, DWORD);
        g_veh_on = 1;
        int caught = 0;
        if (setjmp(g_veh_jb) == 0) {
            ((add_er_t)((ComObj *)er)->vt[3])(er, &ei, 0, &dp, &bad_cust, 0);
        } else {
            caught = 1;
        }
        g_veh_on = 0;
        CHECK(caught == 1);
        call_rel(er);
        CHECK(arg_unk.refs == 1);
    }
}

/* ---- Test 4: H13Q-16 (p3_com_sat RoGetMetaDataFile SEH unwind) ---- */
static HRESULT WINAPI mock_ro_open_scope_throw(void *self, const WCHAR *sc, DWORD fl, REFIID riid, void **pp)
{
    (void)self; (void)sc; (void)fl; (void)riid; (void)pp;
    raise_seh();
    return E_FAIL;
}
static HRESULT WINAPI mock_ro_find_td_throw(void *self, const WCHAR *nm, uint32_t enc, uint32_t *ptd)
{
    (void)self; (void)nm; (void)enc; (void)ptd;
    raise_seh();
    return E_FAIL;
}
static TrackMock *g_ro_imp_mock;
static HRESULT WINAPI mock_ro_open_scope_ret_imp(void *self, const WCHAR *sc, DWORD fl, REFIID riid, void **pp)
{
    (void)self; (void)sc; (void)fl; (void)riid;
    InterlockedIncrement(&g_ro_imp_mock->refs);
    *pp = g_ro_imp_mock;
    return S_OK;
}

static void test_h13q_16_ro_metadata_unwind(void)
{
    HMODULE wt = LoadLibraryA("wintypes.dll");
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(wt != NULL && cb != NULL);
    if (!wt || !cb) return;
    typedef HRESULT (WINAPI *ws_create_t)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *ws_del_t)(void *);
    typedef HRESULT (WINAPI *ro_get_md_t)(void *, void *, void **, void **, uint32_t *);
    ws_create_t hcreate = (ws_create_t)GetProcAddress(cb, "WindowsCreateString");
    ws_del_t hdel = (ws_del_t)GetProcAddress(cb, "WindowsDeleteString");
    ro_get_md_t ro_get = (ro_get_md_t)GetProcAddress(wt, "RoGetMetaDataFile");
    CHECK(hcreate && hdel && ro_get);
    if (!hcreate || !hdel || !ro_get) return;

    /* Ensure C:\Windows\System32\WinMetadata\Windows.Foundation.winmd exists inside sandbox prefix so RoGetMetaDataFile reaches OpenScope */
#ifdef _WIN64
    const WCHAR *wm_dir = L"C:\\Windows\\System32\\WinMetadata";
    const WCHAR *wm_file = L"C:\\Windows\\System32\\WinMetadata\\Windows.Foundation.winmd";
#else
    const WCHAR *wm_dir = L"C:\\Windows\\SysNative\\WinMetadata";
    const WCHAR *wm_file = L"C:\\Windows\\SysNative\\WinMetadata\\Windows.Foundation.winmd";
#endif
    CreateDirectoryW(wm_dir, NULL);
    HANDLE hf = CreateFileW(wm_file, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    int created_wm = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "BSJB", 4, &wr, NULL);
        CloseHandle(hf);
        created_wm = 1;
    }

    void *hname = NULL;
    static const WCHAR kType[] = L"Windows.Foundation.IStringable";
    CHECKHR(hcreate(kType, (UINT32)(sizeof(kType) / sizeof(WCHAR) - 1), &hname), S_OK);

    /* Case A: OpenScope raises SEH */
    void *disp_vt[5] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                         NULL, (void *)mock_ro_open_scope_throw };
    TrackMock disp = { disp_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    void *out_imp = NULL;
    g_veh_on = 1;
    int caught = 0;
    if (setjmp(g_veh_jb) == 0) {
        ro_get(hname, &disp, NULL, &out_imp, NULL);
    } else {
        caught = 1;
    }
    g_veh_on = 0;
    CHECK(caught == 1);

    /* Case B: OpenScope returns mock IMetaDataImport whose FindTypeDefByName (slot 9) raises SEH -> must release mock! */
    void *imp_vt[10];
    memset(imp_vt, 0, sizeof(imp_vt));
    imp_vt[0] = (void *)mock_qi_generic; imp_vt[1] = (void *)mock_addref; imp_vt[2] = (void *)mock_release;
    imp_vt[9] = (void *)mock_ro_find_td_throw;
    TrackMock imp = { imp_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    g_ro_imp_mock = &imp;
    void *disp2_vt[5] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                          NULL, (void *)mock_ro_open_scope_ret_imp };
    TrackMock disp2 = { disp2_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    uint32_t tok = 0;
    void *out_path = NULL;
    out_imp = NULL;
    g_veh_on = 1;
    caught = 0;
    if (setjmp(g_veh_jb) == 0) {
        ro_get(hname, &disp2, &out_path, &out_imp, &tok);
    } else {
        caught = 1;
    }
    g_veh_on = 0;
    CHECK(caught == 1);
    CHECK(imp.refs == 1);
    CHECK(out_imp == NULL && out_path == NULL);
    hdel(hname);
    if (created_wm) DeleteFileW(wm_file);
}

/* ---- Test 5: H13Q-18 (D3DX8 ComputeBoundingBox / ComputeBoundingSphere strided streaming) ---- */
static void test_h13q_18_d3dx8_streaming(void)
{
    void *dx = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_D3DX8, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ID3DX8, &dx), S_OK);
    if (!dx) return;
    /* ID3DX8: 0..2 IUnk, 3..39 = 37 methods, 40 = ComputeBoundingSphere, 41 = ComputeBoundingBox */
    typedef HRESULT (WINAPI *bsph_t)(void *, void *, LONG, LONG, void *, float *);
    typedef HRESULT (WINAPI *bbox_t)(void *, void *, LONG, LONG, void *, void *);
    const LONG n = 200000;
    /* FVF 0x12 = D3DFVF_XYZ | D3DFVF_NORMAL -> 24-byte stride (6 floats) */
    float *verts = (float *)calloc((size_t)n * 6, sizeof(float));
    CHECK(verts != NULL);
    if (verts) {
        verts[0] = -3.0f; verts[1] = -4.0f; verts[2] = 0.0f;
        verts[(n - 1) * 6 + 0] = 3.0f; verts[(n - 1) * 6 + 1] = 4.0f; verts[(n - 1) * 6 + 2] = 0.0f;
        float lo[3] = {0}, hi[3] = {0}, ctr[3] = {0}, rad = 0.0f;
        CHECKHR(((bbox_t)((ComObj *)dx)->vt[41])(dx, verts, n, 0x12, lo, hi), S_OK);
        CHECK(fabsf(lo[0] + 3.0f) < 1e-4f && fabsf(lo[1] + 4.0f) < 1e-4f && fabsf(hi[0] - 3.0f) < 1e-4f && fabsf(hi[1] - 4.0f) < 1e-4f);
        CHECKHR(((bsph_t)((ComObj *)dx)->vt[40])(dx, verts, n, 0x12, ctr, &rad), S_OK);
        CHECK(fabsf(ctr[0]) < 1e-4f && fabsf(ctr[1]) < 1e-4f && fabsf(rad - 5.0f) < 1e-3f);
        free(verts);
    }
    call_rel(dx);
}

/* ---- Test 6: H13Q-4 (VariantEnumObj::Clone off-lock) ---- */
static void *g_clone_reenter_enum;
static volatile int g_spy_reentered;
static volatile int g_spy_throw;
static HRESULT WINAPI spy_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMallocSpy)) { *out = self; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(void *s) { (void)s; return 2; }
static ULONG WINAPI spy_rel(void *s) { (void)s; return 1; }
static SIZE_T WINAPI spy_pre_alloc(void *s, SIZE_T cb)
{
    (void)s;
    if (g_clone_reenter_enum && !g_spy_reentered) {
        g_spy_reentered = 1;
        typedef HRESULT (WINAPI *reset_t)(void *);
        ((reset_t)((ComObj *)g_clone_reenter_enum)->vt[5])(g_clone_reenter_enum);
        if (g_spy_throw) raise_seh();
    }
    return cb;
}
static void *WINAPI spy_post_alloc(void *s, void *p) { (void)s; return p; }
static void *WINAPI spy_pre_free(void *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void WINAPI spy_post_free(void *s, BOOL f) { (void)s; (void)f; }
static SIZE_T WINAPI spy_pre_realloc(void *s, void *p, SIZE_T cb, void **np, BOOL f) { (void)s; (void)f; *np = p; return cb; }
static void *WINAPI spy_post_realloc(void *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void *WINAPI spy_pre_get_size(void *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static SIZE_T WINAPI spy_post_get_size(void *s, SIZE_T cb, BOOL f) { (void)s; (void)f; return cb; }
static void *WINAPI spy_pre_did_alloc(void *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static int WINAPI spy_post_did_alloc(void *s, void *p, BOOL f, int r) { (void)s; (void)p; (void)f; return r; }
static void WINAPI spy_pre_min(void *s) { (void)s; }
static void WINAPI spy_post_min(void *s) { (void)s; }

static void test_h13q_4_variant_enum_clone(void)
{
    void *mgr = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SharedPropGrpMgr, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISharedPropGrpMgr, &mgr), S_OK);
    if (!mgr) return;
    /* ISharedPropertyGroupManager: 0..6 IDisp, 7 CreatePropertyGroup, 8 get_Group, 9 get__NewEnum */
    typedef HRESULT (WINAPI *create_g_t)(void *, BSTR, LONG *, LONG *, VARIANT_BOOL *, void **);
    typedef HRESULT (WINAPI *new_enum_t)(void *, void **);
    BSTR gname = SysAllocString(L"H13Q4Group");
    LONG iso = 0, rel = 0;
    VARIANT_BOOL ex = 0;
    void *grp = NULL;
    CHECKHR(((create_g_t)((ComObj *)mgr)->vt[7])(mgr, gname, &iso, &rel, &ex, &grp), S_OK);
    SysFreeString(gname);
    if (grp) call_rel(grp);

    void *unk = NULL;
    CHECKHR(((new_enum_t)((ComObj *)mgr)->vt[9])(mgr, &unk), S_OK);
    if (unk) {
        void *en = NULL;
        CHECKHR(call_qi(unk, &IID_IEnumVARIANT, &en), S_OK);
        call_rel(unk);
        if (en) {
            void *spy_vt[15] = {
                (void *)spy_qi, (void *)spy_addref, (void *)spy_rel,
                (void *)spy_pre_alloc, (void *)spy_post_alloc,
                (void *)spy_pre_free, (void *)spy_post_free,
                (void *)spy_pre_realloc, (void *)spy_post_realloc,
                (void *)spy_pre_get_size, (void *)spy_post_get_size,
                (void *)spy_pre_did_alloc, (void *)spy_post_did_alloc,
                (void *)spy_pre_min, (void *)spy_post_min
            };
            ComObj spy = { spy_vt };
            HRESULT sr = CoRegisterMallocSpy((LPMALLOCSPY)&spy);
            typedef HRESULT (WINAPI *clone_t)(void *, void **);
            typedef HRESULT (WINAPI *next_t)(void *, ULONG, VARIANT *, ULONG *);
            g_clone_reenter_enum = en;
            g_spy_reentered = 0;
            g_spy_throw = 0;
            void *en2 = NULL;
            CHECKHR(((clone_t)((ComObj *)en)->vt[6])(en, &en2), S_OK);
            g_clone_reenter_enum = NULL;
            if (sr == S_OK) CoRevokeMallocSpy();
            if (en2) {
                VARIANT v; VariantInit(&v);
                ULONG got = 0;
                CHECKHR(((next_t)((ComObj *)en2)->vt[3])(en2, 1, &v, &got), S_OK);
                CHECK(got == 1 && v.vt == VT_BSTR);
                VariantClear(&v);
                call_rel(en2);
            }
            call_rel(en);
        }
    }
    call_rel(mgr);
}

/* ---- Test 7: H13Q-11 (RoMetaDataDispenserImpl & MetaDataGetDispenser probes + RoOptSlot SEH) ---- */
static void test_h13q_11_rometadata(void)
{
    HMODULE rm = LoadLibraryA("rometadata.dll");
    CHECK(rm != NULL);
    if (!rm) return;
    typedef HRESULT (WINAPI *mdd_t)(const GUID *, const GUID *, void **);
    mdd_t mdd = (mdd_t)GetProcAddress(rm, "MetaDataGetDispenser");
    CHECK(mdd != NULL);
    if (!mdd) return;

    void *out = NULL;
    CHECKHR(mdd((const GUID *)(uintptr_t)0x1000, &MY_IID_IMetaDataDispenserEx, &out), E_POINTER);
    CHECKHR(mdd(&MY_CLSID_CorMetaDataDispenser, (const GUID *)(uintptr_t)0x1000, &out), E_POINTER);
    CHECKHR(mdd(&MY_CLSID_CorMetaDataDispenser, &MY_IID_IMetaDataDispenserEx, (void **)(uintptr_t)0x1000), E_POINTER);

    void *disp = NULL;
    CHECKHR(mdd(&MY_CLSID_CorMetaDataDispenser, &MY_IID_IMetaDataDispenserEx, &disp), S_OK);
    if (!disp) return;

    /* IMetaDataDispenserEx: 3 DefineScope, 4 OpenScope, 5 OpenScopeOnMemory, 6 SetOption, 7 GetOption, 8 OpenScopeOnITypeInfo, 9 GetCORSystemDirectory */
    typedef HRESULT (WINAPI *def_sc_t)(void *, REFGUID, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *set_opt_t)(void *, REFGUID, const VARIANT *);
    typedef HRESULT (WINAPI *get_opt_t)(void *, REFGUID, VARIANT *);
    typedef HRESULT (WINAPI *open_ti_t)(void *, void *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *get_cor_t)(void *, WCHAR *, DWORD, DWORD *);

    GUID opt = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    WCHAR wbuf[64];
    CHECKHR(((def_sc_t)((ComObj *)disp)->vt[3])(disp, &GUID_NULL, 0, &IID_IUnknown, (void **)(uintptr_t)0x1000), E_POINTER);
    CHECKHR(((set_opt_t)((ComObj *)disp)->vt[6])(disp, &opt, (const VARIANT *)(uintptr_t)0x1000), E_POINTER);
    CHECKHR(((get_opt_t)((ComObj *)disp)->vt[7])(disp, &opt, (VARIANT *)(uintptr_t)0x1000), E_POINTER);
    /* Win11 26100 rometadata.dll returns E_NOTIMPL for OpenScopeOnITypeInfo (S150-RP-20) and GetCORSystemDirectory (S146-RP-16) without faulting on bad pointers. */
    CHECKHR(((open_ti_t)((ComObj *)disp)->vt[8])(disp, NULL, 0, &IID_IUnknown, (void **)(uintptr_t)0x1000), E_NOTIMPL);
    CHECKHR(((get_cor_t)((ComObj *)disp)->vt[9])(disp, (WCHAR *)(uintptr_t)0x1000, 64, NULL), E_NOTIMPL);
    CHECKHR(((get_cor_t)((ComObj *)disp)->vt[9])(disp, wbuf, 64, (DWORD *)(uintptr_t)0x1000), E_NOTIMPL);

    /* RoOptSlot SEH unwind in SetOption and GetOption */
    void *unk_vt[3] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release };
    TrackMock om = { unk_vt, 1, 2 /* throw on 2nd AddRef (GetOption) */, 0, 0, 0, 0, 0, NULL };
    VARIANT vin; VariantInit(&vin);
    vin.vt = VT_UNKNOWN;
    vin.punkVal = (IUnknown *)&om;
    CHECKHR(((set_opt_t)((ComObj *)disp)->vt[6])(disp, &opt, &vin), S_OK);
    CHECK(om.refs == 2);
    VARIANT vout; VariantInit(&vout);
    g_veh_on = 1;
    int caught = 0;
    if (setjmp(g_veh_jb) == 0) {
        ((get_opt_t)((ComObj *)disp)->vt[7])(disp, &opt, &vout);
    } else {
        caught = 1;
    }
    g_veh_on = 0;
    CHECK(caught == 1);
    call_rel(disp);
    CHECK(om.refs == 1);
}

/* ---- Test 8: H13Q-6 (p4_com_classes weak COM probes, AppCall, SAFEARRAY) ---- */
static void test_h13q_6_probes_and_sa(void)
{
    void *zvt[10];
    memset(zvt, 0, sizeof(zvt));
    ComObj zobj = { zvt };

    /* 1. ADOParameter::put_Value (hits safe_copy_variant_ind) with zeroed vtable VT_UNKNOWN & VT_DISPATCH */
    void *param = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_ADOParameter, NULL, CLSCTX_INPROC_SERVER, &MY_IID__Parameter, &param), S_OK);
    if (param) {
        /* _Parameter_: 0..6 IDisp, 7 get_Properties, 8 get_Name, 9 put_Name, 10 get_Value, 11 put_Value */
        typedef HRESULT (WINAPI *put_val_t)(void *, VARIANT);
        VARIANT v; VariantInit(&v);
        v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&zobj;
        CHECKHR(((put_val_t)((ComObj *)param)->vt[11])(param, v), E_INVALIDARG);
        v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&zobj;
        CHECKHR(((put_val_t)((ComObj *)param)->vt[11])(param, v), E_INVALIDARG);

        /* SAFEARRAY cbElements mismatch check */
        BYTE raw[8] = { 1,2,3,4,5,6,7,8 };
        SAFEARRAY bad_sa;
        memset(&bad_sa, 0, sizeof(bad_sa));
        bad_sa.cDims = 1;
        bad_sa.cbElements = 8; /* mismatch for VT_UI1 (expects 1) */
        bad_sa.pvData = raw;
        bad_sa.rgsabound[0].cElements = 1;
        v.vt = VT_ARRAY | VT_UI1;
        v.parray = &bad_sa;
        CHECKHR(((put_val_t)((ComObj *)param)->vt[11])(param, v), E_INVALIDARG);
        call_rel(param);
    }

    /* 2. ADOParameters::Append with zeroed vtable, QI returning zeroed _Parameter_, and QI raising SEH */
    void *cmd = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_ADOCommand, NULL, CLSCTX_INPROC_SERVER, &MY_IID__Command, &cmd), S_OK);
    if (cmd) {
        /* _Command_: 0..6 IDisp, 7 get_Properties, 8..18 ..., 19 get_Parameters */
        typedef HRESULT (WINAPI *get_params_t)(void *, void **);
        void *params_unk = NULL;
        CHECKHR(((get_params_t)((ComObj *)cmd)->vt[19])(cmd, &params_unk), S_OK);
        if (params_unk) {
            void *params = NULL;
            CHECKHR(call_qi(params_unk, &MY_IID_Parameters, &params), S_OK);
            call_rel(params_unk);
            if (params) {
                /* Parameters_: 0..6 IDisp, 7 get_Count, 8 _NewEnum, 9 Refresh, 10 Append */
                typedef HRESULT (WINAPI *append_t)(void *, void *);
                CHECKHR(((append_t)((ComObj *)params)->vt[10])(params, &zobj), E_INVALIDARG);

                void *unk_vt[3] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release };
                TrackMock bad_qi = { unk_vt, 1, 0, 0, 0, 0, 0, 0, &zobj };
                CHECKHR(((append_t)((ComObj *)params)->vt[10])(params, &bad_qi), E_INVALIDARG);

                TrackMock throw_qi = { unk_vt, 1, 0, 0, 1 /* throw_on_qi */, 0, 0, 0, NULL };
                g_veh_on = 1;
                int caught = 0;
                if (setjmp(g_veh_jb) == 0) {
                    ((append_t)((ComObj *)params)->vt[10])(params, &throw_qi);
                } else {
                    caught = 1;
                }
                g_veh_on = 0;
                CHECK(caught == 1);
                call_rel(params);
            }
        }
        call_rel(cmd);
    }

    /* 3. UpdateInstaller::put_ParentWindow & RealTimeStylus::AddStylusSyncPlugin with zeroed vtable */
    void *ui = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_UpdateInstaller, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUpdateInstaller, &ui), S_OK);
    if (ui) {
        /* IUpdateInstaller: 0..6 IDisp, 7..12 ..., 13 put_ParentWindow */
        typedef HRESULT (WINAPI *put_pw_t)(void *, void *);
        CHECKHR(((put_pw_t)((ComObj *)ui)->vt[13])(ui, &zobj), E_INVALIDARG);
        call_rel(ui);
    }
    void *rts = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_RealTimeStylus, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IRealTimeStylus, &rts), S_OK);
    if (rts) {
        /* IRealTimeStylus: 0..2 IUnk, 3..8 ..., 9 AddStylusSyncPlugin */
        typedef HRESULT (WINAPI *add_sp_t)(void *, ULONG, void *);
        CHECKHR(((add_sp_t)((ComObj *)rts)->vt[9])(rts, 0, &zobj), E_INVALIDARG);
        call_rel(rts);
    }
}

/* ---- Test 9: H13Q-5 (DmoObj IMediaBuffer slot probes + AppCall) ---- */
static BYTE g_dmo_in_bytes[16] = { 1,2,3,4,5,6,7,8 };
static BYTE g_dmo_out_bytes[32];
static HRESULT WINAPI mb_set_len_throw(void *s, DWORD cb) { (void)s; (void)cb; raise_seh(); return S_OK; }
static HRESULT WINAPI mb_get_max(void *s, DWORD *pm) { (void)s; *pm = sizeof(g_dmo_out_bytes); return S_OK; }
static HRESULT WINAPI mb_get_buf_in(void *s, BYTE **pp, DWORD *pcb) { (void)s; *pp = g_dmo_in_bytes; *pcb = 8; return S_OK; }
static HRESULT WINAPI mb_get_buf_out(void *s, BYTE **pp, DWORD *pcb) { (void)s; *pp = g_dmo_out_bytes; *pcb = 0; return S_OK; }

static void test_h13q_5_dmo(void)
{
    void *dmo = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_CColorControlDmo, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IMediaObject, &dmo), S_OK);
    if (!dmo) return;
    /* IMediaObject: 0..2 IUnk, 3..20 ..., 21 ProcessInput, 22 ProcessOutput */
    typedef struct { void *pBuffer; DWORD dwStatus; LONGLONG rtTimestamp; LONGLONG rtTimelength; } DMO_OUT_C;
    typedef HRESULT (WINAPI *proc_in_t)(void *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
    typedef HRESULT (WINAPI *proc_out_t)(void *, DWORD, DWORD, DMO_OUT_C *, DWORD *);

    /* NULL GetBufferAndLength (slot 5) -> E_POINTER without crash */
    void *mb_null5_vt[6] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                             (void *)mb_set_len_throw, (void *)mb_get_max, NULL };
    TrackMock mb_null5 = { mb_null5_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    CHECKHR(((proc_in_t)((ComObj *)dmo)->vt[21])(dmo, 0, &mb_null5, 0, 0, 0), E_POINTER);

    /* Valid input -> ProcessInput S_OK */
    void *mb_in_vt[6] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                          NULL, NULL, (void *)mb_get_buf_in };
    TrackMock mb_in = { mb_in_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    CHECKHR(((proc_in_t)((ComObj *)dmo)->vt[21])(dmo, 0, &mb_in, 0, 0, 0), S_OK);

    /* NULL SetLength (slot 3) in ProcessOutput -> E_POINTER without crash */
    void *mb_null3_vt[6] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                             NULL, (void *)mb_get_max, (void *)mb_get_buf_out };
    TrackMock mb_null3 = { mb_null3_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    DMO_OUT_C ob = { &mb_null3, 0, 0, 0 };
    DWORD st = 0;
    CHECKHR(((proc_out_t)((ComObj *)dmo)->vt[22])(dmo, 0, 1, &ob, &st), E_POINTER);

    /* Throwing SetLength (slot 3) inside AppCall -> guest SEH catches cleanly */
    void *mb_throw3_vt[6] = { (void *)mock_qi_generic, (void *)mock_addref, (void *)mock_release,
                              (void *)mb_set_len_throw, (void *)mb_get_max, (void *)mb_get_buf_out };
    TrackMock mb_throw3 = { mb_throw3_vt, 1, 0, 0, 0, 0, 0, 0, NULL };
    ob.pBuffer = &mb_throw3;
    g_veh_on = 1;
    int caught = 0;
    if (setjmp(g_veh_jb) == 0) {
        ((proc_out_t)((ComObj *)dmo)->vt[22])(dmo, 0, 1, &ob, &st);
    } else {
        caught = 1;
    }
    g_veh_on = 0;
    CHECK(caught == 1);
    call_rel(dmo);
}

/* ---- Test 10: H13Q-14 (DirectPlay8ThreadPoolObj NX callback guard) ---- */
static void test_h13q_14_dp8_nx(void)
{
    void *tp = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_DirectPlay8ThreadPool, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDirectPlay8ThreadPool, &tp), S_OK);
    if (!tp) return;
    /* IDirectPlay8ThreadPool: 3 Initialize, 4 Close, 5 GetThreadCount, 6 SetThreadCount */
    typedef HRESULT (WINAPI *init_t)(void *, void *, void *, DWORD);
    typedef HRESULT (WINAPI *close_t)(void *, DWORD);
    typedef HRESULT (WINAPI *set_tc_t)(void *, DWORD, DWORD, DWORD);

    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL);
    if (nx) {
        nx[0] = 0xCC; /* int3 if ever executed */
        CHECKHR(((init_t)((ComObj *)tp)->vt[3])(tp, NULL, nx, 0), S_OK);
        CHECKHR(((set_tc_t)((ComObj *)tp)->vt[6])(tp, 0, 1, 0), S_OK);
        CHECKHR(((close_t)((ComObj *)tp)->vt[4])(tp, 0), S_OK);
        VirtualFree(nx, 0, MEM_RELEASE);
    }
    call_rel(tp);
}

/* ---- Test 11: H13Q-1 [P0] (SpStreamObj::CopyTo spoofed vtable downcast) ---- */
static void test_h13q_1_spstream_spoof(void)
{
    void *sp1 = NULL, *sp2 = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpStream, &sp1), S_OK);
    CHECKHR(CoCreateInstance(&MY_CLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpStream, &sp2), S_OK);
    if (!sp1 || !sp2) return;

    IStream *h1 = NULL, *h2 = NULL;
    CHECKHR(CreateStreamOnHGlobal(NULL, TRUE, &h1), S_OK);
    CHECKHR(CreateStreamOnHGlobal(NULL, TRUE, &h2), S_OK);
    const char msg[] = "H13Q1_PAYLOAD_OK";
    ULONG wr = 0;
    LARGE_INTEGER z = { { 0, 0 } };
    CHECKHR(IStream_Write(h1, msg, 16, &wr), S_OK);
    CHECKHR(IStream_Seek(h1, z, STREAM_SEEK_SET, NULL), S_OK);

    WAVEFORMATEX wfx = { 1, 1, 16000, 32000, 2, 16, 0 };
    typedef HRESULT (WINAPI *set_base_t)(void *, void *, REFGUID, const WAVEFORMATEX *);
    typedef HRESULT (WINAPI *copy_to_t)(void *, void *, ULONGLONG, ULONGLONG *, ULONGLONG *);
    CHECKHR(((set_base_t)((ComObj *)sp1)->vt[15])(sp1, h1, &MY_SPDFID_WaveFormatEx, &wfx), S_OK);
    CHECKHR(((set_base_t)((ComObj *)sp2)->vt[15])(sp2, h2, &MY_SPDFID_WaveFormatEx, &wfx), S_OK);

    /* Legitimate SpStream -> SpStream CopyTo still unwraps and copies */
    ULONGLONG cr = 0, cw = 0;
    CHECKHR(((copy_to_t)((ComObj *)sp1)->vt[7])(sp1, sp2, 16, &cr, &cw), S_OK);
    CHECK(cr == 16 && cw == 16);
    CHECKHR(IStream_Seek(h2, z, STREAM_SEEK_SET, NULL), S_OK);
    char got[17] = {0};
    ULONG rd = 0;
    CHECKHR(IStream_Read(h2, got, 16, &rd), S_OK);
    CHECK(rd == 16 && memcmp(got, msg, 16) == 0);

    /* Spoofed guest buffer carrying SpStreamObj's exact vtable pointer (tiny 16-byte page-edge allocation!) */
    CHECKHR(IStream_Seek(h1, z, STREAM_SEEK_SET, NULL), S_OK);
    BYTE *guard_base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard_base != NULL);
    if (guard_base) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard_base + 4096, 4096, PAGE_NOACCESS, &oldp));
        void **fakeDst = (void **)(guard_base + 4096 - sizeof(void *));
        *fakeDst = *(void **)sp1; /* spoof SpStreamObj vtable pointer right before NOACCESS page! */
        cr = 0; cw = 0;
        HRESULT hr = ((copy_to_t)((ComObj *)sp1)->vt[7])(sp1, fakeDst, 16, &cr, &cw);
        CHECKHR(hr, E_INVALIDARG);
        VirtualFree(guard_base, 0, MEM_RELEASE);
    }

    IStream_Release(h1);
    IStream_Release(h2);
    call_rel(sp1);
    call_rel(sp2);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL);
    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);

    test_h13q_19_sparse_mocks();
    test_h13q_19_spvoice_output();
    test_h13q_12_p123_unwind();
    test_h13q_13_p4_unwind();
    test_h13q_16_ro_metadata_unwind();
    test_h13q_18_d3dx8_streaming();
    test_h13q_4_variant_enum_clone();
    test_h13q_11_rometadata();
    test_h13q_6_probes_and_sa();
    test_h13q_5_dmo();
    test_h13q_14_dp8_nx();
    test_h13q_1_spstream_spoof();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (fails) {
        printf("TEST_H13_W10B1_P4COM_1440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H13_W10B1_P4COM_1440 OK\n");
    return 0;
}
