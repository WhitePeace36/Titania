/*
 * Win11 26100 Oracle & Pass-1 Fuzzer Regression + General-Behavior Tests:
 * Sweep 149 W2 + Pass-1 Wave F3 + S148-OPEN-22 across 8 src/ files:
 *   1. src/p4_com_classes.cpp   (S149-OPEN-7 ADODB, S149-OPEN-8 SAPI, S149-OPEN-22 DMO/MFT)
 *   2. src/mshtml_location.cpp  (S149-OPEN-9 window moveTo/moveBy/resizeTo/resizeBy)
 *   3. src/mshtml_events.cpp    (S149-OPEN-9 synthetic createEventObject get_dataTransfer)
 *   4. src/mshtml_doc.cpp       (S149-OPEN-23 top-level IMarkupContainer2::GetMasterElement)
 *   5. src/mfplay.cpp           (S149-OPEN-21 GetSupportedRates(FALSE) / SetRate(-9.0f))
 *   6. src/user32_display.cpp   (Wave F3 #8 EnableNonClientDpiScaling WM_NCCREATE-only + GLE)
 *   7. src/ole32_ext.cpp        (Wave F3 #9 CleanROTForApartment + S148-OPEN-22 CoRegisterActivationFilter)
 *   8. src/oleaut32_ext.cpp     (Wave F3 #10 CreateDispTypeInfo::GetTypeComp E_NOTIMPL)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define DEF_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static const GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

#define VSLOT(obj, idx, fn_t) ((fn_t)((*(void ***)(obj))[(idx)]))

/* =========================================================================
 * 1. ADODB (S149-OPEN-7): GetRows(0), closed Record::DeleteRecord,
 *    adVarBinary AppendChunk/GetChunk -> VT_ARRAY|VT_UI1
 * ========================================================================= */
DEF_GUID(CLSID_ADODBRecordset_t, 0x00000535,0x0000,0x0010,0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(IID__Recordset_60_t,    0x00001556,0x0000,0x0010,0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(CLSID_ADODBRecord_t,    0x00000560,0x0000,0x0010,0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(IID__Record_28_t,       0x00000562,0x0000,0x0010,0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);

typedef LONG_PTR ADO_LONGPTR_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Properties)(void *, void **);
    HRESULT (WINAPI *get_ActualSize)(void *, ADO_LONGPTR_T *);
    HRESULT (WINAPI *get_Attributes)(void *, LONG *);
    HRESULT (WINAPI *get_DefinedSize)(void *, ADO_LONGPTR_T *);
    HRESULT (WINAPI *get_Name)(void *, BSTR *);
    HRESULT (WINAPI *get_Type)(void *, LONG *);
    HRESULT (WINAPI *get_Value)(void *, VARIANT *);
    HRESULT (WINAPI *put_Value)(void *, VARIANT);
    HRESULT (WINAPI *get_Precision)(void *, BYTE *);
    HRESULT (WINAPI *get_NumericScale)(void *, BYTE *);
    HRESULT (WINAPI *AppendChunk)(void *, VARIANT);
    HRESULT (WINAPI *GetChunk)(void *, LONG, VARIANT *);
} AdoFieldVt_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *NewEnum)(void *, IUnknown **);
    HRESULT (WINAPI *Refresh)(void *);
    HRESULT (WINAPI *get_Item)(void *, VARIANT, void **);
    HRESULT (WINAPI *Append)(void *, BSTR, LONG, ADO_LONGPTR_T, LONG, VARIANT);
} AdoFieldsVt_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Properties)(void *, void **);
    HRESULT (WINAPI *get_AbsolutePosition)(void *, ADO_LONGPTR_T *);
    HRESULT (WINAPI *put_AbsolutePosition)(void *, ADO_LONGPTR_T);
    HRESULT (WINAPI *putref_ActiveConnection)(void *, IDispatch *);
    HRESULT (WINAPI *put_ActiveConnection)(void *, VARIANT);
    HRESULT (WINAPI *get_ActiveConnection)(void *, VARIANT *);
    HRESULT (WINAPI *get_BOF)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Bookmark)(void *, VARIANT *);
    HRESULT (WINAPI *put_Bookmark)(void *, VARIANT);
    HRESULT (WINAPI *get_CacheSize)(void *, LONG *);
    HRESULT (WINAPI *put_CacheSize)(void *, LONG);
    HRESULT (WINAPI *get_CursorType)(void *, LONG *);
    HRESULT (WINAPI *put_CursorType)(void *, LONG);
    HRESULT (WINAPI *get_EOF)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Fields)(void *, void **);
    HRESULT (WINAPI *get_LockType)(void *, LONG *);
    HRESULT (WINAPI *put_LockType)(void *, LONG);
    HRESULT (WINAPI *get_MaxRecords)(void *, ADO_LONGPTR_T *);
    HRESULT (WINAPI *put_MaxRecords)(void *, ADO_LONGPTR_T);
    HRESULT (WINAPI *get_RecordCount)(void *, ADO_LONGPTR_T *);
    HRESULT (WINAPI *putref_Source)(void *, IDispatch *);
    HRESULT (WINAPI *put_Source)(void *, BSTR);
    HRESULT (WINAPI *get_Source)(void *, VARIANT *);
    HRESULT (WINAPI *AddNew)(void *, VARIANT, VARIANT);
    HRESULT (WINAPI *CancelUpdate)(void *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *Delete)(void *, LONG);
    HRESULT (WINAPI *GetRows)(void *, LONG, VARIANT, VARIANT, VARIANT *);
    HRESULT (WINAPI *Move)(void *, ADO_LONGPTR_T, VARIANT);
    HRESULT (WINAPI *MoveNext)(void *);
    HRESULT (WINAPI *MovePrevious)(void *);
    HRESULT (WINAPI *MoveFirst)(void *);
    HRESULT (WINAPI *MoveLast)(void *);
    HRESULT (WINAPI *Open)(void *, VARIANT, VARIANT, LONG, LONG, LONG);
    HRESULT (WINAPI *Requery)(void *, LONG);
    HRESULT (WINAPI *_xResync)(void *, LONG);
    HRESULT (WINAPI *Update)(void *, VARIANT, VARIANT);
} AdoRsVt_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    void   *pad[13];
    HRESULT (WINAPI *DeleteRecord)(void *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *Open)(void *, VARIANT, VARIANT, LONG, LONG, LONG, BSTR, BSTR);
    HRESULT (WINAPI *Close)(void *);
} AdoRecVt_t;

static void test_adodb(void)
{
    void *rs = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADODBRecordset_t, NULL, CLSCTX_INPROC_SERVER, &IID__Recordset_60_t, &rs);
    CHECK(hr == S_OK && rs != NULL, "ADODB Recordset CoCreate hr=0x%08lx", (unsigned long)hr);
    if (!rs) return;
    const AdoRsVt_t *rsv = *(const AdoRsVt_t **)rs;

    VARIANT opt; VariantInit(&opt); opt.vt = VT_ERROR; opt.scode = DISP_E_PARAMNOTFOUND;
    VARIANT rows_v; VariantInit(&rows_v);
    /* Closed Recordset GetRows(0) -> adErrObjectClosed (0x800A0E78) */
    CHECK(rsv->GetRows(rs, 0, opt, opt, &rows_v) == (HRESULT)0x800A0E78,
          "closed GetRows(0) -> adErrObjectClosed");

    void *flds = NULL;
    CHECK(rsv->get_Fields(rs, &flds) == S_OK && flds != NULL, "get_Fields");
    const AdoFieldsVt_t *fv = *(const AdoFieldsVt_t **)flds;
    BSTR fn0 = SysAllocString(L"Txt"), fn1 = SysAllocString(L"Bin"), fn2 = SysAllocString(L"BinArr");
    CHECK(fv->Append(flds, fn0, 200 /* adVarChar */, 64, 0x80 /* adFldLong */, opt) == S_OK, "Append Txt");
    CHECK(fv->Append(flds, fn1, 204 /* adVarBinary */, 256, 0x80, opt) == S_OK, "Append Bin");
    CHECK(fv->Append(flds, fn2, 205 /* adLongVarBinary */, 256, 0x80, opt) == S_OK, "Append BinArr");
    SysFreeString(fn0); SysFreeString(fn1); SysFreeString(fn2);

    CHECK(rsv->Open(rs, opt, opt, 3, 4, 0) == S_OK, "Open disconnected Recordset");
    CHECK(rsv->AddNew(rs, opt, opt) == S_OK, "AddNew row 0");

    VARIANT idx0, idx1, idx2;
    VariantInit(&idx0); idx0.vt = VT_I4; idx0.lVal = 0;
    VariantInit(&idx1); idx1.vt = VT_I4; idx1.lVal = 1;
    VariantInit(&idx2); idx2.vt = VT_I4; idx2.lVal = 2;
    void *f0 = NULL, *f1 = NULL, *f2 = NULL;
    CHECK(fv->get_Item(flds, idx0, &f0) == S_OK && f0, "field 0");
    CHECK(fv->get_Item(flds, idx1, &f1) == S_OK && f1, "field 1");
    CHECK(fv->get_Item(flds, idx2, &f2) == S_OK && f2, "field 2");
    const AdoFieldVt_t *f0v = *(const AdoFieldVt_t **)f0;
    const AdoFieldVt_t *f1v = *(const AdoFieldVt_t **)f1;
    const AdoFieldVt_t *f2v = *(const AdoFieldVt_t **)f2;

    /* Character field (adVarChar): AppendChunk(BSTR) -> GetChunk returns VT_BSTR */
    VARIANT cs1, cs2, gs1, gs2, gs3;
    VariantInit(&cs1); cs1.vt = VT_BSTR; cs1.bstrVal = SysAllocString(L"Hello");
    VariantInit(&cs2); cs2.vt = VT_BSTR; cs2.bstrVal = SysAllocString(L"World");
    CHECK(f0v->AppendChunk(f0, cs1) == S_OK && f0v->AppendChunk(f0, cs2) == S_OK, "adVarChar AppendChunk");
    VariantInit(&gs1); VariantInit(&gs2); VariantInit(&gs3);
    CHECK(f0v->GetChunk(f0, 5, &gs1) == S_OK && gs1.vt == VT_BSTR && wcscmp(gs1.bstrVal, L"Hello") == 0,
          "adVarChar GetChunk 1 vt=0x%x", gs1.vt);
    CHECK(f0v->GetChunk(f0, 5, &gs2) == S_OK && gs2.vt == VT_BSTR && wcscmp(gs2.bstrVal, L"World") == 0,
          "adVarChar GetChunk 2 vt=0x%x", gs2.vt);
    CHECK(f0v->GetChunk(f0, 5, &gs3) == S_OK && gs3.vt == VT_NULL, "adVarChar GetChunk EOF");
    VariantClear(&gs1); VariantClear(&gs2); VariantClear(&gs3);

    /* S149-OPEN-7: Binary field (adVarBinary) AppendChunk(BSTR) -> GetChunk returns VT_ARRAY|VT_UI1 */
    CHECK(f1v->AppendChunk(f1, cs1) == S_OK && f1v->AppendChunk(f1, cs2) == S_OK, "adVarBinary AppendChunk(BSTR)");
    VariantClear(&cs1); VariantClear(&cs2);
    VARIANT gb1, gb2, gb3;
    VariantInit(&gb1); VariantInit(&gb2); VariantInit(&gb3);
    CHECK(f1v->GetChunk(f1, 10, &gb1) == S_OK && gb1.vt == (VT_ARRAY | VT_UI1) && gb1.parray != NULL,
          "adVarBinary GetChunk 1 vt=0x%x", gb1.vt);
    if (gb1.vt == (VT_ARRAY | VT_UI1) && gb1.parray) {
        void *p = NULL; LONG ub = -1;
        SafeArrayGetUBound(gb1.parray, 1, &ub);
        SafeArrayAccessData(gb1.parray, &p);
        CHECK(ub == 9 && p && memcmp(p, L"Hello", 10) == 0, "adVarBinary GetChunk 1 bytes ub=%ld", (long)ub);
        SafeArrayUnaccessData(gb1.parray);
    }
    CHECK(f1v->GetChunk(f1, 10, &gb2) == S_OK && gb2.vt == (VT_ARRAY | VT_UI1) && gb2.parray != NULL,
          "adVarBinary GetChunk 2 vt=0x%x", gb2.vt);
    if (gb2.vt == (VT_ARRAY | VT_UI1) && gb2.parray) {
        void *p = NULL; LONG ub = -1;
        SafeArrayGetUBound(gb2.parray, 1, &ub);
        SafeArrayAccessData(gb2.parray, &p);
        CHECK(ub == 9 && p && memcmp(p, L"World", 10) == 0, "adVarBinary GetChunk 2 bytes ub=%ld", (long)ub);
        SafeArrayUnaccessData(gb2.parray);
    }
    CHECK(f1v->GetChunk(f1, 10, &gb3) == S_OK && gb3.vt == VT_NULL, "adVarBinary GetChunk EOF");
    VariantClear(&gb1); VariantClear(&gb2); VariantClear(&gb3);

    /* Binary field (adLongVarBinary) AppendChunk(VT_ARRAY|VT_UI1) happy path */
    SAFEARRAY *sa_in = SafeArrayCreateVector(VT_UI1, 0, 4);
    if (sa_in) {
        BYTE *bp = NULL;
        SafeArrayAccessData(sa_in, (void **)&bp);
        bp[0] = 0xDE; bp[1] = 0xAD; bp[2] = 0xBE; bp[3] = 0xEF;
        SafeArrayUnaccessData(sa_in);
        VARIANT vin; VariantInit(&vin); vin.vt = VT_ARRAY | VT_UI1; vin.parray = sa_in;
        CHECK(f2v->AppendChunk(f2, vin) == S_OK, "adLongVarBinary AppendChunk(SA)");
        VariantClear(&vin);
        VARIANT gout; VariantInit(&gout);
        CHECK(f2v->GetChunk(f2, 4, &gout) == S_OK && gout.vt == (VT_ARRAY | VT_UI1) && gout.parray != NULL,
              "adLongVarBinary GetChunk vt=0x%x", gout.vt);
        if (gout.vt == (VT_ARRAY | VT_UI1) && gout.parray) {
            BYTE *op = NULL;
            SafeArrayAccessData(gout.parray, (void **)&op);
            CHECK(op[0] == 0xDE && op[1] == 0xAD && op[2] == 0xBE && op[3] == 0xEF, "adLongVarBinary bytes");
            SafeArrayUnaccessData(gout.parray);
        }
        VariantClear(&gout);
    }

    /* S149-OPEN-7: GetRows(0) -> adErrIllegalOperation (0x800A0C93) */
    hr = rsv->GetRows(rs, 0, opt, opt, &rows_v);
    CHECK(hr == (HRESULT)0x800A0C93, "GetRows(0) hr=0x%08lx (want 0x800A0C93)", (unsigned long)hr);
    hr = rsv->GetRows(rs, -1, opt, opt, &rows_v);
    CHECK(hr == S_OK && rows_v.vt == (VT_ARRAY | VT_VARIANT) && rows_v.parray != NULL,
          "GetRows(-1) hr=0x%08lx vt=0x%x", (unsigned long)hr, rows_v.vt);
    VariantClear(&rows_v);

    /* S149-OPEN-7: ADODB.Record::DeleteRecord on closed record -> 0x800A0E78 */
    void *rec = NULL;
    hr = CoCreateInstance(&CLSID_ADODBRecord_t, NULL, CLSCTX_INPROC_SERVER, &IID__Record_28_t, &rec);
    CHECK(hr == S_OK && rec != NULL, "CoCreate ADODB.Record");
    if (rec) {
        const AdoRecVt_t *rv = *(const AdoRecVt_t **)rec;
        WCHAR td[MAX_PATH], tf[MAX_PATH];
        GetTempPathW(MAX_PATH, td);
        GetTempFileNameW(td, L"a14", 0, tf);
        BSTR btf = SysAllocString(tf);
        BSTR bmiss = SysAllocString(L"C:\\NoSuchDir_S149\\missing.tmp");
        CHECK(rv->DeleteRecord(rec, btf, VARIANT_FALSE) == (HRESULT)0x800A0E78,
              "closed Record::DeleteRecord(existing) -> 0x800A0E78");
        CHECK(GetFileAttributesW(tf) != INVALID_FILE_ATTRIBUTES, "closed DeleteRecord must not delete file");
        CHECK(rv->DeleteRecord(rec, bmiss, VARIANT_FALSE) == (HRESULT)0x800A0E78,
              "closed Record::DeleteRecord(missing) -> 0x800A0E78");

        /* Open Record -> DeleteRecord succeeds and removes the file */
        CHECK(rv->Open(rec, opt, opt, 0, 0, 0, NULL, NULL) == S_OK, "Record::Open");
        CHECK(rv->DeleteRecord(rec, btf, VARIANT_FALSE) == S_OK, "open Record::DeleteRecord -> S_OK");
        CHECK(GetFileAttributesW(tf) == INVALID_FILE_ATTRIBUTES, "open DeleteRecord removed file");
        /* After DeleteRecord closes record, subsequent DeleteRecord returns 0x800A0E78 */
        CHECK(rv->DeleteRecord(rec, bmiss, VARIANT_FALSE) == (HRESULT)0x800A0E78,
              "post-DeleteRecord Record is closed -> 0x800A0E78");
        SysFreeString(btf);
        SysFreeString(bmiss);
        ((IUnknown *)rec)->lpVtbl->Release((IUnknown *)rec);
    }

    ((IUnknown *)f0)->lpVtbl->Release((IUnknown *)f0);
    ((IUnknown *)f1)->lpVtbl->Release((IUnknown *)f1);
    ((IUnknown *)f2)->lpVtbl->Release((IUnknown *)f2);
    ((IUnknown *)flds)->lpVtbl->Release((IUnknown *)flds);
    rsv->Close(rs);
    ((IUnknown *)rs)->lpVtbl->Release((IUnknown *)rs);
}

/* =========================================================================
 * 2. SAPI (S149-OPEN-8): SetInterest SPFEI_FLAGCHECK, GetEvents(0)->S_OK,
 *    SetNotifyCallbackFunction -> GetNotifyEventHandle==NULL / Wait==0x80045002,
 *    ISpeechVoice put/get_EventInterests, SpStream::Clone -> E_NOTIMPL
 * ========================================================================= */
DEF_GUID(CLSID_SpVoice_t,      0x96749377,0x3391,0x11D2,0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96);
DEF_GUID(IID_ISpVoice_t,       0x6C44DF74,0x72B9,0x4992,0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4);
DEF_GUID(IID_ISpeechVoice_t,   0x269316D8,0x57BD,0x11D2,0x9E,0xEE,0x00,0xC0,0x4F,0x79,0x73,0x96);
DEF_GUID(CLSID_SpStream_t,     0x715D9C59,0x4442,0x11D2,0x96,0x05,0x00,0xC0,0x4F,0x8E,0xE6,0x28);
DEF_GUID(IID_ISpStream_t,      0x12E3CCA9,0x7518,0x44C5,0xA5,0xE7,0xBA,0x5A,0x79,0xCB,0x92,0x9E);
DEF_GUID(SPDFID_Wfx_t,         0xC31ADBAE,0x527F,0x4FF5,0xA2,0x30,0xF6,0x2B,0xB6,0x1F,0xF7,0x0C);

#define SPFEI_FLAGCHECK_T ((1ULL << 30) | (1ULL << 33))
#define SPFEI_T(x)        ((1ULL << (x)) | SPFEI_FLAGCHECK_T)

typedef struct {
    WORD eEventId, elParamType;
    ULONG ulStreamNum;
    ULONGLONG ullAudioStreamOffset;
    WPARAM wParam;
    LPARAM lParam;
} SPEVENT_T;

typedef struct { ULONGLONG ullEventInterest, ullQueuedInterest; ULONG ulCount; } SPEVENTSOURCEINFO_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetNotifySink)(void *, IUnknown *);
    HRESULT (WINAPI *SetNotifyWindowMessage)(void *, HWND, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackFunction)(void *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackInterface)(void *, IUnknown *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyWin32Event)(void *);
    HRESULT (WINAPI *WaitForNotifyEvent)(void *, DWORD);
    HANDLE  (WINAPI *GetNotifyEventHandle)(void *);
    HRESULT (WINAPI *SetInterest)(void *, ULONGLONG, ULONGLONG);
    HRESULT (WINAPI *GetEvents)(void *, ULONG, SPEVENT_T *, ULONG *);
    HRESULT (WINAPI *GetInfo)(void *, SPEVENTSOURCEINFO_T *);
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *, BOOL);
    void   *pad0[2];
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Resume)(void *);
    void   *pad1[2];
    HRESULT (WINAPI *Speak)(void *, const WCHAR *, DWORD, ULONG *);
} SpVoiceVt_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    void   *pad[7];
    HRESULT (WINAPI *Clone)(void *, void **);
    void   *pad2[1];
    HRESULT (WINAPI *SetBaseStream)(void *, void *, const GUID *, const void *);
    void   *pad3[1];
    HRESULT (WINAPI *BindToFile)(void *, const WCHAR *, DWORD, const GUID *, const void *, ULONGLONG);
} SpStreamVt_t;

static volatile LONG g_sapi_hits = 0;
static void WINAPI sapi_cb(WPARAM wp, LPARAM lp)
{
    if (wp == 0x77 && lp == 0x88) InterlockedIncrement(&g_sapi_hits);
}

static void test_sapi(void)
{
    void *voice = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SpVoice_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpVoice_t, &voice);
    CHECK(hr == S_OK && voice != NULL, "CoCreate SpVoice");
    if (voice) {
        const SpVoiceVt_t *vv = *(const SpVoiceVt_t **)voice;

        /* Uninitialized notify mode: GetNotifyEventHandle == NULL */
        CHECK(vv->GetNotifyEventHandle(voice) == NULL, "initial GetNotifyEventHandle == NULL");

        /* SetInterest validation: bare bits without SPFEI_FLAGCHECK -> E_INVALIDARG */
        CHECK(vv->SetInterest(voice, 6, 6) == E_INVALIDARG, "SetInterest(6,6) -> E_INVALIDARG");
        CHECK(vv->SetInterest(voice, (1ULL << 30) | 2ULL, 0) == E_INVALIDARG, "SetInterest(partial flagcheck) -> E_INVALIDARG");
        CHECK(vv->SetInterest(voice, 0, (1ULL << 33) | 4ULL) == E_INVALIDARG, "SetInterest(q partial flagcheck) -> E_INVALIDARG");
        CHECK(vv->SetInterest(voice, 0, 0) == S_OK, "SetInterest(0,0) -> S_OK");

        ULONGLONG mask = SPFEI_T(1) | SPFEI_T(2);
        CHECK(vv->SetInterest(voice, mask, mask) == S_OK, "SetInterest(SPFEI(1)|SPFEI(2)) -> S_OK");
        SPEVENTSOURCEINFO_T info; memset(&info, 0, sizeof info);
        CHECK(vv->GetInfo(voice, &info) == S_OK && info.ullEventInterest == mask && info.ullQueuedInterest == mask,
              "GetInfo roundtrip");

        /* ISpeechVoice put_EventInterests / get_EventInterests Automation wrapper */
        void *sv_disp = NULL;
        if (vv->QI(voice, &IID_ISpeechVoice_t, &sv_disp) == S_OK && sv_disp) {
            /* ISpeechVoice: get_EventInterests=20, put_EventInterests=21 */
            CHECK(VSLOT(sv_disp, 21, HRESULT (WINAPI *)(void *, DWORD))(sv_disp, 6u) == S_OK,
                  "ISpeechVoice::put_EventInterests(6)");
            DWORD got_fl = 0;
            CHECK(VSLOT(sv_disp, 20, HRESULT (WINAPI *)(void *, DWORD *))(sv_disp, &got_fl) == S_OK && got_fl == 6u,
                  "ISpeechVoice::get_EventInterests == 6 (got 0x%lx)", (unsigned long)got_fl);
            ((IUnknown *)sv_disp)->lpVtbl->Release((IUnknown *)sv_disp);
        }

        /* GetEvents(0, NULL, &got) -> S_OK (Win11 26100) */
        ULONG got = 99;
        CHECK(vv->GetEvents(voice, 0, NULL, &got) == S_OK && got == 0, "GetEvents(0) -> S_OK got=%lu", (unsigned long)got);

        /* Win32Event notify happy path */
        CHECK(vv->SetNotifyWin32Event(voice) == S_OK, "SetNotifyWin32Event");
        HANDLE evh = vv->GetNotifyEventHandle(voice);
        CHECK(evh != NULL && evh != INVALID_HANDLE_VALUE, "Win32Ev GetNotifyEventHandle=%p", evh);

        /* Route output to memory stream */
        void *stm = NULL;
        CoCreateInstance(&CLSID_SpStream_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_t, &stm);
        if (stm) {
            IStream *mem = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &mem);
            const SpStreamVt_t *sv = *(const SpStreamVt_t **)stm;
            sv->SetBaseStream(stm, mem, &SPDFID_Wfx_t, NULL);
            vv->SetOutput(voice, (IUnknown *)stm, FALSE);
            mem->lpVtbl->Release(mem);
            ((IUnknown *)stm)->lpVtbl->Release((IUnknown *)stm);
        }
        CHECK(vv->Speak(voice, L"Hi", 0, NULL) == S_OK, "Speak");
        CHECK(vv->WaitForNotifyEvent(voice, 1000) == S_OK, "WaitForNotifyEvent signaled");
        SPEVENT_T evs[4];
        got = 0;
        hr = vv->GetEvents(voice, 4, evs, &got);
        CHECK((hr == S_OK || hr == S_FALSE) && got >= 2, "GetEvents got=%lu", (unsigned long)got);
        CHECK(vv->GetEvents(voice, 1, evs, &got) == S_FALSE && got == 0, "GetEvents(1) empty -> S_FALSE");

        /* After SetNotifyCallbackFunction: GetNotifyEventHandle == NULL & WaitForNotifyEvent == 0x80045002 */
        g_sapi_hits = 0;
        CHECK(vv->SetNotifyCallbackFunction(voice, (void *)sapi_cb, 0x77, 0x88) == S_OK, "SetNotifyCallbackFunction");
        CHECK(vv->GetNotifyEventHandle(voice) == NULL, "GetNotifyEventHandle after CbFn == NULL");
        CHECK(vv->WaitForNotifyEvent(voice, 0) == (HRESULT)0x80045002,
              "WaitForNotifyEvent after CbFn == SPERR_ALREADY_INITIALIZED");
        CHECK(vv->Speak(voice, L"Cb", 0, NULL) == S_OK && g_sapi_hits > 0, "CbFn fired");
        CHECK(vv->Pause(voice) == S_OK && vv->Resume(voice) == S_OK, "Pause/Resume");

        ((IUnknown *)voice)->lpVtbl->Release((IUnknown *)voice);
    }

    /* SpStream: BindToFile Write/Read happy path + Clone -> E_NOTIMPL */
    void *stm = NULL;
    CHECK(CoCreateInstance(&CLSID_SpStream_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_t, &stm) == S_OK && stm,
          "CoCreate SpStream");
    if (stm) {
        const SpStreamVt_t *sv = *(const SpStreamVt_t **)stm;
        WCHAR td[MAX_PATH], tf[MAX_PATH];
        GetTempPathW(MAX_PATH, td);
        GetTempFileNameW(td, L"sp1", 0, tf);
        CHECK(sv->BindToFile(stm, tf, 3, &SPDFID_Wfx_t, NULL, 0) == S_OK, "SpStream BindToFile");
        ULONG wr = 0, rd = 0;
        CHECK(sv->Write(stm, "SAPI26100", 9, &wr) == S_OK && wr == 9, "SpStream Write");
        LARGE_INTEGER z; z.QuadPart = 0;
        CHECK(sv->Seek(stm, z, STREAM_SEEK_SET, NULL) == S_OK, "SpStream Seek");
        void *cl = (void *)(uintptr_t)1;
        CHECK(sv->Clone(stm, &cl) == E_NOTIMPL && cl == NULL, "SpStream::Clone -> E_NOTIMPL, NULL");
        char buf[16] = { 0 };
        CHECK(sv->Read(stm, buf, 9, &rd) == S_OK && rd == 9 && memcmp(buf, "SAPI26100", 9) == 0,
              "SpStream Read roundtrip");
        ((IUnknown *)stm)->lpVtbl->Release((IUnknown *)stm);
        DeleteFileW(tf);
    }
}

/* =========================================================================
 * 3. DMO/MFT (S149-OPEN-22): CColorControlDmo GetAttributes -> E_NOTIMPL,
 *    ProcessInput(99, NULL, 0) -> E_POINTER before stream ID check
 * ========================================================================= */
DEF_GUID(CLSID_CColorControlDmo_t, 0x798059F0,0x89CA,0x4160,0xB3,0x25,0xAE,0xB4,0x8E,0xFE,0x4F,0x9A);
DEF_GUID(IID_IMFTransform_t,       0xBF94C121,0x5B05,0x4E6F,0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D);

typedef struct { DWORD id; void *pSample; DWORD dwStatus; void *pEvents; } MFT_OUT_BUF_T;
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad0[5];
    HRESULT (WINAPI *GetAttributes)(void *, void **);
    void   *pad1[15];
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, MFT_OUT_BUF_T *, DWORD *);
} MftVt_t;

static void test_dmo_mft(void)
{
    void *mft = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CColorControlDmo_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_t, &mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreate CColorControlDmo IMFTransform");
    if (!mft) return;
    const MftVt_t *mv = *(const MftVt_t **)mft;

    void *attrs = (void *)(uintptr_t)1;
    CHECK(mv->GetAttributes(mft, &attrs) == E_NOTIMPL && attrs == NULL,
          "CColorControlDmo::GetAttributes -> E_NOTIMPL, NULL");
    CHECK(mv->GetAttributes(mft, NULL) == E_POINTER, "GetAttributes(NULL) -> E_POINTER");
    CHECK(mv->ProcessInput(mft, 99, NULL, 0) == E_POINTER,
          "ProcessInput(99, NULL, 0) -> E_POINTER before stream ID");

    /* Valid sample on invalid stream ID -> MF_E_INVALIDSTREAMNUMBER (0xC00D36B3), and valid stream 0 roundtrip */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *fn_cs)(void **);
    typedef HRESULT (WINAPI *fn_cmb)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_cmt)(void **);
    fn_cs pCS = hmf ? (fn_cs)(void *)GetProcAddress(hmf, "MFCreateSample") : NULL;
    fn_cmb pCMB = hmf ? (fn_cmb)(void *)GetProcAddress(hmf, "MFCreateMemoryBuffer") : NULL;
    fn_cmt pCMT = hmf ? (fn_cmt)(void *)GetProcAddress(hmf, "MFCreateMediaType") : NULL;
    if (pCS && pCMB && pCMT) {
        void *in_s = NULL, *in_b = NULL, *out_s = NULL, *out_b = NULL;
        pCS(&in_s); pCMB(32, &in_b);
        pCS(&out_s); pCMB(32, &out_b);
        BYTE *ptr = NULL;
        VSLOT(in_b, 3, HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))(in_b, &ptr, NULL, NULL);
        memcpy(ptr, "COLOR_MFT!", 10);
        VSLOT(in_b, 4, HRESULT (WINAPI *)(void *))(in_b);
        VSLOT(in_b, 6, HRESULT (WINAPI *)(void *, DWORD))(in_b, 10);
        VSLOT(in_s, 42, HRESULT (WINAPI *)(void *, void *))(in_s, in_b);
        VSLOT(out_s, 42, HRESULT (WINAPI *)(void *, void *))(out_s, out_b);

        CHECK(mv->ProcessInput(mft, 99, in_s, 0) == (HRESULT)0xC00D36B3,
              "ProcessInput(99, valid) -> MF_E_INVALIDSTREAMNUMBER");
        /* Win11 26100 (Wave F9 / #40c): ProcessInput before input/output types set -> MF_E_TRANSFORM_TYPE_NOT_SET */
        CHECK(mv->ProcessInput(mft, 0, in_s, 0) == (HRESULT)0xC00D6D60,
              "ProcessInput(0, valid) before types -> MF_E_TRANSFORM_TYPE_NOT_SET");
        void *mt = NULL;
        pCMT(&mt);
        if (mt) {
            VSLOT(mft, 15, HRESULT (WINAPI *)(void *, DWORD, void *, DWORD))(mft, 0, mt, 0); /* SetInputType */
            VSLOT(mft, 16, HRESULT (WINAPI *)(void *, DWORD, void *, DWORD))(mft, 0, mt, 0); /* SetOutputType */
            ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
        }
        CHECK(mv->ProcessInput(mft, 0, in_s, 0) == S_OK, "ProcessInput(0, valid) after types -> S_OK");
        MFT_OUT_BUF_T odb = { 0, out_s, 0, NULL };
        DWORD st = 0;
        CHECK(mv->ProcessOutput(mft, 0, 1, &odb, &st) == S_OK, "ProcessOutput -> S_OK");
        BYTE *optr = NULL; DWORD olen = 0;
        VSLOT(out_b, 3, HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))(out_b, &optr, NULL, &olen);
        CHECK(olen == 10 && memcmp(optr, "COLOR_MFT!", 10) == 0, "ProcessOutput data match");
        VSLOT(out_b, 4, HRESULT (WINAPI *)(void *))(out_b);
        ((IUnknown *)in_b)->lpVtbl->Release((IUnknown *)in_b);
        ((IUnknown *)in_s)->lpVtbl->Release((IUnknown *)in_s);
        ((IUnknown *)out_b)->lpVtbl->Release((IUnknown *)out_b);
        ((IUnknown *)out_s)->lpVtbl->Release((IUnknown *)out_s);
    }
    if (hmf) FreeLibrary(hmf);
    ((IUnknown *)mft)->lpVtbl->Release((IUnknown *)mft);
}

/* =========================================================================
 * 4. MSHTML (S149-OPEN-9 & S149-OPEN-23): moveTo/resizeTo S_FALSE unhosted,
 *    synthetic createEventObject("drop") get_dataTransfer == NULL,
 *    top-level IMarkupContainer2::GetMasterElement == S_OK, NULL
 * ========================================================================= */
DEF_GUID(CLSID_HTMLDocument_t,   0x25336920,0x03F9,0x11CF,0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13);
DEF_GUID(IID_IHTMLDocument2_t,   0x332C4425,0x26CB,0x11D0,0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19);
DEF_GUID(IID_IHTMLDocument4_t,   0x3050F69A,0x98B5,0x11CF,0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLWindow3_t,     0x3050F4AE,0x98B5,0x11CF,0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLEventObj2_t,   0x3050F48B,0x98B5,0x11CF,0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IMarkupContainer2_t,0x3050F648,0x98B5,0x11CF,0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IPersistStreamInit_t,0x7FD52380,0x4E07,0x101B,0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13);

static void test_mshtml(void)
{
    void *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2_t, &doc2);
    CHECK(hr == S_OK && doc2 != NULL, "CoCreate HTMLDocument");
    if (!doc2) return;

    void *psi = NULL;
    if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IPersistStreamInit_t, &psi) == S_OK && psi) {
        VSLOT(psi, 8, HRESULT (WINAPI *)(void *))(psi);
        ((IUnknown *)psi)->lpVtbl->Release((IUnknown *)psi);
    }

    /* S149-OPEN-9: unhosted IHTMLWindow2 moveTo/moveBy/resizeTo/resizeBy -> S_FALSE, scrollTo -> S_OK */
    void *win2 = NULL;
    CHECK(VSLOT(doc2, 108, HRESULT (WINAPI *)(void *, void **))(doc2, &win2) == S_OK && win2, "get_parentWindow");
    if (win2) {
        CHECK(VSLOT(win2, 70, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 5, 5) == S_OK, "scrollBy -> S_OK");
        CHECK(VSLOT(win2, 71, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 10, 20) == S_OK, "scrollTo -> S_OK");
        CHECK(VSLOT(win2, 72, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 10, 10) == S_FALSE, "unhosted moveTo -> S_FALSE");
        CHECK(VSLOT(win2, 73, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 5, 5) == S_FALSE, "unhosted moveBy -> S_FALSE");
        CHECK(VSLOT(win2, 74, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 320, 240) == S_FALSE, "unhosted resizeTo -> S_FALSE");
        CHECK(VSLOT(win2, 75, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 10, 10) == S_FALSE, "unhosted resizeBy -> S_FALSE");

        /* General behavior: clipboardData still works */
        void *win3 = NULL;
        if (((IUnknown *)win2)->lpVtbl->QueryInterface((IUnknown *)win2, &IID_IHTMLWindow3_t, &win3) == S_OK && win3) {
            void *cb = NULL;
            CHECK(VSLOT(win3, 18, HRESULT (WINAPI *)(void *, void **))(win3, &cb) == S_OK && cb != NULL,
                  "get_clipboardData != NULL");
            if (cb) ((IUnknown *)cb)->lpVtbl->Release((IUnknown *)cb);
            ((IUnknown *)win3)->lpVtbl->Release((IUnknown *)win3);
        }
        ((IUnknown *)win2)->lpVtbl->Release((IUnknown *)win2);
    }

    /* S149-OPEN-9: synthetic createEventObject() get_dataTransfer == NULL even for "drop"/"copy" */
    void *doc4 = NULL;
    if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IHTMLDocument4_t, &doc4) == S_OK && doc4) {
        void *ev = NULL;
        CHECK(VSLOT(doc4, 15, HRESULT (WINAPI *)(void *, VARIANT *, void **))(doc4, NULL, &ev) == S_OK && ev,
              "createEventObject");
        if (ev) {
            void *ev2 = NULL;
            if (((IUnknown *)ev)->lpVtbl->QueryInterface((IUnknown *)ev, &IID_IHTMLEventObj2_t, &ev2) == S_OK && ev2) {
                const WCHAR *types[3] = { L"click", L"drop", L"copy" };
                for (int i = 0; i < 3; i++) {
                    BSTR bt = SysAllocString(types[i]);
                    VSLOT(ev2, 38, HRESULT (WINAPI *)(void *, BSTR))(ev2, bt);
                    void *dt = (void *)(uintptr_t)1;
                    hr = VSLOT(ev2, 62, HRESULT (WINAPI *)(void *, void **))(ev2, &dt);
                    CHECK(hr == S_OK && dt == NULL, "synthetic %ls get_dataTransfer hr=0x%08lx dt=%p",
                          types[i], (unsigned long)hr, dt);
                    SysFreeString(bt);
                }
                ((IUnknown *)ev2)->lpVtbl->Release((IUnknown *)ev2);
            }
            ((IUnknown *)ev)->lpVtbl->Release((IUnknown *)ev);
        }
        ((IUnknown *)doc4)->lpVtbl->Release((IUnknown *)doc4);
    }

    /* S149-OPEN-23: top-level IMarkupContainer2::GetMasterElement -> S_OK, NULL */
    void *mc2 = NULL;
    if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IMarkupContainer2_t, &mc2) == S_OK && mc2) {
        void *master = (void *)(uintptr_t)1;
        CHECK(VSLOT(mc2, 9, HRESULT (WINAPI *)(void *, void **))(mc2, &master) == S_OK && master == NULL,
              "GetMasterElement -> S_OK, NULL (got %p)", master);
        CHECK(VSLOT(mc2, 9, HRESULT (WINAPI *)(void *, void **))(mc2, NULL) == E_POINTER,
              "GetMasterElement(NULL) -> E_POINTER");
        void *own = NULL;
        CHECK(VSLOT(mc2, 3, HRESULT (WINAPI *)(void *, void **))(mc2, &own) == S_OK && own != NULL,
              "IMarkupContainer::OwningDoc -> S_OK");
        if (own) ((IUnknown *)own)->lpVtbl->Release((IUnknown *)own);
        ((IUnknown *)mc2)->lpVtbl->Release((IUnknown *)mc2);
    }

    ((IUnknown *)doc2)->lpVtbl->Release((IUnknown *)doc2);
}

/* =========================================================================
 * 5. MFPlay (S149-OPEN-21): GetSupportedRates(FALSE) -> 0xC00D36D0,
 *    SetRate(-9.0f) -> S_OK without loaded media item, SetRate(0.0f) -> 0xC00D3702
 * ========================================================================= */
static void test_mfplay(void)
{
    HMODULE hm = LoadLibraryW(L"mfplay.dll");
    CHECK(hm != NULL, "LoadLibraryW(mfplay.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *pCreate_t)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
    pCreate_t fCreate = (pCreate_t)(void *)GetProcAddress(hm, "MFPCreateMediaPlayer");
    void *pl = NULL;
    CHECK(fCreate && fCreate(NULL, FALSE, 0, NULL, NULL, &pl) == S_OK && pl != NULL, "MFPCreateMediaPlayer");
    if (pl) {
        void **vt = *(void ***)pl;
        float slow = 1.0f, fast = 1.0f;
        /* GetSupportedRates(FALSE) without media -> MF_E_UNSUPPORTED_RATE (0xC00D36D0) */
        HRESULT hr = ((HRESULT (WINAPI *)(void *, BOOL, float *, float *))vt[12])(pl, FALSE, &slow, &fast);
        CHECK(hr == (HRESULT)0xC00D36D0u, "GetSupportedRates(FALSE) hr=0x%08lx", (unsigned long)hr);
        /* Forward rates succeed */
        hr = ((HRESULT (WINAPI *)(void *, BOOL, float *, float *))vt[12])(pl, TRUE, &slow, &fast);
        CHECK(hr == S_OK && fast > 0.0f, "GetSupportedRates(TRUE) hr=0x%08lx fast=%.2f", (unsigned long)hr, fast);
        /* SetRate(1.0), SetRate(-1.0), SetRate(-9.0) -> S_OK; SetRate(0.0) -> MF_E_OUT_OF_RANGE */
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, 1.0f) == S_OK, "SetRate(1.0f)");
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -1.0f) == S_OK, "SetRate(-1.0f)");
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -9.0f) == S_OK, "SetRate(-9.0f) -> S_OK");
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, 0.0f) == (HRESULT)0xC00D3702u, "SetRate(0.0f) -> 0xC00D3702");
        float r = 0.0f;
        CHECK(((HRESULT (WINAPI *)(void *, float *))vt[11])(pl, &r) == S_OK && r == 1.0f, "GetRate == 1.0f");
        CHECK(((HRESULT (WINAPI *)(void *))vt[38])(pl) == S_OK, "Shutdown");
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, 1.0f) == (HRESULT)0xC00D3E85u, "SetRate after Shutdown");
        ((ULONG (WINAPI *)(void *))vt[2])(pl);
    }
    FreeLibrary(hm);
}

/* =========================================================================
 * 6. User32 DPI (Wave F3 #8): EnableNonClientDpiScaling succeeds ONLY during
 *    WM_NCCREATE for top-level PMv1; fails with GLE untouched otherwise
 * ========================================================================= */
typedef HANDLE (WINAPI *fn_SetThrDpi_t)(HANDLE);
typedef BOOL   (WINAPI *fn_EnNC_t)(HWND);
static fn_EnNC_t g_pEnNC = NULL;
static BOOL  g_nc_in_nccreate_res = FALSE;
static DWORD g_nc_in_nccreate_gle = 0;

static LRESULT CALLBACK nc_dpi_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCCREATE && g_pEnNC) {
        SetLastError(0x55AA1234u);
        g_nc_in_nccreate_res = g_pEnNC(hw);
        g_nc_in_nccreate_gle = GetLastError();
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_user32_dpi(void)
{
    HMODULE hu = GetModuleHandleA("user32.dll");
    fn_SetThrDpi_t pSetThr = hu ? (fn_SetThrDpi_t)(void *)GetProcAddress(hu, "SetThreadDpiAwarenessContext") : NULL;
    g_pEnNC = hu ? (fn_EnNC_t)(void *)GetProcAddress(hu, "EnableNonClientDpiScaling") : NULL;
    CHECK(pSetThr != NULL && g_pEnNC != NULL, "DPI exports present");
    if (!pSetThr || !g_pEnNC) return;

    /* Invalid HWND -> FALSE + ERROR_INVALID_WINDOW_HANDLE (1400) */
    SetLastError(0x55AA1234u);
    CHECK(!g_pEnNC(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "EnableNC(NULL) -> 1400");

    WNDCLASSW wc; memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = nc_dpi_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S149W2F3DpiCls";
    RegisterClassW(&wc);

    static const intptr_t ctxs[3] = { -1 /* unaware */, -3 /* PMv1 */, -4 /* PMv2 */ };
    for (int i = 0; i < 3; i++) {
        HANDLE prev = pSetThr((HANDLE)ctxs[i]);
        g_nc_in_nccreate_res = FALSE;
        g_nc_in_nccreate_gle = 0;
        HWND top = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPEDWINDOW,
                                   0, 0, 80, 60, NULL, NULL, wc.hInstance, NULL);
        CHECK(top != NULL, "CreateWindowExW ctx[%d]", i);
        if (i == 1) {
            CHECK(g_nc_in_nccreate_res == TRUE, "PMv1 WM_NCCREATE EnableNC == TRUE");
        } else {
            CHECK(g_nc_in_nccreate_res == FALSE && g_nc_in_nccreate_gle == 0x55AA1234u,
                  "ctx[%d] WM_NCCREATE EnableNC == FALSE, GLE untouched (res=%d gle=0x%lx)",
                  i, (int)g_nc_in_nccreate_res, (unsigned long)g_nc_in_nccreate_gle);
        }
        /* Post-creation call: MUST return FALSE and leave GLE untouched for ALL 3 contexts */
        SetLastError(0x55AA1234u);
        BOOL post = top ? g_pEnNC(top) : TRUE;
        DWORD post_gle = GetLastError();
        CHECK(post == FALSE && post_gle == 0x55AA1234u,
              "ctx[%d] post-create EnableNC=%d gle=0x%lx", i, (int)post, (unsigned long)post_gle);

        if (i == 1 && top) {
            g_nc_in_nccreate_res = TRUE;
            g_nc_in_nccreate_gle = 0;
            HWND ch = CreateWindowExW(0, wc.lpszClassName, L"c", WS_CHILD,
                                      0, 0, 20, 20, top, NULL, wc.hInstance, NULL);
            CHECK(ch != NULL, "CreateWindowExW child");
            CHECK(g_nc_in_nccreate_res == FALSE && g_nc_in_nccreate_gle == 0x55AA1234u,
                  "child WM_NCCREATE EnableNC == FALSE, GLE untouched");
            SetLastError(0x55AA1234u);
            BOOL cpost = ch ? g_pEnNC(ch) : TRUE;
            DWORD cgle = GetLastError();
            CHECK(cpost == FALSE && cgle == 0x55AA1234u,
                  "child post-create EnableNC=%d gle=0x%lx", (int)cpost, (unsigned long)cgle);
            if (ch) DestroyWindow(ch);
        }
        if (top) DestroyWindow(top);
        if (prev) pSetThr(prev);
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* =========================================================================
 * 7. OLE32 (Wave F3 #9 CleanROTForApartment + S148-OPEN-22 CoRegisterActivationFilter)
 * ========================================================================= */
typedef struct { IUnknown unk; LONG refs; } SimpleObj_t;
static HRESULT WINAPI so_qi(IUnknown *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *p = s; IUnknown_AddRef(s); return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI so_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SimpleObj_t *)s)->refs); }
static ULONG WINAPI so_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SimpleObj_t *)s)->refs); }
static IUnknownVtbl g_so_vtbl = { so_qi, so_ar, so_rl };

typedef struct {
    HANDLE ready_ev;
    HANDLE clean_ev;
    HANDLE done_ev;
    IMoniker *mk;
    DWORD tid;
    HRESULT hr;
    HRESULT clean_hr;
    HRESULT (WINAPI *pClean)(DWORD);
} RotThr_t;

static DWORD WINAPI rot_sta_worker(LPVOID arg)
{
    RotThr_t *c = (RotThr_t *)arg;
    c->tid = GetCurrentThreadId();
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) {
        IRunningObjectTable *rot = NULL;
        c->hr = GetRunningObjectTable(0, &rot);
        if (SUCCEEDED(c->hr) && rot) {
            SimpleObj_t obj = { { &g_so_vtbl }, 1 };
            DWORD ck = 0;
            c->hr = IRunningObjectTable_Register(rot, 0, &obj.unk, c->mk, &ck);
            SetEvent(c->ready_ev);
            WaitForSingleObject(c->clean_ev, 5000);
            c->clean_hr = c->pClean ? c->pClean(c->tid) : E_FAIL;
            SetEvent(c->done_ev);
            IRunningObjectTable_Release(rot);
        } else {
            SetEvent(c->ready_ev);
            SetEvent(c->done_ev);
        }
        CoUninitialize();
    } else {
        c->hr = hr;
        SetEvent(c->ready_ev);
        SetEvent(c->done_ev);
    }
    return 0;
}

static void test_ole32(void)
{
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    CHECK(ole != NULL, "ole32.dll loaded");
    if (!ole) return;

    /* S148-OPEN-22: CoRegisterActivationFilter */
    typedef HRESULT (WINAPI *fn_RegAF_t)(IUnknown *);
    fn_RegAF_t pRegAF = (fn_RegAF_t)(void *)GetProcAddress(ole, "CoRegisterActivationFilter");
    CHECK(pRegAF != NULL, "CoRegisterActivationFilter exported");
    if (pRegAF) {
        SimpleObj_t f1 = { { &g_so_vtbl }, 1 };
        SimpleObj_t f2 = { { &g_so_vtbl }, 1 };
        CHECK(pRegAF(NULL) == E_INVALIDARG, "CoRegisterActivationFilter(NULL) -> E_INVALIDARG");
        CHECK(pRegAF(&f1.unk) == S_OK && f1.refs == 1, "CoRegisterActivationFilter(f1) first -> S_OK, ref=1");
        CHECK(pRegAF(&f1.unk) == S_OK && f1.refs == 1, "CoRegisterActivationFilter(f1) same-ptr -> S_OK, ref=1");
        CHECK(pRegAF(&f2.unk) == (HRESULT)0x80004021u && f2.refs == 1,
              "CoRegisterActivationFilter(f2) different-ptr -> CO_E_ACTIVATIONFILTER_ALREADY_REGISTERED");
    }

    /* Wave F3 #9: CleanROTForApartment */
    typedef HRESULT (WINAPI *fn_CleanRot_t)(DWORD);
    fn_CleanRot_t pClean = (fn_CleanRot_t)(void *)GetProcAddress(ole, "CleanROTForApartment");
    IRunningObjectTable *rot = NULL;
    CHECK(pClean != NULL && GetRunningObjectTable(0, &rot) == S_OK && rot != NULL, "CleanROT + GetROT");
    if (pClean && rot) {
        IMoniker *mkA = NULL, *mkB = NULL;
        CreateItemMoniker(L"!", L"S149W2F3_RotA", &mkA);
        CreateItemMoniker(L"!", L"S149W2F3_RotB", &mkB);
        SimpleObj_t objA = { { &g_so_vtbl }, 1 };
        DWORD ckA = 0;
        CHECK(IRunningObjectTable_Register(rot, 0, &objA.unk, mkA, &ckA) == S_OK, "ROT Register mkA");

        RotThr_t ctx; memset(&ctx, 0, sizeof ctx);
        ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.clean_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.done_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.mk = mkB;
        ctx.pClean = pClean;
        HANDLE th = CreateThread(NULL, 0, rot_sta_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "rot_sta_worker thread");
        if (th) WaitForSingleObject(ctx.ready_ev, 5000);
        CHECK(ctx.hr == S_OK && ctx.tid != 0 && ctx.tid != GetCurrentThreadId(), "worker registered mkB");

        /* Win11 26100 (p8s4): foreign TID and 0 return S_OK WITHOUT revoking entries */
        CHECK(pClean(ctx.tid) == S_OK, "CleanROTForApartment(foreign tid) -> S_OK");
        CHECK(IRunningObjectTable_IsRunning(rot, mkB) == S_OK, "mkB stays running after foreign-tid clean");
        CHECK(IRunningObjectTable_IsRunning(rot, mkA) == S_OK, "mkA stays running after foreign-tid clean");
        CHECK(pClean(0) == S_OK, "CleanROTForApartment(0) -> S_OK");
        CHECK(IRunningObjectTable_IsRunning(rot, mkA) == S_OK, "mkA stays running after CleanROT(0)");

        /* Own STA TID cleans own apartment entries only */
        CHECK(pClean(GetCurrentThreadId()) == S_OK, "CleanROTForApartment(own tid) -> S_OK");
        CHECK(IRunningObjectTable_IsRunning(rot, mkA) == S_FALSE, "mkA revoked by own-tid clean");
        CHECK(IRunningObjectTable_IsRunning(rot, mkB) == S_OK, "mkB still running after main own-tid clean");

        SetEvent(ctx.clean_ev);
        if (th) {
            WaitForSingleObject(ctx.done_ev, 5000);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(ctx.clean_hr == S_OK, "worker own-tid CleanROT -> S_OK");
        CHECK(IRunningObjectTable_IsRunning(rot, mkB) == S_FALSE, "mkB revoked by worker own-tid clean");

        CloseHandle(ctx.ready_ev);
        CloseHandle(ctx.clean_ev);
        CloseHandle(ctx.done_ev);
        IMoniker_Release(mkA);
        IMoniker_Release(mkB);
        IRunningObjectTable_Release(rot);
    }
}

/* =========================================================================
 * 8. OleAut32 (Wave F3 #10): CreateDispTypeInfo::GetTypeComp -> E_NOTIMPL,
 *    while CreateTypeLib2::CreateTypeInfo::GetTypeComp still works!
 * ========================================================================= */
typedef struct PingObj_t PingObj_t;
typedef struct { LONG (WINAPI *Ping)(PingObj_t *, LONG); } PingVt_t;
struct PingObj_t { const PingVt_t *v; };
static LONG WINAPI ping_impl(PingObj_t *s, LONG x) { (void)s; return x + 10; }
static const PingVt_t g_ping_vt = { ping_impl };

static void test_oleaut32(void)
{
    PARAMDATA pdata[1] = { { (OLECHAR *)L"x", VT_I4 } };
    METHODDATA mdata[1] = { { (OLECHAR *)L"Ping", pdata, 7, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 } };
    INTERFACEDATA idata = { mdata, 1 };
    ITypeInfo *dti = NULL;
    CHECK(CreateDispTypeInfo(&idata, LOCALE_NEUTRAL, &dti) == S_OK && dti != NULL, "CreateDispTypeInfo");
    if (dti) {
        ITypeLib *tl = (ITypeLib *)(uintptr_t)1;
        UINT idx = 0;
        CHECK(ITypeInfo_GetContainingTypeLib(dti, &tl, &idx) == E_NOTIMPL && tl == NULL,
              "DispTypeInfo::GetContainingTypeLib -> E_NOTIMPL, NULL");

        /* Wave F3 #10: GetTypeComp -> E_NOTIMPL, tc == NULL */
        ITypeComp *tc = (ITypeComp *)(uintptr_t)1;
        CHECK(ITypeInfo_GetTypeComp(dti, &tc) == E_NOTIMPL && tc == NULL,
              "DispTypeInfo::GetTypeComp -> E_NOTIMPL, NULL");
        CHECK(ITypeInfo_GetTypeComp(dti, NULL) == E_INVALIDARG,
              "DispTypeInfo::GetTypeComp(NULL) -> E_INVALIDARG");

        /* Happy-path GetIDsOfNames + Invoke still works end-to-end */
        LPOLESTR nm = (LPOLESTR)L"Ping";
        MEMBERID mid = 0;
        CHECK(ITypeInfo_GetIDsOfNames(dti, &nm, 1, &mid) == S_OK && mid == 7, "DispTypeInfo::GetIDsOfNames");
        PingObj_t pobj = { &g_ping_vt };
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_I4; arg.lVal = 32;
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        CHECK(ITypeInfo_Invoke(dti, &pobj, 7, DISPATCH_METHOD, &dp, &res, NULL, NULL) == S_OK &&
              res.vt == VT_I4 && res.lVal == 42, "DispTypeInfo::Invoke -> 42");
        VariantClear(&res);
        ITypeInfo_Release(dti);
    }

    /* Contrast: CreateTypeLib2 -> CreateTypeInfo::GetTypeComp MUST still succeed */
    WCHAR td[MAX_PATH], tlb[MAX_PATH];
    GetTempPathW(MAX_PATH, td);
    _snwprintf(tlb, MAX_PATH, L"%ls\\s149_w2_f3_%lu.tlb", td, (unsigned long)GetCurrentProcessId());
    ICreateTypeLib2 *ctl = NULL;
    if (CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb, &ctl) == S_OK && ctl) {
        ICreateTypeInfo *cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IS149", TKIND_INTERFACE, &cti) == S_OK && cti) {
            ITypeInfo2 *ti2 = NULL;
            if (ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo2, (void **)&ti2) == S_OK && ti2) {
                ITypeComp *tc2 = NULL;
                CHECK(ITypeInfo2_GetTypeComp(ti2, &tc2) == S_OK && tc2 != NULL,
                      "CreateTypeInfoView::GetTypeComp -> S_OK");
                if (tc2) ITypeComp_Release(tc2);
                ITypeInfo2_Release(ti2);
            }
            ICreateTypeInfo_Release(cti);
        }
        ICreateTypeLib2_Release(ctl);
    }
    DeleteFileW(tlb);
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);
    test_adodb();
    test_sapi();
    test_dmo_mft();
    test_mshtml();
    test_mfplay();
    test_user32_dpi();
    test_ole32();
    test_oleaut32();
    if (SUCCEEDED(hr)) OleUninitialize();

    if (g_fails == 0) {
        printf("TEST_S149_W2_F3_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_S149_W2_F3_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
