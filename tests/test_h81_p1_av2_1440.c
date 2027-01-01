/* Regression test for Bug Hunt 81 Domain 2 Part B:
 *   - H81-AV-03 (COM / STL OOM under -fno-exceptions & locks):
 *       p4_com_classes.cpp (ADOStream ReadText/WriteText UTF-8/ASCII/UTF-16LE,
 *                           RealTimeStylus Set/GetDesiredPacketDescription,
 *                           Dx8Mesh/Dx8Buf SaveMeshToX/BufferGetData/BufferSetData/Intersect/
 *                           ComputeBoundingSphereFromMesh/ComputeBoundingBoxFromMesh),
 *       p123_com_classes.cpp (WinHttpRequest get_ResponseText/Body/Stream),
 *       winrt_classes_ext.cpp (DataWriter::MeasureString zero-alloc UTF-8 count + poke),
 *       p2_inst_ext.cpp (ITask SetWorkItemData/GetWorkItemData)
 *   - H81-AV-05 (post-probe raw guest read/write TOCTOU) + H81-LIM-01 #2 (artificial cap):
 *       oleaut32_ext.cpp (AddFuncDesc/AddImplType/AddVarDesc/SetFuncAndParamNames > 1025 names),
 *       wmi_internal.h (variant_copy_ind VT_BYREF chains/cycles/faults),
 *       mshtml_internal.h (mshtml_probe_qi / mshtml_alloc_bstr / mshtml_snapshot_dispparams),
 *       dshow.h (BaseFilter::InnerUnk::QueryInterface, PassThruPosition::GetTypeInfoCount/GetTypeInfo),
 *       dsound_internal.h (DSound::QueryInterface),
 *       winrt_net.cpp (CreateHostNameFromString),
 *       dmusic.cpp (DirectMusicTrackObj::Clone / GetParamEx)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define DEF_G(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }

/* ---- 1. oleaut32_ext: ICreateTypeLib2 / ICreateTypeInfo2 (> 1025 params + fault-safe) ---- */
static void test_oleaut32(void *na_page)
{
    WCHAR tmp[MAX_PATH] = {0}, tlb_path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    swprintf(tlb_path, MAX_PATH, L"%ls\\h81_av2_%lu.tlb", tmp, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IBigIface", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo(IBigIface) hr=0x%08lx", (unsigned long)hr);
    if (cti) {
        CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, NULL) == E_INVALIDARG, "AddFuncDesc(NULL)");
        CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, (FUNCDESC *)na_page) == E_POINTER, "AddFuncDesc(na_page)");

        /* H81-LIM-01 #2: > 1025 parameters + parameter names must succeed */
        enum { NPARAMS = 1100, NNAMES = NPARAMS + 1 };
        ELEMDESC *elems = (ELEMDESC *)calloc(NPARAMS, sizeof(ELEMDESC));
        CHECK(elems != NULL, "calloc elems");
        if (elems) {
            for (int i = 0; i < NPARAMS; i++) elems[i].tdesc.vt = VT_I4;
            FUNCDESC fd;
            memset(&fd, 0, sizeof(fd));
            fd.memid = 1;
            fd.lprgelemdescParam = elems;
            fd.funckind = FUNC_PUREVIRTUAL;
            fd.invkind = INVOKE_FUNC;
            fd.callconv = CC_STDCALL;
            fd.cParams = NPARAMS;
            fd.elemdescFunc.tdesc.vt = VT_HRESULT;
            hr = ICreateTypeInfo_AddFuncDesc(cti, 0, &fd);
            CHECK(hr == S_OK, "AddFuncDesc(1100 params) hr=0x%08lx", (unsigned long)hr);

            CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, NULL, 1) == E_INVALIDARG, "SetFuncAndParamNames(NULL)");
            CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, (LPOLESTR *)na_page, 0) == (HRESULT)0x8002802B, "SetFuncAndParamNames(cNames=0)");
            CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, (LPOLESTR *)na_page, NNAMES + 1) == (HRESULT)0x8002802B, "SetFuncAndParamNames(cNames>max)");
            CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, (LPOLESTR *)na_page, 0xFFFFFFFFu) == (HRESULT)0x8002802B, "SetFuncAndParamNames(cNames=UINT_MAX)");
            CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, (LPOLESTR *)na_page, 2) == E_POINTER, "SetFuncAndParamNames(na_page)");

            LPOLESTR *names = (LPOLESTR *)calloc(NNAMES, sizeof(LPOLESTR));
            WCHAR (*nbuf)[16] = (WCHAR (*)[16])calloc(NNAMES, sizeof(*nbuf));
            if (names && nbuf) {
                wcscpy(nbuf[0], L"BigFunc");
                names[0] = nbuf[0];
                for (int i = 1; i < NNAMES; i++) {
                    swprintf(nbuf[i], 16, L"p%d", i - 1);
                    names[i] = nbuf[i];
                }
                hr = ICreateTypeInfo_SetFuncAndParamNames(cti, 0, names, NNAMES);
                CHECK(hr == S_OK, "SetFuncAndParamNames(1101 names) hr=0x%08lx", (unsigned long)hr);

                ITypeInfo *ti = NULL;
                if (ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti) == S_OK && ti) {
                    BSTR *got = (BSTR *)calloc(NNAMES, sizeof(BSTR));
                    UINT cnt = 0;
                    if (got) {
                        hr = ITypeInfo_GetNames(ti, 1, got, NNAMES, &cnt);
                        CHECK(hr == S_OK && cnt == NNAMES &&
                              got[0] && wcscmp(got[0], L"BigFunc") == 0 &&
                              got[1] && wcscmp(got[1], L"p0") == 0 &&
                              got[NNAMES - 1] && wcscmp(got[NNAMES - 1], L"p1099") == 0,
                              "ITypeInfo::GetNames(1101) hr=0x%08lx cnt=%u", (unsigned long)hr, cnt);
                        for (UINT i = 0; i < cnt; i++) SysFreeString(got[i]);
                        free(got);
                    }
                    ITypeInfo_Release(ti);
                }
            }
            free(nbuf);
            free(names);
            free(elems);
        }
        ICreateTypeInfo_Release(cti);
    }

    /* AddVarDesc fault-safe check */
    ICreateTypeInfo *cte = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"ETest", TKIND_ENUM, &cte);
    CHECK(hr == S_OK && cte != NULL, "CreateTypeInfo(ETest) hr=0x%08lx", (unsigned long)hr);
    if (cte) {
        CHECK(ICreateTypeInfo_AddVarDesc(cte, 0, NULL) == E_INVALIDARG, "AddVarDesc(NULL)");
        CHECK(ICreateTypeInfo_AddVarDesc(cte, 0, (VARDESC *)na_page) == E_POINTER, "AddVarDesc(na_page)");

        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 1;
        vd.varkind = VAR_CONST;
        vd.elemdescVar.tdesc.vt = VT_I4;
        vd.lpvarValue = (VARIANT *)na_page;
        CHECK(ICreateTypeInfo_AddVarDesc(cte, 0, &vd) == E_POINTER, "AddVarDesc(bad lpvarValue)");

        VARIANT val;
        VariantInit(&val);
        val.vt = VT_I4;
        val.lVal = 42;
        vd.lpvarValue = &val;
        CHECK(ICreateTypeInfo_AddVarDesc(cte, 0, &vd) == S_OK, "AddVarDesc(valid VAR_CONST)");
        ICreateTypeInfo_Release(cte);
    }

    ICreateTypeLib2_Release(ctl);
    DeleteFileW(tlb_path);
}

/* ---- 2. p4_com_classes: ADOStream, RealTimeStylus, D3DX8 ---- */
DEF_G(CLSID_ADOStream_,     0x00000566, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_G(IID__Stream_,         0x00000565, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_G(CLSID_RealTimeStylus_,0xE26B366D, 0xF998, 0x43CE, 0x83, 0x6F, 0xCB, 0x6D, 0x90, 0x44, 0x32, 0xB0);
DEF_G(IID_IRealTimeStylus_, 0xA8BB5D22, 0x3144, 0x4A7B, 0x93, 0xCD, 0xF3, 0x4A, 0x16, 0xBE, 0x51, 0x3A);
DEF_G(CLSID_D3DX8_,         0x58356C5D, 0x0BFD, 0x48ED, 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE);
DEF_G(IID_ID3DX8_,          0x3AC50043, 0xCF82, 0x4C44, 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01);

typedef struct IADOStream_C IADOStream_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADOStream_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADOStream_C *);
    ULONG   (WINAPI *Release)(IADOStream_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADOStream_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADOStream_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADOStream_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADOStream_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Size)(IADOStream_C *, LONG_PTR *);
    HRESULT (WINAPI *get_EOS)(IADOStream_C *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Position)(IADOStream_C *, LONG_PTR *);
    HRESULT (WINAPI *put_Position)(IADOStream_C *, LONG_PTR);
    HRESULT (WINAPI *get_Type)(IADOStream_C *, LONG *);
    HRESULT (WINAPI *put_Type)(IADOStream_C *, LONG);
    HRESULT (WINAPI *get_LineSeparator)(IADOStream_C *, LONG *);
    HRESULT (WINAPI *put_LineSeparator)(IADOStream_C *, LONG);
    HRESULT (WINAPI *get_State)(IADOStream_C *, LONG *);
    HRESULT (WINAPI *get_Mode)(IADOStream_C *, LONG *);
    HRESULT (WINAPI *put_Mode)(IADOStream_C *, LONG);
    HRESULT (WINAPI *get_Charset)(IADOStream_C *, BSTR *);
    HRESULT (WINAPI *put_Charset)(IADOStream_C *, BSTR);
    HRESULT (WINAPI *Read)(IADOStream_C *, LONG, VARIANT *);
    HRESULT (WINAPI *Open)(IADOStream_C *, VARIANT, LONG, LONG, BSTR, BSTR);
    HRESULT (WINAPI *Close)(IADOStream_C *);
    HRESULT (WINAPI *SkipLine)(IADOStream_C *);
    HRESULT (WINAPI *Write)(IADOStream_C *, VARIANT);
    HRESULT (WINAPI *SetEOS)(IADOStream_C *);
    HRESULT (WINAPI *CopyTo)(IADOStream_C *, IADOStream_C *, LONG_PTR);
    HRESULT (WINAPI *Flush)(IADOStream_C *);
    HRESULT (WINAPI *SaveToFile)(IADOStream_C *, BSTR, LONG);
    HRESULT (WINAPI *LoadFromFile)(IADOStream_C *, BSTR);
    HRESULT (WINAPI *ReadText)(IADOStream_C *, LONG, BSTR *);
    HRESULT (WINAPI *WriteText)(IADOStream_C *, BSTR, LONG);
    HRESULT (WINAPI *Cancel)(IADOStream_C *);
} IADOStream_Vtbl;
struct IADOStream_C { const IADOStream_Vtbl *vt; };

typedef struct IRealTimeStylus_C IRealTimeStylus_C;
typedef struct {
    void *slots[31];
    HRESULT (WINAPI *SetDesiredPacketDescription)(IRealTimeStylus_C *, ULONG, const GUID *);
    HRESULT (WINAPI *GetDesiredPacketDescription)(IRealTimeStylus_C *, ULONG *, GUID **);
} IRealTimeStylus_Vtbl;
struct IRealTimeStylus_C { const IRealTimeStylus_Vtbl *vt; };

typedef struct { float x, y, z; } Vec3_;

static void test_p4_com(void *ro_page, void *na_page)
{
    /* ADOStream: UTF-8, ASCII, UTF-16LE ReadText/WriteText + fault-safe */
    IADOStream_C *stm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, (void **)&stm);
    CHECK(hr == S_OK && stm != NULL, "CoCreate ADOStream hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        VARIANT missing;
        VariantInit(&missing);
        missing.vt = VT_ERROR;
        missing.scode = DISP_E_PARAMNOTFOUND;
        const WCHAR *charsets[3] = { L"utf-8", L"ascii", L"unicode" };
        for (int ci = 0; ci < 3; ci++) {
            CHECK(stm->vt->Open(stm, missing, 3, -1, NULL, NULL) == S_OK, "ADOStream Open(%d)", ci);
            CHECK(stm->vt->put_Type(stm, 2) == S_OK, "ADOStream put_Type(%d)", ci);
            BSTR cs = SysAllocString(charsets[ci]);
            CHECK(stm->vt->put_Charset(stm, cs) == S_OK, "ADOStream put_Charset(%d)", ci);
            SysFreeString(cs);

            BSTR l1 = SysAllocString(ci == 1 ? L"line1" : L"caf\x00E9");
            BSTR l2 = SysAllocString(L"abcdef");
            CHECK(stm->vt->WriteText(stm, l1, 1) == S_OK, "ADOStream WriteText line1(%d)", ci);
            CHECK(stm->vt->WriteText(stm, l2, 0) == S_OK, "ADOStream WriteText line2(%d)", ci);
            CHECK(stm->vt->put_Position(stm, 0) == S_OK, "ADOStream put_Position(0)(%d)", ci);

            CHECK(stm->vt->ReadText(stm, -1, NULL) == E_POINTER, "ADOStream ReadText(NULL)");
            CHECK(stm->vt->ReadText(stm, -1, (BSTR *)ro_page) == E_POINTER, "ADOStream ReadText(ro_page)");

            BSTR out1 = NULL, out2 = NULL, out3 = NULL;
            CHECK(stm->vt->ReadText(stm, -2, &out1) == S_OK && out1 && wcscmp(out1, l1) == 0,
                  "ADOStream ReadText(adReadLine)(%d)", ci);
            CHECK(stm->vt->ReadText(stm, 2, &out2) == S_OK && out2 && wcscmp(out2, L"ab") == 0,
                  "ADOStream ReadText(2)(%d)", ci);
            CHECK(stm->vt->ReadText(stm, -1, &out3) == S_OK && out3 && wcscmp(out3, L"cdef") == 0,
                  "ADOStream ReadText(adReadAll)(%d)", ci);
            SysFreeString(out1); SysFreeString(out2); SysFreeString(out3);
            SysFreeString(l1); SysFreeString(l2);
            CHECK(stm->vt->Close(stm) == S_OK, "ADOStream Close(%d)", ci);
        }
        stm->vt->Release(stm);
    }

    /* RealTimeStylus: SetDesiredPacketDescription / GetDesiredPacketDescription */
    IRealTimeStylus_C *rts = NULL;
    hr = CoCreateInstance(&CLSID_RealTimeStylus_, NULL, CLSCTX_INPROC_SERVER, &IID_IRealTimeStylus_, (void **)&rts);
    CHECK(hr == S_OK && rts != NULL, "CoCreate RealTimeStylus hr=0x%08lx", (unsigned long)hr);
    if (rts) {
        CHECK(rts->vt->SetDesiredPacketDescription(rts, 2, (const GUID *)na_page) == E_INVALIDARG,
              "SetDesiredPacketDescription(na_page)");
        GUID gs[2] = { CLSID_ADOStream_, IID__Stream_ };
        CHECK(rts->vt->SetDesiredPacketDescription(rts, 2, gs) == S_OK, "SetDesiredPacketDescription(2)");
        ULONG cnt = 0;
        GUID *out = NULL;
        CHECK(rts->vt->GetDesiredPacketDescription(rts, (ULONG *)ro_page, &out) == E_POINTER,
              "GetDesiredPacketDescription(ro_page pc)");
        CHECK(rts->vt->GetDesiredPacketDescription(rts, &cnt, (GUID **)ro_page) == E_POINTER,
              "GetDesiredPacketDescription(ro_page pp)");
        CHECK(rts->vt->GetDesiredPacketDescription(rts, &cnt, &out) == S_OK && cnt == 2 && out != NULL &&
              IsEqualGUID(&out[0], &gs[0]) && IsEqualGUID(&out[1], &gs[1]),
              "GetDesiredPacketDescription roundtrip cnt=%lu", (unsigned long)cnt);
        CoTaskMemFree(out);
        ((IUnknown *)rts)->lpVtbl->Release((IUnknown *)rts);
    }

    /* ID3DX8: Dx8Mesh / Dx8Buf methods (slot indices from ID3DX8_ : IUnknown at L23275) */
    IUnknown *dx8 = NULL;
    hr = CoCreateInstance(&CLSID_D3DX8_, NULL, CLSCTX_INPROC_SERVER, &IID_ID3DX8_, (void **)&dx8);
    CHECK(hr == S_OK && dx8 != NULL, "CoCreate ID3DX8 hr=0x%08lx", (unsigned long)hr);
    if (dx8) {
        void **vt = *(void ***)dx8;
        /* L23276 = slot 3, so slot = 3 + (line - 23276) */
        typedef HRESULT (WINAPI *fn_CreateBuffer)(void *, LONG, IUnknown **);
        typedef HRESULT (WINAPI *fn_SaveMeshToX)(void *, BSTR, IUnknown *, void *, void *, LONG, LONG);
        typedef HRESULT (WINAPI *fn_LoadMeshFromXof)(void *, IUnknown *, LONG, IUnknown *, IUnknown **, IUnknown **, LONG *, IUnknown **);
        typedef HRESULT (WINAPI *fn_BufferGetData)(void *, IUnknown *, LONG, LONG, LONG, void *);
        typedef HRESULT (WINAPI *fn_BufferSetData)(void *, IUnknown *, LONG, LONG, LONG, void *);
        typedef HRESULT (WINAPI *fn_Intersect)(void *, IUnknown *, void *, void *, LONG *, LONG *, float *, float *, float *, LONG *, IUnknown **);
        typedef HRESULT (WINAPI *fn_SphereBoundProbe)(void *, void *, float, void *, void *, VARIANT_BOOL *);
        typedef HRESULT (WINAPI *fn_ComputeBSphere)(void *, IUnknown *, void *, float *);
        typedef HRESULT (WINAPI *fn_ComputeBBox)(void *, IUnknown *, void *, void *);
        typedef HRESULT (WINAPI *fn_CreatePolygon)(void *, IUnknown *, float, LONG, IUnknown **, IUnknown **);

        fn_CreateBuffer pCreateBuf = (fn_CreateBuffer)vt[45];           /* L23318 */
        fn_SaveMeshToX pSaveX = (fn_SaveMeshToX)vt[47];                 /* L23320 */
        fn_LoadMeshFromXof pLoadXof = (fn_LoadMeshFromXof)vt[48];       /* L23321 */
        fn_BufferGetData pBufGet = (fn_BufferGetData)vt[52];            /* L23325 */
        fn_BufferSetData pBufSet = (fn_BufferSetData)vt[53];            /* L23326 */
        fn_Intersect pIntersect = (fn_Intersect)vt[54];                 /* L23327 */
        fn_SphereBoundProbe pSphereProbe = (fn_SphereBoundProbe)vt[55]; /* L23328 */
        fn_ComputeBSphere pBSphere = (fn_ComputeBSphere)vt[56];         /* L23329 */
        fn_ComputeBBox pBBox = (fn_ComputeBBox)vt[57];                  /* L23330 */
        fn_CreatePolygon pCreatePoly = (fn_CreatePolygon)vt[62];        /* L23335 */

        IUnknown *buf = NULL;
        CHECK(pCreateBuf(dx8, 16, &buf) == S_OK && buf != NULL, "ID3DX8::CreateBuffer");
        if (buf) {
            DWORD in_d[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
            DWORD out_d[4] = { 0 };
            CHECK(pBufSet(dx8, buf, 0, 4, 4, na_page) == E_INVALIDARG, "BufferSetData(na_page)");
            CHECK(pBufSet(dx8, buf, 0, 4, 4, in_d) == S_OK, "BufferSetData(valid)");
            CHECK(pBufGet(dx8, buf, 0, 4, 4, ro_page) == E_INVALIDARG, "BufferGetData(ro_page)");
            CHECK(pBufGet(dx8, buf, 0, 4, 4, out_d) == S_OK && memcmp(in_d, out_d, sizeof(in_d)) == 0,
                  "BufferGetData roundtrip");
            buf->lpVtbl->Release(buf);
        }

        IUnknown *mesh = NULL;
        CHECK(pCreatePoly(dx8, NULL, 1.0f, 4, NULL, &mesh) == S_OK && mesh != NULL, "ID3DX8::CreatePolygon");
        if (mesh) {
            Vec3_ c = {0}, lo = {0}, hi = {0};
            float rad = 0.0f;
            CHECK(pBSphere(dx8, mesh, ro_page, &rad) == E_INVALIDARG, "ComputeBSphere(ro_page center)");
            CHECK(pBSphere(dx8, mesh, &c, (float *)ro_page) == E_INVALIDARG, "ComputeBSphere(ro_page rad)");
            CHECK(pBSphere(dx8, mesh, &c, &rad) == S_OK && rad > 0.5f, "ComputeBSphere(valid)");

            CHECK(pBBox(dx8, mesh, ro_page, &hi) == E_INVALIDARG, "ComputeBBox(ro_page min)");
            CHECK(pBBox(dx8, mesh, &lo, ro_page) == E_INVALIDARG, "ComputeBBox(ro_page max)");
            CHECK(pBBox(dx8, mesh, &lo, &hi) == S_OK && hi.x > lo.x, "ComputeBBox(valid)");

            Vec3_ ro = { 0.1f, 0.1f, -2.0f }, rd = { 0.0f, 0.0f, 1.0f };
            LONG hit = 0, face = -1, nhits = 0;
            CHECK(pIntersect(dx8, mesh, na_page, &rd, &hit, NULL, NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG,
                  "Intersect(na_page ray_pos)");
            CHECK(pIntersect(dx8, mesh, &ro, &rd, (LONG *)ro_page, NULL, NULL, NULL, NULL, NULL, (IUnknown **)ro_page) == S_OK,
                  "Intersect(ro_page optional outs)");
            CHECK(pIntersect(dx8, mesh, &ro, &rd, &hit, &face, NULL, NULL, NULL, &nhits, NULL) == S_OK && hit == 1 && nhits >= 1,
                  "Intersect(valid) hit=%ld nhits=%ld", (long)hit, (long)nhits);

            WCHAR tmp[MAX_PATH] = {0}, xfile[MAX_PATH] = {0};
            GetTempPathW(MAX_PATH, tmp);
            swprintf(xfile, MAX_PATH, L"%ls\\h81_mesh_%lu.x", tmp, (unsigned long)GetCurrentProcessId());
            BSTR bx = SysAllocString(xfile);
            CHECK(pSaveX(dx8, bx, mesh, NULL, NULL, 0, 0) == S_OK, "SaveMeshToX");
            SysFreeString(bx);
            DeleteFileW(xfile);

            mesh->lpVtbl->Release(mesh);
        }

        Vec3_ sc = { 0, 0, 0 }, sro = { 0, 0, -5 }, srd = { 0, 0, 1 };
        VARIANT_BOOL sres = VARIANT_FALSE;
        CHECK(pSphereProbe(dx8, na_page, 1.0f, &sro, &srd, &sres) == E_INVALIDARG, "SphereBoundProbe(na_page)");
        CHECK(pSphereProbe(dx8, &sc, 1.0f, &sro, &srd, (VARIANT_BOOL *)ro_page) == E_INVALIDARG, "SphereBoundProbe(ro_page)");
        CHECK(pSphereProbe(dx8, &sc, 1.0f, &sro, &srd, &sres) == S_OK && sres == VARIANT_TRUE, "SphereBoundProbe(valid)");

        CHECK(pLoadXof(dx8, dx8, 0, NULL, NULL, NULL, NULL, (IUnknown **)ro_page) == E_POINTER,
              "LoadMeshFromXof(ro_page r)");

        dx8->lpVtbl->Release(dx8);
    }
}

/* ---- 3. p123_com_classes: WinHttpRequest get_ResponseText/Body/Stream ---- */
DEF_G(CLSID_WinHttpRequest_, 0x2087C2F4, 0x2CEF, 0x4953, 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95);
DEF_G(IID_IWinHttpRequest_,  0x016FE2EC, 0xB2C8, 0x45F8, 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B);

typedef struct IWinHttpRequest_C IWinHttpRequest_C;
typedef struct {
    void *slots[16];
    HRESULT (WINAPI *get_ResponseText)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *get_ResponseBody)(IWinHttpRequest_C *, VARIANT *);
    HRESULT (WINAPI *get_ResponseStream)(IWinHttpRequest_C *, VARIANT *);
} IWinHttpRequest_Vtbl;
struct IWinHttpRequest_C { const IWinHttpRequest_Vtbl *vt; };

static void test_winhttp(void *ro_page)
{
    IWinHttpRequest_C *req = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WinHttpRequest_, NULL, CLSCTX_INPROC_SERVER, &IID_IWinHttpRequest_, (void **)&req);
    CHECK(hr == S_OK && req != NULL, "CoCreate WinHttpRequest hr=0x%08lx", (unsigned long)hr);
    if (!req) return;

    CHECK(req->vt->get_ResponseText(req, NULL) == E_INVALIDARG, "get_ResponseText(NULL)");
    CHECK(req->vt->get_ResponseText(req, (BSTR *)ro_page) == E_POINTER, "get_ResponseText(ro_page)");
    CHECK(req->vt->get_ResponseBody(req, NULL) == E_INVALIDARG, "get_ResponseBody(NULL)");
    CHECK(req->vt->get_ResponseBody(req, (VARIANT *)ro_page) == E_POINTER, "get_ResponseBody(ro_page)");
    CHECK(req->vt->get_ResponseStream(req, NULL) == E_INVALIDARG, "get_ResponseStream(NULL)");
    CHECK(req->vt->get_ResponseStream(req, (VARIANT *)ro_page) == E_POINTER, "get_ResponseStream(ro_page)");

    BSTR b = (BSTR)(uintptr_t)1;
    VARIANT v;
    VariantInit(&v);
    CHECK(FAILED(req->vt->get_ResponseText(req, &b)) && b == NULL, "get_ResponseText before Send");
    CHECK(FAILED(req->vt->get_ResponseBody(req, &v)), "get_ResponseBody before Send");
    CHECK(FAILED(req->vt->get_ResponseStream(req, &v)), "get_ResponseStream before Send");

    ((IUnknown *)req)->lpVtbl->Release((IUnknown *)req);
}

/* ---- 4. winrt_classes_ext: DataWriter::MeasureString & winrt_net: CreateHostNameFromString ---- */
DEF_G(IID_IDataWriter_, 0x64B89265, 0xD341, 0x4922, 0xB3, 0x8A, 0xDD, 0x4A, 0xF8, 0x80, 0x8C, 0x4E);

typedef void *HSTRING_;
typedef struct IDataWriter_C IDataWriter_C;
typedef struct {
    void *insp[6];
    HRESULT (WINAPI *get_UnstoredBufferLength)(IDataWriter_C *, uint32_t *);
    HRESULT (WINAPI *get_UnicodeEncoding)(IDataWriter_C *, int32_t *);
    HRESULT (WINAPI *put_UnicodeEncoding)(IDataWriter_C *, int32_t);
    HRESULT (WINAPI *get_ByteOrder)(IDataWriter_C *, int32_t *);
    HRESULT (WINAPI *put_ByteOrder)(IDataWriter_C *, int32_t);
    void *writes[16];
    HRESULT (WINAPI *WriteString)(IDataWriter_C *, HSTRING_, uint32_t *);
    HRESULT (WINAPI *MeasureString)(IDataWriter_C *, HSTRING_, uint32_t *);
} IDataWriter_Vtbl;
struct IDataWriter_C { const IDataWriter_Vtbl *vt; };

static void test_winrt(void *ro_page)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *fn_CreateStr)(const WCHAR *, uint32_t, HSTRING_ *);
        typedef HRESULT (WINAPI *fn_DeleteStr)(HSTRING_);
        typedef HRESULT (WINAPI *fn_RoInit)(int);
        typedef HRESULT (WINAPI *fn_RoActivate)(HSTRING_, IUnknown **);
        fn_CreateStr pCreateStr = (fn_CreateStr)GetProcAddress(hcb, "WindowsCreateString");
        fn_DeleteStr pDeleteStr = (fn_DeleteStr)GetProcAddress(hcb, "WindowsDeleteString");
        fn_RoInit pRoInit = (fn_RoInit)GetProcAddress(hcb, "RoInitialize");
        fn_RoActivate pRoActivate = (fn_RoActivate)GetProcAddress(hcb, "RoActivateInstance");
        if (pCreateStr && pDeleteStr && pRoInit && pRoActivate) {
            (void)pRoInit(1);
            HSTRING_ cls = NULL;
            const WCHAR *cname = L"Windows.Storage.Streams.DataWriter";
            if (pCreateStr(cname, (uint32_t)wcslen(cname), &cls) == S_OK) {
                IUnknown *inst = NULL;
                HRESULT hr = pRoActivate(cls, &inst);
                CHECK(hr == S_OK && inst != NULL, "RoActivateInstance(DataWriter) hr=0x%08lx", (unsigned long)hr);
                if (inst) {
                    IDataWriter_C *dw = NULL;
                    hr = inst->lpVtbl->QueryInterface(inst, &IID_IDataWriter_, (void **)&dw);
                    CHECK(hr == S_OK && dw != NULL, "QI IDataWriter hr=0x%08lx", (unsigned long)hr);
                    if (dw) {
                        static const WCHAR s_surr[3]   = { 0xD83D, 0xDE00, 0 }; /* 4 UTF-8 bytes */
                        static const WCHAR s_unp_hi[2] = { 0xD800, 0 };         /* U+FFFD -> 3 bytes */
                        static const WCHAR s_unp_lo[2] = { 0xDC00, 0 };         /* U+FFFD -> 3 bytes */
                        struct { const WCHAR *s; uint32_t len; uint32_t utf8_want; } cases[] = {
                            { L"", 0, 0 },
                            { L"hello", 5, 5 },
                            { L"caf\x00E9", 4, 5 },
                            { L"\x4E2D\x6587", 2, 6 },
                            { s_surr, 2, 4 },
                            { s_unp_hi, 1, 3 },
                            { s_unp_lo, 1, 3 },
                        };
                        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                            HSTRING_ hs = NULL;
                            CHECK(pCreateStr(cases[i].s, cases[i].len, &hs) == S_OK, "CreateString(%zu)", i);
                            uint32_t m = 999, w = 888;
                            CHECK(dw->vt->MeasureString(dw, hs, &m) == S_OK && m == cases[i].utf8_want,
                                  "MeasureString UTF-8 case %zu got=%u want=%u", i, m, cases[i].utf8_want);
                            CHECK(dw->vt->WriteString(dw, hs, &w) == S_OK && w == m,
                                  "WriteString matches MeasureString case %zu w=%u m=%u", i, w, m);
                            pDeleteStr(hs);
                        }
                        HSTRING_ hs = NULL;
                        pCreateStr(L"abc", 3, &hs);
                        CHECK(dw->vt->MeasureString(dw, hs, NULL) == E_POINTER, "MeasureString(NULL)");
                        CHECK(dw->vt->MeasureString(dw, hs, (uint32_t *)ro_page) == E_POINTER, "MeasureString(ro_page)");
                        CHECK(dw->vt->WriteString(dw, hs, (uint32_t *)ro_page) == E_POINTER, "WriteString(ro_page)");
                        CHECK(dw->vt->put_UnicodeEncoding(dw, 1) == S_OK, "put_UnicodeEncoding(UTF-16LE)");
                        uint32_t m16 = 0;
                        CHECK(dw->vt->MeasureString(dw, hs, &m16) == S_OK && m16 == 3, "MeasureString UTF-16LE got=%u", m16);
                        pDeleteStr(hs);
                        ((IUnknown *)dw)->lpVtbl->Release((IUnknown *)dw);
                    }
                    inst->lpVtbl->Release(inst);
                }
                pDeleteStr(cls);
            }
        }
        FreeLibrary(hcb);
    }

    /* winrt_net.cpp: CreateHostNameFromString */
    HMODULE hhn = LoadLibraryA("windows.networking.hostname.dll");
    CHECK(hhn != NULL, "LoadLibrary(windows.networking.hostname.dll)");
    if (hhn) {
        typedef HRESULT (WINAPI *fn_FromStr)(const WCHAR *, IUnknown **);
        fn_FromStr pFromStr = (fn_FromStr)GetProcAddress(hhn, "CreateHostNameFromString");
        CHECK(pFromStr != NULL, "GetProcAddress(CreateHostNameFromString)");
        if (pFromStr) {
            CHECK(pFromStr(L"example.com", NULL) == E_POINTER, "CreateHostNameFromString(NULL out)");
            CHECK(pFromStr(L"example.com", (IUnknown **)ro_page) == E_POINTER, "CreateHostNameFromString(ro_page out)");
            IUnknown *hn = NULL;
            CHECK(pFromStr(NULL, &hn) == E_INVALIDARG && hn == NULL, "CreateHostNameFromString(NULL name)");
            CHECK(pFromStr(L"example.com", &hn) == S_OK && hn != NULL, "CreateHostNameFromString(valid)");
            if (hn) hn->lpVtbl->Release(hn);
        }
        FreeLibrary(hhn);
    }
}

/* ---- 5. p2_inst_ext: ITask SetWorkItemData / GetWorkItemData / GetFlags ---- */
DEF_G(CLSID_CTaskScheduler_, 0x148BD52A, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
DEF_G(IID_ITaskScheduler_,   0x148BD527, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
DEF_G(CLSID_CTask_,          0x148BD520, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
DEF_G(IID_ITask_,            0x148BD524, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);

typedef struct ITask_C ITask_C;
typedef struct {
    void *slots[22];
    HRESULT (WINAPI *SetWorkItemData)(ITask_C *, WORD, const BYTE *);
    HRESULT (WINAPI *GetWorkItemData)(ITask_C *, WORD *, BYTE **);
    void *slots2[5];
    HRESULT (WINAPI *GetFlags)(ITask_C *, DWORD *);
} ITask_Vtbl;
struct ITask_C { const ITask_Vtbl *vt; };

typedef struct ITaskScheduler_C ITaskScheduler_C;
typedef struct {
    void *slots[7];
    HRESULT (WINAPI *Delete)(ITaskScheduler_C *, const WCHAR *);
    HRESULT (WINAPI *NewWorkItem)(ITaskScheduler_C *, const WCHAR *, const GUID *, const GUID *, void **);
} ITaskScheduler_Vtbl;
struct ITaskScheduler_C { const ITaskScheduler_Vtbl *vt; };

static void test_mstask(void *ro_page, void *na_page)
{
    ITaskScheduler_C *ts = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CTaskScheduler_, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskScheduler_, (void **)&ts);
    CHECK(hr == S_OK && ts != NULL, "CoCreate ITaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!ts) return;

    WCHAR tname[64];
    swprintf(tname, 64, L"h81_av2_task_%lu", (unsigned long)GetCurrentProcessId());
    ITask_C *task = NULL;
    hr = ts->vt->NewWorkItem(ts, tname, &CLSID_CTask_, &IID_ITask_, (void **)&task);
    CHECK(hr == S_OK && task != NULL, "NewWorkItem hr=0x%08lx", (unsigned long)hr);
    if (task) {
        static const BYTE payload[6] = { 1, 2, 3, 4, 5, 6 };
        CHECK(task->vt->SetWorkItemData(task, 6, (const BYTE *)na_page) == E_INVALIDARG, "SetWorkItemData(na_page)");
        CHECK(task->vt->SetWorkItemData(task, 6, payload) == S_OK, "SetWorkItemData(valid)");

        WORD cb = 0;
        BYTE *out = NULL;
        CHECK(task->vt->GetWorkItemData(task, (WORD *)ro_page, &out) == E_INVALIDARG, "GetWorkItemData(ro_page pcb)");
        CHECK(task->vt->GetWorkItemData(task, &cb, (BYTE **)ro_page) == E_INVALIDARG, "GetWorkItemData(ro_page pp)");
        CHECK(task->vt->GetWorkItemData(task, &cb, &out) == S_OK && cb == 6 && out != NULL &&
              memcmp(out, payload, 6) == 0, "GetWorkItemData roundtrip cb=%u", (unsigned)cb);
        CoTaskMemFree(out);
        CHECK(task->vt->GetFlags(task, (DWORD *)ro_page) == E_INVALIDARG, "GetFlags(ro_page)");
        ((IUnknown *)task)->lpVtbl->Release((IUnknown *)task);
        ts->vt->Delete(ts, tname);
    }
    ((IUnknown *)ts)->lpVtbl->Release((IUnknown *)ts);
}

/* ---- 6. wmi_internal.h: ttwmi::variant_copy_ind ---- */
DEF_G(CLSID_WbemLocator_,    0x4590f811, 0x1d3a, 0x11d0, 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEF_G(IID_IWbemLocator_,     0xdc12a687, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);

typedef struct IWbemClassObject_C IWbemClassObject_C;
typedef struct {
    void *slots[5];
    HRESULT (WINAPI *Put)(IWbemClassObject_C *, const WCHAR *, LONG, VARIANT *, LONG);
    void *slots2[9];
    HRESULT (WINAPI *SpawnInstance)(IWbemClassObject_C *, LONG, IWbemClassObject_C **);
} IWbemClassObject_Vtbl;
struct IWbemClassObject_C { const IWbemClassObject_Vtbl *vt; };

typedef struct IWbemServices_C IWbemServices_C;
typedef struct {
    void *slots[6];
    HRESULT (WINAPI *GetObject)(IWbemServices_C *, BSTR, LONG, void *, IWbemClassObject_C **, void **);
} IWbemServices_Vtbl;
struct IWbemServices_C { const IWbemServices_Vtbl *vt; };

typedef struct IWbemLocator_C IWbemLocator_C;
typedef struct {
    void *slots[3];
    HRESULT (WINAPI *ConnectServer)(IWbemLocator_C *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, IWbemServices_C **);
} IWbemLocator_Vtbl;
struct IWbemLocator_C { const IWbemLocator_Vtbl *vt; };

static void test_wmi(void *na_page)
{
    IWbemLocator_C *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreate IWbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices_C *svc = NULL;
    hr = loc->vt->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        BSTR cls_name = SysAllocString(L"Win32_Process");
        IWbemClassObject_C *cls = NULL;
        hr = svc->vt->GetObject(svc, cls_name, 0, NULL, &cls, NULL);
        SysFreeString(cls_name);
        CHECK(hr == S_OK && cls != NULL, "GetObject(Win32_Process) hr=0x%08lx", (unsigned long)hr);
        if (cls) {
            IWbemClassObject_C *inst = NULL;
            hr = cls->vt->SpawnInstance(cls, 0, &inst);
            CHECK(hr == S_OK && inst != NULL, "SpawnInstance hr=0x%08lx", (unsigned long)hr);
            if (inst) {
                /* Valid VT_VARIANT|VT_BYREF -> VT_BSTR|VT_BYREF chain */
                BSTR b = SysAllocString(L"test.exe");
                VARIANT v_bstr, v_ref;
                VariantInit(&v_bstr);
                v_bstr.vt = VT_BSTR | VT_BYREF;
                v_bstr.pbstrVal = &b;
                VariantInit(&v_ref);
                v_ref.vt = VT_VARIANT | VT_BYREF;
                v_ref.pvarVal = &v_bstr;
                hr = inst->vt->Put(inst, L"Name", 0, &v_ref, 0);
                CHECK(hr == S_OK, "WMI Put(VT_BYREF chain) hr=0x%08lx", (unsigned long)hr);
                SysFreeString(b);

                /* Self-cycle must fail cleanly */
                VARIANT v_cyc;
                VariantInit(&v_cyc);
                v_cyc.vt = VT_VARIANT | VT_BYREF;
                v_cyc.pvarVal = &v_cyc;
                CHECK(FAILED(inst->vt->Put(inst, L"Name", 0, &v_cyc, 0)), "WMI Put(cycle) fails");

                /* Unmapped VT_VARIANT|VT_BYREF pointee */
                VARIANT v_bad;
                VariantInit(&v_bad);
                v_bad.vt = VT_VARIANT | VT_BYREF;
                v_bad.pvarVal = (VARIANT *)na_page;
                CHECK(FAILED(inst->vt->Put(inst, L"Name", 0, &v_bad, 0)), "WMI Put(na_page pvarVal) fails");

                /* Unmapped VT_BSTR|VT_BYREF pointee */
                v_bad.vt = VT_BSTR | VT_BYREF;
                v_bad.pbstrVal = (BSTR *)na_page;
                CHECK(FAILED(inst->vt->Put(inst, L"Name", 0, &v_bad, 0)), "WMI Put(na_page pbstrVal) fails");

                ((IUnknown *)inst)->lpVtbl->Release((IUnknown *)inst);
            }
            ((IUnknown *)cls)->lpVtbl->Release((IUnknown *)cls);
        }
        ((IUnknown *)svc)->lpVtbl->Release((IUnknown *)svc);
    }
    ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
}

/* ---- 7. mshtml_internal.h: mshtml_probe_qi, mshtml_alloc_bstr, mshtml_snapshot_dispparams ---- */
static void test_mshtml(void *ro_page, void *na_page)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreate HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    void *pv = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument2, (void **)ro_page) == E_POINTER, "mshtml QI(ro_page)");
    hr = IHTMLDocument2_QueryInterface(doc, (const GUID *)na_page, &pv);
    CHECK(hr == E_POINTER || hr == E_INVALIDARG, "mshtml QI(na_page iid) hr=0x%08lx", (unsigned long)hr);

    CHECK(IHTMLDocument2_get_readyState(doc, (BSTR *)ro_page) == E_POINTER, "mshtml get_readyState(ro_page)");
    BSTR rs = NULL;
    CHECK(IHTMLDocument2_get_readyState(doc, &rs) == S_OK && rs != NULL, "mshtml get_readyState(valid)");
    SysFreeString(rs);

    IDispatch *disp = NULL;
    if (IHTMLDocument2_QueryInterface(doc, &IID_IDispatch, (void **)&disp) == S_OK && disp) {
        VARIANT res;
        VariantInit(&res);
        /* Fault-safe DISPPARAMS snapshot on bad pdp */
        hr = IDispatch_Invoke(disp, 1001, &IID_NULL, 0, DISPATCH_METHOD, (DISPPARAMS *)na_page, &res, NULL, NULL);
        CHECK(FAILED(hr), "mshtml Invoke(na_page pdp) fails cleanly hr=0x%08lx", (unsigned long)hr);

        /* cArgs > 64 snapshot path */
        VARIANT args[70];
        for (int i = 0; i < 70; i++) { VariantInit(&args[i]); args[i].vt = VT_I4; args[i].lVal = i; }
        DISPPARAMS dp = { args, NULL, 70, 0 };
        (void)IDispatch_Invoke(disp, 1001, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        VariantClear(&res);
        IDispatch_Release(disp);
    }

    IHTMLDocument2_Release(doc);
}

/* ---- 8. dshow.h: BaseFilter::InnerUnk::QueryInterface + PassThruPosition ---- */
DEF_G(CLSID_AsyncReader_,  0xe436ebb5, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEF_G(CLSID_FilterGraph_,  0xe436ebb3, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEF_G(IID_IMediaPosition_, 0x56a868b2, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);

static void test_dshow(void *ro_page, void *na_page)
{
    /* BaseFilter::InnerUnk::QueryInterface via non-delegating IUnknown on AsyncReader */
    IUnknown *bf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AsyncReader_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&bf);
    CHECK(hr == S_OK && bf != NULL, "CoCreate AsyncReader hr=0x%08lx", (unsigned long)hr);
    if (bf) {
        void *pv = NULL;
        CHECK(bf->lpVtbl->QueryInterface(bf, &IID_IUnknown, (void **)ro_page) == E_POINTER, "BaseFilter QI(ro_page)");
        CHECK(bf->lpVtbl->QueryInterface(bf, (const GUID *)na_page, &pv) == E_POINTER, "BaseFilter QI(na_page iid)");
        IUnknown *u2 = NULL;
        CHECK(bf->lpVtbl->QueryInterface(bf, &IID_IUnknown, (void **)&u2) == S_OK && u2 == bf, "BaseFilter QI(IUnknown)");
        if (u2) u2->lpVtbl->Release(u2);
        bf->lpVtbl->Release(bf);
    }

    /* IMediaPosition (GetTypeInfoCount / GetTypeInfo) */
    IUnknown *fg = NULL;
    hr = CoCreateInstance(&CLSID_FilterGraph_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "CoCreate FilterGraph hr=0x%08lx", (unsigned long)hr);
    if (fg) {
        IDispatch *mp = NULL;
        hr = fg->lpVtbl->QueryInterface(fg, &IID_IMediaPosition_, (void **)&mp);
        CHECK(hr == S_OK && mp != NULL, "FilterGraph QI IMediaPosition hr=0x%08lx", (unsigned long)hr);
        if (mp) {
            UINT cnt = 0;
            CHECK(IDispatch_GetTypeInfoCount(mp, (UINT *)ro_page) == E_POINTER, "IMediaPosition::GetTypeInfoCount(ro_page)");
            CHECK(IDispatch_GetTypeInfoCount(mp, &cnt) == S_OK && cnt == 1, "IMediaPosition::GetTypeInfoCount valid cnt=%u", cnt);
            CHECK(IDispatch_GetTypeInfo(mp, 0, 0, (ITypeInfo **)ro_page) == E_POINTER, "IMediaPosition::GetTypeInfo(ro_page)");
            ITypeInfo *ti = NULL;
            CHECK(IDispatch_GetTypeInfo(mp, 1, 0, &ti) == DISP_E_BADINDEX && ti == NULL, "IMediaPosition::GetTypeInfo(bad idx)");
            IDispatch_Release(mp);
        }
        fg->lpVtbl->Release(fg);
    }
}

/* ---- 9. dsound_internal.h: DSound::QueryInterface ---- */
DEF_G(IID_IDirectSound8_, 0xC50A7E93, 0xF395, 0x4834, 0x9E, 0xF6, 0x7F, 0xA9, 0x9D, 0xE5, 0x09, 0x66);

static void test_dsound(void *ro_page, void *na_page)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibrary(dsound.dll)");
    if (!hds) return;
    typedef HRESULT (WINAPI *fn_DSCreate8)(const GUID *, IUnknown **, IUnknown *);
    fn_DSCreate8 pCreate8 = (fn_DSCreate8)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(pCreate8 != NULL, "GetProcAddress(DirectSoundCreate8)");
    if (pCreate8) {
        IUnknown *ds = NULL;
        HRESULT hr = pCreate8(NULL, &ds, NULL);
        CHECK(hr == S_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
        if (ds) {
            void *pv = NULL;
            CHECK(ds->lpVtbl->QueryInterface(ds, &IID_IDirectSound8_, (void **)ro_page) == E_INVALIDARG, "DSound QI(ro_page)");
            CHECK(ds->lpVtbl->QueryInterface(ds, (const GUID *)na_page, &pv) == E_INVALIDARG, "DSound QI(na_page iid)");
            IUnknown *ds2 = NULL, *unk = NULL;
            CHECK(ds->lpVtbl->QueryInterface(ds, &IID_IDirectSound8_, (void **)&ds2) == S_OK && ds2 != NULL, "DSound QI(DS8)");
            CHECK(ds->lpVtbl->QueryInterface(ds, &IID_IUnknown, (void **)&unk) == S_OK && unk != NULL, "DSound QI(IUnknown)");
            if (ds2) ds2->lpVtbl->Release(ds2);
            if (unk) unk->lpVtbl->Release(unk);
            ds->lpVtbl->Release(ds);
        }
    }
    FreeLibrary(hds);
}

/* ---- 10. dmusic.cpp: DirectMusicTrackObj::Clone & GetParamEx ---- */
DEF_G(CLSID_DirectMusicTempoTrack_, 0xd2ac2885, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEF_G(IID_IDirectMusicTrack8_,      0x0e674304, 0x3b05, 0x11d3, 0x9b, 0xd1, 0xf9, 0xe7, 0xf0, 0xa0, 0x15, 0x36);

typedef struct IDMTrack8_C IDMTrack8_C;
typedef struct {
    void *slots[12];
    HRESULT (WINAPI *Clone)(IDMTrack8_C *, LONG, LONG, IDMTrack8_C **);
    void *play_ex;
    HRESULT (WINAPI *GetParamEx)(IDMTrack8_C *, const GUID *, LONGLONG, LONGLONG *, void *, void *, DWORD);
} IDMTrack8_Vtbl;
struct IDMTrack8_C { const IDMTrack8_Vtbl *vt; };

static void test_dmusic(void *ro_page)
{
    HMODULE hdm = LoadLibraryA("dmime.dll");
#ifdef _WIN64
    /* dmime.dll is 32-bit-only on Win11 26100 (tested on i386). */
    if (!hdm) return;
#else
    CHECK(hdm != NULL, "LoadLibrary(dmime.dll)");
    if (!hdm) return;
#endif
    typedef HRESULT (WINAPI *fn_GCO)(REFCLSID, REFIID, void **);
    fn_GCO pGCO = (fn_GCO)GetProcAddress(hdm, "DllGetClassObject");
    CHECK(pGCO != NULL, "dmime!DllGetClassObject");
    IClassFactory *cf = NULL;
    HRESULT hr = pGCO ? pGCO(&CLSID_DirectMusicTempoTrack_, &IID_IClassFactory, (void **)&cf) : E_FAIL;
    CHECK(hr == S_OK && cf != NULL, "dmime DllGetClassObject(TempoTrack) hr=0x%08lx", (unsigned long)hr);
    IDMTrack8_C *trk = NULL;
    if (cf) {
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IDirectMusicTrack8_, (void **)&trk);
        IClassFactory_Release(cf);
    }
    CHECK(hr == S_OK && trk != NULL, "CreateInstance DirectMusicTempoTrack hr=0x%08lx", (unsigned long)hr);
    if (!trk) { FreeLibrary(hdm); return; }

    CHECK(trk->vt->Clone(trk, 0, 0, NULL) == E_POINTER, "DMTrack::Clone(NULL)");
    CHECK(trk->vt->Clone(trk, 0, 0, (IDMTrack8_C **)ro_page) == E_POINTER, "DMTrack::Clone(ro_page)");
    IDMTrack8_C *cloned = NULL;
    CHECK(trk->vt->Clone(trk, 0, 0, &cloned) == S_OK && cloned != NULL, "DMTrack::Clone(valid)");
    if (cloned) ((IUnknown *)cloned)->lpVtbl->Release((IUnknown *)cloned);

    BYTE pbuf[32] = {0};
    CHECK(trk->vt->GetParamEx(trk, &GUID_NULL, 0, (LONGLONG *)ro_page, pbuf, NULL, 0) == E_POINTER,
          "DMTrack::GetParamEx(ro_page prtNext)");

    ((IUnknown *)trk)->lpVtbl->Release((IUnknown *)trk);
    FreeLibrary(hdm);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;

    test_oleaut32(na_page);
    test_p4_com(ro_page, na_page);
    test_winhttp(ro_page);
    test_winrt(ro_page);
    test_mstask(ro_page, na_page);
    test_wmi(na_page);
    test_mshtml(ro_page, na_page);
    test_dshow(ro_page, na_page);
    test_dsound(ro_page, na_page);
    test_dmusic(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H81_P1_AV2_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_H81_P1_AV2_1440 OK\n");
    return 0;
}
