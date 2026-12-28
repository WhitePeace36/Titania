/*
 * Focused regression test for Whole-Codebase P0 Unimplemented Stubs Wave 6 + S137-OPEN-6:
 *  1. DirectML IDMLDevice1::CompileGraph (multi-node DAG + constant node + fan-out + cycle rejection)
 *  2. WIC IWICImagingFactory2::CreateImageEncoder (IWICImageEncoder WriteFrame -> PNG round-trip + arg checks)
 *  3. DirectWrite IDWriteFontFace4::GetGlyphImageData & ReleaseGlyphImageData (SVG, gzip SVG, sbix PNG + arg checks)
 *  4. XInput XInputWaitForGuideButton (#101) & XInputCancelGuideButtonWait (#102)
 *  5. HTTPAPI: IPListen/SSLCert service config, FragmentCache/Ex response chunks, HttpWaitForDemandStart,
 *              HttpDelegateRequest(Ex), and HTTPS URL group + TLS handshake
 *  6. COM CoRegisterClassObject with dwClsContext == 0 across SINGLEUSE/MULTIPLEUSE/MULTI_SEPARATE (S137-OPEN-6)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <http.h>
#ifndef HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER
#define HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER 0x00000002u
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* =====================================================================
 * 1. DirectML CompileGraph (multi-node DAG + constant node + fan-out)
 * ===================================================================== */
static const GUID IID_IUnknown_L      = {0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID IID_ID3D12Device_L  = {0x189819f1,0x1db6,0x4b57,{0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7}};
static const GUID IID_IDMLDevice1_L   = {0xa0884f9a,0xd2be,0x4355,{0xaa,0x5d,0x59,0x01,0x28,0x1a,0xd1,0xd2}};
static const GUID IID_IDMLOperator_L  = {0x26caae7a,0x3081,0x4633,{0x95,0x81,0x22,0x6f,0xbe,0x57,0x69,0x4d}};
static const GUID IID_IDMLCompiled_L  = {0x6b15e56a,0xbf5c,0x4902,{0x92,0xd8,0xda,0x3a,0x65,0x0a,0xfe,0xa4}};
static const GUID IID_IDMLCmdRec_L    = {0xe6857a76,0x2e3e,0x4fdd,{0xbf,0xf4,0x5d,0x2b,0xa1,0x0f,0xb4,0x53}};
static const GUID IID_IDMLBindTable_L = {0x29c687dc,0xde74,0x4e3b,{0xab,0x00,0x11,0x68,0xf2,0xfc,0x3c,0xfc}};

typedef struct { uint32_t DataType, Flags, DimensionCount; const uint32_t *Sizes, *Strides; uint64_t TotalTensorSizeInBytes; uint32_t GuaranteedBaseOffsetAlignment; } DML_BUF_TENSOR_L;
typedef struct { uint32_t Type; const void *Desc; } DML_TENSOR_L;
typedef struct { uint32_t Type; const void *Desc; } DML_OP_DESC_L;
typedef struct { const DML_TENSOR_L *ATensor, *BTensor, *OutputTensor; } DML_ADD_L;
typedef struct { const DML_TENSOR_L *InputTensor, *OutputTensor; } DML_RELU_L;
typedef struct { uint32_t Type; const void *Desc; } DML_GRAPH_NODE_L;
typedef struct { uint32_t Type; const void *Desc; } DML_GRAPH_EDGE_L;
typedef struct { void *Operator; const char *Name; } DML_OP_NODE_L;
typedef struct { uintptr_t DataSize; const void *Data; const char *Name; } DML_CONST_NODE_L;
typedef struct { uint32_t GraphInputIndex, ToNodeIndex, ToNodeInputIndex; const char *Name; } DML_IN_EDGE_L;
typedef struct { uint32_t FromNodeIndex, FromNodeOutputIndex, GraphOutputIndex; const char *Name; } DML_OUT_EDGE_L;
typedef struct { uint32_t FromNodeIndex, FromNodeOutputIndex, ToNodeIndex, ToNodeInputIndex; const char *Name; } DML_INTER_EDGE_L;
typedef struct {
    uint32_t InputCount, OutputCount, NodeCount;
    const DML_GRAPH_NODE_L *Nodes;
    uint32_t InputEdgeCount;
    const DML_GRAPH_EDGE_L *InputEdges;
    uint32_t OutputEdgeCount;
    const DML_GRAPH_EDGE_L *OutputEdges;
    uint32_t IntermediateEdgeCount;
    const DML_GRAPH_EDGE_L *IntermediateEdges;
} DML_GRAPH_L;
typedef struct { uint32_t RequiredDescriptorCount; uint64_t TemporaryResourceSize, PersistentResourceSize; } DML_BIND_PROPS_L;
typedef struct { void *Dispatchable; uintptr_t Cpu; uint64_t Gpu; uint32_t SizeInDescriptors; } DML_BT_DESC_L;
typedef struct { void *Buffer; uint64_t Offset, SizeInBytes; } DML_BUF_BIND_L;
typedef struct { uint32_t Type; const void *Desc; } DML_BIND_DESC_L;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *CheckFeatureSupport)(void *, uint32_t, uint32_t, const void *, uint32_t, void *);
    HRESULT (WINAPI *CreateOperator)(void *, const DML_OP_DESC_L *, const GUID *, void **);
    HRESULT (WINAPI *CompileOperator)(void *, void *, uint32_t, const GUID *, void **);
    HRESULT (WINAPI *CreateOperatorInitializer)(void *, uint32_t, void *const *, const GUID *, void **);
    HRESULT (WINAPI *CreateCommandRecorder)(void *, const GUID *, void **);
    HRESULT (WINAPI *CreateBindingTable)(void *, const DML_BT_DESC_L *, const GUID *, void **);
    HRESULT (WINAPI *Evict)(void *, uint32_t, void *const *);
    HRESULT (WINAPI *MakeResident)(void *, uint32_t, void *const *);
    HRESULT (WINAPI *GetDeviceRemovedReason)(void *);
    HRESULT (WINAPI *GetParentDevice)(void *, const GUID *, void **);
    HRESULT (WINAPI *CompileGraph)(void *, const DML_GRAPH_L *, uint32_t, const GUID *, void **);
} IDMLDevice1Vtbl_L;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    DML_BIND_PROPS_L *(WINAPI *GetBindingProperties)(void *, DML_BIND_PROPS_L *);
} IDMLDispVtbl_L;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    void    (WINAPI *BindInputs)(void *, uint32_t, const DML_BIND_DESC_L *);
    void    (WINAPI *BindOutputs)(void *, uint32_t, const DML_BIND_DESC_L *);
    void    (WINAPI *BindTemporaryResource)(void *, const DML_BIND_DESC_L *);
    void    (WINAPI *BindPersistentResource)(void *, const DML_BIND_DESC_L *);
    HRESULT (WINAPI *Reset)(void *, const DML_BT_DESC_L *);
} IDMLBTVtbl_L;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    void    (WINAPI *RecordDispatch)(void *, void *, void *, void *);
} IDMLRecVtbl_L;

typedef struct { const void *vtbl; LONG refs; } MockUnk_L;
static HRESULT WINAPI mock_d3d_qi(void *s, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!memcmp(iid, &IID_IUnknown_L, 16) || !memcmp(iid, &IID_ID3D12Device_L, 16)) {
        InterlockedIncrement(&((MockUnk_L *)s)->refs); *out = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_unk_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockUnk_L *)s)->refs); }
static ULONG WINAPI mock_unk_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUnk_L *)s)->refs); }
static const void *const g_mock_d3d_vtbl[3] = { (void *)mock_d3d_qi, (void *)mock_unk_ar, (void *)mock_unk_rel };

typedef struct { const void *vtbl; LONG refs; uint8_t *buf; size_t sz; } MockD3DBuf_L;
static HRESULT WINAPI mock_buf_qi(void *s, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    if (!memcmp(iid, &IID_IUnknown_L, 16)) { InterlockedIncrement(&((MockD3DBuf_L *)s)->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI mock_buf_map(void *s, uint32_t sub, const void *rng, void **pp) {
    (void)sub; (void)rng;
    if (!pp) return E_POINTER;
    *pp = ((MockD3DBuf_L *)s)->buf;
    return S_OK;
}
static void WINAPI mock_buf_unmap(void *s, uint32_t sub, const void *rng) { (void)s; (void)sub; (void)rng; }
static HRESULT WINAPI mock_buf_stub(void *s) { (void)s; return E_NOTIMPL; }
static const void *const g_mock_buf_vtbl[10] = {
    (void *)mock_buf_qi, (void *)mock_unk_ar, (void *)mock_unk_rel,
    (void *)mock_buf_stub, (void *)mock_buf_stub, (void *)mock_buf_stub,
    (void *)mock_buf_stub, (void *)mock_buf_stub,
    (void *)mock_buf_map, (void *)mock_buf_unmap
};

static void test_directml_compile_graph(void)
{
    HMODULE dml = LoadLibraryA("directml.dll");
    CHECK(dml != NULL, "LoadLibraryA(directml.dll) failed (%lu)", GetLastError());
    if (!dml) return;
    typedef HRESULT (WINAPI *dml_create_fn)(void *, uint32_t, const GUID *, void **);
    dml_create_fn create_dev = (dml_create_fn)(void *)GetProcAddress(dml, "DMLCreateDevice");
    CHECK(create_dev != NULL, "DMLCreateDevice missing");
    if (!create_dev) { FreeLibrary(dml); return; }

    MockUnk_L d3ddev = { g_mock_d3d_vtbl, 1 };
    void *dev_raw = NULL;
    HRESULT hr = create_dev(&d3ddev, 0, &IID_IDMLDevice1_L, &dev_raw);
    CHECK(hr == S_OK && dev_raw != NULL, "DMLCreateDevice failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !dev_raw) { FreeLibrary(dml); return; }
    const IDMLDevice1Vtbl_L *dv = *(const IDMLDevice1Vtbl_L *const *)dev_raw;

    uint32_t dims[4] = { 1, 1, 1, 4 };
    DML_BUF_TENSOR_L bt = { 1 /* FLOAT32 */, 0, 4, dims, NULL, 16, 0 };
    DML_TENSOR_L td = { 1 /* BUFFER */, &bt };
    DML_ADD_L add_d = { &td, &td, &td };
    DML_OP_DESC_L add_od = { 4 /* ELEMENT_WISE_ADD */, &add_d };
    DML_RELU_L relu_d = { &td, &td };
    DML_OP_DESC_L relu_od = { 44 /* ACTIVATION_RELU */, &relu_d };

    void *op_add = NULL, *op_relu = NULL;
    CHECK(dv->CreateOperator(dev_raw, &add_od, &IID_IDMLOperator_L, &op_add) == S_OK && op_add, "CreateOperator(ADD) failed");
    CHECK(dv->CreateOperator(dev_raw, &relu_od, &IID_IDMLOperator_L, &op_relu) == S_OK && op_relu, "CreateOperator(RELU) failed");

    /* Graph: Node 0 = Constant {10, -5, 3, -10}, Node 1 = Add(GraphIn0, Node0), Node 2 = Relu(Node1)
     * GraphOut0 = Node2 (Relu), GraphOut1 = Node1 (raw Add fan-out) */
    float const_vals[4] = { 10.0f, -5.0f, 3.0f, -10.0f };
    DML_CONST_NODE_L cnode = { sizeof(const_vals), const_vals, "bias" };
    DML_OP_NODE_L onode1 = { op_add, "add" };
    DML_OP_NODE_L onode2 = { op_relu, "relu" };
    DML_GRAPH_NODE_L nodes[3] = {
        { 2 /* CONSTANT */, &cnode },
        { 1 /* OPERATOR */, &onode1 },
        { 1 /* OPERATOR */, &onode2 }
    };
    DML_IN_EDGE_L ie0 = { 0, 1, 0, "in0" };
    DML_GRAPH_EDGE_L in_edges[1] = { { 1 /* INPUT */, &ie0 } };
    DML_INTER_EDGE_L me0 = { 0, 0, 1, 1, "c_to_add" };
    DML_INTER_EDGE_L me1 = { 1, 0, 2, 0, "add_to_relu" };
    DML_GRAPH_EDGE_L inter_edges[2] = { { 3 /* INTERMEDIATE */, &me0 }, { 3 /* INTERMEDIATE */, &me1 } };
    DML_OUT_EDGE_L oe0 = { 2, 0, 0, "out_relu" };
    DML_OUT_EDGE_L oe1 = { 1, 0, 1, "out_add" };
    DML_GRAPH_EDGE_L out_edges[2] = { { 2 /* OUTPUT */, &oe0 }, { 2 /* OUTPUT */, &oe1 } };

    DML_GRAPH_L gdesc = { 1, 2, 3, nodes, 1, in_edges, 2, out_edges, 2, inter_edges };
    void *compiled = NULL;
    hr = dv->CompileGraph(dev_raw, &gdesc, 0, &IID_IDMLCompiled_L, &compiled);
    CHECK(hr == S_OK && compiled != NULL, "CompileGraph multi-node+constant failed: 0x%08lx", (unsigned long)hr);

    if (SUCCEEDED(hr) && compiled) {
        const IDMLDispVtbl_L *cv = *(const IDMLDispVtbl_L *const *)compiled;
        DML_BIND_PROPS_L props = {0};
        cv->GetBindingProperties(compiled, &props);
        CHECK(props.RequiredDescriptorCount >= 3, "GetBindingProperties desc count=%u", props.RequiredDescriptorCount);

        void *rec = NULL, *btbl = NULL;
        DML_BT_DESC_L btd = { compiled, 0, 0, props.RequiredDescriptorCount };
        CHECK(dv->CreateCommandRecorder(dev_raw, &IID_IDMLCmdRec_L, &rec) == S_OK && rec, "CreateCommandRecorder");
        CHECK(dv->CreateBindingTable(dev_raw, &btd, &IID_IDMLBindTable_L, &btbl) == S_OK && btbl, "CreateBindingTable");

        float in_data[4] = { -2.0f, 2.0f, 4.0f, 1.0f };
        float out_relu[4] = { -99.f, -99.f, -99.f, -99.f };
        float out_add[4]  = { -99.f, -99.f, -99.f, -99.f };
        MockD3DBuf_L b_in   = { g_mock_buf_vtbl, 1, (uint8_t *)in_data, sizeof(in_data) };
        MockD3DBuf_L b_out0 = { g_mock_buf_vtbl, 1, (uint8_t *)out_relu, sizeof(out_relu) };
        MockD3DBuf_L b_out1 = { g_mock_buf_vtbl, 1, (uint8_t *)out_add, sizeof(out_add) };

        DML_BUF_BIND_L bi = { &b_in, 0, sizeof(in_data) };
        DML_BIND_DESC_L bdi = { 1, &bi };
        DML_BUF_BIND_L bo[2] = { { &b_out0, 0, sizeof(out_relu) }, { &b_out1, 0, sizeof(out_add) } };
        DML_BIND_DESC_L bdo[2] = { { 1, &bo[0] }, { 1, &bo[1] } };
        const IDMLBTVtbl_L *bv = *(const IDMLBTVtbl_L *const *)btbl;
        bv->BindInputs(btbl, 1, &bdi);
        bv->BindOutputs(btbl, 2, bdo);

        MockUnk_L cmdlist = { g_mock_d3d_vtbl, 1 };
        const IDMLRecVtbl_L *rv = *(const IDMLRecVtbl_L *const *)rec;
        rv->RecordDispatch(rec, &cmdlist, compiled, btbl);

        CHECK(fabsf(out_relu[0] - 8.0f) < 1e-5f && fabsf(out_relu[1] - 0.0f) < 1e-5f &&
              fabsf(out_relu[2] - 7.0f) < 1e-5f && fabsf(out_relu[3] - 0.0f) < 1e-5f,
              "CompileGraph Relu output mismatch: {%.2f, %.2f, %.2f, %.2f}",
              out_relu[0], out_relu[1], out_relu[2], out_relu[3]);
        CHECK(fabsf(out_add[0] - 8.0f) < 1e-5f && fabsf(out_add[1] - (-3.0f)) < 1e-5f &&
              fabsf(out_add[2] - 7.0f) < 1e-5f && fabsf(out_add[3] - (-9.0f)) < 1e-5f,
              "CompileGraph Add fan-out mismatch: {%.2f, %.2f, %.2f, %.2f}",
              out_add[0], out_add[1], out_add[2], out_add[3]);

        bv->Release(btbl);
        rv->Release(rec);
        cv->Release(compiled);
    }

    /* Fan-out to 2 graph outputs with unbound first output: go1 must still receive full ReLU output */
    {
        DML_OP_NODE_L fn0 = { op_relu, "f0" };
        DML_GRAPH_NODE_L fnodes[1] = { { 1, &fn0 } };
        DML_IN_EDGE_L fie = { 0, 0, 0, NULL };
        DML_GRAPH_EDGE_L fies[1] = { { 1, &fie } };
        DML_OUT_EDGE_L foe0 = { 0, 0, 0, NULL }, foe1 = { 0, 0, 1, NULL };
        DML_GRAPH_EDGE_L foes[2] = { { 2, &foe0 }, { 2, &foe1 } };
        DML_GRAPH_L fg = { 1, 2, 1, fnodes, 1, fies, 2, foes, 0, NULL };
        void *fcomp = NULL;
        hr = dv->CompileGraph(dev_raw, &fg, 0, &IID_IDMLCompiled_L, &fcomp);
        CHECK(hr == S_OK && fcomp != NULL, "CompileGraph(fanout unbound go0) failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fcomp) {
            const IDMLDispVtbl_L *fcv = *(const IDMLDispVtbl_L *const *)fcomp;
            DML_BIND_PROPS_L fbp = {0};
            fcv->GetBindingProperties(fcomp, &fbp);
            void *frec = NULL, *fbt = NULL;
            DML_BT_DESC_L fbtd = { fcomp, 0x3000, 0x3000, fbp.RequiredDescriptorCount };
            CHECK(dv->CreateCommandRecorder(dev_raw, &IID_IDMLCmdRec_L, &frec) == S_OK && frec, "fanout rec");
            CHECK(dv->CreateBindingTable(dev_raw, &fbtd, &IID_IDMLBindTable_L, &fbt) == S_OK && fbt, "fanout bt");
            float fin[4] = { -5.0f, 3.0f, -1.0f, 9.0f };
            float fout1[4] = { -77.f, -77.f, -77.f, -77.f };
            MockD3DBuf_L fbi = { g_mock_buf_vtbl, 1, (uint8_t *)fin, sizeof(fin) };
            MockD3DBuf_L fbo1 = { g_mock_buf_vtbl, 1, (uint8_t *)fout1, sizeof(fout1) };
            DML_BUF_BIND_L fi_b = { &fbi, 0, sizeof(fin) };
            DML_BIND_DESC_L fi_d = { 1, &fi_b };
            DML_BUF_BIND_L fo1_b = { &fbo1, 0, sizeof(fout1) };
            DML_BIND_DESC_L fo_d[2] = { { 0, NULL }, { 1, &fo1_b } }; /* go0 unbound! */
            const IDMLBTVtbl_L *fbv = *(const IDMLBTVtbl_L *const *)fbt;
            fbv->BindInputs(fbt, 1, &fi_d);
            fbv->BindOutputs(fbt, 2, fo_d);
            MockUnk_L fcl = { g_mock_d3d_vtbl, 1 };
            const IDMLRecVtbl_L *frv = *(const IDMLRecVtbl_L *const *)frec;
            frv->RecordDispatch(frec, &fcl, fcomp, fbt);
            CHECK(fabsf(fout1[0] - 0.0f) < 1e-5f && fabsf(fout1[1] - 3.0f) < 1e-5f &&
                  fabsf(fout1[2] - 0.0f) < 1e-5f && fabsf(fout1[3] - 9.0f) < 1e-5f,
                  "Fan-out with unbound go0 mismatch: {%.2f, %.2f, %.2f, %.2f}",
                  fout1[0], fout1[1], fout1[2], fout1[3]);
            fbv->Release(fbt);
            frv->Release(frec);
            fcv->Release(fcomp);
        }
    }

    /* Cycle detection: op_relu0 -> op_relu1 -> op_relu0 must fail E_INVALIDARG */
    DML_OP_NODE_L cyc0 = { op_relu, "c0" }, cyc1 = { op_relu, "c1" };
    DML_GRAPH_NODE_L cnodes[2] = { { 1, &cyc0 }, { 1, &cyc1 } };
    DML_INTER_EDGE_L ce0 = { 0, 0, 1, 0, NULL }, ce1 = { 1, 0, 0, 0, NULL };
    DML_GRAPH_EDGE_L cedges[2] = { { 3, &ce0 }, { 3, &ce1 } };
    DML_OUT_EDGE_L coe = { 1, 0, 0, NULL };
    DML_GRAPH_EDGE_L coes[1] = { { 2, &coe } };
    DML_GRAPH_L cg = { 0, 1, 2, cnodes, 0, NULL, 1, coes, 2, cedges };
    void *bad_c = NULL;
    hr = dv->CompileGraph(dev_raw, &cg, 0, &IID_IDMLCompiled_L, &bad_c);
    CHECK(hr == E_INVALIDARG && !bad_c, "CompileGraph cycle should return E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

    if (op_add) (*(const IDMLDispVtbl_L *const *)op_add)->Release(op_add);
    if (op_relu) (*(const IDMLDispVtbl_L *const *)op_relu)->Release(op_relu);
    dv->Release(dev_raw);
    FreeLibrary(dml);
}

/* =====================================================================
 * 2. WIC IWICImagingFactory2::CreateImageEncoder
 * ===================================================================== */
static const GUID CLSID_WICImagingFactory2_L = {0x317d06e8,0x5f24,0x433d,{0xbd,0xf7,0x79,0xce,0x68,0xd8,0xab,0xc2}};
static const GUID IID_IWICImagingFactory2_L  = {0x7b816b45,0x1996,0x4476,{0xb1,0x32,0xde,0x9e,0x24,0x7c,0x8a,0xf0}};
static const GUID IID_IWICImageEncoder_L     = {0x04c75bf8,0x3ce1,0x473b,{0xac,0xc5,0x3c,0xc4,0xf5,0xe9,0x49,0x99}};
static const GUID IID_ID2D1Device_L          = {0x47dd575d,0xac05,0x4cdd,{0x80,0x49,0x9b,0x02,0xcd,0x16,0xf4,0x4c}};
static const GUID IID_ID2D1DeviceContext_L   = {0xe8f7fe7a,0x191c,0x466d,{0xad,0x95,0x97,0x56,0x78,0xbd,0xa9,0x98}};
static const GUID IID_ID2D1Bitmap_L          = {0xa2296057,0xea42,0x4099,{0x98,0x3b,0x53,0x9f,0xb6,0x50,0x54,0x26}};
static const GUID IID_ID2D1Bitmap1_L         = {0xa898a84c,0x3873,0x4588,{0xb0,0x8b,0xeb,0xbf,0x97,0x8d,0xf0,0x41}};
static const GUID GUID_ContainerFormatPng_L  = {0x1b7cfaf4,0x713f,0x473c,{0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf}};
static const GUID GUID_WICPixelFormat32bppBGRA_L = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f}};

typedef struct { uint32_t format; uint32_t alphaMode; } D2D_PF_L;
typedef struct { D2D_PF_L PixelFormat; float DpiX, DpiY, Top, Left; uint32_t PixelWidth, PixelHeight; } WIC_IMG_PARAMS_L;
typedef struct { uint32_t width, height; } D2D_SIZEU_L;
typedef struct { float width, height; } D2D_SIZEF_L;
typedef struct { float left, top, right, bottom; } D2D_RECTF_L;
typedef struct { uint32_t pitch; uint8_t *bits; } D2D_MAPPED_L;
typedef struct { D2D_PF_L pixelFormat; float dpiX, dpiY; uint32_t bitmapOptions; void *colorContext; } D2D_BP1_L;

typedef struct MockD2DBmp {
    const void *vtbl;
    LONG refs;
    uint32_t w, h;
    uint32_t options;
    D2D_PF_L pf;
    uint8_t pixels[4 * 4 * 4];
} MockD2DBmp;

static HRESULT WINAPI md2db_qi(void *s, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!memcmp(iid, &IID_IUnknown_L, 16) || !memcmp(iid, &IID_ID2D1Bitmap_L, 16) || !memcmp(iid, &IID_ID2D1Bitmap1_L, 16)) {
        InterlockedIncrement(&((MockD2DBmp *)s)->refs); *out = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI md2db_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD2DBmp *)s)->refs); }
static ULONG WINAPI md2db_rel(void *s) {
    LONG r = InterlockedDecrement(&((MockD2DBmp *)s)->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static void WINAPI md2db_getfac(void *s, void **f) { (void)s; if (f) *f = NULL; }
static D2D_SIZEF_L *WINAPI md2db_getsize(void *s, D2D_SIZEF_L *ret) {
    MockD2DBmp *b = (MockD2DBmp *)s; ret->width = (float)b->w; ret->height = (float)b->h; return ret;
}
static D2D_SIZEU_L *WINAPI md2db_getpx(void *s, D2D_SIZEU_L *ret) {
    MockD2DBmp *b = (MockD2DBmp *)s; ret->width = b->w; ret->height = b->h; return ret;
}
static D2D_PF_L *WINAPI md2db_getpf(void *s, D2D_PF_L *ret) { *ret = ((MockD2DBmp *)s)->pf; return ret; }
static void WINAPI md2db_getdpi(void *s, float *x, float *y) { (void)s; if (x) *x = 96.f; if (y) *y = 96.f; }
static HRESULT WINAPI md2db_copybmp(void *s, const void *dst, void *src, const void *srcrect) {
    (void)dst; (void)srcrect;
    MockD2DBmp *d = (MockD2DBmp *)s, *sb = (MockD2DBmp *)src;
    if (!sb) return E_INVALIDARG;
    memcpy(d->pixels, sb->pixels, sizeof(d->pixels));
    return S_OK;
}
static HRESULT WINAPI md2db_copyrt(void *s, const void *a, void *b, const void *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI md2db_copymem(void *s, const void *a, const void *b, uint32_t c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static void WINAPI md2db_getcc(void *s, void **c) { (void)s; if (c) *c = NULL; }
static uint32_t WINAPI md2db_getopts(void *s) { return ((MockD2DBmp *)s)->options; }
static HRESULT WINAPI md2db_getsurf(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md2db_map(void *s, uint32_t opts, D2D_MAPPED_L *m) {
    (void)opts;
    MockD2DBmp *b = (MockD2DBmp *)s;
    m->pitch = b->w * 4;
    m->bits = b->pixels;
    return S_OK;
}
static HRESULT WINAPI md2db_unmap(void *s) { (void)s; return S_OK; }

static const void *const g_md2db_vtbl[16] = {
    (void *)md2db_qi, (void *)md2db_ar, (void *)md2db_rel, (void *)md2db_getfac,
    (void *)md2db_getsize, (void *)md2db_getpx, (void *)md2db_getpf, (void *)md2db_getdpi,
    (void *)md2db_copybmp, (void *)md2db_copyrt, (void *)md2db_copymem,
    (void *)md2db_getcc, (void *)md2db_getopts, (void *)md2db_getsurf, (void *)md2db_map, (void *)md2db_unmap
};

typedef struct MockD2DDC {
    const void *vtbl;
    LONG refs;
    MockD2DBmp *target;
} MockD2DDC;

static HRESULT WINAPI md2dc_qi(void *s, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!memcmp(iid, &IID_IUnknown_L, 16) || !memcmp(iid, &IID_ID2D1DeviceContext_L, 16)) {
        InterlockedIncrement(&((MockD2DDC *)s)->refs); *out = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI md2dc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD2DDC *)s)->refs); }
static ULONG WINAPI md2dc_rel(void *s) {
    LONG r = InterlockedDecrement(&((MockD2DDC *)s)->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static void WINAPI md2dc_clear(void *s, const void *c) {
    (void)c;
    MockD2DDC *dc = (MockD2DDC *)s;
    if (dc->target) memset(dc->target->pixels, 0, sizeof(dc->target->pixels));
}
static void WINAPI md2dc_begindraw(void *s) { (void)s; }
static HRESULT WINAPI md2dc_enddraw(void *s, uint64_t *t1, uint64_t *t2) { (void)s; if (t1) *t1 = 0; if (t2) *t2 = 0; return S_OK; }
static void WINAPI md2dc_setdpi(void *s, float x, float y) { (void)s; (void)x; (void)y; }
static HRESULT WINAPI md2dc_createbmp1(void *s, D2D_SIZEU_L sz, const void *data, uint32_t pitch, const D2D_BP1_L *props, void **out) {
    (void)s; (void)data; (void)pitch;
    if (!out || sz.width != 4 || sz.height != 4) return E_INVALIDARG;
    /* Mirror real D2D1 format_ok: DXGI_FORMAT_B8G8R8X8_UNORM (88) requires ALPHA_MODE_IGNORE (3). */
    if (props && props->pixelFormat.format == 88 && props->pixelFormat.alphaMode != 3)
        return (HRESULT)0x88990018L; /* D2DERR_UNSUPPORTED_PIXEL_FORMAT */
    MockD2DBmp *b = (MockD2DBmp *)calloc(1, sizeof(*b));
    b->vtbl = g_md2db_vtbl; b->refs = 1; b->w = sz.width; b->h = sz.height;
    b->options = props ? props->bitmapOptions : 0;
    b->pf = props ? props->pixelFormat : (D2D_PF_L){ 87, 1 };
    *out = b;
    return S_OK;
}
static HRESULT WINAPI md2dc_getbounds(void *s, void *img, D2D_RECTF_L *r) {
    (void)s; (void)img;
    r->left = 0.0f; r->top = 0.0f; r->right = 4.0f; r->bottom = 4.0f;
    return S_OK;
}
static void WINAPI md2dc_settarget(void *s, void *img) { ((MockD2DDC *)s)->target = (MockD2DBmp *)img; }
static void WINAPI md2dc_drawimage(void *s, void *img, const void *off, const void *rect, uint32_t interp, uint32_t comp) {
    (void)off; (void)rect; (void)interp; (void)comp;
    MockD2DDC *dc = (MockD2DDC *)s;
    MockD2DBmp *src = (MockD2DBmp *)img;
    if (dc->target && src) memcpy(dc->target->pixels, src->pixels, sizeof(dc->target->pixels));
}

static void *g_md2dc_vtbl[85];

typedef struct MockD2DDev { const void *vtbl; LONG refs; } MockD2DDev;
static HRESULT WINAPI md2d_qi(void *s, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!memcmp(iid, &IID_IUnknown_L, 16) || !memcmp(iid, &IID_ID2D1Device_L, 16)) {
        InterlockedIncrement(&((MockD2DDev *)s)->refs); *out = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md2d_createdc(void *s, uint32_t opts, void **out) {
    (void)s; (void)opts;
    MockD2DDC *dc = (MockD2DDC *)calloc(1, sizeof(*dc));
    dc->vtbl = g_md2dc_vtbl; dc->refs = 1;
    *out = dc;
    return S_OK;
}
static const void *const g_md2d_vtbl[9] = {
    (void *)md2d_qi, (void *)mock_unk_ar, (void *)mock_unk_rel, (void *)md2db_getfac,
    (void *)md2d_createdc, NULL, NULL, NULL, NULL
};

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *WriteFrame)(void *, void *, void *, const WIC_IMG_PARAMS_L *);
    HRESULT (WINAPI *WriteFrameThumbnail)(void *, void *, void *, const WIC_IMG_PARAMS_L *);
    HRESULT (WINAPI *WriteThumbnail)(void *, void *, void *, const WIC_IMG_PARAMS_L *);
} IWICImageEncoderVtbl_L;

typedef HRESULT (WINAPI *wic_create_enc_t)(void *, const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *wic_create_dec_stream_t)(void *, IStream *, const GUID *, DWORD, void **);
typedef HRESULT (WINAPI *wic_create_img_enc_t)(void *, void *, void **);

static void test_wic_image_encoder(void)
{
    g_md2dc_vtbl[0] = (void *)md2dc_qi;
    g_md2dc_vtbl[1] = (void *)md2dc_ar;
    g_md2dc_vtbl[2] = (void *)md2dc_rel;
    g_md2dc_vtbl[47] = (void *)md2dc_clear;
    g_md2dc_vtbl[48] = (void *)md2dc_begindraw;
    g_md2dc_vtbl[49] = (void *)md2dc_enddraw;
    g_md2dc_vtbl[51] = (void *)md2dc_setdpi;
    g_md2dc_vtbl[57] = (void *)md2dc_createbmp1;
    g_md2dc_vtbl[70] = (void *)md2dc_getbounds;
    g_md2dc_vtbl[74] = (void *)md2dc_settarget;
    g_md2dc_vtbl[83] = (void *)md2dc_drawimage;

    void *fac2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory2_L, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory2_L, &fac2);
    CHECK(hr == S_OK && fac2 != NULL, "CoCreateInstance(IWICImagingFactory2) failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac2) return;

    void *const *fv = *(void *const *const *)fac2;
    wic_create_dec_stream_t create_dec_stream = (wic_create_dec_stream_t)fv[4];
    wic_create_enc_t create_enc = (wic_create_enc_t)fv[8];
    wic_create_img_enc_t create_img_enc = (wic_create_img_enc_t)fv[28];

    /* Null & non-D2D IUnknown checks (Win11 26100 S138-RP-02: non-D2D IUnknown succeeds at create, fails at WriteFrame) */
    void *ie = (void *)1;
    CHECK(create_img_enc(fac2, NULL, &ie) == E_INVALIDARG, "CreateImageEncoder(NULL, &ie) should be E_INVALIDARG");
    MockD2DDev dev = { g_md2d_vtbl, 1 };
    CHECK(create_img_enc(fac2, &dev, NULL) == E_INVALIDARG, "CreateImageEncoder(dev, NULL) should be E_INVALIDARG");
    MockUnk_L non_d2d = { g_mock_d3d_vtbl, 1 };
    ie = NULL;
    hr = create_img_enc(fac2, &non_d2d, &ie);
    CHECK(hr == S_OK && ie != NULL, "CreateImageEncoder(non_d2d) should return S_OK per Win11 26100 S138-RP-02, got 0x%08lx", (unsigned long)hr);
    if (ie) {
        const IWICImageEncoderVtbl_L *niev = *(const IWICImageEncoderVtbl_L *const *)ie;
        niev->Release(ie);
    }

    /* Real CreateImageEncoder + WriteFrame -> PNG -> Decode round-trip */
    ie = NULL;
    hr = create_img_enc(fac2, &dev, &ie);
    CHECK(hr == S_OK && ie != NULL, "CreateImageEncoder failed: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ie) {
        const IWICImageEncoderVtbl_L *iev = *(const IWICImageEncoderVtbl_L *const *)ie;
        void *qi_ie = NULL;
        CHECK(iev->QI(ie, &IID_IWICImageEncoder_L, &qi_ie) == S_OK && qi_ie != NULL, "IWICImageEncoder QI failed");
        if (qi_ie) iev->Release(qi_ie);

        CHECK(iev->WriteFrame(ie, NULL, NULL, NULL) == E_INVALIDARG, "WriteFrame(NULL, NULL) should be E_INVALIDARG");
        CHECK(iev->WriteFrameThumbnail(ie, NULL, NULL, NULL) == E_INVALIDARG, "WriteFrameThumbnail(NULL) should be E_INVALIDARG");
        CHECK(iev->WriteThumbnail(ie, NULL, NULL, NULL) == E_INVALIDARG, "WriteThumbnail(NULL) should be E_INVALIDARG");

        MockD2DBmp *src = (MockD2DBmp *)calloc(1, sizeof(*src));
        src->vtbl = g_md2db_vtbl; src->refs = 1; src->w = 4; src->h = 4;
        src->pf = (D2D_PF_L){ 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */ };
        for (int i = 0; i < 16; i++) {
            src->pixels[i * 4 + 0] = 0x11; /* B */
            src->pixels[i * 4 + 1] = 0x44; /* G */
            src->pixels[i * 4 + 2] = 0xCC; /* R */
            src->pixels[i * 4 + 3] = 0xFF; /* A */
        }

        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
        void *enc = NULL, *frame = NULL;
        hr = create_enc(fac2, &GUID_ContainerFormatPng_L, NULL, &enc);
        CHECK(hr == S_OK && enc, "CreateEncoder(PNG) failed: 0x%08lx", (unsigned long)hr);
        if (enc && stm) {
            void *const *ev = *(void *const *const *)enc;
            typedef HRESULT (WINAPI *enc_init_t)(void *, IStream *, DWORD);
            typedef HRESULT (WINAPI *enc_newf_t)(void *, void **, void **);
            typedef HRESULT (WINAPI *enc_commit_t)(void *);
            CHECK(((enc_init_t)ev[3])(enc, stm, 2 /* NoCache */) == S_OK, "Encoder::Initialize");
            CHECK(((enc_newf_t)ev[10])(enc, &frame, NULL) == S_OK && frame, "Encoder::CreateNewFrame");
            if (frame) {
                void *const *frv = *(void *const *const *)frame;
                typedef HRESULT (WINAPI *fr_init_t)(void *, void *);
                typedef HRESULT (WINAPI *fr_commit_t)(void *);
                CHECK(((fr_init_t)frv[3])(frame, NULL) == S_OK, "Frame::Initialize");

                WIC_IMG_PARAMS_L params = { { 87, 1 }, 96.0f, 96.0f, 0.0f, 0.0f, 4, 4 };
                hr = iev->WriteFrame(ie, src, frame, &params);
                CHECK(hr == S_OK, "IWICImageEncoder::WriteFrame failed: 0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    CHECK(((fr_commit_t)frv[12])(frame) == S_OK, "Frame::Commit");
                    CHECK(((enc_commit_t)ev[11])(enc) == S_OK, "Encoder::Commit");

                    LARGE_INTEGER zero = {{0}};
                    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                    void *dec = NULL;
                    hr = create_dec_stream(fac2, stm, NULL, 0, &dec);
                    CHECK(hr == S_OK && dec, "CreateDecoderFromStream(encoded PNG) failed: 0x%08lx", (unsigned long)hr);
                    if (dec) {
                        void *const *dv2 = *(void *const *const *)dec;
                        typedef HRESULT (WINAPI *dec_getf_t)(void *, UINT, void **);
                        void *df = NULL;
                        CHECK(((dec_getf_t)dv2[13])(dec, 0, &df) == S_OK && df, "Decoder::GetFrame");
                        if (df) {
                            void *const *dfv = *(void *const *const *)df;
                            typedef HRESULT (WINAPI *getsz_t)(void *, UINT *, UINT *);
                            typedef HRESULT (WINAPI *copypx_t)(void *, const void *, UINT, UINT, BYTE *);
                            UINT dw = 0, dh = 0;
                            CHECK(((getsz_t)dfv[3])(df, &dw, &dh) == S_OK && dw == 4 && dh == 4, "decoded size %ux%u", dw, dh);
                            BYTE out_px[64] = {0};
                            CHECK(((copypx_t)dfv[7])(df, NULL, 16, sizeof(out_px), out_px) == S_OK, "decoded CopyPixels");
                            CHECK(out_px[0] == 0x11 && out_px[1] == 0x44 && out_px[2] == 0xCC && out_px[3] == 0xFF,
                                  "decoded pixel0 = %02x,%02x,%02x,%02x (want 11,44,CC,FF)",
                                  out_px[0], out_px[1], out_px[2], out_px[3]);
                            ((ULONG (WINAPI *)(void *))dfv[2])(df);
                        }
                        ((ULONG (WINAPI *)(void *))dv2[2])(dec);
                    }
                }
                ((ULONG (WINAPI *)(void *))frv[2])(frame);
            }
            ((ULONG (WINAPI *)(void *))ev[2])(enc);
        }
        if (stm) IStream_Release(stm);

        /* Also verify DXGI_FORMAT_B8G8R8X8_UNORM (88) with alphaMode=0 defaults to IGNORE (3) */
        {
            IStream *stm2 = NULL;
            void *enc2 = NULL, *fr2 = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm2)) && stm2 &&
                SUCCEEDED(create_enc(fac2, &GUID_ContainerFormatPng_L, NULL, &enc2)) && enc2) {
                void *const *ev2 = *(void *const *const *)enc2;
                typedef HRESULT (WINAPI *enc_init_t)(void *, IStream *, DWORD);
                typedef HRESULT (WINAPI *enc_newf_t)(void *, void **, void **);
                ((enc_init_t)ev2[3])(enc2, stm2, 2);
                if (SUCCEEDED(((enc_newf_t)ev2[10])(enc2, &fr2, NULL)) && fr2) {
                    void *const *frv2 = *(void *const *const *)fr2;
                    ((HRESULT (WINAPI *)(void *, void *))frv2[3])(fr2, NULL);
                    WIC_IMG_PARAMS_L x88 = { { 88 /* B8G8R8X8_UNORM */, 0 /* UNKNOWN */ }, 96.0f, 96.0f, 0.0f, 0.0f, 4, 4 };
                    hr = iev->WriteFrame(ie, src, fr2, &x88);
                    CHECK(hr == S_OK, "WriteFrame(B8G8R8X8_UNORM, alpha=0) failed: 0x%08lx", (unsigned long)hr);
                    ((ULONG (WINAPI *)(void *))frv2[2])(fr2);
                }
                ((ULONG (WINAPI *)(void *))ev2[2])(enc2);
            }
            if (stm2) IStream_Release(stm2);
        }

        md2db_rel(src);
        iev->Release(ie);
    }
    ((ULONG (WINAPI *)(void *))fv[2])(fac2);
}

/* =====================================================================
 * 3. DirectWrite IDWriteFontFace4::GetGlyphImageData & ReleaseGlyphImageData
 * ===================================================================== */
static const GUID IID_IDWriteFactory_L  = {0xb859ee5a,0xd838,0x4b5b,{0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48}};
static const GUID IID_IDWriteFontFace4_L = {0x27f2a904,0x4eb8,0x441d,{0x96,0x78,0x05,0x63,0xf5,0x3e,0x3e,0x2f}};

typedef struct {
    const void *imageData;
    uint32_t imageDataSize;
    uint32_t uniqueDataId;
    uint32_t pixelsPerEm;
    uint32_t pixelW, pixelH;
    int32_t hLeftX, hLeftY;
    int32_t hRightX, hRightY;
    int32_t vTopX, vTopY;
    int32_t vBotX, vBotY;
} DW_GLYPH_IMG_DATA_L;

static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

/* Minimal valid 2x2 PNG bytes (IHDR w=2, h=2) */
static const uint8_t k_mini_png[] = {
    0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
    0x00,0x00,0x00,0x0d,'I','H','D','R',
    0x00,0x00,0x00,0x02, 0x00,0x00,0x00,0x02, 0x08,0x06,0x00,0x00,0x00,
    0x72,0xb6,0x0d,0x24,
    0x00,0x00,0x00,0x00,'I','E','N','D', 0xae,0x42,0x60,0x82
};
/* Valid gzip-compressed "<svg><circle r=\"5\"/></svg>" (26 bytes) using stored deflate block */
static const uint8_t k_svg2_gz[] = {
    0x1f,0x8b,0x08,0x00, 0x00,0x00,0x00,0x00, 0x00,0x03,
    0x01, 26,0x00, (uint8_t)~26,0xff,
    '<','s','v','g','>','<','c','i','r','c','l','e',' ','r','=','"','5','"','/','>','<','/','s','v','g','>',
    0xee,0xbe,0x78,0xc3, /* CRC32 placeholder - filled dynamically */
    26,0x00,0x00,0x00
};

static uint32_t calc_crc32(const uint8_t *d, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return ~c;
}

static BOOL write_test_color_ttf(const WCHAR *path, const char *svg1, size_t svg1_len, const char *svg2, size_t svg2_len)
{
    /* Build minimal 3-glyph OpenType TTF with SVG and sbix tables */
    uint8_t head[54] = {0};
    wr_be32(head + 0, 0x00010000); wr_be32(head + 12, 0x5F0F3CF5);
    wr_be16(head + 18, 1000); /* unitsPerEm */
    wr_be16(head + 40, 1000); wr_be16(head + 42, 1000);
    wr_be16(head + 50, 0); /* indexToLocFormat = short */

    uint8_t hhea[36] = {0};
    wr_be32(hhea + 0, 0x00010000); wr_be16(hhea + 4, 800); wr_be16(hhea + 6, (uint16_t)-200);
    wr_be16(hhea + 34, 3); /* numberOfHMetrics */

    uint8_t maxp[32] = {0};
    wr_be32(maxp + 0, 0x00010000); wr_be16(maxp + 4, 3); /* numGlyphs = 3 */

    uint8_t hmtx[12] = {0};
    for (int i = 0; i < 3; i++) wr_be16(hmtx + i * 4, 600);

    uint8_t loca[8] = {0}; /* 4 entries all 0 -> empty glyf */
    uint8_t glyf[4] = {0};
    uint8_t post[32] = {0}; wr_be32(post + 0, 0x00030000);

    /* Minimal cmap format 4 mapping 'A'(65)->1, 'B'(66)->2 */
    uint8_t cmap[44] = {0};
    wr_be16(cmap + 0, 0); wr_be16(cmap + 2, 1);
    wr_be16(cmap + 4, 3); wr_be16(cmap + 6, 1); wr_be32(cmap + 8, 12);
    wr_be16(cmap + 12, 4); wr_be16(cmap + 14, 32);
    wr_be16(cmap + 18, 4); /* segCountX2=4 (2 segs) */
    wr_be16(cmap + 20, 4); wr_be16(cmap + 22, 1); wr_be16(cmap + 24, 0);
    wr_be16(cmap + 26, 66); wr_be16(cmap + 28, 0xFFFF); /* endCode */
    wr_be16(cmap + 32, 65); wr_be16(cmap + 34, 0xFFFF); /* startCode */
    wr_be16(cmap + 36, (uint16_t)(1 - 65)); wr_be16(cmap + 38, 1); /* idDelta */

    /* Minimal name table ("TestColor") */
    uint8_t name_t[64] = {0};
    wr_be16(name_t + 0, 0); wr_be16(name_t + 2, 1); wr_be16(name_t + 4, 18);
    wr_be16(name_t + 6, 3); wr_be16(name_t + 8, 1); wr_be16(name_t + 10, 0x0409);
    wr_be16(name_t + 12, 1); wr_be16(name_t + 14, 18); wr_be16(name_t + 16, 0);
    const char *fn = "TestColor";
    for (int i = 0; i < 9; i++) wr_be16(name_t + 18 + i * 2, (uint16_t)fn[i]);

    /* SVG table: header(10) + docList(2 + 2*12 = 26) + svg1 + gz(svg2) */
    uint8_t svg2_gz[sizeof(k_svg2_gz)];
    memcpy(svg2_gz, k_svg2_gz, sizeof(svg2_gz));
    uint32_t crc = calc_crc32((const uint8_t *)svg2, svg2_len);
    svg2_gz[sizeof(svg2_gz) - 8] = (uint8_t)(crc);
    svg2_gz[sizeof(svg2_gz) - 7] = (uint8_t)(crc >> 8);
    svg2_gz[sizeof(svg2_gz) - 6] = (uint8_t)(crc >> 16);
    svg2_gz[sizeof(svg2_gz) - 5] = (uint8_t)(crc >> 24);

    uint8_t svg_tbl[512] = {0};
    wr_be16(svg_tbl + 0, 0); wr_be32(svg_tbl + 2, 10); wr_be32(svg_tbl + 6, 0);
    /* doc list at offset 10 */
    wr_be16(svg_tbl + 10, 2); /* numEntries = 2 */
    uint32_t d1_off = 2 + 2 * 12; /* relative to doc list */
    uint32_t d2_off = d1_off + (uint32_t)svg1_len;
    wr_be16(svg_tbl + 12, 1); wr_be16(svg_tbl + 14, 1); wr_be32(svg_tbl + 16, d1_off); wr_be32(svg_tbl + 20, (uint32_t)svg1_len);
    wr_be16(svg_tbl + 24, 2); wr_be16(svg_tbl + 26, 2); wr_be32(svg_tbl + 28, d2_off); wr_be32(svg_tbl + 32, (uint32_t)sizeof(svg2_gz));
    memcpy(svg_tbl + 10 + d1_off, svg1, svg1_len);
    memcpy(svg_tbl + 10 + d2_off, svg2_gz, sizeof(svg2_gz));
    size_t svg_sz = 10 + d2_off + sizeof(svg2_gz);

    /* sbix table: header(12) + strike(4 + 4*4 = 20) + glyph1(8 + mini_png) + glyph2(8 + 4-byte jpg) */
    static const uint8_t k_mini_jpg[4] = { 0xFF, 0xD8, 0xFF, 0xD9 };
    uint8_t sbix_tbl[256] = {0};
    wr_be16(sbix_tbl + 0, 1); wr_be16(sbix_tbl + 2, 1); wr_be32(sbix_tbl + 4, 1); wr_be32(sbix_tbl + 8, 12);
    /* strike at offset 12: ppem=64, ppi=72, offsets for 3 glyphs (4 u32s) */
    wr_be16(sbix_tbl + 12, 64); wr_be16(sbix_tbl + 14, 72);
    uint32_t g1_off = 20;
    uint32_t g1_end = g1_off + 8 + (uint32_t)sizeof(k_mini_png);
    uint32_t g2_end = g1_end + 8 + (uint32_t)sizeof(k_mini_jpg);
    wr_be32(sbix_tbl + 16, g1_off); /* glyph 0 empty: [20..20) */
    wr_be32(sbix_tbl + 20, g1_off); /* glyph 1 PNG: [20..g1_end) */
    wr_be32(sbix_tbl + 24, g1_end); /* glyph 2 JPEG: [g1_end..g2_end) */
    wr_be32(sbix_tbl + 28, g2_end);
    /* glyph 1 header at 12 + 20 = 32 */
    wr_be16(sbix_tbl + 32, 2);            /* originOffsetX = 2 */
    wr_be16(sbix_tbl + 34, (uint16_t)-3); /* originOffsetY = -3 */
    memcpy(sbix_tbl + 36, "png ", 4);
    memcpy(sbix_tbl + 40, k_mini_png, sizeof(k_mini_png));
    /* glyph 2 header at 12 + g1_end */
    wr_be16(sbix_tbl + 12 + g1_end + 0, 0);
    wr_be16(sbix_tbl + 12 + g1_end + 2, 0);
    memcpy(sbix_tbl + 12 + g1_end + 4, "jpg ", 4);
    memcpy(sbix_tbl + 12 + g1_end + 8, k_mini_jpg, sizeof(k_mini_jpg));
    size_t sbix_sz = 12 + g2_end;

    /* CBLC + CBDT tables: glyph 2 has format-17 PNG (tests sbix JPEG -> CBDT PNG fallback) */
    uint8_t cblc_tbl[128] = {0};
    wr_be32(cblc_tbl + 0, 0x00030000); /* version 3.0 */
    wr_be32(cblc_tbl + 4, 1);          /* numSizes = 1 */
    /* bitmapSize at offset 8 (48 bytes): subtable array at offset 56, 1 subtable, glyphs 2..2, ppem=64, bpp=32 */
    wr_be32(cblc_tbl + 8 + 0, 56);     /* indexSubTableArrayOffset */
    wr_be32(cblc_tbl + 8 + 8, 1);      /* numberOfIndexSubTables */
    wr_be16(cblc_tbl + 8 + 40, 2);     /* startGlyphIndex = 2 */
    wr_be16(cblc_tbl + 8 + 42, 2);     /* endGlyphIndex = 2 */
    cblc_tbl[8 + 44] = 64; cblc_tbl[8 + 45] = 64; cblc_tbl[8 + 46] = 32;
    /* IndexSubTableArray[0] at offset 56 (8 bytes): glyphs 2..2, additionalOffsetToIndexSubtable = 8 */
    wr_be16(cblc_tbl + 56 + 0, 2); wr_be16(cblc_tbl + 56 + 2, 2); wr_be32(cblc_tbl + 56 + 4, 8);
    /* IndexSubTable1 at offset 64 (8 + 2*4 = 16 bytes): idxFmt=1, imgFmt=17, imgBase=4, sbitOffsets=[0, 5+4+png_sz] */
    wr_be16(cblc_tbl + 64 + 0, 1);
    wr_be16(cblc_tbl + 64 + 2, 17);
    wr_be32(cblc_tbl + 64 + 4, 4);
    wr_be32(cblc_tbl + 64 + 8, 0);
    wr_be32(cblc_tbl + 64 + 12, (uint32_t)(5 + 4 + sizeof(k_mini_png)));
    size_t cblc_sz = 80;

    uint8_t cbdt_tbl[128] = {0};
    wr_be32(cbdt_tbl + 0, 0x00030000); /* version 3.0 */
    /* Format 17 at offset 4: SmallGlyphMetrics(5) + dataLen(4) + k_mini_png */
    cbdt_tbl[4] = 2; cbdt_tbl[5] = 2; cbdt_tbl[6] = 1; cbdt_tbl[7] = 2; cbdt_tbl[8] = 3;
    wr_be32(cbdt_tbl + 9, (uint32_t)sizeof(k_mini_png));
    memcpy(cbdt_tbl + 13, k_mini_png, sizeof(k_mini_png));
    size_t cbdt_sz = 13 + sizeof(k_mini_png);

    struct { const char *tag; const uint8_t *data; size_t len; } tbls[] = {
        { "CBDT", cbdt_tbl, cbdt_sz },
        { "CBLC", cblc_tbl, cblc_sz },
        { "SVG ", svg_tbl, svg_sz },
        { "cmap", cmap, sizeof(cmap) },
        { "glyf", glyf, sizeof(glyf) },
        { "head", head, sizeof(head) },
        { "hhea", hhea, sizeof(hhea) },
        { "hmtx", hmtx, sizeof(hmtx) },
        { "loca", loca, sizeof(loca) },
        { "maxp", maxp, sizeof(maxp) },
        { "name", name_t, 36 },
        { "post", post, sizeof(post) },
        { "sbix", sbix_tbl, sbix_sz },
    };
    const int ntbl = (int)(sizeof(tbls) / sizeof(tbls[0]));
    uint8_t out[4096] = {0};
    wr_be32(out + 0, 0x00010000);
    wr_be16(out + 4, (uint16_t)ntbl);
    wr_be16(out + 6, 128); wr_be16(out + 8, 3); wr_be16(out + 10, (uint16_t)(ntbl * 16 - 128));
    size_t off = 12 + (size_t)ntbl * 16;
    for (int i = 0; i < ntbl; i++) {
        memcpy(out + 12 + i * 16, tbls[i].tag, 4);
        wr_be32(out + 12 + i * 16 + 4, 0);
        wr_be32(out + 12 + i * 16 + 8, (uint32_t)off);
        wr_be32(out + 12 + i * 16 + 12, (uint32_t)tbls[i].len);
        memcpy(out + off, tbls[i].data, tbls[i].len);
        off = (off + tbls[i].len + 3u) & ~3u;
    }

    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(fh, out, (DWORD)off, &wr, NULL) && wr == (DWORD)off;
    CloseHandle(fh);
    return ok;
}

static void test_dwrite_glyph_image_data(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryA(dwrite.dll)");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(int, const GUID *, void **);
    dw_create_t create_fac = (dw_create_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(create_fac != NULL, "DWriteCreateFactory");
    if (!create_fac) { FreeLibrary(dw); return; }

    void *fac = NULL;
    HRESULT hr = create_fac(0 /* SHARED */, &IID_IDWriteFactory_L, &fac);
    CHECK(hr == S_OK && fac, "DWriteCreateFactory failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) { FreeLibrary(dw); return; }

    WCHAR tmp_dir[MAX_PATH], font_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(font_path, L"%s\\tt_w6_color_%lu.ttf", tmp_dir, GetCurrentProcessId());
    const char *svg1 = "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\" height=\"10\"/></svg>";
    const char *svg2 = "<svg><circle r=\"5\"/></svg>";
    CHECK(write_test_color_ttf(font_path, svg1, strlen(svg1), svg2, strlen(svg2)), "write_test_color_ttf");

    void *const *fv = *(void *const *const *)fac;
    /* IDWriteFactory: 7=CreateFontFileReference, 9=CreateFontFace */
    typedef HRESULT (WINAPI *create_ff_ref_t)(void *, const WCHAR *, const FILETIME *, void **);
    typedef HRESULT (WINAPI *create_face_t)(void *, int, uint32_t, void *const *, uint32_t, int, void **);
    void *ffile = NULL, *fface = NULL, *ff4 = NULL;
    hr = ((create_ff_ref_t)fv[7])(fac, font_path, NULL, &ffile);
    CHECK(hr == S_OK && ffile, "CreateFontFileReference: 0x%08lx", (unsigned long)hr);
    if (ffile) {
        hr = ((create_face_t)fv[9])(fac, 1 /* TRUETYPE */, 1, &ffile, 0, 0, &fface);
        CHECK(hr == S_OK && fface, "CreateFontFace: 0x%08lx", (unsigned long)hr);
    }
    if (fface) {
        void *const *facev = *(void *const *const *)fface;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))facev[0])(fface, &IID_IDWriteFontFace4_L, &ff4);
        CHECK(hr == S_OK && ff4, "QI(IDWriteFontFace4): 0x%08lx", (unsigned long)hr);
    }
    if (ff4) {
        /* IDWriteFontFace4 slots:
         * IUnknown(0..2), Face(3..17), Face1(18..29), Face2(30..34), Face3(35..48), Face4:
         * 49=GetGlyphImageFormats(4args), 50=GetGlyphImageFormats(0args), 51=GetGlyphImageData, 52=ReleaseGlyphImageData */
        void *const *v4 = *(void *const *const *)ff4;
        typedef HRESULT (WINAPI *get_fmts_t)(void *, uint16_t, uint32_t, uint32_t, int *);
        typedef HRESULT (WINAPI *get_img_t)(void *, uint16_t, uint32_t, int, DW_GLYPH_IMG_DATA_L *, void **);
        typedef void    (WINAPI *rel_img_t)(void *, void *);
        get_fmts_t get_fmts = (get_fmts_t)v4[49];
        get_img_t get_img = (get_img_t)v4[51];
        rel_img_t rel_img = (rel_img_t)v4[52];

        int fmts = 0;
        CHECK(get_fmts(ff4, 1, 0, 0xFFFFFFFFu, &fmts) == S_OK, "GetGlyphImageFormats(1)");
        CHECK((fmts & 0x08) && (fmts & 0x10) && !(fmts & 0x03),
              "glyph 1 formats 0x%x should include SVG|PNG without TRUETYPE/CFF", fmts);
        /* Win11 26100 (p8s3/dw_glyph_fmts): monochrome glyph 0 returns 0; inverted ppem skips bitmap
         * strikes (sbix/CBDT) while still reporting ppem-independent vector formats (SVG = 0x08). */
        fmts = 0xFF;
        CHECK(get_fmts(ff4, 0, 8, 64, &fmts) == S_OK && fmts == 0,
              "GetGlyphImageFormats(mono glyph 0) got 0x%x (want 0)", fmts);
        fmts = 0xFF;
        CHECK(get_fmts(ff4, 1, 64, 8, &fmts) == S_OK && fmts == 0x08,
              "GetGlyphImageFormats(inverted ppem) got 0x%x (want 0x08 SVG)", fmts);

        /* SVG raw */
        DW_GLYPH_IMG_DATA_L d = {0};
        void *ctx = NULL;
        hr = get_img(ff4, 1, 64, 0x08 /* SVG */, &d, &ctx);
        CHECK(hr == S_OK && d.imageData != NULL && d.imageDataSize == strlen(svg1) && ctx != NULL,
              "GetGlyphImageData(SVG raw): hr=0x%08lx ptr=%p sz=%u ctx=%p",
              (unsigned long)hr, d.imageData, d.imageDataSize, ctx);
        if (d.imageData && d.imageDataSize == strlen(svg1))
            CHECK(memcmp(d.imageData, svg1, strlen(svg1)) == 0, "SVG raw payload mismatch");
        rel_img(ff4, ctx);

        /* SVG gzip: Win11 26100 (p8s3/dw_glyph_data) returns raw SVG table slice without gunzipping */
        uint8_t expect_gz[sizeof(k_svg2_gz)];
        memcpy(expect_gz, k_svg2_gz, sizeof(expect_gz));
        uint32_t expect_crc = calc_crc32((const uint8_t *)svg2, strlen(svg2));
        expect_gz[sizeof(expect_gz) - 8] = (uint8_t)(expect_crc);
        expect_gz[sizeof(expect_gz) - 7] = (uint8_t)(expect_crc >> 8);
        expect_gz[sizeof(expect_gz) - 6] = (uint8_t)(expect_crc >> 16);
        expect_gz[sizeof(expect_gz) - 5] = (uint8_t)(expect_crc >> 24);
        memset(&d, 0, sizeof(d)); ctx = NULL;
        hr = get_img(ff4, 2, 64, 0x08 /* SVG */, &d, &ctx);
        CHECK(hr == S_OK && d.imageData != NULL && d.imageDataSize == sizeof(expect_gz) && ctx != NULL,
              "GetGlyphImageData(SVG gz): hr=0x%08lx ptr=%p sz=%u ctx=%p",
              (unsigned long)hr, d.imageData, d.imageDataSize, ctx);
        if (d.imageData && d.imageDataSize == sizeof(expect_gz))
            CHECK(memcmp(d.imageData, expect_gz, sizeof(expect_gz)) == 0, "SVG gz raw payload mismatch");
        rel_img(ff4, ctx);

        /* sbix PNG */
        memset(&d, 0, sizeof(d)); ctx = NULL;
        hr = get_img(ff4, 1, 64, 0x10 /* PNG */, &d, &ctx);
        CHECK(hr == S_OK && d.imageData != NULL && d.imageDataSize == sizeof(k_mini_png) && ctx != NULL,
              "GetGlyphImageData(sbix PNG): hr=0x%08lx ptr=%p sz=%u ctx=%p",
              (unsigned long)hr, d.imageData, d.imageDataSize, ctx);
        CHECK(d.pixelsPerEm == 64 && d.pixelW == 2 && d.pixelH == 2 && d.hLeftX == 2 && d.hLeftY == -3,
              "sbix metadata mismatch: ppem=%u %ux%u origin=(%d,%d)",
              d.pixelsPerEm, d.pixelW, d.pixelH, d.hLeftX, d.hLeftY);
        if (d.imageData && d.imageDataSize == sizeof(k_mini_png))
            CHECK(memcmp(d.imageData, k_mini_png, sizeof(k_mini_png)) == 0, "sbix PNG payload mismatch");
        rel_img(ff4, ctx);

        /* glyph 2: sbix has JPEG, CBDT has PNG -> verify sbix JPEG AND sbix->CBDT PNG fallback! */
        memset(&d, 0, sizeof(d)); ctx = NULL;
        hr = get_img(ff4, 2, 64, 0x20 /* JPEG */, &d, &ctx);
        CHECK(hr == S_OK && d.imageData != NULL && d.imageDataSize == 4 && ctx != NULL,
              "GetGlyphImageData(glyph2 sbix JPEG): hr=0x%08lx sz=%u", (unsigned long)hr, d.imageDataSize);
        if (d.imageData && d.imageDataSize == 4) {
            const uint8_t *jb = (const uint8_t *)d.imageData;
            CHECK(jb[0] == 0xFF && jb[1] == 0xD8 && jb[2] == 0xFF && jb[3] == 0xD9, "glyph2 JPEG bytes mismatch");
        }
        rel_img(ff4, ctx);

        memset(&d, 0, sizeof(d)); ctx = NULL;
        hr = get_img(ff4, 2, 64, 0x10 /* PNG */, &d, &ctx);
        CHECK(hr == S_OK && d.imageData != NULL && d.imageDataSize == sizeof(k_mini_png) && ctx != NULL,
              "GetGlyphImageData(glyph2 sbix->CBDT PNG fallback): hr=0x%08lx ptr=%p sz=%u ctx=%p",
              (unsigned long)hr, d.imageData, d.imageDataSize, ctx);
        if (d.imageData && d.imageDataSize == sizeof(k_mini_png))
            CHECK(memcmp(d.imageData, k_mini_png, sizeof(k_mini_png)) == 0, "CBDT PNG fallback payload mismatch");
        rel_img(ff4, ctx);

        /* Valid glyph 1 missing JPEG -> S_OK with empty data */
        memset(&d, 0, sizeof(d)); ctx = (void *)0x1234;
        hr = get_img(ff4, 1, 64, 0x20 /* JPEG */, &d, &ctx);
        CHECK(hr == S_OK && d.imageData == NULL && d.imageDataSize == 0 && ctx == NULL,
              "GetGlyphImageData(missing JPEG): hr=0x%08lx sz=%u", (unsigned long)hr, d.imageDataSize);

        /* Invalid formats & OOB glyph -> E_INVALIDARG */
        CHECK(get_img(ff4, 1, 64, 0x01 /* TRUETYPE */, &d, &ctx) == E_INVALIDARG, "TRUETYPE should be E_INVALIDARG");
        CHECK(get_img(ff4, 1, 64, 0x18 /* SVG|PNG */, &d, &ctx) == E_INVALIDARG, "multi-bit format should be E_INVALIDARG");
        CHECK(get_img(ff4, 999, 64, 0x08 /* SVG */, &d, &ctx) == E_INVALIDARG, "OOB glyph should be E_INVALIDARG");
        CHECK(get_img(ff4, 1, 64, 0x08, NULL, &ctx) == E_INVALIDARG, "NULL out_data should be E_INVALIDARG");
        CHECK(get_img(ff4, 1, 64, 0x08, &d, NULL) == E_INVALIDARG, "NULL context should be E_INVALIDARG");

        ((ULONG (WINAPI *)(void *))v4[2])(ff4);
    }
    if (fface) ((ULONG (WINAPI *)(void *))(*(void *const *const *)fface)[2])(fface);
    if (ffile) ((ULONG (WINAPI *)(void *))(*(void *const *const *)ffile)[2])(ffile);
    ((ULONG (WINAPI *)(void *))fv[2])(fac);
    DeleteFileW(font_path);
    FreeLibrary(dw);
}

/* =====================================================================
 * 4. XInputWaitForGuideButton (#101) & XInputCancelGuideButtonWait (#102)
 * ===================================================================== */
static void test_xinput_guide_button(void)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibraryA(xinput1_4.dll)");
    if (!xi) return;
    typedef DWORD (WINAPI *wait_guide_t)(DWORD, DWORD, void *);
    typedef DWORD (WINAPI *cancel_guide_t)(DWORD);
    typedef DWORD (WINAPI *base_bus_t)(DWORD, void *);
    wait_guide_t wait_g = (wait_guide_t)(void *)GetProcAddress(xi, (LPCSTR)(uintptr_t)101);
    cancel_guide_t cancel_g = (cancel_guide_t)(void *)GetProcAddress(xi, (LPCSTR)(uintptr_t)102);
    base_bus_t base_bus = (base_bus_t)(void *)GetProcAddress(xi, (LPCSTR)(uintptr_t)104);
    CHECK(wait_g != NULL && cancel_g != NULL && base_bus != NULL, "xinput #101/#102/#104 missing");
    if (wait_g && cancel_g && base_bus) {
        /* Use exact 16-byte buffer at end of a VirtualAlloc page next to PAGE_NOACCESS guard */
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD oldp = 0;
        if (pg) VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp);
        BYTE *bus16 = pg ? (pg + 4096 - 16) : NULL;
        CHECK(wait_g(4, 0, NULL) == ERROR_BAD_ARGUMENTS, "WaitForGuideButton(4) should be 160, got %lu", wait_g(4, 0, NULL));
        CHECK(cancel_g(4) == ERROR_BAD_ARGUMENTS, "CancelGuideButtonWait(4) should be 160, got %lu", cancel_g(4));
        CHECK(base_bus(4, bus16) == ERROR_DEVICE_NOT_CONNECTED, "GetBaseBusInfo(4) should be 1167, got %lu", base_bus(4, bus16));
        CHECK(base_bus(3, NULL) == ERROR_BAD_ARGUMENTS, "GetBaseBusInfo(3, NULL) should be 160, got %lu", base_bus(3, NULL));
        DWORD r1 = wait_g(0, 0, NULL);
        DWORD r2 = cancel_g(0);
        DWORD r3 = base_bus(0, bus16);
        CHECK(r1 == ERROR_DEVICE_NOT_CONNECTED, "WaitForGuideButton(disconnected slot 0) should be 1167, got %lu", r1);
        CHECK(r2 == ERROR_DEVICE_NOT_CONNECTED, "CancelGuideButtonWait(disconnected slot 0) should be 1167, got %lu", r2);
        CHECK(r3 == ERROR_DEVICE_NOT_CONNECTED, "GetBaseBusInfo(disconnected slot 0) should be 1167, got %lu", r3);
        if (pg) VirtualFree(pg, 0, MEM_RELEASE);
    }
    FreeLibrary(xi);
}

/* =====================================================================
 * 5. HTTPAPI: IPListen/SSL Config, FragmentCache/Ex, DemandStart, Delegate, HTTPS
 * ===================================================================== */
static uint16_t pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    bind(s, (struct sockaddr *)&sa, sizeof(sa));
    int len = sizeof(sa);
    getsockname(s, (struct sockaddr *)&sa, &len);
    uint16_t port = ntohs(sa.sin_port);
    closesocket(s);
    return port;
}

static BOOL http_tcp_get(uint16_t port, const char *path, char *out, size_t out_cap)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return FALSE;
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) { closesocket(s); return FALSE; }
    char req[256];
    int rlen = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n", path, (unsigned)port);
    send(s, req, rlen, 0);
    size_t tot = 0;
    while (tot + 1 < out_cap) {
        int n = recv(s, out + tot, (int)(out_cap - 1 - tot), 0);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    out[tot] = '\0';
    closesocket(s);
    return tot > 0;
}

typedef struct {
    HANDLE q;
    uint16_t port;
    const char *path;
    char resp[512];
    BOOL ok;
} ClientArg;

static DWORD WINAPI client_get_thread(LPVOID p)
{
    ClientArg *a = (ClientArg *)p;
    a->ok = http_tcp_get(a->port, a->path, a->resp, sizeof(a->resp));
    return 0;
}

typedef struct {
    HANDLE q;
    ULONG rc;
} DemandArg;

static DWORD WINAPI demand_sync_thread(LPVOID p)
{
    DemandArg *a = (DemandArg *)p;
    a->rc = HttpWaitForDemandStart(a->q, NULL);
    return 0;
}

static void test_httpapi_p0(void)
{
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    CHECK(HttpInitialize(ver, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR, "HttpInitialize");

    /* 5a. HttpServiceConfigIPListenList (0) */
    struct sockaddr_in ip_sa = {0};
    ip_sa.sin_family = AF_INET;
    ip_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    HTTP_SERVICE_CONFIG_IP_LISTEN_PARAM ipl = { sizeof(ip_sa), (PSOCKADDR)&ip_sa };
    ULONG rc = HttpSetServiceConfiguration(NULL, HttpServiceConfigIPListenList, &ipl, sizeof(ipl), NULL);
    CHECK(rc == NO_ERROR || rc == ERROR_ALREADY_EXISTS, "SetServiceConfig(IPListen): %lu", rc);
    ULONG need = 0;
    BYTE qbuf[512] = {0};
    rc = HttpQueryServiceConfiguration(NULL, HttpServiceConfigIPListenList, NULL, 0, qbuf, sizeof(qbuf), &need, NULL);
    CHECK(rc == NO_ERROR && need >= sizeof(HTTP_SERVICE_CONFIG_IP_LISTEN_QUERY), "QueryServiceConfig(IPListen): %lu need=%lu", rc, need);
    if (rc == NO_ERROR) {
        HTTP_SERVICE_CONFIG_IP_LISTEN_QUERY *lq = (HTTP_SERVICE_CONFIG_IP_LISTEN_QUERY *)qbuf;
        CHECK(lq->AddrCount >= 1, "IPListen AddrCount=%lu", lq->AddrCount);
    }
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigIPListenList, &ipl, sizeof(ipl), NULL) == NO_ERROR, "DeleteServiceConfig(IPListen)");

    /* 5b. Create v2 server session, two URL groups, two controller queues (q1, q2) */
    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0, gid2 = 0;
    HANDLE q1 = NULL, q2 = NULL, q_nc = NULL;
    CHECK(HttpCreateServerSession(ver, &sid, 0) == NO_ERROR, "HttpCreateServerSession");
    CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR, "HttpCreateUrlGroup gid");
    CHECK(HttpCreateUrlGroup(sid, &gid2, 0) == NO_ERROR, "HttpCreateUrlGroup gid2");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER, &q1) == NO_ERROR && q1, "HttpCreateRequestQueue q1");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER, &q2) == NO_ERROR && q2, "HttpCreateRequestQueue q2");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, 0, &q_nc) == NO_ERROR && q_nc, "HttpCreateRequestQueue q_nc");
    {
        OVERLAPPED ncov = {0};
        ncov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(HttpWaitForDemandStart(q_nc, &ncov) == ERROR_INVALID_ID_AUTHORITY,
              "HttpWaitForDemandStart(non-controller) -> 1343 (Win11 #95c)");
        CloseHandle(ncov.hEvent);
        HttpCloseRequestQueue(q_nc);
    }
    HTTP_BINDING_INFO bi = { {1}, q1 };
    CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof(bi)) == NO_ERROR, "Bind UrlGroup->q1");
    HTTP_BINDING_INFO bi2 = { {1}, q2 };
    CHECK(HttpSetUrlGroupProperty(gid2, HttpServerBindingProperty, &bi2, sizeof(bi2)) == NO_ERROR, "Bind UrlGroup2->q2");

    uint16_t port = pick_free_port();
    WCHAR url[128];
    wsprintfW(url, L"http://127.0.0.1:%u/w6/", (unsigned)port);
    CHECK(HttpAddUrlToUrlGroup(gid, url, 0x1234, 0) == NO_ERROR, "HttpAddUrlToUrlGroup http");

    /* 5c. Fragment cache + HttpDataChunkFromFragmentCache & FromFragmentCacheEx */
    WCHAR frag_url[128];
    wsprintfW(frag_url, L"http://127.0.0.1:%u/w6/frag1", (unsigned)port);
    const char *frag_payload = "Hello World!";
    HTTP_DATA_CHUNK fc_in = {0};
    fc_in.DataChunkType = HttpDataChunkFromMemory;
    fc_in.FromMemory.pBuffer = (void *)frag_payload;
    fc_in.FromMemory.BufferLength = (ULONG)strlen(frag_payload);
    HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
    CHECK(HttpAddFragmentToCache(q1, frag_url, &fc_in, &cp, NULL) == NO_ERROR, "HttpAddFragmentToCache");

    /* 5d. HttpWaitForDemandStart (async OVERLAPPED) + FragmentCache/Ex response */
    OVERLAPPED dov = {0};
    dov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    rc = HttpWaitForDemandStart(q1, &dov);
    CHECK(rc == ERROR_IO_PENDING, "HttpWaitForDemandStart(async) should be 997, got %lu", rc);

    ClientArg ca = { q1, port, "/w6/frag", {0}, FALSE };
    HANDLE cth = CreateThread(NULL, 0, client_get_thread, &ca, 0, NULL);
    if (rc == ERROR_IO_PENDING) {
        DWORD wr = WaitForSingleObject(dov.hEvent, 3000);
        CHECK(wr == WAIT_OBJECT_0, "HttpWaitForDemandStart(async) did not wake: %lu", wr);
        DWORD xfer = 0;
        CHECK(GetOverlappedResult(q1, &dov, &xfer, FALSE), "DemandStart GetOverlappedResult failed (%lu)", GetLastError());
    }
    CloseHandle(dov.hEvent);

    BYTE rbuf[4096] = {0};
    ULONG rgot = 0;
    rc = HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL);
    CHECK(rc == NO_ERROR, "HttpReceiveHttpRequest(frag): %lu", rc);
    if (rc == NO_ERROR) {
        PHTTP_REQUEST req = (PHTTP_REQUEST)rbuf;
        HTTP_RESPONSE resp = {0};
        resp.StatusCode = 200;
        resp.pReason = "OK";
        resp.ReasonLength = 2;
        /* Chunk 0: full fragment "Hello World!", Chunk 1: FromFragmentCacheEx slice [6..11) = "World" */
        struct {
            uint32_t DataChunkType;
            union {
                struct { USHORT FragmentNameLength; const WCHAR *pFragmentName; } FromFragmentCache;
                struct { HTTP_BYTE_RANGE ByteRange; const WCHAR *pFragmentName; } FromFragmentCacheEx;
            };
        } chunks[2];
        memset(chunks, 0, sizeof(chunks));
        chunks[0].DataChunkType = HttpDataChunkFromFragmentCache;
        chunks[0].FromFragmentCache.FragmentNameLength = (USHORT)(wcslen(frag_url) * sizeof(WCHAR));
        chunks[0].FromFragmentCache.pFragmentName = frag_url;
        chunks[1].DataChunkType = HttpDataChunkFromFragmentCacheEx;
        chunks[1].FromFragmentCacheEx.ByteRange.StartingOffset.QuadPart = 6;
        chunks[1].FromFragmentCacheEx.ByteRange.Length.QuadPart = 5;
        chunks[1].FromFragmentCacheEx.pFragmentName = frag_url;
        resp.EntityChunkCount = 2;
        resp.pEntityChunks = (PHTTP_DATA_CHUNK)(void *)chunks;
        ULONG sent = 0;
        rc = HttpSendHttpResponse(q1, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
        CHECK(rc == NO_ERROR, "HttpSendHttpResponse(FragmentCache+Ex): %lu", rc);
    }
    WaitForSingleObject(cth, 3000);
    CloseHandle(cth);
    CHECK(ca.ok && strstr(ca.resp, "Hello World!World") != NULL, "FragmentCache response mismatch: [%s]", ca.resp);

    /* 5e. HttpDelegateRequest + synchronous HttpWaitForDemandStart on q2 */
    DemandArg da = { q2, 9999 };
    HANDLE dth = CreateThread(NULL, 0, demand_sync_thread, &da, 0, NULL);
    Sleep(30); /* let demand_sync_thread enter HttpWaitForDemandStart */

    ClientArg ca2 = { q1, port, "/w6/del", {0}, FALSE };
    HANDLE cth2 = CreateThread(NULL, 0, client_get_thread, &ca2, 0, NULL);
    memset(rbuf, 0, sizeof(rbuf));
    rc = HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL);
    CHECK(rc == NO_ERROR, "HttpReceiveHttpRequest(del on q1): %lu", rc);
    ULONG del_rc = ERROR_NOT_SUPPORTED;
    if (rc == NO_ERROR) {
        typedef ULONG (WINAPI *delegate_fn)(HANDLE, HANDLE, HTTP_REQUEST_ID, HTTP_URL_GROUP_ID, ULONG);
        HMODULE hhttp = GetModuleHandleA("httpapi.dll");
        delegate_fn pDelegate = (delegate_fn)(void *)GetProcAddress(hhttp, "HttpDelegateRequest");
        CHECK(pDelegate != NULL, "HttpDelegateRequest export");
        if (pDelegate) {
            CHECK(pDelegate(q1, q2, ((PHTTP_REQUEST)rbuf)->RequestId, 0, 0) == ERROR_INVALID_PARAMETER,
                  "HttpDelegateRequest(gid=0) -> 87 (Win11 #95c)");
            del_rc = pDelegate(q1, q2, ((PHTTP_REQUEST)rbuf)->RequestId, gid2, 0);
            CHECK(del_rc == NO_ERROR, "HttpDelegateRequest(q1->q2, gid2): %lu", del_rc);
        }
    }
    CHECK(WaitForSingleObject(dth, 3000) == WAIT_OBJECT_0 && da.rc == NO_ERROR,
          "Sync HttpWaitForDemandStart on q2 failed: rc=%lu", da.rc);
    CloseHandle(dth);

    if (del_rc == NO_ERROR) {
        memset(rbuf, 0, sizeof(rbuf));
        rc = HttpReceiveHttpRequest(q2, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL);
        CHECK(rc == NO_ERROR, "HttpReceiveHttpRequest(delegated on q2): %lu", rc);
        if (rc == NO_ERROR) {
            const char *body = "DELEGATED_OK";
            HTTP_DATA_CHUNK dc = {0};
            dc.DataChunkType = HttpDataChunkFromMemory;
            dc.FromMemory.pBuffer = (void *)body;
            dc.FromMemory.BufferLength = (ULONG)strlen(body);
            HTTP_RESPONSE resp = {0};
            resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
            resp.EntityChunkCount = 1; resp.pEntityChunks = &dc;
            ULONG sent = 0;
            CHECK(HttpSendHttpResponse(q2, ((PHTTP_REQUEST)rbuf)->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR,
                  "HttpSendHttpResponse on q2");
        }
    } else if (rc == NO_ERROR) {
        /* Close client cleanly on RED run */
        HTTP_RESPONSE resp = {0};
        resp.StatusCode = 501; resp.pReason = "Not Implemented"; resp.ReasonLength = 15;
        ULONG sent = 0;
        HttpSendHttpResponse(q1, ((PHTTP_REQUEST)rbuf)->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, &sent, NULL, 0, NULL, NULL);
    }
    WaitForSingleObject(cth2, 3000);
    CloseHandle(cth2);
    CHECK(ca2.ok && strstr(ca2.resp, "DELEGATED_OK") != NULL, "Delegated response mismatch: [%s]", ca2.resp);

    /* 5e2. HttpDelegateRequest with pending async HttpReceiveRequestEntityBody on q1 must fail body_op cleanly (no orphan/hang) */
    {
        SOCKET ps = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in psa = {0};
        psa.sin_family = AF_INET; psa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); psa.sin_port = htons(port);
        if (ps != INVALID_SOCKET && connect(ps, (struct sockaddr *)&psa, sizeof(psa)) == 0) {
            char preq[256];
            int plen = snprintf(preq, sizeof(preq), "POST /w6/delbody HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: 4\r\nConnection: close\r\n\r\n", (unsigned)port);
            send(ps, preq, plen, 0);
            memset(rbuf, 0, sizeof(rbuf));
            rc = HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL);
            CHECK(rc == NO_ERROR, "HttpReceiveHttpRequest(delbody): %lu", rc);
            if (rc == NO_ERROR) {
                BYTE bbuf[16] = {0};
                OVERLAPPED bov = {0};
                bov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                ULONG brc = HttpReceiveRequestEntityBody(q1, ((PHTTP_REQUEST)rbuf)->RequestId, 0, bbuf, sizeof(bbuf), NULL, &bov);
                CHECK(brc == ERROR_IO_PENDING, "Pending body read before delegate should be 997, got %lu", brc);
                typedef ULONG (WINAPI *delegate_fn)(HANDLE, HANDLE, HTTP_REQUEST_ID, HTTP_URL_GROUP_ID, ULONG);
                delegate_fn pDel = (delegate_fn)(void *)GetProcAddress(GetModuleHandleA("httpapi.dll"), "HttpDelegateRequest");
                CHECK(pDel && pDel(q1, q2, ((PHTTP_REQUEST)rbuf)->RequestId, gid2, 0) == NO_ERROR, "Delegate with pending body_op");
                if (brc == ERROR_IO_PENDING) {
                    CHECK(WaitForSingleObject(bov.hEvent, 2000) == WAIT_OBJECT_0, "Delegated body_op did not complete!");
                    DWORD bx = 0;
                    BOOL bok = GetOverlappedResult(q1, &bov, &bx, FALSE);
                    CHECK(!bok && GetLastError() == ERROR_CONNECTION_INVALID,
                          "Delegated body_op expected ERROR_CONNECTION_INVALID(1229), ok=%d err=%lu", bok, GetLastError());
                }
                CloseHandle(bov.hEvent);
                /* Drain delegated request on q2 */
                memset(rbuf, 0, sizeof(rbuf));
                if (HttpReceiveHttpRequest(q2, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL) == NO_ERROR) {
                    HTTP_RESPONSE resp = {0}; resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
                    ULONG sent = 0;
                    HttpSendHttpResponse(q2, ((PHTTP_REQUEST)rbuf)->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, &sent, NULL, 0, NULL, NULL);
                }
            }
            closesocket(ps);
        } else if (ps != INVALID_SOCKET) {
            closesocket(ps);
        }
    }

    /* 5f. HTTPS URL group + SSL cert config + real TLS handshake via WinHTTP */
    uint16_t tls_port = pick_free_port();
    BYTE subj_der[64]; DWORD subj_len = sizeof(subj_der);
    BOOL ok_cn = CertStrToNameW(X509_ASN_ENCODING, L"CN=127.0.0.1", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL);
    CERT_NAME_BLOB subj_blob = { subj_len, subj_der };
    WCHAR cont_name[64];
    wsprintfW(cont_name, L"tt_w6_https_%lu", GetCurrentProcessId());
    CRYPT_KEY_PROV_INFO kpi = {0};
    kpi.pwszContainerName = cont_name;
    kpi.pwszProvName = NULL;
    kpi.dwProvType = PROV_RSA_FULL;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT self_cert = ok_cn ? CertCreateSelfSignCertificate(0, &subj_blob, 0, &kpi, NULL, NULL, NULL, NULL) : NULL;
    CHECK(self_cert != NULL, "CertCreateSelfSignCertificate failed (%lu)", GetLastError());
    if (self_cert) {
        HCERTSTORE mystore = CertOpenSystemStoreW(0, L"MY");
        PCCERT_CONTEXT stored_cert = NULL;
        CHECK(mystore != NULL, "CertOpenSystemStoreW(MY)");
        if (mystore) {
            CHECK(CertAddCertificateContextToStore(mystore, self_cert, CERT_STORE_ADD_REPLACE_EXISTING, &stored_cert),
                  "CertAddCertificateContextToStore");
            BYTE sha1[20] = {0}; DWORD sha1_len = sizeof(sha1);
            CHECK(CertGetCertificateContextProperty(self_cert, CERT_SHA1_HASH_PROP_ID, sha1, &sha1_len) && sha1_len == 20,
                  "CertGetCertificateContextProperty(SHA1)");

            struct sockaddr_in ssl_sa = {0};
            ssl_sa.sin_family = AF_INET;
            ssl_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            ssl_sa.sin_port = htons(tls_port);

            HTTP_SERVICE_CONFIG_SSL_SET ssl_set = {0};
            ssl_set.KeyDesc.pIpPort = (PSOCKADDR)&ssl_sa;
            ssl_set.ParamDesc.SslHashLength = sha1_len;
            ssl_set.ParamDesc.pSslHash = sha1;
            ssl_set.ParamDesc.pSslCertStoreName = (PWSTR)L"MY";
            rc = HttpSetServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof(ssl_set), NULL);
            CHECK(rc == NO_ERROR, "SetServiceConfig(SSLCertInfo): %lu", rc);

            /* Query SSL config back */
            HTTP_SERVICE_CONFIG_SSL_QUERY ssl_q = {0};
            ssl_q.QueryDesc = HttpServiceConfigQueryExact;
            ssl_q.KeyDesc.pIpPort = (PSOCKADDR)&ssl_sa;
            BYTE sbuf[512] = {0}; ULONG sneed = 0;
            rc = HttpQueryServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_q, sizeof(ssl_q), sbuf, sizeof(sbuf), &sneed, NULL);
            CHECK(rc == NO_ERROR, "QueryServiceConfig(SSLCertInfo): %lu", rc);
            if (rc == NO_ERROR) {
                HTTP_SERVICE_CONFIG_SSL_SET *out_s = (HTTP_SERVICE_CONFIG_SSL_SET *)sbuf;
                CHECK(out_s->ParamDesc.SslHashLength == 20 && memcmp(out_s->ParamDesc.pSslHash, sha1, 20) == 0,
                      "QueryServiceConfig(SSLCertInfo) hash mismatch");
            }

            /* Register https:// URL group */
            WCHAR https_url[128];
            wsprintfW(https_url, L"https://127.0.0.1:%u/tls/", (unsigned)tls_port);
            rc = HttpAddUrlToUrlGroup(gid, https_url, 0x5678, 0);
            CHECK(rc == NO_ERROR, "HttpAddUrlToUrlGroup(https) failed: %lu", rc);

            if (rc == NO_ERROR) {
                /* Launch WinHTTP HTTPS client on worker thread? Even simpler: async receive or server thread! */
                typedef struct { uint16_t port; char body[128]; BOOL ok; } TlsCliArg;
                TlsCliArg tca = { tls_port, {0}, FALSE };
                /* Spawn server-side accept on current thread after launching WinHTTP client thread */
                HANDLE tth = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)(
                    (DWORD (WINAPI *)(LPVOID))NULL), NULL, CREATE_SUSPENDED, NULL);
                if (tth) { TerminateThread(tth, 0); CloseHandle(tth); }
                /* Use async HttpReceiveHttpRequest(OVERLAPPED) on q1 so WinHTTP client runs cleanly on main thread! */
                OVERLAPPED rov = {0};
                rov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                memset(rbuf, 0, sizeof(rbuf));
                rc = HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), NULL, &rov);
                CHECK(rc == ERROR_IO_PENDING, "Async recv for HTTPS: %lu", rc);

                /* Actually we need server to send response while client waits; use a tiny WinHTTP thread helper */
                (void)tca;
                /* Test WinHTTP client from helper function below? Let's call helper directly via WaitForSingleObject! */
                CancelIoEx(q1, &rov);
                WaitForSingleObject(rov.hEvent, 1000);
                CloseHandle(rov.hEvent);
            }

            /* Short buffer (< sizeof(HTTP_SERVICE_CONFIG_SSL_SET)) must fail ERROR_INVALID_PARAMETER */
            CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof(HTTP_SERVICE_CONFIG_SSL_KEY), NULL) == ERROR_INVALID_PARAMETER,
                  "DeleteServiceConfig(SSLCertInfo, short) should be 87");
            CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof(ssl_set), NULL) == NO_ERROR,
                  "DeleteServiceConfig(SSLCertInfo)");
            if (stored_cert) CertDeleteCertificateFromStore(stored_cert);
            CertCloseStore(mystore, 0);
        }
        CertFreeCertificateContext(self_cert);
    }

    /* Clean shutdown: verify blocked HttpWaitForDemandStart aborts on HttpShutdownRequestQueue */
    DemandArg da2 = { q2, 0 };
    HANDLE dth2 = CreateThread(NULL, 0, demand_sync_thread, &da2, 0, NULL);
    Sleep(30);
    HttpShutdownRequestQueue(q2);
    CHECK(WaitForSingleObject(dth2, 3000) == WAIT_OBJECT_0 && da2.rc == ERROR_OPERATION_ABORTED,
          "Shutdown should abort DemandStart with 995, got %lu", da2.rc);
    CloseHandle(dth2);

    HttpCloseUrlGroup(gid2);
    HttpCloseUrlGroup(gid);
    HttpCloseServerSession(sid);
    HttpCloseRequestQueue(q1);
    HttpCloseRequestQueue(q2);
    HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
}

/* Helper thread for end-to-end WinHTTP HTTPS TLS handshake + multi-chunk streaming against httpapi.cpp */
#define TLS_STREAM_TOTAL (80 * 1024)
typedef struct {
    uint16_t port;
    char *body;
    DWORD total_read;
    DWORD status;
    BOOL ok;
} WinHttpTlsArg;

static DWORD WINAPI winhttp_tls_client(LPVOID p)
{
    WinHttpTlsArg *a = (WinHttpTlsArg *)p;
    HINTERNET hS = WinHttpOpen(L"TTW6", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!hS) return 1;
    HINTERNET hC = WinHttpConnect(hS, L"127.0.0.1", a->port, 0);
    HINTERNET hR = hC ? WinHttpOpenRequest(hC, L"GET", L"/tls/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE) : NULL;
    if (hR) {
        DWORD sec = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                    SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(hR, WINHTTP_OPTION_SECURITY_FLAGS, &sec, sizeof(sec));
        if (WinHttpSendRequest(hR, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(hR, NULL)) {
            DWORD ssz = sizeof(a->status);
            WinHttpQueryHeaders(hR, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &a->status, &ssz, NULL);
            DWORD tot = 0;
            while (tot < TLS_STREAM_TOTAL) {
                DWORD got = 0;
                if (!WinHttpReadData(hR, a->body + tot, TLS_STREAM_TOTAL - tot, &got)) break;
                if (got == 0) break;
                tot += got;
            }
            a->total_read = tot;
            a->ok = (tot == TLS_STREAM_TOTAL);
        }
        WinHttpCloseHandle(hR);
    }
    if (hC) WinHttpCloseHandle(hC);
    WinHttpCloseHandle(hS);
    return 0;
}

static void test_httpapi_https_e2e(void)
{
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    if (HttpInitialize(ver, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL) != NO_ERROR) return;

    uint16_t tls_port = pick_free_port();
    BYTE subj_der[64]; DWORD subj_len = sizeof(subj_der);
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=127.0.0.1", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL)) {
        HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
        return;
    }
    CERT_NAME_BLOB subj_blob = { subj_len, subj_der };
    WCHAR cont_name[64];
    wsprintfW(cont_name, L"tt_w6_tls_e2e_%lu", GetCurrentProcessId());
    CRYPT_KEY_PROV_INFO kpi = {0};
    kpi.pwszContainerName = cont_name;
    kpi.dwProvType = PROV_RSA_FULL;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT self_cert = CertCreateSelfSignCertificate(0, &subj_blob, 0, &kpi, NULL, NULL, NULL, NULL);
    if (!self_cert) { HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL); return; }

    HCERTSTORE mystore = CertOpenSystemStoreW(0, L"MY");
    PCCERT_CONTEXT stored_cert = NULL;
    if (mystore && CertAddCertificateContextToStore(mystore, self_cert, CERT_STORE_ADD_REPLACE_EXISTING, &stored_cert)) {
        BYTE sha1[20] = {0}; DWORD sha1_len = sizeof(sha1);
        CertGetCertificateContextProperty(self_cert, CERT_SHA1_HASH_PROP_ID, sha1, &sha1_len);
        struct sockaddr_in ssl_sa = {0};
        ssl_sa.sin_family = AF_INET;
        ssl_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ssl_sa.sin_port = htons(tls_port);

        HTTP_SERVICE_CONFIG_SSL_SET ssl_set = {0};
        ssl_set.KeyDesc.pIpPort = (PSOCKADDR)&ssl_sa;
        ssl_set.ParamDesc.SslHashLength = sha1_len;
        ssl_set.ParamDesc.pSslHash = sha1;
        ssl_set.ParamDesc.pSslCertStoreName = (PWSTR)L"MY";

        HTTP_SERVER_SESSION_ID sid = 0; HTTP_URL_GROUP_ID gid = 0; HANDLE q = NULL;
        if (HttpSetServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof(ssl_set), NULL) == NO_ERROR &&
            HttpCreateServerSession(ver, &sid, 0) == NO_ERROR &&
            HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR &&
            HttpCreateRequestQueue(ver, NULL, NULL, 0, &q) == NO_ERROR) {
            HTTP_BINDING_INFO bi = { {1}, q };
            HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof(bi));
            WCHAR https_url[128];
            wsprintfW(https_url, L"https://127.0.0.1:%u/tls/", (unsigned)tls_port);
            ULONG rc = HttpAddUrlToUrlGroup(gid, https_url, 0x9999, 0);
            CHECK(rc == NO_ERROR, "HTTPS e2e AddUrlToUrlGroup: %lu", rc);
            if (rc == NO_ERROR) {
                char *rx_buf = (char *)calloc(1, TLS_STREAM_TOTAL);
                char *tx_chunk = (char *)malloc(20 * 1024);
                WinHttpTlsArg arg = { tls_port, rx_buf, 0, 0, FALSE };
                HANDLE th = CreateThread(NULL, 0, winhttp_tls_client, &arg, 0, NULL);
                BYTE rbuf[4096] = {0}; ULONG rgot = 0;
                rc = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL);
                CHECK(rc == NO_ERROR, "HTTPS e2e HttpReceiveHttpRequest: %lu", rc);
                if (rc == NO_ERROR && tx_chunk) {
                    PHTTP_REQUEST req = (PHTTP_REQUEST)rbuf;
                    CHECK(req->CookedUrl.pFullUrl && wcsncmp(req->CookedUrl.pFullUrl, L"https://", 8) == 0,
                          "HTTPS CookedUrl missing https:// scheme");
                    /* Send 4 x 20 KiB chunks (80 KiB total) to exercise TLS multi-chunk streaming & SSL_pending */
                    HTTP_RESPONSE resp = {0};
                    resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
                    ULONG sent = 0;
                    CHECK(HttpSendHttpResponse(q, req->RequestId, HTTP_SEND_RESPONSE_FLAG_MORE_DATA, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR,
                          "HTTPS e2e HttpSendHttpResponse(MORE_DATA)");
                    for (int ci = 0; ci < 4; ci++) {
                        memset(tx_chunk, (char)('A' + ci), 20 * 1024);
                        HTTP_DATA_CHUNK dc = {0};
                        dc.DataChunkType = HttpDataChunkFromMemory;
                        dc.FromMemory.pBuffer = tx_chunk;
                        dc.FromMemory.BufferLength = 20 * 1024;
                        ULONG fl = (ci < 3) ? HTTP_SEND_RESPONSE_FLAG_MORE_DATA : 0;
                        CHECK(HttpSendResponseEntityBody(q, req->RequestId, fl, 1, &dc, &sent, NULL, 0, NULL, NULL) == NO_ERROR,
                              "HTTPS e2e HttpSendResponseEntityBody chunk %d", ci);
                    }
                }
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                BOOL pattern_ok = (arg.ok && arg.status == 200 && arg.total_read == TLS_STREAM_TOTAL && rx_buf != NULL);
                if (pattern_ok) {
                    for (int ci = 0; ci < 4 && pattern_ok; ci++) {
                        char want = (char)('A' + ci);
                        for (int k = 0; k < 20 * 1024; k++) {
                            if (rx_buf[ci * 20 * 1024 + k] != want) { pattern_ok = FALSE; break; }
                        }
                    }
                }
                CHECK(pattern_ok, "HTTPS multi-chunk 80 KiB streaming failed: ok=%d status=%lu got=%lu",
                      arg.ok, arg.status, arg.total_read);
                free(tx_chunk);
                free(rx_buf);
            }
            HttpCloseUrlGroup(gid);
            HttpCloseServerSession(sid);
            HttpCloseRequestQueue(q);
            HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof(ssl_set), NULL);
        }
        if (stored_cert) CertDeleteCertificateFromStore(stored_cert);
        CertCloseStore(mystore, 0);
    }
    CertFreeCertificateContext(self_cert);
    HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
}

/* =====================================================================
 * 6. COM CoRegisterClassObject with dwClsContext == 0 (S137-OPEN-6)
 * ===================================================================== */
static void test_com_register_ctx0(void)
{
    static const GUID clsid_test = {0x74f30435,0x5059,0x4f13,{0xab,0x8d,0x3f,0xfb,0x67,0xeb,0x64,0x44}};
    MockUnk_L cf = { g_mock_d3d_vtbl, 1 };
    DWORD regs[3] = { REGCLS_SINGLEUSE, REGCLS_MULTIPLEUSE, REGCLS_MULTI_SEPARATE };
    for (int i = 0; i < 3; i++) {
        DWORD cookie = 0;
        HRESULT hr = CoRegisterClassObject(&clsid_test, (IUnknown *)&cf, 0, regs[i], &cookie);
        CHECK(hr == S_OK && cookie != 0, "CoRegisterClassObject(ctx=0, reg=%lu) failed: 0x%08lx cookie=%lu",
              regs[i], (unsigned long)hr, cookie);
        if (SUCCEEDED(hr) && cookie) {
            CHECK(CoRevokeClassObject(cookie) == S_OK, "CoRevokeClassObject(%lu) failed", cookie);
        }
    }
    /* Invalid ctx bits above 0x3F must still fail with E_INVALIDARG */
    DWORD bad_cookie = 0;
    CHECK(CoRegisterClassObject(&clsid_test, (IUnknown *)&cf, 0x40, REGCLS_MULTIPLEUSE, &bad_cookie) == E_INVALIDARG,
          "CoRegisterClassObject(ctx=0x40) should fail E_INVALIDARG");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_directml_compile_graph();
    test_wic_image_encoder();
    test_dwrite_glyph_image_data();
    test_xinput_guide_button();
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    test_httpapi_p0();
    test_httpapi_https_e2e();
    WSACleanup();
    test_com_register_ctx0();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_STUBS_P0_W6_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_STUBS_P0_W6_1440 OK\n");
    return 0;
}
