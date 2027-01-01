/*
 * DirectML fallback-builtin implementation (DirectML.dll)
 *
 * Implements the Win11 DirectML COM surface:
 *   - DMLCreateDevice, DMLCreateDevice1, DMLCreateDeviceFromD3D12CommandQueue
 *   - IDMLObject, IDMLDevice, IDMLDevice1, IDMLDebugDevice
 *   - IDMLDeviceChild, IDMLPageable, IDMLOperator, IDMLDispatchable
 *   - IDMLCompiledOperator, IDMLOperatorInitializer, IDMLBindingTable, IDMLCommandRecorder
 *   - CheckFeatureSupport (TENSOR_DATA_TYPE_SUPPORT, FEATURE_LEVELS)
 *   - CPU compute execution for core ML operators (Identity/ScaleBias,
 *     ElementWise Add/Sub/Mul/Div/Clip, Activation Relu/Sigmoid/Tanh/Linear/LeakyRelu/Identity,
 *     Gemm, Reduce, Cast, ValueScale2D) on CPU-mappable D3D12 buffer bindings.
 *
 * Native game-shipped DirectML.dll takes precedence (fallback builtin in loader_builtin.cpp).
 * All guest COM invocations happen off-lock under tt::AppCall; all guest pointers are probed.
 */
#include "titania.h"
#define DML_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "com.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/live_com.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include <algorithm>
#include <cmath>
#include <limits>
#include <new>
#include <stdint.h>
#include <string.h>
#include <string>
#include <vector>

namespace tt_dml {

using UINT32 = uint32_t;
using INT32  = int32_t;
using UINT16 = uint16_t;
using INT16  = int16_t;
using UINT8  = uint8_t;
using INT8   = int8_t;

/* ---- HRESULTs & Constants ---- */

constexpr HRESULT DXGI_ERROR_NOT_FOUND_    = (HRESULT)0x887A0002u;
constexpr HRESULT DXGI_ERROR_MORE_DATA_    = (HRESULT)0x887A0003u;
constexpr HRESULT DXGI_ERROR_UNSUPPORTED_  = (HRESULT)0x887A0004u;

constexpr UINT32 DML_CREATE_DEVICE_FLAG_DEBUG = 0x1u;

constexpr UINT32 DML_FEATURE_TENSOR_DATA_TYPE_SUPPORT = 0;
constexpr UINT32 DML_FEATURE_FEATURE_LEVELS           = 1;

constexpr UINT32 DML_FEATURE_LEVEL_1_0 = 0x1000u;
constexpr UINT32 DML_FEATURE_LEVEL_2_0 = 0x2000u;
constexpr UINT32 DML_FEATURE_LEVEL_2_1 = 0x2100u;
constexpr UINT32 DML_FEATURE_LEVEL_3_0 = 0x3000u;
constexpr UINT32 DML_FEATURE_LEVEL_3_1 = 0x3100u;
constexpr UINT32 DML_FEATURE_LEVEL_4_0 = 0x4000u;
constexpr UINT32 DML_FEATURE_LEVEL_4_1 = 0x4100u;
constexpr UINT32 DML_FEATURE_LEVEL_5_0 = 0x5000u;
constexpr UINT32 DML_FEATURE_LEVEL_5_1 = 0x5100u;
constexpr UINT32 DML_FEATURE_LEVEL_5_2 = 0x5200u;
constexpr UINT32 DML_FEATURE_LEVEL_6_0 = 0x6000u;
constexpr UINT32 DML_MAX_FEATURE_LEVEL = DML_FEATURE_LEVEL_6_0;

constexpr UINT32 DML_TENSOR_DATA_TYPE_UNKNOWN = 0;
constexpr UINT32 DML_TENSOR_DATA_TYPE_FLOAT32 = 1;
constexpr UINT32 DML_TENSOR_DATA_TYPE_FLOAT16 = 2;
constexpr UINT32 DML_TENSOR_DATA_TYPE_UINT32  = 3;
constexpr UINT32 DML_TENSOR_DATA_TYPE_UINT16  = 4;
constexpr UINT32 DML_TENSOR_DATA_TYPE_UINT8   = 5;
constexpr UINT32 DML_TENSOR_DATA_TYPE_INT32   = 6;
constexpr UINT32 DML_TENSOR_DATA_TYPE_INT16   = 7;
constexpr UINT32 DML_TENSOR_DATA_TYPE_INT8    = 8;
constexpr UINT32 DML_TENSOR_DATA_TYPE_FLOAT64 = 9;
constexpr UINT32 DML_TENSOR_DATA_TYPE_UINT64  = 10;
constexpr UINT32 DML_TENSOR_DATA_TYPE_INT64   = 11;

constexpr UINT32 DML_TENSOR_TYPE_BUFFER = 1;

constexpr UINT32 DML_BINDING_TYPE_NONE         = 0;
constexpr UINT32 DML_BINDING_TYPE_BUFFER       = 1;
constexpr UINT32 DML_BINDING_TYPE_BUFFER_ARRAY = 2;

constexpr UINT32 DML_EXECUTION_FLAG_ALLOW_HALF_PRECISION_COMPUTATION = 0x1u;
constexpr UINT32 DML_EXECUTION_FLAG_DISABLE_META_COMMANDS            = 0x2u;
constexpr UINT32 DML_EXECUTION_FLAG_DESCRIPTORS_VOLATILE             = 0x4u;
constexpr UINT32 DML_EXECUTION_FLAG_VALID_MASK                       = 0x7u;

/* DirectML 1.0+ DML_OPERATOR_TYPE enum values */
constexpr UINT32 DML_OP_ELEMENT_WISE_IDENTITY = 1;
constexpr UINT32 DML_OP_ELEMENT_WISE_ABS      = 2;
constexpr UINT32 DML_OP_ELEMENT_WISE_ADD      = 4;
constexpr UINT32 DML_OP_ELEMENT_WISE_CLIP     = 8;
constexpr UINT32 DML_OP_ELEMENT_WISE_DIVIDE   = 10;
constexpr UINT32 DML_OP_ELEMENT_WISE_MAX      = 21;
constexpr UINT32 DML_OP_ELEMENT_WISE_MIN      = 23;
constexpr UINT32 DML_OP_ELEMENT_WISE_MULTIPLY = 24;
constexpr UINT32 DML_OP_ELEMENT_WISE_SUBTRACT = 30;
constexpr UINT32 DML_OP_ACTIVATION_IDENTITY   = 38;
constexpr UINT32 DML_OP_ACTIVATION_LEAKY_RELU = 39;
constexpr UINT32 DML_OP_ACTIVATION_LINEAR     = 40;
constexpr UINT32 DML_OP_ACTIVATION_RELU       = 44;
constexpr UINT32 DML_OP_ACTIVATION_SIGMOID    = 47;
constexpr UINT32 DML_OP_ACTIVATION_TANH       = 51;
constexpr UINT32 DML_OP_GEMM                  = 54;
constexpr UINT32 DML_OP_REDUCE                = 55;
constexpr UINT32 DML_OP_CAST                  = 61;
constexpr UINT32 DML_OP_VALUE_SCALE_2D        = 65;

/* DML_REDUCE_FUNCTION */
constexpr UINT32 DML_REDUCE_ARGMAX     = 0;
constexpr UINT32 DML_REDUCE_ARGMIN     = 1;
constexpr UINT32 DML_REDUCE_AVERAGE    = 2;
constexpr UINT32 DML_REDUCE_L1         = 3;
constexpr UINT32 DML_REDUCE_L2         = 4;
constexpr UINT32 DML_REDUCE_MAX        = 7;
constexpr UINT32 DML_REDUCE_MIN        = 8;
constexpr UINT32 DML_REDUCE_MULTIPLY   = 9;
constexpr UINT32 DML_REDUCE_SUM        = 10;
constexpr UINT32 DML_REDUCE_SUM_SQUARE = 11;

constexpr UINT32 DML_MATRIX_TRANSFORM_NONE      = 0;
constexpr UINT32 DML_MATRIX_TRANSFORM_TRANSPOSE = 1;

/* ---- Official Microsoft DirectML & D3D12 SDK GUIDs ---- */

TT_GUID(IID_IDMLObject,
        0xc8263aac, 0x9e0c, 0x4a2d, 0x9b, 0x8e, 0x00, 0x75, 0x21, 0xa3, 0x31, 0x7c);
TT_GUID(IID_IDMLDevice,
        0x6dbd6437, 0x96fd, 0x423f, 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f);
TT_GUID(IID_IDMLDevice1,
        0xa0884f9a, 0xd2be, 0x4355, 0xaa, 0x5d, 0x59, 0x01, 0x28, 0x1a, 0xd1, 0xd2);
TT_GUID(IID_IDMLDeviceChild,
        0x27e83142, 0x8165, 0x49e3, 0x97, 0x4e, 0x2f, 0xd6, 0x6e, 0x4c, 0xb6, 0x9d);
TT_GUID(IID_IDMLPageable,
        0xb1ab0825, 0x4542, 0x4a4b, 0x86, 0x17, 0x6d, 0xde, 0x6e, 0x8f, 0x62, 0x01);
TT_GUID(IID_IDMLOperator,
        0x26caae7a, 0x3081, 0x4633, 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d);
TT_GUID(IID_IDMLDispatchable,
        0xdcb821a8, 0x1039, 0x441e, 0x9f, 0x1c, 0xb1, 0x75, 0x9c, 0x2f, 0x3c, 0xec);
TT_GUID(IID_IDMLCompiledOperator,
        0x6b15e56a, 0xbf5c, 0x4902, 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4);
TT_GUID(IID_IDMLOperatorInitializer,
        0x427c1113, 0x435c, 0x469c, 0x86, 0x76, 0x4d, 0x5d, 0xd0, 0x72, 0xf8, 0x13);
TT_GUID(IID_IDMLBindingTable,
        0x29c687dc, 0xde74, 0x4e3b, 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc);
TT_GUID(IID_IDMLCommandRecorder,
        0xe6857a76, 0x2e3e, 0x4fdd, 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53);
TT_GUID(IID_IDMLDebugDevice,
        0x7d6f3ac9, 0x394a, 0x4ac3, 0x92, 0xa7, 0x39, 0x0c, 0xc5, 0x7a, 0x82, 0x17);

TT_GUID(IID_ID3D12Device,
        0x189819f1, 0x1db6, 0x4b57, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7);
TT_GUID(IID_ID3D12CommandQueue,
        0x0ec870a6, 0x5d7e, 0x4c22, 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed);
TT_GUID(IID_ID3D12CommandAllocator,
        0x6102dee4, 0xaf59, 0x4b09, 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24);
TT_GUID(IID_ID3D12GraphicsCommandList,
        0x5b160d0f, 0xac1b, 0x4185, 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55);
TT_GUID(IID_ID3D12Fence,
        0x0a753dcf, 0xc4d8, 0x4b91, 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76);
TT_GUID(IID_ID3D12Resource,
        0x696442be, 0xa72e, 0x4059, 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad);

using tt::StackGuid;

struct D3D12_COMMAND_QUEUE_DESC_ {
    UINT32 Type;
    INT32  Priority;
    UINT32 Flags;
    UINT32 NodeMask;
};
static_assert(sizeof(D3D12_COMMAND_QUEUE_DESC_) == 16);

struct D3D12_HEAP_PROPERTIES_ {
    UINT32 Type;
    UINT32 CPUPageProperty;
    UINT32 MemoryPoolPreference;
    UINT32 CreationNodeMask;
    UINT32 VisibleNodeMask;
};
static_assert(sizeof(D3D12_HEAP_PROPERTIES_) == 20);

struct D3D12_RESOURCE_DESC_ {
    UINT32            Dimension;
    alignas(8) UINT64 Alignment;
    alignas(8) UINT64 Width;
    UINT32            Height;
    UINT16            DepthOrArraySize;
    UINT16            MipLevels;
    UINT32            Format;
    UINT32            SampleCount;
    UINT32            SampleQuality;
    UINT32            Layout;
    UINT32            Flags;
};
static_assert(sizeof(D3D12_RESOURCE_DESC_) == 56);

enum : int {
    D12R_Map = 8,
    D12R_Unmap = 9,
    D12D_CreateCommandQueue = 8,
    D12D_CreateCommandAllocator = 9,
    D12D_CreateCommandList = 12,
    D12D_CreateCommittedResource = 27,
    D12D_CreateFence = 36,
    D12Q_ExecuteCommandLists = 10,
    D12Q_Signal = 14,
    D12A_Reset = 8,
    D12L_Close = 9,
    D12L_Reset = 10,
    D12L_CopyBufferRegion = 15,
    D12F_GetCompletedValue = 8,
    D12F_SetEventOnCompletion = 9,
};

/* ---- ABI Structs (Windows 8-byte 64-bit alignment pinned on x64 & i386) ---- */

struct DML_FEATURE_QUERY_TENSOR_DATA_TYPE_SUPPORT {
    UINT32 DataType;
};
static_assert(sizeof(DML_FEATURE_QUERY_TENSOR_DATA_TYPE_SUPPORT) == 4);

struct DML_FEATURE_DATA_TENSOR_DATA_TYPE_SUPPORT {
    BOOL IsSupported;
};
static_assert(sizeof(DML_FEATURE_DATA_TENSOR_DATA_TYPE_SUPPORT) == 4);

struct DML_FEATURE_QUERY_FEATURE_LEVELS {
    UINT32        RequestedFeatureLevelCount;
    const UINT32 *RequestedFeatureLevels;
};
static_assert(sizeof(DML_FEATURE_QUERY_FEATURE_LEVELS) == (TT_64 ? 16 : 8));

struct DML_FEATURE_DATA_FEATURE_LEVELS {
    UINT32 MaxSupportedFeatureLevel;
};
static_assert(sizeof(DML_FEATURE_DATA_FEATURE_LEVELS) == 4);

struct DML_BUFFER_TENSOR_DESC {
    UINT32        DataType;
    UINT32        Flags;
    UINT32        DimensionCount;
    const UINT32 *Sizes;
    const UINT32 *Strides;
    alignas(8) UINT64 TotalTensorSizeInBytes;
    UINT32        GuaranteedBaseOffsetAlignment;
};
static_assert(sizeof(DML_BUFFER_TENSOR_DESC) == (TT_64 ? 48 : 40));

struct DML_TENSOR_DESC {
    UINT32      Type;
    const void *Desc;
};
static_assert(sizeof(DML_TENSOR_DESC) == (TT_64 ? 16 : 8));

struct DML_SCALE_BIAS {
    float Scale;
    float Bias;
};
static_assert(sizeof(DML_SCALE_BIAS) == 8);

struct DML_OPERATOR_DESC {
    UINT32      Type;
    const void *Desc;
};
static_assert(sizeof(DML_OPERATOR_DESC) == (TT_64 ? 16 : 8));

struct DML_ELEMENT_WISE_IDENTITY_OPERATOR_DESC {
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
    const DML_SCALE_BIAS  *ScaleBias;
};

struct DML_ELEMENT_WISE_BINARY_OPERATOR_DESC {
    const DML_TENSOR_DESC *ATensor;
    const DML_TENSOR_DESC *BTensor;
    const DML_TENSOR_DESC *OutputTensor;
};

struct DML_ELEMENT_WISE_CLIP_OPERATOR_DESC {
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
    const DML_SCALE_BIAS  *ScaleBias;
    float                  Min;
    float                  Max;
};

struct DML_ACTIVATION_SIMPLE_OPERATOR_DESC {
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
};

struct DML_ACTIVATION_LINEAR_OPERATOR_DESC {
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
    float                  Alpha;
    float                  Beta;
};

struct DML_ACTIVATION_LEAKY_RELU_OPERATOR_DESC {
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
    float                  Alpha;
};

struct DML_GEMM_OPERATOR_DESC {
    const DML_TENSOR_DESC   *ATensor;
    const DML_TENSOR_DESC   *BTensor;
    const DML_TENSOR_DESC   *CTensor;
    const DML_TENSOR_DESC   *OutputTensor;
    UINT32                   TransA;
    UINT32                   TransB;
    float                    Alpha;
    float                    Beta;
    const DML_OPERATOR_DESC *FusedActivation;
};

struct DML_REDUCE_OPERATOR_DESC {
    UINT32                 Function;
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
    UINT32                 AxisCount;
    const UINT32          *Axes;
};

struct DML_CAST_OPERATOR_DESC {
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
};

struct DML_VALUE_SCALE_2D_OPERATOR_DESC {
    const DML_TENSOR_DESC *InputTensor;
    const DML_TENSOR_DESC *OutputTensor;
    float                  Scale;
    UINT32                 ChannelCount;
    const float           *Bias;
};

struct DML_BINDING_PROPERTIES {
    UINT32            RequiredDescriptorCount;
    alignas(8) UINT64 TemporaryResourceSize;
    alignas(8) UINT64 PersistentResourceSize;
};
static_assert(sizeof(DML_BINDING_PROPERTIES) == 24);

struct DML_CPU_DESCRIPTOR_HANDLE {
    SIZE_T ptr;
};
struct DML_GPU_DESCRIPTOR_HANDLE {
    alignas(8) UINT64 ptr;
};

struct DML_BINDING_TABLE_DESC {
    tt::IUnknown             *Dispatchable;
    DML_CPU_DESCRIPTOR_HANDLE CPUDescriptorHandle;
    DML_GPU_DESCRIPTOR_HANDLE GPUDescriptorHandle;
    UINT32                    SizeInDescriptors;
};
static_assert(sizeof(DML_BINDING_TABLE_DESC) == (TT_64 ? 32 : 24));

struct DML_BUFFER_BINDING {
    tt::IUnknown     *Buffer;
    alignas(8) UINT64 Offset;
    alignas(8) UINT64 SizeInBytes;
};
static_assert(sizeof(DML_BUFFER_BINDING) == 24);

struct DML_BUFFER_ARRAY_BINDING {
    UINT32                    BindingCount;
    const DML_BUFFER_BINDING *Bindings;
};
static_assert(sizeof(DML_BUFFER_ARRAY_BINDING) == (TT_64 ? 16 : 8));

struct DML_BINDING_DESC {
    UINT32      Type;
    const void *Desc;
};
static_assert(sizeof(DML_BINDING_DESC) == (TT_64 ? 16 : 8));

constexpr UINT32 DML_GRAPH_NODE_TYPE_INVALID  = 0;
constexpr UINT32 DML_GRAPH_NODE_TYPE_OPERATOR = 1;
constexpr UINT32 DML_GRAPH_NODE_TYPE_CONSTANT = 2;

constexpr UINT32 DML_GRAPH_EDGE_TYPE_INVALID      = 0;
constexpr UINT32 DML_GRAPH_EDGE_TYPE_INPUT        = 1;
constexpr UINT32 DML_GRAPH_EDGE_TYPE_OUTPUT       = 2;
constexpr UINT32 DML_GRAPH_EDGE_TYPE_INTERMEDIATE = 3;

struct DML_GRAPH_NODE_DESC {
    UINT32      Type;
    const void *Desc;
};

struct IDMLOperator;

struct DML_OPERATOR_GRAPH_NODE_DESC {
    IDMLOperator *Operator;
    const char   *Name;
};

struct DML_CONSTANT_DATA_GRAPH_NODE_DESC {
    SIZE_T      DataSize;
    const void *Data;
    const char *Name;
};

struct DML_GRAPH_EDGE_DESC {
    UINT32      Type;
    const void *Desc;
};

struct DML_INPUT_GRAPH_EDGE_DESC {
    UINT32      GraphInputIndex;
    UINT32      ToNodeIndex;
    UINT32      ToNodeInputIndex;
    const char *Name;
};

struct DML_OUTPUT_GRAPH_EDGE_DESC {
    UINT32      FromNodeIndex;
    UINT32      FromNodeOutputIndex;
    UINT32      GraphOutputIndex;
    const char *Name;
};

struct DML_INTERMEDIATE_GRAPH_EDGE_DESC {
    UINT32      FromNodeIndex;
    UINT32      FromNodeOutputIndex;
    UINT32      ToNodeIndex;
    UINT32      ToNodeInputIndex;
    const char *Name;
};
static_assert(sizeof(DML_CONSTANT_DATA_GRAPH_NODE_DESC) == (TT_64 ? 24 : 12));
static_assert(sizeof(DML_INPUT_GRAPH_EDGE_DESC) == (TT_64 ? 24 : 16));
static_assert(sizeof(DML_OUTPUT_GRAPH_EDGE_DESC) == (TT_64 ? 24 : 16));
static_assert(sizeof(DML_INTERMEDIATE_GRAPH_EDGE_DESC) == (TT_64 ? 24 : 20));

struct DML_GRAPH_DESC {
    UINT32                     InputCount;
    UINT32                     OutputCount;
    UINT32                     NodeCount;
    const DML_GRAPH_NODE_DESC *Nodes;
    UINT32                     InputEdgeCount;
    const DML_GRAPH_EDGE_DESC *InputEdges;
    UINT32                     OutputEdgeCount;
    const DML_GRAPH_EDGE_DESC *OutputEdges;
    UINT32                     IntermediateEdgeCount;
    const DML_GRAPH_EDGE_DESC *IntermediateEdges;
};

struct D3D12_RANGE {
    SIZE_T Begin;
    SIZE_T End;
};

/* ---- COM Interface Declarations (exact DirectML.h vtable order) ---- */

struct IDMLObject : tt::IUnknown {
    virtual HRESULT WINAPI GetPrivateData(const GUID &guid, UINT32 *dataSize, void *data) = 0;
    virtual HRESULT WINAPI SetPrivateData(const GUID &guid, UINT32 dataSize, const void *data) = 0;
    virtual HRESULT WINAPI SetPrivateDataInterface(const GUID &guid, const tt::IUnknown *data) = 0;
    virtual HRESULT WINAPI SetName(const WCHAR *name) = 0;
};

struct IDMLDeviceChild : IDMLObject {
    virtual HRESULT WINAPI GetDevice(const GUID &riid, void **ppv) = 0;
};

struct IDMLPageable : IDMLDeviceChild {
};

struct IDMLOperator : IDMLDeviceChild {
};

struct IDMLDispatchable : IDMLPageable {
    /* MSVC sret COM ABI: (this, DML_BINDING_PROPERTIES *ret) returning ret */
    virtual DML_BINDING_PROPERTIES *WINAPI GetBindingProperties(DML_BINDING_PROPERTIES *ret) = 0;
};

struct IDMLCompiledOperator : IDMLDispatchable {
};

struct IDMLOperatorInitializer : IDMLDispatchable {
    virtual HRESULT WINAPI Reset(UINT32 operatorCount, IDMLCompiledOperator *const *operators) = 0;
};

struct IDMLBindingTable : IDMLDeviceChild {
    virtual void    WINAPI BindInputs(UINT32 bindingCount, const DML_BINDING_DESC *bindings) = 0;
    virtual void    WINAPI BindOutputs(UINT32 bindingCount, const DML_BINDING_DESC *bindings) = 0;
    virtual void    WINAPI BindTemporaryResource(const DML_BINDING_DESC *binding) = 0;
    virtual void    WINAPI BindPersistentResource(const DML_BINDING_DESC *binding) = 0;
    virtual HRESULT WINAPI Reset(const DML_BINDING_TABLE_DESC *desc) = 0;
};

struct IDMLCommandRecorder : IDMLDeviceChild {
    virtual void WINAPI RecordDispatch(tt::IUnknown *commandList, IDMLDispatchable *dispatchable,
                                       IDMLBindingTable *bindings) = 0;
};

struct IDMLDebugDevice : tt::IUnknown {
    virtual void WINAPI SetMuteDebugOutput(BOOL mute) = 0;
};

struct IDMLDevice : IDMLObject {
    virtual HRESULT WINAPI CheckFeatureSupport(UINT32 feature, UINT32 featureQueryDataSize,
                                               const void *featureQueryData,
                                               UINT32 featureSupportDataSize,
                                               void *featureSupportData) = 0;
    virtual HRESULT WINAPI CreateOperator(const DML_OPERATOR_DESC *desc, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI CompileOperator(IDMLOperator *op, UINT32 flags, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI CreateOperatorInitializer(UINT32 operatorCount,
                                                     IDMLCompiledOperator *const *operators,
                                                     const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI CreateCommandRecorder(const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI CreateBindingTable(const DML_BINDING_TABLE_DESC *desc,
                                              const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI Evict(UINT32 count, IDMLPageable *const *ppObjects) = 0;
    virtual HRESULT WINAPI MakeResident(UINT32 count, IDMLPageable *const *ppObjects) = 0;
    virtual HRESULT WINAPI GetDeviceRemovedReason() = 0;
    virtual HRESULT WINAPI GetParentDevice(const GUID &riid, void **ppv) = 0;
};

struct IDMLDevice1 : IDMLDevice {
    virtual HRESULT WINAPI CompileGraph(const DML_GRAPH_DESC *desc, UINT32 flags,
                                        const GUID &riid, void **ppv) = 0;
};

/* ---- Guest COM vtable helper (single-fetch snapshot via tt_peek_com_slot) ---- */

static inline void *com_vslot(const void *obj, size_t idx, bool check_iunk = true)
{
    void *fn = nullptr;
    return tt_peek_com_slot(obj, idx, &fn, check_iunk) ? fn : nullptr;
}

/* ---- Private Data Mixin (off-lock COM release) ---- */

struct PrivateDataEntry {
    GUID                         guid;
    bool                         is_iface = false;
    std::vector<uint8_t>         bytes;
    tt::ComBoxNode<tt::IUnknown> *iface = nullptr;
};

static void dml_release_com_node(void *p)
{
    if (p) static_cast<tt::ComBoxNode<tt::IUnknown> *>(p)->release();
}

static void dml_release_unk(void *p)
{
    if (p) tt::com_release_safe(static_cast<tt::IUnknown *>(p));
}

class PrivateDataStore {
    pthread_mutex_t               lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<PrivateDataEntry> entries_;
    std::u16string                name_;

public:
    bool has_entries() const { return !entries_.empty(); }

    tt::ComBoxNode<tt::IUnknown> *pop_next_iface()
    {
        while (!entries_.empty()) {
            tt::ComBoxNode<tt::IUnknown> *n = entries_.back().iface;
            entries_.back().iface = nullptr;
            entries_.pop_back();
            if (n) return n;
        }
        return nullptr;
    }

    ~PrivateDataStore()
    {
        pthread_mutex_destroy(&lock_);
    }

    [[gnu::noinline]] HRESULT WINAPI get(const GUID &guid_ref, UINT32 *dataSize, void *data)
    {
        GUID g = {};
        if (!tt_probe_guid_ref(guid_ref, &g)) return E_POINTER;
        if (!tt_probe_write_obj(dataSize)) return E_POINTER;
        UINT32 cap = 0;
        memcpy(&cap, dataSize, sizeof(cap));

        bool found = false;
        bool is_iface = false;
        bool oom = false;
        UINT32 need = 0;
        tt::TryBuf copy_bytes;
        tt::ComBoxNode<tt::IUnknown> *copy_node = nullptr;
        {
            tt::ScopedLock lk(lock_);
            for (const auto &e : entries_) {
                if (memcmp(&e.guid, &g, sizeof(GUID)) == 0) {
                    found = true;
                    is_iface = e.is_iface;
                    if (is_iface) {
                        need = (UINT32)sizeof(void *);
                        copy_node = e.iface;
                        if (copy_node) copy_node->pin();
                    } else {
                        need = (UINT32)e.bytes.size();
                        if (data && cap >= need && need > 0) {
                            if (!copy_bytes.append(e.bytes.data(), need)) oom = true;
                        }
                    }
                    break;
                }
            }
        }
        if (!found) return DXGI_ERROR_NOT_FOUND_;
        if (oom) return E_OUTOFMEMORY;

        if (!data) {
            dml_release_com_node(copy_node);
            return tt_probe_poke_copy(dataSize, &need, sizeof(need)) ? S_OK : E_POINTER;
        }
        if (cap < need) {
            dml_release_com_node(copy_node);
            return tt_probe_poke_copy(dataSize, &need, sizeof(need)) ? DXGI_ERROR_MORE_DATA_ : E_POINTER;
        }
        if (need > 0 && !tt_mem_writable(data, need)) {
            dml_release_com_node(copy_node);
            return E_POINTER;
        }
        if (is_iface) {
            tt::IUnknown *p = copy_node ? copy_node->ptr : nullptr;
            tt::UnwindUndo node_undo(copy_node, dml_release_com_node);
            if (p && !tt::com_addref_safe(p)) {
                node_undo.end();
                dml_release_com_node(copy_node);
                return E_FAIL;
            }
            if (!tt_probe_poke_copy(data, &p, sizeof(p)) || !tt_probe_poke_copy(dataSize, &need, sizeof(need))) {
                if (p) tt::com_release_safe(p);
                node_undo.end();
                dml_release_com_node(copy_node);
                return E_POINTER;
            }
            node_undo.end();
            dml_release_com_node(copy_node);
            return S_OK;
        } else if (need > 0) {
            if (!tt_probe_poke_copy(data, copy_bytes.data(), need)) return E_POINTER;
        }
        return tt_probe_poke_copy(dataSize, &need, sizeof(need)) ? S_OK : E_POINTER;
    }

    [[gnu::noinline]] HRESULT WINAPI set(const GUID &guid_ref, UINT32 dataSize, const void *data)
    {
        GUID g = {};
        if (!tt_probe_guid_ref(guid_ref, &g)) return E_POINTER;
        if (dataSize > 0 && (!data || !tt_mem_readable(data, dataSize))) return E_POINTER;

        tt::ComBoxNode<tt::IUnknown> *old_iface = nullptr;
        std::vector<uint8_t> buf;
        if (data && dataSize > 0) {
            if (!tt::try_alloc_probe(dataSize)) return E_OUTOFMEMORY;
            buf.resize(dataSize);
            if (!tt_probe_peek_copy(buf.data(), data, dataSize)) return E_POINTER;
        }
        {
            tt::ScopedLock lk(lock_);
            bool matched = false;
            for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                if (memcmp(&it->guid, &g, sizeof(GUID)) == 0) {
                    matched = true;
                    old_iface = it->iface;
                    it->iface = nullptr;
                    if (!data || dataSize == 0) {
                        entries_.erase(it);
                    } else {
                        it->is_iface = false;
                        it->bytes = std::move(buf);
                    }
                    break;
                }
            }
            if (!matched && data && dataSize > 0) {
                if (!tt::try_vec_grow(entries_, entries_.size() + 1u))
                    return E_OUTOFMEMORY;
                PrivateDataEntry e = {};
                e.guid = g;
                e.is_iface = false;
                e.bytes = std::move(buf);
                entries_.push_back(std::move(e));
            }
        }
        dml_release_com_node(old_iface);
        return S_OK;
    }

    HRESULT set_iface(const GUID &guid_ref, const tt::IUnknown *data)
    {
        GUID g = {};
        if (!tt_probe_guid_ref(guid_ref, &g)) return E_POINTER;
        tt::ComBoxNode<tt::IUnknown> *new_iface = nullptr;
        if (data) {
            new_iface = tt::ComBoxNode<tt::IUnknown>::retain(const_cast<tt::IUnknown *>(data));
            if (!new_iface) return E_INVALIDARG;
        }
        tt::ComBoxNode<tt::IUnknown> *old_iface = nullptr;
        bool oom = false;
        {
            tt::ScopedLock lk(lock_);
            bool matched = false;
            for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                if (memcmp(&it->guid, &g, sizeof(GUID)) == 0) {
                    matched = true;
                    old_iface = it->iface;
                    it->iface = nullptr;
                    if (!new_iface) {
                        entries_.erase(it);
                    } else {
                        it->is_iface = true;
                        it->bytes.clear();
                        it->iface = new_iface;
                        new_iface = nullptr;
                    }
                    break;
                }
            }
            if (!matched && new_iface) {
                if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) {
                    oom = true;
                } else {
                    PrivateDataEntry e = {};
                    e.guid = g;
                    e.is_iface = true;
                    e.iface = new_iface;
                    new_iface = nullptr;
                    entries_.push_back(std::move(e));
                }
            }
        }
        if (new_iface) dml_release_com_node(new_iface);
        dml_release_com_node(old_iface);
        return oom ? E_OUTOFMEMORY : S_OK;
    }

    [[gnu::noinline]] HRESULT WINAPI set_iface_pinned(tt::IUnknown *self, const GUID &guid_ref, const tt::IUnknown *data)
    {
        tt::SelfPin<tt::IUnknown> pin(self);
        return set_iface(guid_ref, data);
    }

    [[gnu::noinline]] HRESULT WINAPI set_name(const WCHAR *name)
    {
        std::u16string s;
        bool oom = false;
        if (name && !tt_peek_guest_wstr(name, s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        tt::ScopedLock lk(lock_);
        name_ = std::move(s);
        return S_OK;
    }
};

/* ---- Tensor & Operator Internal Representation ---- */

static inline size_t dtype_bytes(UINT32 dt)
{
    switch (dt) {
    case DML_TENSOR_DATA_TYPE_FLOAT32:
    case DML_TENSOR_DATA_TYPE_UINT32:
    case DML_TENSOR_DATA_TYPE_INT32:   return 4;
    case DML_TENSOR_DATA_TYPE_FLOAT16:
    case DML_TENSOR_DATA_TYPE_UINT16:
    case DML_TENSOR_DATA_TYPE_INT16:   return 2;
    case DML_TENSOR_DATA_TYPE_UINT8:
    case DML_TENSOR_DATA_TYPE_INT8:    return 1;
    case DML_TENSOR_DATA_TYPE_FLOAT64:
    case DML_TENSOR_DATA_TYPE_UINT64:
    case DML_TENSOR_DATA_TYPE_INT64:   return 8;
    default:                           return 0;
    }
}

struct TensorInfo {
    bool                 present = false;
    UINT32               dtype = DML_TENSOR_DATA_TYPE_UNKNOWN;
    std::vector<UINT32>  sizes;
    std::vector<uint64_t> strides;
    UINT64               total_bytes = 0;
    UINT64               elem_count = 0;
    UINT64               required_elems = 0;
    UINT64               required_bytes = 0;
};

static bool parse_tensor_desc(const DML_TENSOR_DESC *td, TensorInfo *out)
{
    if (!td || !tt_probe_read_obj(td)) return false;
    DML_TENSOR_DESC hdr = {};
    if (!tt_peek_copy(&hdr, td, sizeof(hdr))) return false;
    if (hdr.Type != DML_TENSOR_TYPE_BUFFER || !hdr.Desc) return false;
    if (!tt_probe_read_obj(static_cast<const DML_BUFFER_TENSOR_DESC *>(hdr.Desc))) return false;
    DML_BUFFER_TENSOR_DESC bd = {};
    if (!tt_peek_copy(&bd, hdr.Desc, sizeof(bd))) return false;

    size_t eb = dtype_bytes(bd.DataType);
    if (eb == 0 || bd.DimensionCount == 0 || bd.DimensionCount > 8 || !bd.Sizes) return false;
    if (!tt_probe_read_array(bd.Sizes, bd.DimensionCount, sizeof(UINT32))) return false;
    if (bd.Strides && !tt_probe_read_array(bd.Strides, bd.DimensionCount, sizeof(UINT32))) return false;

    out->present = true;
    out->dtype = bd.DataType;
    if (!tt::try_vec_grow(out->sizes, bd.DimensionCount)) return false;
    out->sizes.resize(bd.DimensionCount);
    if (!tt_peek_copy(out->sizes.data(), bd.Sizes, bd.DimensionCount * sizeof(UINT32))) return false;

    UINT64 count = 1;
    for (UINT32 d : out->sizes) {
        if (d == 0) return false;
        if (__builtin_mul_overflow(count, (UINT64)d, &count)) return false;
    }
    if (!tt::try_vec_grow(out->strides, bd.DimensionCount)) return false;
    out->strides.resize(bd.DimensionCount);
    if (bd.Strides) {
        UINT32 raw_strides[8] = {};
        if (!tt_peek_copy(raw_strides, bd.Strides, bd.DimensionCount * sizeof(UINT32))) return false;
        for (UINT32 i = 0; i < bd.DimensionCount; ++i) out->strides[i] = raw_strides[i];
    } else {
        UINT64 stride = 1;
        for (int i = (int)bd.DimensionCount - 1; i >= 0; --i) {
            out->strides[i] = stride;
            if (i > 0 && __builtin_mul_overflow(stride, (UINT64)out->sizes[i], &stride)) return false;
        }
    }

    UINT64 max_off = 0;
    for (size_t i = 0; i < out->sizes.size(); ++i) {
        UINT64 span = 0;
        if (__builtin_mul_overflow((UINT64)(out->sizes[i] - 1u), out->strides[i], &span)) return false;
        if (__builtin_add_overflow(max_off, span, &max_off)) return false;
    }
    UINT64 req_elems = 0;
    if (__builtin_add_overflow(max_off, 1ULL, &req_elems)) return false;
    UINT64 req_bytes = 0;
    if (__builtin_mul_overflow(req_elems, (UINT64)eb, &req_bytes)) return false;
    if (req_bytes > (UINT64)SIZE_MAX) return false;
    if (bd.TotalTensorSizeInBytes != 0 && bd.TotalTensorSizeInBytes < req_bytes) return false;

    out->required_elems = req_elems;
    out->required_bytes = req_bytes;
    out->total_bytes = bd.TotalTensorSizeInBytes >= req_bytes ? bd.TotalTensorSizeInBytes : req_bytes;
    out->elem_count = count;
    return true;
}

struct OperatorSpec {
    UINT32                  op_type = 0;
    std::vector<TensorInfo> inputs;
    std::vector<TensorInfo> outputs;
    bool                    has_scale_bias = false;
    float                   scale = 1.0f;
    float                   bias = 0.0f;
    float                   alpha = 1.0f;
    float                   beta = 0.0f;
    float                   clip_min = 0.0f;
    float                   clip_max = 0.0f;
    UINT32                  trans_a = 0;
    UINT32                  trans_b = 0;
    UINT32                  reduce_fn = 0;
    std::vector<UINT32>     reduce_axes;
    std::vector<float>      channel_bias;
    UINT32                  fused_act_type = 0;
    float                   fused_alpha = 1.0f;
    float                   fused_beta = 0.0f;
};

static bool parse_scale_bias(const DML_SCALE_BIAS *sb, OperatorSpec *spec)
{
    if (!sb) return true;
    if (!tt_probe_read_obj(sb)) return false;
    DML_SCALE_BIAS v = {};
    memcpy(&v, sb, sizeof(v));
    spec->has_scale_bias = true;
    spec->scale = v.Scale;
    spec->bias = v.Bias;
    return true;
}

static bool parse_operator_desc(const DML_OPERATOR_DESC *desc, OperatorSpec *spec)
{
    if (!desc || !tt_probe_read_obj(desc)) return false;
    DML_OPERATOR_DESC hdr = {};
    memcpy(&hdr, desc, sizeof(hdr));
    if (!hdr.Desc) return false;
    spec->op_type = hdr.Type;

    switch (hdr.Type) {
    case DML_OP_ELEMENT_WISE_IDENTITY:
    case DML_OP_ELEMENT_WISE_ABS: {
        auto *d = static_cast<const DML_ELEMENT_WISE_IDENTITY_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_ELEMENT_WISE_IDENTITY_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (in.sizes != out.sizes) return false;
        if (!parse_scale_bias(c.ScaleBias, spec)) return false;
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_ELEMENT_WISE_ADD:
    case DML_OP_ELEMENT_WISE_SUBTRACT:
    case DML_OP_ELEMENT_WISE_MULTIPLY:
    case DML_OP_ELEMENT_WISE_DIVIDE:
    case DML_OP_ELEMENT_WISE_MAX:
    case DML_OP_ELEMENT_WISE_MIN: {
        auto *d = static_cast<const DML_ELEMENT_WISE_BINARY_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_ELEMENT_WISE_BINARY_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        TensorInfo a, b, out;
        if (!parse_tensor_desc(c.ATensor, &a) || !parse_tensor_desc(c.BTensor, &b) ||
            !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (a.sizes != out.sizes || b.sizes != out.sizes) return false;
        spec->inputs.push_back(std::move(a));
        spec->inputs.push_back(std::move(b));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_ELEMENT_WISE_CLIP: {
        auto *d = static_cast<const DML_ELEMENT_WISE_CLIP_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_ELEMENT_WISE_CLIP_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        if (c.Min > c.Max) return false;
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (in.sizes != out.sizes) return false;
        if (!parse_scale_bias(c.ScaleBias, spec)) return false;
        spec->clip_min = c.Min;
        spec->clip_max = c.Max;
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_ACTIVATION_RELU:
    case DML_OP_ACTIVATION_SIGMOID:
    case DML_OP_ACTIVATION_TANH:
    case DML_OP_ACTIVATION_IDENTITY: {
        auto *d = static_cast<const DML_ACTIVATION_SIMPLE_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_ACTIVATION_SIMPLE_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (in.sizes != out.sizes) return false;
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_ACTIVATION_LINEAR: {
        auto *d = static_cast<const DML_ACTIVATION_LINEAR_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_ACTIVATION_LINEAR_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (in.sizes != out.sizes) return false;
        spec->alpha = c.Alpha;
        spec->beta = c.Beta;
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_ACTIVATION_LEAKY_RELU: {
        auto *d = static_cast<const DML_ACTIVATION_LEAKY_RELU_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_ACTIVATION_LEAKY_RELU_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (in.sizes != out.sizes) return false;
        spec->alpha = c.Alpha;
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_GEMM: {
        auto *d = static_cast<const DML_GEMM_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_GEMM_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        if (c.TransA > DML_MATRIX_TRANSFORM_TRANSPOSE || c.TransB > DML_MATRIX_TRANSFORM_TRANSPOSE) return false;
        TensorInfo a, b, ct, out;
        if (!parse_tensor_desc(c.ATensor, &a) || !parse_tensor_desc(c.BTensor, &b) ||
            !parse_tensor_desc(c.OutputTensor, &out)) return false;
        size_t nd = out.sizes.size();
        if (nd < 2 || a.sizes.size() != nd || b.sizes.size() != nd) return false;
        UINT32 M_a = c.TransA ? a.sizes[nd - 1] : a.sizes[nd - 2];
        UINT32 K_a = c.TransA ? a.sizes[nd - 2] : a.sizes[nd - 1];
        UINT32 K_b = c.TransB ? b.sizes[nd - 1] : b.sizes[nd - 2];
        UINT32 N_b = c.TransB ? b.sizes[nd - 2] : b.sizes[nd - 1];
        if (M_a != out.sizes[nd - 2] || K_a != K_b || N_b != out.sizes[nd - 1]) return false;
        for (size_t i = 0; i + 2 < nd; ++i) {
            if ((a.sizes[i] != out.sizes[i] && a.sizes[i] != 1) ||
                (b.sizes[i] != out.sizes[i] && b.sizes[i] != 1)) return false;
        }
        if (c.CTensor) {
            if (!parse_tensor_desc(c.CTensor, &ct)) return false;
            if (ct.sizes.size() != nd) return false;
            for (size_t i = 0; i < nd; ++i) {
                if (ct.sizes[i] != out.sizes[i] && ct.sizes[i] != 1) return false;
            }
        }
        if (c.FusedActivation) {
            if (!tt_probe_read_obj(c.FusedActivation)) return false;
            DML_OPERATOR_DESC fa = {};
            memcpy(&fa, c.FusedActivation, sizeof(fa));
            spec->fused_act_type = fa.Type;
            switch (fa.Type) {
            case DML_OP_ACTIVATION_RELU:
            case DML_OP_ACTIVATION_SIGMOID:
            case DML_OP_ACTIVATION_TANH:
            case DML_OP_ACTIVATION_IDENTITY:
                if (fa.Desc && !tt_probe_read_obj(static_cast<const DML_ACTIVATION_SIMPLE_OPERATOR_DESC *>(fa.Desc)))
                    return false;
                break;
            case DML_OP_ACTIVATION_LINEAR: {
                if (!fa.Desc || !tt_probe_read_obj(static_cast<const DML_ACTIVATION_LINEAR_OPERATOR_DESC *>(fa.Desc)))
                    return false;
                DML_ACTIVATION_LINEAR_OPERATOR_DESC la = {};
                memcpy(&la, fa.Desc, sizeof(la));
                spec->fused_alpha = la.Alpha;
                spec->fused_beta = la.Beta;
                break;
            }
            case DML_OP_ACTIVATION_LEAKY_RELU: {
                if (!fa.Desc || !tt_probe_read_obj(static_cast<const DML_ACTIVATION_LEAKY_RELU_OPERATOR_DESC *>(fa.Desc)))
                    return false;
                DML_ACTIVATION_LEAKY_RELU_OPERATOR_DESC lr = {};
                memcpy(&lr, fa.Desc, sizeof(lr));
                spec->fused_alpha = lr.Alpha;
                break;
            }
            default:
                return false;
            }
        }
        spec->trans_a = c.TransA;
        spec->trans_b = c.TransB;
        spec->alpha = c.Alpha;
        spec->beta = c.Beta;
        spec->inputs.push_back(std::move(a));
        spec->inputs.push_back(std::move(b));
        spec->inputs.push_back(std::move(ct)); /* present=false if optional C is NULL */
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_REDUCE: {
        auto *d = static_cast<const DML_REDUCE_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_REDUCE_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        if (c.AxisCount == 0 || c.AxisCount > 8 || !c.Axes ||
            !tt_probe_read_array(c.Axes, c.AxisCount, sizeof(UINT32))) return false;
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (out.sizes.size() != in.sizes.size()) return false;
        spec->reduce_fn = c.Function;
        spec->reduce_axes.resize(c.AxisCount);
        memcpy(spec->reduce_axes.data(), c.Axes, c.AxisCount * sizeof(UINT32));
        std::vector<bool> reduced(in.sizes.size(), false);
        for (UINT32 ax : spec->reduce_axes) {
            if (ax >= in.sizes.size()) return false;
            reduced[ax] = true;
        }
        for (size_t i = 0; i < in.sizes.size(); ++i) {
            UINT32 expected = reduced[i] ? 1u : in.sizes[i];
            if (out.sizes[i] != expected) return false;
        }
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_CAST: {
        auto *d = static_cast<const DML_CAST_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_CAST_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (in.elem_count != out.elem_count) return false;
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    case DML_OP_VALUE_SCALE_2D: {
        auto *d = static_cast<const DML_VALUE_SCALE_2D_OPERATOR_DESC *>(hdr.Desc);
        if (!tt_probe_read_obj(d)) return false;
        DML_VALUE_SCALE_2D_OPERATOR_DESC c = {};
        memcpy(&c, d, sizeof(c));
        TensorInfo in, out;
        if (!parse_tensor_desc(c.InputTensor, &in) || !parse_tensor_desc(c.OutputTensor, &out)) return false;
        if (c.ChannelCount > (in.sizes.size() >= 2 ? in.sizes[1] : 0u)) return false;
        if (c.ChannelCount > 0 && c.Bias) {
            size_t cb = 0;
            if (!tt::checked_mul((size_t)c.ChannelCount, sizeof(float), &cb) || !tt_probe_read_array(c.Bias, c.ChannelCount, sizeof(float)))
                return false;
            if (!tt::try_alloc_probe(cb)) return false;
            spec->channel_bias.resize(c.ChannelCount);
            if (!tt_probe_peek_copy(spec->channel_bias.data(), c.Bias, cb)) { spec->channel_bias.clear(); return false; }
        }
        spec->scale = c.Scale;
        spec->inputs.push_back(std::move(in));
        spec->outputs.push_back(std::move(out));
        return true;
    }
    default:
        return false;
    }
}

/* ---- Float16 / Typed Tensor Element Read & Write Helpers ---- */

static float f16_to_f32(uint16_t h)
{
    uint32_t sign = ((uint32_t)h & 0x8000u) << 16;
    uint32_t exp  = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x03FFu;
    uint32_t bits = 0;
    if (exp == 0) {
        if (mant == 0) {
            bits = sign;
        } else {
            exp = 1;
            while ((mant & 0x0400u) == 0) { mant <<= 1; exp--; }
            mant &= 0x03FFu;
            bits = sign | ((exp + 127 - 15) << 23) | (mant << 13);
        }
    } else if (exp == 31) {
        bits = sign | 0x7F800000u | (mant << 13);
    } else {
        bits = sign | ((exp + 127 - 15) << 23) | (mant << 13);
    }
    float out = 0.0f;
    memcpy(&out, &bits, sizeof(out));
    return out;
}

static uint16_t f32_to_f16(float f)
{
    uint32_t bits = 0;
    memcpy(&bits, &f, sizeof(bits));
    uint32_t sign = (bits >> 16) & 0x8000u;
    int32_t  exp  = (int32_t)((bits >> 23) & 0xFFu) - 127 + 15;
    uint32_t mant = bits & 0x007FFFFFu;
    if (exp <= 0) return (uint16_t)sign;
    if (exp >= 31) return (uint16_t)(sign | 0x7C00u);
    return (uint16_t)(sign | ((uint32_t)exp << 10) | (mant >> 13));
}

static double read_elem(const uint8_t *base, UINT64 idx, UINT64 max_elems, UINT32 dtype)
{
    if (idx >= max_elems) return 0.0;
    size_t off = (size_t)idx * dtype_bytes(dtype);
    switch (dtype) {
    case DML_TENSOR_DATA_TYPE_FLOAT32: { float v; memcpy(&v, base + off, 4); return (double)v; }
    case DML_TENSOR_DATA_TYPE_FLOAT16: { uint16_t v; memcpy(&v, base + off, 2); return (double)f16_to_f32(v); }
    case DML_TENSOR_DATA_TYPE_FLOAT64: { double v; memcpy(&v, base + off, 8); return v; }
    case DML_TENSOR_DATA_TYPE_UINT32:  { uint32_t v; memcpy(&v, base + off, 4); return (double)v; }
    case DML_TENSOR_DATA_TYPE_UINT16:  { uint16_t v; memcpy(&v, base + off, 2); return (double)v; }
    case DML_TENSOR_DATA_TYPE_UINT8:   return (double)base[off];
    case DML_TENSOR_DATA_TYPE_INT32:   { int32_t v; memcpy(&v, base + off, 4); return (double)v; }
    case DML_TENSOR_DATA_TYPE_INT16:   { int16_t v; memcpy(&v, base + off, 2); return (double)v; }
    case DML_TENSOR_DATA_TYPE_INT8:    return (double)(int8_t)base[off];
    case DML_TENSOR_DATA_TYPE_UINT64:  { uint64_t v; memcpy(&v, base + off, 8); return (double)v; }
    case DML_TENSOR_DATA_TYPE_INT64:   { int64_t v; memcpy(&v, base + off, 8); return (double)v; }
    default: return 0.0;
    }
}

static void write_elem(uint8_t *base, UINT64 idx, UINT64 max_elems, UINT32 dtype, double val)
{
    if (idx >= max_elems) return;
    size_t off = (size_t)idx * dtype_bytes(dtype);
    switch (dtype) {
    case DML_TENSOR_DATA_TYPE_FLOAT32: { float v = (float)val; memcpy(base + off, &v, 4); break; }
    case DML_TENSOR_DATA_TYPE_FLOAT16: { uint16_t v = f32_to_f16((float)val); memcpy(base + off, &v, 2); break; }
    case DML_TENSOR_DATA_TYPE_FLOAT64: { memcpy(base + off, &val, 8); break; }
    case DML_TENSOR_DATA_TYPE_UINT32:  { uint32_t v = (uint32_t)val; memcpy(base + off, &v, 4); break; }
    case DML_TENSOR_DATA_TYPE_UINT16:  { uint16_t v = (uint16_t)val; memcpy(base + off, &v, 2); break; }
    case DML_TENSOR_DATA_TYPE_UINT8:   { base[off] = (uint8_t)val; break; }
    case DML_TENSOR_DATA_TYPE_INT32:   { int32_t v = (int32_t)val; memcpy(base + off, &v, 4); break; }
    case DML_TENSOR_DATA_TYPE_INT16:   { int16_t v = (int16_t)val; memcpy(base + off, &v, 2); break; }
    case DML_TENSOR_DATA_TYPE_INT8:    { base[off] = (uint8_t)(int8_t)val; break; }
    case DML_TENSOR_DATA_TYPE_UINT64:  { uint64_t v = (uint64_t)val; memcpy(base + off, &v, 8); break; }
    case DML_TENSOR_DATA_TYPE_INT64:   { int64_t v = (int64_t)val; memcpy(base + off, &v, 8); break; }
    default: break;
    }
}

static double apply_activation(UINT32 act, double x, float alpha, float beta)
{
    switch (act) {
    case DML_OP_ACTIVATION_RELU:       return x > 0.0 ? x : 0.0;
    case DML_OP_ACTIVATION_SIGMOID:    return 1.0 / (1.0 + std::exp(-x));
    case DML_OP_ACTIVATION_TANH:       return std::tanh(x);
    case DML_OP_ACTIVATION_LINEAR:     return (double)alpha * x + (double)beta;
    case DML_OP_ACTIVATION_LEAKY_RELU: return x >= 0.0 ? x : (double)alpha * x;
    default:                           return x;
    }
}

static UINT64 tensor_linear_offset(const TensorInfo &t, const std::vector<UINT32> &coords)
{
    UINT64 off = 0;
    size_t nd = t.sizes.size();
    for (size_t i = 0; i < nd && i < coords.size(); ++i) {
        UINT32 c = (t.sizes[i] == 1) ? 0 : coords[i];
        off += (UINT64)c * (UINT64)t.strides[i];
    }
    return off;
}

static void index_to_coords(UINT64 linear, const std::vector<UINT32> &sizes, std::vector<UINT32> &coords)
{
    coords.resize(sizes.size());
    for (int i = (int)sizes.size() - 1; i >= 0; --i) {
        coords[i] = (UINT32)(linear % sizes[i]);
        linear /= sizes[i];
    }
}

/* ---- CPU Operator Execution Kernel ---- */

struct MappedBinding {
    tt::ComBox<tt::IUnknown> res;
    void                    *base_ptr = nullptr;
    uint8_t                 *data = nullptr;
    UINT64                   offset = 0;
    UINT64                   size = 0;
    bool                     mapped = false;
    bool                     staged = false;
    std::vector<uint8_t>     staging_buf;
};

static bool map_binding(const tt::ComBox<tt::IUnknown> &res, UINT64 offset, UINT64 size,
                        bool for_write, MappedBinding *out, bool *out_try_stage = nullptr)
{
    if (out_try_stage) *out_try_stage = false;
    if (!res || size == 0) return false;
    UINT64 end = 0;
    if (__builtin_add_overflow(offset, size, &end)) return false;

    tt::IUnknown *r = res.get();
    if (offset > (UINT64)SIZE_MAX || size > (UINT64)SIZE_MAX || end > (UINT64)SIZE_MAX) {
        if (!com_vslot(r, 8)) return false;
        if (size <= (UINT64)SIZE_MAX && out_try_stage) *out_try_stage = true;
        return false;
    }
    auto fn_map = (HRESULT (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *, void **))com_vslot(r, 8);
    if (!fn_map) return false;
    D3D12_RANGE range = { for_write ? 0 : (SIZE_T)offset, for_write ? 0 : (SIZE_T)end };
    void *ptr = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = fn_map(r, 0, &range, &ptr); }
    if (hr < 0) {
        if (out_try_stage) *out_try_stage = true;
        return false;
    }
    if (!ptr) return false;

    uintptr_t p_addr = 0;
    bool ok = !__builtin_add_overflow((uintptr_t)ptr, (uintptr_t)offset, &p_addr);
    uint8_t *p = ok ? reinterpret_cast<uint8_t *>(p_addr) : nullptr;
    if (ok) ok = for_write ? tt_mem_writable(p, (size_t)size) : tt_mem_readable(p, (size_t)size);
    if (!ok) {
        if (auto fn_unmap = (void (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *))com_vslot(r, 9)) {
            D3D12_RANGE empty = { 0, 0 };
            { tt::AppCall app; fn_unmap(r, 0, &empty); }
        }
        return false;
    }
    out->res = res;
    out->base_ptr = ptr;
    out->data = p;
    out->offset = offset;
    out->size = size;
    out->mapped = true;
    out->staged = false;
    return true;
}

static void unmap_binding(MappedBinding &mb, bool wrote)
{
    if (!mb.mapped) return;
    mb.mapped = false;
    if (mb.staged) {
        mb.staged = false;
        mb.data = nullptr;
        mb.staging_buf.clear();
        mb.res.reset();
        return;
    }
    if (!mb.res) return;
    tt::IUnknown *r = mb.res.get();
    if (auto fn_unmap = (void (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *))com_vslot(r, 9)) {
        D3D12_RANGE range = { wrote ? (SIZE_T)mb.offset : 0, wrote ? (SIZE_T)(mb.offset + mb.size) : 0 };
        { tt::AppCall app; fn_unmap(r, 0, &range); }
    }
    mb.res.reset();
}

/* Cached D3D12 READBACK/UPLOAD staging context for D3D12_HEAP_TYPE_DEFAULT GPU buffers
 * whose ID3D12Resource::Map fails. Checked out off-lock from DmlDevice per dispatch. */
struct DmlStaging {
    tt::IUnknown *queue = nullptr;
    tt::IUnknown *alloc = nullptr;
    tt::IUnknown *list = nullptr;
    tt::IUnknown *fence = nullptr;
    tt::IUnknown *readback = nullptr;
    tt::IUnknown *upload = nullptr;
    UINT64        rb_cap = 0;
    UINT64        up_cap = 0;
    UINT64        fence_val = 0;
    HANDLE        ev = nullptr;
    tt_object    *ev_obj = nullptr;

    void close_ev()
    {
        HANDLE h = ev;
        tt_object *o = ev_obj;
        ev = nullptr;
        ev_obj = nullptr;
        if (h && o) tt_handle_close_if(h, o);
        if (o) tt_object_release(o);
    }

    ~DmlStaging()
    {
        close_ev();
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *s = static_cast<DmlStaging *>(p);
        if (!s) return;
        s->close_ev();
        if (!tt_unwind_ending && (s->upload || s->readback || s->fence || s->list || s->alloc || s->queue)) {
            tt::UnwindUndo retry(s, destroy);
            auto drop_one = [](tt::IUnknown *&u) {
                if (tt::IUnknown *q = u) {
                    u = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt::com_release_safe(q);
                }
            };
            drop_one(s->upload);
            drop_one(s->readback);
            drop_one(s->fence);
            drop_one(s->list);
            drop_one(s->alloc);
            drop_one(s->queue);
            retry.end();
        }
        delete s;
    }

    bool init(tt::IUnknown *dev)
    {
        auto fn_q = (HRESULT (WINAPI *)(tt::IUnknown *, const D3D12_COMMAND_QUEUE_DESC_ *, const GUID &, void **))com_vslot(dev, D12D_CreateCommandQueue);
        auto fn_a = (HRESULT (WINAPI *)(tt::IUnknown *, UINT32, const GUID &, void **))com_vslot(dev, D12D_CreateCommandAllocator, false);
        auto fn_l = (HRESULT (WINAPI *)(tt::IUnknown *, UINT32, UINT32, tt::IUnknown *, tt::IUnknown *, const GUID &, void **))com_vslot(dev, D12D_CreateCommandList, false);
        auto fn_f = (HRESULT (WINAPI *)(tt::IUnknown *, UINT64, UINT32, const GUID &, void **))com_vslot(dev, D12D_CreateFence, false);
        if (!fn_q || !fn_a || !fn_l || !fn_f || !com_vslot(dev, D12D_CreateCommittedResource, false))
            return false;

        D3D12_COMMAND_QUEUE_DESC_ qd = { 0 /* DIRECT */, 0, 0, 0 };
        StackGuid g_q(IID_ID3D12CommandQueue), g_a(IID_ID3D12CommandAllocator),
                  g_l(IID_ID3D12GraphicsCommandList), g_f(IID_ID3D12Fence);
        if (!g_q || !g_a || !g_l || !g_f) return false;
        void *tmp = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = fn_q(dev, &qd, g_q, &tmp); }
        if (hr < 0 || !tmp) return false;
        if (!tt_probe_com_slots(tmp, { D12Q_ExecuteCommandLists, D12Q_Signal })) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(tmp));
            return false;
        }
        queue = static_cast<tt::IUnknown *>(tmp);

        tmp = nullptr;
        { tt::AppCall app; hr = fn_a(dev, 0, g_a, &tmp); }
        if (hr < 0 || !tmp) return false;
        if (!tt_probe_com_slots(tmp, { D12A_Reset })) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(tmp));
            return false;
        }
        alloc = static_cast<tt::IUnknown *>(tmp);

        tmp = nullptr;
        { tt::AppCall app; hr = fn_l(dev, 0, 0, alloc, nullptr, g_l, &tmp); }
        if (hr < 0 || !tmp) return false;
        if (!tt_probe_com_slots(tmp, { D12L_Close, D12L_Reset, D12L_CopyBufferRegion })) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(tmp));
            return false;
        }
        list = static_cast<tt::IUnknown *>(tmp);
        auto fn_close = (HRESULT (WINAPI *)(tt::IUnknown *))com_vslot(list, D12L_Close);
        if (!fn_close) return false;
        { tt::AppCall app; (void)fn_close(list); }

        tmp = nullptr;
        { tt::AppCall app; hr = fn_f(dev, 0, 0, g_f, &tmp); }
        if (hr < 0 || !tmp) return false;
        if (!tt_probe_com_slots(tmp, { D12F_GetCompletedValue, D12F_SetEventOnCompletion })) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(tmp));
            return false;
        }
        fence = static_cast<tt::IUnknown *>(tmp);

        auto fn_ce = DML_API("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *));
        if (!fn_ce) return false;
        HANDLE h = nullptr;
        { tt::AppCall app; h = fn_ce(nullptr, FALSE, FALSE, nullptr); }
        if (!h) return false;
        tt_object *o = tt_handle_get(h, TT_OBJ_EVENT);
        if (!o) return false;
        ev = h;
        ev_obj = o;
        return true;
    }

    bool ensure_buf(tt::IUnknown *dev, bool is_upload, UINT64 need)
    {
        tt::IUnknown *&buf = is_upload ? upload : readback;
        UINT64 &cap = is_upload ? up_cap : rb_cap;
        if (buf && cap >= need) return true;
        auto fn_cr = (HRESULT (WINAPI *)(tt::IUnknown *, const D3D12_HEAP_PROPERTIES_ *, UINT32,
                                         const D3D12_RESOURCE_DESC_ *, UINT32, const void *,
                                         const GUID &, void **))com_vslot(dev, D12D_CreateCommittedResource);
        if (!fn_cr) return false;
        UINT64 aligned = need < 4096 ? 4096 : need;
        if (aligned <= UINT64_MAX - 255) aligned = (aligned + 255ull) & ~255ull;
        D3D12_HEAP_PROPERTIES_ hp = { is_upload ? 2u /* UPLOAD */ : 3u /* READBACK */, 0, 0, 0, 0 };
        D3D12_RESOURCE_DESC_ bd = {};
        bd.Dimension = 1; /* D3D12_RESOURCE_DIMENSION_BUFFER */
        bd.Width = aligned;
        bd.Height = 1;
        bd.DepthOrArraySize = 1;
        bd.MipLevels = 1;
        bd.SampleCount = 1;
        bd.Layout = 1; /* D3D12_TEXTURE_LAYOUT_ROW_MAJOR */
        UINT32 state = is_upload ? 0xAC3u /* D3D12_RESOURCE_STATE_GENERIC_READ */ : 0x400u /* COPY_DEST */;
        StackGuid g_r(IID_ID3D12Resource);
        if (!g_r) return false;
        void *tmp = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = fn_cr(dev, &hp, 0, &bd, state, nullptr, g_r, &tmp); }
        if (hr < 0 || !tmp) return false;
        if (!tt_probe_com_slots(tmp, { D12R_Map, D12R_Unmap })) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(tmp));
            return false;
        }
        tt::IUnknown *old = buf;
        buf = static_cast<tt::IUnknown *>(tmp);
        cap = aligned;
        tt::com_release_safe(old);
        return true;
    }

    bool exec_and_wait()
    {
        auto fn_close = (HRESULT (WINAPI *)(tt::IUnknown *))com_vslot(list, D12L_Close);
        auto fn_exec  = (void (WINAPI *)(tt::IUnknown *, UINT32, tt::IUnknown *const *))com_vslot(queue, D12Q_ExecuteCommandLists);
        auto fn_sig   = (HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, UINT64))com_vslot(queue, D12Q_Signal, false);
        auto fn_val   = (UINT64 (WINAPI *)(tt::IUnknown *))com_vslot(fence, D12F_GetCompletedValue);
        auto fn_ev    = (HRESULT (WINAPI *)(tt::IUnknown *, UINT64, HANDLE))com_vslot(fence, D12F_SetEventOnCompletion, false);
        auto fn_wait  = DML_API("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD));
        if (!fn_close || !fn_exec || !fn_sig || !fn_val || !fn_ev || !fn_wait || !ev) return false;

        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = fn_close(list); }
        if (hr < 0) return false;
        tt::IUnknown *lists[1] = { list };
        { tt::AppCall app; fn_exec(queue, 1, lists); }
        fence_val++;
        { tt::AppCall app; hr = fn_sig(queue, fence, fence_val); }
        if (hr < 0) return false;
        UINT64 done = 0;
        { tt::AppCall app; done = fn_val(fence); }
        if (done < fence_val) {
            { tt::AppCall app; hr = fn_ev(fence, fence_val, ev); }
            if (hr < 0) return false;
            DWORD wr = 0;
            { tt::AppCall app; wr = fn_wait(ev, 30000); }
            if (wr != 0) return false;
            { tt::AppCall app; done = fn_val(fence); }
            if (done < fence_val) return false;
        }
        return true;
    }

    bool begin_list()
    {
        auto fn_areset = (HRESULT (WINAPI *)(tt::IUnknown *))com_vslot(alloc, D12A_Reset);
        auto fn_lreset = (HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, tt::IUnknown *))com_vslot(list, D12L_Reset);
        if (!fn_areset || !fn_lreset) return false;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = fn_areset(alloc); }
        if (hr < 0) return false;
        { tt::AppCall app; hr = fn_lreset(list, alloc, nullptr); }
        return hr >= 0;
    }

    void copy_region(tt::IUnknown *dst, UINT64 dst_off, tt::IUnknown *src, UINT64 src_off, UINT64 bytes)
    {
        auto fn_cp = (void (WINAPI *)(tt::IUnknown *, tt::IUnknown *, UINT64, tt::IUnknown *, UINT64, UINT64))com_vslot(list, D12L_CopyBufferRegion);
        if (!fn_cp) return;
        { tt::AppCall app; fn_cp(list, dst, dst_off, src, src_off, bytes); }
    }
};

static void execute_operator_cpu(const OperatorSpec &spec,
                                 const std::vector<MappedBinding> &ins,
                                 std::vector<MappedBinding> &outs)
{
    if (outs.empty() || !outs[0].mapped || spec.outputs.empty()) return;
    const TensorInfo &ot = spec.outputs[0];
    uint8_t *od = outs[0].data;
    size_t o_eb = dtype_bytes(ot.dtype);
    if (o_eb == 0 || outs[0].size < ot.required_bytes) return;
    UINT64 o_max = outs[0].size / (UINT64)o_eb;

    auto in_ok = [&](size_t idx) -> bool {
        if (idx >= ins.size() || idx >= spec.inputs.size()) return false;
        if (!spec.inputs[idx].present || !ins[idx].mapped) return false;
        return ins[idx].size >= spec.inputs[idx].required_bytes;
    };
    auto in_max = [&](size_t idx) -> UINT64 {
        size_t eb = dtype_bytes(spec.inputs[idx].dtype);
        return eb ? (ins[idx].size / (UINT64)eb) : 0;
    };

    switch (spec.op_type) {
    case DML_OP_ELEMENT_WISE_IDENTITY:
    case DML_OP_ELEMENT_WISE_ABS:
    case DML_OP_ELEMENT_WISE_CLIP:
    case DML_OP_ACTIVATION_RELU:
    case DML_OP_ACTIVATION_SIGMOID:
    case DML_OP_ACTIVATION_TANH:
    case DML_OP_ACTIVATION_IDENTITY:
    case DML_OP_ACTIVATION_LINEAR:
    case DML_OP_ACTIVATION_LEAKY_RELU:
    case DML_OP_CAST: {
        if (!in_ok(0)) return;
        const TensorInfo &it = spec.inputs[0];
        const uint8_t *id = ins[0].data;
        UINT64 imax = in_max(0);
        std::vector<UINT32> coords;
        for (UINT64 i = 0; i < ot.elem_count; ++i) {
            index_to_coords(i, ot.sizes, coords);
            UINT64 ioff = tensor_linear_offset(it, coords);
            UINT64 ooff = tensor_linear_offset(ot, coords);
            if (ioff >= imax || ooff >= o_max) continue;
            double v = read_elem(id, ioff, imax, it.dtype);
            if (spec.has_scale_bias) v = v * (double)spec.scale + (double)spec.bias;
            switch (spec.op_type) {
            case DML_OP_ELEMENT_WISE_ABS:      v = std::fabs(v); break;
            case DML_OP_ELEMENT_WISE_CLIP:     v = std::min((double)spec.clip_max, std::max((double)spec.clip_min, v)); break;
            case DML_OP_ACTIVATION_RELU:
            case DML_OP_ACTIVATION_SIGMOID:
            case DML_OP_ACTIVATION_TANH:
            case DML_OP_ACTIVATION_LINEAR:
            case DML_OP_ACTIVATION_LEAKY_RELU: v = apply_activation(spec.op_type, v, spec.alpha, spec.beta); break;
            default: break;
            }
            write_elem(od, ooff, o_max, ot.dtype, v);
        }
        return;
    }
    case DML_OP_ELEMENT_WISE_ADD:
    case DML_OP_ELEMENT_WISE_SUBTRACT:
    case DML_OP_ELEMENT_WISE_MULTIPLY:
    case DML_OP_ELEMENT_WISE_DIVIDE:
    case DML_OP_ELEMENT_WISE_MAX:
    case DML_OP_ELEMENT_WISE_MIN: {
        if (!in_ok(0) || !in_ok(1)) return;
        const TensorInfo &at = spec.inputs[0];
        const TensorInfo &bt = spec.inputs[1];
        UINT64 amax = in_max(0), bmax = in_max(1);
        std::vector<UINT32> coords;
        for (UINT64 i = 0; i < ot.elem_count; ++i) {
            index_to_coords(i, ot.sizes, coords);
            UINT64 aoff = tensor_linear_offset(at, coords);
            UINT64 boff = tensor_linear_offset(bt, coords);
            UINT64 ooff = tensor_linear_offset(ot, coords);
            if (aoff >= amax || boff >= bmax || ooff >= o_max) continue;
            double av = read_elem(ins[0].data, aoff, amax, at.dtype);
            double bv = read_elem(ins[1].data, boff, bmax, bt.dtype);
            double rv = 0.0;
            switch (spec.op_type) {
            case DML_OP_ELEMENT_WISE_ADD:      rv = av + bv; break;
            case DML_OP_ELEMENT_WISE_SUBTRACT: rv = av - bv; break;
            case DML_OP_ELEMENT_WISE_MULTIPLY: rv = av * bv; break;
            case DML_OP_ELEMENT_WISE_DIVIDE:   rv = bv != 0.0 ? av / bv : 0.0; break;
            case DML_OP_ELEMENT_WISE_MAX:      rv = av > bv ? av : bv; break;
            case DML_OP_ELEMENT_WISE_MIN:      rv = av < bv ? av : bv; break;
            default: break;
            }
            write_elem(od, ooff, o_max, ot.dtype, rv);
        }
        return;
    }
    case DML_OP_VALUE_SCALE_2D: {
        if (!in_ok(0)) return;
        const TensorInfo &it = spec.inputs[0];
        UINT64 imax = in_max(0);
        std::vector<UINT32> coords;
        for (UINT64 i = 0; i < ot.elem_count; ++i) {
            index_to_coords(i, ot.sizes, coords);
            UINT64 ioff = tensor_linear_offset(it, coords);
            UINT64 ooff = tensor_linear_offset(ot, coords);
            if (ioff >= imax || ooff >= o_max) continue;
            UINT32 ch = coords.size() >= 2 ? coords[1] : 0;
            double b = ch < spec.channel_bias.size() ? (double)spec.channel_bias[ch] : 0.0;
            double v = read_elem(ins[0].data, ioff, imax, it.dtype) * (double)spec.scale + b;
            write_elem(od, ooff, o_max, ot.dtype, v);
        }
        return;
    }
    case DML_OP_GEMM: {
        if (!in_ok(0) || !in_ok(1)) return;
        const TensorInfo &at = spec.inputs[0];
        const TensorInfo &bt = spec.inputs[1];
        bool has_c = spec.inputs.size() >= 3 && in_ok(2);
        const TensorInfo *ct = has_c ? &spec.inputs[2] : nullptr;
        UINT64 amax = in_max(0), bmax = in_max(1), cmax = has_c ? in_max(2) : 0;

        size_t nd = ot.sizes.size();
        if (nd < 2 || at.sizes.size() != nd || bt.sizes.size() != nd) return;
        UINT32 K = spec.trans_a ? at.sizes[nd - 2] : at.sizes[nd - 1];

        std::vector<UINT32> ocoords(nd, 0), acoords(nd, 0), bcoords(nd, 0);
        for (UINT64 oi = 0; oi < ot.elem_count; ++oi) {
            index_to_coords(oi, ot.sizes, ocoords);
            UINT32 m = ocoords[nd - 2];
            UINT32 n = ocoords[nd - 1];
            for (size_t d = 0; d + 2 < nd; ++d) {
                acoords[d] = ocoords[d];
                bcoords[d] = ocoords[d];
            }
            double acc = 0.0;
            for (UINT32 k = 0; k < K; ++k) {
                acoords[nd - 2] = spec.trans_a ? k : m;
                acoords[nd - 1] = spec.trans_a ? m : k;
                bcoords[nd - 2] = spec.trans_b ? n : k;
                bcoords[nd - 1] = spec.trans_b ? k : n;
                UINT64 aoff = tensor_linear_offset(at, acoords);
                UINT64 boff = tensor_linear_offset(bt, bcoords);
                if (aoff < amax && boff < bmax)
                    acc += read_elem(ins[0].data, aoff, amax, at.dtype) *
                           read_elem(ins[1].data, boff, bmax, bt.dtype);
            }
            double val = (double)spec.alpha * acc;
            if (has_c && ct) {
                UINT64 coff = tensor_linear_offset(*ct, ocoords);
                if (coff < cmax)
                    val += (double)spec.beta * read_elem(ins[2].data, coff, cmax, ct->dtype);
            }
            if (spec.fused_act_type != 0)
                val = apply_activation(spec.fused_act_type, val, spec.fused_alpha, spec.fused_beta);
            write_elem(od, tensor_linear_offset(ot, ocoords), o_max, ot.dtype, val);
        }
        return;
    }
    case DML_OP_REDUCE: {
        if (!in_ok(0)) return;
        const TensorInfo &it = spec.inputs[0];
        UINT64 imax = in_max(0);
        size_t nd = it.sizes.size();
        if (ot.sizes.size() != nd) return;
        std::vector<bool> is_reduced(nd, false);
        for (UINT32 ax : spec.reduce_axes) {
            if (ax < nd) is_reduced[ax] = true;
        }
        std::vector<UINT32> ocoords(nd, 0);
        std::vector<UINT32> icoords(nd, 0);
        for (UINT64 oi = 0; oi < ot.elem_count; ++oi) {
            index_to_coords(oi, ot.sizes, ocoords);
            UINT64 red_total = 1;
            for (size_t d = 0; d < nd; ++d) {
                if (is_reduced[d]) red_total *= it.sizes[d];
            }
            double acc = 0.0;
            if (spec.reduce_fn == DML_REDUCE_MULTIPLY) acc = 1.0;
            else if (spec.reduce_fn == DML_REDUCE_MAX || spec.reduce_fn == DML_REDUCE_ARGMAX)
                acc = -std::numeric_limits<double>::infinity();
            else if (spec.reduce_fn == DML_REDUCE_MIN || spec.reduce_fn == DML_REDUCE_ARGMIN)
                acc = std::numeric_limits<double>::infinity();
            UINT64 best_idx = 0;

            for (UINT64 ri = 0; ri < red_total; ++ri) {
                UINT64 rem = ri;
                for (int d = (int)nd - 1; d >= 0; --d) {
                    if (is_reduced[d]) {
                        icoords[d] = (UINT32)(rem % it.sizes[d]);
                        rem /= it.sizes[d];
                    } else {
                        icoords[d] = ocoords[d];
                    }
                }
                UINT64 ioff = tensor_linear_offset(it, icoords);
                if (ioff >= imax) continue;
                double v = read_elem(ins[0].data, ioff, imax, it.dtype);
                switch (spec.reduce_fn) {
                case DML_REDUCE_SUM:
                case DML_REDUCE_AVERAGE:    acc += v; break;
                case DML_REDUCE_L1:         acc += std::fabs(v); break;
                case DML_REDUCE_L2:
                case DML_REDUCE_SUM_SQUARE: acc += v * v; break;
                case DML_REDUCE_MULTIPLY:   acc *= v; break;
                case DML_REDUCE_MAX:        if (v > acc) acc = v; break;
                case DML_REDUCE_MIN:        if (v < acc) acc = v; break;
                case DML_REDUCE_ARGMAX:     if (v > acc) { acc = v; best_idx = ri; } break;
                case DML_REDUCE_ARGMIN:     if (v < acc) { acc = v; best_idx = ri; } break;
                default: break;
                }
            }
            double out_val = acc;
            if (spec.reduce_fn == DML_REDUCE_AVERAGE && red_total > 0) out_val = acc / (double)red_total;
            else if (spec.reduce_fn == DML_REDUCE_L2) out_val = std::sqrt(acc);
            else if (spec.reduce_fn == DML_REDUCE_ARGMAX || spec.reduce_fn == DML_REDUCE_ARGMIN)
                out_val = (double)best_idx;
            write_elem(od, tensor_linear_offset(ot, ocoords), o_max, ot.dtype, out_val);
        }
        return;
    }
    default:
        return;
    }
}

/* ---- Concrete DirectML COM Objects ---- */

class DmlDevice;

class DmlDebugTearoff final : public IDMLDebugDevice {
    DmlDevice *parent_;
    LONG       refs_ = 1;
public:
    explicit DmlDebugTearoff(DmlDevice *dev);
    ~DmlDebugTearoff();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG   WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG   WINAPI Release() override;
    void    WINAPI SetMuteDebugOutput(BOOL mute) override;
};

template <class Derived, class I> class DmlLiveCom : public tt::LiveCom<Derived, I> {
    LONG own_refs_ = 1;
public:
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    [[gnu::noinline, gnu::cold]] void WINAPI release_zero_cold()
    {
        this->unreg();
        Derived::destroy(static_cast<Derived *>(this));
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_zero_cold();
        return (ULONG)r;
    }
};

class DmlOperator final : public DmlLiveCom<DmlOperator, IDMLOperator> {
    DmlDevice       *dev_;
    PrivateDataStore pdata_;
    OperatorSpec     spec_;
public:
    DmlOperator(DmlDevice *dev, OperatorSpec spec);
    ~DmlOperator();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    const OperatorSpec &spec() const { return spec_; }
    DmlDevice          *device() const { return dev_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDMLObject, &IID_IDMLDeviceChild, &IID_IDMLOperator });
    }
    HRESULT WINAPI GetPrivateData(const GUID &g, UINT32 *sz, void *d) override { return pdata_.get(g, sz, d); }
    HRESULT WINAPI SetPrivateData(const GUID &g, UINT32 sz, const void *d) override { return pdata_.set(g, sz, d); }
    HRESULT WINAPI SetPrivateDataInterface(const GUID &g, const tt::IUnknown *d) override { return pdata_.set_iface_pinned(this, g, d); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return pdata_.set_name(name); }
    HRESULT WINAPI GetDevice(const GUID &riid, void **ppv) override;
};

struct GraphNode {
    bool                 is_constant = false;
    OperatorSpec         spec;
    std::vector<uint8_t> const_data;
};

struct GraphSlotSource {
    enum Kind : uint8_t { None = 0, GraphInput = 1, ConstantNode = 2, TempBuf = 3 } kind = None;
    UINT32 index = 0;
};

struct GraphExecStep {
    UINT32                           node_index = 0;
    std::vector<GraphSlotSource>     in_sources;
    std::vector<INT32>               out_temp_idx;
    std::vector<std::vector<UINT32>> out_graph_outs;
};

struct GraphDirectCopy {
    UINT32 src_node = 0;
    UINT32 graph_out = 0;
};

struct GraphPlan {
    bool                         is_graph = false;
    UINT32                       input_count = 0;
    UINT32                       output_count = 0;
    std::vector<GraphNode>       nodes;
    std::vector<uint64_t>        temp_sizes;
    std::vector<GraphExecStep>   steps;
    std::vector<GraphDirectCopy> direct_copies;
};

static void execute_graph_cpu(const GraphPlan &g,
                              const std::vector<MappedBinding> &graph_ins,
                              const std::vector<MappedBinding> &graph_outs)
{
    std::vector<std::unique_ptr<uint8_t[]>> temps;
    if (!g.temp_sizes.empty()) {
        size_t tvec_cb = 0;
        if (!tt::checked_mul(g.temp_sizes.size(), sizeof(std::unique_ptr<uint8_t[]>), &tvec_cb) ||
            !tt::try_alloc_probe(tvec_cb))
            return;
        temps.resize(g.temp_sizes.size());
        for (size_t i = 0; i < g.temp_sizes.size(); ++i) {
            UINT64 sz = g.temp_sizes[i];
            if (sz == 0) continue;
            if (sz > (UINT64)SIZE_MAX) return;
            temps[i].reset(new (std::nothrow) uint8_t[(size_t)sz]());
            if (!temps[i]) return;
        }
    }

    for (const GraphDirectCopy &dc : g.direct_copies) {
        if (dc.src_node >= g.nodes.size() || dc.graph_out >= graph_outs.size()) continue;
        const auto &cd = g.nodes[dc.src_node].const_data;
        const MappedBinding &dst = graph_outs[dc.graph_out];
        if (dst.data && !cd.empty()) {
            size_t n = (size_t)std::min<UINT64>((UINT64)cd.size(), dst.size);
            memcpy(dst.data, cd.data(), n);
        }
    }

    std::vector<MappedBinding> node_ins;
    std::vector<MappedBinding> node_outs;
    for (const GraphExecStep &step : g.steps) {
        if (step.node_index >= g.nodes.size()) continue;
        const GraphNode &node = g.nodes[step.node_index];
        if (node.is_constant) continue;

        node_ins.assign(step.in_sources.size(), MappedBinding{});
        for (size_t i = 0; i < step.in_sources.size(); ++i) {
            const GraphSlotSource &src = step.in_sources[i];
            if (src.kind == GraphSlotSource::GraphInput && src.index < graph_ins.size()) {
                node_ins[i].data = graph_ins[src.index].data;
                node_ins[i].size = graph_ins[src.index].size;
                node_ins[i].mapped = graph_ins[src.index].mapped;
            } else if (src.kind == GraphSlotSource::ConstantNode && src.index < g.nodes.size()) {
                const auto &cd = g.nodes[src.index].const_data;
                node_ins[i].data = cd.empty() ? nullptr : const_cast<uint8_t *>(cd.data());
                node_ins[i].size = cd.size();
                node_ins[i].mapped = !cd.empty();
            } else if (src.kind == GraphSlotSource::TempBuf && src.index < temps.size() && temps[src.index]) {
                node_ins[i].data = temps[src.index].get();
                node_ins[i].size = g.temp_sizes[src.index];
                node_ins[i].mapped = true;
            }
        }

        size_t nout = node.spec.outputs.size();
        node_outs.assign(nout, MappedBinding{});
        for (size_t oi = 0; oi < nout; ++oi) {
            INT32 ti = oi < step.out_temp_idx.size() ? step.out_temp_idx[oi] : -1;
            if (ti >= 0 && (size_t)ti < temps.size() && temps[(size_t)ti]) {
                node_outs[oi].data = temps[(size_t)ti].get();
                node_outs[oi].size = g.temp_sizes[(size_t)ti];
                node_outs[oi].mapped = true;
            } else if (oi < step.out_graph_outs.size() && !step.out_graph_outs[oi].empty()) {
                UINT32 go = step.out_graph_outs[oi][0];
                if (go < graph_outs.size()) {
                    node_outs[oi].data = graph_outs[go].data;
                    node_outs[oi].size = graph_outs[go].size;
                    node_outs[oi].mapped = graph_outs[go].mapped;
                }
            }
        }

        execute_operator_cpu(node.spec, node_ins, node_outs);

        /* Fan-out node outputs to any graph output buffers that did not bind directly */
        for (size_t oi = 0; oi < nout && oi < step.out_graph_outs.size(); ++oi) {
            if (!node_outs[oi].data || node_outs[oi].size == 0) continue;
            INT32 ti = oi < step.out_temp_idx.size() ? step.out_temp_idx[oi] : -1;
            size_t start_k = (ti >= 0) ? 0 : 1;
            for (size_t k = start_k; k < step.out_graph_outs[oi].size(); ++k) {
                UINT32 go = step.out_graph_outs[oi][k];
                if (go < graph_outs.size() && graph_outs[go].data && graph_outs[go].size > 0) {
                    size_t n = (size_t)std::min<UINT64>(node_outs[oi].size, graph_outs[go].size);
                    memcpy(graph_outs[go].data, node_outs[oi].data, n);
                }
            }
        }
    }
}

class DmlCompiledOperator final : public DmlLiveCom<DmlCompiledOperator, IDMLCompiledOperator> {
    DmlDevice       *dev_;
    PrivateDataStore pdata_;
    OperatorSpec     spec_;
    GraphPlan        graph_;
    UINT32           exec_flags_;
public:
    DmlCompiledOperator(DmlDevice *dev, OperatorSpec spec, UINT32 flags);
    DmlCompiledOperator(DmlDevice *dev, GraphPlan graph, UINT32 flags);
    ~DmlCompiledOperator();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    const OperatorSpec &spec() const { return spec_; }
    bool                is_graph() const { return graph_.is_graph; }
    const GraphPlan    &graph() const { return graph_; }
    DmlDevice          *device() const { return dev_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDMLObject, &IID_IDMLDeviceChild, &IID_IDMLPageable,
                              &IID_IDMLDispatchable, &IID_IDMLCompiledOperator });
    }
    HRESULT WINAPI GetPrivateData(const GUID &g, UINT32 *sz, void *d) override { return pdata_.get(g, sz, d); }
    HRESULT WINAPI SetPrivateData(const GUID &g, UINT32 sz, const void *d) override { return pdata_.set(g, sz, d); }
    HRESULT WINAPI SetPrivateDataInterface(const GUID &g, const tt::IUnknown *d) override { return pdata_.set_iface_pinned(this, g, d); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return pdata_.set_name(name); }
    HRESULT WINAPI GetDevice(const GUID &riid, void **ppv) override;

    DML_BINDING_PROPERTIES *WINAPI __attribute__((no_stack_protector)) GetBindingProperties(DML_BINDING_PROPERTIES *ret) override
    {
        if (ret && tt_mem_writable(ret, sizeof(*ret))) {
            DML_BINDING_PROPERTIES props = {};
            props.RequiredDescriptorCount = graph_.is_graph
                ? (UINT32)(graph_.input_count + graph_.output_count + 1)
                : (UINT32)(spec_.inputs.size() + spec_.outputs.size() + 1);
            props.TemporaryResourceSize   = 0;
            props.PersistentResourceSize  = 0;
            memcpy(ret, &props, sizeof(props));
        }
        return ret;
    }
};

class DmlOperatorInitializer final : public DmlLiveCom<DmlOperatorInitializer, IDMLOperatorInitializer> {
    DmlDevice                             *dev_;
    PrivateDataStore                       pdata_;
    pthread_mutex_t                        lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::ComPtr<DmlCompiledOperator>> ops_;
public:
    explicit DmlOperatorInitializer(DmlDevice *dev);
    ~DmlOperatorInitializer();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDMLObject, &IID_IDMLDeviceChild, &IID_IDMLPageable,
                              &IID_IDMLDispatchable, &IID_IDMLOperatorInitializer });
    }
    HRESULT WINAPI GetPrivateData(const GUID &g, UINT32 *sz, void *d) override { return pdata_.get(g, sz, d); }
    HRESULT WINAPI SetPrivateData(const GUID &g, UINT32 sz, const void *d) override { return pdata_.set(g, sz, d); }
    HRESULT WINAPI SetPrivateDataInterface(const GUID &g, const tt::IUnknown *d) override { return pdata_.set_iface_pinned(this, g, d); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return pdata_.set_name(name); }
    HRESULT WINAPI GetDevice(const GUID &riid, void **ppv) override;

    DML_BINDING_PROPERTIES *WINAPI GetBindingProperties(DML_BINDING_PROPERTIES *ret) override
    {
        UINT32 count = 0;
        {
            tt::ScopedLock lk(lock_);
            count = (UINT32)ops_.size();
        }
        if (ret && tt_mem_writable(ret, sizeof(*ret))) {
            DML_BINDING_PROPERTIES props = {};
            props.RequiredDescriptorCount = count + 1;
            props.TemporaryResourceSize   = 0;
            props.PersistentResourceSize  = 0;
            memcpy(ret, &props, sizeof(props));
        }
        return ret;
    }

    HRESULT WINAPI Reset(UINT32 operatorCount, IDMLCompiledOperator *const *operators) override
    {
        if (operatorCount > 0 && (!operators || !tt_probe_read_array(operators, operatorCount, sizeof(void *))))
            return E_INVALIDARG;
        size_t ptr_cb = 0;
        if (operatorCount > 0 && !tt::checked_mul((size_t)operatorCount, sizeof(void *), &ptr_cb))
            return E_OUTOFMEMORY;
        std::unique_ptr<IDMLCompiledOperator *[]> snap(operatorCount ? new (std::nothrow) IDMLCompiledOperator *[operatorCount] : nullptr);
        if (operatorCount > 0 && !snap) return E_OUTOFMEMORY;
        if (operatorCount > 0 && !tt_probe_peek_copy(snap.get(), operators, ptr_cb)) return E_INVALIDARG;
        std::vector<tt::ComPtr<DmlCompiledOperator>> next;
        if (operatorCount > 0) {
            size_t vec_cb = 0;
            if (!tt::checked_mul((size_t)operatorCount, sizeof(tt::ComPtr<DmlCompiledOperator>), &vec_cb))
                return E_OUTOFMEMORY;
            if (!tt::try_alloc_probe(vec_cb)) return E_OUTOFMEMORY;
            next.reserve(operatorCount);
        }
        for (UINT32 i = 0; i < operatorCount; ++i) {
            auto co = DmlCompiledOperator::acquire(snap[i]);
            if (!co || co->device() != dev_) return E_INVALIDARG;
            next.push_back(std::move(co));
        }
        std::vector<tt::ComPtr<DmlCompiledOperator>> old;
        {
            tt::ScopedLock lk(lock_);
            old.swap(ops_);
            ops_.swap(next);
        }
        old.clear();
        return S_OK;
    }
};

struct BoundSlot {
    tt::ComBox<tt::IUnknown> res;
    UINT64                   offset = 0;
    UINT64                   size = 0;
};

class DmlBindingTable final : public DmlLiveCom<DmlBindingTable, IDMLBindingTable> {
    DmlDevice               *dev_;
    PrivateDataStore         pdata_;
    pthread_mutex_t          lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBox<tt::IUnknown> dispatchable_;
    std::vector<BoundSlot>   inputs_;
    std::vector<BoundSlot>   outputs_;
    BoundSlot                temp_;
    BoundSlot                persistent_;

    struct BindDropState {
        tt::ComBox<tt::IUnknown> disp;
        std::vector<BoundSlot>   ins, outs;
        BoundSlot                tmp, pers;
        BindDropState           *free_next = nullptr;
    };
    struct BindStatePool {
        static constexpr unsigned CAP = 16u;
        static constexpr size_t VEC_CAP_LIMIT = 64u;
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        BindDropState *head = nullptr;
        unsigned cnt = 0;
        bool dead = false;
        ~BindStatePool()
        {
            BindDropState *list = nullptr;
            {
                tt::ScopedLock lk(mu);
                dead = true;
                list = head;
                head = nullptr;
                cnt = 0;
            }
            while (BindDropState *st = list) { list = st->free_next; delete st; }
        }
        BindDropState *alloc()
        {
            BindDropState *st = nullptr;
            {
                tt::ScopedLock lk(mu);
                if (head) { st = head; head = st->free_next; st->free_next = nullptr; cnt--; }
            }
            return st ? st : new (std::nothrow) BindDropState();
        }
        void release(BindDropState *st)
        {
            if (!st) return;
            st->tmp.offset = 0; st->tmp.size = 0;
            st->pers.offset = 0; st->pers.size = 0;
            if (st->ins.capacity() > VEC_CAP_LIMIT) std::vector<BoundSlot>().swap(st->ins);
            else st->ins.clear();
            if (st->outs.capacity() > VEC_CAP_LIMIT) std::vector<BoundSlot>().swap(st->outs);
            else st->outs.clear();
            {
                tt::ScopedLock lk(mu);
                if (!dead && cnt < CAP) { st->free_next = head; head = st; cnt++; return; }
            }
            delete st;
        }
    };
    static BindStatePool bind_pool_;
    [[gnu::noinline]] static BindDropState *WINAPI alloc_bind_state() { return bind_pool_.alloc(); }
    [[gnu::noinline]] static void WINAPI recycle_bind_state(BindDropState *st) { bind_pool_.release(st); }
    [[gnu::noinline]] static void WINAPI drop_bind_state_ms(BindDropState *st)
    {
        if (!st || tt_unwind_ending) return;
        tt::UnwindUndo re_guard(st, drop_bind_state);
        while (!st->outs.empty()) { BoundSlot s = std::move(st->outs.back()); st->outs.pop_back(); s.res.reset(); }
        while (!st->ins.empty())  { BoundSlot s = std::move(st->ins.back());  st->ins.pop_back();  s.res.reset(); }
        if (st->pers.res) st->pers.res.reset();
        if (st->tmp.res)  st->tmp.res.reset();
        if (st->disp)     st->disp.reset();
        re_guard.end();
        recycle_bind_state(st);
    }
    static void drop_bind_state(void *p) { drop_bind_state_ms(static_cast<BindDropState *>(p)); }

    [[gnu::noinline]] static BindDropState *WINAPI parse_bindings_state(UINT32 count, const DML_BINDING_DESC *descs)
    {
        auto *st = alloc_bind_state();
        if (!st) return nullptr;
        if (count == 0) return st;
        if (!descs || !tt_probe_read_array(descs, count, sizeof(DML_BINDING_DESC))) {
            recycle_bind_state(st);
            return nullptr;
        }
        struct RawBind { tt::IUnknown *buf; UINT64 off, sz; };
        size_t raw_cb = 0, ins_cb = 0;
        if (!tt::checked_mul((size_t)count, sizeof(RawBind), &raw_cb) ||
            !tt::checked_mul((size_t)count, sizeof(BoundSlot), &ins_cb)) {
            recycle_bind_state(st);
            return nullptr;
        }
        RawBind stack_raw[8];
        RawBind *heap_raw = nullptr;
        RawBind *raw = stack_raw;
        if (count > 8) {
            heap_raw = new (std::nothrow) RawBind[count];
            if (!heap_raw) { recycle_bind_state(st); return nullptr; }
            raw = heap_raw;
        }
        /* Pre-verify fallible capacity for st->ins before std::vector::reserve (under -fno-exceptions). */
        if (st->ins.capacity() < count && !tt::try_alloc_probe(ins_cb)) { delete[] heap_raw; recycle_bind_state(st); return nullptr; }
        for (UINT32 i = 0; i < count; ++i) {
            DML_BINDING_DESC d = {};
            if (!tt_probe_peek_copy(&d, descs + i, sizeof(d))) { delete[] heap_raw; recycle_bind_state(st); return nullptr; }
            RawBind rb = { nullptr, 0, 0 };
            if (d.Type == DML_BINDING_TYPE_BUFFER && d.Desc) {
                DML_BUFFER_BINDING bb = {};
                if (tt_probe_peek_copy(&bb, d.Desc, sizeof(bb)) && bb.Buffer) {
                    rb.buf = bb.Buffer; rb.off = bb.Offset; rb.sz = bb.SizeInBytes;
                }
            }
            raw[i] = rb;
        }
        if (st->ins.capacity() < count) st->ins.reserve(count);
        tt::UnwindUndo st_undo(st, drop_bind_state);
        tt::UnwindUndo raw_undo(heap_raw, [](void *p) { delete[] static_cast<RawBind *>(p); });
        for (UINT32 i = 0; i < count; ++i) {
            const RawBind &rb = raw[i];
            BoundSlot slot = {};
            if (rb.buf) {
                slot.res = tt::ComBox<tt::IUnknown>::retain(rb.buf);
                slot.offset = rb.off;
                slot.size = rb.sz;
            }
            st->ins.push_back(std::move(slot));
        }
        raw_undo.end();
        delete[] heap_raw;
        st_undo.end();
        return st;
    }

    [[gnu::noinline]] static BindDropState *WINAPI parse_single_state(const DML_BINDING_DESC *desc, bool is_pers)
    {
        auto *st = alloc_bind_state();
        if (!st) return nullptr;
        if (!desc || !tt_probe_read_obj(desc)) return st;
        DML_BINDING_DESC d = {};
        if (!tt_peek_copy(&d, desc, sizeof(d))) return st;
        if (d.Type == DML_BINDING_TYPE_BUFFER && d.Desc &&
            tt_probe_read_obj(static_cast<const DML_BUFFER_BINDING *>(d.Desc))) {
            DML_BUFFER_BINDING bb = {};
            if (tt_peek_copy(&bb, d.Desc, sizeof(bb)) && bb.Buffer) {
                tt::UnwindUndo st_undo(st, drop_bind_state);
                BoundSlot &slot = is_pers ? st->pers : st->tmp;
                slot.res = tt::ComBox<tt::IUnknown>::retain(bb.Buffer);
                slot.offset = bb.Offset;
                slot.size = bb.SizeInBytes;
                st_undo.end();
            }
        }
        return st;
    }

    [[gnu::noinline, gnu::cold]] void WINAPI bind_single_oom_cold(const DML_BINDING_DESC *binding, bool is_pers)
    {
        BoundSlot next = {};
        if (binding && tt_probe_read_obj(binding)) {
            DML_BINDING_DESC d = {};
            if (tt_peek_copy(&d, binding, sizeof(d)) && d.Type == DML_BINDING_TYPE_BUFFER && d.Desc &&
                tt_probe_read_obj(static_cast<const DML_BUFFER_BINDING *>(d.Desc))) {
                DML_BUFFER_BINDING bb = {};
                if (tt_peek_copy(&bb, d.Desc, sizeof(bb)) && bb.Buffer) {
                    next.res = tt::ComBox<tt::IUnknown>::retain(bb.Buffer);
                    next.offset = bb.Offset;
                    next.size = bb.SizeInBytes;
                }
            }
        }
        tt::ScopedLock lk(lock_);
        BoundSlot &dst = is_pers ? persistent_ : temp_;
        next.res.swap(dst.res);
        dst.offset = next.offset;
        dst.size = next.size;
    }

    [[gnu::noinline]] static BindDropState *WINAPI parse_reset_state(const DML_BINDING_TABLE_DESC *desc, HRESULT *hr_out)
    {
        auto *st = alloc_bind_state();
        if (!st) { *hr_out = E_OUTOFMEMORY; return nullptr; }
        if (desc) {
            if (!tt_probe_read_obj(desc)) { recycle_bind_state(st); *hr_out = E_POINTER; return nullptr; }
            DML_BINDING_TABLE_DESC d = {};
            if (!tt_peek_copy(&d, desc, sizeof(d))) { recycle_bind_state(st); *hr_out = E_POINTER; return nullptr; }
            if (d.Dispatchable) {
                tt::UnwindUndo st_undo(st, drop_bind_state);
                auto co = DmlCompiledOperator::acquire(d.Dispatchable);
                if (co) {
                    st->disp = tt::ComBox<tt::IUnknown>::retain(static_cast<IDMLCompiledOperator *>(co.get()));
                } else {
                    auto init = DmlOperatorInitializer::acquire(d.Dispatchable);
                    if (!init) { st_undo.end(); recycle_bind_state(st); *hr_out = E_INVALIDARG; return nullptr; }
                    st->disp = tt::ComBox<tt::IUnknown>::retain(static_cast<IDMLOperatorInitializer *>(init.get()));
                }
                st_undo.end();
            }
        }
        *hr_out = S_OK;
        return st;
    }

    [[gnu::noinline]] void WINAPI __attribute__((no_stack_protector)) bind_array(UINT32 bindingCount, const DML_BINDING_DESC *bindings, bool is_output)
    {
        tt::SelfPin<DmlBindingTable> self_pin(this);
        BindDropState *st = parse_bindings_state(bindingCount, bindings);
        if (!st) return;
        {
            tt::ScopedLock lk(lock_);
            st->ins.swap(is_output ? outputs_ : inputs_);
        }
        drop_bind_state_ms(st);
    }

    [[gnu::noinline]] void WINAPI __attribute__((no_stack_protector)) bind_single(const DML_BINDING_DESC *binding, bool is_pers)
    {
        tt::SelfPin<DmlBindingTable> self_pin(this);
        BindDropState *st = parse_single_state(binding, is_pers);
        if (__builtin_expect(!st, 0)) { bind_single_oom_cold(binding, is_pers); return; }
        {
            tt::ScopedLock lk(lock_);
            BoundSlot &slot = is_pers ? st->pers : st->tmp;
            BoundSlot &dst = is_pers ? persistent_ : temp_;
            slot.res.swap(dst.res);
            std::swap(slot.offset, dst.offset);
            std::swap(slot.size, dst.size);
        }
        drop_bind_state_ms(st);
    }

public:
    explicit DmlBindingTable(DmlDevice *dev);
    ~DmlBindingTable();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    void snapshot(std::vector<BoundSlot> &ins, std::vector<BoundSlot> &outs)
    {
        tt::ScopedLock lk(lock_);
        ins = inputs_;
        outs = outputs_;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDMLObject, &IID_IDMLDeviceChild, &IID_IDMLBindingTable });
    }
    HRESULT WINAPI GetPrivateData(const GUID &g, UINT32 *sz, void *d) override { return pdata_.get(g, sz, d); }
    HRESULT WINAPI SetPrivateData(const GUID &g, UINT32 sz, const void *d) override { return pdata_.set(g, sz, d); }
    HRESULT WINAPI SetPrivateDataInterface(const GUID &g, const tt::IUnknown *d) override { return pdata_.set_iface_pinned(this, g, d); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return pdata_.set_name(name); }
    HRESULT WINAPI GetDevice(const GUID &riid, void **ppv) override;

    void WINAPI BindInputs(UINT32 bindingCount, const DML_BINDING_DESC *bindings) override
    {
        bind_array(bindingCount, bindings, false);
    }

    void WINAPI BindOutputs(UINT32 bindingCount, const DML_BINDING_DESC *bindings) override
    {
        bind_array(bindingCount, bindings, true);
    }

    void WINAPI BindTemporaryResource(const DML_BINDING_DESC *binding) override
    {
        bind_single(binding, false);
    }

    void WINAPI BindPersistentResource(const DML_BINDING_DESC *binding) override
    {
        bind_single(binding, true);
    }

    HRESULT WINAPI __attribute__((no_stack_protector)) Reset(const DML_BINDING_TABLE_DESC *desc) override
    {
        tt::SelfPin<DmlBindingTable> self_pin(this);
        HRESULT hr = S_OK;
        BindDropState *st = parse_reset_state(desc, &hr);
        if (!st) return hr;
        {
            tt::ScopedLock lk(lock_);
            st->disp.swap(dispatchable_);
            st->ins.swap(inputs_);
            st->outs.swap(outputs_);
            st->tmp.res.swap(temp_.res);
            st->tmp.offset = temp_.offset; st->tmp.size = temp_.size;
            temp_.offset = 0; temp_.size = 0;
            st->pers.res.swap(persistent_.res);
            st->pers.offset = persistent_.offset; st->pers.size = persistent_.size;
            persistent_.offset = 0; persistent_.size = 0;
        }
        drop_bind_state_ms(st);
        return S_OK;
    }
};

class DmlCommandRecorder final : public DmlLiveCom<DmlCommandRecorder, IDMLCommandRecorder> {
    DmlDevice       *dev_;
    PrivateDataStore pdata_;
public:
    explicit DmlCommandRecorder(DmlDevice *dev);
    ~DmlCommandRecorder();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDMLObject, &IID_IDMLDeviceChild, &IID_IDMLCommandRecorder });
    }
    HRESULT WINAPI GetPrivateData(const GUID &g, UINT32 *sz, void *d) override { return pdata_.get(g, sz, d); }
    HRESULT WINAPI SetPrivateData(const GUID &g, UINT32 sz, const void *d) override { return pdata_.set(g, sz, d); }
    HRESULT WINAPI SetPrivateDataInterface(const GUID &g, const tt::IUnknown *d) override { return pdata_.set_iface_pinned(this, g, d); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return pdata_.set_name(name); }
    HRESULT WINAPI GetDevice(const GUID &riid, void **ppv) override;

    struct DispatchState {
        DmlDevice                      *dev = nullptr;
        DmlStaging                     *stg = nullptr;
        bool                            stg_dirty = false;
        tt::ComPtr<DmlBindingTable>     bt;
        tt::ComPtr<DmlCompiledOperator> co;
        std::vector<BoundSlot>          ins, outs;
        std::vector<MappedBinding>      m_ins, m_outs;
        std::vector<size_t>             staged_ins, staged_outs;
        bool                            executed = false;
        DispatchState                  *free_next = nullptr;
    };
    struct DispatchStatePool {
        static constexpr unsigned CAP = 16u;
        static constexpr size_t VEC_CAP_LIMIT = 64u;
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        DispatchState *head = nullptr;
        unsigned cnt = 0;
        bool dead = false;
        ~DispatchStatePool()
        {
            DispatchState *list = nullptr;
            {
                tt::ScopedLock lk(mu);
                dead = true;
                list = head;
                head = nullptr;
                cnt = 0;
            }
            while (DispatchState *st = list) { list = st->free_next; delete st; }
        }
        DispatchState *alloc()
        {
            DispatchState *st = nullptr;
            {
                tt::ScopedLock lk(mu);
                if (head) { st = head; head = st->free_next; st->free_next = nullptr; cnt--; }
            }
            return st ? st : new (std::nothrow) DispatchState();
        }
        void release(DispatchState *st)
        {
            if (!st) return;
            if (st->ins.capacity() > VEC_CAP_LIMIT) std::vector<BoundSlot>().swap(st->ins);
            else st->ins.clear();
            if (st->outs.capacity() > VEC_CAP_LIMIT) std::vector<BoundSlot>().swap(st->outs);
            else st->outs.clear();
            if (st->m_ins.capacity() > VEC_CAP_LIMIT) std::vector<MappedBinding>().swap(st->m_ins);
            else st->m_ins.clear();
            if (st->m_outs.capacity() > VEC_CAP_LIMIT) std::vector<MappedBinding>().swap(st->m_outs);
            else st->m_outs.clear();
            if (st->staged_ins.capacity() > VEC_CAP_LIMIT) std::vector<size_t>().swap(st->staged_ins);
            else st->staged_ins.clear();
            if (st->staged_outs.capacity() > VEC_CAP_LIMIT) std::vector<size_t>().swap(st->staged_outs);
            else st->staged_outs.clear();
            st->stg_dirty = false; st->executed = false;
            {
                tt::ScopedLock lk(mu);
                if (!dead && cnt < CAP) { st->free_next = head; head = st; cnt++; return; }
            }
            delete st;
        }
    };
    static DispatchStatePool dispatch_pool_;
    static DispatchState *alloc_dispatch_state() { return dispatch_pool_.alloc(); }
    static void recycle_dispatch_state(DispatchState *st) { dispatch_pool_.release(st); }
    static void dispatch_cleanup(void *p);

    [[gnu::noinline]] void WINAPI record_dispatch_ms(tt::IUnknown *commandList, IDMLDispatchable *dispatchable,
                                                     IDMLBindingTable *bindings);

    void WINAPI RecordDispatch(tt::IUnknown *commandList, IDMLDispatchable *dispatchable,
                               IDMLBindingTable *bindings) override;
};

class DmlDevice final : public DmlLiveCom<DmlDevice, IDMLDevice1> {
    tt::ComBox<tt::IUnknown> d3d12_dev_;
    UINT32                   create_flags_ = 0;
    UINT32                   min_fl_ = DML_FEATURE_LEVEL_1_0;
    BOOL                     mute_debug_ = FALSE;
    PrivateDataStore         pdata_;
    pthread_mutex_t          staging_lock_ = PTHREAD_MUTEX_INITIALIZER;
    DmlStaging              *staging_ = nullptr;

public:
    DmlDevice(tt::ComBox<tt::IUnknown> d3d12_dev, UINT32 flags, UINT32 min_fl)
        : d3d12_dev_(std::move(d3d12_dev)), create_flags_(flags), min_fl_(min_fl) {}

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DmlDevice *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->pdata_.has_entries() || self->staging_ || self->d3d12_dev_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (auto *n = self->pdata_.pop_next_iface()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (DmlStaging *s = self->staging_) {
                self->staging_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                DmlStaging::destroy(s);
            }
            if (auto *dn = self->d3d12_dev_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                dn->release();
            }
            retry.end();
        }
        delete self;
    }

    ~DmlDevice()
    {
        pthread_mutex_destroy(&staging_lock_);
    }

    const tt::ComBox<tt::IUnknown> &d3d12_device() const { return d3d12_dev_; }

    DmlStaging *checkout_staging()
    {
        tt::ScopedLock l(staging_lock_);
        DmlStaging *s = staging_;
        staging_ = nullptr;
        return s;
    }

    void checkin_staging(DmlStaging *s)
    {
        if (!s) return;
        DmlStaging *drop = nullptr;
        {
            tt::ScopedLock l(staging_lock_);
            if (!staging_) staging_ = s;
            else drop = s;
        }
        DmlStaging::destroy(drop);
    }

    void set_mute_debug(BOOL m) { __atomic_store_n(&mute_debug_, m ? TRUE : FALSE, __ATOMIC_RELEASE); }

    [[gnu::noinline, gnu::cold]] HRESULT WINAPI create_debug_tearoff(void **out)
    {
        if (!(create_flags_ & DML_CREATE_DEVICE_FLAG_DEBUG)) return E_NOINTERFACE;
        auto *dbg = new (std::nothrow) DmlDebugTearoff(this);
        if (!dbg) return E_OUTOFMEMORY;
        return tt_com_qi_publish_ref(out, static_cast<IDMLDebugDevice *>(dbg), static_cast<IDMLDebugDevice *>(dbg));
    }

    [[gnu::noinline]] HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        GUID g = {};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDMLObject || g == IID_IDMLDevice || g == IID_IDMLDevice1) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDMLDevice1 *>(this), static_cast<IDMLDevice1 *>(this));
        }
        if (g == IID_IDMLDebugDevice) return create_debug_tearoff(out);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetPrivateData(const GUID &g, UINT32 *sz, void *d) override { return pdata_.get(g, sz, d); }
    HRESULT WINAPI SetPrivateData(const GUID &g, UINT32 sz, const void *d) override { return pdata_.set(g, sz, d); }
    HRESULT WINAPI SetPrivateDataInterface(const GUID &g, const tt::IUnknown *d) override { return pdata_.set_iface_pinned(this, g, d); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return pdata_.set_name(name); }

    HRESULT WINAPI CheckFeatureSupport(UINT32 feature, UINT32 featureQueryDataSize,
                                       const void *featureQueryData,
                                       UINT32 featureSupportDataSize,
                                       void *featureSupportData) override
    {
        if (!featureSupportData || featureSupportDataSize == 0 ||
            !tt_mem_writable(featureSupportData, featureSupportDataSize))
            return E_INVALIDARG;

        if (feature == DML_FEATURE_TENSOR_DATA_TYPE_SUPPORT) {
            if (featureQueryDataSize != sizeof(DML_FEATURE_QUERY_TENSOR_DATA_TYPE_SUPPORT) ||
                !featureQueryData || !tt_mem_readable(featureQueryData, featureQueryDataSize) ||
                featureSupportDataSize != sizeof(DML_FEATURE_DATA_TENSOR_DATA_TYPE_SUPPORT))
                return E_INVALIDARG;
            DML_FEATURE_QUERY_TENSOR_DATA_TYPE_SUPPORT q = {};
            memcpy(&q, featureQueryData, sizeof(q));
            DML_FEATURE_DATA_TENSOR_DATA_TYPE_SUPPORT out = {};
            out.IsSupported = dtype_bytes(q.DataType) != 0 ? TRUE : FALSE;
            memcpy(featureSupportData, &out, sizeof(out));
            return S_OK;
        }

        if (feature == DML_FEATURE_FEATURE_LEVELS) {
            if (featureQueryDataSize != sizeof(DML_FEATURE_QUERY_FEATURE_LEVELS) ||
                !featureQueryData || !tt_mem_readable(featureQueryData, featureQueryDataSize) ||
                featureSupportDataSize != sizeof(DML_FEATURE_DATA_FEATURE_LEVELS))
                return E_INVALIDARG;
            DML_FEATURE_QUERY_FEATURE_LEVELS q = {};
            memcpy(&q, featureQueryData, sizeof(q));
            if (q.RequestedFeatureLevelCount == 0 || !q.RequestedFeatureLevels ||
                !tt_probe_read_array(q.RequestedFeatureLevels, q.RequestedFeatureLevelCount, sizeof(UINT32)))
                return E_INVALIDARG;
            UINT32 best = 0;
            for (UINT32 i = 0; i < q.RequestedFeatureLevelCount; ++i) {
                UINT32 fl = 0;
                memcpy(&fl, q.RequestedFeatureLevels + i, sizeof(fl));
                if (fl >= DML_FEATURE_LEVEL_1_0 && fl <= DML_MAX_FEATURE_LEVEL && fl > best)
                    best = fl;
            }
            if (best == 0) return DXGI_ERROR_UNSUPPORTED_;
            DML_FEATURE_DATA_FEATURE_LEVELS out = { best };
            memcpy(featureSupportData, &out, sizeof(out));
            return S_OK;
        }

        return E_INVALIDARG;
    }

    HRESULT WINAPI CreateOperator(const DML_OPERATOR_DESC *desc, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        OperatorSpec spec;
        if (!parse_operator_desc(desc, &spec)) return E_INVALIDARG;
        auto *op = new (std::nothrow) DmlOperator(this, std::move(spec));
        if (!op) return E_OUTOFMEMORY;
        op->publish();
        HRESULT hr = op->QueryInterface(iid, ppv);
        op->Release();
        return hr;
    }

    HRESULT WINAPI CompileOperator(IDMLOperator *op, UINT32 flags, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        if (flags & ~DML_EXECUTION_FLAG_VALID_MASK) return E_INVALIDARG;
        auto live_op = DmlOperator::acquire(op);
        if (!live_op || live_op->device() != this) return E_INVALIDARG;
        auto *co = new (std::nothrow) DmlCompiledOperator(this, live_op->spec(), flags);
        if (!co) return E_OUTOFMEMORY;
        co->publish();
        HRESULT hr = co->QueryInterface(iid, ppv);
        co->Release();
        return hr;
    }

    HRESULT WINAPI CreateOperatorInitializer(UINT32 operatorCount,
                                             IDMLCompiledOperator *const *operators,
                                             const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        auto *init = new (std::nothrow) DmlOperatorInitializer(this);
        if (!init) return E_OUTOFMEMORY;
        HRESULT hr = init->Reset(operatorCount, operators);
        if (hr < 0) {
            init->Release();
            return hr;
        }
        init->publish();
        hr = init->QueryInterface(iid, ppv);
        init->Release();
        return hr;
    }

    HRESULT WINAPI CreateCommandRecorder(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        auto *rec = new (std::nothrow) DmlCommandRecorder(this);
        if (!rec) return E_OUTOFMEMORY;
        rec->publish();
        HRESULT hr = rec->QueryInterface(iid, ppv);
        rec->Release();
        return hr;
    }

    HRESULT WINAPI CreateBindingTable(const DML_BINDING_TABLE_DESC *desc,
                                      const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        auto *bt = new (std::nothrow) DmlBindingTable(this);
        if (!bt) return E_OUTOFMEMORY;
        if (desc) {
            HRESULT hr = bt->Reset(desc);
            if (hr < 0) {
                bt->Release();
                return hr;
            }
        }
        bt->publish();
        HRESULT hr = bt->QueryInterface(iid, ppv);
        bt->Release();
        return hr;
    }

    HRESULT WINAPI Evict(UINT32 count, IDMLPageable *const *ppObjects) override
    {
        if (count > 0 && (!ppObjects || !tt_probe_read_array(ppObjects, count, sizeof(void *))))
            return E_INVALIDARG;
        for (UINT32 i = 0; i < count; ++i) {
            IDMLPageable *p = nullptr;
            memcpy(&p, ppObjects + i, sizeof(p));
            if (!p || (!DmlCompiledOperator::acquire(p) && !DmlOperatorInitializer::acquire(p)))
                return E_INVALIDARG;
        }
        return S_OK;
    }

    HRESULT WINAPI MakeResident(UINT32 count, IDMLPageable *const *ppObjects) override
    {
        return Evict(count, ppObjects);
    }

    HRESULT WINAPI GetDeviceRemovedReason() override
    {
        return S_OK;
    }

    HRESULT WINAPI GetParentDevice(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        tt::SelfPin<DmlDevice> self_pin(this);
        tt::IUnknown *d = d3d12_dev_.get();
        if (!d || !tt_probe_com_iface(d, 3, true)) return E_FAIL;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = d->QueryInterface(iid, ppv); }
        return hr;
    }

    HRESULT WINAPI CompileGraph(const DML_GRAPH_DESC *desc, UINT32 flags,
                                const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        if (flags & ~DML_EXECUTION_FLAG_VALID_MASK) return E_INVALIDARG;
        if (!desc || !tt_probe_read_obj(desc)) return E_INVALIDARG;
        DML_GRAPH_DESC gd = {};
        memcpy(&gd, desc, sizeof(gd));
        if (gd.NodeCount == 0 || !gd.Nodes || !tt_probe_read_array(gd.Nodes, gd.NodeCount, sizeof(DML_GRAPH_NODE_DESC)))
            return E_INVALIDARG;
        if (gd.InputEdgeCount > 0 && (!gd.InputEdges || !tt_probe_read_array(gd.InputEdges, gd.InputEdgeCount, sizeof(DML_GRAPH_EDGE_DESC))))
            return E_INVALIDARG;
        if (gd.OutputEdgeCount > 0 && (!gd.OutputEdges || !tt_probe_read_array(gd.OutputEdges, gd.OutputEdgeCount, sizeof(DML_GRAPH_EDGE_DESC))))
            return E_INVALIDARG;
        if (gd.IntermediateEdgeCount > 0 && (!gd.IntermediateEdges || !tt_probe_read_array(gd.IntermediateEdges, gd.IntermediateEdgeCount, sizeof(DML_GRAPH_EDGE_DESC))))
            return E_INVALIDARG;

        /* Single-node operator graph with zero edges preserves legacy fast path */
        if (gd.NodeCount == 1 && gd.InputEdgeCount == 0 && gd.OutputEdgeCount == 0 && gd.IntermediateEdgeCount == 0) {
            DML_GRAPH_NODE_DESC nd = {};
            memcpy(&nd, gd.Nodes, sizeof(nd));
            if (nd.Type == DML_GRAPH_NODE_TYPE_OPERATOR && nd.Desc &&
                tt_probe_read_obj(static_cast<const DML_OPERATOR_GRAPH_NODE_DESC *>(nd.Desc))) {
                DML_OPERATOR_GRAPH_NODE_DESC opnd = {};
                memcpy(&opnd, nd.Desc, sizeof(opnd));
                return CompileOperator(opnd.Operator, flags, iid, ppv);
            }
            return E_INVALIDARG;
        }

        if ((uint64_t)gd.InputCount + (uint64_t)gd.OutputCount + 1u > UINT32_MAX)
            return E_INVALIDARG;

        GraphPlan plan;
        plan.is_graph = true;
        plan.input_count = gd.InputCount;
        plan.output_count = gd.OutputCount;

        auto try_push = [](auto &v, auto &&val) -> bool {
            using T = typename std::remove_reference<decltype(v)>::type::value_type;
            if (v.size() == v.capacity()) {
                size_t next = v.capacity() ? v.capacity() : 4u;
                if (next <= v.size()) {
                    if (__builtin_mul_overflow(next, (size_t)2, &next)) next = v.size() + 1u;
                }
                if (next > v.max_size()) next = v.size() + 1u;
                if (next > v.max_size()) return false;
                size_t cb = 0;
                if (!tt::checked_mul(next, sizeof(T), &cb) || !tt::try_alloc_probe(cb)) {
                    next = v.size() + 1u;
                    if (next > v.max_size() || !tt::checked_mul(next, sizeof(T), &cb) || !tt::try_alloc_probe(cb))
                        return false;
                }
                v.reserve(next);
            }
            v.push_back(std::forward<decltype(val)>(val));
            return true;
        };

        size_t nodes_cb = 0;
        if ((size_t)gd.NodeCount > plan.nodes.max_size() ||
            !tt::checked_mul((size_t)gd.NodeCount, sizeof(GraphNode), &nodes_cb) || !tt::try_alloc_probe(nodes_cb))
            return E_OUTOFMEMORY;
        plan.nodes.resize(gd.NodeCount);

        for (UINT32 i = 0; i < gd.NodeCount; ++i) {
            DML_GRAPH_NODE_DESC nd = {};
            if (!tt_probe_peek_copy(&nd, gd.Nodes + i, sizeof(nd))) return E_INVALIDARG;
            if (nd.Type == DML_GRAPH_NODE_TYPE_OPERATOR) {
                if (!nd.Desc || !tt_probe_read_obj(static_cast<const DML_OPERATOR_GRAPH_NODE_DESC *>(nd.Desc)))
                    return E_INVALIDARG;
                DML_OPERATOR_GRAPH_NODE_DESC opnd = {};
                memcpy(&opnd, nd.Desc, sizeof(opnd));
                auto live_op = DmlOperator::acquire(opnd.Operator);
                if (!live_op || live_op->device() != this) return E_INVALIDARG;
                plan.nodes[i].is_constant = false;
                plan.nodes[i].spec = live_op->spec();
            } else if (nd.Type == DML_GRAPH_NODE_TYPE_CONSTANT) {
                if (!nd.Desc || !tt_probe_read_obj(static_cast<const DML_CONSTANT_DATA_GRAPH_NODE_DESC *>(nd.Desc)))
                    return E_INVALIDARG;
                DML_CONSTANT_DATA_GRAPH_NODE_DESC cnd = {};
                memcpy(&cnd, nd.Desc, sizeof(cnd));
                if (cnd.DataSize > 0 && (!cnd.Data || !tt_mem_readable(cnd.Data, cnd.DataSize)))
                    return E_INVALIDARG;
                plan.nodes[i].is_constant = true;
                if (cnd.DataSize > 0) {
                    if (cnd.DataSize > plan.nodes[i].const_data.max_size() || !tt::try_alloc_probe(cnd.DataSize))
                        return E_OUTOFMEMORY;
                    plan.nodes[i].const_data.resize(cnd.DataSize);
                    if (!tt_probe_peek_copy(plan.nodes[i].const_data.data(), cnd.Data, cnd.DataSize))
                        return E_INVALIDARG;
                }
            } else {
                return E_INVALIDARG;
            }
        }

        /* Per-node input source tracking & adjacency for Kahn topological sort */
        size_t n_cnt = gd.NodeCount;
        size_t u32_cb = 0, per_node_cb = 0, total_vec_cb = 0;
        constexpr size_t kPerNodeMeta = sizeof(std::vector<GraphSlotSource>) + sizeof(std::vector<INT32>) +
            sizeof(std::vector<std::vector<UINT32>>) + sizeof(std::vector<UINT32>) + sizeof(UINT32);
        if (!tt::checked_mul(n_cnt, sizeof(UINT32), &u32_cb) ||
            !tt::checked_mul(n_cnt, kPerNodeMeta, &per_node_cb) || !tt::try_alloc_probe(per_node_cb))
            return E_OUTOFMEMORY;

        std::vector<std::vector<GraphSlotSource>> node_in_src(n_cnt);
        std::vector<std::vector<INT32>> node_out_temp(n_cnt);
        std::vector<std::vector<std::vector<UINT32>>> node_out_gouts(n_cnt);
        for (UINT32 i = 0; i < gd.NodeCount; ++i) {
            if (!plan.nodes[i].is_constant) {
                size_t nin = plan.nodes[i].spec.inputs.size();
                size_t nout = plan.nodes[i].spec.outputs.size();
                size_t c1 = 0, c2 = 0, c3 = 0, ct = 0;
                if (nin > node_in_src[i].max_size() || nout > node_out_temp[i].max_size() ||
                    nout > node_out_gouts[i].max_size() ||
                    !tt::checked_mul(nin, sizeof(GraphSlotSource), &c1) ||
                    !tt::checked_mul(nout, sizeof(INT32), &c2) ||
                    !tt::checked_mul(nout, sizeof(std::vector<UINT32>), &c3) ||
                    !tt::checked_add(c1, c2, &ct) || !tt::checked_add(ct, c3, &ct) ||
                    !tt::checked_add(total_vec_cb, ct, &total_vec_cb) || !tt::try_alloc_probe(ct))
                    return E_OUTOFMEMORY;
                node_in_src[i].resize(nin);
                node_out_temp[i].assign(nout, -1);
                node_out_gouts[i].resize(nout);
            }
        }

        /* Parse InputEdges */
        for (UINT32 i = 0; i < gd.InputEdgeCount; ++i) {
            DML_GRAPH_EDGE_DESC ed = {};
            if (!tt_probe_peek_copy(&ed, gd.InputEdges + i, sizeof(ed))) return E_INVALIDARG;
            if (ed.Type != DML_GRAPH_EDGE_TYPE_INPUT || !ed.Desc ||
                !tt_probe_read_obj(static_cast<const DML_INPUT_GRAPH_EDGE_DESC *>(ed.Desc)))
                return E_INVALIDARG;
            DML_INPUT_GRAPH_EDGE_DESC ie = {};
            memcpy(&ie, ed.Desc, sizeof(ie));
            if (ie.GraphInputIndex >= gd.InputCount || ie.ToNodeIndex >= gd.NodeCount) return E_INVALIDARG;
            if (plan.nodes[ie.ToNodeIndex].is_constant) return E_INVALIDARG;
            if (ie.ToNodeInputIndex >= node_in_src[ie.ToNodeIndex].size()) return E_INVALIDARG;
            if (node_in_src[ie.ToNodeIndex][ie.ToNodeInputIndex].kind != GraphSlotSource::None) return E_INVALIDARG;
            node_in_src[ie.ToNodeIndex][ie.ToNodeInputIndex] = { GraphSlotSource::GraphInput, ie.GraphInputIndex };
        }

        /* Parse IntermediateEdges */
        std::vector<std::vector<UINT32>> adj(n_cnt);
        std::vector<UINT32> indegree(n_cnt, 0);
        for (UINT32 i = 0; i < gd.IntermediateEdgeCount; ++i) {
            DML_GRAPH_EDGE_DESC ed = {};
            if (!tt_probe_peek_copy(&ed, gd.IntermediateEdges + i, sizeof(ed))) return E_INVALIDARG;
            if (ed.Type != DML_GRAPH_EDGE_TYPE_INTERMEDIATE || !ed.Desc ||
                !tt_probe_read_obj(static_cast<const DML_INTERMEDIATE_GRAPH_EDGE_DESC *>(ed.Desc)))
                return E_INVALIDARG;
            DML_INTERMEDIATE_GRAPH_EDGE_DESC me = {};
            memcpy(&me, ed.Desc, sizeof(me));
            if (me.FromNodeIndex >= gd.NodeCount || me.ToNodeIndex >= gd.NodeCount || me.FromNodeIndex == me.ToNodeIndex)
                return E_INVALIDARG;
            if (plan.nodes[me.ToNodeIndex].is_constant) return E_INVALIDARG;
            if (me.ToNodeInputIndex >= node_in_src[me.ToNodeIndex].size()) return E_INVALIDARG;
            if (node_in_src[me.ToNodeIndex][me.ToNodeInputIndex].kind != GraphSlotSource::None) return E_INVALIDARG;

            if (plan.nodes[me.FromNodeIndex].is_constant) {
                if (me.FromNodeOutputIndex != 0) return E_INVALIDARG;
                node_in_src[me.ToNodeIndex][me.ToNodeInputIndex] = { GraphSlotSource::ConstantNode, me.FromNodeIndex };
            } else {
                const auto &fouts = plan.nodes[me.FromNodeIndex].spec.outputs;
                if (me.FromNodeOutputIndex >= fouts.size()) return E_INVALIDARG;
                INT32 &tidx = node_out_temp[me.FromNodeIndex][me.FromNodeOutputIndex];
                if (tidx < 0) {
                    if (plan.temp_sizes.size() >= (size_t)INT32_MAX) return E_OUTOFMEMORY;
                    tidx = (INT32)plan.temp_sizes.size();
                    UINT64 sz = std::max(fouts[me.FromNodeOutputIndex].total_bytes, fouts[me.FromNodeOutputIndex].required_bytes);
                    if (!try_push(plan.temp_sizes, sz)) return E_OUTOFMEMORY;
                }
                node_in_src[me.ToNodeIndex][me.ToNodeInputIndex] = { GraphSlotSource::TempBuf, (UINT32)tidx };
            }
            if (!try_push(adj[me.FromNodeIndex], me.ToNodeIndex)) return E_OUTOFMEMORY;
            indegree[me.ToNodeIndex]++;
        }

        /* Parse OutputEdges */
        std::vector<uint8_t> gout_used;
        if (gd.OutputCount > 0) {
            if (!tt::try_alloc_probe(gd.OutputCount)) return E_OUTOFMEMORY;
            gout_used.assign(gd.OutputCount, 0);
        }
        for (UINT32 i = 0; i < gd.OutputEdgeCount; ++i) {
            DML_GRAPH_EDGE_DESC ed = {};
            if (!tt_probe_peek_copy(&ed, gd.OutputEdges + i, sizeof(ed))) return E_INVALIDARG;
            if (ed.Type != DML_GRAPH_EDGE_TYPE_OUTPUT || !ed.Desc ||
                !tt_probe_read_obj(static_cast<const DML_OUTPUT_GRAPH_EDGE_DESC *>(ed.Desc)))
                return E_INVALIDARG;
            DML_OUTPUT_GRAPH_EDGE_DESC oe = {};
            memcpy(&oe, ed.Desc, sizeof(oe));
            if (oe.GraphOutputIndex >= gd.OutputCount || oe.FromNodeIndex >= gd.NodeCount) return E_INVALIDARG;
            if (gout_used[oe.GraphOutputIndex]) return E_INVALIDARG;
            gout_used[oe.GraphOutputIndex] = 1;
            if (plan.nodes[oe.FromNodeIndex].is_constant) {
                if (oe.FromNodeOutputIndex != 0) return E_INVALIDARG;
                if (!try_push(plan.direct_copies, GraphDirectCopy{ oe.FromNodeIndex, oe.GraphOutputIndex }))
                    return E_OUTOFMEMORY;
            } else {
                if (oe.FromNodeOutputIndex >= node_out_gouts[oe.FromNodeIndex].size()) return E_INVALIDARG;
                if (!try_push(node_out_gouts[oe.FromNodeIndex][oe.FromNodeOutputIndex], oe.GraphOutputIndex))
                    return E_OUTOFMEMORY;
            }
        }

        /* Kahn's topological sort + cycle detection */
        std::vector<UINT32> q;
        if (!tt::try_alloc_probe(u32_cb)) return E_OUTOFMEMORY;
        q.reserve(n_cnt);
        for (UINT32 i = 0; i < gd.NodeCount; ++i) {
            if (indegree[i] == 0) q.push_back(i);
        }
        size_t head = 0;
        while (head < q.size()) {
            UINT32 u = q[head++];
            for (UINT32 v : adj[u]) {
                if (--indegree[v] == 0) q.push_back(v);
            }
        }
        if (q.size() != n_cnt) return E_INVALIDARG; /* cycle detected */

        size_t steps_cb = 0;
        if (!tt::checked_mul(n_cnt, sizeof(GraphExecStep), &steps_cb) || !tt::try_alloc_probe(steps_cb))
            return E_OUTOFMEMORY;
        plan.steps.reserve(n_cnt);
        for (UINT32 u : q) {
            if (plan.nodes[u].is_constant) continue;
            /* Allocate a temp buffer for any output slot fanning out to 2+ graph outputs so an unbound
             * or smaller first graph output cannot starve or truncate subsequent outputs. */
            const auto &fouts = plan.nodes[u].spec.outputs;
            for (size_t oi = 0; oi < node_out_gouts[u].size(); ++oi) {
                if (node_out_gouts[u][oi].size() > 1 && node_out_temp[u][oi] < 0) {
                    if (plan.temp_sizes.size() >= (size_t)INT32_MAX) return E_OUTOFMEMORY;
                    INT32 tidx = (INT32)plan.temp_sizes.size();
                    UINT64 sz = std::max(fouts[oi].total_bytes, fouts[oi].required_bytes);
                    if (!try_push(plan.temp_sizes, sz)) return E_OUTOFMEMORY;
                    node_out_temp[u][oi] = tidx;
                }
            }
            GraphExecStep st;
            st.node_index = u;
            st.in_sources = std::move(node_in_src[u]);
            st.out_temp_idx = std::move(node_out_temp[u]);
            st.out_graph_outs = std::move(node_out_gouts[u]);
            plan.steps.push_back(std::move(st));
        }

        auto *co = new (std::nothrow) DmlCompiledOperator(this, std::move(plan), flags);
        if (!co) return E_OUTOFMEMORY;
        co->publish();
        HRESULT hr = co->QueryInterface(iid, ppv);
        co->Release();
        return hr;
    }
};

/* ---- Out-of-line DmlDevice-dependent methods ---- */

DmlDebugTearoff::DmlDebugTearoff(DmlDevice *dev) : parent_(dev) { parent_->AddRef(); }
DmlDebugTearoff::~DmlDebugTearoff() = default;

HRESULT WINAPI __attribute__((no_stack_protector)) DmlDebugTearoff::QueryInterface(const GUID &iid, void **out)
{
    GUID g = {};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    if (g == IID_IDMLDebugDevice) {
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IDMLDebugDevice *>(this), static_cast<IDMLDebugDevice *>(this));
    }
    return parent_->QueryInterface(g, out);
}

ULONG WINAPI DmlDebugTearoff::Release()
{
    LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        DmlDevice *par = parent_;
        parent_ = nullptr;
        delete this;
        if (par && !tt_unwind_ending) par->Release();
    }
    return (ULONG)r;
}

void WINAPI DmlDebugTearoff::SetMuteDebugOutput(BOOL mute) { parent_->set_mute_debug(mute); }

DmlOperator::DmlOperator(DmlDevice *dev, OperatorSpec spec) : dev_(dev), spec_(std::move(spec)) { dev_->AddRef(); }
DmlOperator::~DmlOperator() = default;
void DmlOperator::destroy(void *p)
{
    auto *self = static_cast<DmlOperator *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->pdata_.has_entries() || self->dev_) {
        tt::UnwindUndo retry(self, destroy, false, true);
        while (auto *n = self->pdata_.pop_next_iface()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (DmlDevice *d = self->dev_) { self->dev_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
        retry.end();
    }
    delete self;
}
HRESULT WINAPI DmlOperator::GetDevice(const GUID &riid, void **ppv) { return dev_->QueryInterface(riid, ppv); }

DmlCompiledOperator::DmlCompiledOperator(DmlDevice *dev, OperatorSpec spec, UINT32 flags)
    : dev_(dev), spec_(std::move(spec)), exec_flags_(flags) { dev_->AddRef(); }
DmlCompiledOperator::DmlCompiledOperator(DmlDevice *dev, GraphPlan graph, UINT32 flags)
    : dev_(dev), graph_(std::move(graph)), exec_flags_(flags) { dev_->AddRef(); }
DmlCompiledOperator::~DmlCompiledOperator() = default;
void DmlCompiledOperator::destroy(void *p)
{
    auto *self = static_cast<DmlCompiledOperator *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->pdata_.has_entries() || self->dev_) {
        tt::UnwindUndo retry(self, destroy, false, true);
        while (auto *n = self->pdata_.pop_next_iface()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (DmlDevice *d = self->dev_) { self->dev_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
        retry.end();
    }
    delete self;
}
HRESULT WINAPI DmlCompiledOperator::GetDevice(const GUID &riid, void **ppv) { return dev_->QueryInterface(riid, ppv); }

DmlOperatorInitializer::DmlOperatorInitializer(DmlDevice *dev) : dev_(dev) { dev_->AddRef(); }
DmlOperatorInitializer::~DmlOperatorInitializer()
{
    pthread_mutex_destroy(&lock_);
}
void DmlOperatorInitializer::destroy(void *p)
{
    auto *self = static_cast<DmlOperatorInitializer *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->pdata_.has_entries() || !self->ops_.empty() || self->dev_) {
        tt::UnwindUndo retry(self, destroy, false, true);
        while (auto *n = self->pdata_.pop_next_iface()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        while (!self->ops_.empty()) {
            auto op = std::move(self->ops_.back());
            self->ops_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            op = {};
        }
        if (DmlDevice *d = self->dev_) { self->dev_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
        retry.end();
    }
    delete self;
}
HRESULT WINAPI DmlOperatorInitializer::GetDevice(const GUID &riid, void **ppv) { return dev_->QueryInterface(riid, ppv); }

DmlBindingTable::DmlBindingTable(DmlDevice *dev) : dev_(dev) { dev_->AddRef(); }
DmlBindingTable::~DmlBindingTable()
{
    pthread_mutex_destroy(&lock_);
}
void DmlBindingTable::destroy(void *p)
{
    auto *self = static_cast<DmlBindingTable *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->pdata_.has_entries() || !self->outputs_.empty() || !self->inputs_.empty() ||
        self->persistent_.res || self->temp_.res || self->dispatchable_ || self->dev_) {
        tt::UnwindUndo retry(self, destroy, false, true);
        while (auto *n = self->pdata_.pop_next_iface()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        while (!self->outputs_.empty()) {
            auto *n = self->outputs_.back().res.detach();
            self->outputs_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        while (!self->inputs_.empty()) {
            auto *n = self->inputs_.back().res.detach();
            self->inputs_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        if (auto *n = self->persistent_.res.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->temp_.res.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->dispatchable_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (DmlDevice *d = self->dev_) { self->dev_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
        retry.end();
    }
    delete self;
}
HRESULT WINAPI DmlBindingTable::GetDevice(const GUID &riid, void **ppv) { return dev_->QueryInterface(riid, ppv); }

DmlCommandRecorder::DmlCommandRecorder(DmlDevice *dev) : dev_(dev) { dev_->AddRef(); }
DmlCommandRecorder::~DmlCommandRecorder() = default;
void DmlCommandRecorder::destroy(void *p)
{
    auto *self = static_cast<DmlCommandRecorder *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->pdata_.has_entries() || self->dev_) {
        tt::UnwindUndo retry(self, destroy, false, true);
        while (auto *n = self->pdata_.pop_next_iface()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (DmlDevice *d = self->dev_) { self->dev_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
        retry.end();
    }
    delete self;
}
HRESULT WINAPI DmlCommandRecorder::GetDevice(const GUID &riid, void **ppv) { return dev_->QueryInterface(riid, ppv); }

DmlBindingTable::BindStatePool DmlBindingTable::bind_pool_;
DmlCommandRecorder::DispatchStatePool DmlCommandRecorder::dispatch_pool_;

void DmlCommandRecorder::dispatch_cleanup(void *p)
{
    auto *st = static_cast<DispatchState *>(p);
    if (!st || tt_unwind_ending) return;
    tt::UnwindUndo re_guard(st, dispatch_cleanup);
    while (!st->m_outs.empty()) {
        MappedBinding mb = std::move(st->m_outs.back());
        st->m_outs.pop_back();
        unmap_binding(mb, st->executed);
    }
    while (!st->m_ins.empty()) {
        MappedBinding mb = std::move(st->m_ins.back());
        st->m_ins.pop_back();
        unmap_binding(mb, false);
    }
    while (!st->outs.empty()) {
        BoundSlot s = std::move(st->outs.back());
        st->outs.pop_back();
        s.res.reset();
    }
    while (!st->ins.empty()) {
        BoundSlot s = std::move(st->ins.back());
        st->ins.pop_back();
        s.res.reset();
    }
    st->staged_outs.clear();
    st->staged_ins.clear();
    if (st->stg) {
        DmlStaging *s = st->stg;
        st->stg = nullptr;
        if (st->dev && !st->stg_dirty) st->dev->checkin_staging(s);
        else DmlStaging::destroy(s);
    }
    st->co = {};
    st->bt = {};
    if (st->dev) {
        DmlDevice *d = st->dev;
        st->dev = nullptr;
        d->Release();
    }
    st->executed = false;
    st->stg_dirty = false;
    re_guard.end();
    recycle_dispatch_state(st);
}

static void dml_unwind_unmap_empty(void *p)
{
    auto *res = static_cast<tt::IUnknown *>(p);
    auto fn_unmap = (void (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *))com_vslot(res, D12R_Unmap);
    if (!fn_unmap) return;
    D3D12_RANGE r_empty = { 0, 0 };
    tt::AppCall app;
    fn_unmap(res, 0, &r_empty);
}

static bool stage_readback_inputs(DmlStaging *stg, tt::IUnknown *d3d12_dev,
                                  const std::vector<BoundSlot> &ins,
                                  std::vector<MappedBinding> &m_ins,
                                  const std::vector<size_t> &indices)
{
    if (indices.empty()) return true;
    tt::BoxVec<uint64_t> offs_box;
    if (!offs_box.v || !tt::try_vec_grow(*offs_box.v, indices.size())) return false;
    std::vector<uint64_t> &offs = *offs_box.v;
    offs.assign(indices.size(), 0);
    UINT64 total = 0;
    for (size_t k = 0; k < indices.size(); ++k) {
        const BoundSlot &slot = ins[indices[k]];
        if (slot.size == 0 || slot.size > (UINT64)SIZE_MAX) return false;
        UINT64 aligned = (total + 15ull) & ~15ull;
        if (aligned < total) return false;
        offs[k] = aligned;
        if (__builtin_add_overflow(aligned, slot.size, &total) || total > (UINT64)SIZE_MAX) return false;
    }
    if (!stg->ensure_buf(d3d12_dev, false, total)) return false;
    if (!stg->begin_list()) return false;
    for (size_t k = 0; k < indices.size(); ++k) {
        const BoundSlot &slot = ins[indices[k]];
        stg->copy_region(stg->readback, offs[k], slot.res.get(), slot.offset, slot.size);
    }
    if (!stg->exec_and_wait()) return false;

    auto fn_map   = (HRESULT (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *, void **))com_vslot(stg->readback, D12R_Map);
    auto fn_unmap = (void (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *))com_vslot(stg->readback, D12R_Unmap, false);
    if (!fn_map || !fn_unmap) return false;
    D3D12_RANGE r_read = { 0, (SIZE_T)total };
    void *ptr = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = fn_map(stg->readback, 0, &r_read, &ptr); }
    if (hr < 0 || !ptr) return false;
    tt::UnwindUndo unmap_undo(stg->readback, dml_unwind_unmap_empty);
    bool ok = tt_mem_readable(ptr, (size_t)total);
    if (ok) {
        for (size_t k = 0; k < indices.size(); ++k) {
            size_t idx = indices[k];
            const BoundSlot &slot = ins[idx];
            if (!tt::try_vec_grow(m_ins[idx].staging_buf, (size_t)slot.size)) { ok = false; break; }
            m_ins[idx].staging_buf.resize((size_t)slot.size);
            if (!tt_probe_peek_copy(m_ins[idx].staging_buf.data(), (const uint8_t *)ptr + (size_t)offs[k], (size_t)slot.size)) {
                ok = false;
                break;
            }
            m_ins[idx].res = slot.res;
            m_ins[idx].data = m_ins[idx].staging_buf.data();
            m_ins[idx].offset = slot.offset;
            m_ins[idx].size = slot.size;
            m_ins[idx].mapped = true;
            m_ins[idx].staged = true;
        }
    }
    unmap_undo.end();
    D3D12_RANGE r_empty = { 0, 0 };
    { tt::AppCall app; fn_unmap(stg->readback, 0, &r_empty); }
    return ok;
}

static bool stage_upload_outputs(DmlStaging *stg, tt::IUnknown *d3d12_dev,
                                 const std::vector<BoundSlot> &outs,
                                 const std::vector<MappedBinding> &m_outs,
                                 const std::vector<size_t> &indices)
{
    if (indices.empty()) return true;
    tt::BoxVec<uint64_t> offs_box;
    if (!offs_box.v || !tt::try_vec_grow(*offs_box.v, indices.size())) return false;
    std::vector<uint64_t> &offs = *offs_box.v;
    offs.assign(indices.size(), 0);
    UINT64 total = 0;
    for (size_t k = 0; k < indices.size(); ++k) {
        size_t idx = indices[k];
        if (!m_outs[idx].mapped || !m_outs[idx].staged || m_outs[idx].staging_buf.size() != (size_t)outs[idx].size)
            return false;
        UINT64 aligned = (total + 15ull) & ~15ull;
        if (aligned < total) return false;
        offs[k] = aligned;
        if (__builtin_add_overflow(aligned, outs[idx].size, &total) || total > (UINT64)SIZE_MAX) return false;
    }
    if (!stg->ensure_buf(d3d12_dev, true, total)) return false;

    auto fn_map   = (HRESULT (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *, void **))com_vslot(stg->upload, D12R_Map);
    auto fn_unmap = (void (WINAPI *)(tt::IUnknown *, UINT32, const D3D12_RANGE *))com_vslot(stg->upload, D12R_Unmap, false);
    if (!fn_map || !fn_unmap) return false;
    D3D12_RANGE r_empty = { 0, 0 };
    void *ptr = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = fn_map(stg->upload, 0, &r_empty, &ptr); }
    if (hr < 0 || !ptr) return false;
    tt::UnwindUndo unmap_undo(stg->upload, dml_unwind_unmap_empty);
    bool ok = tt_mem_writable(ptr, (size_t)total);
    if (ok) {
        for (size_t k = 0; k < indices.size(); ++k) {
            size_t idx = indices[k];
            if (!tt_probe_poke_copy((uint8_t *)ptr + (size_t)offs[k], m_outs[idx].staging_buf.data(), m_outs[idx].staging_buf.size())) {
                ok = false;
                break;
            }
        }
    }
    unmap_undo.end();
    D3D12_RANGE r_written = { 0, ok ? (SIZE_T)total : 0 };
    { tt::AppCall app; fn_unmap(stg->upload, 0, &r_written); }
    if (!ok) return false;

    if (!stg->begin_list()) return false;
    for (size_t k = 0; k < indices.size(); ++k) {
        size_t idx = indices[k];
        const BoundSlot &slot = outs[idx];
        stg->copy_region(slot.res.get(), slot.offset, stg->upload, offs[k], slot.size);
    }
    return stg->exec_and_wait();
}

void WINAPI DmlCommandRecorder::RecordDispatch(tt::IUnknown *commandList, IDMLDispatchable *dispatchable,
                                               IDMLBindingTable *bindings)
{
    if (!commandList || !dispatchable || !bindings) return;
    record_dispatch_ms(commandList, dispatchable, bindings);
}

[[gnu::noinline]] void WINAPI DmlCommandRecorder::record_dispatch_ms(tt::IUnknown *commandList,
                                                                     IDMLDispatchable *dispatchable,
                                                                     IDMLBindingTable *bindings)
{
    if (!tt_probe_com_iface(commandList, 3, true)) return;
    auto bt = DmlBindingTable::acquire(bindings);
    if (!bt) return;

    /* OperatorInitializer requires no persistent state setup for our CPU kernels */
    if (DmlOperatorInitializer::acquire(dispatchable)) return;

    auto co = DmlCompiledOperator::acquire(dispatchable);
    if (!co) return;

    auto *st = alloc_dispatch_state();
    if (!st) return;
    st->dev = dev_;
    if (st->dev) st->dev->AddRef();
    st->bt = std::move(bt);
    st->co = std::move(co);
    tt::UnwindUndo guard(st, dispatch_cleanup);

    st->bt->snapshot(st->ins, st->outs);
    if (!tt::try_vec_grow(st->m_ins, st->ins.size()) || !tt::try_vec_grow(st->m_outs, st->outs.size())) {
        guard.end();
        dispatch_cleanup(st);
        return;
    }
    st->m_ins.resize(st->ins.size());
    st->m_outs.resize(st->outs.size());
    auto &staged_ins = st->staged_ins;
    auto &staged_outs = st->staged_outs;
    for (size_t i = 0; i < st->ins.size(); ++i) {
        if (st->ins[i].res && st->ins[i].size > 0) {
            bool try_stage = false;
            if (!map_binding(st->ins[i].res, st->ins[i].offset, st->ins[i].size, false, &st->m_ins[i], &try_stage) && try_stage)
                staged_ins.push_back(i);
        }
    }
    for (size_t i = 0; i < st->outs.size(); ++i) {
        if (st->outs[i].res && st->outs[i].size > 0) {
            bool try_stage = false;
            if (!map_binding(st->outs[i].res, st->outs[i].offset, st->outs[i].size, true, &st->m_outs[i], &try_stage) && try_stage)
                staged_outs.push_back(i);
        }
    }

    bool staging_ok = true;
    tt::IUnknown *d3d12_dev = st->dev ? st->dev->d3d12_device().get() : nullptr;
    if ((!staged_ins.empty() || !staged_outs.empty()) && st->dev && d3d12_dev) {
        st->stg = st->dev->checkout_staging();
        if (!st->stg) {
            auto *fresh = new (std::nothrow) DmlStaging();
            if (fresh) {
                st->stg = fresh;
                st->stg_dirty = true;
                if (fresh->init(d3d12_dev)) {
                    st->stg_dirty = false;
                } else {
                    st->stg = nullptr;
                    DmlStaging::destroy(fresh);
                }
            }
        }
        if (st->stg) {
            st->stg_dirty = true;
            staging_ok = stage_readback_inputs(st->stg, d3d12_dev, st->ins, st->m_ins, staged_ins);
            if (staging_ok) st->stg_dirty = false;
            if (staging_ok) {
                for (size_t idx : staged_outs) {
                    const BoundSlot &slot = st->outs[idx];
                    if (slot.size == 0 || slot.size > (UINT64)SIZE_MAX || !tt::try_alloc_probe((size_t)slot.size)) {
                        staging_ok = false;
                        break;
                    }
                    st->m_outs[idx].staging_buf.assign((size_t)slot.size, 0);
                    st->m_outs[idx].res = slot.res;
                    st->m_outs[idx].data = st->m_outs[idx].staging_buf.data();
                    st->m_outs[idx].offset = slot.offset;
                    st->m_outs[idx].size = slot.size;
                    st->m_outs[idx].mapped = true;
                    st->m_outs[idx].staged = true;
                }
            }
        } else {
            staging_ok = false;
        }
    }

    if (st->co->is_graph())
        execute_graph_cpu(st->co->graph(), st->m_ins, st->m_outs);
    else
        execute_operator_cpu(st->co->spec(), st->m_ins, st->m_outs);
    st->executed = true;
    if (staging_ok && st->stg && !staged_outs.empty()) {
        st->stg_dirty = true;
        if (stage_upload_outputs(st->stg, d3d12_dev, st->outs, st->m_outs, staged_outs))
            st->stg_dirty = false;
    }

    guard.end();
    dispatch_cleanup(st);
}

[[gnu::noinline]] static WINAPI HRESULT create_dml_device_impl(tt::IUnknown *d3d12Device, UINT32 flags, UINT32 minFeatureLevel,
                                                               const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID iid = {};
    if (!tt_probe_read_guid(riid, &iid)) return E_POINTER;
    if (flags & ~DML_CREATE_DEVICE_FLAG_DEBUG) return E_INVALIDARG;
    if (minFeatureLevel < DML_FEATURE_LEVEL_1_0) return E_INVALIDARG;
    if (minFeatureLevel > DML_MAX_FEATURE_LEVEL) return DXGI_ERROR_UNSUPPORTED_;
    if (!d3d12Device || !tt_probe_com_iface(d3d12Device, 3, true)) return E_INVALIDARG;

    tt::IUnknown *d3d12 = nullptr;
    HRESULT hr = E_NOINTERFACE;
    { StackGuid d3d12_iid(IID_ID3D12Device); if (!d3d12_iid) return E_OUTOFMEMORY; tt::AppCall app; hr = d3d12Device->QueryInterface(d3d12_iid, (void **)&d3d12); }
    if (hr < 0 || !d3d12) return E_INVALIDARG;

    auto box = tt::ComBox<tt::IUnknown>::adopt(d3d12);
    if (!box) return E_OUTOFMEMORY;

    auto *dev = new (std::nothrow) DmlDevice(std::move(box), flags, minFeatureLevel);
    if (!dev) return E_OUTOFMEMORY;
    dev->publish();
    hr = dev->QueryInterface(iid, ppv);
    dev->Release();
    return hr;
}

} /* namespace tt_dml */

/* ==================================================================
 *  Exported C Entry Points (DirectML.dll — fallback builtin)
 * ================================================================== */

static WINAPI HRESULT tt_DMLCreateDevice(tt::IUnknown *d3d12Device, uint32_t flags,
                                         const GUID *riid, void **ppv)
{
    return tt_dml::create_dml_device_impl(d3d12Device, flags, tt_dml::DML_FEATURE_LEVEL_1_0, riid, ppv);
}

static WINAPI HRESULT tt_DMLCreateDevice1(tt::IUnknown *d3d12Device, uint32_t flags,
                                          uint32_t minimumFeatureLevel,
                                          const GUID *riid, void **ppv)
{
    return tt_dml::create_dml_device_impl(d3d12Device, flags, minimumFeatureLevel, riid, ppv);
}

static WINAPI HRESULT tt_DMLCreateDeviceFromD3D12CommandQueue(tt::IUnknown *d3d12CommandQueue,
                                                              uint32_t flags,
                                                              const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID iid = {};
    if (!tt_probe_read_guid(riid, &iid)) return E_POINTER;
    auto get_dev = (HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, void **))tt_dml::com_vslot(d3d12CommandQueue, 7);
    if (!get_dev) return E_INVALIDARG;
    tt::IUnknown *d3d12 = nullptr;
    HRESULT hr = E_FAIL;
    { tt_dml::StackGuid d3d12_iid(tt_dml::IID_ID3D12Device); if (!d3d12_iid) return E_OUTOFMEMORY; tt::AppCall app; hr = get_dev(d3d12CommandQueue, d3d12_iid, (void **)&d3d12); }
    if (hr < 0 || !d3d12) return E_INVALIDARG;

    tt::UnwindUndo dev_undo(d3d12, tt_dml::dml_release_unk);
    hr = tt_dml::create_dml_device_impl(d3d12, flags, tt_dml::DML_FEATURE_LEVEL_1_0, &iid, ppv);
    dev_undo.end();
    tt::com_release_safe(d3d12);
    return hr;
}

TT_EXPORTS("directml", directml_exports,
    TT_X(DMLCreateDevice),
    TT_X(DMLCreateDevice1),
    TT_X(DMLCreateDeviceFromD3D12CommandQueue))
