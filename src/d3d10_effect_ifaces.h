#pragma once
/* Shared D3D10 Effect COM interface and descriptor declarations (d3d10effect.h) used by
 * src/d3d10.cpp and src/d3dcompiler.cpp. Declared in a named namespace (never anonymous)
 * so GCC never devirtualizes calls on caller-supplied ID3D10Effect implementations. */
#include "titania.h"
#include "com.h"

namespace tt_d3d10_fx {

struct D3D10_EFFECT_TYPE_DESC_ {
    const char *TypeName;
    UINT Class, Type, Elements, Members, Rows, Columns, PackedSize, UnpackedSize, Stride;
};
static_assert(sizeof(D3D10_EFFECT_TYPE_DESC_) == (TT_64 ? 48 : 40), "D3D10_EFFECT_TYPE_DESC layout");

struct D3D10_EFFECT_VARIABLE_DESC_ {
    const char *Name, *Semantic;
    UINT Flags, Annotations, BufferOffset, ExplicitBindPoint;
};
static_assert(sizeof(D3D10_EFFECT_VARIABLE_DESC_) == (TT_64 ? 32 : 24), "D3D10_EFFECT_VARIABLE_DESC layout");

struct D3D10_TECHNIQUE_DESC_ { const char *Name; UINT Passes, Annotations; };
static_assert(sizeof(D3D10_TECHNIQUE_DESC_) == (TT_64 ? 16 : 12), "D3D10_TECHNIQUE_DESC layout");

struct D3D10_EFFECT_DESC_ {
    BOOL IsChildEffect;
    UINT ConstantBuffers, SharedConstantBuffers, GlobalVariables, SharedGlobalVariables, Techniques;
};
static_assert(sizeof(D3D10_EFFECT_DESC_) == 24, "D3D10_EFFECT_DESC layout");

struct D3D10_EFFECT_SHADER_DESC_ {
    const BYTE *pInputSignature;
    BOOL IsInline;
    const BYTE *pBytecode;
    UINT BytecodeLength;
    const char *SODecl;
    UINT NumInputSignatureEntries, NumOutputSignatureEntries;
};
static_assert(sizeof(D3D10_EFFECT_SHADER_DESC_) == (TT_64 ? 48 : 28), "D3D10_EFFECT_SHADER_DESC layout");

struct D3D10_PASS_DESC_ {
    const char *Name;
    UINT Annotations;
    BYTE *pIAInputSignature;
    SIZE_T IAInputSignatureSize;
    UINT StencilRef, SampleMask;
    float BlendFactor[4];
};
static_assert(sizeof(D3D10_PASS_DESC_) == (TT_64 ? 56 : 40), "D3D10_PASS_DESC layout");

struct ID3D10EffectShaderVariable_;
struct D3D10_PASS_SHADER_DESC_ {
    ID3D10EffectShaderVariable_ *pShaderVariable;
    UINT ShaderIndex;
};
static_assert(sizeof(D3D10_PASS_SHADER_DESC_) == (TT_64 ? 16 : 8), "D3D10_PASS_SHADER_DESC layout");

struct ID3D10EffectType_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_EFFECT_TYPE_DESC_ *desc) = 0;
    virtual ID3D10EffectType_ *WINAPI GetMemberTypeByIndex(UINT index) = 0;
    virtual ID3D10EffectType_ *WINAPI GetMemberTypeByName(const char *name) = 0;
    virtual ID3D10EffectType_ *WINAPI GetMemberTypeBySemantic(const char *semantic) = 0;
    virtual const char *WINAPI GetMemberName(UINT index) = 0;
    virtual const char *WINAPI GetMemberSemantic(UINT index) = 0;
};

struct ID3D10EffectConstantBuffer_;
struct ID3D10EffectScalarVariable_;
struct ID3D10EffectVectorVariable_;
struct ID3D10EffectMatrixVariable_;
struct ID3D10EffectStringVariable_;
struct ID3D10EffectShaderResourceVariable_;
struct ID3D10EffectRenderTargetViewVariable_;
struct ID3D10EffectDepthStencilViewVariable_;
struct ID3D10EffectBlendVariable_;
struct ID3D10EffectDepthStencilVariable_;
struct ID3D10EffectRasterizerVariable_;
struct ID3D10EffectSamplerVariable_;

struct ID3D10EffectVariable_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual ID3D10EffectType_ *WINAPI GetType() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_EFFECT_VARIABLE_DESC_ *desc) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetMemberByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetMemberByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetMemberBySemantic(const char *semantic) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetElement(UINT index) = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI GetParentConstantBuffer() = 0;
    virtual ID3D10EffectScalarVariable_ *WINAPI AsScalar() = 0;
    virtual ID3D10EffectVectorVariable_ *WINAPI AsVector() = 0;
    virtual ID3D10EffectMatrixVariable_ *WINAPI AsMatrix() = 0;
    virtual ID3D10EffectStringVariable_ *WINAPI AsString() = 0;
    virtual ID3D10EffectShaderResourceVariable_ *WINAPI AsShaderResource() = 0;
    virtual ID3D10EffectRenderTargetViewVariable_ *WINAPI AsRenderTargetView() = 0;
    virtual ID3D10EffectDepthStencilViewVariable_ *WINAPI AsDepthStencilView() = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI AsConstantBuffer() = 0;
    virtual ID3D10EffectShaderVariable_ *WINAPI AsShader() = 0;
    virtual ID3D10EffectBlendVariable_ *WINAPI AsBlend() = 0;
    virtual ID3D10EffectDepthStencilVariable_ *WINAPI AsDepthStencil() = 0;
    virtual ID3D10EffectRasterizerVariable_ *WINAPI AsRasterizer() = 0;
    virtual ID3D10EffectSamplerVariable_ *WINAPI AsSampler() = 0;
    virtual HRESULT WINAPI SetRawValue(void *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetRawValue(void *data, UINT offset, UINT count) = 0;
};

struct ID3D10EffectConstantBuffer_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetConstantBuffer(void *buf) = 0;
    virtual HRESULT WINAPI GetConstantBuffer(void **buf) = 0;
    virtual HRESULT WINAPI SetTextureBuffer(void *srv) = 0;
    virtual HRESULT WINAPI GetTextureBuffer(void **srv) = 0;
};

struct ID3D10EffectScalarVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetFloat(float value) = 0;
    virtual HRESULT WINAPI GetFloat(float *value) = 0;
    virtual HRESULT WINAPI SetFloatArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetFloatArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetInt(int value) = 0;
    virtual HRESULT WINAPI GetInt(int *value) = 0;
    virtual HRESULT WINAPI SetIntArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetIntArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetBool(BOOL value) = 0;
    virtual HRESULT WINAPI GetBool(BOOL *value) = 0;
    virtual HRESULT WINAPI SetBoolArray(BOOL *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetBoolArray(BOOL *data, UINT offset, UINT count) = 0;
};

struct ID3D10EffectVectorVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetBoolVector(BOOL *data) = 0;
    virtual HRESULT WINAPI SetIntVector(int *data) = 0;
    virtual HRESULT WINAPI SetFloatVector(float *data) = 0;
    virtual HRESULT WINAPI GetBoolVector(BOOL *data) = 0;
    virtual HRESULT WINAPI GetIntVector(int *data) = 0;
    virtual HRESULT WINAPI GetFloatVector(float *data) = 0;
    virtual HRESULT WINAPI SetBoolVectorArray(BOOL *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetIntVectorArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetFloatVectorArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetBoolVectorArray(BOOL *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetIntVectorArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetFloatVectorArray(float *data, UINT offset, UINT count) = 0;
};

struct ID3D10EffectMatrixVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetMatrix(float *data) = 0;
    virtual HRESULT WINAPI GetMatrix(float *data) = 0;
    virtual HRESULT WINAPI SetMatrixArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetMatrixArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetMatrixTranspose(float *data) = 0;
    virtual HRESULT WINAPI GetMatrixTranspose(float *data) = 0;
    virtual HRESULT WINAPI SetMatrixTransposeArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetMatrixTransposeArray(float *data, UINT offset, UINT count) = 0;
};

struct ID3D10EffectStringVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetString(const char **str) = 0;
    virtual HRESULT WINAPI GetStringArray(const char **strs, UINT offset, UINT count) = 0;
};

struct ID3D10EffectShaderResourceVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetResource(void *res) = 0;
    virtual HRESULT WINAPI GetResource(void **res) = 0;
    virtual HRESULT WINAPI SetResourceArray(void **res, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetResourceArray(void **res, UINT offset, UINT count) = 0;
};

struct ID3D10EffectRenderTargetViewVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetRenderTarget(void *rtv) = 0;
    virtual HRESULT WINAPI GetRenderTarget(void **rtv) = 0;
    virtual HRESULT WINAPI SetRenderTargetArray(void **rtv, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetRenderTargetArray(void **rtv, UINT offset, UINT count) = 0;
};

struct ID3D10EffectDepthStencilViewVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetDepthStencil(void *dsv) = 0;
    virtual HRESULT WINAPI GetDepthStencil(void **dsv) = 0;
    virtual HRESULT WINAPI SetDepthStencilArray(void **dsv, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetDepthStencilArray(void **dsv, UINT offset, UINT count) = 0;
};

struct ID3D10EffectShaderVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetShaderDesc(UINT index, D3D10_EFFECT_SHADER_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetVertexShader(UINT index, void **vs) = 0;
    virtual HRESULT WINAPI GetGeometryShader(UINT index, void **gs) = 0;
    virtual HRESULT WINAPI GetPixelShader(UINT index, void **ps) = 0;
    virtual HRESULT WINAPI GetInputSignatureElementDesc(UINT sidx, UINT eidx, void *desc) = 0;
    virtual HRESULT WINAPI GetOutputSignatureElementDesc(UINT sidx, UINT eidx, void *desc) = 0;
};

struct ID3D10EffectBlendVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetBlendState(UINT index, void **state) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};

struct ID3D10EffectDepthStencilVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetDepthStencilState(UINT index, void **state) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};

struct ID3D10EffectRasterizerVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetRasterizerState(UINT index, void **state) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};

struct ID3D10EffectSamplerVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetSampler(UINT index, void **sampler) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};

struct ID3D10EffectPass_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_PASS_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetVertexShaderDesc(D3D10_PASS_SHADER_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetGeometryShaderDesc(D3D10_PASS_SHADER_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetPixelShaderDesc(D3D10_PASS_SHADER_DESC_ *desc) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *name) = 0;
    virtual HRESULT WINAPI Apply(UINT flags) = 0;
    virtual HRESULT WINAPI ComputeStateBlockMask(void *mask) = 0;
};

struct ID3D10EffectTechnique_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_TECHNIQUE_DESC_ *desc) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *name) = 0;
    virtual ID3D10EffectPass_ *WINAPI GetPassByIndex(UINT index) = 0;
    virtual ID3D10EffectPass_ *WINAPI GetPassByName(const char *name) = 0;
    virtual HRESULT WINAPI ComputeStateBlockMask(void *mask) = 0;
};

struct ID3D10Effect_ : tt::IUnknown {
    virtual BOOL WINAPI IsValid() = 0;
    virtual BOOL WINAPI IsPool() = 0;
    virtual HRESULT WINAPI GetDevice(void **device) = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_EFFECT_DESC_ *desc) = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT index) = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetVariableByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetVariableByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetVariableBySemantic(const char *semantic) = 0;
    virtual ID3D10EffectTechnique_ *WINAPI GetTechniqueByIndex(UINT index) = 0;
    virtual ID3D10EffectTechnique_ *WINAPI GetTechniqueByName(const char *name) = 0;
    virtual HRESULT WINAPI Optimize() = 0;
    virtual BOOL WINAPI IsOptimized() = 0;
};

struct ID3D10EffectPool_ : tt::IUnknown {
    virtual ID3D10Effect_ *WINAPI AsEffect() = 0;
};

} // namespace tt_d3d10_fx
