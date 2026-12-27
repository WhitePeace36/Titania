/* End-to-end regression & contract test for MF <-> D3D11 cross-device handoffs (BattleBit 671860 + H-3/H-4):
 *   1. H-4 Zero-Manual-Flush Cross-Device Pixel Round-Trip (Device #2 -> Device #1, 10 frames back-to-back):
 *      - SourceReader + MF_SOURCE_READER_D3D_MANAGER with SHARED_WITHOUT_MUTEX (NV12, RGB32, ARGB32, YUY2)
 *      - SourceReader + MF_SOURCE_READER_D3D_MANAGER with SHARED / KEYEDMUTEX (NV12, ARGB32) + pool reuse
 *      - DxgiBuffer (MFCreateDXGISurfaceBuffer) Lock2DSize(Write)/Unlock2D across 4 distinct writes
 *      - MFMediaEngine::TransferVideoFrame onto a Device #2 MISC_SHARED texture
 *   2. SourceReader MFT output-stream attributes & RGB32/ARGB32 contract:
 *      - SetCurrentMediaType(RGB32) preserves dec_mft and sends MFT_MESSAGE_SET_D3D_MANAGER
 *      - GetServiceForStream(GUID_NULL, IID_IMFTransform) & GetTransformForStream(0) succeed
 *      - mft->GetOutputStreamAttributes(0) MF_SA_D3D11_SHARED* / MF_SA_D3D11_BINDFLAGS govern ReadSample textures
 *   3. H-3 Remaining siblings:
 *      - MSH264DecoderMFT & VideoProcessorMFT honor out_stream_attrs_ SHARED* / BINDFLAGS
 *      - VideoSampleAllocatorEx NV12 default BindFlags includes D3D11_BIND_SHADER_RESOURCE (CreateSRV succeeds)
 *      - VideoSampleAllocatorEx D3D12 maps MF_SA_D3D11_SHARED* to D3D12_HEAP_FLAG_SHARED when unset
 *   4. Error & boundary invariants:
 *      - Caller-owned SHARED_KEYEDMUTEX texture already acquired does not deadlock in DxgiBuffer Lock2D/Unlock2D
 *      - SourceReader::GetPresentationAttribute MF_PD_TOTAL_FILE_SIZE / MF_PD_MIME_TYPE & invalid-stream parity */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mfmediaengine.h>
#include <mferror.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(expr, want) do { \
    HRESULT _hr = (expr); \
    if (_hr != (HRESULT)(want)) { \
        printf("FAIL line %d: %s -> 0x%08lx (want 0x%08lx)\n", __LINE__, #expr, (unsigned long)_hr, (unsigned long)(want)); \
        fails++; \
    } \
} while (0)
#define CLOSE(a, b, tol) (abs((int)(a) - (int)(b)) <= (tol))

static const GUID kGuidNull = { 0 };
DEFINE_GUID(kMF_SA_D3D11_SHARED,               0x7b8f32c3, 0x6d96, 0x4b89, 0x92, 0x03, 0xdd, 0x38, 0xb6, 0x14, 0x14, 0xf3);
DEFINE_GUID(kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 0x39dbd44d, 0x2e44, 0x4931, 0xa4, 0xc8, 0x35, 0x2d, 0x3d, 0xc4, 0x21, 0x15);
DEFINE_GUID(kMF_SA_D3D11_BINDFLAGS,            0xeacf97ad, 0x065c, 0x4408, 0xbe, 0xe3, 0xfd, 0xcb, 0xfd, 0x12, 0x8b, 0xe2);
DEFINE_GUID(kMF_SOURCE_READER_D3D_MANAGER,     0xec822da2, 0xe1e9, 0x4b29, 0xa0, 0xd8, 0x56, 0x3c, 0x71, 0x9f, 0x52, 0x69);
DEFINE_GUID(kMF_MT_D3D_RESOURCE_VERSION,       0x174f1e85, 0xfe26, 0x453d, 0xb5, 0x2e, 0x5b, 0xdd, 0x4e, 0x55, 0xb9, 0x44);
DEFINE_GUID(kCLSID_MSH264DecoderMFT,           0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);
DEFINE_GUID(kCLSID_VideoProcessorMFT,          0x88753b26, 0x5b24, 0x49bd, 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82);
DEFINE_GUID(kIID_ID3D12Device,                 0x189819f1, 0x1db6, 0x4b57, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7);
DEFINE_GUID(kIID_ID3D12Resource,               0x696442be, 0xa72e, 0x4059, 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad);
DEFINE_GUID(kMF_PD_TOTAL_FILE_SIZE,            0x6c990d34, 0xbb8e, 0x477a, 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a);
DEFINE_GUID(kMF_PD_MIME_TYPE,                  0x6c990d37, 0xbb8e, 0x477a, 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a);
DEFINE_GUID(kDummyAttrGuid,                    0x12345678, 0x9abc, 0x4def, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77);

/* 10-frame 32x32 baseline H.264 MP4 (1746 bytes): frame f (0..9) has uniform Y=36+20*f, U=90+8*f, V=180-8*f */
static const BYTE kMp4_10f[1746] = {
    0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x02, 0x00,
    0x69, 0x73, 0x6f, 0x6d, 0x69, 0x73, 0x6f, 0x32, 0x61, 0x76, 0x63, 0x31, 0x6d, 0x70, 0x34, 0x31,
    0x00, 0x00, 0x03, 0x25, 0x6d, 0x6f, 0x6f, 0x76, 0x00, 0x00, 0x00, 0x6c, 0x6d, 0x76, 0x68, 0x64,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8,
    0x00, 0x00, 0x03, 0xe8, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x02, 0x4f, 0x74, 0x72, 0x61, 0x6b, 0x00, 0x00, 0x00, 0x5c,
    0x74, 0x6b, 0x68, 0x64, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
    0x00, 0x20, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x65, 0x64, 0x74, 0x73,
    0x00, 0x00, 0x00, 0x1c, 0x65, 0x6c, 0x73, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xc7,
    0x6d, 0x64, 0x69, 0x61, 0x00, 0x00, 0x00, 0x20, 0x6d, 0x64, 0x68, 0x64, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x28, 0x00,
    0x55, 0xc4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x68, 0x64, 0x6c, 0x72, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x76, 0x69, 0x64, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x56, 0x69, 0x64, 0x65, 0x6f, 0x48, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x72,
    0x00, 0x00, 0x00, 0x01, 0x72, 0x6d, 0x69, 0x6e, 0x66, 0x00, 0x00, 0x00, 0x14, 0x76, 0x6d, 0x68,
    0x64, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x24, 0x64, 0x69, 0x6e, 0x66, 0x00, 0x00, 0x00, 0x1c, 0x64, 0x72, 0x65, 0x66, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x75, 0x72, 0x6c, 0x20, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x01, 0x32, 0x73, 0x74, 0x62, 0x6c, 0x00, 0x00, 0x00, 0xa6, 0x73, 0x74, 0x73,
    0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x96, 0x61, 0x76, 0x63,
    0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x20, 0x00, 0x48, 0x00,
    0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x15, 0x4c, 0x61, 0x76, 0x63,
    0x36, 0x33, 0x2e, 0x32, 0x34, 0x2e, 0x31, 0x30, 0x30, 0x20, 0x6c, 0x69, 0x62, 0x78, 0x32, 0x36,
    0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0xff, 0xff, 0x00,
    0x00, 0x00, 0x2c, 0x61, 0x76, 0x63, 0x43, 0x01, 0x42, 0xc0, 0x0a, 0xff, 0xe1, 0x00, 0x14, 0x67,
    0x42, 0xc0, 0x0a, 0xd9, 0x09, 0x68, 0x40, 0x00, 0x00, 0x03, 0x00, 0x40, 0x00, 0x00, 0x05, 0x03,
    0xc4, 0x89, 0x92, 0x01, 0x00, 0x05, 0x68, 0xcb, 0x80, 0xec, 0xb2, 0x00, 0x00, 0x00, 0x14, 0x62,
    0x74, 0x72, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1b, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x18, 0x73, 0x74, 0x74, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x0a, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x73, 0x74, 0x73, 0x63, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x73, 0x74, 0x73, 0x7a, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x02, 0x90, 0x00, 0x00, 0x00, 0x1a, 0x00,
    0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x1a, 0x00,
    0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x1d, 0x00,
    0x00, 0x00, 0x14, 0x73, 0x74, 0x63, 0x6f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x03, 0x55, 0x00, 0x00, 0x00, 0x62, 0x75, 0x64, 0x74, 0x61, 0x00, 0x00, 0x00, 0x5a, 0x6d,
    0x65, 0x74, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x68, 0x64, 0x6c, 0x72, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6d, 0x64, 0x69, 0x72, 0x61, 0x70, 0x70, 0x6c, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x69, 0x6c, 0x73, 0x74,
    0x00, 0x00, 0x00, 0x25, 0xa9, 0x74, 0x6f, 0x6f, 0x00, 0x00, 0x00, 0x1d, 0x64, 0x61, 0x74, 0x61,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x61, 0x76, 0x66, 0x36, 0x33, 0x2e, 0x31,
    0x36, 0x2e, 0x31, 0x30, 0x30, 0x00, 0x00, 0x00, 0x08, 0x66, 0x72, 0x65, 0x65, 0x00, 0x00, 0x03,
    0x85, 0x6d, 0x64, 0x61, 0x74, 0x00, 0x00, 0x02, 0x6f, 0x06, 0x05, 0xff, 0xff, 0x6b, 0xdc, 0x45,
    0xe9, 0xbd, 0xe6, 0xd9, 0x48, 0xb7, 0x96, 0x2c, 0xd8, 0x20, 0xd9, 0x23, 0xee, 0xef, 0x78, 0x32,
    0x36, 0x34, 0x20, 0x2d, 0x20, 0x63, 0x6f, 0x72, 0x65, 0x20, 0x31, 0x36, 0x35, 0x20, 0x72, 0x33,
    0x32, 0x32, 0x32, 0x20, 0x62, 0x33, 0x35, 0x36, 0x30, 0x35, 0x61, 0x20, 0x2d, 0x20, 0x48, 0x2e,
    0x32, 0x36, 0x34, 0x2f, 0x4d, 0x50, 0x45, 0x47, 0x2d, 0x34, 0x20, 0x41, 0x56, 0x43, 0x20, 0x63,
    0x6f, 0x64, 0x65, 0x63, 0x20, 0x2d, 0x20, 0x43, 0x6f, 0x70, 0x79, 0x6c, 0x65, 0x66, 0x74, 0x20,
    0x32, 0x30, 0x30, 0x33, 0x2d, 0x32, 0x30, 0x32, 0x35, 0x20, 0x2d, 0x20, 0x68, 0x74, 0x74, 0x70,
    0x3a, 0x2f, 0x2f, 0x77, 0x77, 0x77, 0x2e, 0x76, 0x69, 0x64, 0x65, 0x6f, 0x6c, 0x61, 0x6e, 0x2e,
    0x6f, 0x72, 0x67, 0x2f, 0x78, 0x32, 0x36, 0x34, 0x2e, 0x68, 0x74, 0x6d, 0x6c, 0x20, 0x2d, 0x20,
    0x6f, 0x70, 0x74, 0x69, 0x6f, 0x6e, 0x73, 0x3a, 0x20, 0x63, 0x61, 0x62, 0x61, 0x63, 0x3d, 0x30,
    0x20, 0x72, 0x65, 0x66, 0x3d, 0x33, 0x20, 0x64, 0x65, 0x62, 0x6c, 0x6f, 0x63, 0x6b, 0x3d, 0x31,
    0x3a, 0x30, 0x3a, 0x30, 0x20, 0x61, 0x6e, 0x61, 0x6c, 0x79, 0x73, 0x65, 0x3d, 0x30, 0x78, 0x31,
    0x3a, 0x30, 0x78, 0x31, 0x31, 0x31, 0x20, 0x6d, 0x65, 0x3d, 0x68, 0x65, 0x78, 0x20, 0x73, 0x75,
    0x62, 0x6d, 0x65, 0x3d, 0x37, 0x20, 0x70, 0x73, 0x79, 0x3d, 0x31, 0x20, 0x70, 0x73, 0x79, 0x5f,
    0x72, 0x64, 0x3d, 0x31, 0x2e, 0x30, 0x30, 0x3a, 0x30, 0x2e, 0x30, 0x30, 0x20, 0x6d, 0x69, 0x78,
    0x65, 0x64, 0x5f, 0x72, 0x65, 0x66, 0x3d, 0x31, 0x20, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x67,
    0x65, 0x3d, 0x31, 0x36, 0x20, 0x63, 0x68, 0x72, 0x6f, 0x6d, 0x61, 0x5f, 0x6d, 0x65, 0x3d, 0x31,
    0x20, 0x74, 0x72, 0x65, 0x6c, 0x6c, 0x69, 0x73, 0x3d, 0x31, 0x20, 0x38, 0x78, 0x38, 0x64, 0x63,
    0x74, 0x3d, 0x30, 0x20, 0x63, 0x71, 0x6d, 0x3d, 0x30, 0x20, 0x64, 0x65, 0x61, 0x64, 0x7a, 0x6f,
    0x6e, 0x65, 0x3d, 0x32, 0x31, 0x2c, 0x31, 0x31, 0x20, 0x66, 0x61, 0x73, 0x74, 0x5f, 0x70, 0x73,
    0x6b, 0x69, 0x70, 0x3d, 0x31, 0x20, 0x63, 0x68, 0x72, 0x6f, 0x6d, 0x61, 0x5f, 0x71, 0x70, 0x5f,
    0x6f, 0x66, 0x66, 0x73, 0x65, 0x74, 0x3d, 0x2d, 0x32, 0x20, 0x74, 0x68, 0x72, 0x65, 0x61, 0x64,
    0x73, 0x3d, 0x31, 0x20, 0x6c, 0x6f, 0x6f, 0x6b, 0x61, 0x68, 0x65, 0x61, 0x64, 0x5f, 0x74, 0x68,
    0x72, 0x65, 0x61, 0x64, 0x73, 0x3d, 0x31, 0x20, 0x73, 0x6c, 0x69, 0x63, 0x65, 0x64, 0x5f, 0x74,
    0x68, 0x72, 0x65, 0x61, 0x64, 0x73, 0x3d, 0x30, 0x20, 0x6e, 0x72, 0x3d, 0x30, 0x20, 0x64, 0x65,
    0x63, 0x69, 0x6d, 0x61, 0x74, 0x65, 0x3d, 0x31, 0x20, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x6c, 0x61,
    0x63, 0x65, 0x64, 0x3d, 0x30, 0x20, 0x62, 0x6c, 0x75, 0x72, 0x61, 0x79, 0x5f, 0x63, 0x6f, 0x6d,
    0x70, 0x61, 0x74, 0x3d, 0x30, 0x20, 0x63, 0x6f, 0x6e, 0x73, 0x74, 0x72, 0x61, 0x69, 0x6e, 0x65,
    0x64, 0x5f, 0x69, 0x6e, 0x74, 0x72, 0x61, 0x3d, 0x30, 0x20, 0x62, 0x66, 0x72, 0x61, 0x6d, 0x65,
    0x73, 0x3d, 0x30, 0x20, 0x77, 0x65, 0x69, 0x67, 0x68, 0x74, 0x70, 0x3d, 0x30, 0x20, 0x6b, 0x65,
    0x79, 0x69, 0x6e, 0x74, 0x3d, 0x31, 0x30, 0x20, 0x6b, 0x65, 0x79, 0x69, 0x6e, 0x74, 0x5f, 0x6d,
    0x69, 0x6e, 0x3d, 0x31, 0x20, 0x73, 0x63, 0x65, 0x6e, 0x65, 0x63, 0x75, 0x74, 0x3d, 0x34, 0x30,
    0x20, 0x69, 0x6e, 0x74, 0x72, 0x61, 0x5f, 0x72, 0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x3d, 0x30,
    0x20, 0x72, 0x63, 0x5f, 0x6c, 0x6f, 0x6f, 0x6b, 0x61, 0x68, 0x65, 0x61, 0x64, 0x3d, 0x31, 0x30,
    0x20, 0x72, 0x63, 0x3d, 0x63, 0x72, 0x66, 0x20, 0x6d, 0x62, 0x74, 0x72, 0x65, 0x65, 0x3d, 0x31,
    0x20, 0x63, 0x72, 0x66, 0x3d, 0x31, 0x32, 0x2e, 0x30, 0x20, 0x71, 0x63, 0x6f, 0x6d, 0x70, 0x3d,
    0x30, 0x2e, 0x36, 0x30, 0x20, 0x71, 0x70, 0x6d, 0x69, 0x6e, 0x3d, 0x30, 0x20, 0x71, 0x70, 0x6d,
    0x61, 0x78, 0x3d, 0x36, 0x39, 0x20, 0x71, 0x70, 0x73, 0x74, 0x65, 0x70, 0x3d, 0x34, 0x20, 0x69,
    0x70, 0x5f, 0x72, 0x61, 0x74, 0x69, 0x6f, 0x3d, 0x31, 0x2e, 0x34, 0x30, 0x20, 0x61, 0x71, 0x3d,
    0x31, 0x3a, 0x31, 0x2e, 0x30, 0x30, 0x00, 0x80, 0x00, 0x00, 0x00, 0x19, 0x65, 0x88, 0x84, 0x0c,
    0xff, 0xff, 0xfc, 0x11, 0x45, 0x00, 0x01, 0x47, 0x9f, 0x1c, 0x00, 0x04, 0xe8, 0x63, 0x80, 0x00,
    0xa8, 0x34, 0x9d, 0x75, 0xe0, 0x00, 0x00, 0x00, 0x16, 0x65, 0x88, 0x82, 0x03, 0x3c, 0x46, 0x28,
    0x00, 0x0f, 0x22, 0xc7, 0x00, 0x01, 0x2d, 0x38, 0xe0, 0x00, 0x28, 0x71, 0x27, 0x5d, 0x78, 0x00,
    0x00, 0x00, 0x16, 0x65, 0x88, 0x84, 0x0c, 0xf1, 0x18, 0xa0, 0x00, 0x34, 0x8b, 0x1c, 0x00, 0x04,
    0x81, 0xe3, 0x80, 0x00, 0x9b, 0x64, 0x9d, 0x75, 0xe0, 0x00, 0x00, 0x00, 0x16, 0x65, 0x88, 0x82,
    0x03, 0x3c, 0x46, 0x28, 0x00, 0x0b, 0x22, 0xc7, 0x00, 0x01, 0x13, 0x98, 0xe0, 0x00, 0x25, 0x3d,
    0x27, 0x5d, 0x78, 0x00, 0x00, 0x00, 0x16, 0x65, 0x88, 0x84, 0x0c, 0xf1, 0x18, 0xa0, 0x00, 0x24,
    0x8b, 0x1c, 0x00, 0x04, 0x1b, 0x63, 0x80, 0x00, 0x8e, 0x94, 0x9d, 0x75, 0xe0, 0x00, 0x00, 0x00,
    0x16, 0x65, 0x88, 0x82, 0x03, 0x3c, 0x46, 0x28, 0x00, 0x08, 0xbc, 0x47, 0x00, 0x01, 0x00, 0x68,
    0xe0, 0x00, 0x22, 0x0d, 0x27, 0x5d, 0x78, 0x00, 0x00, 0x00, 0x16, 0x65, 0x88, 0x84, 0x0c, 0xf1,
    0x18, 0xa0, 0x00, 0x2a, 0xf1, 0x1c, 0x00, 0x04, 0x34, 0xa3, 0x80, 0x00, 0x81, 0xc4, 0x9d, 0x75,
    0xe0, 0x00, 0x00, 0x00, 0x16, 0x65, 0x88, 0x82, 0x03, 0x3c, 0x46, 0x28, 0x00, 0x0c, 0xbc, 0x47,
    0x00, 0x01, 0x19, 0xe8, 0xe0, 0x00, 0x20, 0x73, 0x27, 0x5d, 0x78, 0x00, 0x00, 0x00, 0x16, 0x65,
    0x88, 0x84, 0x0c, 0xf1, 0x18, 0xa0, 0x00, 0x3a, 0xf1, 0x1c, 0x00, 0x04, 0x9b, 0x23, 0x80, 0x00,
    0x88, 0x3c, 0x9d, 0x75, 0xe0, 0x00, 0x00, 0x00, 0x19, 0x65, 0x88, 0x82, 0x03, 0x3f, 0xff, 0xff,
    0x04, 0x51, 0x40, 0x00, 0x51, 0x13, 0xc7, 0x00, 0x01, 0x33, 0x88, 0xe0, 0x00, 0x23, 0xa7, 0x27,
    0x5d, 0x78,
};

/* ---- Minimal in-memory IMFByteStream ---- */
typedef struct {
    IMFByteStream iface;
    LONG refs;
    const BYTE *data;
    QWORD size;
    QWORD pos;
} MemByteStream;

static HRESULT WINAPI mbs_QI(IMFByteStream *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFByteStream)) {
        *out = iface;
        IMFByteStream_AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbs_AddRef(IMFByteStream *iface) { return (ULONG)InterlockedIncrement(&((MemByteStream *)iface)->refs); }
static ULONG WINAPI mbs_Release(IMFByteStream *iface)
{
    MemByteStream *s = (MemByteStream *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return r;
}
static HRESULT WINAPI mbs_GetCapabilities(IMFByteStream *iface, DWORD *caps) { (void)iface; *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI mbs_GetLength(IMFByteStream *iface, QWORD *len) { *len = ((MemByteStream *)iface)->size; return S_OK; }
static HRESULT WINAPI mbs_SetLength(IMFByteStream *iface, QWORD len) { (void)iface; (void)len; return E_NOTIMPL; }
static HRESULT WINAPI mbs_GetCurrentPosition(IMFByteStream *iface, QWORD *pos) { *pos = ((MemByteStream *)iface)->pos; return S_OK; }
static HRESULT WINAPI mbs_SetCurrentPosition(IMFByteStream *iface, QWORD pos)
{
    MemByteStream *s = (MemByteStream *)iface;
    if (pos > s->size) return E_INVALIDARG;
    s->pos = pos;
    return S_OK;
}
static HRESULT WINAPI mbs_IsEndOfStream(IMFByteStream *iface, BOOL *eos)
{
    MemByteStream *s = (MemByteStream *)iface;
    *eos = (s->pos >= s->size) ? TRUE : FALSE;
    return S_OK;
}
static HRESULT WINAPI mbs_Read(IMFByteStream *iface, BYTE *buf, ULONG cb, ULONG *read)
{
    MemByteStream *s = (MemByteStream *)iface;
    QWORD rem = s->pos < s->size ? s->size - s->pos : 0;
    ULONG n = cb < rem ? cb : (ULONG)rem;
    if (n) memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    if (read) *read = n;
    return S_OK;
}
static HRESULT WINAPI mbs_BeginRead(IMFByteStream *i, BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)i;(void)b;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_EndRead(IMFByteStream *i, IMFAsyncResult *res, ULONG *r) { (void)i;(void)res;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI mbs_Write(IMFByteStream *i, const BYTE *b, ULONG cb, ULONG *w) { (void)i;(void)b;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_BeginWrite(IMFByteStream *i, const BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)i;(void)b;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_EndWrite(IMFByteStream *i, IMFAsyncResult *res, ULONG *w) { (void)i;(void)res;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_Seek(IMFByteStream *iface, MFBYTESTREAM_SEEK_ORIGIN orig, LONGLONG off, DWORD flags, QWORD *cur)
{
    MemByteStream *s = (MemByteStream *)iface;
    (void)flags;
    LONGLONG base = (orig == msoCurrent) ? (LONGLONG)s->pos : 0;
    LONGLONG np = base + off;
    if (np < 0 || (QWORD)np > s->size) return E_INVALIDARG;
    s->pos = (QWORD)np;
    if (cur) *cur = s->pos;
    return S_OK;
}
static HRESULT WINAPI mbs_Flush(IMFByteStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI mbs_Close(IMFByteStream *i) { (void)i; return S_OK; }

static const IMFByteStreamVtbl g_mbs_vtbl = {
    mbs_QI, mbs_AddRef, mbs_Release,
    mbs_GetCapabilities, mbs_GetLength, mbs_SetLength,
    mbs_GetCurrentPosition, mbs_SetCurrentPosition, mbs_IsEndOfStream,
    mbs_Read, mbs_BeginRead, mbs_EndRead,
    mbs_Write, mbs_BeginWrite, mbs_EndWrite,
    mbs_Seek, mbs_Flush, mbs_Close
};

static IMFByteStream *make_mem_stream(const BYTE *data, QWORD size)
{
    MemByteStream *s = (MemByteStream *)calloc(1, sizeof *s);
    if (!s) return NULL;
    s->iface.lpVtbl = (IMFByteStreamVtbl *)&g_mbs_vtbl;
    s->refs = 1;
    s->data = data;
    s->size = size;
    return &s->iface;
}

/* ---- Cross-device readback on Device #1 with ZERO manual Flush() on Device #2 ---- */
typedef struct {
    BYTE y, u, v;
    DWORD bgra;
} SampledPx;

static BOOL readback_on_dev1(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                             ID3D11Device *dev2, ID3D11DeviceContext *ctx2,
                             ID3D11Texture2D *tex2, UINT want_misc, DXGI_FORMAT want_fmt,
                             UINT want_bind_mask, SampledPx *out)
{
    D3D11_TEXTURE2D_DESC d;
    memset(&d, 0, sizeof d);
    memset(out, 0, sizeof *out);
    ID3D11Texture2D_GetDesc(tex2, &d);
    CHECK(d.MiscFlags == want_misc);
    CHECK(d.Format == want_fmt);
    CHECK(d.Width == 32 && d.Height == 32);
    if (want_bind_mask) CHECK((d.BindFlags & want_bind_mask) == want_bind_mask);

    IDXGIResource *res = NULL;
    CHECK_HR(ID3D11Texture2D_QueryInterface(tex2, &IID_IDXGIResource, (void **)&res), S_OK);
    if (!res) return FALSE;
    HANDLE sh = NULL;
    CHECK_HR(IDXGIResource_GetSharedHandle(res, &sh), S_OK);
    IDXGIResource_Release(res);
    CHECK(sh != NULL);
    if (!sh) return FALSE;

    ID3D11Texture2D *opened = NULL;
    CHECK_HR(ID3D11Device_OpenSharedResource(dev1, sh, &IID_ID3D11Texture2D, (void **)&opened), S_OK);
    if (!opened) return FALSE;

    /* For SHARED_KEYEDMUTEX: verify Device #1 opens + QIs IDXGIKeyedMutex, and acquire/read/release
     * via tex2's keyed mutex (headless lavapipe lacks external semaphore FD bridging, tracked as H-8,
     * while the SpyD3D11 test below also verifies exact AcquireSync(0)->Write->Flush->ReleaseSync(0) order). */
    ID3D11Device *rdev = dev1;
    ID3D11DeviceContext *rctx = ctx1;
    ID3D11Texture2D *rtex = opened;
    IDXGIKeyedMutex *km = NULL;
    if (want_misc & D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX) {
        IDXGIKeyedMutex *km1 = NULL;
        CHECK_HR(ID3D11Texture2D_QueryInterface(opened, &IID_IDXGIKeyedMutex, (void **)&km1), S_OK);
        CHECK(km1 != NULL);
        if (km1) IDXGIKeyedMutex_Release(km1);
        CHECK_HR(ID3D11Texture2D_QueryInterface(tex2, &IID_IDXGIKeyedMutex, (void **)&km), S_OK);
        if (!km) { ID3D11Texture2D_Release(opened); return FALSE; }
        CHECK_HR(IDXGIKeyedMutex_AcquireSync(km, 0, 5000), S_OK);
        rdev = dev2;
        rctx = ctx2;
        rtex = tex2;
    }

    D3D11_TEXTURE2D_DESC sd;
    ID3D11Texture2D_GetDesc(rtex, &sd);
    CHECK(sd.Width == 32 && sd.Height == 32 && sd.Format == want_fmt);
    sd.Usage = D3D11_USAGE_STAGING;
    sd.BindFlags = 0;
    sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    sd.MiscFlags = 0;
    ID3D11Texture2D *stg = NULL;
    CHECK_HR(ID3D11Device_CreateTexture2D(rdev, &sd, NULL, &stg), S_OK);
    BOOL ok = FALSE;
    if (stg) {
        ID3D11DeviceContext_CopyResource(rctx, (ID3D11Resource *)stg, (ID3D11Resource *)rtex);
        D3D11_MAPPED_SUBRESOURCE map;
        memset(&map, 0, sizeof map);
        if (ID3D11DeviceContext_Map(rctx, (ID3D11Resource *)stg, 0, D3D11_MAP_READ, 0, &map) == S_OK && map.pData) {
            const BYTE *base = (const BYTE *)map.pData;
            if (want_fmt == DXGI_FORMAT_NV12) {
                out->y = base[16 * map.RowPitch + 16];
                const BYTE *uv = base + (32 + 8) * map.RowPitch + 16;
                out->u = uv[0];
                out->v = uv[1];
                ok = TRUE;
            } else if (want_fmt == DXGI_FORMAT_YUY2) {
                const BYTE *p = base + 16 * map.RowPitch + 16 * 2;
                out->y = p[0];
                out->u = p[1];
                out->v = p[3];
                ok = TRUE;
            } else {
                DWORD px = 0;
                memcpy(&px, base + 16 * map.RowPitch + 16 * 4, 4);
                out->bgra = px;
                ok = TRUE;
            }
            ID3D11DeviceContext_Unmap(rctx, (ID3D11Resource *)stg, 0);
        } else {
            CHECK(0);
        }
        ID3D11Texture2D_Release(stg);
    }
    if (km) {
        CHECK_HR(IDXGIKeyedMutex_ReleaseSync(km, 0), S_OK);
        IDXGIKeyedMutex_Release(km);
    }
    ID3D11Texture2D_Release(opened);
    return ok;
}

static ID3D11Texture2D *sample_texture(IMFSample *smp)
{
    IMFMediaBuffer *buf = NULL;
    IMFDXGIBuffer *dx = NULL;
    ID3D11Texture2D *tex = NULL;
    CHECK_HR(IMFSample_GetBufferByIndex(smp, 0, &buf), S_OK);
    if (!buf) return NULL;
    CHECK_HR(IMFMediaBuffer_QueryInterface(buf, &IID_IMFDXGIBuffer, (void **)&dx), S_OK);
    IMFMediaBuffer_Release(buf);
    if (!dx) return NULL;
    CHECK_HR(IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, (void **)&tex), S_OK);
    IMFDXGIBuffer_Release(dx);
    return tex;
}

static int bgra_luma(DWORD px)
{
    int b = (int)(px & 0xFFu);
    int g = (int)((px >> 8) & 0xFFu);
    int r = (int)((px >> 16) & 0xFFu);
    return (299 * r + 587 * g + 114 * b) / 1000;
}

/* ---- 1a & 1b: SourceReader 10-frame zero-manual-flush cross-device loop ---- */
static void run_source_reader_10f(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                                  ID3D11Device *dev2, ID3D11DeviceContext *ctx2,
                                  IMFDXGIDeviceManager *mgr, const GUID *sub,
                                  DXGI_FORMAT dxgi_fmt, BOOL keyed_mutex)
{
    IMFByteStream *bs = make_mem_stream(kMp4_10f, sizeof kMp4_10f);
    IMFAttributes *attrs = NULL;
    CHECK_HR(MFCreateAttributes(&attrs, 4), S_OK);
    IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_D3D_MANAGER, (IUnknown *)mgr);
    if (keyed_mutex) IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED, 1);
    else IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1);

    IMFSourceReader *r = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(bs, attrs, &r), S_OK);
    IMFByteStream_Release(bs);
    IMFAttributes_Release(attrs);
    if (!r) return;

    IMFMediaType *mt = NULL;
    CHECK_HR(MFCreateMediaType(&mt), S_OK);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    CHECK_HR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt), S_OK);
    IMFMediaType_Release(mt);

    UINT want_misc = keyed_mutex ? D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX : D3D11_RESOURCE_MISC_SHARED;
    int prev_luma = -1;
    for (int f = 0; f < 10; f++) {
        DWORD idx = 0, sf = 0;
        LONGLONG ts = 0;
        IMFSample *smp = NULL;
        CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &smp), S_OK);
        CHECK((sf & MF_SOURCE_READERF_ENDOFSTREAM) == 0 && smp != NULL);
        if (!smp) break;
        ID3D11Texture2D *tex = sample_texture(smp);
        CHECK(tex != NULL);
        if (tex) {
            SampledPx px;
            BOOL ok = readback_on_dev1(dev1, ctx1, dev2, ctx2, tex, want_misc, dxgi_fmt, D3D11_BIND_SHADER_RESOURCE, &px);
            CHECK(ok);
            if (ok) {
                int want_y = 36 + 20 * f, want_u = 90 + 8 * f, want_v = 180 - 8 * f;
                if (dxgi_fmt == DXGI_FORMAT_NV12 || dxgi_fmt == DXGI_FORMAT_YUY2) {
                    if (!CLOSE(px.y, want_y, 3) || !CLOSE(px.u, want_u, 4) || !CLOSE(px.v, want_v, 4)) {
                        printf("FAIL frame %d fmt=%d km=%d: got YUV=(%u,%u,%u) want (%d,%d,%d)\n",
                               f, (int)dxgi_fmt, keyed_mutex, px.y, px.u, px.v, want_y, want_u, want_v);
                        fails++;
                    }
                } else {
                    int luma = bgra_luma(px.bgra);
                    if (luma <= 0 || (prev_luma >= 0 && luma <= prev_luma)) {
                        printf("FAIL frame %d fmt=%d km=%d: bgra=0x%08lx luma=%d prev=%d\n",
                               f, (int)dxgi_fmt, keyed_mutex, (unsigned long)px.bgra, luma, prev_luma);
                        fails++;
                    }
                    if (dxgi_fmt == DXGI_FORMAT_B8G8R8A8_UNORM) CHECK((px.bgra >> 24) == 0xFFu);
                    prev_luma = luma;
                }
            }
            ID3D11Texture2D_Release(tex);
        }
        /* Release sample immediately so subsequent frames reuse pooled textures! */
        IMFSample_Release(smp);
    }
    IMFSourceReader_Release(r);
}

/* ---- 1c: DxgiBuffer Lock2DSize(Write)/Unlock2D zero-manual-flush ---- */
static void test_dxgibuffer_lock2d_zero_flush(ID3D11Device *dev1, ID3D11DeviceContext *ctx1, ID3D11Device *dev2, ID3D11DeviceContext *ctx2)
{
    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof td);
    td.Width = 32; td.Height = 32; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
    td.MiscFlags = D3D11_RESOURCE_MISC_SHARED;
    ID3D11Texture2D *tex2 = NULL;
    CHECK_HR(ID3D11Device_CreateTexture2D(dev2, &td, NULL, &tex2), S_OK);
    if (!tex2) return;

    IMFMediaBuffer *buf = NULL;
    IMF2DBuffer2 *b22 = NULL;
    CHECK_HR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)tex2, 0, FALSE, &buf), S_OK);
    if (buf) {
        CHECK_HR(IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b22), S_OK);
        if (b22) {
            for (DWORD iter = 0; iter < 4; iter++) {
                DWORD want = 0xFF000000u | ((0x20u + iter * 0x30u) << 16) | ((0x40u + iter * 0x25u) << 8) | (0x60u + iter * 0x20u);
                BYTE *s0 = NULL, *bs = NULL;
                LONG pitch = 0;
                DWORD blen = 0;
                CHECK_HR(IMF2DBuffer2_Lock2DSize(b22, MF2DBuffer_LockFlags_Write, &s0, &pitch, &bs, &blen), S_OK);
                if (s0 && pitch >= 32 * 4) {
                    for (int y = 0; y < 32; y++) {
                        DWORD *row = (DWORD *)(s0 + (size_t)y * (size_t)pitch);
                        for (int x = 0; x < 32; x++) row[x] = want;
                    }
                }
                CHECK_HR(IMF2DBuffer2_Unlock2D(b22), S_OK);
                /* NO manual ctx2->Flush(): read directly on dev1 */
                SampledPx px;
                CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, tex2, D3D11_RESOURCE_MISC_SHARED, DXGI_FORMAT_B8G8R8A8_UNORM, 0, &px));
                if (px.bgra != want) {
                    printf("FAIL Lock2D iter %lu: got 0x%08lx want 0x%08lx\n",
                           (unsigned long)iter, (unsigned long)px.bgra, (unsigned long)want);
                    fails++;
                }
            }
            IMF2DBuffer2_Release(b22);
        }
        IMFMediaBuffer_Release(buf);
    }
    ID3D11Texture2D_Release(tex2);
}

/* ---- 1d: MFMediaEngine::TransferVideoFrame zero-manual-flush ---- */
typedef struct {
    IMFMediaEngineNotify iface;
    LONG refs;
    HANDLE ready_ev;
} EngNotify;

static HRESULT WINAPI en_QI(IMFMediaEngineNotify *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaEngineNotify)) {
        *out = i;
        IMFMediaEngineNotify_AddRef(i);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI en_AddRef(IMFMediaEngineNotify *i) { return (ULONG)InterlockedIncrement(&((EngNotify *)i)->refs); }
static ULONG WINAPI en_Release(IMFMediaEngineNotify *i) { return (ULONG)InterlockedDecrement(&((EngNotify *)i)->refs); }
static HRESULT WINAPI en_EventNotify(IMFMediaEngineNotify *i, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)p1; (void)p2;
    EngNotify *n = (EngNotify *)i;
    if (ev == MF_MEDIA_ENGINE_EVENT_LOADEDDATA || ev == MF_MEDIA_ENGINE_EVENT_CANPLAY ||
        ev == MF_MEDIA_ENGINE_EVENT_FIRSTFRAMEREADY)
        SetEvent(n->ready_ev);
    return S_OK;
}
static const IMFMediaEngineNotifyVtbl g_en_vtbl = { en_QI, en_AddRef, en_Release, en_EventNotify };

static void test_mfengine_transfer_zero_flush(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                                              ID3D11Device *dev2, ID3D11DeviceContext *ctx2, IMFDXGIDeviceManager *mgr)
{
    IMFMediaEngineClassFactory *fac = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IMFMediaEngineClassFactory, (void **)&fac), S_OK);
    if (!fac) return;

    EngNotify notify;
    notify.iface.lpVtbl = (IMFMediaEngineNotifyVtbl *)&g_en_vtbl;
    notify.refs = 1;
    notify.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    IMFAttributes *attrs = NULL;
    CHECK_HR(MFCreateAttributes(&attrs, 4), S_OK);
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify.iface);
    IMFAttributes_SetUINT32(attrs, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM);
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_DXGI_MANAGER, (IUnknown *)mgr);

    IMFMediaEngine *eng = NULL;
    IMFMediaEngineEx *ex = NULL;
    CHECK_HR(IMFMediaEngineClassFactory_CreateInstance(fac, 0, attrs, &eng), S_OK);
    IMFAttributes_Release(attrs);
    IMFMediaEngineClassFactory_Release(fac);
    if (eng) {
        CHECK_HR(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex), S_OK);
        IMFMediaEngine_Release(eng);
    }
    if (ex) {
        IMFByteStream *bs = make_mem_stream(kMp4_10f, sizeof kMp4_10f);
        BSTR url = SysAllocString(L"test_10f.mp4");
        CHECK_HR(IMFMediaEngineEx_SetSourceFromByteStream(ex, bs, url), S_OK);
        SysFreeString(url);
        IMFByteStream_Release(bs);

        CHECK(WaitForSingleObject(notify.ready_ev, 4000) == WAIT_OBJECT_0);
        CHECK_HR(IMFMediaEngineEx_Play(ex), S_OK);
        LONGLONG pts = 0;
        BOOL got_tick = FALSE;
        for (int tries = 0; tries < 200; tries++) {
            if (IMFMediaEngineEx_OnVideoStreamTick(ex, &pts) == S_OK) { got_tick = TRUE; break; }
            Sleep(10);
        }
        CHECK(got_tick);

        D3D11_TEXTURE2D_DESC td;
        memset(&td, 0, sizeof td);
        td.Width = 32; td.Height = 32; td.MipLevels = 1; td.ArraySize = 1;
        td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        td.SampleDesc.Count = 1;
        td.Usage = D3D11_USAGE_DEFAULT;
        td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
        td.MiscFlags = D3D11_RESOURCE_MISC_SHARED;
        ID3D11Texture2D *dst = NULL;
        CHECK_HR(ID3D11Device_CreateTexture2D(dev2, &td, NULL, &dst), S_OK);
        if (dst) {
            RECT rc = { 0, 0, 32, 32 };
            CHECK_HR(IMFMediaEngineEx_TransferVideoFrame(ex, (IUnknown *)dst, NULL, &rc, NULL), S_OK);
            /* NO manual ctx2->Flush(): read directly on dev1 */
            SampledPx px;
            CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, dst, D3D11_RESOURCE_MISC_SHARED, DXGI_FORMAT_B8G8R8A8_UNORM, 0, &px));
            CHECK((px.bgra >> 24) == 0xFFu && bgra_luma(px.bgra) > 0);
            ID3D11Texture2D_Release(dst);
        }
        CHECK_HR(IMFMediaEngineEx_Shutdown(ex), S_OK);
        IMFMediaEngineEx_Release(ex);
    }
    CloseHandle(notify.ready_ev);
}

/* ---- 2: SourceReader MFT output-stream attributes & RGB32/ARGB32 contract ---- */
static void test_source_reader_mft_osa(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                                       ID3D11Device *dev2, ID3D11DeviceContext *ctx2, IMFDXGIDeviceManager *mgr)
{
    IMFByteStream *bs = make_mem_stream(kMp4_10f, sizeof kMp4_10f);
    IMFAttributes *attrs = NULL;
    CHECK_HR(MFCreateAttributes(&attrs, 2), S_OK);
    /* Intentionally do NOT set MF_SA_D3D11_SHARED* on open attrs or output media type! */
    IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_D3D_MANAGER, (IUnknown *)mgr);

    IMFSourceReader *r = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(bs, attrs, &r), S_OK);
    IMFByteStream_Release(bs);
    IMFAttributes_Release(attrs);
    if (!r) return;

    IMFMediaType *mt = NULL;
    CHECK_HR(MFCreateMediaType(&mt), S_OK);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    CHECK_HR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt), S_OK);
    IMFMediaType_Release(mt);

    IMFTransform *mft = NULL;
    CHECK_HR(IMFSourceReader_GetServiceForStream(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, &kGuidNull,
                                                 &IID_IMFTransform, (void **)&mft), S_OK);
    CHECK(mft != NULL);

    IMFSourceReaderEx *rex = NULL;
    CHECK_HR(IMFSourceReader_QueryInterface(r, &IID_IMFSourceReaderEx, (void **)&rex), S_OK);
    if (rex) {
        GUID cat = { 0 };
        IMFTransform *mft2 = NULL;
        CHECK_HR(IMFSourceReaderEx_GetTransformForStream(rex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &cat, &mft2), S_OK);
        CHECK(mft2 != NULL && mft2 == mft);
        CHECK(IsEqualGUID(&cat, &MFT_CATEGORY_VIDEO_DECODER));
        if (mft2) IMFTransform_Release(mft2);
        IMFSourceReaderEx_Release(rex);
    }

    if (mft) {
        /* Verify MFT_MESSAGE_SET_D3D_MANAGER was sent (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES == 0x100) */
        MFT_OUTPUT_STREAM_INFO osi;
        memset(&osi, 0, sizeof osi);
        CHECK_HR(IMFTransform_GetOutputStreamInfo(mft, 0, &osi), S_OK);
        CHECK((osi.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0);

        IMFAttributes *osa = NULL;
        CHECK_HR(IMFTransform_GetOutputStreamAttributes(mft, 0, &osa), S_OK);
        CHECK(osa != NULL);
        if (osa) {
            /* Configure SHARED_WITHOUT_MUTEX + explicit BINDFLAGS via MFT output stream attributes */
            CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1), S_OK);
            CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_BINDFLAGS, D3D11_BIND_SHADER_RESOURCE), S_OK);

            DWORD idx = 0, sf = 0; LONGLONG ts = 0; IMFSample *s0 = NULL;
            CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &s0), S_OK);
            CHECK(s0 != NULL);
            int luma0 = -1;
            if (s0) {
                ID3D11Texture2D *t0 = sample_texture(s0);
                if (t0) {
                    D3D11_TEXTURE2D_DESC d0;
                    ID3D11Texture2D_GetDesc(t0, &d0);
                    CHECK(d0.BindFlags == D3D11_BIND_SHADER_RESOURCE);
                    SampledPx px0;
                    CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, t0, D3D11_RESOURCE_MISC_SHARED, DXGI_FORMAT_B8G8R8X8_UNORM, D3D11_BIND_SHADER_RESOURCE, &px0));
                    luma0 = bgra_luma(px0.bgra);
                    CHECK(luma0 > 0);
                    ID3D11Texture2D_Release(t0);
                }
                IMFSample_Release(s0);
            }

            /* Switch osa to SHARED (KEYEDMUTEX) and read frame 1 */
            CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 0), S_OK);
            CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED, 1), S_OK);
            IMFSample *s1 = NULL;
            CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &s1), S_OK);
            CHECK(s1 != NULL);
            if (s1) {
                ID3D11Texture2D *t1 = sample_texture(s1);
                if (t1) {
                    SampledPx px1;
                    CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, t1, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX, DXGI_FORMAT_B8G8R8X8_UNORM, D3D11_BIND_SHADER_RESOURCE, &px1));
                    CHECK(bgra_luma(px1.bgra) > luma0);
                    ID3D11Texture2D_Release(t1);
                }
                IMFSample_Release(s1);
            }
            IMFAttributes_Release(osa);
        }
        IMFTransform_Release(mft);
    }
    IMFSourceReader_Release(r);
}

/* ---- 3a & 3b: H-3 MFTransform (MSH264DecoderMFT + VideoProcessorMFT) ---- */
static void test_mft_d3d11_shared(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                                  ID3D11Device *dev2, ID3D11DeviceContext *ctx2, IMFDXGIDeviceManager *mgr)
{
    /* 3a: MSH264DecoderMFT */
    IMFByteStream *bs = make_mem_stream(kMp4_10f, sizeof kMp4_10f);
    IMFSourceReader *nat = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(bs, NULL, &nat), S_OK);
    IMFByteStream_Release(bs);
    if (nat) {
        IMFMediaType *in_mt = NULL;
        CHECK_HR(IMFSourceReader_GetNativeMediaType(nat, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &in_mt), S_OK);
        IMFTransform *dec = NULL;
        CHECK_HR(CoCreateInstance(&kCLSID_MSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&dec), S_OK);
        if (in_mt && dec) {
            CHECK_HR(IMFTransform_ProcessMessage(dec, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)mgr), S_OK);
            CHECK_HR(IMFTransform_SetInputType(dec, 0, in_mt, 0), S_OK);
            IMFMediaType *out_mt = NULL;
            CHECK_HR(IMFTransform_GetOutputAvailableType(dec, 0, 0, &out_mt), S_OK);
            if (out_mt) {
                CHECK_HR(IMFTransform_SetOutputType(dec, 0, out_mt, 0), S_OK);
                IMFMediaType_Release(out_mt);
            }
            IMFAttributes *osa = NULL;
            CHECK_HR(IMFTransform_GetOutputStreamAttributes(dec, 0, &osa), S_OK);
            if (osa) {
                CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1), S_OK);
                CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_BINDFLAGS, D3D11_BIND_SHADER_RESOURCE), S_OK);

                int got = 0;
                for (int step = 0; step < 12 && got < 2; step++) {
                    DWORD idx = 0, sf = 0; LONGLONG ts = 0; IMFSample *pkt = NULL;
                    if (IMFSourceReader_ReadSample(nat, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &pkt) == S_OK && pkt) {
                        IMFTransform_ProcessInput(dec, 0, pkt, 0);
                        IMFSample_Release(pkt);
                    } else {
                        IMFTransform_ProcessMessage(dec, MFT_MESSAGE_COMMAND_DRAIN, 0);
                    }
                    MFT_OUTPUT_DATA_BUFFER odb;
                    DWORD status = 0;
                    memset(&odb, 0, sizeof odb);
                    HRESULT phr = IMFTransform_ProcessOutput(dec, 0, 1, &odb, &status);
                    if (phr == MF_E_TRANSFORM_STREAM_CHANGE) {
                        IMFMediaType *nt = NULL;
                        if (IMFTransform_GetOutputAvailableType(dec, 0, 0, &nt) == S_OK && nt) {
                            IMFTransform_SetOutputType(dec, 0, nt, 0);
                            IMFMediaType_Release(nt);
                        }
                        continue;
                    }
                    if (phr == S_OK && odb.pSample) {
                        ID3D11Texture2D *tex = sample_texture(odb.pSample);
                        if (tex) {
                            UINT want_misc = (got == 0) ? D3D11_RESOURCE_MISC_SHARED : D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX;
                            SampledPx px;
                            CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, tex, want_misc, DXGI_FORMAT_NV12, D3D11_BIND_SHADER_RESOURCE, &px));
                            CHECK(CLOSE(px.y, 36 + 20 * got, 3));
                            ID3D11Texture2D_Release(tex);
                        }
                        IMFSample_Release(odb.pSample);
                        if (odb.pEvents) IMFCollection_Release(odb.pEvents);
                        got++;
                        if (got == 1) {
                            /* Switch to SHARED (KEYEDMUTEX) for frame 1 */
                            IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 0);
                            IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED, 1);
                        }
                    }
                }
                CHECK(got == 2);
                IMFAttributes_Release(osa);
            }
        }
        if (dec) IMFTransform_Release(dec);
        if (in_mt) IMFMediaType_Release(in_mt);
        IMFSourceReader_Release(nat);
    }

    /* 3b: VideoProcessorMFT (NV12 -> ARGB32 with SHARED_WITHOUT_MUTEX) */
    IMFTransform *vp = NULL;
    CHECK_HR(CoCreateInstance(&kCLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp), S_OK);
    if (vp) {
        CHECK_HR(IMFTransform_ProcessMessage(vp, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)mgr), S_OK);
        IMFMediaType *in_t = NULL, *out_t = NULL;
        MFCreateMediaType(&in_t);
        IMFMediaType_SetGUID(in_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(in_t, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        IMFMediaType_SetUINT64(in_t, &MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
        MFCreateMediaType(&out_t);
        IMFMediaType_SetGUID(out_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(out_t, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
        IMFMediaType_SetUINT64(out_t, &MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
        CHECK_HR(IMFTransform_SetInputType(vp, 0, in_t, 0), S_OK);
        CHECK_HR(IMFTransform_SetOutputType(vp, 0, out_t, 0), S_OK);
        IMFMediaType_Release(in_t);
        IMFMediaType_Release(out_t);

        IMFAttributes *osa = NULL;
        CHECK_HR(IMFTransform_GetOutputStreamAttributes(vp, 0, &osa), S_OK);
        if (osa) {
            CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1), S_OK);
            IMFAttributes_Release(osa);
        }

        IMFSample *in_s = NULL;
        IMFMediaBuffer *in_b = NULL;
        CHECK_HR(MFCreateSample(&in_s), S_OK);
        CHECK_HR(MFCreateMemoryBuffer(32 * 32 * 3 / 2, &in_b), S_OK);
        if (in_s && in_b) {
            BYTE *p = NULL;
            if (IMFMediaBuffer_Lock(in_b, &p, NULL, NULL) == S_OK && p) {
                memset(p, 180, 32 * 32);
                memset(p + 32 * 32, 128, 32 * 16);
                IMFMediaBuffer_Unlock(in_b);
                IMFMediaBuffer_SetCurrentLength(in_b, 32 * 32 * 3 / 2);
            }
            IMFSample_AddBuffer(in_s, in_b);
            IMFSample_SetSampleTime(in_s, 0);
            IMFSample_SetSampleDuration(in_s, 1000000);
            CHECK_HR(IMFTransform_ProcessInput(vp, 0, in_s, 0), S_OK);
            MFT_OUTPUT_DATA_BUFFER odb;
            DWORD status = 0;
            memset(&odb, 0, sizeof odb);
            CHECK_HR(IMFTransform_ProcessOutput(vp, 0, 1, &odb, &status), S_OK);
            CHECK(odb.pSample != NULL);
            if (odb.pSample) {
                ID3D11Texture2D *tex = sample_texture(odb.pSample);
                if (tex) {
                    SampledPx px;
                    CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, tex, D3D11_RESOURCE_MISC_SHARED, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_BIND_SHADER_RESOURCE, &px));
                    CHECK((px.bgra >> 24) == 0xFFu && bgra_luma(px.bgra) >= 150);
                    ID3D11Texture2D_Release(tex);
                }
                IMFSample_Release(odb.pSample);
                if (odb.pEvents) IMFCollection_Release(odb.pEvents);
            }
        }
        if (in_b) IMFMediaBuffer_Release(in_b);
        if (in_s) IMFSample_Release(in_s);
        IMFTransform_Release(vp);
    }
}

/* ---- Minimal mock ID3D12Device to verify Allocator D3D12 MF_SA_D3D11_SHARED* -> D3D12_HEAP_FLAG_SHARED ---- */
typedef struct {
    void **vtbl;
    LONG refs;
} MockD3D12Res;

static HRESULT WINAPI mr12_QI(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ID3D12Resource)) {
        *out = s;
        InterlockedIncrement(&((MockD3D12Res *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mr12_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D12Res *)s)->refs); }
static ULONG WINAPI mr12_Release(void *s)
{
    MockD3D12Res *r = (MockD3D12Res *)s;
    ULONG c = (ULONG)InterlockedDecrement(&r->refs);
    if (!c) free(r);
    return c;
}
static void *g_mr12_vtbl[3] = { (void *)mr12_QI, (void *)mr12_AddRef, (void *)mr12_Release };

typedef struct {
    void **vtbl;
    LONG refs;
    UINT last_heap_flags;
} MockD3D12Dev;

static HRESULT WINAPI md12_QI(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ID3D12Device)) {
        *out = s;
        InterlockedIncrement(&((MockD3D12Dev *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md12_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D12Dev *)s)->refs); }
static ULONG WINAPI md12_Release(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D12Dev *)s)->refs); }
static HRESULT WINAPI md12_Stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI md12_CreateCommittedResource(void *s, const void *hp, UINT heap_flags,
                                                   const void *desc, UINT init_state,
                                                   const void *clear_val, REFIID riid, void **out)
{
    (void)hp; (void)desc; (void)init_state; (void)clear_val; (void)riid;
    ((MockD3D12Dev *)s)->last_heap_flags = heap_flags;
    MockD3D12Res *r = (MockD3D12Res *)calloc(1, sizeof *r);
    if (!r) return E_OUTOFMEMORY;
    r->vtbl = g_mr12_vtbl;
    r->refs = 1;
    *out = r;
    return S_OK;
}

static void test_allocator_nv12_and_d3d12_shared(ID3D11Device *dev2, IMFDXGIDeviceManager *mgr)
{
    /* 3c-1: NV12 with NO MF_SA_D3D11_BINDFLAGS defaults to D3D11_BIND_SHADER_RESOURCE and allows SRV creation */
    IMFVideoSampleAllocatorEx *alloc = NULL;
    CHECK_HR(MFCreateVideoSampleAllocatorEx(&IID_IMFVideoSampleAllocatorEx, (void **)&alloc), S_OK);
    if (alloc) {
        CHECK_HR(IMFVideoSampleAllocatorEx_SetDirectXManager(alloc, (IUnknown *)mgr), S_OK);
        IMFMediaType *mt = NULL;
        CHECK_HR(MFCreateMediaType(&mt), S_OK);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
        CHECK_HR(IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(alloc, 1, 2, NULL, mt), S_OK);
        IMFSample *smp = NULL;
        CHECK_HR(IMFVideoSampleAllocatorEx_AllocateSample(alloc, &smp), S_OK);
        if (smp) {
            ID3D11Texture2D *tex = sample_texture(smp);
            if (tex) {
                D3D11_TEXTURE2D_DESC d;
                ID3D11Texture2D_GetDesc(tex, &d);
                CHECK(d.Format == DXGI_FORMAT_NV12);
                CHECK((d.BindFlags & D3D11_BIND_SHADER_RESOURCE) != 0);

                D3D11_SHADER_RESOURCE_VIEW_DESC srvd;
                memset(&srvd, 0, sizeof srvd);
                srvd.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
                srvd.Texture2D.MipLevels = 1;
                srvd.Format = DXGI_FORMAT_R8_UNORM;
                ID3D11ShaderResourceView *srv_y = NULL;
                CHECK_HR(ID3D11Device_CreateShaderResourceView(dev2, (ID3D11Resource *)tex, &srvd, &srv_y), S_OK);
                if (srv_y) ID3D11ShaderResourceView_Release(srv_y);

                srvd.Format = DXGI_FORMAT_R8G8_UNORM;
                ID3D11ShaderResourceView *srv_uv = NULL;
                CHECK_HR(ID3D11Device_CreateShaderResourceView(dev2, (ID3D11Resource *)tex, &srvd, &srv_uv), S_OK);
                if (srv_uv) ID3D11ShaderResourceView_Release(srv_uv);

                ID3D11Texture2D_Release(tex);
            }
            IMFSample_Release(smp);
        }
        IMFMediaType_Release(mt);
        IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(alloc);
        IMFVideoSampleAllocatorEx_Release(alloc);
    }

    /* 3c-2: D3D12 allocator maps MF_SA_D3D11_SHARED_WITHOUT_MUTEX -> D3D12_HEAP_FLAG_SHARED (0x1) */
    void *md12_vtbl[28];
    for (int i = 0; i < 28; i++) md12_vtbl[i] = (void *)md12_Stub;
    md12_vtbl[0] = (void *)md12_QI;
    md12_vtbl[1] = (void *)md12_AddRef;
    md12_vtbl[2] = (void *)md12_Release;
    md12_vtbl[27] = (void *)md12_CreateCommittedResource;
    MockD3D12Dev d12 = { md12_vtbl, 1, 0 };

    IMFDXGIDeviceManager *mgr12 = NULL;
    UINT tok12 = 0;
    CHECK_HR(MFCreateDXGIDeviceManager(&tok12, &mgr12), S_OK);
    if (mgr12) {
        CHECK_HR(IMFDXGIDeviceManager_ResetDevice(mgr12, (IUnknown *)&d12, tok12), S_OK);
        IMFVideoSampleAllocatorEx *a12 = NULL;
        CHECK_HR(MFCreateVideoSampleAllocatorEx(&IID_IMFVideoSampleAllocatorEx, (void **)&a12), S_OK);
        if (a12) {
            CHECK_HR(IMFVideoSampleAllocatorEx_SetDirectXManager(a12, (IUnknown *)mgr12), S_OK);
            IMFAttributes *attrs = NULL;
            IMFMediaType *mt = NULL;
            MFCreateAttributes(&attrs, 2);
            MFCreateMediaType(&mt);
            IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1);
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
            IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
            IMFMediaType_SetUINT32(mt, &kMF_MT_D3D_RESOURCE_VERSION, 1);
            CHECK_HR(IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(a12, 1, 1, attrs, mt), S_OK);
            CHECK((d12.last_heap_flags & 0x1u) != 0);
            IMFMediaType_Release(mt);
            IMFAttributes_Release(attrs);
            IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(a12);
            IMFVideoSampleAllocatorEx_Release(a12);
        }
        IMFDXGIDeviceManager_Release(mgr12);
    }
}

/* ---- 4c: Spy D3D11 device verifying exact AcquireSync(0) -> Write -> Flush -> ReleaseSync(0) ordering ---- */
static char g_spy_log[128];
static int g_spy_len;
static void spy_emit(char c) { if (g_spy_len + 1 < (int)sizeof g_spy_log) { g_spy_log[g_spy_len++] = c; g_spy_log[g_spy_len] = 0; } }

typedef struct SpyTex SpyTex;
typedef struct SpyKm { void **vtbl; SpyTex *owner; } SpyKm;
typedef struct SpyCtx { void **vtbl; LONG refs; BYTE staging_buf[32 * 32 * 4]; } SpyCtx;
typedef struct SpyDev { void **vtbl; LONG refs; SpyCtx *ctx; } SpyDev;
struct SpyTex {
    void **vtbl;
    LONG refs;
    SpyDev *dev;
    D3D11_TEXTURE2D_DESC desc;
    SpyKm km;
};

static HRESULT WINAPI spyk_QI(void *s, REFIID riid, void **out) { (void)s; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI spyk_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyKm *)s)->owner->refs); }
static ULONG WINAPI spyk_Release(void *s)
{
    SpyTex *t = ((SpyKm *)s)->owner;
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (!r) free(t);
    return r;
}
static HRESULT WINAPI spyk_AcquireSync(void *s, UINT64 key, DWORD to)
{
    (void)s; (void)to;
    if (key == 0) spy_emit('A');
    return S_OK;
}
static HRESULT WINAPI spyk_ReleaseSync(void *s, UINT64 key)
{
    (void)s;
    if (key == 0) spy_emit('R');
    return S_OK;
}
static void *g_spyk_vtbl[10] = {
    (void *)spyk_QI, (void *)spyk_AddRef, (void *)spyk_Release,
    NULL, NULL, NULL, NULL, NULL,
    (void *)spyk_AcquireSync, (void *)spyk_ReleaseSync
};

static HRESULT WINAPI spyt_QI(void *s, REFIID riid, void **out)
{
    SpyTex *t = (SpyTex *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ID3D11Texture2D)) {
        *out = t;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    if ((t->desc.MiscFlags & D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX) && IsEqualGUID(riid, &IID_IDXGIKeyedMutex)) {
        *out = &t->km;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spyt_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyTex *)s)->refs); }
static ULONG WINAPI spyt_Release(void *s)
{
    SpyTex *t = (SpyTex *)s;
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (!r) free(t);
    return r;
}
static void WINAPI spyt_GetDevice(void *s, void **out)
{
    SpyDev *d = ((SpyTex *)s)->dev;
    InterlockedIncrement(&d->refs);
    *out = d;
}
static void WINAPI spyt_GetDesc(void *s, D3D11_TEXTURE2D_DESC *d) { *d = ((SpyTex *)s)->desc; }
static void *g_spyt_vtbl[11] = {
    (void *)spyt_QI, (void *)spyt_AddRef, (void *)spyt_Release,
    (void *)spyt_GetDevice, NULL, NULL, NULL, NULL, NULL, NULL,
    (void *)spyt_GetDesc
};

static HRESULT WINAPI spyc_QI(void *s, REFIID riid, void **out) { (void)s; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI spyc_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyCtx *)s)->refs); }
static ULONG WINAPI spyc_Release(void *s) { return (ULONG)InterlockedDecrement(&((SpyCtx *)s)->refs); }
static HRESULT WINAPI spyc_Map(void *s, void *res, UINT sub, UINT type, UINT flags, D3D11_MAPPED_SUBRESOURCE *m)
{
    (void)res; (void)sub; (void)type; (void)flags;
    m->pData = ((SpyCtx *)s)->staging_buf;
    m->RowPitch = 32 * 4;
    m->DepthPitch = 32 * 32 * 4;
    return S_OK;
}
static void WINAPI spyc_Unmap(void *s, void *res, UINT sub) { (void)s; (void)res; (void)sub; }
static void WINAPI spyc_CopyRegion(void *s, void *dst, UINT ds, UINT x, UINT y, UINT z, void *src, UINT ss, const void *box)
{
    (void)s; (void)dst; (void)ds; (void)x; (void)y; (void)z; (void)src; (void)ss; (void)box;
    spy_emit('C');
}
static void WINAPI spyc_Update(void *s, void *dst, UINT sub, const void *box, const void *data, UINT pitch, UINT depth)
{
    (void)s; (void)dst; (void)sub; (void)box; (void)data; (void)pitch; (void)depth;
    spy_emit('U');
}
static void WINAPI spyc_Flush(void *s) { (void)s; spy_emit('F'); }

static HRESULT WINAPI spyd_QI(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ID3D11Device)) {
        *out = s;
        InterlockedIncrement(&((SpyDev *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spyd_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyDev *)s)->refs); }
static ULONG WINAPI spyd_Release(void *s) { return (ULONG)InterlockedDecrement(&((SpyDev *)s)->refs); }
static HRESULT WINAPI spyd_CreateTex2D(void *s, const D3D11_TEXTURE2D_DESC *desc, const void *init, void **out)
{
    (void)init;
    SpyTex *t = (SpyTex *)calloc(1, sizeof *t);
    if (!t) return E_OUTOFMEMORY;
    t->vtbl = g_spyt_vtbl;
    t->refs = 1;
    t->dev = (SpyDev *)s;
    t->desc = *desc;
    t->km.vtbl = g_spyk_vtbl;
    t->km.owner = t;
    *out = t;
    return S_OK;
}
static void WINAPI spyd_GetImmCtx(void *s, void **out)
{
    SpyCtx *c = ((SpyDev *)s)->ctx;
    InterlockedIncrement(&c->refs);
    *out = c;
}

static void test_spy_keyed_mutex_order(void)
{
    void *ctx_vtbl[112];
    memset(ctx_vtbl, 0, sizeof ctx_vtbl);
    ctx_vtbl[0] = (void *)spyc_QI; ctx_vtbl[1] = (void *)spyc_AddRef; ctx_vtbl[2] = (void *)spyc_Release;
    ctx_vtbl[14] = (void *)spyc_Map; ctx_vtbl[15] = (void *)spyc_Unmap;
    ctx_vtbl[46] = (void *)spyc_CopyRegion; ctx_vtbl[48] = (void *)spyc_Update; ctx_vtbl[111] = (void *)spyc_Flush;
    SpyCtx sctx;
    memset(&sctx, 0, sizeof sctx);
    sctx.vtbl = ctx_vtbl;
    sctx.refs = 1;

    void *dev_vtbl[41];
    memset(dev_vtbl, 0, sizeof dev_vtbl);
    dev_vtbl[0] = (void *)spyd_QI; dev_vtbl[1] = (void *)spyd_AddRef; dev_vtbl[2] = (void *)spyd_Release;
    dev_vtbl[5] = (void *)spyd_CreateTex2D; dev_vtbl[40] = (void *)spyd_GetImmCtx;
    SpyDev sdev = { dev_vtbl, 1, &sctx };

    /* Pooled SHARED_KEYEDMUTEX texture via SourceReader must emit exact "AUFR" per frame */
    IMFDXGIDeviceManager *smgr = NULL;
    UINT stok = 0;
    CHECK_HR(MFCreateDXGIDeviceManager(&stok, &smgr), S_OK);
    if (smgr) {
        CHECK_HR(IMFDXGIDeviceManager_ResetDevice(smgr, (IUnknown *)&sdev, stok), S_OK);
        IMFByteStream *bs = make_mem_stream(kMp4_10f, sizeof kMp4_10f);
        IMFAttributes *attrs = NULL;
        MFCreateAttributes(&attrs, 2);
        IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_D3D_MANAGER, (IUnknown *)smgr);
        IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED, 1);
        IMFSourceReader *r = NULL;
        CHECK_HR(MFCreateSourceReaderFromByteStream(bs, attrs, &r), S_OK);
        IMFByteStream_Release(bs);
        IMFAttributes_Release(attrs);
        if (r) {
            IMFMediaType *mt = NULL;
            MFCreateMediaType(&mt);
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
            CHECK_HR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt), S_OK);
            IMFMediaType_Release(mt);

            g_spy_len = 0; g_spy_log[0] = 0;
            for (int f = 0; f < 3; f++) {
                DWORD idx = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &smp), S_OK);
                if (smp) IMFSample_Release(smp);
            }
            CHECK(strcmp(g_spy_log, "AUFRAUFRAUFR") == 0);
            IMFSourceReader_Release(r);
        }
        IMFDXGIDeviceManager_Release(smgr);
    }

    /* Caller-owned SHARED_KEYEDMUTEX texture in DxgiBuffer Lock2D/Unlock2D must emit "CF" (NO 'A'/'R'!) */
    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof td);
    td.Width = 32; td.Height = 32; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM; td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT; td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    td.MiscFlags = D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX;
    void *ctex = NULL;
    CHECK_HR(spyd_CreateTex2D(&sdev, &td, NULL, &ctex), S_OK);
    if (ctex) {
        IMFMediaBuffer *buf = NULL;
        IMF2DBuffer2 *b22 = NULL;
        CHECK_HR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)ctex, 0, FALSE, &buf), S_OK);
        if (buf && IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b22) == S_OK && b22) {
            g_spy_len = 0; g_spy_log[0] = 0;
            BYTE *s0 = NULL, *bs = NULL; LONG pitch = 0; DWORD blen = 0;
            CHECK_HR(IMF2DBuffer2_Lock2DSize(b22, MF2DBuffer_LockFlags_Write, &s0, &pitch, &bs, &blen), S_OK);
            CHECK_HR(IMF2DBuffer2_Unlock2D(b22), S_OK);
            CHECK(strcmp(g_spy_log, "CF") == 0);
            IMF2DBuffer2_Release(b22);
        }
        if (buf) IMFMediaBuffer_Release(buf);
        spyt_Release(ctex);
    }
}

/* ---- 4: Error & Boundary Invariants ---- */
static void test_error_and_boundary_invariants(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                                               ID3D11Device *dev2, ID3D11DeviceContext *ctx2)
{
    /* 4a: Caller-owned SHARED_KEYEDMUTEX texture already acquired must NOT deadlock in DxgiBuffer Lock2D/Unlock2D */
    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof td);
    td.Width = 32; td.Height = 32; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
    td.MiscFlags = D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX;
    ID3D11Texture2D *tex2 = NULL;
    CHECK_HR(ID3D11Device_CreateTexture2D(dev2, &td, NULL, &tex2), S_OK);
    if (tex2) {
        IDXGIKeyedMutex *km2 = NULL;
        CHECK_HR(ID3D11Texture2D_QueryInterface(tex2, &IID_IDXGIKeyedMutex, (void **)&km2), S_OK);
        if (km2) {
            CHECK_HR(IDXGIKeyedMutex_AcquireSync(km2, 0, 5000), S_OK);
            IMFMediaBuffer *buf = NULL;
            IMF2DBuffer2 *b22 = NULL;
            CHECK_HR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)tex2, 0, FALSE, &buf), S_OK);
            if (buf) {
                CHECK_HR(IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b22), S_OK);
                if (b22) {
                    BYTE *s0 = NULL, *bs = NULL; LONG pitch = 0; DWORD blen = 0;
                    CHECK_HR(IMF2DBuffer2_Lock2DSize(b22, MF2DBuffer_LockFlags_Write, &s0, &pitch, &bs, &blen), S_OK);
                    if (s0 && pitch >= 32 * 4) {
                        for (int y = 0; y < 32; y++) {
                            DWORD *row = (DWORD *)(s0 + (size_t)y * (size_t)pitch);
                            for (int x = 0; x < 32; x++) row[x] = 0xFFAABBCCu;
                        }
                    }
                    /* Must flush without re-acquiring keyed mutex (no deadlock!) */
                    CHECK_HR(IMF2DBuffer2_Unlock2D(b22), S_OK);
                    IMF2DBuffer2_Release(b22);
                }
                IMFMediaBuffer_Release(buf);
            }
            CHECK_HR(IDXGIKeyedMutex_ReleaseSync(km2, 0), S_OK);
            IDXGIKeyedMutex_Release(km2);

            SampledPx px;
            CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, tex2, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX, DXGI_FORMAT_B8G8R8A8_UNORM, 0, &px));
            CHECK(px.bgra == 0xFFAABBCCu);
        }
        ID3D11Texture2D_Release(tex2);
    }

    /* 4b: SourceReader::GetPresentationAttribute MF_PD_TOTAL_FILE_SIZE / MF_PD_MIME_TYPE & invalid stream parity */
    IMFByteStream *bs = make_mem_stream(kMp4_10f, sizeof kMp4_10f);
    IMFSourceReader *r = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(bs, NULL, &r), S_OK);
    IMFByteStream_Release(bs);
    if (r) {
        PROPVARIANT pv;
        PropVariantInit(&pv);
        CHECK_HR(IMFSourceReader_GetPresentationAttribute(r, MF_SOURCE_READER_MEDIASOURCE, &kMF_PD_TOTAL_FILE_SIZE, &pv), S_OK);
        CHECK(pv.vt == VT_UI8 && pv.uhVal.QuadPart == sizeof(kMp4_10f));
        PropVariantClear(&pv);

        PropVariantInit(&pv);
        CHECK_HR(IMFSourceReader_GetPresentationAttribute(r, MF_SOURCE_READER_MEDIASOURCE, &kMF_PD_MIME_TYPE, &pv), S_OK);
        CHECK(pv.vt == VT_LPWSTR && pv.pwszVal != NULL && wcscmp(pv.pwszVal, L"video/mp4") == 0);
        PropVariantClear(&pv);

        PropVariantInit(&pv);
        CHECK_HR(IMFSourceReader_GetPresentationAttribute(r, 99, &MF_PD_DURATION, &pv), MF_E_INVALIDSTREAMNUMBER);

        PropVariantInit(&pv);
        CHECK_HR(IMFSourceReader_GetPresentationAttribute(r, 0, &kDummyAttrGuid, &pv), MF_E_ATTRIBUTENOTFOUND);

        IMFSourceReader_Release(r);
    }
}

/* ---- 5: GenericSourceReader multi-frame default bind flags (no 1024u self-poison on Frame 2+) + osa overrides ---- */
typedef struct {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaSource *inner;
} WrapMediaSource;

static HRESULT WINAPI wms_QI(IMFMediaSource *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaEventGenerator) || IsEqualGUID(riid, &IID_IMFMediaSource)) {
        *out = s;
        IMFMediaSource_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wms_AddRef(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((WrapMediaSource *)s)->refs); }
static ULONG WINAPI wms_Release(IMFMediaSource *s)
{
    WrapMediaSource *w = (WrapMediaSource *)s;
    ULONG r = (ULONG)InterlockedDecrement(&w->refs);
    if (!r) { IMFMediaSource_Release(w->inner); free(w); }
    return r;
}
static HRESULT WINAPI wms_GetEvent(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { return IMFMediaSource_GetEvent(((WrapMediaSource *)s)->inner, f, e); }
static HRESULT WINAPI wms_BeginGetEvent(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaSource_BeginGetEvent(((WrapMediaSource *)s)->inner, cb, st); }
static HRESULT WINAPI wms_EndGetEvent(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaSource_EndGetEvent(((WrapMediaSource *)s)->inner, r, e); }
static HRESULT WINAPI wms_QueueEvent(IMFMediaSource *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaSource_QueueEvent(((WrapMediaSource *)s)->inner, t, g, hr, v); }
static HRESULT WINAPI wms_GetCharacteristics(IMFMediaSource *s, DWORD *c) { return IMFMediaSource_GetCharacteristics(((WrapMediaSource *)s)->inner, c); }
static HRESULT WINAPI wms_CreatePD(IMFMediaSource *s, IMFPresentationDescriptor **pd) { return IMFMediaSource_CreatePresentationDescriptor(((WrapMediaSource *)s)->inner, pd); }
static HRESULT WINAPI wms_Start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *tf, const PROPVARIANT *pos) { return IMFMediaSource_Start(((WrapMediaSource *)s)->inner, pd, tf, pos); }
static HRESULT WINAPI wms_Stop(IMFMediaSource *s) { return IMFMediaSource_Stop(((WrapMediaSource *)s)->inner); }
static HRESULT WINAPI wms_Pause(IMFMediaSource *s) { return IMFMediaSource_Pause(((WrapMediaSource *)s)->inner); }
static HRESULT WINAPI wms_Shutdown(IMFMediaSource *s) { return IMFMediaSource_Shutdown(((WrapMediaSource *)s)->inner); }

static const IMFMediaSourceVtbl g_wms_vtbl = {
    wms_QI, wms_AddRef, wms_Release,
    wms_GetEvent, wms_BeginGetEvent, wms_EndGetEvent, wms_QueueEvent,
    wms_GetCharacteristics, wms_CreatePD, wms_Start, wms_Stop, wms_Pause, wms_Shutdown
};

static void test_generic_source_reader_d3d11_frames(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                                                    ID3D11Device *dev2, ID3D11DeviceContext *ctx2,
                                                    IMFDXGIDeviceManager *mgr)
{
    IMFSourceResolver *res = NULL;
    CHECK_HR(MFCreateSourceResolver(&res), S_OK);
    if (!res) return;
    IMFByteStream *bs = make_mem_stream(kMp4_10f, sizeof kMp4_10f);
    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
    IUnknown *src_unk = NULL;
    CHECK_HR(IMFSourceResolver_CreateObjectFromByteStream(res, bs, L"test_10f.mp4", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &src_unk), S_OK);
    IMFByteStream_Release(bs);
    IMFSourceResolver_Release(res);
    if (!src_unk) return;

    IMFMediaSource *inner_ms = NULL;
    CHECK_HR(IUnknown_QueryInterface(src_unk, &IID_IMFMediaSource, (void **)&inner_ms), S_OK);
    IUnknown_Release(src_unk);
    if (!inner_ms) return;

    /* Wrap inner_ms in a custom IMFMediaSource so MFCreateSourceReaderFromMediaSource takes GenericSourceReader */
    WrapMediaSource *wrap = (WrapMediaSource *)calloc(1, sizeof *wrap);
    CHECK(wrap != NULL);
    if (!wrap) { IMFMediaSource_Release(inner_ms); return; }
    wrap->iface.lpVtbl = (IMFMediaSourceVtbl *)&g_wms_vtbl;
    wrap->refs = 1;
    wrap->inner = inner_ms;

    IMFAttributes *attrs = NULL;
    MFCreateAttributes(&attrs, 2);
    IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_D3D_MANAGER, (IUnknown *)mgr);
    IMFAttributes_SetUINT32(attrs, &MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING, 1);

    IMFSourceReader *r = NULL;
    CHECK_HR(MFCreateSourceReaderFromMediaSource(&wrap->iface, attrs, &r), S_OK);
    IMFAttributes_Release(attrs);
    if (r) {
        IMFMediaType *mt = NULL;
        MFCreateMediaType(&mt);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
        CHECK_HR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt), S_OK);
        IMFMediaType_Release(mt);

        /* Frames 0..2 with default bind flags must ALL produce D3D11 textures with SHADER_RESOURCE (no 1024u poison!) */
        for (int f = 0; f < 3; f++) {
            DWORD idx = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
            CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &smp), S_OK);
            CHECK(smp != NULL);
            if (smp) {
                ID3D11Texture2D *tex = sample_texture(smp);
                CHECK(tex != NULL);
                if (tex) {
                    D3D11_TEXTURE2D_DESC d;
                    ID3D11Texture2D_GetDesc(tex, &d);
                    CHECK(d.Format == DXGI_FORMAT_B8G8R8A8_UNORM);
                    CHECK((d.BindFlags & D3D11_BIND_SHADER_RESOURCE) != 0 && d.BindFlags != 1024u);
                    ID3D11Texture2D_Release(tex);
                }
                IMFSample_Release(smp);
            }
        }

        /* Caller-set osa SHARED_WITHOUT_MUTEX + BINDFLAGS on GenericSourceReader's transform */
        IMFTransform *mft = NULL;
        CHECK_HR(IMFSourceReader_GetServiceForStream(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, &kGuidNull,
                                                     &IID_IMFTransform, (void **)&mft), S_OK);
        if (mft) {
            IMFAttributes *osa = NULL;
            if (IMFTransform_GetOutputStreamAttributes(mft, 0, &osa) == S_OK && osa) {
                CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1), S_OK);
                CHECK_HR(IMFAttributes_SetUINT32(osa, &kMF_SA_D3D11_BINDFLAGS, D3D11_BIND_SHADER_RESOURCE), S_OK);
                DWORD idx = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &smp), S_OK);
                CHECK(smp != NULL);
                if (smp) {
                    ID3D11Texture2D *tex = sample_texture(smp);
                    if (tex) {
                        D3D11_TEXTURE2D_DESC d;
                        ID3D11Texture2D_GetDesc(tex, &d);
                        CHECK(d.BindFlags == D3D11_BIND_SHADER_RESOURCE);
                        SampledPx px;
                        CHECK(readback_on_dev1(dev1, ctx1, dev2, ctx2, tex, D3D11_RESOURCE_MISC_SHARED,
                                               DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_BIND_SHADER_RESOURCE, &px));
                        CHECK((px.bgra >> 24) == 0xFFu && bgra_luma(px.bgra) > 0);
                        ID3D11Texture2D_Release(tex);
                    }
                    IMFSample_Release(smp);
                }
                IMFAttributes_Release(osa);
            } else {
                CHECK(0);
            }
            IMFTransform_Release(mft);
        }
        IMFSourceReader_Release(r);
    }
    IMFMediaSource_Shutdown(&wrap->iface);
    IMFMediaSource_Release(&wrap->iface);
}

int main(void)
{
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    CHECK_HR(MFStartup(MF_VERSION, MFSTARTUP_FULL), S_OK);

    HMODULE d3d11_dll = LoadLibraryA("d3d11.dll");
    PFN_D3D11_CREATE_DEVICE pCreateDev = d3d11_dll ? (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(d3d11_dll, "D3D11CreateDevice") : NULL;
    CHECK(pCreateDev != NULL);
    if (!pCreateDev) { MFShutdown(); CoUninitialize(); return 1; }

    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    ID3D11Device *dev1 = NULL, *dev2 = NULL;
    ID3D11DeviceContext *ctx1 = NULL, *ctx2 = NULL;
    CHECK_HR(pCreateDev(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev1, NULL, &ctx1), S_OK);
    CHECK_HR(pCreateDev(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev2, NULL, &ctx2), S_OK);
    if (!dev1 || !dev2) {
        printf("TEST_MF_D3D11_HANDOFF_1440 FAILED (D3D11CreateDevice failed)\n");
        MFShutdown(); CoUninitialize(); return 1;
    }

    IMFDXGIDeviceManager *mgr = NULL;
    UINT token = 0;
    CHECK_HR(MFCreateDXGIDeviceManager(&token, &mgr), S_OK);
    if (mgr) {
        CHECK_HR(IMFDXGIDeviceManager_ResetDevice(mgr, (IUnknown *)dev2, token), S_OK);

        /* 1a: SourceReader SHARED_WITHOUT_MUTEX across NV12, RGB32, ARGB32, YUY2 (10 frames each, zero manual Flush) */
        run_source_reader_10f(dev1, ctx1, dev2, ctx2, mgr, &MFVideoFormat_NV12,   DXGI_FORMAT_NV12,          FALSE);
        run_source_reader_10f(dev1, ctx1, dev2, ctx2, mgr, &MFVideoFormat_RGB32,  DXGI_FORMAT_B8G8R8X8_UNORM, FALSE);
        run_source_reader_10f(dev1, ctx1, dev2, ctx2, mgr, &MFVideoFormat_ARGB32, DXGI_FORMAT_B8G8R8A8_UNORM, FALSE);
        run_source_reader_10f(dev1, ctx1, dev2, ctx2, mgr, &MFVideoFormat_YUY2,   DXGI_FORMAT_YUY2,          FALSE);

        /* 1b: SourceReader SHARED (KEYEDMUTEX) across NV12 & ARGB32 (10 frames each + pool reuse) */
        run_source_reader_10f(dev1, ctx1, dev2, ctx2, mgr, &MFVideoFormat_NV12,   DXGI_FORMAT_NV12,          TRUE);
        run_source_reader_10f(dev1, ctx1, dev2, ctx2, mgr, &MFVideoFormat_ARGB32, DXGI_FORMAT_B8G8R8A8_UNORM, TRUE);

        /* 1c & 1d: DxgiBuffer Lock2D/Unlock2D + MFMediaEngine TransferVideoFrame (zero manual Flush) */
        test_dxgibuffer_lock2d_zero_flush(dev1, ctx1, dev2, ctx2);
        test_mfengine_transfer_zero_flush(dev1, ctx1, dev2, ctx2, mgr);

        /* 2: SourceReader MFT output-stream attributes & RGB32 dec_mft preservation */
        test_source_reader_mft_osa(dev1, ctx1, dev2, ctx2, mgr);

        /* 3: H-3 remaining siblings (MSH264DecoderMFT, VideoProcessorMFT, VideoSampleAllocatorEx NV12 + D3D12) */
        test_mft_d3d11_shared(dev1, ctx1, dev2, ctx2, mgr);
        test_allocator_nv12_and_d3d12_shared(dev2, mgr);

        /* 4: Error & boundary invariants + exact KeyedMutex call-order verification */
        test_error_and_boundary_invariants(dev1, ctx1, dev2, ctx2);
        test_spy_keyed_mutex_order();

        /* 5: GenericSourceReader multi-frame default BindFlags (no 1024u poison on Frame 2+) + osa overrides */
        test_generic_source_reader_d3d11_frames(dev1, ctx1, dev2, ctx2, mgr);

        IMFDXGIDeviceManager_Release(mgr);
    }

    ID3D11DeviceContext_Release(ctx2);
    ID3D11Device_Release(dev2);
    ID3D11DeviceContext_Release(ctx1);
    ID3D11Device_Release(dev1);
    MFShutdown();
    CoUninitialize();

    if (fails) {
        printf("TEST_MF_D3D11_HANDOFF_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_MF_D3D11_HANDOFF_1440 OK\n");
    return 0;
}
