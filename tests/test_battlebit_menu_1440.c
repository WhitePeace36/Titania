/* Regression test for BattleBit Remastered (AppID 671860) menu background fixes:
 *   1. D3DKMT (src/d3dkmt.cpp): D3DKMTEscape(0x80000000) runtime-data opens with
 *      PrivateRuntimeDataSize == 0 on D3DKMTOpenResource2 (pRt=NULL) and
 *      D3DKMTOpenResourceFromNtHandle (pRt=&canary_1B without overflowing), while
 *      preserving Win11 rejection of non-escape rt_sz==0 and non-zero wrong sizes.
 *   2. Media Foundation shared D3D11 textures (src/mfdxgi.cpp, src/mfbuffer.cpp,
 *      src/mfreader.cpp): MF_SA_D3D11_SHARED (D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX)
 *      and MF_SA_D3D11_SHARED_WITHOUT_MUTEX (D3D11_RESOURCE_MISC_SHARED) across
 *      VideoSampleAllocatorEx, SourceReader (open attrs & output media type),
 *      and live DXVK Device #2 -> Device #1 GetSharedHandle/OpenSharedResource.
 *   3. SourceReader::GetServiceForStream(MF_RATE_CONTROL_SERVICE) (IMFRateSupport
 *      and IMFRateControl), MFGetService on ReaderMediaSource,
 *      ReaderMediaSource::CreatePresentationDescriptor, and ReadSample(..., NULL). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(expr, want) do { \
    HRESULT _hr = (expr); \
    if (_hr != (want)) { \
        printf("FAIL line %d: %s -> 0x%08lx (want 0x%08lx)\n", __LINE__, #expr, (unsigned long)_hr, (unsigned long)(want)); \
        fails++; \
    } \
} while (0)

static const GUID kGuidNull = { 0 };
DEFINE_GUID(kMF_SA_D3D11_SHARED,               0x7b8f32c3, 0x6d96, 0x4b89, 0x92, 0x03, 0xdd, 0x38, 0xb6, 0x14, 0x14, 0xf3);
DEFINE_GUID(kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 0x39dbd44d, 0x2e44, 0x4931, 0xa4, 0xc8, 0x35, 0x2d, 0x3d, 0xc4, 0x21, 0x15);
DEFINE_GUID(kMF_SA_D3D11_BINDFLAGS,            0xeacf97ad, 0x065c, 0x4408, 0xbe, 0xe3, 0xfd, 0xcb, 0xfd, 0x12, 0x8b, 0xe2);
DEFINE_GUID(kMF_SOURCE_READER_D3D_MANAGER,     0xec822da2, 0xe1e9, 0x4b29, 0xa0, 0xd8, 0x56, 0x3c, 0x71, 0x9f, 0x52, 0x69);
DEFINE_GUID(kMF_RATE_CONTROL_SERVICE,          0x866fa297, 0xb802, 0x4bf8, 0x9d, 0xc9, 0x5e, 0x3b, 0x6a, 0x9f, 0x53, 0xc9);
DEFINE_GUID(kIID_IMFRateControl,               0x88ddcd21, 0x03c3, 0x4275, 0x91, 0xed, 0x55, 0xee, 0x39, 0x29, 0x32, 0x8f);
DEFINE_GUID(kIID_IMFRateSupport,               0x0a9ccdbc, 0xd797, 0x4563, 0x96, 0x67, 0x94, 0xec, 0x5d, 0x79, 0x29, 0x2d);
DEFINE_GUID(kIID_DummyBad,                     0x11112222, 0x3333, 0x4444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc);

/* ---- Minimal valid H.264+AAC MP4 (3074 bytes, 32x32 video + AAC audio) ---- */
static const BYTE kTestMp4[] = {
    0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x02, 0x00,
    0x69, 0x73, 0x6f, 0x6d, 0x69, 0x73, 0x6f, 0x32, 0x61, 0x76, 0x63, 0x31, 0x6d, 0x70, 0x34, 0x31,
    0x00, 0x00, 0x05, 0xd7, 0x6d, 0x6f, 0x6f, 0x76, 0x00, 0x00, 0x00, 0x6c, 0x6d, 0x76, 0x68, 0x64,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x44,
    0x00, 0x00, 0x22, 0x74, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x02, 0x70, 0x74, 0x72, 0x61, 0x6b, 0x00, 0x00, 0x00, 0x5c,
    0x74, 0x6b, 0x68, 0x64, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x74, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
    0x00, 0x20, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x65, 0x64, 0x74, 0x73,
    0x00, 0x00, 0x00, 0x1c, 0x65, 0x6c, 0x73, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x22, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xd0,
    0x6d, 0x64, 0x69, 0x61, 0x00, 0x00, 0x00, 0x20, 0x6d, 0x64, 0x68, 0x64, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x55, 0xc4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x68, 0x64, 0x6c, 0x72, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x76, 0x69, 0x64, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x56, 0x69, 0x64, 0x65, 0x6f, 0x48, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x72,
    0x00, 0x00, 0x00, 0x01, 0x7b, 0x6d, 0x69, 0x6e, 0x66, 0x00, 0x00, 0x00, 0x14, 0x76, 0x6d, 0x68,
    0x64, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x24, 0x64, 0x69, 0x6e, 0x66, 0x00, 0x00, 0x00, 0x1c, 0x64, 0x72, 0x65, 0x66, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x75, 0x72, 0x6c, 0x20, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x01, 0x3b, 0x73, 0x74, 0x62, 0x6c, 0x00, 0x00, 0x00, 0xb7, 0x73, 0x74, 0x73,
    0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xa7, 0x61, 0x76, 0x63,
    0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x20, 0x00, 0x48, 0x00,
    0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x15, 0x4c, 0x61, 0x76, 0x63,
    0x36, 0x33, 0x2e, 0x32, 0x34, 0x2e, 0x31, 0x30, 0x30, 0x20, 0x6c, 0x69, 0x62, 0x78, 0x32, 0x36,
    0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0xff, 0xff, 0x00,
    0x00, 0x00, 0x2d, 0x61, 0x76, 0x63, 0x43, 0x01, 0x42, 0xc0, 0x0a, 0xff, 0xe1, 0x00, 0x16, 0x67,
    0x42, 0xc0, 0x0a, 0xda, 0x25, 0xb0, 0x11, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x03, 0x00,
    0x14, 0x0f, 0x12, 0x26, 0xa0, 0x01, 0x00, 0x04, 0x68, 0xce, 0x0f, 0xc8, 0x00, 0x00, 0x00, 0x10,
    0x70, 0x61, 0x73, 0x70, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14,
    0x62, 0x74, 0x72, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x98, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x18, 0x73, 0x74, 0x74, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14, 0x73, 0x74, 0x73, 0x73,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1c,
    0x73, 0x74, 0x73, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1c, 0x73, 0x74, 0x73, 0x7a,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x02, 0x6e,
    0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x18, 0x73, 0x74, 0x63, 0x6f, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x06, 0x77, 0x00, 0x00, 0x0a, 0x5f, 0x00, 0x00, 0x00, 0x18,
    0x75, 0x64, 0x74, 0x61, 0x00, 0x00, 0x00, 0x10, 0x6e, 0x61, 0x6d, 0x65, 0x56, 0x69, 0x64, 0x54,
    0x72, 0x61, 0x63, 0x6b, 0x00, 0x00, 0x02, 0x91, 0x74, 0x72, 0x61, 0x6b, 0x00, 0x00, 0x00, 0x5c,
    0x74, 0x6b, 0x68, 0x64, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x74, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x65, 0x64, 0x74, 0x73,
    0x00, 0x00, 0x00, 0x1c, 0x65, 0x6c, 0x73, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x22, 0x74, 0x00, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xf1,
    0x6d, 0x64, 0x69, 0x61, 0x00, 0x00, 0x00, 0x20, 0x6d, 0x64, 0x68, 0x64, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xac, 0x44, 0x00, 0x00, 0x28, 0x00,
    0x55, 0xc4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x68, 0x64, 0x6c, 0x72, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x73, 0x6f, 0x75, 0x6e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x53, 0x6f, 0x75, 0x6e, 0x64, 0x48, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x72,
    0x00, 0x00, 0x00, 0x01, 0x9c, 0x6d, 0x69, 0x6e, 0x66, 0x00, 0x00, 0x00, 0x10, 0x73, 0x6d, 0x68,
    0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x64, 0x69, 0x6e,
    0x66, 0x00, 0x00, 0x00, 0x1c, 0x64, 0x72, 0x65, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x0c, 0x75, 0x72, 0x6c, 0x20, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01,
    0x60, 0x73, 0x74, 0x62, 0x6c, 0x00, 0x00, 0x00, 0x7e, 0x73, 0x74, 0x73, 0x64, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6e, 0x6d, 0x70, 0x34, 0x61, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x10, 0x00, 0x00, 0x00, 0x00, 0xac, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x65, 0x73, 0x64,
    0x73, 0x00, 0x00, 0x00, 0x00, 0x03, 0x80, 0x80, 0x80, 0x25, 0x00, 0x02, 0x00, 0x04, 0x80, 0x80,
    0x80, 0x17, 0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7d, 0x00, 0x00, 0x00, 0x79, 0x1f, 0x05,
    0x80, 0x80, 0x80, 0x05, 0x12, 0x08, 0x56, 0xe5, 0x00, 0x06, 0x80, 0x80, 0x80, 0x01, 0x02, 0x00,
    0x00, 0x00, 0x14, 0x62, 0x74, 0x72, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7d, 0x00, 0x00,
    0x00, 0x79, 0x1f, 0x00, 0x00, 0x00, 0x18, 0x73, 0x74, 0x74, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x34, 0x73,
    0x74, 0x73, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x3c, 0x73, 0x74, 0x73, 0x7a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00, 0x5b, 0x00,
    0x00, 0x00, 0x4b, 0x00, 0x00, 0x00, 0x4e, 0x00, 0x00, 0x00, 0x4e, 0x00, 0x00, 0x00, 0x4e, 0x00,
    0x00, 0x00, 0x4f, 0x00, 0x00, 0x00, 0x7b, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x1c, 0x73,
    0x74, 0x63, 0x6f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x06, 0x07, 0x00,
    0x00, 0x08, 0xe5, 0x00, 0x00, 0x0a, 0x68, 0x00, 0x00, 0x00, 0x1a, 0x73, 0x67, 0x70, 0x64, 0x01,
    0x00, 0x00, 0x00, 0x72, 0x6f, 0x6c, 0x6c, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x1c, 0x73, 0x62, 0x67, 0x70, 0x00, 0x00, 0x00, 0x00, 0x72, 0x6f, 0x6c,
    0x6c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x18, 0x75, 0x64, 0x74, 0x61, 0x00, 0x00, 0x00, 0x10, 0x6e, 0x61, 0x6d, 0x65, 0x41, 0x75, 0x64,
    0x54, 0x72, 0x61, 0x63, 0x6b, 0x00, 0x00, 0x00, 0x62, 0x75, 0x64, 0x74, 0x61, 0x00, 0x00, 0x00,
    0x5a, 0x6d, 0x65, 0x74, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x68, 0x64, 0x6c,
    0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6d, 0x64, 0x69, 0x72, 0x61, 0x70, 0x70,
    0x6c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x69, 0x6c,
    0x73, 0x74, 0x00, 0x00, 0x00, 0x25, 0xa9, 0x74, 0x6f, 0x6f, 0x00, 0x00, 0x00, 0x1d, 0x64, 0x61,
    0x74, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x61, 0x76, 0x66, 0x36, 0x33,
    0x2e, 0x31, 0x36, 0x2e, 0x31, 0x30, 0x30, 0x00, 0x00, 0x00, 0x08, 0x66, 0x72, 0x65, 0x65, 0x00,
    0x00, 0x06, 0x03, 0x6d, 0x64, 0x61, 0x74, 0xde, 0x02, 0x00, 0x4c, 0x61, 0x76, 0x63, 0x36, 0x33,
    0x2e, 0x32, 0x34, 0x2e, 0x31, 0x30, 0x30, 0x00, 0x02, 0x98, 0xa8, 0x31, 0x89, 0x63, 0x72, 0x9d,
    0xe3, 0xad, 0x75, 0x6d, 0x0d, 0x24, 0xb4, 0x96, 0x92, 0xd2, 0x44, 0x89, 0x01, 0x9d, 0x9d, 0x9e,
    0x99, 0x2f, 0xe1, 0xe5, 0xa2, 0xaa, 0xaa, 0xf9, 0x7c, 0xa6, 0x9a, 0x2e, 0x3c, 0x6a, 0xa8, 0x88,
    0x84, 0x55, 0x54, 0x84, 0x15, 0xaa, 0xb0, 0x84, 0x20, 0x54, 0x42, 0x02, 0xb0, 0x84, 0x20, 0xa8,
    0x40, 0x04, 0x02, 0xb0, 0x84, 0x21, 0x5a, 0xd4, 0x05, 0x40, 0x54, 0x84, 0x05, 0x48, 0x42, 0x05,
    0x40, 0x56, 0xa8, 0x05, 0x6b, 0x08, 0x42, 0x05, 0x44, 0x05, 0x6a, 0x84, 0x20, 0xae, 0xaa, 0xd6,
    0x10, 0xd5, 0x0a, 0xd5, 0x04, 0x21, 0x07, 0x00, 0x00, 0x02, 0x51, 0x06, 0x05, 0xff, 0xff, 0x4d,
    0xdc, 0x45, 0xe9, 0xbd, 0xe6, 0xd9, 0x48, 0xb7, 0x96, 0x2c, 0xd8, 0x20, 0xd9, 0x23, 0xee, 0xef,
    0x78, 0x32, 0x36, 0x34, 0x20, 0x2d, 0x20, 0x63, 0x6f, 0x72, 0x65, 0x20, 0x31, 0x36, 0x35, 0x20,
    0x72, 0x33, 0x32, 0x32, 0x32, 0x20, 0x62, 0x33, 0x35, 0x36, 0x30, 0x35, 0x61, 0x20, 0x2d, 0x20,
    0x48, 0x2e, 0x32, 0x36, 0x34, 0x2f, 0x4d, 0x50, 0x45, 0x47, 0x2d, 0x34, 0x20, 0x41, 0x56, 0x43,
    0x20, 0x63, 0x6f, 0x64, 0x65, 0x63, 0x20, 0x2d, 0x20, 0x43, 0x6f, 0x70, 0x79, 0x6c, 0x65, 0x66,
    0x74, 0x20, 0x32, 0x30, 0x30, 0x33, 0x2d, 0x32, 0x30, 0x32, 0x35, 0x20, 0x2d, 0x20, 0x68, 0x74,
    0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x77, 0x77, 0x77, 0x2e, 0x76, 0x69, 0x64, 0x65, 0x6f, 0x6c, 0x61,
    0x6e, 0x2e, 0x6f, 0x72, 0x67, 0x2f, 0x78, 0x32, 0x36, 0x34, 0x2e, 0x68, 0x74, 0x6d, 0x6c, 0x20,
    0x2d, 0x20, 0x6f, 0x70, 0x74, 0x69, 0x6f, 0x6e, 0x73, 0x3a, 0x20, 0x63, 0x61, 0x62, 0x61, 0x63,
    0x3d, 0x30, 0x20, 0x72, 0x65, 0x66, 0x3d, 0x31, 0x20, 0x64, 0x65, 0x62, 0x6c, 0x6f, 0x63, 0x6b,
    0x3d, 0x30, 0x3a, 0x30, 0x3a, 0x30, 0x20, 0x61, 0x6e, 0x61, 0x6c, 0x79, 0x73, 0x65, 0x3d, 0x30,
    0x3a, 0x30, 0x20, 0x6d, 0x65, 0x3d, 0x64, 0x69, 0x61, 0x20, 0x73, 0x75, 0x62, 0x6d, 0x65, 0x3d,
    0x30, 0x20, 0x70, 0x73, 0x79, 0x3d, 0x31, 0x20, 0x70, 0x73, 0x79, 0x5f, 0x72, 0x64, 0x3d, 0x31,
    0x2e, 0x30, 0x30, 0x3a, 0x30, 0x2e, 0x30, 0x30, 0x20, 0x6d, 0x69, 0x78, 0x65, 0x64, 0x5f, 0x72,
    0x65, 0x66, 0x3d, 0x30, 0x20, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x3d, 0x31, 0x36,
    0x20, 0x63, 0x68, 0x72, 0x6f, 0x6d, 0x61, 0x5f, 0x6d, 0x65, 0x3d, 0x31, 0x20, 0x74, 0x72, 0x65,
    0x6c, 0x6c, 0x69, 0x73, 0x3d, 0x30, 0x20, 0x38, 0x78, 0x38, 0x64, 0x63, 0x74, 0x3d, 0x30, 0x20,
    0x63, 0x71, 0x6d, 0x3d, 0x30, 0x20, 0x64, 0x65, 0x61, 0x64, 0x7a, 0x6f, 0x6e, 0x65, 0x3d, 0x32,
    0x31, 0x2c, 0x31, 0x31, 0x20, 0x66, 0x61, 0x73, 0x74, 0x5f, 0x70, 0x73, 0x6b, 0x69, 0x70, 0x3d,
    0x31, 0x20, 0x63, 0x68, 0x72, 0x6f, 0x6d, 0x61, 0x5f, 0x71, 0x70, 0x5f, 0x6f, 0x66, 0x66, 0x73,
    0x65, 0x74, 0x3d, 0x30, 0x20, 0x74, 0x68, 0x72, 0x65, 0x61, 0x64, 0x73, 0x3d, 0x31, 0x20, 0x6c,
    0x6f, 0x6f, 0x6b, 0x61, 0x68, 0x65, 0x61, 0x64, 0x5f, 0x74, 0x68, 0x72, 0x65, 0x61, 0x64, 0x73,
    0x3d, 0x31, 0x20, 0x73, 0x6c, 0x69, 0x63, 0x65, 0x64, 0x5f, 0x74, 0x68, 0x72, 0x65, 0x61, 0x64,
    0x73, 0x3d, 0x30, 0x20, 0x6e, 0x72, 0x3d, 0x30, 0x20, 0x64, 0x65, 0x63, 0x69, 0x6d, 0x61, 0x74,
    0x65, 0x3d, 0x31, 0x20, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x6c, 0x61, 0x63, 0x65, 0x64, 0x3d, 0x30,
    0x20, 0x62, 0x6c, 0x75, 0x72, 0x61, 0x79, 0x5f, 0x63, 0x6f, 0x6d, 0x70, 0x61, 0x74, 0x3d, 0x30,
    0x20, 0x63, 0x6f, 0x6e, 0x73, 0x74, 0x72, 0x61, 0x69, 0x6e, 0x65, 0x64, 0x5f, 0x69, 0x6e, 0x74,
    0x72, 0x61, 0x3d, 0x30, 0x20, 0x62, 0x66, 0x72, 0x61, 0x6d, 0x65, 0x73, 0x3d, 0x30, 0x20, 0x77,
    0x65, 0x69, 0x67, 0x68, 0x74, 0x70, 0x3d, 0x30, 0x20, 0x6b, 0x65, 0x79, 0x69, 0x6e, 0x74, 0x3d,
    0x32, 0x20, 0x6b, 0x65, 0x79, 0x69, 0x6e, 0x74, 0x5f, 0x6d, 0x69, 0x6e, 0x3d, 0x31, 0x20, 0x73,
    0x63, 0x65, 0x6e, 0x65, 0x63, 0x75, 0x74, 0x3d, 0x30, 0x20, 0x69, 0x6e, 0x74, 0x72, 0x61, 0x5f,
    0x72, 0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x3d, 0x30, 0x20, 0x72, 0x63, 0x3d, 0x63, 0x72, 0x66,
    0x20, 0x6d, 0x62, 0x74, 0x72, 0x65, 0x65, 0x3d, 0x30, 0x20, 0x63, 0x72, 0x66, 0x3d, 0x32, 0x33,
    0x2e, 0x30, 0x20, 0x71, 0x63, 0x6f, 0x6d, 0x70, 0x3d, 0x30, 0x2e, 0x36, 0x30, 0x20, 0x71, 0x70,
    0x6d, 0x69, 0x6e, 0x3d, 0x30, 0x20, 0x71, 0x70, 0x6d, 0x61, 0x78, 0x3d, 0x36, 0x39, 0x20, 0x71,
    0x70, 0x73, 0x74, 0x65, 0x70, 0x3d, 0x34, 0x20, 0x69, 0x70, 0x5f, 0x72, 0x61, 0x74, 0x69, 0x6f,
    0x3d, 0x31, 0x2e, 0x34, 0x30, 0x20, 0x61, 0x71, 0x3d, 0x30, 0x00, 0x80, 0x00, 0x00, 0x00, 0x15,
    0x65, 0x88, 0x84, 0x3a, 0x11, 0x8a, 0x00, 0x02, 0x18, 0xf1, 0xc0, 0x00, 0x40, 0xf6, 0x38, 0x00,
    0x08, 0x79, 0x49, 0xd7, 0x5e, 0x01, 0x50, 0x8f, 0xdd, 0x88, 0xeb, 0x27, 0x9e, 0x7f, 0x1d, 0x6b,
    0x5c, 0x7f, 0xd1, 0xd7, 0x9e, 0x35, 0xc0, 0x2d, 0x05, 0xa4, 0xe4, 0x3d, 0x91, 0x82, 0x28, 0x22,
    0x82, 0x28, 0x22, 0x40, 0x44, 0x60, 0x11, 0x42, 0x6c, 0x25, 0xdf, 0xe1, 0x0a, 0xb0, 0xd1, 0xf0,
    0x2a, 0xfc, 0x1c, 0x5d, 0xd4, 0x04, 0x04, 0x28, 0x20, 0xa0, 0x20, 0xa0, 0xe0, 0x01, 0x38, 0xf4,
    0x2d, 0x04, 0x71, 0x5e, 0x8c, 0x43, 0xa1, 0x14, 0x9b, 0x07, 0x47, 0x53, 0x42, 0xed, 0x2e, 0x2e,
    0x38, 0xa4, 0xe2, 0xd6, 0x88, 0x40, 0x02, 0xa1, 0x4a, 0x95, 0x85, 0xdb, 0x18, 0xe7, 0xda, 0xd5,
    0xa4, 0x08, 0xac, 0x3a, 0x2c, 0xd4, 0x98, 0x66, 0xfd, 0xfd, 0xe1, 0x1f, 0x1f, 0x0d, 0x8f, 0x7f,
    0x78, 0x58, 0xbc, 0x26, 0x5f, 0x11, 0xe4, 0xf0, 0x99, 0x7c, 0x47, 0x6f, 0x09, 0x97, 0xc4, 0x50,
    0x79, 0xbc, 0x45, 0x3f, 0x88, 0x12, 0x80, 0x88, 0x08, 0x97, 0x0a, 0x8b, 0x81, 0x0b, 0xc9, 0x50,
    0x08, 0x85, 0x80, 0x13, 0x00, 0x44, 0x09, 0xb8, 0x01, 0x0a, 0x34, 0x08, 0x96, 0x31, 0x9e, 0x8c,
    0x43, 0xa1, 0x14, 0x8f, 0xb7, 0xfc, 0x3e, 0xff, 0xf2, 0x5d, 0xdd, 0xa5, 0xaa, 0x39, 0xf3, 0xb1,
    0xd9, 0x51, 0x84, 0x30, 0x05, 0xd1, 0x42, 0x0a, 0x82, 0x4b, 0x2d, 0xbf, 0x3c, 0x06, 0xcd, 0x91,
    0xd8, 0xd8, 0x89, 0x6d, 0x8b, 0x2c, 0x25, 0x98, 0x90, 0x67, 0x5c, 0x42, 0x85, 0x00, 0xac, 0x01,
    0xb0, 0x16, 0x2a, 0x00, 0x9d, 0xa2, 0x02, 0xc0, 0x48, 0x58, 0x04, 0x40, 0x98, 0x26, 0x04, 0xae,
    0x00, 0x43, 0x80, 0x01, 0x08, 0x34, 0x1c, 0xe3, 0x3d, 0x18, 0x87, 0x42, 0x29, 0x1f, 0x3f, 0xfd,
    0x5f, 0xfc, 0xfd, 0x2d, 0x7d, 0x1a, 0xd9, 0x74, 0x98, 0x8e, 0xe5, 0x21, 0x31, 0x25, 0x05, 0xd5,
    0xd5, 0xd2, 0xab, 0xfb, 0xbe, 0x6d, 0xe8, 0xb7, 0xef, 0xdf, 0x75, 0xdb, 0xee, 0xdf, 0xbe, 0x88,
    0x40, 0x53, 0x02, 0x0b, 0xd4, 0xda, 0xf0, 0x08, 0x50, 0xa0, 0x28, 0xa8, 0x32, 0x16, 0x00, 0xce,
    0xa0, 0x28, 0x05, 0xd0, 0x95, 0x82, 0x40, 0x04, 0x54, 0x92, 0x40, 0x20, 0x2a, 0x40, 0x48, 0x22,
    0x1c, 0x01, 0x06, 0x34, 0x10, 0x96, 0x31, 0x9e, 0x8c, 0x43, 0xa1, 0x14, 0x9b, 0xf9, 0xfe, 0x13,
    0xfe, 0xb6, 0x74, 0xbb, 0x75, 0xe1, 0x6c, 0xd6, 0x0e, 0xec, 0x81, 0x66, 0x48, 0x00, 0xc0, 0xd2,
    0xe0, 0x9b, 0xf2, 0xd6, 0x7d, 0xee, 0x83, 0x5e, 0x1a, 0xb5, 0x6a, 0x83, 0x52, 0x15, 0x56, 0x0a,
    0xc1, 0x55, 0xeb, 0x12, 0x8a, 0x95, 0x4c, 0x28, 0x20, 0x0a, 0x81, 0x75, 0x40, 0xb0, 0x50, 0x55,
    0x61, 0x60, 0x98, 0x12, 0x17, 0x98, 0x50, 0x14, 0x00, 0xb9, 0xde, 0xa0, 0x00, 0x4f, 0x80, 0x00,
    0x00, 0x00, 0x05, 0x41, 0x9a, 0x20, 0x32, 0x8b, 0x01, 0x02, 0x34, 0x08, 0x96, 0x21, 0xc6, 0x84,
    0x52, 0x3f, 0x3f, 0xfc, 0x5f, 0x5f, 0xf7, 0xe8, 0xd7, 0x0b, 0x39, 0x71, 0x85, 0xed, 0x15, 0x1e,
    0x02, 0xa6, 0x58, 0x12, 0xf3, 0xce, 0xb3, 0xef, 0xbc, 0x7c, 0x35, 0xa8, 0xeb, 0xfe, 0xda, 0xe6,
    0x4d, 0xad, 0x29, 0xa0, 0x58, 0x96, 0x61, 0xb0, 0x59, 0xec, 0x04, 0x25, 0x5b, 0x10, 0x16, 0x05,
    0xc4, 0x61, 0x71, 0x20, 0x5c, 0x01, 0x20, 0x50, 0x05, 0x00, 0x0a, 0x84, 0x80, 0x4c, 0x05, 0x40,
    0x80, 0x04, 0xa0, 0x40, 0x44, 0x38, 0x01, 0x06, 0x34, 0x10, 0x96, 0x24, 0x28, 0xf4, 0x7d, 0xbf,
    0x83, 0xfe, 0xf3, 0x45, 0xe8, 0xc8, 0xd3, 0x7c, 0x50, 0xc8, 0xa0, 0x44, 0xa0, 0x12, 0x12, 0x13,
    0x1c, 0x06, 0xe9, 0x88, 0x43, 0x06, 0xed, 0xa1, 0xea, 0x09, 0x09, 0x09, 0x09, 0x9a, 0x69, 0x59,
    0xea, 0x89, 0x19, 0x96, 0x5c, 0x90, 0x45, 0x70, 0x89, 0x1d, 0xc0, 0x90, 0x15, 0xb2, 0x80, 0x54,
    0x88, 0xa4, 0x85, 0x40, 0x12, 0x00, 0x20, 0x59, 0x60, 0x26, 0xa8, 0x12, 0x00, 0x26, 0x02, 0xe1,
    0x61, 0x30, 0xa0, 0x01, 0x1e, 0x01, 0x1e, 0x34, 0x2c, 0xcc, 0x64, 0x60, 0xc0, 0xaf, 0xe8, 0xed,
    0xf7, 0xe3, 0x51, 0xbb, 0x8b, 0x5d, 0x96, 0x22, 0xd2, 0x44, 0x89, 0x50, 0x7f, 0x13, 0x6e, 0x5c,
    0x7f, 0xdf, 0xff, 0x3f, 0xa5, 0x98, 0xc1, 0x18, 0x54, 0x01, 0xac, 0x44, 0x75, 0x57, 0xa0, 0xf7,
    0xf9, 0x7f, 0xd9, 0xec, 0xf1, 0xf1, 0x94, 0xb2, 0xca, 0x78, 0x00, 0x28, 0x87, 0xb6, 0x00, 0xc0,
    0xf3, 0xf0, 0x00, 0x5a, 0x1f, 0x48, 0x01, 0x41, 0xed, 0x88, 0x31, 0x18, 0x7d, 0x80, 0x0e, 0x1e,
    0xb0, 0x06, 0x07, 0x9f, 0x80, 0xc5, 0xa1, 0xef, 0xe8, 0xf9, 0x47, 0x6e, 0x69, 0x68, 0x66, 0x7f,
    0x86, 0xd6, 0x78, 0xa0, 0x0f, 0x93, 0x6c, 0x25, 0xa1, 0x30, 0x14, 0x22, 0x2a, 0xa0, 0x1a, 0x54,
    0x22, 0x80, 0x98, 0x11, 0x00, 0x52, 0x03, 0x72, 0xa2, 0x44, 0xdf, 0x10, 0x20, 0x2c, 0x09, 0x38,
    0x01, 0x36, 0x34, 0x2d, 0x0c, 0x52, 0x58, 0xc0, 0x62, 0x2e, 0x0b, 0xc9, 0x72, 0xd6, 0x45, 0x5a,
    0xe4, 0x91, 0x12, 0x20, 0x28, 0xc6, 0x33, 0xcb, 0xa5, 0x04, 0xdd, 0x4f, 0x5b, 0x53, 0xd6, 0x7e,
    0xfc, 0x17, 0xc5, 0x46, 0xca, 0x33, 0xcc, 0x57, 0xf9, 0x5e, 0xbf, 0x37, 0x82, 0x3e, 0x18, 0x39,
    0xb6, 0x33, 0x23, 0xfb, 0x97, 0xc3, 0x7e, 0xfa, 0x32, 0x66, 0x77, 0xdc, 0xff, 0x06, 0xf7, 0x87,
    0xe3, 0x36, 0x7d, 0x0f, 0xfc, 0x27, 0xdc, 0x7c, 0x1b, 0x3c, 0x2f, 0xb6, 0x9d, 0x03, 0x18, 0x46,
    0x58, 0x18, 0x57, 0x06, 0x2c, 0x2c, 0x0c, 0x6f, 0x33, 0x12, 0x50, 0x61, 0x78, 0x98, 0xd2, 0x62,
    0xc3, 0x2c, 0x0c, 0x6b, 0x3c, 0x91, 0x94, 0x29, 0x85, 0x81, 0x50, 0x30, 0x30, 0x8c, 0x49, 0x01,
    0x8d, 0x94, 0x0f, 0x0b, 0x23, 0x12, 0x50, 0x45, 0x71, 0xe6, 0x62, 0x8a, 0x0c, 0x2c, 0x8f, 0x22,
    0x50, 0x70,
};

/* ---- D3DKMT structs (dual-arch Win11 ABI) ---- */
typedef LONG (WINAPI *kmt_fn)(void *);
typedef LONG (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);
#define ST_SUCCESS           ((LONG)0x00000000L)
#define ST_INVALID_PARAMETER ((LONG)0xC000000DL)

typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct { UINT Type; SIZE_T Size; UINT Flags; } KMT_STDALLOC;
typedef struct {
    UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT VidPnSourceId; UINT Flags;
} KMT_ALLOCINFO1;
typedef struct {
    UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT VidPnSourceId; UINT Flags;
    UINT64 GpuVirtualAddress; ULONG_PTR Priority; ULONG_PTR Reserved[5];
} KMT_ALLOCINFO2;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    union { KMT_STDALLOC *pStandardAllocation; const void *pPrivateDriverData; };
    UINT PrivateDriverDataSize; UINT NumAllocations;
    union { KMT_ALLOCINFO1 *pAllocationInfo; KMT_ALLOCINFO2 *pAllocationInfo2; };
    UINT Flags; HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOC2;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_OPENALLOC1;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT64 GpuVirtualAddress; ULONG_PTR Reserved[6]; } KMT_OPENALLOC2;
typedef struct {
    UINT hDevice, hGlobalShare, NumAllocations;
    union { KMT_OPENALLOC1 *pOpenAllocationInfo; KMT_OPENALLOC2 *pOpenAllocationInfo2; };
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    void *pResourcePrivateDriverData; UINT ResourcePrivateDriverDataSize;
    void *pTotalPrivateDriverDataBuffer; UINT TotalPrivateDriverDataBufferSize;
    UINT hResource;
} KMT_OPENRES;
typedef struct {
    UINT hDevice; HANDLE hNtHandle; UINT NumAllocations;
    KMT_OPENALLOC2 *pOpenAllocationInfo2;
    UINT PrivateRuntimeDataSize; void *pPrivateRuntimeData;
    UINT ResourcePrivateDriverDataSize; void *pResourcePrivateDriverData;
    UINT TotalPrivateDriverDataBufferSize; void *pTotalPrivateDriverDataBuffer;
    UINT hResource, hKeyedMutex;
    void *pKeyedMutexPrivateRuntimeData; UINT KeyedMutexPrivateRuntimeDataSize;
    UINT hSyncObject;
} KMT_OPENRES_NT;
typedef struct {
    UINT hDevice, hGlobalShare;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize, ResourcePrivateDriverDataSize, NumAllocations;
} KMT_QRESINFO;
typedef struct {
    UINT hAdapter; UINT hDevice; UINT Type; UINT Flags;
    void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT hContext;
} KMT_ESCAPE;

static void test_d3dkmt_escape_open(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL);
    if (!g) return;

    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pCreateAlloc1 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation");
    kmt_fn pCreateAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation2");
    kmt_fn pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    kmt_fn pOpenRes1 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResource");
    kmt_fn pOpenRes2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResource2");
    kmt_fn pOpenResNt = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResourceFromNtHandle");
    kmt_fn pQueryRes = (kmt_fn)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    kmt_fn pEscape = (kmt_fn)GetProcAddress(g, "D3DKMTEscape");
    kmt_share_fn pShare = (kmt_share_fn)(void *)GetProcAddress(g, "D3DKMTShareObjects");

    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pCreateAlloc1 && pCreateAlloc2 &&
          pDestroyAlloc2 && pOpenRes1 && pOpenRes2 && pOpenResNt && pQueryRes && pEscape && pShare);
    if (!pEscape || !pOpenRes2 || !pOpenResNt || !pShare) return;

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    UINT hAdapter = ea.Adapters[0].hAdapter;

    KMT_CREATEDEVICE cd1 = { { 0 } }, cd2 = { { 0 } };
    cd1.hAdapter = hAdapter;
    cd2.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd1) == ST_SUCCESS && cd1.hDevice != 0);
    CHECK(pCreateDev(&cd2) == ST_SUCCESS && cd2.hDevice != 0);

    BYTE dxgi_meta[104];
    for (size_t i = 0; i < sizeof dxgi_meta; i++) dxgi_meta[i] = (BYTE)(0x30u + (i & 0x3Fu));

    /* 1a. Global shared resource + D3DKMTEscape(0x80000000): DXVK opens with pRt=NULL, rt_sz=0 */
    {
        KMT_ALLOCINFO1 ai = { 0 };
        KMT_CREATEALLOC ca = { 0 };
        ca.hDevice = cd1.hDevice;
        ca.NumAllocations = 1;
        ca.pAllocationInfo = &ai;
        ca.Flags = 3; /* CreateResource | CreateShared */
        CHECK(pCreateAlloc1(&ca) == ST_SUCCESS && ca.hResource != 0 && ca.hGlobalShare != 0 && ai.hAllocation != 0);

        KMT_ESCAPE esc = { 0 };
        esc.hAdapter = hAdapter;
        esc.hDevice = cd1.hDevice;
        esc.Type = 0x80000000u; /* KMT_ESCAPE_UPDATE_RESOURCE_DATA */
        esc.pPrivateDriverData = dxgi_meta;
        esc.PrivateDriverDataSize = sizeof dxgi_meta;
        esc.hContext = ca.hResource;
        CHECK(pEscape(&esc) == ST_SUCCESS);

        KMT_QRESINFO qr = { 0 };
        qr.hDevice = cd2.hDevice;
        qr.hGlobalShare = ca.hGlobalShare;
        CHECK(pQueryRes(&qr) == ST_SUCCESS && qr.PrivateRuntimeDataSize == sizeof dxgi_meta && qr.NumAllocations == 1);

        /* DXVK path: pPrivateRuntimeData = NULL, PrivateRuntimeDataSize = 0 */
        KMT_OPENALLOC2 oa2 = { 0 };
        KMT_OPENRES oreq = { 0 };
        oreq.hDevice = cd2.hDevice;
        oreq.hGlobalShare = ca.hGlobalShare;
        oreq.NumAllocations = 1;
        oreq.pOpenAllocationInfo2 = &oa2;
        oreq.pPrivateRuntimeData = NULL;
        oreq.PrivateRuntimeDataSize = 0;
        CHECK(pOpenRes2(&oreq) == ST_SUCCESS && oreq.hResource != 0 && oa2.hAllocation != 0 && oreq.PrivateRuntimeDataSize == 0);
        KMT_DESTROYALLOC2 da_ok = { cd2.hDevice, oreq.hResource, NULL, 0, 0 };
        CHECK(pDestroyAlloc2(&da_ok) == ST_SUCCESS);

        /* Non-zero wrong size MUST still fail */
        BYTE small_buf[4] = { 0 };
        memset(&oreq, 0, sizeof oreq);
        memset(&oa2, 0, sizeof oa2);
        oreq.hDevice = cd2.hDevice;
        oreq.hGlobalShare = ca.hGlobalShare;
        oreq.NumAllocations = 1;
        oreq.pOpenAllocationInfo2 = &oa2;
        oreq.pPrivateRuntimeData = small_buf;
        oreq.PrivateRuntimeDataSize = sizeof small_buf;
        CHECK(pOpenRes2(&oreq) == ST_INVALID_PARAMETER && oreq.hResource == 0);

        /* NULL buffer with non-zero exact size MUST still fail */
        memset(&oreq, 0, sizeof oreq);
        oreq.hDevice = cd2.hDevice;
        oreq.hGlobalShare = ca.hGlobalShare;
        oreq.NumAllocations = 1;
        oreq.pOpenAllocationInfo2 = &oa2;
        oreq.pPrivateRuntimeData = NULL;
        oreq.PrivateRuntimeDataSize = sizeof dxgi_meta;
        CHECK(pOpenRes2(&oreq) == ST_INVALID_PARAMETER && oreq.hResource == 0);

        /* Exact size MUST copy the full 104B runtime metadata */
        BYTE got_meta[104] = { 0 };
        memset(&oreq, 0, sizeof oreq);
        memset(&oa2, 0, sizeof oa2);
        oreq.hDevice = cd2.hDevice;
        oreq.hGlobalShare = ca.hGlobalShare;
        oreq.NumAllocations = 1;
        oreq.pOpenAllocationInfo2 = &oa2;
        oreq.pPrivateRuntimeData = got_meta;
        oreq.PrivateRuntimeDataSize = sizeof got_meta;
        CHECK(pOpenRes2(&oreq) == ST_SUCCESS && oreq.hResource != 0 && oreq.PrivateRuntimeDataSize == sizeof dxgi_meta);
        CHECK(memcmp(got_meta, dxgi_meta, sizeof dxgi_meta) == 0);
        KMT_DESTROYALLOC2 da_ex = { cd2.hDevice, oreq.hResource, NULL, 0, 0 };
        CHECK(pDestroyAlloc2(&da_ex) == ST_SUCCESS);

        KMT_DESTROYALLOC2 da1 = { cd1.hDevice, ca.hResource, NULL, 0, 0 };
        CHECK(pDestroyAlloc2(&da1) == ST_SUCCESS);
    }

    /* 1b. NT-shared resource + D3DKMTEscape(0x80000000): DXVK passes &dummy_1B, rt_sz=0 (must not overflow!) */
    {
        void *sysmem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(sysmem != NULL && guard_pair != NULL);
        if (sysmem && guard_pair) {
            DWORD old_prot = 0;
            CHECK(VirtualProtect(guard_pair + 4096, 4096, PAGE_NOACCESS, &old_prot));
            BYTE *canary_1b = guard_pair + 4095;
            *canary_1b = 0xA5;

            KMT_STDALLOC std_a = { 1 /* EXISTINGHEAP */, 4096, 0 };
            KMT_ALLOCINFO2 ai2 = { 0 };
            ai2.pSystemMem = sysmem;
            KMT_CREATEALLOC ca = { 0 };
            ca.hDevice = cd1.hDevice;
            ca.pStandardAllocation = &std_a;
            ca.NumAllocations = 1;
            ca.pAllocationInfo2 = &ai2;
            ca.Flags = (1u << 0) | (1u << 1) | (1u << 5) | (1u << 6) | (1u << 16);
            CHECK(pCreateAlloc2(&ca) == ST_SUCCESS && ca.hResource != 0 && ai2.hAllocation != 0);

            KMT_ESCAPE esc = { 0 };
            esc.hAdapter = hAdapter;
            esc.hDevice = cd1.hDevice;
            esc.Type = 0x80000000u;
            esc.pPrivateDriverData = dxgi_meta;
            esc.PrivateDriverDataSize = sizeof dxgi_meta;
            esc.hContext = ca.hResource;
            CHECK(pEscape(&esc) == ST_SUCCESS);

            HANDLE hNt = NULL;
            CHECK(pShare(1, &ca.hResource, NULL, GENERIC_ALL, &hNt) == ST_SUCCESS && hNt != NULL);

            KMT_OPENALLOC2 oa2 = { 0 };
            KMT_OPENRES_NT ont = { 0 };
            ont.hDevice = cd2.hDevice;
            ont.hNtHandle = hNt;
            ont.NumAllocations = 1;
            ont.pOpenAllocationInfo2 = &oa2;
            ont.pPrivateRuntimeData = canary_1b;
            ont.PrivateRuntimeDataSize = 0;
            ont.pResourcePrivateDriverData = canary_1b;
            ont.ResourcePrivateDriverDataSize = 0;
            CHECK(pOpenResNt(&ont) == ST_SUCCESS && ont.hResource != 0 && oa2.hAllocation != 0 && ont.PrivateRuntimeDataSize == 0);
            CHECK(*canary_1b == 0xA5);

            KMT_DESTROYALLOC2 da_nt = { cd2.hDevice, ont.hResource, NULL, 0, 0 };
            CHECK(pDestroyAlloc2(&da_nt) == ST_SUCCESS);

            /* Non-zero wrong size on NT escape resource still rejected */
            BYTE tiny[4] = { 0 };
            memset(&ont, 0, sizeof ont);
            memset(&oa2, 0, sizeof oa2);
            ont.hDevice = cd2.hDevice;
            ont.hNtHandle = hNt;
            ont.NumAllocations = 1;
            ont.pOpenAllocationInfo2 = &oa2;
            ont.pPrivateRuntimeData = tiny;
            ont.PrivateRuntimeDataSize = sizeof tiny;
            CHECK(pOpenResNt(&ont) == ST_INVALID_PARAMETER && ont.hResource == 0);

            CloseHandle(hNt);
            KMT_DESTROYALLOC2 da1 = { cd1.hDevice, ca.hResource, NULL, 0, 0 };
            CHECK(pDestroyAlloc2(&da1) == ST_SUCCESS);
            VirtualFree(guard_pair, 0, MEM_RELEASE);
            VirtualFree(sysmem, 0, MEM_RELEASE);
        }
    }

    /* 1c. Win11 parity: non-escape D3DKMTCreateAllocation with rt_data > 0 MUST still reject rt_sz == 0 */
    {
        char rt_meta[12] = "WIN11_META1";
        KMT_ALLOCINFO1 ai = { 0 };
        KMT_CREATEALLOC ca = { 0 };
        ca.hDevice = cd1.hDevice;
        ca.pPrivateRuntimeData = rt_meta;
        ca.PrivateRuntimeDataSize = sizeof rt_meta;
        ca.NumAllocations = 1;
        ca.pAllocationInfo = &ai;
        ca.Flags = 3;
        CHECK(pCreateAlloc1(&ca) == ST_SUCCESS && ca.hResource != 0 && ca.hGlobalShare != 0);

        KMT_OPENALLOC2 oa2 = { 0 };
        KMT_OPENRES oreq = { 0 };
        oreq.hDevice = cd2.hDevice;
        oreq.hGlobalShare = ca.hGlobalShare;
        oreq.NumAllocations = 1;
        oreq.pOpenAllocationInfo2 = &oa2;
        CHECK(pOpenRes2(&oreq) == ST_INVALID_PARAMETER && oreq.hResource == 0);

        KMT_DESTROYALLOC2 da1 = { cd1.hDevice, ca.hResource, NULL, 0, 0 };
        CHECK(pDestroyAlloc2(&da1) == ST_SUCCESS);
    }

    KMT_DESTROYDEVICE dd1 = { cd1.hDevice }, dd2 = { cd2.hDevice };
    KMT_CLOSEADAPTER ca_close = { hAdapter };
    pDestroyDev(&dd1);
    pDestroyDev(&dd2);
    pClose(&ca_close);
}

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
static HRESULT WINAPI mbs_GetCapabilities(IMFByteStream *iface, DWORD *caps)
{
    (void)iface;
    *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
    return S_OK;
}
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
static HRESULT WINAPI mbs_BeginRead(IMFByteStream *iface, BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)iface;(void)b;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_EndRead(IMFByteStream *iface, IMFAsyncResult *res, ULONG *read) { (void)iface;(void)res;(void)read; return E_NOTIMPL; }
static HRESULT WINAPI mbs_Write(IMFByteStream *iface, const BYTE *b, ULONG cb, ULONG *w) { (void)iface;(void)b;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_BeginWrite(IMFByteStream *iface, const BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)iface;(void)b;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_EndWrite(IMFByteStream *iface, IMFAsyncResult *res, ULONG *w) { (void)iface;(void)res;(void)w; return E_NOTIMPL; }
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
static HRESULT WINAPI mbs_Flush(IMFByteStream *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI mbs_Close(IMFByteStream *iface) { (void)iface; return S_OK; }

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

typedef struct {
    IMFSourceReaderEx *rex;
    IMFMediaType *nat_vid;
    volatile LONG stop;
    int bad;
} PdRaceArg;

static DWORD WINAPI pd_race_writer_thread(LPVOID arg)
{
    PdRaceArg *a = (PdRaceArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        DWORD sf = 0;
        HRESULT hr = IMFSourceReaderEx_SetNativeMediaType(a->rex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, a->nat_vid, &sf);
        if (hr != S_OK) { a->bad++; break; }
    }
    return 0;
}

static int run_xproc_kmt_child(UINT hGlobalShare)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    if (!g) return 10;
    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    kmt_fn pOpenRes2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResource2");
    kmt_fn pQueryRes = (kmt_fn)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    if (!pEnum || !pClose || !pCreateDev || !pDestroyDev || !pDestroyAlloc2 || !pOpenRes2 || !pQueryRes) return 11;

    KMT_ENUMADAPTERS ea = { 0 };
    if (pEnum(&ea) != ST_SUCCESS || ea.NumAdapters < 1) return 12;
    KMT_CREATEDEVICE cd = { { 0 } };
    cd.hAdapter = ea.Adapters[0].hAdapter;
    if (pCreateDev(&cd) != ST_SUCCESS || !cd.hDevice) return 13;

    KMT_QRESINFO qr = { 0 };
    qr.hDevice = cd.hDevice;
    qr.hGlobalShare = hGlobalShare;
    if (pQueryRes(&qr) != ST_SUCCESS || qr.PrivateRuntimeDataSize == 0 || qr.NumAllocations != 1) return 14;

    /* R1 Must-Fix #2: cross-process DXVK Vulkan shared resource imported via kmt_fetch_remote_global
     * must preserve escape_rt_data so D3DKMTOpenResource2(pRt=NULL, rt_sz=0) succeeds in the child! */
    KMT_OPENALLOC2 oa2 = { 0 };
    KMT_OPENRES oreq = { 0 };
    oreq.hDevice = cd.hDevice;
    oreq.hGlobalShare = hGlobalShare;
    oreq.NumAllocations = 1;
    oreq.pOpenAllocationInfo2 = &oa2;
    oreq.pPrivateRuntimeData = NULL;
    oreq.PrivateRuntimeDataSize = 0;
    if (pOpenRes2(&oreq) != ST_SUCCESS || !oreq.hResource || !oa2.hAllocation || oreq.PrivateRuntimeDataSize != 0)
        return 15;

    KMT_DESTROYALLOC2 da = { cd.hDevice, oreq.hResource, NULL, 0, 0 };
    pDestroyAlloc2(&da);
    KMT_DESTROYDEVICE dd = { cd.hDevice };
    KMT_CLOSEADAPTER ca = { ea.Adapters[0].hAdapter };
    pDestroyDev(&dd);
    pClose(&ca);
    return 0;
}

static void verify_cross_device_open(ID3D11Device *dev1, ID3D11DeviceContext *ctx1,
                                     ID3D11DeviceContext *ctx2, ID3D11Texture2D *tex2, UINT want_misc)
{
    D3D11_TEXTURE2D_DESC d;
    memset(&d, 0, sizeof d);
    ID3D11Texture2D_GetDesc(tex2, &d);
    CHECK(d.MiscFlags == want_misc);

    if (ctx2) ID3D11DeviceContext_Flush(ctx2);

    IDXGIResource *res = NULL;
    CHECK_HR(ID3D11Texture2D_QueryInterface(tex2, &IID_IDXGIResource, (void **)&res), S_OK);
    if (res) {
        HANDLE sh = NULL;
        CHECK_HR(IDXGIResource_GetSharedHandle(res, &sh), S_OK);
        CHECK(sh != NULL);
        if (sh) {
            ID3D11Texture2D *opened = NULL;
            CHECK_HR(ID3D11Device_OpenSharedResource(dev1, sh, &IID_ID3D11Texture2D, (void **)&opened), S_OK);
            CHECK(opened != NULL);
            if (opened) {
                D3D11_TEXTURE2D_DESC d1;
                memset(&d1, 0, sizeof d1);
                ID3D11Texture2D_GetDesc(opened, &d1);
                CHECK(d1.Width == d.Width && d1.Height == d.Height && d1.Format == d.Format);
                if (want_misc & D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX) {
                    IDXGIKeyedMutex *km1 = NULL, *km2 = NULL;
                    CHECK_HR(ID3D11Texture2D_QueryInterface(opened, &IID_IDXGIKeyedMutex, (void **)&km1), S_OK);
                    CHECK(km1 != NULL);
                    if (km1) IDXGIKeyedMutex_Release(km1);
                    CHECK_HR(ID3D11Texture2D_QueryInterface(tex2, &IID_IDXGIKeyedMutex, (void **)&km2), S_OK);
                    if (km2) {
                        CHECK_HR(IDXGIKeyedMutex_AcquireSync(km2, 0, 5000), S_OK);
                        CHECK_HR(IDXGIKeyedMutex_ReleaseSync(km2, 0), S_OK);
                        IDXGIKeyedMutex_Release(km2);
                    }
                } else if (ctx1) {
                    /* Verify dev1 can copy and read back from the opened shared texture. */
                    D3D11_TEXTURE2D_DESC sd = d1;
                    sd.Usage = D3D11_USAGE_STAGING;
                    sd.BindFlags = 0;
                    sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                    sd.MiscFlags = 0;
                    ID3D11Texture2D *stg = NULL;
                    CHECK_HR(ID3D11Device_CreateTexture2D(dev1, &sd, NULL, &stg), S_OK);
                    if (stg) {
                        D3D11_MAPPED_SUBRESOURCE map;
                        memset(&map, 0, sizeof map);
                        ID3D11DeviceContext_CopyResource(ctx1, (ID3D11Resource *)stg, (ID3D11Resource *)opened);
                        CHECK_HR(ID3D11DeviceContext_Map(ctx1, (ID3D11Resource *)stg, 0, D3D11_MAP_READ, 0, &map), S_OK);
                        CHECK(map.pData != NULL && map.RowPitch >= d1.Width * 4);
                        ID3D11DeviceContext_Unmap(ctx1, (ID3D11Resource *)stg, 0);
                        ID3D11Texture2D_Release(stg);
                    }
                }
                ID3D11Texture2D_Release(opened);
            }
        }
        IDXGIResource_Release(res);
    }
}

static void test_mf_d3d11_shared_and_reader(void)
{
    CHECK_HR(MFStartup(MF_VERSION, MFSTARTUP_FULL), S_OK);

    /* ---- Part A: SourceReader services, CreatePresentationDescriptor, ReadSample(NULL) ---- */
    {
        IMFByteStream *bs = make_mem_stream(kTestMp4, sizeof kTestMp4);
        CHECK(bs != NULL);
        IMFSourceReader *r = NULL;
        HRESULT hr = MFCreateSourceReaderFromByteStream(bs, NULL, &r);
        IMFByteStream_Release(bs);
        CHECK_HR(hr, S_OK);
        if (r) {
            /* 3a. MF_RATE_CONTROL_SERVICE via GetServiceForStream(MEDIASOURCE, ...) */
            IMFRateSupport *rs = NULL;
            CHECK_HR(IMFSourceReader_GetServiceForStream(r, MF_SOURCE_READER_MEDIASOURCE, &kMF_RATE_CONTROL_SERVICE, &kIID_IMFRateSupport, (void **)&rs), S_OK);
            CHECK(rs != NULL);
            if (rs) {
                float slow = -1.0f, fast = -1.0f, nearest = -1.0f;
                CHECK_HR(IMFRateSupport_GetSlowestRate(rs, MFRATE_FORWARD, FALSE, &slow), S_OK);
                CHECK(slow == 0.0f);
                CHECK_HR(IMFRateSupport_GetFastestRate(rs, MFRATE_FORWARD, FALSE, &fast), S_OK);
                CHECK(fast == 16.0f);
                CHECK_HR(IMFRateSupport_GetSlowestRate(rs, MFRATE_REVERSE, FALSE, &slow), MF_E_REVERSE_UNSUPPORTED);
                CHECK_HR(IMFRateSupport_GetFastestRate(rs, MFRATE_REVERSE, FALSE, &fast), MF_E_REVERSE_UNSUPPORTED);
                CHECK_HR(IMFRateSupport_IsRateSupported(rs, FALSE, 1.0f, &nearest), S_OK);
                CHECK(nearest == 1.0f);
                CHECK_HR(IMFRateSupport_IsRateSupported(rs, FALSE, -1.0f, &nearest), MF_E_REVERSE_UNSUPPORTED);
                CHECK(nearest == 0.0f);
                CHECK_HR(IMFRateSupport_IsRateSupported(rs, FALSE, 32.0f, &nearest), MF_E_UNSUPPORTED_RATE);
                CHECK(nearest == 16.0f);
                IMFRateSupport_Release(rs);
            }

            IMFRateControl *rc = NULL;
            CHECK_HR(IMFSourceReader_GetServiceForStream(r, MF_SOURCE_READER_MEDIASOURCE, &kMF_RATE_CONTROL_SERVICE, &kIID_IMFRateControl, (void **)&rc), S_OK);
            CHECK(rc != NULL);
            if (rc) {
                BOOL thin = TRUE;
                float rate = 0.0f;
                CHECK_HR(IMFRateControl_GetRate(rc, &thin, &rate), S_OK);
                CHECK(thin == FALSE && rate == 1.0f);
                CHECK_HR(IMFRateControl_SetRate(rc, TRUE, 2.0f), S_OK);
                CHECK_HR(IMFRateControl_GetRate(rc, &thin, &rate), S_OK);
                CHECK(thin == TRUE && rate == 2.0f);
                CHECK_HR(IMFRateControl_SetRate(rc, FALSE, -1.0f), MF_E_REVERSE_UNSUPPORTED);
                CHECK_HR(IMFRateControl_SetRate(rc, FALSE, 64.0f), MF_E_UNSUPPORTED_RATE);
                CHECK_HR(IMFRateControl_SetRate(rc, FALSE, (float)NAN), MF_E_UNSUPPORTED_RATE);
                IMFRateControl_Release(rc);
            }

            void *bad_iface = (void *)1;
            CHECK_HR(IMFSourceReader_GetServiceForStream(r, MF_SOURCE_READER_MEDIASOURCE, &kMF_RATE_CONTROL_SERVICE, &kIID_DummyBad, &bad_iface), E_NOINTERFACE);
            CHECK(bad_iface == NULL);

            /* 3b. ReaderMediaSource: MFGetService + CreatePresentationDescriptor */
            IMFMediaSource *ms = NULL;
            CHECK_HR(IMFSourceReader_GetServiceForStream(r, MF_SOURCE_READER_MEDIASOURCE, &kGuidNull, &IID_IMFMediaSource, (void **)&ms), S_OK);
            CHECK(ms != NULL);
            if (ms) {
                IMFRateSupport *rs2 = NULL;
                CHECK_HR(MFGetService((IUnknown *)ms, &kMF_RATE_CONTROL_SERVICE, &kIID_IMFRateSupport, (void **)&rs2), S_OK);
                if (rs2) IMFRateSupport_Release(rs2);

                IMFRateControl *rc2 = NULL;
                CHECK_HR(MFGetService((IUnknown *)ms, &kMF_RATE_CONTROL_SERVICE, &kIID_IMFRateControl, (void **)&rc2), S_OK);
                if (rc2) {
                    BOOL thin = FALSE;
                    float rate = 0.0f;
                    CHECK_HR(IMFRateControl_GetRate(rc2, &thin, &rate), S_OK);
                    CHECK(thin == TRUE && rate == 2.0f);
                    IMFRateControl_Release(rc2);
                }

                IMFPresentationDescriptor *pd = NULL;
                CHECK_HR(IMFMediaSource_CreatePresentationDescriptor(ms, &pd), S_OK);
                CHECK(pd != NULL);
                if (pd) {
                    DWORD scnt = 0;
                    CHECK_HR(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &scnt), S_OK);
                    CHECK(scnt == 2);
                    UINT64 dur = 0;
                    CHECK_HR(IMFPresentationDescriptor_GetUINT64(pd, &MF_PD_DURATION, &dur), S_OK);
                    CHECK(dur > 0);
                    for (DWORD i = 0; i < scnt; i++) {
                        BOOL sel = FALSE;
                        IMFStreamDescriptor *sd = NULL;
                        CHECK_HR(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, i, &sel, &sd), S_OK);
                        CHECK(sel == TRUE && sd != NULL);
                        if (sd) {
                            IMFMediaTypeHandler *mth = NULL;
                            CHECK_HR(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth), S_OK);
                            if (mth) {
                                IMFMediaType *cur = NULL;
                                CHECK_HR(IMFMediaTypeHandler_GetCurrentMediaType(mth, &cur), S_OK);
                                if (cur) IMFMediaType_Release(cur);
                                IMFMediaTypeHandler_Release(mth);
                            }
                            IMFStreamDescriptor_Release(sd);
                        }
                    }
                    IMFPresentationDescriptor_Release(pd);
                }

                /* R1 Must-Fix #1 regression: concurrent SetNativeMediaType + CreatePresentationDescriptor (no UAF) */
                IMFSourceReaderEx *rex = NULL;
                IMFMediaType *nat_vid = NULL;
                if (IMFSourceReader_QueryInterface(r, &IID_IMFSourceReaderEx, (void **)&rex) == S_OK && rex &&
                    IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &nat_vid) == S_OK && nat_vid) {
                    PdRaceArg ra = { rex, nat_vid, 0, 0 };
                    HANDLE th = CreateThread(NULL, 0, pd_race_writer_thread, &ra, 0, NULL);
                    CHECK(th != NULL);
                    if (th) {
                        for (int it = 0; it < 120; it++) {
                            IMFPresentationDescriptor *rpd = NULL;
                            HRESULT phr = IMFMediaSource_CreatePresentationDescriptor(ms, &rpd);
                            CHECK(phr == S_OK && rpd != NULL);
                            if (rpd) {
                                DWORD rc2 = 0;
                                CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(rpd, &rc2) == S_OK && rc2 == 2);
                                IMFPresentationDescriptor_Release(rpd);
                            }
                        }
                        InterlockedExchange(&ra.stop, 1);
                        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
                        CloseHandle(th);
                        CHECK(ra.bad == 0);
                    }
                    IMFMediaType_Release(nat_vid);
                    IMFSourceReaderEx_Release(rex);
                } else {
                    if (nat_vid) IMFMediaType_Release(nat_vid);
                    if (rex) IMFSourceReaderEx_Release(rex);
                    CHECK(0);
                }
                IMFMediaSource_Release(ms);
            }

            /* 3c. Sync ReadSample(..., 0, NULL) -> E_POINTER (Win11 26100 S150-RP-32); DRAIN + NULL -> S_OK */
            IMFMediaType *rgb = NULL;
            CHECK_HR(MFCreateMediaType(&rgb), S_OK);
            IMFMediaType_SetGUID(rgb, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(rgb, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
            CHECK_HR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, rgb), S_OK);
            IMFMediaType_Release(rgb);

            DWORD actual = 99, sflags = 0;
            LONGLONG ts = -1;
            IMFSample *dummy_s = NULL;
            /* sflags == NULL and sync flags==0 ppSample == NULL MUST return E_POINTER */
            CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &actual, NULL, &ts, &dummy_s), E_POINTER);
            CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &actual, &sflags, &ts, NULL), E_POINTER);

            int got_samples = 0;
            int got_eos = 0;
            for (int iter = 0; iter < 16; iter++) {
                actual = 99; sflags = 0; ts = -1; dummy_s = NULL;
                CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &actual, &sflags, &ts, &dummy_s), S_OK);
                if (dummy_s) IMFSample_Release(dummy_s);
                if (sflags & MF_SOURCE_READERF_ENDOFSTREAM) { got_eos = 1; break; }
                CHECK(actual == 1); /* MP4 audio=0, video=1 */
                CHECK(ts >= 0);
                got_samples++;
            }
            CHECK(got_samples >= 1 && got_eos == 1);
            /* DRAIN with ppSample == NULL succeeds without leaking */
            actual = 99; sflags = 0; ts = -1;
            CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, MF_SOURCE_READER_CONTROLF_DRAIN, &actual, &sflags, &ts, NULL), S_OK);
            IMFSourceReader_Release(r);
        }
    }

    /* ---- Part B: Live DXVK Device #2 -> Device #1 shared texture handoff ---- */
    HMODULE d3d11_dll = LoadLibraryA("d3d11.dll");
    PFN_D3D11_CREATE_DEVICE pCreateDev = d3d11_dll ? (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(d3d11_dll, "D3D11CreateDevice") : NULL;
    CHECK(pCreateDev != NULL);
    if (!pCreateDev) { MFShutdown(); return; }

    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    ID3D11Device *dev1 = NULL, *dev2 = NULL;
    ID3D11DeviceContext *ctx1 = NULL, *ctx2 = NULL;
    HRESULT hr1 = pCreateDev(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev1, NULL, &ctx1);
    HRESULT hr2 = pCreateDev(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev2, NULL, &ctx2);
    CHECK_HR(hr1, S_OK);
    CHECK_HR(hr2, S_OK);
    if (!dev1 || !dev2) {
        if (ctx1) ID3D11DeviceContext_Release(ctx1);
        if (dev1) ID3D11Device_Release(dev1);
        if (ctx2) ID3D11DeviceContext_Release(ctx2);
        if (dev2) ID3D11Device_Release(dev2);
        MFShutdown();
        return;
    }
    {
        ID3D10Multithread *mt = NULL;
        if (ID3D11Device_QueryInterface(dev1, &IID_ID3D10Multithread, (void **)&mt) == S_OK && mt) {
            ID3D10Multithread_SetMultithreadProtected(mt, TRUE);
            ID3D10Multithread_Release(mt);
        }
        mt = NULL;
        if (ID3D11Device_QueryInterface(dev2, &IID_ID3D10Multithread, (void **)&mt) == S_OK && mt) {
            ID3D10Multithread_SetMultithreadProtected(mt, TRUE);
            ID3D10Multithread_Release(mt);
        }
    }

    /* Direct DXVK shared texture test (verifies Finding 1 live end-to-end) */
    {
        D3D11_TEXTURE2D_DESC td;
        memset(&td, 0, sizeof td);
        td.Width = 32; td.Height = 32; td.MipLevels = 1; td.ArraySize = 1;
        td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        td.SampleDesc.Count = 1;
        td.Usage = D3D11_USAGE_DEFAULT;
        td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
        td.MiscFlags = D3D11_RESOURCE_MISC_SHARED;
        ID3D11Texture2D *t_direct = NULL;
        CHECK_HR(ID3D11Device_CreateTexture2D(dev2, &td, NULL, &t_direct), S_OK);
        if (t_direct) {
            verify_cross_device_open(dev1, ctx1, ctx2, t_direct, D3D11_RESOURCE_MISC_SHARED);
            /* R1 Must-Fix #2 regression: child process opens DXVK Vulkan shared global handle with rt_sz == 0 */
            IDXGIResource *xres = NULL;
            HANDLE xsh = NULL;
            if (ID3D11Texture2D_QueryInterface(t_direct, &IID_IDXGIResource, (void **)&xres) == S_OK && xres &&
                IDXGIResource_GetSharedHandle(xres, &xsh) == S_OK && xsh) {
                char exe[MAX_PATH], cmd[MAX_PATH + 64];
                if (GetModuleFileNameA(NULL, exe, MAX_PATH) > 0) {
                    snprintf(cmd, sizeof cmd, "\"%s\" --xproc-kmt %u", exe, (unsigned)(ULONG_PTR)xsh);
                    STARTUPINFOA si;
                    PROCESS_INFORMATION pi;
                    memset(&si, 0, sizeof si);
                    memset(&pi, 0, sizeof pi);
                    si.cb = sizeof si;
                    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
                    if (pi.hProcess) {
                        DWORD code = 99;
                        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
                        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                    }
                }
            } else {
                CHECK(0);
            }
            if (xres) IDXGIResource_Release(xres);
            ID3D11Texture2D_Release(t_direct);
        }
    }

    IMFDXGIDeviceManager *mgr = NULL;
    UINT token = 0;
    CHECK_HR(MFCreateDXGIDeviceManager(&token, &mgr), S_OK);
    CHECK(mgr != NULL);
    if (mgr) {
        CHECK_HR(IMFDXGIDeviceManager_ResetDevice(mgr, (IUnknown *)dev2, token), S_OK);

        /* 2a. MFCreateVideoSampleAllocatorEx with SHARED_WITHOUT_MUTEX, SHARED, and BOTH */
        UINT cases[3][3] = {
            /* { set_shared, set_without_mutex, expected_misc } */
            { 0, 1, D3D11_RESOURCE_MISC_SHARED },
            { 1, 0, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX },
            { 1, 1, D3D11_RESOURCE_MISC_SHARED },
        };
        for (int ci = 0; ci < 3; ci++) {
            IMFVideoSampleAllocatorEx *alloc = NULL;
            CHECK_HR(MFCreateVideoSampleAllocatorEx(&IID_IMFVideoSampleAllocatorEx, (void **)&alloc), S_OK);
            if (!alloc) continue;
            CHECK_HR(IMFVideoSampleAllocatorEx_SetDirectXManager(alloc, (IUnknown *)mgr), S_OK);
            IMFAttributes *attrs = NULL;
            IMFMediaType *mt = NULL;
            CHECK_HR(MFCreateAttributes(&attrs, 4), S_OK);
            CHECK_HR(MFCreateMediaType(&mt), S_OK);
            if (cases[ci][0]) IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED, 1);
            if (cases[ci][1]) IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1);
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
            IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
            CHECK_HR(IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(alloc, 1, 2, attrs, mt), S_OK);
            IMFSample *smp = NULL;
            CHECK_HR(IMFVideoSampleAllocatorEx_AllocateSample(alloc, &smp), S_OK);
            if (smp) {
                IMFMediaBuffer *buf = NULL;
                CHECK_HR(IMFSample_GetBufferByIndex(smp, 0, &buf), S_OK);
                if (buf) {
                    IMFDXGIBuffer *dx = NULL;
                    CHECK_HR(IMFMediaBuffer_QueryInterface(buf, &IID_IMFDXGIBuffer, (void **)&dx), S_OK);
                    if (dx) {
                        ID3D11Texture2D *tex = NULL;
                        CHECK_HR(IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, (void **)&tex), S_OK);
                        if (tex) {
                            verify_cross_device_open(dev1, ctx1, ctx2, tex, cases[ci][2]);
                            ID3D11Texture2D_Release(tex);
                        }
                        IMFDXGIBuffer_Release(dx);
                    }
                    IMFMediaBuffer_Release(buf);
                }
                IMFSample_Release(smp);
            }
            IMFMediaType_Release(mt);
            IMFAttributes_Release(attrs);
            IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(alloc);
            IMFVideoSampleAllocatorEx_Release(alloc);
        }

        /* 2b. SourceReader with MF_SA_D3D11_SHARED_WITHOUT_MUTEX on open attrs */
        {
            IMFByteStream *bs = make_mem_stream(kTestMp4, sizeof kTestMp4);
            IMFAttributes *attrs = NULL;
            CHECK_HR(MFCreateAttributes(&attrs, 4), S_OK);
            IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_D3D_MANAGER, (IUnknown *)mgr);
            IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1);
            IMFSourceReader *r = NULL;
            CHECK_HR(MFCreateSourceReaderFromByteStream(bs, attrs, &r), S_OK);
            IMFByteStream_Release(bs);
            IMFAttributes_Release(attrs);
            if (r) {
                IMFMediaType *mt = NULL;
                CHECK_HR(MFCreateMediaType(&mt), S_OK);
                IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
                IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
                CHECK_HR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt), S_OK);
                IMFMediaType_Release(mt);

                DWORD idx = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &smp), S_OK);
                CHECK(smp != NULL);
                if (smp) {
                    IMFMediaBuffer *buf = NULL;
                    CHECK_HR(IMFSample_GetBufferByIndex(smp, 0, &buf), S_OK);
                    if (buf) {
                        IMFDXGIBuffer *dx = NULL;
                        CHECK_HR(IMFMediaBuffer_QueryInterface(buf, &IID_IMFDXGIBuffer, (void **)&dx), S_OK);
                        if (dx) {
                            ID3D11Texture2D *tex = NULL;
                            CHECK_HR(IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, (void **)&tex), S_OK);
                            if (tex) {
                                verify_cross_device_open(dev1, ctx1, ctx2, tex, D3D11_RESOURCE_MISC_SHARED);
                                ID3D11Texture2D_Release(tex);
                            }
                            IMFDXGIBuffer_Release(dx);
                        }
                        IMFMediaBuffer_Release(buf);
                    }
                    IMFSample_Release(smp);
                }
                IMFSourceReader_Release(r);
            }
        }

        /* 2c. SourceReader with MF_SA_D3D11_SHARED set on SetCurrentMediaType output type */
        {
            IMFByteStream *bs = make_mem_stream(kTestMp4, sizeof kTestMp4);
            IMFAttributes *attrs = NULL;
            CHECK_HR(MFCreateAttributes(&attrs, 2), S_OK);
            IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_D3D_MANAGER, (IUnknown *)mgr);
            IMFSourceReader *r = NULL;
            CHECK_HR(MFCreateSourceReaderFromByteStream(bs, attrs, &r), S_OK);
            IMFByteStream_Release(bs);
            IMFAttributes_Release(attrs);
            if (r) {
                IMFMediaType *mt = NULL;
                CHECK_HR(MFCreateMediaType(&mt), S_OK);
                IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
                IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
                IMFMediaType_SetUINT32(mt, &kMF_SA_D3D11_SHARED, 1);
                CHECK_HR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt), S_OK);
                IMFMediaType_Release(mt);

                DWORD idx = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                CHECK_HR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &sf, &ts, &smp), S_OK);
                CHECK(smp != NULL);
                if (smp) {
                    IMFMediaBuffer *buf = NULL;
                    CHECK_HR(IMFSample_GetBufferByIndex(smp, 0, &buf), S_OK);
                    if (buf) {
                        IMFDXGIBuffer *dx = NULL;
                        CHECK_HR(IMFMediaBuffer_QueryInterface(buf, &IID_IMFDXGIBuffer, (void **)&dx), S_OK);
                        if (dx) {
                            ID3D11Texture2D *tex = NULL;
                            CHECK_HR(IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, (void **)&tex), S_OK);
                            if (tex) {
                                verify_cross_device_open(dev1, ctx1, ctx2, tex, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX);
                                ID3D11Texture2D_Release(tex);
                            }
                            IMFDXGIBuffer_Release(dx);
                        }
                        IMFMediaBuffer_Release(buf);
                    }
                    IMFSample_Release(smp);
                }
                IMFSourceReader_Release(r);
            }
        }

        IMFDXGIDeviceManager_Release(mgr);
    }

    ID3D11DeviceContext_Release(ctx2);
    ID3D11Device_Release(dev2);
    ID3D11DeviceContext_Release(ctx1);
    ID3D11Device_Release(dev1);
    MFShutdown();
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--xproc-kmt") == 0) {
        UINT gh = (UINT)strtoul(argv[2], NULL, 10);
        return run_xproc_kmt_child(gh);
    }
    test_d3dkmt_escape_open();
    test_mf_d3d11_shared_and_reader();
    if (fails) {
        printf("TEST_BATTLEBIT_MENU_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_BATTLEBIT_MENU_1440 OK\n");
    return 0;
}
