/*
 * Phase 8 Pass 1 Differential Fuzzer Suite 7 (p8s7) — Media / Installer / Diagnostics
 *
 * 3-stage Win11 26100 vs Titania dual-arch (x64 & i386) differential fuzzer
 * covering 33 target src/ files across 3 pools:
 *   1. media_av : mfdxgi, mfsource, mfengine, mfsession, mfsinks, mf_ext, mfplay,
 *                 mmdevapi, dshow_render, wmvcore, dmusic, mm_drivers, winmm_mci,
 *                 winmm_wave, qedit, msdmo, audio, dplay, media_mv2_dlls
 *   2. msi_wim  : p3_zero_empty (msdelta), msi_patch, msi_product, p2_inst_ext
 *                 (wimgapi, mspatcha, mstask), setupapi_inf, cfgmgr32_ext,
 *                 p3_kernel_sat (virtdisk, cldapi, wofutil, tbs), media_mv2_dlls (drvstore)
 *   3. etw_dbg  : etw, wevtapi, tdh, pdh, winspool_ext, dbgeng, dbghelp,
 *                 p2_inst_ext (mstask)
 *
 * Stages:
 *   Stage 1  : Parameter & boundary sweeps (seed=0)
 *   Stage 2  : Stateful multi-step lifecycles (default 16 seeds x 24 steps)
 *   Stage 3A : Mutated deterministic static binary blobs (PA30/PA19, <MsiPatch> XML,
 *              WIM, ETL, EVTX/XPath, CRIM/WEVT, ASF, INF, VHD, PDB/OMAP, PDH CSV)
 *   Stage 3B : Bounded multi-threaded concurrency stress (150ms cap, 1 summary DIFF line)
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#define COBJMACROS
#include "seq_fuzz_common.h"

#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfmediaengine.h>
#include <dshow.h>
#include <wmsdk.h>
#include <evntrace.h>
#include <evntprov.h>
#include <evntcons.h>
#include <wchar.h>

/* ============================================================================
 * Shared Helpers (LE encoding, temp file I/O, deterministic blob builders)
 * ============================================================================ */

static inline void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void wr64_le(uint8_t *p, uint64_t v) {
    wr32_le(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t crc32_ieee(uint32_t init, const uint8_t *buf, size_t len) {
    uint32_t crc = ~init;
    for (size_t i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}

static int write_file_w(const WCHAR *path, const void *data, DWORD len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static int write_file_a(const char *path, const void *data, DWORD len) {
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static WCHAR g_tmp_root[MAX_PATH];
static char  g_tmp_root_a[MAX_PATH];
static WCHAR g_reg_subkey[128];
static char  g_reg_subkey_a[128];

static void cleanup_reg_tree(void) {
    HMODULE hadv = GetModuleHandleA("advapi32.dll");
    if (hadv) {
        typedef LONG (WINAPI *rdt_t)(HKEY, LPCWSTR);
        rdt_t pDelTree = (rdt_t)(void *)GetProcAddress(hadv, "RegDeleteTreeW");
        if (pDelTree) pDelTree(HKEY_CURRENT_USER, g_reg_subkey);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, g_reg_subkey);
}

/* ============================================================================
 * Shared GUIDs & Minimal Local COM Definitions (exact Win11 x64/i386 ABI)
 * ============================================================================ */

static const GUID kCLSID_VideoRenderer    = { 0x70e102b0, 0x5556, 0x11ce, { 0x97,0xc0,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID kCLSID_VMR7             = { 0xb87beb7b, 0x8d29, 0x423f, { 0xae,0x4d,0x65,0x82,0xc1,0x01,0x75,0xac } };
static const GUID kCLSID_VMR9             = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const GUID kCLSID_SampleGrabber    = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const GUID kIID_ISampleGrabber     = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92,0xad,0x02,0x66,0xb5,0xd7,0xc7,0x8f } };
static const GUID kMEDIASUBTYPE_RGB32_loc = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kMEDIATYPE_Video_loc    = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kFORMAT_VideoInfo_loc   = { 0x05589f80, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID kIID_IWICImagingFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID kIID_ID3D11Texture2D    = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };
static const GUID kIID_IMFDXGIBuffer      = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58 } };
static const GUID kIID_IMFNetProxyLocator = { 0xe9cd0383, 0xa268, 0x4bb4, { 0x82,0xde,0x65,0x8d,0x53,0x57,0x4d,0x41 } };
static const GUID kIID_IMFTransform_loc   = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const GUID kCLSID_CColorControlDmo = { 0x798059f0, 0x89ca, 0x4160, { 0xb3,0x25,0xae,0xb4,0x8e,0xfe,0x4f,0x9a } };
static const GUID kCLSID_DMPerformance    = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicGraph  = { 0x2befc277, 0x5497, 0x11d2, { 0xbc,0xcb,0x00,0xa0,0xc9,0x22,0xe6,0xeb } };
static const GUID kCLSID_DP8Server        = { 0xda825e1b, 0x6830, 0x43d7, { 0x83,0x5d,0x0b,0x5a,0xd8,0x29,0x56,0xa2 } };
static const GUID kCLSID_DP8Client        = { 0x743f1dc6, 0x5aba, 0x429f, { 0x8b,0xdf,0xc5,0x4d,0x03,0x25,0x3d,0xc2 } };
static const GUID kCLSID_DP8Peer          = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
static const GUID kCLSID_DP8Address       = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kIID_IDP8Server         = { 0x5102dace, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_IDP8Client         = { 0x5102dacd, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_IDP8Peer           = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_IDP8Address        = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID kTestDpAppGuid          = { 0x14407701, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x07 } };
static const GUID kCLSID_CTaskScheduler   = { 0x148bd52a, 0xa2ab, 0x11ce, { 0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03 } };
static const GUID kCLSID_CTask            = { 0x148bd520, 0xa2ab, 0x11ce, { 0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03 } };
static const GUID kIID_ITaskScheduler     = { 0x148bd527, 0xa2ab, 0x11ce, { 0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03 } };
static const GUID kIID_ITask              = { 0x148bd524, 0xa2ab, 0x11ce, { 0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03 } };
static const GUID kIID_IDebugClient       = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
static const GUID kIID_IDebugSymbols3     = { 0xf02fbecc, 0x50ac, 0x4f36, { 0x9a,0xd9,0xc9,0x75,0xe8,0xf3,0x2f,0xf8 } };
static const GUID kIID_IDebugControl4     = { 0x94e60ce9, 0x9b41, 0x4b19, { 0x9f,0xc0,0x6d,0x9e,0xb3,0x52,0x72,0xb3 } };
static const GUID kIID_IDebugAdvanced     = { 0xf2df5f53, 0x071f, 0x47bd, { 0x9d,0xe6,0x57,0x34,0xc3,0xfe,0xd6,0x89 } };
static const GUID kFuzzAttrKey            = { 0x14408801, 0x2233, 0x4455, { 0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd } };
static const GUID kBalancedPowerGuid      = { 0x381b4222, 0xf694, 0x41f0, { 0x96,0x85,0xff,0x5b,0xb2,0x60,0xdf,0x2e } };
static const GUID kEtlProvGuid            = { 0x14407001, 0x1122, 0x3344, { 0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0x07 } };
static const GUID kTdhProvGuid            = { 0x14407002, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x07 } };

/* ---- Cached Dynamic DLL Handles ---- */

typedef struct {
    HMODULE mfplat, mfplay, wmvcore, msdmo, dmusic32, dplayx, mmdevapi;
    HMODULE msdelta, wimgapi, msi, setupapi, cfgmgr32, virtdisk, cldapi, wofutil;
    HMODULE drvstore, mfperfhelper, gamemode;
    HMODULE wevtapi, tdh, pdh, winspool, dbgeng, dbghelp;
} DynDlls;

static DynDlls g_dll;

static void init_dyn_dlls(void) {
    g_dll.mfplat       = LoadLibraryA("mfplat.dll");
    g_dll.mfplay       = LoadLibraryA("mfplay.dll");
    g_dll.wmvcore      = LoadLibraryA("wmvcore.dll");
    g_dll.msdmo        = LoadLibraryA("msdmo.dll");
    g_dll.dmusic32     = LoadLibraryA("dmusic32.dll");
    g_dll.dplayx       = LoadLibraryA("dplayx.dll");
    g_dll.mmdevapi     = LoadLibraryA("mmdevapi.dll");
    g_dll.msdelta      = LoadLibraryA("msdelta.dll");
    g_dll.wimgapi      = LoadLibraryA("wimgapi.dll");
    g_dll.msi          = LoadLibraryA("msi.dll");
    g_dll.setupapi     = LoadLibraryA("setupapi.dll");
    g_dll.cfgmgr32     = LoadLibraryA("cfgmgr32.dll");
    g_dll.virtdisk     = LoadLibraryA("virtdisk.dll");
    g_dll.cldapi       = LoadLibraryA("cldapi.dll");
    g_dll.wofutil      = LoadLibraryA("wofutil.dll");
    g_dll.drvstore     = LoadLibraryA("drvstore.dll");
    g_dll.mfperfhelper = LoadLibraryA("mfperfhelper.dll");
    g_dll.gamemode     = LoadLibraryA("gamemode.dll");
    g_dll.wevtapi      = LoadLibraryA("wevtapi.dll");
    g_dll.tdh          = LoadLibraryA("tdh.dll");
    g_dll.pdh          = LoadLibraryA("pdh.dll");
    g_dll.winspool     = LoadLibraryA("winspool.drv");
    g_dll.dbgeng       = LoadLibraryA("dbgeng.dll");
    g_dll.dbghelp      = LoadLibraryA("dbghelp.dll");
}

/* ============================================================================
 * Static Deterministic Seed Blobs for Stage 3A (NEVER runtime-generated!)
 * ============================================================================ */

/* Minimal ASF file (Header + FileProperties + ContentDescription("Seed") + Data(16B)) */
static const uint8_t kSeedAsf[] = {
    /* Header Object (30B), total hdr_sz = 30 + 104 + 44 = 178 */
    0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    178,0,0,0,0,0,0,0, 2,0,0,0, 1,2,
    /* File Properties Object (104B) */
    0xA1,0xDC,0xAB,0x8C,0x47,0xA9,0xCF,0x11,0x8E,0xE4,0x00,0xC0,0x0C,0x20,0x53,0x65,
    104,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    244,0,0,0,0,0,0,0, /* File Size = 178 + 66 = 244 */
    0,0,0,0,0,0,0,0,   /* Creation Date */
    1,0,0,0,0,0,0,0,   /* Data Packets Count */
    0x80,0x96,0x98,0x00,0,0,0,0, /* Play Duration */
    0,0,0,0,0,0,0,0,   /* Send Duration */
    0,0,0,0,0,0,0,0,   /* Preroll */
    0,0,0,0,           /* Flags */
    0,4,0,0,           /* Min Packet = 1024 */
    0,4,0,0,           /* Max Packet = 1024 */
    0x00,0xFA,0x00,0x00, /* Max Bitrate = 64000 */
    /* Content Description Object (44B: 24 + 10 + 10 for L"Seed\0") */
    0x33,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    44,0,0,0,0,0,0,0,
    10,0, 0,0, 0,0, 0,0, 0,0,
    'S',0,'e',0,'e',0,'d',0,0,0,
    /* Data Object (50 + 16 = 66B) */
    0x36,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    66,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    1,0,0,0,0,0,0,0, 1,1,
    0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xA0,0xB0,0xC0,0xD0,0xE0,0xF0,0x01
};

/* Minimal RIFF/WAVE PCM 8000Hz 8-bit mono (44 + 32 = 76B) */
static const uint8_t kSeedWav[] = {
    'R','I','F','F', 68,0,0,0, 'W','A','V','E',
    'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1F,0,0, 0x40,0x1F,0,0, 1,0, 8,0,
    'd','a','t','a', 32,0,0,0,
    0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80, 0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80,
    0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80, 0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80
};

/* Minimal legacy 128B+7B PA30 blob (target = "hi", MD5("hi")) */
static const uint8_t kSeedPa30[] = {
    'P','A','3','0', 1,0,0,0, 1,0,0,0,0,0,0,0, 1,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    2,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0x03,0x80,0,0, 16,0,0,0,
    0x49,0xf6,0x8a,0x5c,0x84,0x93,0xec,0x2c,0x0b,0xf4,0x89,0x82,0x1c,0x21,0xfc,0x3b,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,
    1,0,0,0, 0x7A,0x31,0xC9,0x12, /* placeholder CRC patched on static copy if needed */
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0x01, 2,0,0,0, 'h','i'
};

/* Minimal PA19 header blob */
static const uint8_t kSeedPa19[] = {
    'P','A','1','9', 0x00,0x00,0x01,0x00, 0x04,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x10,0x00,0x00,0x00, 't','e','s','t'
};

/* Static <MsiPatch> XML blob for MsiDetermineApplicablePatchesW */
static const char kSeedMsiPatchXml[] =
    "<MsiPatch xmlns=\"http://www.microsoft.com/msi/patch_applicability.xsd\" "
    "SchemaVersion=\"1.0.0.0\" PatchGUID=\"{14407777-1111-4111-8111-111111111111}\" "
    "MinMsiVersion=\"200\">"
    "<TargetProduct MinMsiVersion=\"200\">"
    "<TargetProductCode Validate=\"true\" Exclude=\"false\" List=\"false\">"
    "{14407700-1111-4111-8111-111111111100}</TargetProductCode>"
    "<TargetVersion Validate=\"true\" ComparisonType=\"Equal\" ComparisonFilter=\"MajorMinorUpdate\">"
    "1.0.0</TargetVersion>"
    "</TargetProduct>"
    "<SequenceData><PatchFamily>FuzzFam</PatchFamily><Sequence>1.0.1.0</Sequence></SequenceData>"
    "</MsiPatch>";

/* Static minimal WIM header (208B header + 4B tail) */
static const uint8_t kSeedWim[256] = {
    'M','S','W','I','M',0,0,0,
    208,0,0,0, 0x00,0x0D,0x01,0x00, 0x02,0x00,0x00,0x00,
    0x00,0x80,0x00,0x00,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    1,0, 1,0, 1,0,0,0
};

/* Static minimal VHD footer ("conectix", 512B) */
static const uint8_t kSeedVhd[512] = {
    'c','o','n','e','c','t','i','x',
    0,0,0,2, 0,1,0,0,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0,0,0,0, 'w','i','n',' ', 0,10,0,0, 'W','i','2','k',
    0,0,0,0, 0,0x20,0,0, 0,0,0,0, 0,0x20,0,0,
    0,4,16,63, 0,0,0,2
};

/* Static minimal ETL header blob (256B) */
static const uint8_t kSeedEtl[256] = {
    0x00,0x01,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x02,0x00,0x02,0x00,
    0x00,0x10,0x00,0x00, 0x0A,0x00,0x00,0x00, 0x08,0x00,0x00,0x00, 0x01,0x00,0x00,0x00
};

/* Static minimal EVTX header ("ElfFile\0", 256B) */
static const uint8_t kSeedEvtx[256] = {
    'E','l','f','F','i','l','e',0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    1,0,0,0,0,0,0,0, 128,0,0,0, 1,0, 3,0, 0x00,0x10,0,0
};

/* Static PDH CSV log blob */
static const char kSeedPdhCsv[] =
    "\"(PDH-CSV 4.0)\",\"\\\\HOST\\Memory\\Available Bytes\"\r\n"
    "\"01/01/2026 00:00:00.000\",\"424242\"\r\n"
    "\"01/01/2026 00:00:01.000\",\"848484\"\r\n";

/* Static INF seed (safe: only [Version] & [DefaultInstall] with BitReg on placeholder) */
static const char kSeedInf[] =
    "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=System\r\n"
    "DriverVer=06/15/2024,10.20.30.40\r\n"
    "[DefaultInstall]\r\n"
    "[BadVer]\r\nDriverVer=01/15/2025,1.2.3.4.\r\n";

/* ============================================================================
 * POOL 1: media_av (COM stubs + Stage 1 / Stage 2 / Stage 3A / Stage 3B)
 * ============================================================================ */

/* ---- Fake ID3D11Texture2D for MFCreateStagingSurfaceWrapper ---- */

typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    UINT SampleCount, SampleQuality;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} P8_TEX2D_DESC;

typedef struct P8FakeTex2D P8FakeTex2D;
typedef struct {
    HRESULT (WINAPI *QI)(P8FakeTex2D *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8FakeTex2D *);
    ULONG   (WINAPI *Release)(P8FakeTex2D *);
    void    (WINAPI *GetDevice)(P8FakeTex2D *, void **);
    HRESULT (WINAPI *GetPrivateData)(P8FakeTex2D *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(P8FakeTex2D *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(P8FakeTex2D *, REFGUID, const IUnknown *);
    void    (WINAPI *GetType)(P8FakeTex2D *, UINT *);
    void    (WINAPI *SetEvictionPriority)(P8FakeTex2D *, UINT);
    UINT    (WINAPI *GetEvictionPriority)(P8FakeTex2D *);
    void    (WINAPI *GetDesc)(P8FakeTex2D *, P8_TEX2D_DESC *);
} P8FakeTex2DVtbl;

struct P8FakeTex2D {
    const P8FakeTex2DVtbl *v;
    LONG ref;
    P8_TEX2D_DESC desc;
};

static HRESULT WINAPI ft2d_qi(P8FakeTex2D *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D11Texture2D)) {
        *o = t; InterlockedIncrement(&t->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ft2d_ar(P8FakeTex2D *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI ft2d_rl(P8FakeTex2D *t) { return (ULONG)InterlockedDecrement(&t->ref); }
static void WINAPI ft2d_gdev(P8FakeTex2D *t, void **d) { (void)t; if (d) *d = NULL; }
static HRESULT WINAPI ft2d_gpd(P8FakeTex2D *t, REFGUID g, UINT *s, void *d) { (void)t;(void)g;(void)s;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ft2d_spd(P8FakeTex2D *t, REFGUID g, UINT s, const void *d) { (void)t;(void)g;(void)s;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ft2d_spdi(P8FakeTex2D *t, REFGUID g, const IUnknown *u) { (void)t;(void)g;(void)u; return E_NOTIMPL; }
static void WINAPI ft2d_gty(P8FakeTex2D *t, UINT *ty) { (void)t; if (ty) *ty = 3; }
static void WINAPI ft2d_sep(P8FakeTex2D *t, UINT p) { (void)t;(void)p; }
static UINT WINAPI ft2d_gep(P8FakeTex2D *t) { (void)t; return 0; }
static void WINAPI ft2d_gdesc(P8FakeTex2D *t, P8_TEX2D_DESC *d) { if (d) *d = t->desc; }

static const P8FakeTex2DVtbl g_ft2d_vtbl = {
    ft2d_qi, ft2d_ar, ft2d_rl, ft2d_gdev, ft2d_gpd, ft2d_spd,
    ft2d_spdi, ft2d_gty, ft2d_sep, ft2d_gep, ft2d_gdesc
};

typedef struct P8IMFDXGIBuffer P8IMFDXGIBuffer;
typedef struct {
    HRESULT (WINAPI *QI)(P8IMFDXGIBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8IMFDXGIBuffer *);
    ULONG   (WINAPI *Release)(P8IMFDXGIBuffer *);
    HRESULT (WINAPI *GetResource)(P8IMFDXGIBuffer *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(P8IMFDXGIBuffer *, UINT *);
    HRESULT (WINAPI *GetUnknown)(P8IMFDXGIBuffer *, REFIID, REFIID, void **);
    HRESULT (WINAPI *SetUnknown)(P8IMFDXGIBuffer *, REFIID, IUnknown *);
} P8IMFDXGIBufferVtbl;
struct P8IMFDXGIBuffer { const P8IMFDXGIBufferVtbl *v; };

/* ---- Dummy IPin & IMediaSample for DShow VideoRenderer / SampleGrabber ---- */

typedef struct {
    IPin iface;
    LONG ref;
    IPin *peer;
} P8DummyPin;

static HRESULT WINAPI dpin_qi(IPin *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) {
        *o = t; InterlockedIncrement(&((P8DummyPin *)t)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dpin_ar(IPin *t) { return (ULONG)InterlockedIncrement(&((P8DummyPin *)t)->ref); }
static ULONG WINAPI dpin_rl(IPin *t) { return (ULONG)InterlockedDecrement(&((P8DummyPin *)t)->ref); }
static HRESULT WINAPI dpin_conn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t;(void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI dpin_rconn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t;(void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI dpin_disc(IPin *t) { ((P8DummyPin *)t)->peer = NULL; return S_OK; }
static HRESULT WINAPI dpin_cto(IPin *t, IPin **p) {
    P8DummyPin *d = (P8DummyPin *)t;
    if (!p) return E_POINTER;
    *p = d->peer;
    if (*p) IPin_AddRef(*p);
    return *p ? S_OK : VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI dpin_cmt(IPin *t, AM_MEDIA_TYPE *m) { (void)t;(void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dpin_qpi(IPin *t, PIN_INFO *pi) {
    (void)t; if (!pi) return E_POINTER;
    memset(pi, 0, sizeof(*pi)); pi->dir = PINDIR_OUTPUT; wcscpy(pi->achName, L"Out"); return S_OK;
}
static HRESULT WINAPI dpin_qd(IPin *t, PIN_DIRECTION *d) { (void)t; if (d) *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dpin_qid(IPin *t, LPWSTR *id) { (void)t; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dpin_qa(IPin *t, const AM_MEDIA_TYPE *m) { (void)t;(void)m; return S_OK; }
static HRESULT WINAPI dpin_emt(IPin *t, IEnumMediaTypes **e) { (void)t; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dpin_qic(IPin *t, IPin **p, ULONG *n) { (void)t;(void)p;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI dpin_eos(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dpin_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dpin_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dpin_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t;(void)a;(void)b;(void)r; return S_OK; }

static IPinVtbl g_dpin_vtbl = {
    dpin_qi, dpin_ar, dpin_rl, dpin_conn, dpin_rconn, dpin_disc, dpin_cto, dpin_cmt,
    dpin_qpi, dpin_qd, dpin_qid, dpin_qa, dpin_emt, dpin_qic, dpin_eos, dpin_bf, dpin_ef, dpin_ns
};

typedef struct {
    IMediaSample iface;
    LONG ref;
    BYTE data[32];
    LONG actual;
    REFERENCE_TIME t0, t1;
    BOOL sync;
} P8FakeSample;

static HRESULT WINAPI fs_qi(IMediaSample *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaSample)) {
        *o = t; InterlockedIncrement(&((P8FakeSample *)t)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_ar(IMediaSample *t) { return (ULONG)InterlockedIncrement(&((P8FakeSample *)t)->ref); }
static ULONG WINAPI fs_rl(IMediaSample *t) { return (ULONG)InterlockedDecrement(&((P8FakeSample *)t)->ref); }
static HRESULT WINAPI fs_gp(IMediaSample *t, BYTE **p) { *p = ((P8FakeSample *)t)->data; return S_OK; }
static LONG WINAPI fs_gsz(IMediaSample *t) { (void)t; return 32; }
static HRESULT WINAPI fs_gt(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) {
    P8FakeSample *f = (P8FakeSample *)t; *a = f->t0; *b = f->t1; return S_OK;
}
static HRESULT WINAPI fs_st(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) {
    P8FakeSample *f = (P8FakeSample *)t; if (a) f->t0 = *a; if (b) f->t1 = *b; return S_OK;
}
static HRESULT WINAPI fs_isp(IMediaSample *t) { return ((P8FakeSample *)t)->sync ? S_OK : S_FALSE; }
static HRESULT WINAPI fs_ssp(IMediaSample *t, BOOL v) { ((P8FakeSample *)t)->sync = v; return S_OK; }
static HRESULT WINAPI fs_ipr(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI fs_spr(IMediaSample *t, BOOL v) { (void)t;(void)v; return S_OK; }
static LONG WINAPI fs_gal(IMediaSample *t) { return ((P8FakeSample *)t)->actual; }
static HRESULT WINAPI fs_sal(IMediaSample *t, LONG n) { ((P8FakeSample *)t)->actual = n; return S_OK; }
static HRESULT WINAPI fs_gmt(IMediaSample *t, AM_MEDIA_TYPE **m) { (void)t; *m = NULL; return S_FALSE; }
static HRESULT WINAPI fs_smt(IMediaSample *t, AM_MEDIA_TYPE *m) { (void)t;(void)m; return S_OK; }
static HRESULT WINAPI fs_id(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI fs_sd(IMediaSample *t, BOOL v) { (void)t;(void)v; return S_OK; }
static HRESULT WINAPI fs_gm(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t;(void)a;(void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI fs_sm(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t;(void)a;(void)b; return S_OK; }

static IMediaSampleVtbl g_fs_vtbl = {
    fs_qi, fs_ar, fs_rl, fs_gp, fs_gsz, fs_gt, fs_st, fs_isp, fs_ssp,
    fs_ipr, fs_spr, fs_gal, fs_sal, fs_gmt, fs_smt, fs_id, fs_sd, fs_gm, fs_sm
};

typedef struct P8ISampleGrabber P8ISampleGrabber;
typedef struct {
    HRESULT (WINAPI *QI)(P8ISampleGrabber *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8ISampleGrabber *);
    ULONG   (WINAPI *Release)(P8ISampleGrabber *);
    HRESULT (WINAPI *SetOneShot)(P8ISampleGrabber *, BOOL);
    HRESULT (WINAPI *SetMediaType)(P8ISampleGrabber *, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetConnectedMediaType)(P8ISampleGrabber *, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetBufferSamples)(P8ISampleGrabber *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(P8ISampleGrabber *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(P8ISampleGrabber *, IMediaSample **);
    HRESULT (WINAPI *SetCallback)(P8ISampleGrabber *, void *, LONG);
} P8ISampleGrabberVtbl;
struct P8ISampleGrabber { const P8ISampleGrabberVtbl *v; };

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    REFERENCE_TIME AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} P8_VIH;

/* ---- IEnumDMO, IDirectMusicGraph, EmulatedDMusicPort, IMFMediaEngineNotify ---- */

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, DWORD, GUID *, WCHAR **, DWORD *);
    HRESULT (WINAPI *Skip)(void *, DWORD);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} P8IEnumDMOVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *StampPMsg)(void *, void *);
    HRESULT (WINAPI *InsertTool)(void *, void *, DWORD *, DWORD, LONG);
    HRESULT (WINAPI *GetTool)(void *, DWORD, void **);
    HRESULT (WINAPI *RemoveTool)(void *, void *);
} P8IDMGraphVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *PlayBuffer)(void *, void *);
    HRESULT (WINAPI *SetReadNotificationHandle)(void *, HANDLE);
    HRESULT (WINAPI *Read)(void *, void *);
    HRESULT (WINAPI *DownloadInstrument)(void *, void *, void **, void *, DWORD);
    HRESULT (WINAPI *UnloadInstrument)(void *, void *);
    HRESULT (WINAPI *GetLatencyClock)(void *, IReferenceClock **);
    HRESULT (WINAPI *GetRunningStats)(void *, void *);
    HRESULT (WINAPI *Compact)(void *);
    HRESULT (WINAPI *GetCaps)(void *, void *);
    HRESULT (WINAPI *DeviceIoControl)(void *, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *);
    HRESULT (WINAPI *SetNumChannelGroups)(void *, DWORD);
    HRESULT (WINAPI *GetNumChannelGroups)(void *, DWORD *);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *SetChannelPriority)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetChannelPriority)(void *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *SetDirectSound)(void *, void *, void *);
    HRESULT (WINAPI *GetFormat)(void *, WAVEFORMATEX *, DWORD *, DWORD *);
} P8DMPortVtbl;

typedef struct {
    IMFMediaEngineNotify iface;
    LONG ref;
} P8EngineNotify;

static HRESULT WINAPI en_qi(IMFMediaEngineNotify *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEngineNotify)) {
        *o = t; InterlockedIncrement(&((P8EngineNotify *)t)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI en_ar(IMFMediaEngineNotify *t) { return (ULONG)InterlockedIncrement(&((P8EngineNotify *)t)->ref); }
static ULONG WINAPI en_rl(IMFMediaEngineNotify *t) {
    LONG r = InterlockedDecrement(&((P8EngineNotify *)t)->ref);
    if (r == 0) free(t);
    return (ULONG)r;
}
static HRESULT WINAPI en_ev(IMFMediaEngineNotify *t, DWORD ev, DWORD_PTR p1, DWORD p2) {
    (void)t;(void)ev;(void)p1;(void)p2; return S_OK;
}
static IMFMediaEngineNotifyVtbl g_en_vtbl = { en_qi, en_ar, en_rl, en_ev };

/* ---- WASAPI Process Loopback Completion Handler ---- */

typedef struct { DWORD TargetProcessId; DWORD ProcessLoopbackMode; } P8_LOOPBACK_PARAMS;
typedef struct { DWORD ActivationType; P8_LOOPBACK_PARAMS Params; } P8_ACT_PARAMS;

typedef struct {
    IActivateAudioInterfaceCompletionHandler iface;
    LONG ref;
    HANDLE done;
    HRESULT res;
    IUnknown *unk;
} P8LoopHandler;

static HRESULT STDMETHODCALLTYPE lh_qi(IActivateAudioInterfaceCompletionHandler *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActivateAudioInterfaceCompletionHandler) ||
        IsEqualIID(r, &IID_IAgileObject)) {
        *o = t; InterlockedIncrement(&((P8LoopHandler *)t)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE lh_ar(IActivateAudioInterfaceCompletionHandler *t) { return (ULONG)InterlockedIncrement(&((P8LoopHandler *)t)->ref); }
static ULONG STDMETHODCALLTYPE lh_rl(IActivateAudioInterfaceCompletionHandler *t) {
    P8LoopHandler *h = (P8LoopHandler *)t;
    LONG r = InterlockedDecrement(&h->ref);
    if (r == 0) {
        IUnknown *u = (IUnknown *)InterlockedExchangePointer((PVOID *)&h->unk, NULL);
        if (u) IUnknown_Release(u);
        if (h->done) CloseHandle(h->done);
        free(h);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE lh_comp(IActivateAudioInterfaceCompletionHandler *t, IActivateAudioInterfaceAsyncOperation *op) {
    P8LoopHandler *h = (P8LoopHandler *)t;
    IUnknown *u = NULL;
    IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, &h->res, &u);
    IUnknown *prev = (IUnknown *)InterlockedExchangePointer((PVOID *)&h->unk, u);
    if (prev) IUnknown_Release(prev);
    SetEvent(h->done);
    return S_OK;
}
static IActivateAudioInterfaceCompletionHandlerVtbl g_lh_vtbl = { lh_qi, lh_ar, lh_rl, lh_comp };

static HRESULT call_process_loopback(PROPVARIANT *pv, REFIID iid, int *has_unk) {
    if (has_unk) *has_unk = 0;
    if (!g_dll.mmdevapi) return E_FAIL;
    typedef HRESULT (WINAPI *aaia_t)(LPCWSTR, REFIID, PROPVARIANT *, IActivateAudioInterfaceCompletionHandler *, IActivateAudioInterfaceAsyncOperation **);
    aaia_t fn = (aaia_t)(void *)GetProcAddress(g_dll.mmdevapi, "ActivateAudioInterfaceAsync");
    if (!fn) return E_FAIL;
    P8LoopHandler *h = (P8LoopHandler *)calloc(1, sizeof(*h));
    if (!h) return E_OUTOFMEMORY;
    h->iface.lpVtbl = &g_lh_vtbl;
    h->ref = 1;
    h->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    h->res = E_FAIL;
    if (!h->done) { free(h); return E_OUTOFMEMORY; }
    IActivateAudioInterfaceAsyncOperation *op = NULL;
    HRESULT hr = fn(L"VAD\\Process_Loopback", iid, pv, &h->iface, &op);
    if (FAILED(hr) || !op) {
        IActivateAudioInterfaceCompletionHandler_Release(&h->iface);
        return hr;
    }
    DWORD wr = WaitForSingleObject(h->done, 2000);
    HRESULT res = (wr == WAIT_OBJECT_0) ? h->res : E_FAIL;
    IUnknown *u = (IUnknown *)InterlockedExchangePointer((PVOID *)&h->unk, NULL);
    if (u) {
        if (has_unk) *has_unk = 1;
        IUnknown_Release(u);
    }
    IActivateAudioInterfaceAsyncOperation_Release(op);
    IActivateAudioInterfaceCompletionHandler_Release(&h->iface);
    return res;
}

/* ---- DirectPlay8 minimal vtables & callback ---- */

typedef struct { DWORD dwBufferSize; BYTE *pBufferData; } P8_DPN_BUF;
typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers;
    WCHAR *pwszSessionName, *pwszPassword;
    void *pvReservedData; DWORD dwReservedDataSize;
    void *pvApplicationReservedData; DWORD dwApplicationReservedDataSize;
} P8_DPN_APP_DESC;
typedef struct { DWORD dwSize, hAsyncOp; void *pvUserContext; HRESULT hResultCode; void *pvReply; DWORD dwReplySize; DWORD dpnidLocal; } P8_DPN_CONN_COMP;
typedef struct { DWORD dwSize, dpnidSender; void *pvPlayerContext; BYTE *pReceiveData; DWORD dwReceiveDataSize; DWORD hBufferHandle; } P8_DPN_RECV;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumHosts)(void *, void *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *Send)(void *, const P8_DPN_BUF *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetCliInfo)(void *, const void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSrvInfo)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSrvAddr)(void *, void **, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
    HRESULT (WINAPI *ReturnBuffer)(void *, DWORD, DWORD);
} P8DP8ClientVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetSrvInfo)(void *, const void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetCliInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetCliAddr)(void *, DWORD, void **, DWORD);
    HRESULT (WINAPI *GetLocalHostAddrs)(void *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *SetAppDesc)(void *, const void *, DWORD);
    HRESULT (WINAPI *Host)(void *, const void *, void **, DWORD, const void *, const void *, void *, DWORD);
    HRESULT (WINAPI *SendTo)(void *, DWORD, const P8_DPN_BUF *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CreateGroup)(void *, const void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *DestroyGroup)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *AddP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *RemP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetGrpInfo)(void *, DWORD, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetGrpInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumPG)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumGM)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
} P8DP8ServerVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SendTo)(void *, DWORD, const P8_DPN_BUF *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *Host)(void *, const void *, void **, DWORD, const void *, const void *, void *, DWORD);
    HRESULT (WINAPI *GetAppDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetAppDesc)(void *, const void *, DWORD);
    HRESULT (WINAPI *CreateGroup)(void *, const void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *DestroyGroup)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *AddP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *RemP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetGrpInfo)(void *, DWORD, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetGrpInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumPG)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumGM)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *SetPeerInfo)(void *, const void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetPeerInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetPeerAddr)(void *, DWORD, void **, DWORD);
    HRESULT (WINAPI *GetLocalHostAddrs)(void *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
} P8DP8PeerVtbl;

typedef struct {
    int conn_ok;
    int recv_cnt;
    uint64_t recv_hash;
    DWORD local_id;
} P8Dp8Ctx;

static HRESULT WINAPI p8_dp8_cb(void *uctx, DWORD msgid, void *msg) {
    P8Dp8Ctx *c = (P8Dp8Ctx *)uctx;
    if (!c || !msg) return S_OK;
    if (msgid == 0xFFFF0005u) {
        P8_DPN_CONN_COMP *cc = (P8_DPN_CONN_COMP *)msg;
        if (cc->hResultCode == S_OK) {
            c->conn_ok++;
            c->local_id = cc->dpnidLocal;
        }
    } else if (msgid == 0xFFFF0015u) {
        P8_DPN_RECV *r = (P8_DPN_RECV *)msg;
        c->recv_cnt++;
        if (r->pReceiveData && r->dwReceiveDataSize)
            c->recv_hash ^= sf_hash_bytes(r->pReceiveData, r->dwReceiveDataSize);
    }
    return S_OK;
}

/* ---- GenericDmoMft (IMFTransform) ---- */

typedef struct { DWORD id; void *pSample; DWORD dwStatus; void *pEvents; } P8_MFT_OUT_BUF;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad0[5];
    HRESULT (WINAPI *GetAttributes)(void *, IMFAttributes **);
    void   *pad1[15];
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, IMFSample *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, P8_MFT_OUT_BUF *, DWORD *);
} P8MftVtbl;

/* ---- Lightweight 1-shot loopback HTTP server for MFSourceResolver ---- */

typedef struct {
    SOCKET lsock;
    HANDLE ready;
    USHORT port;
} P8HttpOnce;

static DWORD WINAPI p8_http_once_proc(void *arg) {
    P8HttpOnce *ctx = (P8HttpOnce *)arg;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    ctx->lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ctx->lsock == INVALID_SOCKET) { SetEvent(ctx->ready); return 0; }
    int slen = (int)sizeof(sa);
    if (bind(ctx->lsock, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        getsockname(ctx->lsock, (struct sockaddr *)&sa, &slen) != 0 ||
        listen(ctx->lsock, 2) != 0) {
        closesocket(ctx->lsock);
        ctx->lsock = INVALID_SOCKET;
        SetEvent(ctx->ready);
        return 0;
    }
    ctx->port = ntohs(sa.sin_port);
    SetEvent(ctx->ready);

    fd_set rfds;
    struct timeval tv = { 0, 500000 }; /* 500ms cap */
    FD_ZERO(&rfds);
    FD_SET(ctx->lsock, &rfds);
    if (select(0, &rfds, NULL, NULL, &tv) > 0) {
        SOCKET c = accept(ctx->lsock, NULL, NULL);
        if (c != INVALID_SOCKET) {
            DWORD rto = 500;
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
            char req[512];
            int r = recv(c, req, sizeof(req) - 1, 0);
            if (r > 0) {
                char hdr[256];
                int hlen = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\n"
                    "Content-Length: %u\r\nConnection: close\r\n\r\n",
                    (unsigned)sizeof(kSeedWav));
                send(c, hdr, hlen, 0);
                send(c, (const char *)kSeedWav, (int)sizeof(kSeedWav), 0);
            }
            closesocket(c);
        }
    }
    closesocket(ctx->lsock);
    return 0;
}

/* ---- Dummy IMFSampleGrabberSinkCallback for MF_TOPOLOGY_TEE_NODE ---- */

typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
} P8GrabCb;

static HRESULT WINAPI sgcb_qi(IMFSampleGrabberSinkCallback *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFClockStateSink) ||
        IsEqualIID(r, &IID_IMFSampleGrabberSinkCallback)) {
        *o = t; InterlockedIncrement(&((P8GrabCb *)t)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sgcb_ar(IMFSampleGrabberSinkCallback *t) { return (ULONG)InterlockedIncrement(&((P8GrabCb *)t)->ref); }
static ULONG WINAPI sgcb_rl(IMFSampleGrabberSinkCallback *t) { return (ULONG)InterlockedDecrement(&((P8GrabCb *)t)->ref); }
static HRESULT WINAPI sgcb_start(IMFSampleGrabberSinkCallback *t, MFTIME a, LONGLONG b) { (void)t;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI sgcb_stop(IMFSampleGrabberSinkCallback *t, MFTIME a) { (void)t;(void)a; return S_OK; }
static HRESULT WINAPI sgcb_pause(IMFSampleGrabberSinkCallback *t, MFTIME a) { (void)t;(void)a; return S_OK; }
static HRESULT WINAPI sgcb_restart(IMFSampleGrabberSinkCallback *t, MFTIME a) { (void)t;(void)a; return S_OK; }
static HRESULT WINAPI sgcb_rate(IMFSampleGrabberSinkCallback *t, MFTIME a, float r) { (void)t;(void)a;(void)r; return S_OK; }
static HRESULT WINAPI sgcb_setclk(IMFSampleGrabberSinkCallback *t, IMFPresentationClock *c) { (void)t;(void)c; return S_OK; }
static HRESULT WINAPI sgcb_proc(IMFSampleGrabberSinkCallback *t, REFGUID m, DWORD f, LONGLONG ts, LONGLONG d, const BYTE *b, DWORD sz) {
    (void)t;(void)m;(void)f;(void)ts;(void)d;(void)b;(void)sz; return S_OK;
}
static HRESULT WINAPI sgcb_shut(IMFSampleGrabberSinkCallback *t) { (void)t; return S_OK; }

static IMFSampleGrabberSinkCallbackVtbl g_sgcb_vtbl = {
    sgcb_qi, sgcb_ar, sgcb_rl, sgcb_start, sgcb_stop, sgcb_pause, sgcb_restart, sgcb_rate,
    sgcb_setclk, sgcb_proc, sgcb_shut
};

static void media_av_stage1(sf_config_t *cfg) {
    const char *P = "media_av";
    uint32_t step = 0;

    /* 1. mf_ext: MFCreateWICDecoderProxy, MFCreateStagingSurfaceWrapper, MFWrapSocket */
    if (g_dll.mfplat) {
        typedef HRESULT (WINAPI *fn_wic_t)(void *, void *, void *, void *, void *, void **);
        typedef HRESULT (WINAPI *fn_stg_t)(void *, void *, void **);
        typedef HRESULT (WINAPI *fn_ws_t)(void *, void *, void *, void *, void *, void *, void **);
        fn_wic_t pWic = (fn_wic_t)(void *)GetProcAddress(g_dll.mfplat, "MFCreateWICDecoderProxy");
        fn_stg_t pStg = (fn_stg_t)(void *)GetProcAddress(g_dll.mfplat, "MFCreateStagingSurfaceWrapper");
        fn_ws_t  pWs  = (fn_ws_t)(void *)GetProcAddress(g_dll.mfplat, "MFWrapSocket");

        sf_set_ctx(cfg, P, 0, step, "mf_wic_proxy");
        if (pWic) {
            volatile HRESULT hr0 = E_FAIL, hr1 = E_FAIL;
            DWORD exc_mf = 0;
            IUnknown * volatile px = NULL;
            SF_TRY { hr0 = pWic(NULL, NULL, NULL, NULL, NULL, NULL); } SF_CATCH(exc_mf) { hr0 = (HRESULT)exc_mf; } SF_TRY_END;
            SF_TRY { hr1 = pWic(NULL, NULL, NULL, NULL, NULL, (void **)&px); } SF_CATCH(exc_mf) { hr1 = (HRESULT)exc_mf; px = NULL; } SF_TRY_END;
            int qi_ok = 0;
            if (SUCCEEDED(hr1) && px) {
                IUnknown *fac = NULL;
                qi_ok = (IUnknown_QueryInterface(px, &kIID_IWICImagingFactory, (void **)&fac) == S_OK && fac != NULL);
                if (fac) IUnknown_Release(fac);
                IUnknown_Release(px);
            }
            sf_log_step(cfg, P, 0, step++, "mf_wic_proxy", (int64_t)(uint32_t)hr1, 0,
                        "null=0x%08lx,qi=%d", (unsigned long)(uint32_t)hr0, qi_ok);
        } else {
            sf_log_step(cfg, P, 0, step++, "mf_wic_proxy", -1, 0, "no_export");
        }

        sf_set_ctx(cfg, P, 0, step, "mf_staging_wrap");
        if (pStg) {
            volatile HRESULT hr0 = E_FAIL, hr1 = E_FAIL, hr2 = E_FAIL;
            DWORD exc_st = 0;
            void * volatile outp = NULL;
            SF_TRY { hr0 = pStg(NULL, NULL, NULL); } SF_CATCH(exc_st) { hr0 = (HRESULT)exc_st; } SF_TRY_END;
            SF_TRY { hr1 = pStg(NULL, NULL, (void **)&outp); } SF_CATCH(exc_st) { hr1 = (HRESULT)exc_st; } SF_TRY_END;
            P8FakeTex2D tex;
            memset(&tex, 0, sizeof(tex));
            tex.v = &g_ft2d_vtbl; tex.ref = 1;
            tex.desc.Width = 16; tex.desc.Height = 8; tex.desc.MipLevels = 1; tex.desc.ArraySize = 1;
            tex.desc.Format = 87; tex.desc.Usage = 3;
            IMFMediaBuffer * volatile mb = NULL;
            SF_TRY { hr2 = pStg(&tex, NULL, (void **)&mb); } SF_CATCH(exc_st) { hr2 = (HRESULT)exc_st; mb = NULL; } SF_TRY_END;
            DWORD maxl = 0; int dx_ok = 0;
            if (SUCCEEDED(hr2) && mb) {
                IMFMediaBuffer_GetMaxLength(mb, &maxl);
                P8IMFDXGIBuffer *dx = NULL;
                if (IMFMediaBuffer_QueryInterface(mb, &kIID_IMFDXGIBuffer, (void **)&dx) == S_OK && dx) {
                    void *res = NULL;
                    if (dx->v->GetResource(dx, &kIID_ID3D11Texture2D, &res) == S_OK && res) {
                        dx_ok = (res == &tex);
                        ((IUnknown *)res)->lpVtbl->Release((IUnknown *)res);
                    }
                    dx->v->Release(dx);
                }
                IMFMediaBuffer_Release(mb);
            }
            sf_log_step(cfg, P, 0, step++, "mf_staging_wrap", (int64_t)(uint32_t)hr2, 0,
                        "n0=0x%08lx,n1=0x%08lx,ml=%lu,dx=%d,ref=%ld",
                        (unsigned long)(uint32_t)hr0, (unsigned long)(uint32_t)hr1,
                        (unsigned long)maxl, dx_ok, (long)tex.ref);
        } else {
            sf_log_step(cfg, P, 0, step++, "mf_staging_wrap", -1, 0, "no_export");
        }

        sf_set_ctx(cfg, P, 0, step, "mf_wrap_socket");
        if (pWs) {
            volatile HRESULT hr0 = E_FAIL, hr1 = E_FAIL, hr2 = E_FAIL;
            DWORD exc_ws = 0;
            void * volatile outp = NULL;
            SF_TRY { hr0 = pWs(NULL, NULL, NULL, NULL, NULL, NULL, NULL); } SF_CATCH(exc_ws) { hr0 = (HRESULT)exc_ws; } SF_TRY_END;
            SF_TRY { hr1 = pWs((void *)(uintptr_t)INVALID_SOCKET, NULL, NULL, NULL, NULL, NULL, (void **)&outp); } SF_CATCH(exc_ws) { hr1 = (HRESULT)exc_ws; } SF_TRY_END;
            int io_ok = 0, qi_ok = 0;
            SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = 0;
            int slen = (int)sizeof(sa);
            if (srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                getsockname(srv, (struct sockaddr *)&sa, &slen) == 0 && listen(srv, 1) == 0) {
                SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (cli != INVALID_SOCKET) {
                    if (connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                        SOCKET acc = accept(srv, NULL, NULL);
                        if (acc != INVALID_SOCKET) {
                            IMFByteStream * volatile bs = NULL;
                            SF_TRY { hr2 = pWs((void *)(uintptr_t)cli, NULL, NULL, NULL, NULL, NULL, (void **)&bs); } SF_CATCH(exc_ws) { hr2 = (HRESULT)exc_ws; bs = NULL; } SF_TRY_END;
                            if (SUCCEEDED(hr2) && bs) {
                                ULONG wr = 0, rd = 0;
                                const char msg[] = "P8S7_WRAP!";
                                char pbuf[16] = {0}; BYTE rbuf[16] = {0};
                                if (IMFByteStream_Write(bs, (const BYTE *)msg, 10, &wr) == S_OK && wr == 10 &&
                                    recv(acc, pbuf, 10, 0) == 10 && memcmp(pbuf, msg, 10) == 0) {
                                    send(acc, "REPLY_P8", 8, 0);
                                    if (IMFByteStream_Read(bs, rbuf, 8, &rd) == S_OK && rd == 8 &&
                                        memcmp(rbuf, "REPLY_P8", 8) == 0)
                                        io_ok = 1;
                                }
                                IUnknown *pl = NULL;
                                if (IMFByteStream_QueryInterface(bs, &kIID_IMFNetProxyLocator, (void **)&pl) == S_OK && pl) {
                                    qi_ok = 1;
                                    IUnknown_Release(pl);
                                }
                                IMFByteStream_Close(bs);
                                IMFByteStream_Release(bs);
                            }
                            closesocket(acc);
                        }
                    }
                    closesocket(cli);
                }
            }
            if (srv != INVALID_SOCKET) closesocket(srv);
            sf_log_step(cfg, P, 0, step++, "mf_wrap_socket", (int64_t)(uint32_t)hr2, 0,
                        "n0=0x%08lx,bad=0x%08lx,io=%d,qi=%d",
                        (unsigned long)(uint32_t)hr0, (unsigned long)(uint32_t)hr1, io_ok, qi_ok);
        } else {
            sf_log_step(cfg, P, 0, step++, "mf_wrap_socket", -1, 0, "no_export");
        }
    }

    /* 2. mfdxgi: MFCreateDXGIDeviceManager & MFCreateDXGISurfaceBuffer boundary probes */
    {
        sf_set_ctx(cfg, P, 0, step, "mfdxgi_params");
        UINT tok = 0;
        IMFDXGIDeviceManager *dm = NULL;
        HRESULT hr0 = MFCreateDXGIDeviceManager(&tok, &dm);
        volatile HRESULT hr_null = E_FAIL, hr_sb0 = E_FAIL, hr_sb1 = E_FAIL;
        DWORD exc_dx = 0;
        IMFMediaBuffer *mb = NULL;
        SF_TRY { hr_null = MFCreateDXGIDeviceManager(NULL, NULL); } SF_CATCH(exc_dx) { hr_null = (HRESULT)exc_dx; } SF_TRY_END;
        SF_TRY { hr_sb0 = MFCreateDXGISurfaceBuffer(&kIID_ID3D11Texture2D, NULL, 0, FALSE, &mb); } SF_CATCH(exc_dx) { hr_sb0 = (HRESULT)exc_dx; } SF_TRY_END;
        SF_TRY { hr_sb1 = MFCreateDXGISurfaceBuffer(&GUID_NULL, NULL, 0, FALSE, NULL); } SF_CATCH(exc_dx) { hr_sb1 = (HRESULT)exc_dx; } SF_TRY_END;
        if (dm) IMFDXGIDeviceManager_Release(dm);
        sf_log_step(cfg, P, 0, step++, "mfdxgi_params", (int64_t)(uint32_t)hr0, 0,
                    "null=0x%08lx,sb0=0x%08lx,sb1=0x%08lx",
                    (unsigned long)(uint32_t)hr_null, (unsigned long)(uint32_t)hr_sb0,
                    (unsigned long)(uint32_t)hr_sb1);
    }

    /* 3. mfsinks: IMFActivate::DetachObject (AudioRenderer + SampleGrabber) */
    {
        sf_set_ctx(cfg, P, 0, step, "mfsink_detach");
        HRESULT hr_ar_det = E_FAIL, hr_ar_ch = E_FAIL;
        IMFActivate *aact = NULL;
        if (SUCCEEDED(MFCreateAudioRendererActivate(&aact)) && aact) {
            IMFMediaSink *as1 = NULL;
            if (SUCCEEDED(IMFActivate_ActivateObject(aact, &IID_IMFMediaSink, (void **)&as1)) && as1) {
                hr_ar_det = IMFActivate_DetachObject(aact);
                DWORD ach = 0;
                hr_ar_ch = IMFMediaSink_GetCharacteristics(as1, &ach);
                IMFMediaSink_Shutdown(as1);
                IMFMediaSink_Release(as1);
            }
            IMFActivate_ShutdownObject(aact);
            IMFActivate_Release(aact);
        }
        IMFMediaType *mt = NULL;
        IMFActivate *act = NULL;
        P8GrabCb gcb = { { &g_sgcb_vtbl }, 1 };
        HRESULT hr_det = E_FAIL, hr_ch = E_FAIL;
        if (SUCCEEDED(MFCreateMediaType(&mt)) && mt) {
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            if (SUCCEEDED(MFCreateSampleGrabberSinkActivate(mt, &gcb.iface, &act)) && act) {
                IMFMediaSink *s1 = NULL;
                if (SUCCEEDED(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&s1)) && s1) {
                    hr_det = IMFActivate_DetachObject(act);
                    DWORD ch = 0;
                    hr_ch = IMFMediaSink_GetCharacteristics(s1, &ch);
                    IMFMediaSink_Shutdown(s1);
                    IMFMediaSink_Release(s1);
                }
                IMFActivate_ShutdownObject(act);
                IMFActivate_Release(act);
            }
            IMFMediaType_Release(mt);
        }
        sf_log_step(cfg, P, 0, step++, "mfsink_detach", (int64_t)(uint32_t)hr_ar_det, 0,
                    "ach=0x%08lx,sg=0x%08lx,ch=0x%08lx", (unsigned long)(uint32_t)hr_ar_ch,
                    (unsigned long)(uint32_t)hr_det, (unsigned long)(uint32_t)hr_ch);
    }

    /* 4. msdmo: IEnumDMO::Clone & DMORegister boundary probes */
    {
        sf_set_ctx(cfg, P, 0, step, "msdmo_enum_clone");
        HRESULT hr_en = E_FAIL, hr_cl = E_FAIL, hr_reg0 = E_FAIL, hr_reg1 = E_FAIL;
        if (g_dll.msdmo) {
            typedef HRESULT (WINAPI *dmo_enum_t)(const GUID *, DWORD, DWORD, const void *, DWORD, const void *, void **);
            typedef HRESULT (WINAPI *dmo_reg_t)(LPCWSTR, REFCLSID, REFGUID, DWORD, DWORD, const void *, DWORD, const void *);
            dmo_enum_t pEnum = (dmo_enum_t)(void *)GetProcAddress(g_dll.msdmo, "DMOEnum");
            dmo_reg_t  pReg  = (dmo_reg_t)(void *)GetProcAddress(g_dll.msdmo, "DMORegister");
            if (pEnum) {
                void *en = NULL;
                hr_en = pEnum(&GUID_NULL, 0, 0, NULL, 0, NULL, &en);
                if (SUCCEEDED(hr_en) && en) {
                    const P8IEnumDMOVtbl *ev = *(const P8IEnumDMOVtbl **)en;
                    void *cl = NULL;
                    hr_cl = ev->Clone(en, &cl);
                    if (cl) ((IUnknown *)cl)->lpVtbl->Release((IUnknown *)cl);
                    ev->Release(en);
                }
            }
            if (pReg) {
                volatile HRESULT r0_v = E_FAIL, r1_v = E_FAIL;
                DWORD exc_rg = 0;
                SF_TRY { r0_v = pReg(NULL, &kIID_ISampleGrabber, &GUID_NULL, 0, 0, NULL, 0, NULL); } SF_CATCH(exc_rg) { r0_v = (HRESULT)exc_rg; } SF_TRY_END;
                SF_TRY { r1_v = pReg(NULL, &kIID_ISampleGrabber, &kIID_ISampleGrabber, 0, 0, NULL, 0, NULL); } SF_CATCH(exc_rg) { r1_v = (HRESULT)exc_rg; } SF_TRY_END;
                hr_reg0 = r0_v;
                hr_reg1 = r1_v;
            }
        }
        sf_log_step(cfg, P, 0, step++, "msdmo_enum_clone", (int64_t)(uint32_t)hr_cl, 0,
                    "en=0x%08lx,r0=0x%08lx,r1=0x%08lx", (unsigned long)(uint32_t)hr_en,
                    (unsigned long)(uint32_t)hr_reg0, (unsigned long)(uint32_t)hr_reg1);
    }

    /* 5. qedit: ISampleGrabber::GetCurrentSample before & after Receive */
    {
        sf_set_ctx(cfg, P, 0, step, "qedit_grabber");
        HRESULT hr_pre = E_FAIL, hr_post = E_FAIL;
        uint64_t h_data = 0;
        IBaseFilter *gf = NULL;
        if (CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&gf) == S_OK && gf) {
            P8ISampleGrabber *sg = NULL;
            if (IBaseFilter_QueryInterface(gf, &kIID_ISampleGrabber, (void **)&sg) == S_OK && sg) {
                sg->v->SetBufferSamples(sg, TRUE);
                IMediaSample *cur = NULL;
                hr_pre = sg->v->GetCurrentSample(sg, &cur);
                if (cur) { IMediaSample_Release(cur); cur = NULL; }
                IPin *inpin = NULL;
                if (IBaseFilter_FindPin(gf, L"In", &inpin) == S_OK && inpin) {
                    IMemInputPin *mip = NULL;
                    if (IPin_QueryInterface(inpin, &IID_IMemInputPin, (void **)&mip) == S_OK && mip) {
                        P8FakeSample fs;
                        memset(&fs, 0, sizeof(fs));
                        fs.iface.lpVtbl = &g_fs_vtbl; fs.ref = 1;
                        memcpy(fs.data, "P8S7GRAB1234", 12); fs.actual = 12;
                        fs.t0 = 10000; fs.t1 = 20000; fs.sync = TRUE;
                        if (IMemInputPin_Receive(mip, &fs.iface) == S_OK) {
                            memset(fs.data, 0xAA, 12);
                            hr_post = sg->v->GetCurrentSample(sg, &cur);
                            if (SUCCEEDED(hr_post) && cur) {
                                BYTE *p = NULL;
                                LONG al = IMediaSample_GetActualDataLength(cur);
                                if (IMediaSample_GetPointer(cur, &p) == S_OK && p && al > 0)
                                    h_data = sf_hash_bytes(p, (size_t)al);
                                IMediaSample_Release(cur);
                            }
                        }
                        IMemInputPin_Release(mip);
                    }
                    IPin_Release(inpin);
                }
                sg->v->Release(sg);
            }
            IBaseFilter_Release(gf);
        }
        sf_log_step(cfg, P, 0, step++, "qedit_grabber", (int64_t)(uint32_t)hr_post, 0,
                    "pre=0x%08lx,h=%016llx", (unsigned long)(uint32_t)hr_pre,
                    (unsigned long long)h_data);
    }

    /* 6. dshow_render: VideoWindow::get/put_FullScreenMode (unconnected + connected) */
    {
        sf_set_ctx(cfg, P, 0, step, "dshow_fullscreen");
        const GUID *rcls[3] = { &kCLSID_VideoRenderer, &kCLSID_VMR7, &kCLSID_VMR9 };
        for (int i = 0; i < 3; i++) {
            IBaseFilter *f = NULL;
            HRESULT hr_c = CoCreateInstance(rcls[i], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
            HRESULT hr_gn = E_FAIL, hr_gv = E_FAIL, hr_p0 = E_FAIL, hr_conn = E_FAIL, hr_tog = E_FAIL;
            if (SUCCEEDED(hr_c) && f) {
                IVideoWindow *vw = NULL;
                if (IBaseFilter_QueryInterface(f, &IID_IVideoWindow, (void **)&vw) == S_OK && vw) {
                    LONG v = 99;
                    {
                        volatile HRESULT gn_v = E_FAIL;
                        DWORD exc_vw = 0;
                        SF_TRY { gn_v = IVideoWindow_get_FullScreenMode(vw, NULL); } SF_CATCH(exc_vw) { gn_v = (HRESULT)exc_vw; } SF_TRY_END;
                        hr_gn = gn_v;
                    }
                    hr_gv = IVideoWindow_get_FullScreenMode(vw, &v);
                    hr_p0 = IVideoWindow_put_FullScreenMode(vw, 0);
                    if (i == 0) {
                        IEnumPins *ep = NULL; IPin *inpin = NULL;
                        if (SUCCEEDED(IBaseFilter_EnumPins(f, &ep)) && ep) {
                            IEnumPins_Next(ep, 1, &inpin, NULL);
                            IEnumPins_Release(ep);
                        }
                        if (inpin) {
                            P8DummyPin dp = { { &g_dpin_vtbl }, 1, inpin };
                            P8_VIH vih; memset(&vih, 0, sizeof(vih));
                            vih.rcSource.right = vih.rcTarget.right = 64;
                            vih.rcSource.bottom = vih.rcTarget.bottom = 48;
                            vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                            vih.bmiHeader.biWidth = 64; vih.bmiHeader.biHeight = 48;
                            vih.bmiHeader.biPlanes = 1; vih.bmiHeader.biBitCount = 32;
                            vih.bmiHeader.biSizeImage = 64 * 48 * 4;
                            AM_MEDIA_TYPE mt; memset(&mt, 0, sizeof(mt));
                            mt.majortype = kMEDIATYPE_Video_loc; mt.subtype = kMEDIASUBTYPE_RGB32_loc;
                            mt.bFixedSizeSamples = TRUE; mt.lSampleSize = 64 * 48 * 4;
                            mt.formattype = kFORMAT_VideoInfo_loc; mt.cbFormat = sizeof(vih); mt.pbFormat = (BYTE *)&vih;
                            hr_conn = IPin_ReceiveConnection(inpin, &dp.iface, &mt);
                            if (SUCCEEDED(hr_conn)) {
                                hr_tog = IVideoWindow_put_FullScreenMode(vw, 7);
                                IVideoWindow_put_FullScreenMode(vw, OATRUE);
                                IVideoWindow_put_FullScreenMode(vw, OAFALSE);
                                IPin_Disconnect(inpin);
                            }
                            IPin_Release(inpin);
                        }
                    }
                    IVideoWindow_Release(vw);
                }
                IBaseFilter_Release(f);
            }
            sf_log_step(cfg, P, 0, step++, "dshow_fullscreen", (int64_t)(uint32_t)hr_c, 0,
                        "i=%d,gn=0x%08lx,gv=0x%08lx,p0=0x%08lx,cn=0x%08lx,tg=0x%08lx",
                        i, (unsigned long)(uint32_t)hr_gn, (unsigned long)(uint32_t)hr_gv,
                        (unsigned long)(uint32_t)hr_p0, (unsigned long)(uint32_t)hr_conn,
                        (unsigned long)(uint32_t)hr_tog);
        }
    }

    /* 7. winmm_wave & audio: waveOutGet/SetPitch & PlaybackRate */
    {
        sf_set_ctx(cfg, P, 0, step, "winmm_pitch_rate");
        DWORD val = 0;
        MMRESULT r_null_gp = waveOutGetPitch(NULL, &val);
        MMRESULT r_null_sp = waveOutSetPitch(NULL, 0x10000);
        MMRESULT r_null_gr = waveOutGetPlaybackRate(NULL, &val);
        MMRESULT r_null_sr = waveOutSetPlaybackRate(NULL, 0x10000);
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
        HWAVEOUT hwo = NULL;
        MMRESULT r_open = waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
        MMRESULT r_gp = MMSYSERR_NODRIVER, r_sp = MMSYSERR_NODRIVER;
        MMRESULT r_gr = MMSYSERR_NODRIVER, r_sr = MMSYSERR_NODRIVER;
        if (r_open == MMSYSERR_NOERROR && hwo) {
            r_gp = waveOutGetPitch(hwo, &val);
            r_sp = waveOutSetPitch(hwo, 0x10000);
            r_gr = waveOutGetPlaybackRate(hwo, &val);
            r_sr = waveOutSetPlaybackRate(hwo, 0x10000);
            waveOutClose(hwo);
        }
        sf_log_step(cfg, P, 0, step++, "winmm_pitch_rate", (int64_t)r_open, 0,
                    "n=%u/%u/%u/%u,d=%u/%u/%u/%u",
                    (unsigned)r_null_gp, (unsigned)r_null_sp, (unsigned)r_null_gr, (unsigned)r_null_sr,
                    (unsigned)r_gp, (unsigned)r_sp, (unsigned)r_gr, (unsigned)r_sr);
    }

    /* 8. dmusic & mm_drivers: perf_graph_* & IReferenceClock::AdviseTime/Periodic */
    {
        sf_set_ctx(cfg, P, 0, step, "dmusic_graph_clk");
        HRESULT hr_st = E_FAIL, hr_in = E_FAIL, hr_gt = E_FAIL, hr_rm = E_FAIL;
        void *perf = NULL;
        if (CoCreateInstance(&kCLSID_DMPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicGraph, &perf) == S_OK && perf) {
            const P8IDMGraphVtbl *gv = *(const P8IDMGraphVtbl **)perf;
            void *tool = NULL;
            hr_st = gv->StampPMsg(perf, NULL);
            hr_in = gv->InsertTool(perf, NULL, NULL, 0, 0);
            hr_gt = gv->GetTool(perf, 0, &tool);
            hr_rm = gv->RemoveTool(perf, NULL);
            gv->Release(perf);
        }
        HRESULT hr_at = E_FAIL, hr_ap = E_FAIL, hr_un = E_FAIL;
        if (g_dll.dmusic32) {
            typedef HRESULT (WINAPI *cp_t)(void *, void *, void **);
            cp_t pCP = (cp_t)(void *)GetProcAddress(g_dll.dmusic32, "CreateCDirectMusicEmulatePort");
            if (pCP) {
                DWORD desc[16] = { sizeof(desc) };
                void *port = NULL;
                if (pCP(desc, NULL, &port) == S_OK && port) {
                    const P8DMPortVtbl *pv = *(const P8DMPortVtbl **)port;
                    IReferenceClock *clk = NULL;
                    if (pv->GetLatencyClock(port, &clk) == S_OK && clk) {
                        DWORD_PTR cookie = 0;
                        hr_at = IReferenceClock_AdviseTime(clk, 100000, 0, (HEVENT)0, &cookie);
                        hr_ap = IReferenceClock_AdvisePeriodic(clk, 100000, 10000, (HSEMAPHORE)0, &cookie);
                        hr_un = IReferenceClock_Unadvise(clk, cookie);
                        IReferenceClock_Release(clk);
                    }
                    pv->Release(port);
                }
            }
        }
        sf_log_step(cfg, P, 0, step++, "dmusic_graph_clk", (int64_t)(uint32_t)hr_st, 0,
                    "in=0x%08lx,gt=0x%08lx,rm=0x%08lx,at=0x%08lx,ap=0x%08lx,un=0x%08lx",
                    (unsigned long)(uint32_t)hr_in, (unsigned long)(uint32_t)hr_gt,
                    (unsigned long)(uint32_t)hr_rm, (unsigned long)(uint32_t)hr_at,
                    (unsigned long)(uint32_t)hr_ap, (unsigned long)(uint32_t)hr_un);
    }

    /* 9. mmdevapi: ActivateAudioInterfaceAsync(VAD\Process_Loopback) param validation */
    {
        sf_set_ctx(cfg, P, 0, step, "wasapi_loopback");
        int u0 = 0, u1 = 0, u2 = 0, u3 = 0;
        HRESULT hr0 = call_process_loopback(NULL, &IID_IAudioClient, &u0);
        P8_ACT_PARAMS bad_ap = { 1, { GetCurrentProcessId(), 99 } };
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        pv.vt = VT_BLOB; pv.blob.cbSize = sizeof(bad_ap); pv.blob.pBlobData = (BYTE *)&bad_ap;
        HRESULT hr1 = call_process_loopback(&pv, &IID_IAudioClient, &u1);
        P8_ACT_PARAMS ok_ap = { 1, { GetCurrentProcessId(), 0 } };
        pv.blob.cbSize = sizeof(ok_ap); pv.blob.pBlobData = (BYTE *)&ok_ap;
        HRESULT hr2 = call_process_loopback(&pv, &IID_IAudioClient, &u2);
        HRESULT hr3 = call_process_loopback(&pv, &IID_IMMDevice, &u3);
        sf_log_step(cfg, P, 0, step++, "wasapi_loopback", (int64_t)(uint32_t)hr2, 0,
                    "n=0x%08lx,bm=0x%08lx,bi=0x%08lx,u=%d",
                    (unsigned long)(uint32_t)hr0, (unsigned long)(uint32_t)hr1,
                    (unsigned long)(uint32_t)hr3, u2);
    }

    /* 10. mfplay, mfengine, wmvcore, winmm_mci, media_mv2_dlls edge probes */
    {
        sf_set_ctx(cfg, P, 0, step, "mfplay_neg_rate");
        HRESULT hr_neg = E_FAIL, hr_oor = E_FAIL, hr_zero = E_FAIL;
        if (g_dll.mfplay) {
            typedef HRESULT (WINAPI *mfp_c_t)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
            mfp_c_t pC = (mfp_c_t)(void *)GetProcAddress(g_dll.mfplay, "MFPCreateMediaPlayer");
            void *pl = NULL;
            if (pC && pC(NULL, FALSE, 0, NULL, NULL, &pl) == S_OK && pl) {
                void **vt = *(void ***)pl;
                hr_neg  = ((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -1.0f);
                hr_oor  = ((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -9.0f);
                hr_zero = ((HRESULT (WINAPI *)(void *, float))vt[10])(pl, 0.0f);
                ((HRESULT (WINAPI *)(void *))vt[38])(pl);
                ((ULONG (WINAPI *)(void *))vt[2])(pl);
            }
        }
        sf_log_step(cfg, P, 0, step++, "mfplay_neg_rate", (int64_t)(uint32_t)hr_neg, 0,
                    "oor=0x%08lx,z=0x%08lx", (unsigned long)(uint32_t)hr_oor,
                    (unsigned long)(uint32_t)hr_zero);

        sf_set_ctx(cfg, P, 0, step, "wmvcore_profile_ed");
        HRESULT hr_pbad = E_FAIL, hr_enull = E_FAIL, hr_efl = E_FAIL;
        if (g_dll.wmvcore) {
            typedef HRESULT (WINAPI *pm_t)(IWMProfileManager **);
            typedef HRESULT (WINAPI *ed_t)(IWMMetadataEditor **);
            pm_t pPM = (pm_t)(void *)GetProcAddress(g_dll.wmvcore, "WMCreateProfileManager");
            ed_t pEd = (ed_t)(void *)GetProcAddress(g_dll.wmvcore, "WMCreateEditor");
            IWMProfileManager *pm = NULL;
            if (pPM && pPM(&pm) == S_OK && pm) {
                IWMProfile *pr = NULL;
                hr_pbad = IWMProfileManager_CreateEmptyProfile(pm, (WMT_VERSION)0x12345, &pr);
                if (pr) IWMProfile_Release(pr);
                IWMProfileManager_Release(pm);
            }
            IWMMetadataEditor *ed = NULL;
            if (pEd && pEd(&ed) == S_OK && ed) {
                hr_enull = IWMMetadataEditor_Open(ed, NULL);
                hr_efl   = IWMMetadataEditor_Flush(ed);
                IWMMetadataEditor_Close(ed);
                IWMMetadataEditor_Release(ed);
            }
        }
        sf_log_step(cfg, P, 0, step++, "wmvcore_profile_ed", (int64_t)(uint32_t)hr_pbad, 0,
                    "en=0x%08lx,fl=0x%08lx", (unsigned long)(uint32_t)hr_enull,
                    (unsigned long)(uint32_t)hr_efl);

        sf_set_ctx(cfg, P, 0, step, "mci_and_mv2_probes");
        char mci_ret[64] = {0};
        MCIERROR mci_bad = mciSendStringA("open no_such_p8s7_xyz.wav alias p8bad", mci_ret, sizeof(mci_ret), NULL);
        int perf_has = 0;
        if (g_dll.mfperfhelper) {
            if (GetProcAddress(g_dll.mfperfhelper, MAKEINTRESOURCEA(1)))  perf_has |= 1;
            if (GetProcAddress(g_dll.mfperfhelper, MAKEINTRESOURCEA(42))) perf_has |= 2;
        }
        HRESULT hr_gm0 = E_FAIL, hr_gm1 = E_FAIL;
        if (g_dll.gamemode) {
            typedef HRESULT (WINAPI *her_t)(BOOL *);
            typedef HRESULT (WINAPI *gec_t)(ULONG *);
            her_t pHer = (her_t)(void *)GetProcAddress(g_dll.gamemode, "HasExpandedResources");
            gec_t pGec = (gec_t)(void *)GetProcAddress(g_dll.gamemode, "GetExpandedResourceExclusiveCpuCount");
            if (pHer) { BOOL has = TRUE; hr_gm0 = pHer(&has); }
            if (pGec) { ULONG cnt = 99; hr_gm1 = pGec(&cnt); }
        }
        HRESULT hr_dpl = E_FAIL;
        if (g_dll.dplayx) {
            typedef HRESULT (WINAPI *dplc_t)(const GUID *, void **, void *, void *, DWORD);
            dplc_t pDPLC = (dplc_t)(void *)GetProcAddress(g_dll.dplayx, "DirectPlayLobbyCreateW");
            void *dpl = NULL;
            if (pDPLC && pDPLC(NULL, &dpl, NULL, NULL, 0) == S_OK && dpl) {
                typedef HRESULT (WINAPI *runapp_t)(void *, DWORD, DWORD *, void *, HANDLE);
                void **lvt = *(void ***)dpl;
                struct { DWORD sz, fl; void *sd, *pn; GUID sp; void *ad; DWORD adsz; } dpc;
                memset(&dpc, 0, sizeof(dpc));
                dpc.sz = (DWORD)(sizeof(dpc) - sizeof(void *));
                DWORD app_id = 0;
                hr_dpl = ((runapp_t)lvt[10])(dpl, 0, &app_id, &dpc, NULL);
                ((IUnknown *)dpl)->lpVtbl->Release((IUnknown *)dpl);
            }
        }
        sf_log_step(cfg, P, 0, step++, "mci_and_mv2_probes", (int64_t)(mci_bad != 0), 0,
                    "ph=%d,gm=0x%08lx/0x%08lx,dpl=0x%08lx", perf_has,
                    (unsigned long)(uint32_t)hr_gm0, (unsigned long)(uint32_t)hr_gm1,
                    (unsigned long)(uint32_t)hr_dpl);
    }
}

static void media_av_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "media_av";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0xA11CE001ULL);

    WCHAR asf_path[MAX_PATH], wav_path[MAX_PATH];
    _snwprintf(asf_path, MAX_PATH, L"%ls\\m_s%llu.asf", g_tmp_root, (unsigned long long)seed);
    _snwprintf(wav_path, MAX_PATH, L"%ls\\m_s%llu.wav", g_tmp_root, (unsigned long long)seed);
    write_file_w(asf_path, kSeedAsf, (DWORD)sizeof(kSeedAsf));
    write_file_w(wav_path, kSeedWav, (DWORD)sizeof(kSeedWav));

    /* Stateful objects per seed */
    IMFMediaEngineEx *me_ex = NULL;
    IMFMediaEngine   *me    = NULL;
    int me_winless = 0;
    void *mft = NULL;
    IMFTopology *topo = NULL;
    void *dp_srv = NULL, *dp_cli = NULL, *dp_a = NULL;
    P8Dp8Ctx sst = {0}, cst = {0};
    int dp_connected = 0;

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 8u;
        uint32_t arg1 = sf_rng_u32(&r);
        uint32_t arg2 = sf_rng_u32(&r);

        if (op == 0) {
            /* MFEngine windowless swapchain lifecycle */
            sf_set_ctx(cfg, P, seed, step, "mfengine_winless");
            HRESULT hr = S_OK;
            int got_h = 0;
            if (!me) {
                IMFMediaEngineClassFactory *cf = NULL;
                hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IMFMediaEngineClassFactory, (void **)&cf);
                if (SUCCEEDED(hr) && cf) {
                    IMFAttributes *at = NULL;
                    if (SUCCEEDED(MFCreateAttributes(&at, 2)) && at) {
                        P8EngineNotify *noti = (P8EngineNotify *)calloc(1, sizeof(*noti));
                        if (noti) {
                            noti->iface.lpVtbl = &g_en_vtbl; noti->ref = 1;
                            IMFAttributes_SetUnknown(at, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&noti->iface);
                            hr = IMFMediaEngineClassFactory_CreateInstance(cf, 0, at, &me);
                            if (SUCCEEDED(hr) && me)
                                IMFMediaEngine_QueryInterface(me, &IID_IMFMediaEngineEx, (void **)&me_ex);
                            IMFMediaEngineNotify_Release(&noti->iface);
                        }
                        IMFAttributes_Release(at);
                    }
                    IMFMediaEngineClassFactory_Release(cf);
                }
            } else if (me_ex) {
                if ((arg1 & 3u) == 0) {
                    me_winless = !me_winless;
                    hr = IMFMediaEngineEx_EnableWindowlessSwapchainMode(me_ex, me_winless ? TRUE : FALSE);
                } else if ((arg1 & 3u) == 1) {
                    HANDLE h = NULL;
                    hr = IMFMediaEngineEx_GetVideoSwapchainHandle(me_ex, &h);
                    if (SUCCEEDED(hr) && h) { got_h = 1; CloseHandle(h); }
                } else {
                    BSTR bs = SysAllocString(L"audio/wav");
                    MF_MEDIA_ENGINE_CANPLAY ans = MF_MEDIA_ENGINE_CANPLAY_NOT_SUPPORTED;
                    hr = IMFMediaEngine_CanPlayType(me, bs, &ans);
                    SysFreeString(bs);
                    got_h = (int)ans;
                }
            }
            sf_log_step(cfg, P, seed, step, "mfengine_winless", (int64_t)(uint32_t)hr, 0,
                        "wl=%d,g=%d", me_winless, got_h);
        } else if (op == 1) {
            /* MF_TOPOLOGY_TEE_NODE build/mutate/clear */
            sf_set_ctx(cfg, P, seed, step, "mf_topo_tee");
            HRESULT hr = S_OK;
            WORD ncnt = 0;
            if (!topo) {
                hr = MFCreateTopology(&topo);
                if (SUCCEEDED(hr) && topo) {
                    IMFTopologyNode *ns = NULL, *nt = NULL, *no0 = NULL, *no1 = NULL;
                    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &ns);
                    MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &nt);
                    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &no0);
                    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &no1);
                    if (ns && nt && no0 && no1) {
                        IMFTopology_AddNode(topo, ns);
                        IMFTopology_AddNode(topo, nt);
                        IMFTopology_AddNode(topo, no0);
                        IMFTopology_AddNode(topo, no1);
                        IMFTopologyNode_ConnectOutput(ns, 0, nt, 0);
                        IMFTopologyNode_ConnectOutput(nt, 0, no0, 0);
                        IMFTopologyNode_ConnectOutput(nt, 1, no1, 0);
                    }
                    if (ns) IMFTopologyNode_Release(ns);
                    if (nt) IMFTopologyNode_Release(nt);
                    if (no0) IMFTopologyNode_Release(no0);
                    if (no1) IMFTopologyNode_Release(no1);
                    IMFTopology_GetNodeCount(topo, &ncnt);
                }
            } else {
                hr = IMFTopology_Clear(topo);
                IMFTopology_GetNodeCount(topo, &ncnt);
                IMFTopology_Release(topo);
                topo = NULL;
            }
            sf_log_step(cfg, P, seed, step, "mf_topo_tee", (int64_t)(uint32_t)hr, 0, "n=%u", (unsigned)ncnt);
        } else if (op == 2) {
            /* IWMMetadataEditor ASF tag edit + Flush + re-open verify */
            sf_set_ctx(cfg, P, seed, step, "wmv_asf_flush");
            HRESULT hr = E_FAIL;
            uint64_t h_val = 0;
            if (g_dll.wmvcore) {
                typedef HRESULT (WINAPI *ed_t)(IWMMetadataEditor **);
                ed_t pEd = (ed_t)(void *)GetProcAddress(g_dll.wmvcore, "WMCreateEditor");
                IWMMetadataEditor *ed = NULL;
                if (pEd && pEd(&ed) == S_OK && ed) {
                    hr = IWMMetadataEditor_Open(ed, asf_path);
                    if (SUCCEEDED(hr)) {
                        IWMHeaderInfo3 *hi = NULL;
                        if (IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo3, (void **)&hi) == S_OK && hi) {
                            WCHAR title[32];
                            _snwprintf(title, 32, L"Tag_%u", (unsigned)(arg1 & 0xFFFFu));
                            IWMHeaderInfo3_SetAttribute(hi, 0, L"Title", WMT_TYPE_STRING,
                                (const BYTE *)title, (WORD)((wcslen(title) + 1) * sizeof(WCHAR)));
                            DWORD trk = (arg2 & 0xFFu) + 1u;
                            IWMHeaderInfo3_SetAttribute(hi, 0, L"WM/TrackNumber", WMT_TYPE_DWORD,
                                (const BYTE *)&trk, sizeof(trk));
                            IWMHeaderInfo3_Release(hi);
                        }
                        hr = IWMMetadataEditor_Flush(ed);
                        IWMMetadataEditor_Close(ed);
                    }
                    IWMMetadataEditor_Release(ed);
                }
                if (SUCCEEDED(hr) && pEd && pEd(&ed) == S_OK && ed) {
                    if (SUCCEEDED(IWMMetadataEditor_Open(ed, asf_path))) {
                        IWMHeaderInfo3 *hi = NULL;
                        if (IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo3, (void **)&hi) == S_OK && hi) {
                            WCHAR outv[64] = {0}; WORD st = 0, cb = sizeof(outv); WMT_ATTR_DATATYPE dt = 0;
                            if (IWMHeaderInfo3_GetAttributeByName(hi, &st, L"Title", &dt, (BYTE *)outv, &cb) == S_OK)
                                h_val = sf_hash_bytes(outv, cb);
                            IWMHeaderInfo3_Release(hi);
                        }
                        IWMMetadataEditor_Close(ed);
                    }
                    IWMMetadataEditor_Release(ed);
                }
            }
            sf_log_step(cfg, P, seed, step, "wmv_asf_flush", (int64_t)(uint32_t)hr, 0,
                        "h=%016llx", (unsigned long long)h_val);
        } else if (op == 3) {
            /* GenericDmoMft (IMFTransform) ProcessInput -> ProcessOutput */
            sf_set_ctx(cfg, P, seed, step, "dmo_mft_step");
            HRESULT hr = S_OK;
            uint64_t oh = 0;
            if (!mft) {
                hr = CoCreateInstance(&kCLSID_CColorControlDmo, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_IMFTransform_loc, &mft);
            }
            if (mft) {
                const P8MftVtbl *mv = *(const P8MftVtbl **)mft;
                IMFAttributes *ma = NULL;
                if (mv->GetAttributes(mft, &ma) == S_OK && ma) {
                    IMFAttributes_SetUINT32(ma, &kFuzzAttrKey, arg1 & 0xFFFFu);
                    IMFAttributes_Release(ma);
                }
                IMFSample *ins = NULL, *outs = NULL;
                IMFMediaBuffer *inb = NULL, *outb = NULL;
                if (SUCCEEDED(MFCreateSample(&ins)) && SUCCEEDED(MFCreateMemoryBuffer(32, &inb)) &&
                    SUCCEEDED(MFCreateSample(&outs)) && SUCCEEDED(MFCreateMemoryBuffer(32, &outb))) {
                    BYTE *p = NULL;
                    if (IMFMediaBuffer_Lock(inb, &p, NULL, NULL) == S_OK && p) {
                        wr32_le(p, arg1); wr32_le(p + 4, arg2);
                        IMFMediaBuffer_Unlock(inb);
                        IMFMediaBuffer_SetCurrentLength(inb, 8);
                    }
                    IMFSample_AddBuffer(ins, inb);
                    IMFSample_SetSampleTime(ins, 10000);
                    IMFSample_AddBuffer(outs, outb);
                    hr = mv->ProcessInput(mft, 0, ins, 0);
                    if (SUCCEEDED(hr)) {
                        P8_MFT_OUT_BUF odb = { 0, outs, 0, NULL };
                        DWORD st = 0;
                        hr = mv->ProcessOutput(mft, 0, 1, &odb, &st);
                        if (SUCCEEDED(hr)) {
                            BYTE *optr = NULL; DWORD olen = 0;
                            if (IMFMediaBuffer_Lock(outb, &optr, NULL, &olen) == S_OK && optr) {
                                oh = sf_hash_bytes(optr, olen);
                                IMFMediaBuffer_Unlock(outb);
                            }
                        }
                    }
                }
                if (inb) IMFMediaBuffer_Release(inb);
                if (ins) IMFSample_Release(ins);
                if (outb) IMFMediaBuffer_Release(outb);
                if (outs) IMFSample_Release(outs);
            }
            sf_log_step(cfg, P, seed, step, "dmo_mft_step", (int64_t)(uint32_t)hr, 0,
                        "h=%016llx", (unsigned long long)oh);
        } else if (op == 4) {
            /* DPlay8 loopback Server/Client Connect + Send */
            sf_set_ctx(cfg, P, seed, step, "dp8_loopback");
            HRESULT hr = S_OK;
            if (!dp_srv) {
                hr = CoCreateInstance(&kCLSID_DP8Server, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Server, &dp_srv);
                if (SUCCEEDED(hr) && dp_srv) {
                    CoCreateInstance(&kCLSID_DP8Client, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Client, &dp_cli);
                    CoCreateInstance(&kCLSID_DP8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Address, &dp_a);
                    if (dp_cli && dp_a) {
                        const P8DP8ServerVtbl *sv = *(const P8DP8ServerVtbl **)dp_srv;
                        const P8DP8ClientVtbl *cv = *(const P8DP8ClientVtbl **)dp_cli;
                        sv->Initialize(dp_srv, &sst, (void *)p8_dp8_cb, 0);
                        cv->Initialize(dp_cli, &cst, (void *)p8_dp8_cb, 0);
                        P8_DPN_APP_DESC desc; memset(&desc, 0, sizeof(desc));
                        desc.dwSize = sizeof(desc); desc.guidApplication = kTestDpAppGuid;
                        void *devs[1] = { dp_a };
                        if (sv->Host(dp_srv, &desc, devs, 1, NULL, NULL, NULL, 0) == S_OK) {
                            DWORD aop = 0;
                            hr = cv->Connect(dp_cli, &desc, dp_a, dp_a, NULL, NULL, NULL, 0, NULL, &aop, 0x80000000u);
                            if (hr == S_OK) dp_connected = 1;
                        }
                    }
                }
            } else if (dp_connected && dp_cli) {
                const P8DP8ClientVtbl *cv = *(const P8DP8ClientVtbl **)dp_cli;
                BYTE payload[8]; wr32_le(payload, arg1); wr32_le(payload + 4, arg2);
                P8_DPN_BUF bd = { 8, payload };
                DWORD sop = 0;
                hr = cv->Send(dp_cli, &bd, 1, 0, NULL, &sop, 0x80000000u /* DPNSEND_SYNC */);
            }
            sf_log_step(cfg, P, seed, step, "dp8_loopback", (int64_t)(uint32_t)hr, 0,
                        "c=%d,rc=%d,h=%016llx", dp_connected, sst.recv_cnt,
                        (unsigned long long)sst.recv_hash);
        } else if (op == 5) {
            /* MFSourceResolver loopback HTTP (once per seed on step < 8) or local file */
            sf_set_ctx(cfg, P, seed, step, "mf_source_resolve");
            IMFSourceResolver *sr = NULL;
            HRESULT hr = MFCreateSourceResolver(&sr);
            MF_OBJECT_TYPE obj_type = MF_OBJECT_INVALID;
            if (SUCCEEDED(hr) && sr) {
                IUnknown *obj = NULL;
                if ((arg1 & 3u) == 0 && step < 8) {
                    P8HttpOnce hctx;
                    memset(&hctx, 0, sizeof(hctx));
                    hctx.lsock = INVALID_SOCKET;
                    hctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
                    HANDLE th = CreateThread(NULL, 0, p8_http_once_proc, &hctx, 0, NULL);
                    if (th) {
                        WaitForSingleObject(hctx.ready, 1000);
                        if (hctx.port != 0) {
                            WCHAR url[64];
                            _snwprintf(url, 64, L"http://127.0.0.1:%u/test.wav", (unsigned)hctx.port);
                            hr = IMFSourceResolver_CreateObjectFromURL(sr, url, MF_RESOLUTION_BYTESTREAM, NULL, &obj_type, &obj);
                        }
                        WaitForSingleObject(th, INFINITE);
                        CloseHandle(th);
                    }
                    CloseHandle(hctx.ready);
                } else {
                    hr = IMFSourceResolver_CreateObjectFromURL(sr, wav_path, MF_RESOLUTION_BYTESTREAM, NULL, &obj_type, &obj);
                }
                if (obj) IUnknown_Release(obj);
                IMFSourceResolver_Release(sr);
            }
            sf_log_step(cfg, P, seed, step, "mf_source_resolve", (int64_t)(uint32_t)hr, 0,
                        "ot=%lu", (unsigned long)obj_type);
        } else if (op == 6) {
            /* MFPlay reverse/forward rate probe */
            sf_set_ctx(cfg, P, seed, step, "mfplay_rate");
            HRESULT hr = E_FAIL;
            if (g_dll.mfplay) {
                typedef HRESULT (WINAPI *mfp_c_t)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
                mfp_c_t pC = (mfp_c_t)(void *)GetProcAddress(g_dll.mfplay, "MFPCreateMediaPlayer");
                void *pl = NULL;
                if (pC && pC(NULL, FALSE, 0, NULL, NULL, &pl) == S_OK && pl) {
                    void **vt = *(void ***)pl;
                    static const float kRates[4] = { -2.0f, -1.0f, 0.0f, 2.0f };
                    hr = ((HRESULT (WINAPI *)(void *, float))vt[10])(pl, kRates[arg1 & 3u]);
                    ((HRESULT (WINAPI *)(void *))vt[38])(pl);
                    ((ULONG (WINAPI *)(void *))vt[2])(pl);
                }
            }
            sf_log_step(cfg, P, seed, step, "mfplay_rate", (int64_t)(uint32_t)hr, 0,
                        "ri=%u", (unsigned)(arg1 & 3u));
        } else {
            /* DShow FilterGraph + SampleGrabber add/find/remove */
            sf_set_ctx(cfg, P, seed, step, "dshow_graph");
            IGraphBuilder *gb = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                          &IID_IGraphBuilder, (void **)&gb);
            HRESULT hr_add = E_FAIL;
            if (SUCCEEDED(hr) && gb) {
                IBaseFilter *sgf = NULL;
                if (CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER,
                                     &IID_IBaseFilter, (void **)&sgf) == S_OK && sgf) {
                    hr_add = IGraphBuilder_AddFilter(gb, sgf, L"Grab");
                    IGraphBuilder_RemoveFilter(gb, sgf);
                    IBaseFilter_Release(sgf);
                }
                IGraphBuilder_Release(gb);
            }
            sf_log_step(cfg, P, seed, step, "dshow_graph", (int64_t)(uint32_t)hr_add, 0,
                        "gb=0x%08lx", (unsigned long)(uint32_t)hr);
        }
    }

    if (dp_cli) {
        (*(const P8DP8ClientVtbl **)dp_cli)->Close(dp_cli, 0);
        ((IUnknown *)dp_cli)->lpVtbl->Release((IUnknown *)dp_cli);
    }
    if (dp_srv) {
        (*(const P8DP8ServerVtbl **)dp_srv)->Close(dp_srv, 0);
        ((IUnknown *)dp_srv)->lpVtbl->Release((IUnknown *)dp_srv);
    }
    if (dp_a) ((IUnknown *)dp_a)->lpVtbl->Release((IUnknown *)dp_a);
    if (mft) ((IUnknown *)mft)->lpVtbl->Release((IUnknown *)mft);
    if (topo) IMFTopology_Release(topo);
    if (me_ex) IMFMediaEngineEx_Release(me_ex);
    if (me) { IMFMediaEngine_Shutdown(me); IMFMediaEngine_Release(me); }
    DeleteFileW(asf_path);
    DeleteFileW(wav_path);
}

static void media_av_stage3a(sf_config_t *cfg) {
    const char *P = "media_av";
    uint32_t step = 0;
    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A010001ULL);

        /* Mutate static ASF blob -> IWMMetadataEditor::Open */
        uint8_t asf[512];
        memcpy(asf, kSeedAsf, sizeof(kSeedAsf));
        size_t alen = sf_mutate_blob(&r, asf, sizeof(kSeedAsf), sizeof(asf));
        WCHAR ap[MAX_PATH];
        _snwprintf(ap, MAX_PATH, L"%ls\\m3_%llu.asf", g_tmp_root, (unsigned long long)seed);
        write_file_w(ap, asf, (DWORD)alen);

        sf_set_ctx(cfg, P, seed, step, "blob_asf");
        volatile HRESULT hr_asf = E_FAIL;
        volatile DWORD seh_asf = 0;
        if (g_dll.wmvcore) {
            typedef HRESULT (WINAPI *ed_t)(IWMMetadataEditor **);
            ed_t pEd = (ed_t)(void *)GetProcAddress(g_dll.wmvcore, "WMCreateEditor");
            if (pEd) {
                SF_TRY {
                    IWMMetadataEditor *ed = NULL;
                    if (pEd(&ed) == S_OK && ed) {
                        hr_asf = IWMMetadataEditor_Open(ed, ap);
                        if (SUCCEEDED(hr_asf)) IWMMetadataEditor_Close(ed);
                        IWMMetadataEditor_Release(ed);
                    }
                } SF_CATCH(seh_asf) {
                } SF_TRY_END;
            }
        }
        DeleteFileW(ap);
        sf_log_step(cfg, P, seed, step++, "blob_asf", (int64_t)(uint32_t)hr_asf, 0,
                    "len=%u,seh=0x%08lx", (unsigned)alen, (unsigned long)seh_asf);

        /* Mutate static WAV blob -> MFCreateFile + MFSourceResolver::CreateObjectFromByteStream */
        uint8_t wav[256];
        memcpy(wav, kSeedWav, sizeof(kSeedWav));
        size_t wlen = sf_mutate_blob(&r, wav, sizeof(kSeedWav), sizeof(wav));
        WCHAR wp[MAX_PATH];
        _snwprintf(wp, MAX_PATH, L"%ls\\m3_%llu.wav", g_tmp_root, (unsigned long long)seed);
        write_file_w(wp, wav, (DWORD)wlen);

        sf_set_ctx(cfg, P, seed, step, "blob_wav_mf");
        volatile HRESULT hr_wav = E_FAIL;
        volatile DWORD seh_wav = 0;
        SF_TRY {
            IMFByteStream *bs = NULL;
            HRESULT hrf = MFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, 0, wp, &bs);
            if (SUCCEEDED(hrf) && bs) {
                IMFSourceResolver *sr = NULL;
                if (SUCCEEDED(MFCreateSourceResolver(&sr)) && sr) {
                    MF_OBJECT_TYPE ot = MF_OBJECT_INVALID; IUnknown *obj = NULL;
                    hr_wav = IMFSourceResolver_CreateObjectFromByteStream(sr, bs, wp, MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &obj);
                    if (obj) IUnknown_Release(obj);
                    IMFSourceResolver_Release(sr);
                }
                IMFByteStream_Close(bs);
                IMFByteStream_Release(bs);
            } else {
                hr_wav = hrf;
            }
        } SF_CATCH(seh_wav) {
        } SF_TRY_END;
        DeleteFileW(wp);
        sf_log_step(cfg, P, seed, step++, "blob_wav_mf", (int64_t)(uint32_t)hr_wav, 0,
                    "len=%u,seh=0x%08lx", (unsigned)wlen, (unsigned long)seh_wav);
    }
}

static DWORD WINAPI media_mt_worker(void *arg) {
    DWORD tid_idx = (DWORD)(uintptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD start = GetTickCount();
    while ((DWORD)(GetTickCount() - start) < 150u) {
        if ((tid_idx & 1u) == 0) {
            void *mft = NULL;
            if (CoCreateInstance(&kCLSID_CColorControlDmo, NULL, CLSCTX_INPROC_SERVER,
                                 &kIID_IMFTransform_loc, &mft) == S_OK && mft) {
                const P8MftVtbl *mv = *(const P8MftVtbl **)mft;
                IMFSample *s = NULL; IMFMediaBuffer *b = NULL;
                if (SUCCEEDED(MFCreateSample(&s)) && SUCCEEDED(MFCreateMemoryBuffer(16, &b))) {
                    IMFSample_AddBuffer(s, b);
                    mv->ProcessInput(mft, 0, s, 0);
                }
                if (b) IMFMediaBuffer_Release(b);
                if (s) IMFSample_Release(s);
                ((IUnknown *)mft)->lpVtbl->Release((IUnknown *)mft);
            } else {
                Sleep(1);
            }
        } else {
            void *p1 = NULL, *p2 = NULL, *ad = NULL;
            if (CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &p1) == S_OK &&
                CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &p2) == S_OK &&
                CoCreateInstance(&kCLSID_DP8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Address, &ad) == S_OK) {
                const P8DP8PeerVtbl *v1 = *(const P8DP8PeerVtbl **)p1;
                const P8DP8PeerVtbl *v2 = *(const P8DP8PeerVtbl **)p2;
                P8Dp8Ctx c1 = {0}, c2 = {0};
                v1->Initialize(p1, &c1, (void *)p8_dp8_cb, 0);
                v2->Initialize(p2, &c2, (void *)p8_dp8_cb, 0);
                P8_DPN_APP_DESC desc; memset(&desc, 0, sizeof(desc));
                desc.dwSize = sizeof(desc); desc.guidApplication = kTestDpAppGuid;
                desc.guidApplication.Data1 += tid_idx;
                void *devs[1] = { ad };
                if (v1->Host(p1, &desc, devs, 1, NULL, NULL, NULL, 0) == S_OK) {
                    v2->Connect(p2, &desc, ad, ad, NULL, NULL, NULL, 0, NULL, NULL, NULL, 0x80000000u);
                    BYTE msg[4] = { 1, 2, 3, 4 };
                    P8_DPN_BUF bd = { 4, msg };
                    v2->SendTo(p2, 0, &bd, 1, 0, NULL, NULL, 0x80000008u);
                }
                v2->Close(p2, 0);
                v1->Close(p1, 0);
            } else {
                Sleep(1);
            }
            if (ad) ((IUnknown *)ad)->lpVtbl->Release((IUnknown *)ad);
            if (p2) ((IUnknown *)p2)->lpVtbl->Release((IUnknown *)p2);
            if (p1) ((IUnknown *)p1)->lpVtbl->Release((IUnknown *)p1);
        }
    }
    CoUninitialize();
    return 0;
}

static void media_av_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, media_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "media_av", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 2: msi_wim (msdelta, msi, wimgapi, setupapi, cfgmgr32, virtdisk, cldapi, wofutil, drvstore)
 * ============================================================================ */

typedef INT64 P8_DFT;
typedef INT64 P8_DFL;
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } P8_DIN;
typedef struct { void *lpStart; SIZE_T uSize; } P8_DOUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } P8_DHASH;
typedef struct {
    P8_DFT FileTypeSet, FileType;
    P8_DFL Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    P8_DHASH TargetHash;
} P8_DHDR;

typedef struct {
    LPCWSTR szPatchData;
    DWORD   ePatchDataType;
    DWORD   dwOrder;
    UINT    uStatus;
} P8_MSIPATCHSEQW;

typedef struct { ULONG DeviceId; GUID VendorId; } P8_VST;
typedef struct {
    DWORD Version; DWORD Pad;
    GUID UniqueId;
    ULONGLONG MaximumSize;
    ULONG BlockSizeInBytes;
    ULONG SectorSizeInBytes;
    const WCHAR *ParentPath;
    const WCHAR *SourcePath;
} P8_CVD_V1;
typedef struct { DWORD Version; DWORD Pad; ULONGLONG NewSize; } P8_EX_VD;
typedef struct { DWORD Version; DWORD Pad; ULONGLONG VirtualSize; ULONGLONG PhysicalSize; ULONG BlockSize; ULONG SectorSize; } P8_VD_SIZE;

/* Build minimal valid uninstalled .msi database in temp dir for MsiDetermineApplicablePatchesW */
static int make_minimal_msi(const WCHAR *msi_path) {
    if (!g_dll.msi) return 0;
    typedef UINT (WINAPI *open_db_t)(LPCWSTR, LPCWSTR, ULONG *);
    typedef UINT (WINAPI *open_v_t)(ULONG, LPCWSTR, ULONG *);
    typedef UINT (WINAPI *exec_v_t)(ULONG, ULONG);
    typedef UINT (WINAPI *commit_t)(ULONG);
    typedef UINT (WINAPI *close_t)(ULONG);
    typedef UINT (WINAPI *get_si_t)(ULONG, LPCWSTR, UINT, ULONG *);
    typedef UINT (WINAPI *set_sp_t)(ULONG, UINT, UINT, INT, FILETIME *, LPCWSTR);
    typedef UINT (WINAPI *pers_s_t)(ULONG);

    open_db_t pOpen   = (open_db_t)(void *)GetProcAddress(g_dll.msi, "MsiOpenDatabaseW");
    open_v_t  pOpenV  = (open_v_t)(void *)GetProcAddress(g_dll.msi, "MsiDatabaseOpenViewW");
    exec_v_t  pExecV  = (exec_v_t)(void *)GetProcAddress(g_dll.msi, "MsiViewExecute");
    commit_t  pCommit = (commit_t)(void *)GetProcAddress(g_dll.msi, "MsiDatabaseCommit");
    close_t   pClose  = (close_t)(void *)GetProcAddress(g_dll.msi, "MsiCloseHandle");
    get_si_t  pGetSI  = (get_si_t)(void *)GetProcAddress(g_dll.msi, "MsiGetSummaryInformationW");
    set_sp_t  pSetSP  = (set_sp_t)(void *)GetProcAddress(g_dll.msi, "MsiSummaryInfoSetPropertyW");
    pers_s_t  pPers   = (pers_s_t)(void *)GetProcAddress(g_dll.msi, "MsiSummaryInfoPersist");
    if (!pOpen || !pOpenV || !pExecV || !pCommit || !pClose) return 0;

    DeleteFileW(msi_path);
    ULONG db = 0;
    if (pOpen(msi_path, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db) != 0 || !db) return 0;

    static const WCHAR *kSql[] = {
        L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14407700-1111-4111-8111-111111111100}')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'TitaniaFuzzMsi')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('UpgradeCode', '{14407701-1111-4111-8111-111111111101}')"
    };
    for (size_t i = 0; i < sizeof(kSql) / sizeof(kSql[0]); i++) {
        ULONG vw = 0;
        if (pOpenV(db, kSql[i], &vw) == 0 && vw) {
            pExecV(vw, 0);
            pClose(vw);
        }
    }
    if (pGetSI && pSetSP && pPers) {
        ULONG si = 0;
        if (pGetSI(db, NULL, 8, &si) == 0 && si) {
            pSetSP(si, 9 /* PID_REVNUMBER */, VT_LPWSTR, 0, NULL, L"{14407702-1111-4111-8111-111111111102}");
            pSetSP(si, 7 /* PID_TEMPLATE */, VT_LPWSTR, 0, NULL, L"Intel;1033");
            pSetSP(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
            pPers(si);
            pClose(si);
        }
    }
    pCommit(db);
    pClose(db);
    return 1;
}

/* Win11 WIMEnumImageFilesCallback: HRESULT CALLBACK cb(PWIM_FIND_DATA, PWIM_ENUM_FILE, PVOID). */
static HRESULT WINAPI p8_wim_enum_cb(void *fd, void *ef, void *ud) {
    (void)fd; (void)ef;
    if (ud) (*(int *)ud)++;
    return S_OK;
}

static BOOL WINAPI p8_ds_enum_cb(HANDLE h, const WCHAR *infp, void *info, void *ctx) {
    (void)h; (void)info;
    if (infp && wcsstr(infp, L"fuzz1440.inf") && ctx) (*(int *)ctx)++;
    return TRUE;
}

static void msi_wim_stage1(sf_config_t *cfg) {
    const char *P = "msi_wim";
    uint32_t step = 0;

    /* 1. msdelta: GetDeltaInfoB on PA30, PA19, empty, NULL */
    {
        sf_set_ctx(cfg, P, 0, step, "msdelta_info_edge");
        BOOL ok0 = FALSE, ok1 = FALSE, ok2 = FALSE;
        DWORD g0 = 0, g1 = 0, g2 = 0;
        SIZE_T tsz = 0;
        if (g_dll.msdelta) {
            typedef BOOL (WINAPI *gi_t)(P8_DIN, P8_DHDR *);
            gi_t pInfo = (gi_t)(void *)GetProcAddress(g_dll.msdelta, "GetDeltaInfoB");
            if (pInfo) {
                P8_DIN ein = { NULL, 0, FALSE };
                P8_DHDR hdr; memset(&hdr, 0, sizeof(hdr));
                sf_gle_arm(); ok0 = pInfo(ein, &hdr); g0 = sf_gle_read();

                uint8_t pa30[sizeof(kSeedPa30)];
                memcpy(pa30, kSeedPa30, sizeof(pa30));
                wr32_le(pa30 + 100, crc32_ieee(0, pa30 + 128, 7));
                P8_DIN in30 = { pa30, sizeof(pa30), FALSE };
                memset(&hdr, 0, sizeof(hdr));
                sf_gle_arm(); ok1 = pInfo(in30, &hdr); g1 = sf_gle_read();
                tsz = hdr.TargetSize;

                P8_DIN in19 = { kSeedPa19, sizeof(kSeedPa19), FALSE };
                memset(&hdr, 0, sizeof(hdr));
                sf_gle_arm(); ok2 = pInfo(in19, &hdr); g2 = sf_gle_read();
            }
        }
        sf_log_step(cfg, P, 0, step++, "msdelta_info_edge", ok1 ? 1 : 0, ok1 ? 0 : g1,
                    "e=%d/%lu,p19=%d/%lu,tsz=%llu", ok0 ? 1 : 0, (unsigned long)(ok0 ? 0 : g0),
                    ok2 ? 1 : 0, (unsigned long)(ok2 ? 0 : g2), (unsigned long long)tsz);
    }

    /* 2. msi_product/msi_patch: MsiDetermineApplicablePatchesW (XMLBLOB & XMLPATH & bad args) */
    {
        sf_set_ctx(cfg, P, 0, step, "msi_applicable_patches");
        WCHAR msi_p[MAX_PATH], xml_p[MAX_PATH];
        _snwprintf(msi_p, MAX_PATH, L"%ls\\s1_base.msi", g_tmp_root);
        _snwprintf(xml_p, MAX_PATH, L"%ls\\s1_patch.xml", g_tmp_root);
        make_minimal_msi(msi_p);
        write_file_w(xml_p, kSeedMsiPatchXml, (DWORD)(sizeof(kSeedMsiPatchXml) - 1));

        UINT r_null = 999, r_blob = 999, r_path = 999;
        DWORD ord_b = 99, ord_p = 99;
        UINT st_b = 99, st_p = 99;
        if (g_dll.msi) {
            typedef UINT (WINAPI *dap_t)(LPCWSTR, DWORD, P8_MSIPATCHSEQW *);
            dap_t pDap = (dap_t)(void *)GetProcAddress(g_dll.msi, "MsiDetermineApplicablePatchesW");
            if (pDap) {
                WCHAR xml_w[1024];
                MultiByteToWideChar(CP_UTF8, 0, kSeedMsiPatchXml, -1, xml_w, 1024);
                P8_MSIPATCHSEQW sb = { xml_w, 2 /* XMLBLOB */, 99, 99 };
                P8_MSIPATCHSEQW sp = { xml_p, 1 /* XMLPATH */, 99, 99 };
                r_null = pDap(NULL, 1, &sb);
                r_blob = pDap(msi_p, 1, &sb);
                ord_b = sb.dwOrder; st_b = sb.uStatus;
                r_path = pDap(msi_p, 1, &sp);
                ord_p = sp.dwOrder; st_p = sp.uStatus;
            }
        }
        DeleteFileW(msi_p);
        DeleteFileW(xml_p);
        sf_log_step(cfg, P, 0, step++, "msi_applicable_patches", (int64_t)r_blob, 0,
                    "n=%u,ob=%lu/%u,rp=%u,op=%lu/%u", r_null, (unsigned long)ord_b, st_b,
                    r_path, (unsigned long)ord_p, st_p);
    }

    /* 3. cfgmgr32_ext: CM_Duplicate_PowerScheme, CM_Import_PowerScheme, CM_Move_DevNode */
    {
        sf_set_ctx(cfg, P, 0, step, "cfgmgr32_retired");
        DWORD r_dup = 999, r_dup_n = 999, r_mv = 999, r_imp = 999;
        if (g_dll.cfgmgr32) {
            typedef DWORD (WINAPI *dup_t)(const GUID *, GUID **, void *);
            typedef DWORD (WINAPI *imp_t)(LPCWSTR, GUID **, void *);
            typedef DWORD (WINAPI *mv_t)(DWORD, DWORD, ULONG);
            dup_t pDup = (dup_t)(void *)GetProcAddress(g_dll.cfgmgr32, "CM_Duplicate_PowerScheme");
            imp_t pImp = (imp_t)(void *)GetProcAddress(g_dll.cfgmgr32, "CM_Import_PowerScheme");
            mv_t  pMv  = (mv_t)(void *)GetProcAddress(g_dll.cfgmgr32, "CM_Move_DevNode");
            GUID *g1 = NULL, *g2 = NULL;
            if (pDup) {
                volatile DWORD rdn = 999;
                DWORD exc_cm = 0;
                r_dup = pDup(&kBalancedPowerGuid, &g1, NULL);
                SF_TRY { rdn = pDup(NULL, NULL, NULL); } SF_CATCH(exc_cm) { rdn = exc_cm; } SF_TRY_END;
                r_dup_n = rdn;
                if (g1) LocalFree(g1);
            }
            if (pMv)  r_mv = pMv(0, 0, 0);
            if (pImp) {
                WCHAR powp[MAX_PATH];
                _snwprintf(powp, MAX_PATH, L"%ls\\missing_scheme.pow", g_tmp_root);
                r_imp = pImp(powp, &g2, NULL);
                if (g2) LocalFree(g2);
            }
        }
        sf_log_step(cfg, P, 0, step++, "cfgmgr32_retired", (int64_t)r_dup, 0,
                    "dn=%lu,mv=%lu,imp=%lu", (unsigned long)r_dup_n, (unsigned long)r_mv,
                    (unsigned long)r_imp);
    }

    /* 4. drvstore, virtdisk, cldapi, wofutil, tbs edge probes */
    {
        sf_set_ctx(cfg, P, 0, step, "drvstore_edge");
        DWORD g_bad = 0, g_cl = 0;
        int found_ok = 0, enum_hits = 0;
        if (g_dll.drvstore) {
            typedef HANDLE (WINAPI *open_t)(const WCHAR *, const WCHAR *, DWORD, void *);
            typedef BOOL   (WINAPI *close_t)(HANDLE);
            typedef BOOL   (WINAPI *find_t)(HANDLE, const WCHAR *, WORD, const WCHAR *, DWORD, WCHAR *, DWORD, void *);
            typedef BOOL   (WINAPI *enum_t)(HANDLE, DWORD, void *, void *);
            open_t  pOpen  = (open_t)(void *)GetProcAddress(g_dll.drvstore, "DriverStoreOpenW");
            close_t pClose = (close_t)(void *)GetProcAddress(g_dll.drvstore, "DriverStoreClose");
            find_t  pFind  = (find_t)(void *)GetProcAddress(g_dll.drvstore, "DriverStoreFindW");
            enum_t  pEnum  = (enum_t)(void *)GetProcAddress(g_dll.drvstore, "DriverStoreEnumW");
            WCHAR ds_root[MAX_PATH], d1[MAX_PATH], d2[MAX_PATH], d3[MAX_PATH], d4[MAX_PATH], infp[MAX_PATH];
            _snwprintf(ds_root, MAX_PATH, L"%ls\\ds_root", g_tmp_root); CreateDirectoryW(ds_root, NULL);
            _snwprintf(d1, MAX_PATH, L"%ls\\System32", ds_root); CreateDirectoryW(d1, NULL);
            _snwprintf(d2, MAX_PATH, L"%ls\\DriverStore", d1); CreateDirectoryW(d2, NULL);
            _snwprintf(d3, MAX_PATH, L"%ls\\FileRepository", d2); CreateDirectoryW(d3, NULL);
            _snwprintf(d4, MAX_PATH, L"%ls\\fuzz1440.inf_amd64_001", d3); CreateDirectoryW(d4, NULL);
            _snwprintf(infp, MAX_PATH, L"%ls\\fuzz1440.inf", d4);
            write_file_w(infp, kSeedInf, (DWORD)(sizeof(kSeedInf) - 1));
            if (pOpen && pClose) {
                sf_gle_arm();
                HANDLE hb = pOpen(ds_root, NULL, 0x80000000u, NULL);
                g_bad = sf_gle_read();
                if (hb) pClose(hb);
                sf_gle_arm();
                { DWORD exc_ds = 0; SF_TRY { pClose(NULL); } SF_CATCH(exc_ds) { (void)exc_ds; } SF_TRY_END; }
                g_cl = sf_gle_read();
                HANDLE hds = pOpen(ds_root, NULL, 0, NULL);
                if (hds) {
                    WCHAR fbuf[MAX_PATH] = {0};
                    if (pFind && pFind(hds, L"fuzz1440.inf", 0, NULL, 0, fbuf, MAX_PATH, NULL))
                        found_ok = (wcsstr(fbuf, L"fuzz1440.inf") != NULL);
                    if (pEnum) pEnum(hds, 0, (void *)p8_ds_enum_cb, &enum_hits);
                    pClose(hds);
                }
            }
        }
        sf_log_step(cfg, P, 0, step++, "drvstore_edge", found_ok, g_bad,
                    "cl=%lu,eh=%d", (unsigned long)g_cl, enum_hits);

        sf_set_ctx(cfg, P, 0, step, "virtdisk_cld_wof");
        DWORD r_vd_bad = 999;
        HRESULT hr_cf0 = E_FAIL, hr_cf1 = E_FAIL, hr_wof0 = E_FAIL, hr_wof1 = E_FAIL;
        DWORD gle_wof_sc = 0;
        if (g_dll.virtdisk) {
            typedef DWORD (WINAPI *cvd_t)(P8_VST *, const WCHAR *, DWORD, void *, DWORD, ULONG, void *, void *, HANDLE *);
            cvd_t pCreate = (cvd_t)(void *)GetProcAddress(g_dll.virtdisk, "CreateVirtualDisk");
            if (pCreate) {
                P8_VST vst = { 2, {0} };
                P8_CVD_V1 cvd; memset(&cvd, 0, sizeof(cvd)); cvd.Version = 99;
                HANDLE h = INVALID_HANDLE_VALUE;
                WCHAR vp[MAX_PATH];
                _snwprintf(vp, MAX_PATH, L"%ls\\bad_ver.vhd", g_tmp_root);
                r_vd_bad = pCreate(&vst, vp, 0, NULL, 0, 0, &cvd, NULL, &h);
                if (h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h);
            }
        }
        if (g_dll.cldapi) {
            typedef HRESULT (WINAPI *open_op_t)(const WCHAR *, DWORD, HANDLE *);
            typedef void (WINAPI *cl_t)(HANDLE);
            open_op_t pOp = (open_op_t)(void *)GetProcAddress(g_dll.cldapi, "CfOpenFileWithOplock");
            cl_t pCl = (cl_t)(void *)GetProcAddress(g_dll.cldapi, "CfCloseHandle");
            if (pOp) {
                HANDLE ph = INVALID_HANDLE_VALUE;
                hr_cf0 = pOp(NULL, 0, &ph);
                if (ph != INVALID_HANDLE_VALUE && ph && pCl) pCl(ph);
                ph = INVALID_HANDLE_VALUE;
                WCHAR miss[MAX_PATH];
                _snwprintf(miss, MAX_PATH, L"%ls\\no_cf_file.dat", g_tmp_root);
                hr_cf1 = pOp(miss, 0, &ph);
                if (ph != INVALID_HANDLE_VALUE && ph && pCl) pCl(ph);
            }
        }
        if (g_dll.wofutil) {
            typedef HRESULT (WINAPI *is_ext_t)(const WCHAR *, BOOL *, ULONG *, void *, ULONG *);
            typedef HRESULT (WINAPI *set_dl_t)(HANDLE, ULONG, void *, ULONG);
            typedef BOOL (WINAPI *sc_t)(const WCHAR *, ULONG *);
            is_ext_t pIsExt = (is_ext_t)(void *)GetProcAddress(g_dll.wofutil, "WofIsExternalFile");
            set_dl_t pSetDl = (set_dl_t)(void *)GetProcAddress(g_dll.wofutil, "WofSetFileDataLocation");
            sc_t pSc = (sc_t)(void *)GetProcAddress(g_dll.wofutil, "WofShouldCompressBinaries");
            if (pIsExt) {
                BOOL ext = FALSE; ULONG prov = 0;
                hr_wof0 = pIsExt(L"", &ext, &prov, NULL, NULL);
            }
            if (pSc) {
                ULONG alg = 7;
                sf_gle_arm();
                pSc(NULL, &alg);
                gle_wof_sc = sf_gle_read();
            }
            if (pSetDl) {
                WCHAR wp[MAX_PATH];
                _snwprintf(wp, MAX_PATH, L"%ls\\wof_s1.bin", g_tmp_root);
                HANDLE hf = CreateFileW(wp, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD ci[2] = { 1, 2 };
                    hr_wof1 = pSetDl(hf, 2, ci, 0xFFFFFFFCu);
                    CloseHandle(hf);
                }
                DeleteFileW(wp);
            }
        }
        sf_log_step(cfg, P, 0, step++, "virtdisk_cld_wof", (int64_t)r_vd_bad, gle_wof_sc,
                    "cf=0x%08lx/0x%08lx,wf=0x%08lx/0x%08lx",
                    (unsigned long)(uint32_t)hr_cf0, (unsigned long)(uint32_t)hr_cf1,
                    (unsigned long)(uint32_t)hr_wof0, (unsigned long)(uint32_t)hr_wof1);
    }

    /* 5. setupapi_inf: pSetupGetDriverDate/Version + SetupOpenInfFileW edge */
    {
        sf_set_ctx(cfg, P, 0, step, "setupapi_inf_edge");
        WCHAR infp[MAX_PATH];
        _snwprintf(infp, MAX_PATH, L"%ls\\s1_drv.inf", g_tmp_root);
        write_file_w(infp, kSeedInf, (DWORD)(sizeof(kSeedInf) - 1));
        BOOL ok_d = FALSE, ok_v = FALSE, ok_bad = FALSE;
        uint64_t ver = 0;
        if (g_dll.setupapi) {
            typedef HANDLE (WINAPI *open_t)(LPCWSTR, LPCWSTR, DWORD, PUINT);
            typedef void   (WINAPI *close_t)(HANDLE);
            typedef BOOL   (WINAPI *date_t)(HANDLE, LPCWSTR, FILETIME *);
            typedef BOOL   (WINAPI *ver_t)(HANDLE, LPCWSTR, uint64_t *);
            open_t  pOpen  = (open_t)(void *)GetProcAddress(g_dll.setupapi, "SetupOpenInfFileW");
            close_t pClose = (close_t)(void *)GetProcAddress(g_dll.setupapi, "SetupCloseInfFile");
            date_t  pDate  = (date_t)(void *)GetProcAddress(g_dll.setupapi, "pSetupGetDriverDate");
            ver_t   pVer   = (ver_t)(void *)GetProcAddress(g_dll.setupapi, "pSetupGetDriverVersion");
            if (pOpen && pClose) {
                HANDLE hinf = pOpen(infp, NULL, 2 /* INF_STYLE_WIN4 */, NULL);
                if (hinf != INVALID_HANDLE_VALUE) {
                    FILETIME ft = {0};
                    if (pDate) ok_d = pDate(hinf, NULL, &ft);
                    if (pVer)  ok_v = pVer(hinf, NULL, &ver);
                    uint64_t ver_bad = 0;
                    if (pVer)  ok_bad = pVer(hinf, L"BadVer", &ver_bad);
                    pClose(hinf);
                }
            }
        }
        DeleteFileW(infp);
        sf_log_step(cfg, P, 0, step++, "setupapi_inf_edge", (ok_d ? 1 : 0) | (ok_v ? 2 : 0), 0,
                    "bad=%d,ver=%016llx", ok_bad ? 1 : 0, (unsigned long long)ver);
    }
}

static void msi_wim_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "msi_wim";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0xB22DF002ULL);

    WCHAR wim_src[MAX_PATH], wim_dst[MAX_PATH], wim_f[MAX_PATH], wim_exp[MAX_PATH];
    WCHAR vhd_f[MAX_PATH], msi_f[MAX_PATH];
    _snwprintf(wim_src, MAX_PATH, L"%ls\\wsrc_%llu", g_tmp_root, (unsigned long long)seed);
    _snwprintf(wim_dst, MAX_PATH, L"%ls\\wdst_%llu", g_tmp_root, (unsigned long long)seed);
    _snwprintf(wim_f,   MAX_PATH, L"%ls\\s2_%llu.wim", g_tmp_root, (unsigned long long)seed);
    _snwprintf(wim_exp, MAX_PATH, L"%ls\\s2_%llu_exp.wim", g_tmp_root, (unsigned long long)seed);
    _snwprintf(vhd_f,   MAX_PATH, L"%ls\\s2_%llu.vhd", g_tmp_root, (unsigned long long)seed);
    _snwprintf(msi_f,   MAX_PATH, L"%ls\\s2_%llu.msi", g_tmp_root, (unsigned long long)seed);

    CreateDirectoryW(wim_src, NULL);
    WCHAR wf1[MAX_PATH]; _snwprintf(wf1, MAX_PATH, L"%ls\\a.txt", wim_src);
    write_file_w(wf1, "WIM_FUZZ_PAYLOAD_0123456789_REPEAT_REPEAT", 41);
    make_minimal_msi(msi_f);

    int wim_created = 0;
    int vhd_created = 0;

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op   = sf_rng_u32(&r) % 5u;
        uint32_t arg1 = sf_rng_u32(&r);
        uint32_t arg2 = sf_rng_u32(&r);

        if (op == 0) {
            /* msdelta: CreateDeltaB (fixed FILETIME) -> GetDeltaInfoB -> ApplyDeltaB */
            sf_set_ctx(cfg, P, seed, step, "msdelta_roundtrip");
            uint8_t src[64], tgt[72];
            for (size_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)((arg1 + i * 7u) & 0xFFu);
            memcpy(tgt, src, sizeof(src));
            for (size_t i = 16; i < 32; i++) tgt[i] ^= (uint8_t)((arg2 >> ((i & 3u) * 8u)) & 0xFFu);
            for (size_t i = 64; i < sizeof(tgt); i++) tgt[i] = (uint8_t)(i ^ 0x5Au);

            BOOL ok_c = FALSE, ok_i = FALSE, ok_a = FALSE;
            DWORD gle = 0;
            uint64_t rh = 0;
            if (g_dll.msdelta) {
                typedef BOOL (WINAPI *cb_t)(P8_DFT, P8_DFL, P8_DFL, P8_DIN, P8_DIN, P8_DIN, P8_DIN, P8_DIN, const FILETIME *, DWORD, P8_DOUT *);
                typedef BOOL (WINAPI *ab_t)(P8_DFL, P8_DIN, P8_DIN, P8_DOUT *);
                typedef BOOL (WINAPI *gi_t)(P8_DIN, P8_DHDR *);
                typedef BOOL (WINAPI *df_t)(void *);
                cb_t pCB = (cb_t)(void *)GetProcAddress(g_dll.msdelta, "CreateDeltaB");
                ab_t pAB = (ab_t)(void *)GetProcAddress(g_dll.msdelta, "ApplyDeltaB");
                gi_t pGI = (gi_t)(void *)GetProcAddress(g_dll.msdelta, "GetDeltaInfoB");
                df_t pDF = (df_t)(void *)GetProcAddress(g_dll.msdelta, "DeltaFree");
                if (pCB && pAB && pGI && pDF) {
                    P8_DIN sin = { src, sizeof(src), FALSE }, tin = { tgt, sizeof(tgt), FALSE }, ein = { NULL, 0, FALSE };
                    P8_DOUT dout = {0}, rout = {0};
                    FILETIME ft = { 0xCAFE1234u, 0x01DB5678u };
                    sf_gle_arm();
                    ok_c = pCB(1, 0, 0, sin, tin, ein, ein, ein, &ft, 0x8004, &dout);
                    gle = sf_gle_read();
                    if (ok_c && dout.lpStart && dout.uSize > 0) {
                        P8_DIN din = { dout.lpStart, dout.uSize, FALSE };
                        P8_DHDR hdr; memset(&hdr, 0, sizeof(hdr));
                        ok_i = pGI(din, &hdr);
                        ok_a = pAB(0, sin, din, &rout);
                        if (ok_a && rout.lpStart) {
                            rh = sf_hash_bytes(rout.lpStart, rout.uSize);
                            pDF(rout.lpStart);
                        }
                        pDF(dout.lpStart);
                    }
                }
            }
            sf_log_step(cfg, P, seed, step, "msdelta_roundtrip",
                        (ok_c ? 1 : 0) | (ok_i ? 2 : 0) | (ok_a ? 4 : 0), ok_c ? 0 : gle,
                        "h=%016llx", (unsigned long long)rh);
        } else if (op == 1) {
            /* WIMGAPI: Capture -> Load -> Enum -> Extract -> Apply -> Export (NEVER WIMMountImage!) */
            sf_set_ctx(cfg, P, seed, step, "wimgapi_lifecycle");
            int ok_bits = 0, ecnt = 0;
            DWORD gle = 0;
            if (g_dll.wimgapi) {
                typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
                typedef BOOL   (WINAPI *ch_t)(HANDLE);
                typedef BOOL   (WINAPI *stp_t)(HANDLE, const WCHAR *);
                typedef HANDLE (WINAPI *cap_t)(HANDLE, const WCHAR *, DWORD);
                typedef HANDLE (WINAPI *load_t)(HANDLE, DWORD);
                typedef DWORD  (WINAPI *gic_t)(HANDLE);
                typedef BOOL   (WINAPI *enm_t)(HANDLE, void *, void *, void *);
                typedef BOOL   (WINAPI *ext_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
                typedef BOOL   (WINAPI *app_t)(HANDLE, const WCHAR *, DWORD);
                typedef BOOL   (WINAPI *exp_t)(HANDLE, HANDLE, DWORD);
                cf_t   pCF  = (cf_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMCreateFile");
                ch_t   pCH  = (ch_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMCloseHandle");
                stp_t  pSTP = (stp_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMSetTemporaryPath");
                cap_t  pCap = (cap_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMCaptureImage");
                load_t pLd  = (load_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMLoadImage");
                gic_t  pCnt = (gic_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMGetImageCount");
                enm_t  pEnm = (enm_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMEnumImageFiles");
                ext_t  pExt = (ext_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMExtractImagePath");
                app_t  pApp = (app_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMApplyImage");
                exp_t  pExp = (exp_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMExportImage");
                if (pCF && pCH && pSTP && pCap && pLd && pCnt) {
                    if (!wim_created) {
                        DWORD cr = 0;
                        sf_gle_arm();
                        HANDLE hw = pCF(wim_f, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, (arg1 & 1u), &cr);
                        gle = sf_gle_read();
                        if (hw) {
                            pSTP(hw, g_tmp_root);
                            HANDLE hi = pCap(hw, wim_src, 0);
                            if (hi) { ok_bits |= 1; wim_created = 1; pCH(hi); }
                            if (pCnt(hw) == 1) ok_bits |= 2;
                            pCH(hw);
                        }
                    } else {
                        DWORD cr = 0;
                        sf_gle_arm();
                        HANDLE hw = pCF(wim_f, GENERIC_READ, OPEN_EXISTING, 0, 0, &cr);
                        gle = sf_gle_read();
                        if (hw) {
                            pSTP(hw, g_tmp_root);
                            HANDLE hi = pLd(hw, 1);
                            if (hi) {
                                ok_bits |= 4;
                                if (pEnm && pEnm(hi, NULL, (void *)p8_wim_enum_cb, &ecnt)) ok_bits |= 8;
                                if ((arg1 & 3u) == 0 && pExt) {
                                    WCHAR ef[MAX_PATH];
                                    _snwprintf(ef, MAX_PATH, L"%ls\\ext_%llu.txt", g_tmp_root, (unsigned long long)seed);
                                    if (pExt(hi, L"a.txt", ef, 0)) ok_bits |= 16;
                                    DeleteFileW(ef);
                                } else if ((arg1 & 3u) == 1 && pApp) {
                                    sf_rm_tree(wim_dst);
                                    CreateDirectoryW(wim_dst, NULL);
                                    if (pApp(hi, wim_dst, 0)) ok_bits |= 32;
                                    sf_rm_tree(wim_dst);
                                } else if ((arg1 & 3u) == 2 && pExp) {
                                    HANDLE hw2 = pCF(wim_exp, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 0, NULL);
                                    if (hw2) {
                                        pSTP(hw2, g_tmp_root);
                                        if (pExp(hi, hw2, 0)) ok_bits |= 64;
                                        pCH(hw2);
                                    }
                                    DeleteFileW(wim_exp);
                                }
                                pCH(hi);
                            }
                            pCH(hw);
                        }
                    }
                }
            }
            sf_log_step(cfg, P, seed, step, "wimgapi_lifecycle", ok_bits, ok_bits ? 0 : gle, "ec=%d", ecnt);
        } else if (op == 2) {
            /* SetupInstallFromInfSectionW (UpdateInis/BitReg/Ini2Reg inside temp dir & HKCU\Software\TitaniaFuzz_<pid>) */
            sf_set_ctx(cfg, P, seed, step, "setupapi_inf_inst");
            WCHAR infp[MAX_PATH], inip[MAX_PATH];
            _snwprintf(infp, MAX_PATH, L"%ls\\s2_%llu.inf", g_tmp_root, (unsigned long long)seed);
            _snwprintf(inip, MAX_PATH, L"%ls\\s2_%llu.ini", g_tmp_root, (unsigned long long)seed);
            char inip_a[MAX_PATH + 64];
            snprintf(inip_a, sizeof(inip_a), "%s\\s2_%llu.ini", g_tmp_root_a, (unsigned long long)seed);

            WritePrivateProfileStringW(L"Sec", L"Keep", L"v1", inip);
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, g_reg_subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
                DWORD dw = (arg1 & 0xF0u);
                RegSetValueExW(hk, L"DwVal", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
                RegCloseKey(hk);
            }
            char inf_txt[2048];
            snprintf(inf_txt, sizeof(inf_txt),
                "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=System\r\n"
                "[DefaultInstall]\r\nUpdateInis=UI\r\nBitReg=BR\r\nIni2Reg=I2R\r\n"
                "[UI]\r\n\"%s\",Sec,,\"K=%u\"\r\n"
                "[BR]\r\nHKCU,\"%s\",DwVal,1,0x%02x,0\r\n"
                "[I2R]\r\n\"%s\",Sec,K,HKCU,\"%s\",2\r\n",
                inip_a, (unsigned)(arg2 & 0xFFu), g_reg_subkey_a, (unsigned)(arg1 & 0x0Fu),
                inip_a, g_reg_subkey_a);
            write_file_w(infp, inf_txt, (DWORD)strlen(inf_txt));

            BOOL ok = FALSE; DWORD gle = 0; DWORD got_dw = 0;
            if (g_dll.setupapi) {
                typedef HANDLE (WINAPI *open_t)(LPCWSTR, LPCWSTR, DWORD, PUINT);
                typedef void   (WINAPI *close_t)(HANDLE);
                typedef BOOL   (WINAPI *inst_t)(HWND, HANDLE, LPCWSTR, UINT, HKEY, LPCWSTR, UINT, void *, void *, HANDLE, void *);
                open_t  pOpen  = (open_t)(void *)GetProcAddress(g_dll.setupapi, "SetupOpenInfFileW");
                close_t pClose = (close_t)(void *)GetProcAddress(g_dll.setupapi, "SetupCloseInfFile");
                inst_t  pInst  = (inst_t)(void *)GetProcAddress(g_dll.setupapi, "SetupInstallFromInfSectionW");
                if (pOpen && pClose && pInst) {
                    HANDLE hinf = pOpen(infp, NULL, 2, NULL);
                    if (hinf != INVALID_HANDLE_VALUE) {
                        sf_gle_arm();
                        ok = pInst(NULL, hinf, L"DefaultInstall", 0x04 | 0x20 | 0x40,
                                   NULL, NULL, 0, NULL, NULL, NULL, NULL);
                        gle = sf_gle_read();
                        pClose(hinf);
                    }
                }
            }
            if (RegOpenKeyExW(HKEY_CURRENT_USER, g_reg_subkey, 0, KEY_READ, &hk) == 0) {
                DWORD cb = sizeof(got_dw), ty = 0;
                RegQueryValueExW(hk, L"DwVal", NULL, &ty, (BYTE *)&got_dw, &cb);
                RegCloseKey(hk);
            }
            DeleteFileW(infp);
            DeleteFileW(inip);
            sf_log_step(cfg, P, seed, step, "setupapi_inf_inst", ok ? 1 : 0, ok ? 0 : gle,
                        "dw=0x%lx", (unsigned long)got_dw);
        } else if (op == 3) {
            /* MsiDetermineApplicablePatchesW with XMLBLOB (matching vs non-matching ProductVersion) */
            sf_set_ctx(cfg, P, seed, step, "msi_patch_seq");
            UINT r = 999; DWORD ord = 99; UINT st = 99;
            if (g_dll.msi) {
                typedef UINT (WINAPI *dap_t)(LPCWSTR, DWORD, P8_MSIPATCHSEQW *);
                dap_t pDap = (dap_t)(void *)GetProcAddress(g_dll.msi, "MsiDetermineApplicablePatchesW");
                if (pDap) {
                    WCHAR xml_w[1024];
                    _snwprintf(xml_w, 1024,
                        L"<MsiPatch xmlns=\"http://www.microsoft.com/msi/patch_applicability.xsd\" "
                        L"SchemaVersion=\"1.0.0.0\" PatchGUID=\"{14407777-1111-4111-8111-%012u}\" MinMsiVersion=\"200\">"
                        L"<TargetProduct MinMsiVersion=\"200\">"
                        L"<TargetProductCode Validate=\"true\" Exclude=\"false\" List=\"false\">"
                        L"{14407700-1111-4111-8111-111111111100}</TargetProductCode>"
                        L"<TargetVersion Validate=\"true\" ComparisonType=\"Equal\" ComparisonFilter=\"MajorMinorUpdate\">"
                        L"%ls</TargetVersion></TargetProduct></MsiPatch>",
                        (unsigned)(arg1 & 0xFFFFu), (arg2 & 1u) ? L"1.0.0" : L"2.0.0");
                    P8_MSIPATCHSEQW s = { xml_w, 2, 99, 99 };
                    r = pDap(msi_f, 1, &s);
                    ord = s.dwOrder; st = s.uStatus;
                }
            }
            sf_log_step(cfg, P, seed, step, "msi_patch_seq", (int64_t)r, 0,
                        "ord=%lu,st=%u", (unsigned long)ord, st);
        } else {
            /* virtdisk: small 3MiB VHD create / open / get-info / resize (reuse 1 file per seed) */
            sf_set_ctx(cfg, P, seed, step, "virtdisk_vhd");
            DWORD rc = 999; ULONGLONG vsz = 0;
            if (g_dll.virtdisk) {
                typedef DWORD (WINAPI *cvd_t)(P8_VST *, const WCHAR *, DWORD, void *, DWORD, ULONG, void *, void *, HANDLE *);
                typedef DWORD (WINAPI *ovd_t)(P8_VST *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
                typedef DWORD (WINAPI *exp_t)(HANDLE, DWORD, void *, void *);
                typedef DWORD (WINAPI *inf_t)(HANDLE, ULONG *, void *, ULONG *);
                cvd_t pCreate = (cvd_t)(void *)GetProcAddress(g_dll.virtdisk, "CreateVirtualDisk");
                ovd_t pOpen   = (ovd_t)(void *)GetProcAddress(g_dll.virtdisk, "OpenVirtualDisk");
                exp_t pResize = (exp_t)(void *)GetProcAddress(g_dll.virtdisk, "ResizeVirtualDisk");
                inf_t pInfo   = (inf_t)(void *)GetProcAddress(g_dll.virtdisk, "GetVirtualDiskInformation");
                P8_VST vst = { 2 /* VHD */, {0} };
                if (!vhd_created && pCreate) {
                    P8_CVD_V1 cvd; memset(&cvd, 0, sizeof(cvd));
                    cvd.Version = 1;
                    cvd.MaximumSize = 3ull * 1024ull * 1024ull;
                    cvd.SectorSizeInBytes = 512;
                    HANDLE hvd = INVALID_HANDLE_VALUE;
                    rc = pCreate(&vst, vhd_f, 0, NULL, 0, 0, &cvd, NULL, &hvd);
                    if (rc == 0 && hvd != INVALID_HANDLE_VALUE && hvd != NULL) {
                        vhd_created = 1;
                        if (pInfo) {
                            P8_VD_SIZE sz = {0}; sz.Version = 1; ULONG isz = sizeof(sz);
                            if (pInfo(hvd, &isz, &sz, NULL) == 0) vsz = sz.VirtualSize;
                        }
                        CloseHandle(hvd);
                    }
                } else if (vhd_created && pOpen) {
                    HANDLE hvd = INVALID_HANDLE_VALUE;
                    rc = pOpen(&vst, vhd_f, 0, 0, NULL, &hvd);
                    if (rc == 0 && hvd != INVALID_HANDLE_VALUE && hvd != NULL) {
                        if (pResize && (arg1 & 1u)) {
                            P8_EX_VD ex = { 1, 0, ((arg2 & 1u) ? 4ull : 3ull) * 1024ull * 1024ull };
                            rc = pResize(hvd, 0, &ex, NULL);
                        }
                        if (pInfo) {
                            P8_VD_SIZE sz = {0}; sz.Version = 1; ULONG isz = sizeof(sz);
                            if (pInfo(hvd, &isz, &sz, NULL) == 0) vsz = sz.VirtualSize;
                        }
                        CloseHandle(hvd);
                    }
                }
            }
            sf_log_step(cfg, P, seed, step, "virtdisk_vhd", (int64_t)rc, 0,
                        "vsz=%llu", (unsigned long long)vsz);
        }
    }

    DeleteFileW(vhd_f);
    DeleteFileW(msi_f);
    DeleteFileW(wim_f);
    DeleteFileW(wim_exp);
    sf_rm_tree(wim_src);
    sf_rm_tree(wim_dst);
}

static void msi_wim_stage3a(sf_config_t *cfg) {
    const char *P = "msi_wim";
    uint32_t step = 0;

    WCHAR base_msi[MAX_PATH];
    _snwprintf(base_msi, MAX_PATH, L"%ls\\s3_base.msi", g_tmp_root);
    make_minimal_msi(base_msi);

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A020002ULL);

        /* 1. Mutated PA30 & PA19 blobs -> GetDeltaInfoB + ApplyDeltaB */
        uint8_t d30[256], d19[128];
        memcpy(d30, kSeedPa30, sizeof(kSeedPa30));
        wr32_le(d30 + 100, crc32_ieee(0, d30 + 128, 7));
        size_t l30 = sf_mutate_blob(&r, d30, sizeof(kSeedPa30), sizeof(d30));
        memcpy(d19, kSeedPa19, sizeof(kSeedPa19));
        size_t l19 = sf_mutate_blob(&r, d19, sizeof(kSeedPa19), sizeof(d19));

        sf_set_ctx(cfg, P, seed, step, "blob_msdelta");
        volatile BOOL ok30 = FALSE, ok19 = FALSE;
        volatile DWORD g30 = 0, g19 = 0, seh_d = 0;
        if (g_dll.msdelta) {
            typedef BOOL (WINAPI *gi_t)(P8_DIN, P8_DHDR *);
            typedef BOOL (WINAPI *ab_t)(P8_DFL, P8_DIN, P8_DIN, P8_DOUT *);
            typedef BOOL (WINAPI *df_t)(void *);
            gi_t pGI = (gi_t)(void *)GetProcAddress(g_dll.msdelta, "GetDeltaInfoB");
            ab_t pAB = (ab_t)(void *)GetProcAddress(g_dll.msdelta, "ApplyDeltaB");
            df_t pDF = (df_t)(void *)GetProcAddress(g_dll.msdelta, "DeltaFree");
            if (pGI && pAB && pDF) {
                SF_TRY {
                    P8_DIN in30 = { d30, l30, FALSE }, ein = { NULL, 0, FALSE };
                    P8_DHDR hdr; memset(&hdr, 0, sizeof(hdr));
                    sf_gle_arm(); ok30 = pGI(in30, &hdr); g30 = sf_gle_read();
                    P8_DOUT out = {0};
                    if (pAB(0, ein, in30, &out) && out.lpStart) pDF(out.lpStart);

                    P8_DIN in19 = { d19, l19, FALSE };
                    memset(&hdr, 0, sizeof(hdr));
                    sf_gle_arm(); ok19 = pGI(in19, &hdr); g19 = sf_gle_read();
                    memset(&out, 0, sizeof(out));
                    if (pAB(0, ein, in19, &out) && out.lpStart) pDF(out.lpStart);
                } SF_CATCH(seh_d) {
                } SF_TRY_END;
            }
        }
        sf_log_step(cfg, P, seed, step++, "blob_msdelta", (ok30 ? 1 : 0) | (ok19 ? 2 : 0), ok30 ? 0 : g30,
                    "g19=%lu,seh=0x%08lx", (unsigned long)(ok19 ? 0 : g19), (unsigned long)seh_d);

        /* 2. Mutated <MsiPatch> XML -> MsiDetermineApplicablePatchesW */
        uint8_t xbuf[768];
        size_t xseed_len = sizeof(kSeedMsiPatchXml) - 1;
        memcpy(xbuf, kSeedMsiPatchXml, xseed_len);
        size_t xlen = sf_mutate_blob(&r, xbuf, xseed_len, sizeof(xbuf) - 1);
        xbuf[xlen] = '\0';
        WCHAR xw[768];
        int wn = MultiByteToWideChar(CP_UTF8, 0, (const char *)xbuf, (int)xlen, xw, 767);
        if (wn < 0) wn = 0;
        xw[wn] = L'\0';

        sf_set_ctx(cfg, P, seed, step, "blob_msipatch_xml");
        volatile UINT mr = 999; volatile DWORD seh_m = 0;
        if (g_dll.msi) {
            typedef UINT (WINAPI *dap_t)(LPCWSTR, DWORD, P8_MSIPATCHSEQW *);
            dap_t pDap = (dap_t)(void *)GetProcAddress(g_dll.msi, "MsiDetermineApplicablePatchesW");
            if (pDap) {
                SF_TRY {
                    P8_MSIPATCHSEQW sq = { xw, 2, 99, 99 };
                    mr = pDap(base_msi, 1, &sq);
                } SF_CATCH(seh_m) {
                } SF_TRY_END;
            }
        }
        sf_log_step(cfg, P, seed, step++, "blob_msipatch_xml", (int64_t)mr, 0,
                    "seh=0x%08lx", (unsigned long)seh_m);

        /* 3. Mutated WIM header -> WIMCreateFile + WIMLoadImage */
        uint8_t wbuf[512];
        memcpy(wbuf, kSeedWim, sizeof(kSeedWim));
        size_t wlen = sf_mutate_blob(&r, wbuf, sizeof(kSeedWim), sizeof(wbuf));
        WCHAR wp[MAX_PATH];
        _snwprintf(wp, MAX_PATH, L"%ls\\m3_%llu.wim", g_tmp_root, (unsigned long long)seed);
        write_file_w(wp, wbuf, (DWORD)wlen);

        sf_set_ctx(cfg, P, seed, step, "blob_wim");
        volatile int wres = 0; volatile DWORD wgle = 0, seh_w = 0;
        if (g_dll.wimgapi) {
            typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
            typedef HANDLE (WINAPI *ld_t)(HANDLE, DWORD);
            typedef BOOL   (WINAPI *ch_t)(HANDLE);
            cf_t pCF = (cf_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMCreateFile");
            ld_t pLd = (ld_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMLoadImage");
            ch_t pCH = (ch_t)(void *)GetProcAddress(g_dll.wimgapi, "WIMCloseHandle");
            if (pCF && pLd && pCH) {
                SF_TRY {
                    sf_gle_arm();
                    HANDLE hw = pCF(wp, GENERIC_READ, OPEN_EXISTING, 0, 0, NULL);
                    wgle = sf_gle_read();
                    if (hw) {
                        wres = 1;
                        HANDLE hi = pLd(hw, 1);
                        if (hi) { wres = 2; pCH(hi); }
                        pCH(hw);
                    }
                } SF_CATCH(seh_w) {
                } SF_TRY_END;
            }
        }
        DeleteFileW(wp);
        sf_log_step(cfg, P, seed, step++, "blob_wim", wres, wres ? 0 : wgle,
                    "seh=0x%08lx", (unsigned long)seh_w);

        /* 4. Mutated INF -> SetupOpenInfFileW + pSetupGetDriverVersion */
        uint8_t ibuf[512];
        size_t ilen0 = sizeof(kSeedInf) - 1;
        memcpy(ibuf, kSeedInf, ilen0);
        size_t ilen = sf_mutate_blob(&r, ibuf, ilen0, sizeof(ibuf));
        WCHAR ip[MAX_PATH];
        _snwprintf(ip, MAX_PATH, L"%ls\\m3_%llu.inf", g_tmp_root, (unsigned long long)seed);
        write_file_w(ip, ibuf, (DWORD)ilen);

        sf_set_ctx(cfg, P, seed, step, "blob_inf");
        volatile int ires = 0; volatile DWORD seh_i = 0;
        if (g_dll.setupapi) {
            typedef HANDLE (WINAPI *open_t)(LPCWSTR, LPCWSTR, DWORD, PUINT);
            typedef void   (WINAPI *close_t)(HANDLE);
            typedef BOOL   (WINAPI *ver_t)(HANDLE, LPCWSTR, uint64_t *);
            open_t  pOpen  = (open_t)(void *)GetProcAddress(g_dll.setupapi, "SetupOpenInfFileW");
            close_t pClose = (close_t)(void *)GetProcAddress(g_dll.setupapi, "SetupCloseInfFile");
            ver_t   pVer   = (ver_t)(void *)GetProcAddress(g_dll.setupapi, "pSetupGetDriverVersion");
            if (pOpen && pClose) {
                SF_TRY {
                    HANDLE hi = pOpen(ip, NULL, 2, NULL);
                    if (hi != INVALID_HANDLE_VALUE) {
                        ires = 1;
                        uint64_t v = 0;
                        if (pVer && pVer(hi, NULL, &v)) ires = 2;
                        pClose(hi);
                    }
                } SF_CATCH(seh_i) {
                } SF_TRY_END;
            }
        }
        DeleteFileW(ip);
        sf_log_step(cfg, P, seed, step++, "blob_inf", ires, 0, "seh=0x%08lx", (unsigned long)seh_i);

        /* 5. Mutated VHD footer -> OpenVirtualDisk */
        uint8_t vbuf[1024];
        memcpy(vbuf, kSeedVhd, sizeof(kSeedVhd));
        size_t vlen = sf_mutate_blob(&r, vbuf, sizeof(kSeedVhd), sizeof(vbuf));
        WCHAR vp[MAX_PATH];
        _snwprintf(vp, MAX_PATH, L"%ls\\m3_%llu.vhd", g_tmp_root, (unsigned long long)seed);
        write_file_w(vp, vbuf, (DWORD)vlen);

        sf_set_ctx(cfg, P, seed, step, "blob_vhd");
        volatile DWORD vrc = 999; volatile DWORD seh_v = 0;
        if (g_dll.virtdisk) {
            typedef DWORD (WINAPI *ovd_t)(P8_VST *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
            ovd_t pOpen = (ovd_t)(void *)GetProcAddress(g_dll.virtdisk, "OpenVirtualDisk");
            if (pOpen) {
                SF_TRY {
                    P8_VST vst = { 2, {0} };
                    HANDLE h = INVALID_HANDLE_VALUE;
                    vrc = pOpen(&vst, vp, 0, 0, NULL, &h);
                    if (vrc == 0 && h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h);
                } SF_CATCH(seh_v) {
                } SF_TRY_END;
            }
        }
        DeleteFileW(vp);
        sf_log_step(cfg, P, seed, step++, "blob_vhd", (int64_t)vrc, 0, "seh=0x%08lx", (unsigned long)seh_v);
    }

    DeleteFileW(base_msi);
}

static DWORD WINAPI msi_wim_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    DWORD start = GetTickCount();
    while ((DWORD)(GetTickCount() - start) < 150u) {
        if ((idx & 1u) == 0 && g_dll.msdelta) {
            typedef BOOL (WINAPI *cb_t)(P8_DFT, P8_DFL, P8_DFL, P8_DIN, P8_DIN, P8_DIN, P8_DIN, P8_DIN, const FILETIME *, DWORD, P8_DOUT *);
            typedef BOOL (WINAPI *ab_t)(P8_DFL, P8_DIN, P8_DIN, P8_DOUT *);
            typedef BOOL (WINAPI *df_t)(void *);
            cb_t pCB = (cb_t)(void *)GetProcAddress(g_dll.msdelta, "CreateDeltaB");
            ab_t pAB = (ab_t)(void *)GetProcAddress(g_dll.msdelta, "ApplyDeltaB");
            df_t pDF = (df_t)(void *)GetProcAddress(g_dll.msdelta, "DeltaFree");
            if (pCB && pAB && pDF) {
                const char s[] = "MT_BASE_BLOCK_0123456789";
                const char t[] = "MT_NEW__BLOCK_0123456789!";
                P8_DIN sin = { s, sizeof(s) - 1, FALSE }, tin = { t, sizeof(t) - 1, FALSE }, ein = { NULL, 0, FALSE };
                P8_DOUT dout = {0}, rout = {0};
                FILETIME ft = { 1, 2 };
                if (pCB(1, 0, 0, sin, tin, ein, ein, ein, &ft, 0x8004, &dout) && dout.lpStart) {
                    P8_DIN din = { dout.lpStart, dout.uSize, FALSE };
                    if (pAB(0, sin, din, &rout) && rout.lpStart) pDF(rout.lpStart);
                    pDF(dout.lpStart);
                }
            }
        } else if (g_dll.setupapi) {
            typedef HANDLE (WINAPI *open_t)(LPCWSTR, LPCWSTR, DWORD, PUINT);
            typedef void   (WINAPI *close_t)(HANDLE);
            open_t  pOpen  = (open_t)(void *)GetProcAddress(g_dll.setupapi, "SetupOpenInfFileW");
            close_t pClose = (close_t)(void *)GetProcAddress(g_dll.setupapi, "SetupCloseInfFile");
            WCHAR ip[MAX_PATH];
            _snwprintf(ip, MAX_PATH, L"%ls\\mt_%lu.inf", g_tmp_root, (unsigned long)idx);
            write_file_w(ip, kSeedInf, (DWORD)(sizeof(kSeedInf) - 1));
            if (pOpen && pClose) {
                HANDLE h = pOpen(ip, NULL, 2, NULL);
                if (h != INVALID_HANDLE_VALUE) pClose(h);
            }
            DeleteFileW(ip);
        } else {
            Sleep(1);
        }
    }
    return 0;
}

static void msi_wim_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, msi_wim_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "msi_wim", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 3: etw_dbg (etw, wevtapi, tdh, pdh, winspool_ext, dbgeng, dbghelp, mstask)
 * ============================================================================ */

typedef struct {
    DWORD CStatus;
    FILETIME TimeStamp;
    LONGLONG FirstValue;
    LONGLONG SecondValue;
    DWORD MultiCount;
} P8_PDH_RAW;

typedef struct {
    DWORD CStatus;
    union { LONG longValue; double doubleValue; LONGLONG largeValue; LPCWSTR WideStringValue; };
} P8_PDH_FMT;

typedef struct {
    LONGLONG StartTime;
    LONGLONG EndTime;
    DWORD SampleCount;
    DWORD Reserved;
} P8_PDH_TIME_INFO;

typedef struct {
    union {
        LPCWSTR strLog;
        HANDLE hLog;
    };
    DWORD dwFileFormat;
    DWORD dwFlags;
    DWORD dwMaxSize;
    DWORD dwDefaultLogType;
    P8_PDH_TIME_INFO TimeInfo;
    LPCWSTR strCaption;
    DWORD dwStatus;
    DWORD dwReserved;
    HANDLE hQuery;
} P8_PDH_RELOG_W;

typedef struct {
    DWORD ePropertyType;
    union {
        BYTE propertyByte;
        LPWSTR propertyString;
        LONG propertyInt32;
        LONGLONG propertyInt64;
        struct { DWORD cbBuf; LPVOID pBuf; } propertyBlob;
    } value;
} P8_PRINT_PROP_VAL;

typedef struct {
    LPWSTR propertyName;
    P8_PRINT_PROP_VAL propertyValue;
} P8_PRINT_NAMED_PROP;

typedef struct {
    union {
        UCHAR I8; USHORT I16; ULONG I32; ULONG64 I64;
        float F32; double F64; BYTE RawBytes[24];
    };
    ULONG TailOfRawBytes;
    ULONG Type;
} P8_DEBUG_VALUE;

typedef struct {
    ULONG SizeOfStruct;
    ULONG TypeIndex;
    ULONG64 Reserved[2];
    ULONG Index;
    ULONG Size;
    ULONG64 ModBase;
    ULONG Flags;
    ULONG64 Value;
    ULONG64 Address;
    ULONG Register;
    ULONG Scope;
    ULONG Tag;
    ULONG NameLen;
    ULONG MaxNameLen;
    CHAR Name[1];
} P8_SYMBOL_INFO;

typedef struct { ULONG rva, rvaTo; } P8_OMAP;

typedef struct {
    const IUnknownVtbl *v;
    LONG ref;
} P8FakeDia;

static HRESULT WINAPI fdia_qi(IUnknown *u, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = u; InterlockedIncrement(&((P8FakeDia *)u)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fdia_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((P8FakeDia *)u)->ref); }
static ULONG WINAPI fdia_rl(IUnknown *u) { return (ULONG)InterlockedDecrement(&((P8FakeDia *)u)->ref); }
static const IUnknownVtbl g_fdia_vtbl = { fdia_qi, fdia_ar, fdia_rl };

/* Build static CRIM/WEVT manifest buffer (deterministic) */
static uint32_t append_wevt_str(uint8_t *buf, uint32_t off, const WCHAR *s) {
    uint32_t chars = (uint32_t)wcslen(s) + 1u;
    uint32_t sz = 4u + chars * 2u;
    wr32_le(buf + off, sz);
    memcpy(buf + off + 4, s, chars * 2u);
    return off + ((sz + 3u) & ~3u);
}

static uint32_t build_crim_manifest(uint8_t *crim, size_t cap, const GUID *pguid) {
    memset(crim, 0, cap);
    uint32_t wevt_off = 36u, dir_off = wevt_off + 20u;
    uint32_t keyw_off = dir_off + 24u, keyw_sz = 12u + 32u;
    uint32_t levl_off = keyw_off + keyw_sz, levl_sz = 12u + 12u;
    uint32_t chan_off = levl_off + levl_sz, chan_sz = 12u + 16u;
    uint32_t off = chan_off + chan_sz;
    uint32_t s_kw1 = off; off = append_wevt_str(crim, off, L"KW_IO");
    uint32_t s_kw2 = off; off = append_wevt_str(crim, off, L"KW_NET");
    uint32_t s_lv1 = off; off = append_wevt_str(crim, off, L"LVL_P8");
    uint32_t s_ch1 = off; off = append_wevt_str(crim, off, L"P8/Op");
    uint32_t total = off;

    memcpy(crim, "CRIM", 4);
    wr32_le(crim + 4, total); wr16_le(crim + 8, 5); wr16_le(crim + 10, 1); wr32_le(crim + 12, 1);
    memcpy(crim + 16, pguid, 16); wr32_le(crim + 32, wevt_off);

    memcpy(crim + wevt_off, "WEVT", 4);
    wr32_le(crim + wevt_off + 4, total - wevt_off); wr32_le(crim + wevt_off + 8, 0xFFFFFFFFu);
    wr32_le(crim + wevt_off + 12, 3);
    wr32_le(crim + dir_off + 0, keyw_off); wr32_le(crim + dir_off + 8, levl_off); wr32_le(crim + dir_off + 16, chan_off);

    memcpy(crim + keyw_off, "KEYW", 4); wr32_le(crim + keyw_off + 4, keyw_sz); wr32_le(crim + keyw_off + 8, 2);
    wr64_le(crim + keyw_off + 12, 0x10ull); wr32_le(crim + keyw_off + 20, 0xFFFFFFFFu); wr32_le(crim + keyw_off + 24, s_kw1);
    wr64_le(crim + keyw_off + 28, 0x20ull); wr32_le(crim + keyw_off + 36, 0xFFFFFFFFu); wr32_le(crim + keyw_off + 40, s_kw2);

    memcpy(crim + levl_off, "LEVL", 4); wr32_le(crim + levl_off + 4, levl_sz); wr32_le(crim + levl_off + 8, 1);
    wr32_le(crim + levl_off + 12, 17); wr32_le(crim + levl_off + 16, 0xFFFFFFFFu); wr32_le(crim + levl_off + 20, s_lv1);

    memcpy(crim + chan_off, "CHAN", 4); wr32_le(crim + chan_off + 4, chan_sz); wr32_le(crim + chan_off + 8, 1);
    wr32_le(crim + chan_off + 16, s_ch1); wr32_le(crim + chan_off + 20, 16); wr32_le(crim + chan_off + 24, 0xFFFFFFFFu);
    return total;
}

/* Build minimal deterministic MSF 7.00 PDB with OMAP streams + matching PE */
static int build_omap_pdb_buf(uint8_t *buf, size_t *out_len) {
    const DWORD B = 4096, NB = 9;
    if (!buf || !out_len) return 0;
    memset(buf, 0, NB * B);
    static const char magic[] = "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS\0\0";
    memcpy(buf, magic, 32);
    wr32_le(buf + 32, B); wr32_le(buf + 36, 1); wr32_le(buf + 40, NB);
    wr32_le(buf + 44, 44); wr32_le(buf + 52, 3);
    wr32_le(buf + 3 * B, 4);
    uint8_t *sd = buf + 4 * B;
    wr32_le(sd + 0, 6); wr32_le(sd + 8, 28); wr32_le(sd + 16, 76);
    wr32_le(sd + 20, 16); wr32_le(sd + 24, 8);
    wr32_le(sd + 28, 8); wr32_le(sd + 32, 5); wr32_le(sd + 36, 6); wr32_le(sd + 40, 7);
    uint8_t *s1 = buf + 8 * B;
    wr32_le(s1 + 0, 20000404u); wr32_le(s1 + 4, 0x65000001u); wr32_le(s1 + 8, 1);
    uint8_t *dbi = buf + 5 * B;
    wr32_le(dbi + 0, 0xFFFFFFFFu); wr32_le(dbi + 4, 19990903u); wr32_le(dbi + 8, 1);
    wr16_le(dbi + 20, 0xFFFFu); wr32_le(dbi + 48, 12);
    wr16_le(dbi + 64, 0xFFFFu); wr16_le(dbi + 66, 0xFFFFu); wr16_le(dbi + 68, 0xFFFFu);
    wr16_le(dbi + 70, 4); wr16_le(dbi + 72, 5); wr16_le(dbi + 74, 0xFFFFu);
    uint8_t *ot = buf + 6 * B;
    wr32_le(ot + 0, 0x1000); wr32_le(ot + 4, 0x2000);
    wr32_le(ot + 8, 0x1100); wr32_le(ot + 12, 0x2200);
    uint8_t *of = buf + 7 * B;
    wr32_le(of + 0, 0x2000); wr32_le(of + 4, 0x1000);
    *out_len = (size_t)(NB * B);
    return 1;
}

static int write_pe_for_pdb(const char *exe_path, const char *pdb_path) {
    BYTE pe[1024]; memset(pe, 0, sizeof(pe));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(pe + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.TimeDateStamp = 0x65000001u;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x140000000ULL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(pe + 0x80 + sizeof(IMAGE_NT_HEADERS64));
    memcpy(sec->Name, ".rdata", 6);
    sec->Misc.VirtualSize = 0x200; sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200; sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    IMAGE_DEBUG_DIRECTORY *dd = (IMAGE_DEBUG_DIRECTORY *)(pe + 0x200);
    dd->Type = IMAGE_DEBUG_TYPE_CODEVIEW;
    size_t plen = strlen(pdb_path) + 1;
    if (24 + plen > 0x1C0) return 0;
    dd->SizeOfData = (DWORD)(24 + plen);
    dd->AddressOfRawData = 0x1040; dd->PointerToRawData = 0x240;
    BYTE *cv = pe + 0x240;
    memcpy(cv, "RSDS", 4); wr32_le(cv + 20, 1); memcpy(cv + 24, pdb_path, plen);
    return write_file_a(exe_path, pe, sizeof(pe));
}

static int g_etl_ev_cnt = 0;
static uint64_t g_etl_ev_hash = 0;

static void WINAPI p8_etl_ev_cb(PEVENT_RECORD rec) {
    if (!rec) return;
    if (IsEqualGUID(&rec->EventHeader.ProviderId, &kEtlProvGuid)) {
        g_etl_ev_cnt++;
        if (rec->UserData && rec->UserDataLength > 0)
            g_etl_ev_hash ^= sf_hash_bytes(rec->UserData, rec->UserDataLength);
    }
}

static void etw_dbg_stage1(sf_config_t *cfg) {
    const char *P = "etw_dbg";
    uint32_t step = 0;

    /* 1. tdh: TdhLoadManifestFromMemory + TdhEnumerateProviderFieldInformation + TdhQuery */
    {
        sf_set_ctx(cfg, P, 0, step, "tdh_field_enum");
        ULONG r_ld = 999, r_sz = 999, r_ok = 999, r_q = 999, r_miss = 999, r_ul = 999;
        ULONG n_el = 0;
        if (g_dll.tdh) {
            typedef ULONG (WINAPI *ld_t)(const void *, ULONG);
            typedef ULONG (WINAPI *en_t)(GUID *, ULONG, void *, ULONG *);
            typedef ULONG (WINAPI *qr_t)(GUID *, ULONGLONG, ULONG, void *, ULONG *);
            ld_t pLd = (ld_t)(void *)GetProcAddress(g_dll.tdh, "TdhLoadManifestFromMemory");
            ld_t pUl = (ld_t)(void *)GetProcAddress(g_dll.tdh, "TdhUnloadManifestFromMemory");
            en_t pEn = (en_t)(void *)GetProcAddress(g_dll.tdh, "TdhEnumerateProviderFieldInformation");
            qr_t pQr = (qr_t)(void *)GetProcAddress(g_dll.tdh, "TdhQueryProviderFieldInformation");
            if (pLd && pUl && pEn && pQr) {
                uint8_t crim[512];
                GUID pg = kTdhProvGuid;
                uint32_t csz = build_crim_manifest(crim, sizeof(crim), &pg);
                r_ld = pLd(crim, csz);
                ULONG sz = 0;
                r_sz = pEn(&pg, 0, NULL, &sz);
                uint8_t out[512]; ULONG osz = sizeof(out);
                r_ok = pEn(&pg, 0, out, &osz);
                if (r_ok == 0 && osz >= 8) n_el = rd32_le(out);
                osz = sizeof(out);
                r_q = pQr(&pg, 0x20ull, 0, out, &osz);
                osz = sizeof(out);
                r_miss = pQr(&pg, 0x8000ull, 0, out, &osz);
                r_ul = pUl(crim, csz);
            }
        }
        sf_log_step(cfg, P, 0, step++, "tdh_field_enum", (int64_t)r_ok, 0,
                    "ld=%lu,sz=%lu,n=%lu,q=%lu,m=%lu,ul=%lu",
                    (unsigned long)r_ld, (unsigned long)r_sz, (unsigned long)n_el,
                    (unsigned long)r_q, (unsigned long)r_miss, (unsigned long)r_ul);
    }

    /* 2. pdh: PdhSetCounterValue + PdhGetRawCounterValue + PdhGetFormattedCounterValue */
    {
        sf_set_ctx(cfg, P, 0, step, "pdh_set_counter");
        LONG r_null = -1, r_set = -1, r_fmt = -1;
        int r_rst = 0;
        LONGLONG got_v = 0;
        if (g_dll.pdh) {
            typedef LONG (WINAPI *oq_t)(LPCWSTR, DWORD_PTR, HANDLE *);
            typedef LONG (WINAPI *cq_t)(HANDLE);
            typedef LONG (WINAPI *ac_t)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
            typedef LONG (WINAPI *sc_t)(HANDLE, const P8_PDH_RAW *, DWORD);
            typedef LONG (WINAPI *gf_t)(HANDLE, DWORD, DWORD *, P8_PDH_FMT *);
            typedef VOID (WINAPI *rs_t)(HANDLE);
            oq_t pOQ = (oq_t)(void *)GetProcAddress(g_dll.pdh, "PdhOpenQueryW");
            cq_t pCQ = (cq_t)(void *)GetProcAddress(g_dll.pdh, "PdhCloseQuery");
            ac_t pAC = (ac_t)(void *)GetProcAddress(g_dll.pdh, "PdhAddCounterW");
            sc_t pSC = (sc_t)(void *)GetProcAddress(g_dll.pdh, "PdhSetCounterValue");
            gf_t pGF = (gf_t)(void *)GetProcAddress(g_dll.pdh, "PdhGetFormattedCounterValue");
            rs_t pRS = (rs_t)(void *)GetProcAddress(g_dll.pdh, "PdhResetRelogCounterValues");
            if (pOQ && pCQ && pAC && pSC && pGF && pRS) {
                volatile LONG rn_v = -1;
                DWORD exc_pd = 0;
                SF_TRY { rn_v = pSC(NULL, NULL, 0); } SF_CATCH(exc_pd) { rn_v = (LONG)exc_pd; } SF_TRY_END;
                r_null = rn_v;
                HANDLE hq = NULL, hc = NULL;
                if (pOQ(NULL, 0, &hq) == 0 && hq) {
                    if (pAC(hq, L"\\Memory\\Available Bytes", 0, &hc) == 0 && hc) {
                        P8_PDH_RAW raw = { 0, { 0x12345678u, 0x01DB0000u }, 12345678LL, 77LL, 2 };
                        r_set = pSC(hc, &raw, 0);
                        DWORD cty = 0; P8_PDH_FMT fv; memset(&fv, 0, sizeof(fv));
                        r_fmt = pGF(hc, 0x00000400 /* PDH_FMT_LARGE */, &cty, &fv);
                        if (r_fmt == 0) got_v = fv.largeValue;
                    }
                    pRS(hq); /* returns void on Win11 x64 */
                    r_rst = 1;
                    pCQ(hq);
                }
            }
        }
        sf_log_step(cfg, P, 0, step++, "pdh_set_counter", (int64_t)(uint32_t)r_set, 0,
                    "n=0x%08lx,f=0x%08lx,v=%lld,rs=%d",
                    (unsigned long)(uint32_t)r_null, (unsigned long)(uint32_t)r_fmt,
                    (long long)got_v, r_rst);
    }

    /* 3. winspool_ext: Set/Get/DeleteJobNamedProperty on invalid & NULL-server handle */
    {
        sf_set_ctx(cfg, P, 0, step, "winspool_jnp_edge");
        DWORD r_null = 999, r_set = 999, r_get = 999, r_del = 999;
        if (g_dll.winspool) {
            typedef BOOL  (WINAPI *op_t)(LPWSTR, HANDLE *, void *);
            typedef BOOL  (WINAPI *cp_t)(HANDLE);
            typedef DWORD (WINAPI *sj_t)(HANDLE, DWORD, const P8_PRINT_NAMED_PROP *);
            typedef DWORD (WINAPI *gj_t)(HANDLE, DWORD, LPCWSTR, P8_PRINT_PROP_VAL *);
            typedef DWORD (WINAPI *dj_t)(HANDLE, DWORD, LPCWSTR);
            typedef void  (WINAPI *fp_t)(P8_PRINT_PROP_VAL *);
            op_t pOP = (op_t)(void *)GetProcAddress(g_dll.winspool, "OpenPrinterW");
            cp_t pCP = (cp_t)(void *)GetProcAddress(g_dll.winspool, "ClosePrinter");
            sj_t pSJ = (sj_t)(void *)GetProcAddress(g_dll.winspool, "SetJobNamedProperty");
            gj_t pGJ = (gj_t)(void *)GetProcAddress(g_dll.winspool, "GetJobNamedPropertyValue");
            dj_t pDJ = (dj_t)(void *)GetProcAddress(g_dll.winspool, "DeleteJobNamedProperty");
            fp_t pFP = (fp_t)(void *)GetProcAddress(g_dll.winspool, "FreePrintPropertyValue");
            if (pSJ && pGJ && pDJ) {
                P8_PRINT_NAMED_PROP np; memset(&np, 0, sizeof(np));
                np.propertyName = (LPWSTR)L"P8Key";
                np.propertyValue.ePropertyType = 2;
                np.propertyValue.value.propertyInt32 = 42;
                volatile DWORD rn_v = 999;
                DWORD exc_sp = 0;
                SF_TRY { rn_v = pSJ(NULL, 999999u, &np); } SF_CATCH(exc_sp) { rn_v = exc_sp; } SF_TRY_END;
                r_null = rn_v;
                HANDLE hp = NULL;
                if (pOP && pCP && pOP(NULL, &hp, NULL) && hp) {
                    r_set = pSJ(hp, 42, &np);
                    P8_PRINT_PROP_VAL ov; memset(&ov, 0, sizeof(ov));
                    r_get = pGJ(hp, 42, L"P8Key", &ov);
                    if (r_get == 0 && pFP) pFP(&ov);
                    r_del = pDJ(hp, 42, L"P8Key");
                    pCP(hp);
                }
            }
        }
        sf_log_step(cfg, P, 0, step++, "winspool_jnp_edge", (int64_t)r_set, 0,
                    "n=%lu,g=%lu,d=%lu", (unsigned long)r_null, (unsigned long)r_get,
                    (unsigned long)r_del);
    }

    /* 4. dbghelp: SymGetOmaps + SymSet/GetDiaSession + SymFromAddr MaxNameLen */
    {
        sf_set_ctx(cfg, P, 0, step, "dbghelp_omap_dia");
        BOOL ok_dia = FALSE, ok_om = FALSE;
        DWORD gle_bad = 0;
        ULONG64 cto = 0, cfrom = 0;
        if (g_dll.dbghelp) {
            typedef BOOL    (WINAPI *si_t)(HANDLE, PCSTR, BOOL);
            typedef BOOL    (WINAPI *sc_t)(HANDLE);
            typedef DWORD64 (WINAPI *sl_t)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD, void *, DWORD);
            typedef BOOL    (WINAPI *su_t)(HANDLE, DWORD64);
            typedef BOOL    (WINAPI *sd_t)(HANDLE, DWORD64, void *);
            typedef BOOL    (WINAPI *gd_t)(HANDLE, DWORD64, void **);
            typedef BOOL    (WINAPI *go_t)(HANDLE, DWORD64, P8_OMAP **, DWORD64 *, P8_OMAP **, DWORD64 *);
            si_t pSI = (si_t)(void *)GetProcAddress(g_dll.dbghelp, "SymInitialize");
            sc_t pSC = (sc_t)(void *)GetProcAddress(g_dll.dbghelp, "SymCleanup");
            sl_t pSL = (sl_t)(void *)GetProcAddress(g_dll.dbghelp, "SymLoadModuleEx");
            su_t pSU = (su_t)(void *)GetProcAddress(g_dll.dbghelp, "SymUnloadModule64");
            sd_t pSD = (sd_t)(void *)GetProcAddress(g_dll.dbghelp, "SymSetDiaSession");
            gd_t pGD = (gd_t)(void *)GetProcAddress(g_dll.dbghelp, "SymGetDiaSession");
            go_t pGO = (go_t)(void *)GetProcAddress(g_dll.dbghelp, "SymGetOmaps");
            if (pSI && pSC && pSL && pSU) {
                HANDLE proc = (HANDLE)(ULONG_PTR)0x144071u;
                if (pSI(proc, NULL, FALSE)) {
                    DWORD64 vb = pSL(proc, NULL, "C:\\no_such_p8v.dll", NULL, 0x20000000ULL, 0x10000, NULL, 1 /* SLMFLAG_VIRTUAL */);
                    if (pSD && pGD && vb) {
                        P8FakeDia dia = { &g_fdia_vtbl, 1 };
                        sf_gle_arm();
                        { DWORD exc_dh = 0; SF_TRY { pSD((HANDLE)(ULONG_PTR)0xBADF00Du, vb, &dia); } SF_CATCH(exc_dh) { (void)exc_dh; } SF_TRY_END; }
                        gle_bad = sf_gle_read();
                        void *got = NULL;
                        if (pSD(proc, vb, &dia) && pGD(proc, vb, &got) && got == &dia) {
                            ok_dia = TRUE;
                            ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
                        }
                        { DWORD exc_dh2 = 0; SF_TRY { pSD(proc, vb, NULL); } SF_CATCH(exc_dh2) { (void)exc_dh2; } SF_TRY_END; }
                    }
                    char pdb_p[MAX_PATH + 64], exe_p[MAX_PATH + 64];
                    snprintf(pdb_p, sizeof(pdb_p), "%s\\s1_om.pdb", g_tmp_root_a);
                    snprintf(exe_p, sizeof(exe_p), "%s\\s1_om.exe", g_tmp_root_a);
                    uint8_t *pbuf = (uint8_t *)malloc(9 * 4096);
                    size_t plen = 0;
                    if (pbuf && build_omap_pdb_buf(pbuf, &plen) &&
                        write_file_a(pdb_p, pbuf, (DWORD)plen) && write_pe_for_pdb(exe_p, pdb_p)) {
                        DWORD64 ob = pSL(proc, NULL, exe_p, NULL, 0x25000000ULL, 0x2000, NULL, 0);
                        if (ob && pGO) {
                            P8_OMAP *to = NULL, *fr = NULL;
                            ok_om = pGO(proc, ob, &to, &cto, &fr, &cfrom);
                        }
                        if (ob) pSU(proc, ob);
                    }
                    free(pbuf);
                    DeleteFileA(exe_p);
                    DeleteFileA(pdb_p);
                    pSC(proc);
                }
            }
        }
        sf_log_step(cfg, P, 0, step++, "dbghelp_omap_dia", (ok_dia ? 1 : 0) | (ok_om ? 2 : 0),
                    gle_bad, "to=%llu,fr=%llu", (unsigned long long)cto, (unsigned long long)cfrom);
    }

    /* 5. dbgeng: DebugCreate + GetOutputMask + unattached Evaluate + IDebugAdvanced NULL */
    {
        sf_set_ctx(cfg, P, 0, step, "dbgeng_edge");
        ULONG om = 0; HRESULT hr_ev = E_FAIL, hr_ctx = E_FAIL;
        if (g_dll.dbgeng) {
            typedef HRESULT (WINAPI *dc_t)(const GUID *, void **);
            typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
            typedef ULONG   (WINAPI *rl_t)(void *);
            typedef HRESULT (WINAPI *gom_t)(void *, ULONG *);
            typedef HRESULT (WINAPI *eval_t)(void *, const char *, ULONG, P8_DEBUG_VALUE *, ULONG *);
            typedef HRESULT (WINAPI *ctx_t)(void *, void *, ULONG);
            dc_t pDC = (dc_t)(void *)GetProcAddress(g_dll.dbgeng, "DebugCreate");
            void *cli = NULL;
            if (pDC && pDC(&kIID_IDebugClient, &cli) == S_OK && cli) {
                void **cv = *(void ***)cli;
                ((gom_t)cv[35])(cli, &om);
                void *ctl = NULL;
                if (((qi_t)cv[0])(cli, &kIID_IDebugControl4, &ctl) == S_OK && ctl) {
                    void **ctlv = *(void ***)ctl;
                    P8_DEBUG_VALUE dv; memset(&dv, 0, sizeof(dv));
                    hr_ev = ((eval_t)ctlv[63])(ctl, "1+1", 4, &dv, NULL);
                    ((rl_t)ctlv[2])(ctl);
                }
                void *adv = NULL;
                if (((qi_t)cv[0])(cli, &kIID_IDebugAdvanced, &adv) == S_OK && adv) {
                    void **av = *(void ***)adv;
                    volatile HRESULT hc_tmp = E_FAIL;
                    DWORD exc_ctx = 0;
                    SF_TRY { hc_tmp = ((ctx_t)av[3])(adv, NULL, 64); } SF_CATCH(exc_ctx) { hc_tmp = (HRESULT)exc_ctx; } SF_TRY_END;
                    hr_ctx = hc_tmp;
                    ((rl_t)av[2])(adv);
                }
                ((rl_t)cv[2])(cli);
            }
        }
        sf_log_step(cfg, P, 0, step++, "dbgeng_edge", (int64_t)om, 0,
                    "ev=0x%08lx,cx=0x%08lx", (unsigned long)(uint32_t)hr_ev,
                    (unsigned long)(uint32_t)hr_ctx);
    }

    /* 6. wevtapi + mstask retry props edge probes */
    {
        sf_set_ctx(cfg, P, 0, step, "wevt_mstask_edge");
        DWORD g_empty = 0, g_badxml = 0;
        if (g_dll.wevtapi) {
            typedef HANDLE (WINAPI *eq_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
            typedef BOOL   (WINAPI *ec_t)(HANDLE);
            typedef DWORD  (WINAPI *bx_t)(LPCWSTR, const void *, DWORD, void *, DWORD, BYTE *, DWORD *, DWORD *);
            eq_t pEQ = (eq_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtQuery");
            ec_t pEC = (ec_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtClose");
            bx_t pBX = (bx_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtIntCreateBinXMLFromCustomXML");
            if (pEQ && pEC) {
                sf_gle_arm();
                HANDLE hq = pEQ(NULL, L"Application", L"", 1);
                g_empty = sf_gle_read();
                if (hq) pEC(hq);
            }
            if (pBX) {
                DWORD used = 0, err_info = 0, rc_bx = 0, exc_bx = 0;
                sf_gle_arm();
                SF_TRY { rc_bx = pBX(L"<Event><System></Wrong></Event>", NULL, 0, NULL, 0, NULL, &used, &err_info); } SF_CATCH(exc_bx) { (void)exc_bx; } SF_TRY_END;
                g_badxml = exc_bx ? exc_bx : rc_bx;
            }
        }
        volatile HRESULT hr_rc = E_FAIL, hr_ri = E_FAIL;
        void *ts = NULL;
        if (CoCreateInstance(&kCLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskScheduler, &ts) == S_OK && ts) {
            void **tv = *(void ***)ts;
            typedef HRESULT (WINAPI *nwi_t)(void *, LPCWSTR, const GUID *, const GUID *, void **);
            typedef HRESULT (WINAPI *set_w_t)(void *, WORD);
            typedef HRESULT (WINAPI *get_w_t)(void *, WORD *);
            typedef ULONG   (WINAPI *rl_t)(void *);
            void *task = NULL;
            WCHAR tname[64];
            _snwprintf(tname, 64, L"TitaniaFuzzTask_%lu", (unsigned long)GetCurrentProcessId());
            if (((nwi_t)tv[8])(ts, tname, &kCLSID_CTask, &kIID_ITask, &task) == S_OK && task) {
                void **kv = *(void ***)task;
                DWORD exc_ts = 0;
                /* IScheduledWorkItem: slots 24=SetErrorRetryCount, 25=GetErrorRetryCount */
                SF_TRY { hr_rc = ((set_w_t)kv[24])(task, 3); } SF_CATCH(exc_ts) { hr_rc = (HRESULT)exc_ts; } SF_TRY_END;
                WORD cnt = 0;
                SF_TRY { hr_ri = ((get_w_t)kv[25])(task, &cnt); } SF_CATCH(exc_ts) { hr_ri = (HRESULT)exc_ts; } SF_TRY_END;
                ((rl_t)kv[2])(task);
            }
            ((rl_t)tv[2])(ts);
        }
        sf_log_step(cfg, P, 0, step++, "wevt_mstask_edge", (int64_t)g_empty, g_badxml,
                    "rc=0x%08lx,ri=0x%08lx", (unsigned long)(uint32_t)hr_rc,
                    (unsigned long)(uint32_t)hr_ri);
    }
}

static void etw_dbg_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "etw_dbg";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0xC33EF003ULL);

    WCHAR evtx_p[MAX_PATH];
    _snwprintf(evtx_p, MAX_PATH, L"%ls\\s2_%llu.evtx", g_tmp_root, (unsigned long long)seed);
    int evtx_ready = 0;
    if (g_dll.wevtapi) {
        typedef HANDLE (WINAPI *cl_t)(LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *wx_t)(HANDLE, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *ec_t)(HANDLE);
        cl_t pCL = (cl_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtIntCreateLocalLogfile");
        wx_t pWX = (wx_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtIntWriteXmlEventToLocalLogfile");
        ec_t pEC = (ec_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtClose");
        if (pCL && pWX && pEC) {
            DeleteFileW(evtx_p);
            HANDLE hf = pCL(evtx_p, 0);
            if (hf) {
                pWX(hf, L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                        L"<System><Provider Name='P8Prov'/><EventID>701</EventID><Level>2</Level></System>"
                        L"<EventData><Data Name='K'>alpha</Data></EventData></Event>", 0);
                pWX(hf, L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                        L"<System><Provider Name='P8Prov'/><EventID>702</EventID><Level>4</Level></System>"
                        L"<EventData><Data Name='K'>beta</Data></EventData></Event>", 0);
                pEC(hf);
                evtx_ready = 1;
            }
        }
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op   = sf_rng_u32(&r) % 6u;
        uint32_t arg1 = sf_rng_u32(&r);
        uint32_t arg2 = sf_rng_u32(&r);

        if (op == 0) {
            /* ETW file-mode .etl write -> OpenTraceW -> ProcessTrace */
            sf_set_ctx(cfg, P, seed, step, "etw_file_trace");
            WCHAR etl_p[MAX_PATH], sess_name[64];
            _snwprintf(etl_p, MAX_PATH, L"%ls\\e_%llu_%u.etl", g_tmp_root, (unsigned long long)seed, (unsigned)step);
            _snwprintf(sess_name, 64, L"TitaniaP8Etl_%lu", (unsigned long)GetCurrentProcessId());
            DeleteFileW(etl_p);

            BYTE pb[sizeof(EVENT_TRACE_PROPERTIES) + 1024];
            memset(pb, 0, sizeof(pb));
            EVENT_TRACE_PROPERTIES *pr = (EVENT_TRACE_PROPERTIES *)pb;
            pr->Wnode.BufferSize = sizeof(pb);
            pr->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            pr->LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL;
            pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
            lstrcpyW((WCHAR *)(pb + pr->LogFileNameOffset), etl_p);

            TRACEHANDLE sh = 0;
            ULONG rc = StartTraceW(&sh, sess_name, pr);
            g_etl_ev_cnt = 0; g_etl_ev_hash = 0;
            if (rc == ERROR_SUCCESS && sh) {
                EnableTraceEx2(sh, &kEtlProvGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0xFF, 0, 0, NULL);
                REGHANDLE rh = 0;
                if (EventRegister(&kEtlProvGuid, NULL, NULL, &rh) == ERROR_SUCCESS) {
                    EVENT_DESCRIPTOR ed = { (USHORT)(10 + (arg1 & 7u)), 1, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1 };
                    DWORD payload[2] = { arg1, arg2 };
                    EVENT_DATA_DESCRIPTOR edd;
                    EventDataDescCreate(&edd, payload, sizeof(payload));
                    EventWrite(rh, &ed, 1, &edd);
                    EventUnregister(rh);
                }
                ControlTraceW(sh, NULL, pr, EVENT_TRACE_CONTROL_STOP);

                EVENT_TRACE_LOGFILEW lf; memset(&lf, 0, sizeof(lf));
                lf.LogFileName = etl_p;
                lf.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
                lf.EventRecordCallback = p8_etl_ev_cb;
                TRACEHANDLE ch = OpenTraceW(&lf);
                if (ch != INVALID_PROCESSTRACE_HANDLE && ch != (TRACEHANDLE)(ULONG_PTR)-1) {
                    ProcessTrace(&ch, 1, NULL, NULL);
                    CloseTrace(ch);
                }
            }
            DeleteFileW(etl_p);
            sf_log_step(cfg, P, seed, step, "etw_file_trace", (int64_t)rc, 0,
                        "cnt=%d,h=%016llx", g_etl_ev_cnt, (unsigned long long)g_etl_ev_hash);
        } else if (op == 1) {
            /* WEVT EvtQuery XPath predicate filtering on local temp .evtx */
            sf_set_ctx(cfg, P, seed, step, "wevt_xpath");
            static const WCHAR *kXPaths[4] = {
                L"*[System[(EventID=701)]]",
                L"*[System[(Level<=3)]]",
                L"*[System[(EventID=701) or (EventID=702)]]",
                L"*[System[(EventID=999)]]"
            };
            DWORD got = 0, gle = 0;
            int q_ok = 0;
            if (evtx_ready && g_dll.wevtapi) {
                typedef HANDLE (WINAPI *eq_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
                typedef BOOL   (WINAPI *en_t)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
                typedef BOOL   (WINAPI *ec_t)(HANDLE);
                eq_t pEQ = (eq_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtQuery");
                en_t pEN = (en_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtNext");
                ec_t pEC = (ec_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtClose");
                if (pEQ && pEN && pEC) {
                    sf_gle_arm();
                    HANDLE q = pEQ(NULL, evtx_p, kXPaths[arg1 & 3u], 2 /* EvtQueryFilePath */);
                    gle = sf_gle_read();
                    if (q) {
                        q_ok = 1;
                        HANDLE evs[4] = {0};
                        pEN(q, 4, evs, 0, 0, &got);
                        for (DWORD i = 0; i < got; i++) pEC(evs[i]);
                        pEC(q);
                    }
                }
            }
            sf_log_step(cfg, P, seed, step, "wevt_xpath", q_ok, q_ok ? 0 : gle,
                        "xi=%u,got=%lu", (unsigned)(arg1 & 3u), (unsigned long)got);
        } else if (op == 2) {
            /* PDH SetCounterValue -> CSV log -> PdhRelogW to TSV */
            sf_set_ctx(cfg, P, seed, step, "pdh_relog");
            LONG rc = -1; DWORD scnt = 0;
            if (g_dll.pdh) {
                typedef LONG (WINAPI *oq_t)(LPCWSTR, DWORD_PTR, HANDLE *);
                typedef LONG (WINAPI *cq_t)(HANDLE);
                typedef LONG (WINAPI *ac_t)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
                typedef LONG (WINAPI *sc_t)(HANDLE, const P8_PDH_RAW *, DWORD);
                typedef LONG (WINAPI *ol_t)(LPCWSTR, DWORD, DWORD *, HANDLE, DWORD, LPCWSTR, HANDLE *);
                typedef LONG (WINAPI *cl_t)(HANDLE, DWORD);
                typedef LONG (WINAPI *wr_t)(HANDLE, HANDLE, LONGLONG *);
                typedef LONG (WINAPI *rl_t)(HANDLE, P8_PDH_RELOG_W *);
                oq_t pOQ = (oq_t)(void *)GetProcAddress(g_dll.pdh, "PdhOpenQueryW");
                cq_t pCQ = (cq_t)(void *)GetProcAddress(g_dll.pdh, "PdhCloseQuery");
                ac_t pAC = (ac_t)(void *)GetProcAddress(g_dll.pdh, "PdhAddCounterW");
                sc_t pSC = (sc_t)(void *)GetProcAddress(g_dll.pdh, "PdhSetCounterValue");
                ol_t pOL = (ol_t)(void *)GetProcAddress(g_dll.pdh, "PdhOpenLogW");
                cl_t pCL = (cl_t)(void *)GetProcAddress(g_dll.pdh, "PdhCloseLog");
                wr_t pWR = (wr_t)(void *)GetProcAddress(g_dll.pdh, "PdhWriteRelogSample");
                rl_t pRL = (rl_t)(void *)GetProcAddress(g_dll.pdh, "PdhRelogW");
                if (pOQ && pCQ && pAC && pSC && pOL && pCL && pWR && pRL) {
                    WCHAR csvp[MAX_PATH], tsvp[MAX_PATH];
                    _snwprintf(csvp, MAX_PATH, L"%ls\\p_%llu_%u.csv", g_tmp_root, (unsigned long long)seed, (unsigned)step);
                    _snwprintf(tsvp, MAX_PATH, L"%ls\\p_%llu_%u.tsv", g_tmp_root, (unsigned long long)seed, (unsigned)step);
                    HANDLE hq = NULL, hc = NULL;
                    if (pOQ(NULL, 0, &hq) == 0 && hq) {
                        if (pAC(hq, L"\\Memory\\Available Bytes", 0, &hc) == 0 && hc) {
                            P8_PDH_RAW raw = { 0, { 0x10000000u, 0x01DB0000u }, (LONGLONG)(arg1 & 0xFFFFu), 0, 1 };
                            pSC(hc, &raw, 0);
                            DWORD lt = 1; HANDLE hl = NULL;
                            if (pOL(csvp, 0x00020002, &lt, hq, 0, NULL, &hl) == 0 && hl) {
                                LONGLONG ts1 = 0x01DB000010000000LL;
                                LONGLONG ts2 = 0x01DB000020000000LL;
                                pWR(hl, hq, &ts1);
                                raw.FirstValue = (LONGLONG)((arg1 & 0xFFFFu) + 100u);
                                pSC(hc, &raw, 0);
                                pWR(hl, hq, &ts2);
                                pCL(hl, 0);
                            }
                            DWORD rt = 1; HANDLE hli = NULL;
                            if (pOL(csvp, 0x00010004, &rt, NULL, 0, NULL, &hli) == 0 && hli) {
                                P8_PDH_RELOG_W ri; memset(&ri, 0, sizeof(ri));
                                ri.strLog = tsvp; ri.dwFileFormat = 2; ri.dwFlags = 0x00020002;
                                rc = pRL(hli, &ri);
                                scnt = ri.TimeInfo.SampleCount;
                                if (rc == 0 && ri.hLog) pCL(ri.hLog, 0);
                                pCL(hli, 0);
                            }
                        }
                        pCQ(hq);
                    }
                    DeleteFileW(csvp);
                    DeleteFileW(tsvp);
                }
            }
            sf_log_step(cfg, P, seed, step, "pdh_relog", (int64_t)(uint32_t)rc, 0,
                        "sc=%lu", (unsigned long)scnt);
        } else if (op == 3) {
            /* DbgEng: DebugCreate + IDebugSymbols Set/GetSymbolPath + IDebugControl Disassemble (relative len) */
            sf_set_ctx(cfg, P, seed, step, "dbgeng_sym_dis");
            HRESULT hr = E_FAIL; int sp_ok = 0; ULONG64 dlen = 0;
            if (g_dll.dbgeng) {
                typedef HRESULT (WINAPI *dc_t)(const GUID *, void **);
                typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
                typedef ULONG   (WINAPI *rl_t)(void *);
                typedef HRESULT (WINAPI *setp_t)(void *, const char *);
                typedef HRESULT (WINAPI *getp_t)(void *, char *, ULONG, ULONG *);
                typedef HRESULT (WINAPI *dis_t)(void *, ULONG64, ULONG, char *, ULONG, ULONG *, ULONG64 *);
                typedef HRESULT (WINAPI *att_t)(void *, ULONG64, ULONG, ULONG);
                typedef HRESULT (WINAPI *eval_t)(void *, const char *, ULONG, P8_DEBUG_VALUE *, ULONG *);
                dc_t pDC = (dc_t)(void *)GetProcAddress(g_dll.dbgeng, "DebugCreate");
                void *cli = NULL;
                if (pDC && pDC(&kIID_IDebugClient, &cli) == S_OK && cli) {
                    void **cv = *(void ***)cli;
                    ((att_t)cv[12])(cli, 0, GetCurrentProcessId(), 1 /* NONINVASIVE */);
                    void *sym = NULL;
                    if (((qi_t)cv[0])(cli, &kIID_IDebugSymbols3, &sym) == S_OK && sym) {
                        void **sv = *(void ***)sym;
                        char want[48]; snprintf(want, sizeof(want), "C:\\SymP8_%u", (unsigned)(arg1 & 0xFFu));
                        ((setp_t)sv[41])(sym, want);
                        char got[64] = {0}; ULONG gsz = 0;
                        if (((getp_t)sv[40])(sym, got, sizeof(got), &gsz) == S_OK)
                            sp_ok = (strcmp(got, want) == 0);
                        ((rl_t)sv[2])(sym);
                    }
                    void *ctl = NULL;
                    if (((qi_t)cv[0])(cli, &kIID_IDebugControl4, &ctl) == S_OK && ctl) {
                        void **ctlv = *(void ***)ctl;
                        P8_DEBUG_VALUE dv; memset(&dv, 0, sizeof(dv));
                        ((eval_t)ctlv[63])(ctl, "0x10 + 0x20 * 2", 4, &dv, NULL);
                        static const BYTE kCode[4] = { 0x90, 0xC3, 0xCC, 0x90 };
                        char dbuf[64] = {0}; ULONG dsz = 0; ULONG64 end_off = 0;
                        ULONG64 base = (ULONG64)(uintptr_t)(kCode + (arg2 & 1u));
                        hr = ((dis_t)ctlv[26])(ctl, base, 0, dbuf, sizeof(dbuf), &dsz, &end_off);
                        if (SUCCEEDED(hr) && end_off >= base) dlen = end_off - base;
                        ((rl_t)ctlv[2])(ctl);
                    }
                    ((rl_t)cv[2])(cli);
                }
            }
            sf_log_step(cfg, P, seed, step, "dbgeng_sym_dis", (int64_t)(uint32_t)hr, 0,
                        "sp=%d,dl=%llu", sp_ok, (unsigned long long)dlen);
        } else if (op == 4) {
            /* DbgHelp: SymInitialize + Virtual Mod + SymAddSymbol + SymFromAddr + local SymSrvStoreFile */
            sf_set_ctx(cfg, P, seed, step, "dbghelp_symsrv");
            int ok_bits = 0; DWORD gle = 0;
            if (g_dll.dbghelp) {
                typedef BOOL    (WINAPI *si_t)(HANDLE, PCSTR, BOOL);
                typedef BOOL    (WINAPI *sc_t)(HANDLE);
                typedef DWORD64 (WINAPI *sl_t)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD, void *, DWORD);
                typedef BOOL    (WINAPI *sa_t)(HANDLE, ULONG64, PCSTR, DWORD64, DWORD, DWORD);
                typedef BOOL    (WINAPI *sf_t)(HANDLE, DWORD64, DWORD64 *, P8_SYMBOL_INFO *);
                typedef PCSTR   (WINAPI *ss_t)(HANDLE, PCSTR, PCSTR, DWORD);
                si_t pSI = (si_t)(void *)GetProcAddress(g_dll.dbghelp, "SymInitialize");
                sc_t pSC = (sc_t)(void *)GetProcAddress(g_dll.dbghelp, "SymCleanup");
                sl_t pSL = (sl_t)(void *)GetProcAddress(g_dll.dbghelp, "SymLoadModuleEx");
                sa_t pSA = (sa_t)(void *)GetProcAddress(g_dll.dbghelp, "SymAddSymbol");
                sf_t pSF = (sf_t)(void *)GetProcAddress(g_dll.dbghelp, "SymFromAddr");
                ss_t pSS = (ss_t)(void *)GetProcAddress(g_dll.dbghelp, "SymSrvStoreFile");
                if (pSI && pSC && pSL && pSA && pSF) {
                    HANDLE proc = (HANDLE)(ULONG_PTR)(0x144100u + (step & 7u));
                    if (pSI(proc, NULL, FALSE)) {
                        DWORD64 b = pSL(proc, NULL, "C:\\v_p8.dll", NULL, 0x20000000ULL, 0x10000, NULL, 1);
                        if (b) {
                            ok_bits |= 1;
                            if (pSA(proc, b, "P8FuzzSym", b + 0x100, 0x20, 0)) {
                                ok_bits |= 2;
                                BYTE sbuf[sizeof(P8_SYMBOL_INFO) + 32]; memset(sbuf, 0, sizeof(sbuf));
                                P8_SYMBOL_INFO *si = (P8_SYMBOL_INFO *)sbuf;
                                si->SizeOfStruct = sizeof(P8_SYMBOL_INFO);
                                si->MaxNameLen = 1u + (arg1 % 12u);
                                DWORD64 disp = 0;
                                sf_gle_arm();
                                if (pSF(proc, b + 0x108, &disp, si)) ok_bits |= 4;
                                gle = sf_gle_read();
                            }
                        }
                        if (pSS && (arg2 & 3u) == 0) {
                            char stdir[MAX_PATH + 64], fsrc[MAX_PATH + 64];
                            snprintf(stdir, sizeof(stdir), "%s\\symst_%llu", g_tmp_root_a, (unsigned long long)seed);
                            snprintf(fsrc, sizeof(fsrc), "%s\\pe_%llu.exe", g_tmp_root_a, (unsigned long long)seed);
                            if (write_pe_for_pdb(fsrc, "dummy.pdb")) {
                                PCSTR rp = pSS(proc, stdir, fsrc, (arg1 & 1u) ? 0x08 /* POINTER */ : 0x01 /* COMPRESS */);
                                if (rp != NULL) ok_bits |= 8;
                                DeleteFileA(fsrc);
                            }
                        }
                        pSC(proc);
                    }
                }
            }
            sf_log_step(cfg, P, seed, step, "dbghelp_symsrv", ok_bits, (ok_bits & 4) ? 0 : gle, "ml=%u", (unsigned)(1u + (arg1 % 12u)));
        } else {
            /* winspool + mstask: JobNamedProperty & ITask flags roundtrip */
            sf_set_ctx(cfg, P, seed, step, "spool_mstask_rt");
            DWORD r_sp = 999; DWORD got_fl = 0;
            if (g_dll.winspool) {
                typedef BOOL  (WINAPI *op_t)(LPWSTR, HANDLE *, void *);
                typedef BOOL  (WINAPI *cp_t)(HANDLE);
                typedef DWORD (WINAPI *sj_t)(HANDLE, DWORD, const P8_PRINT_NAMED_PROP *);
                typedef DWORD (WINAPI *dj_t)(HANDLE, DWORD, LPCWSTR);
                op_t pOP = (op_t)(void *)GetProcAddress(g_dll.winspool, "OpenPrinterW");
                cp_t pCP = (cp_t)(void *)GetProcAddress(g_dll.winspool, "ClosePrinter");
                sj_t pSJ = (sj_t)(void *)GetProcAddress(g_dll.winspool, "SetJobNamedProperty");
                dj_t pDJ = (dj_t)(void *)GetProcAddress(g_dll.winspool, "DeleteJobNamedProperty");
                HANDLE hp = NULL;
                if (pOP && pCP && pSJ && pDJ && pOP(NULL, &hp, NULL) && hp) {
                    P8_PRINT_NAMED_PROP np; memset(&np, 0, sizeof(np));
                    np.propertyName = (LPWSTR)L"Tag";
                    np.propertyValue.ePropertyType = 2;
                    np.propertyValue.value.propertyInt32 = (LONG)(arg1 & 0x7FFFu);
                    r_sp = pSJ(hp, 50 + (arg2 & 3u), &np);
                    pDJ(hp, 50 + (arg2 & 3u), L"Tag");
                    pCP(hp);
                }
            }
            void *ts = NULL;
            if (CoCreateInstance(&kCLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskScheduler, &ts) == S_OK && ts) {
                void **tv = *(void ***)ts;
                typedef HRESULT (WINAPI *nwi_t)(void *, LPCWSTR, const GUID *, const GUID *, void **);
                typedef HRESULT (WINAPI *sf_t)(void *, DWORD);
                typedef HRESULT (WINAPI *gf_t)(void *, DWORD *);
                typedef ULONG   (WINAPI *rl_t)(void *);
                void *task = NULL;
                WCHAR tname[64];
                _snwprintf(tname, 64, L"TitaniaFuzzT2_%lu_%u", (unsigned long)GetCurrentProcessId(), (unsigned)(step & 3u));
                if (((nwi_t)tv[8])(ts, tname, &kCLSID_CTask, &kIID_ITask, &task) == S_OK && task) {
                    void **kv = *(void ***)task;
                    /* IScheduledWorkItem: slot 28=SetFlags, slot 29=GetFlags */
                    ((sf_t)kv[28])(task, arg1 & 0x3Fu);
                    ((gf_t)kv[29])(task, &got_fl);
                    ((rl_t)kv[2])(task);
                }
                ((rl_t)tv[2])(ts);
            }
            sf_log_step(cfg, P, seed, step, "spool_mstask_rt", (int64_t)r_sp, 0,
                        "fl=0x%lx", (unsigned long)got_fl);
        }
    }

    DeleteFileW(evtx_p);
}

static void etw_dbg_stage3a(sf_config_t *cfg) {
    const char *P = "etw_dbg";
    uint32_t step = 0;

    uint8_t crim_seed[512];
    uint32_t crim_seed_sz = build_crim_manifest(crim_seed, sizeof(crim_seed), &kTdhProvGuid);
    uint8_t *pdb_seed = (uint8_t *)malloc(9 * 4096);
    size_t pdb_seed_sz = 0;
    if (pdb_seed) build_omap_pdb_buf(pdb_seed, &pdb_seed_sz);

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A030003ULL);

        /* 1. Mutated ETL header -> OpenTraceW + ProcessTrace */
        uint8_t ebuf[512];
        memcpy(ebuf, kSeedEtl, sizeof(kSeedEtl));
        size_t elen = sf_mutate_blob(&r, ebuf, sizeof(kSeedEtl), sizeof(ebuf));
        WCHAR ep[MAX_PATH];
        _snwprintf(ep, MAX_PATH, L"%ls\\m3_%llu.etl", g_tmp_root, (unsigned long long)seed);
        write_file_w(ep, ebuf, (DWORD)elen);

        sf_set_ctx(cfg, P, seed, step, "blob_etl");
        volatile int eres = 0; volatile DWORD egle = 0, seh_e = 0;
        SF_TRY {
            EVENT_TRACE_LOGFILEW lf; memset(&lf, 0, sizeof(lf));
            lf.LogFileName = ep;
            lf.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
            lf.EventRecordCallback = p8_etl_ev_cb;
            sf_gle_arm();
            TRACEHANDLE ch = OpenTraceW(&lf);
            egle = sf_gle_read();
            if (ch != INVALID_PROCESSTRACE_HANDLE && ch != (TRACEHANDLE)(ULONG_PTR)-1) {
                eres = 1;
                if (ProcessTrace(&ch, 1, NULL, NULL) == ERROR_SUCCESS) eres = 2;
                CloseTrace(ch);
            }
        } SF_CATCH(seh_e) {
        } SF_TRY_END;
        DeleteFileW(ep);
        sf_log_step(cfg, P, seed, step++, "blob_etl", eres, eres ? 0 : egle,
                    "seh=0x%08lx", (unsigned long)seh_e);

        /* 2. Mutated EVTX + mutated XPath -> EvtQuery + EvtIntCreateBinXMLFromCustomXML */
        uint8_t xbuf[512];
        memcpy(xbuf, kSeedEvtx, sizeof(kSeedEvtx));
        size_t xlen = sf_mutate_blob(&r, xbuf, sizeof(kSeedEvtx), sizeof(xbuf));
        WCHAR xp[MAX_PATH];
        _snwprintf(xp, MAX_PATH, L"%ls\\m3_%llu.evtx", g_tmp_root, (unsigned long long)seed);
        write_file_w(xp, xbuf, (DWORD)xlen);

        uint8_t qmut[96];
        static const char kBaseQ[] = "*[System[(EventID=701) and (Level<=4)]]";
        memcpy(qmut, kBaseQ, sizeof(kBaseQ) - 1);
        size_t qlen = sf_mutate_blob(&r, qmut, sizeof(kBaseQ) - 1, sizeof(qmut) - 1);
        qmut[qlen] = '\0';
        WCHAR qw[96];
        int qwn = MultiByteToWideChar(CP_UTF8, 0, (const char *)qmut, (int)qlen, qw, 95);
        if (qwn < 0) qwn = 0;
        qw[qwn] = L'\0';

        sf_set_ctx(cfg, P, seed, step, "blob_evtx_xpath");
        volatile int evres = 0; volatile DWORD evgle = 0, seh_ev = 0;
        if (g_dll.wevtapi) {
            typedef HANDLE (WINAPI *eq_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
            typedef BOOL   (WINAPI *ec_t)(HANDLE);
            eq_t pEQ = (eq_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtQuery");
            ec_t pEC = (ec_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtClose");
            if (pEQ && pEC) {
                SF_TRY {
                    sf_gle_arm();
                    HANDLE hq = pEQ(NULL, xp, qw, 2);
                    evgle = sf_gle_read();
                    if (hq) { evres = 1; pEC(hq); }
                } SF_CATCH(seh_ev) {
                } SF_TRY_END;
            }
        }
        DeleteFileW(xp);
        sf_log_step(cfg, P, seed, step++, "blob_evtx_xpath", evres, evres ? 0 : evgle,
                    "seh=0x%08lx", (unsigned long)seh_ev);

        /* 3. Mutated CRIM/WEVT manifest -> TdhLoadManifestFromMemory */
        uint8_t cmut[640];
        memcpy(cmut, crim_seed, crim_seed_sz);
        size_t clen = sf_mutate_blob(&r, cmut, crim_seed_sz, sizeof(cmut));

        sf_set_ctx(cfg, P, seed, step, "blob_tdh_crim");
        volatile ULONG trc = 999; volatile DWORD seh_t = 0;
        if (g_dll.tdh) {
            typedef ULONG (WINAPI *ld_t)(const void *, ULONG);
            ld_t pLd = (ld_t)(void *)GetProcAddress(g_dll.tdh, "TdhLoadManifestFromMemory");
            ld_t pUl = (ld_t)(void *)GetProcAddress(g_dll.tdh, "TdhUnloadManifestFromMemory");
            if (pLd && pUl) {
                SF_TRY {
                    trc = pLd(cmut, (ULONG)clen);
                    if (trc == 0) pUl(cmut, (ULONG)clen);
                } SF_CATCH(seh_t) {
                } SF_TRY_END;
            }
        }
        sf_log_step(cfg, P, seed, step++, "blob_tdh_crim", (int64_t)trc, 0,
                    "seh=0x%08lx", (unsigned long)seh_t);

        /* 4. Mutated PDH CSV log -> PdhOpenLogW + PdhRelogW */
        uint8_t pmut[512];
        size_t plen0 = sizeof(kSeedPdhCsv) - 1;
        memcpy(pmut, kSeedPdhCsv, plen0);
        size_t plen = sf_mutate_blob(&r, pmut, plen0, sizeof(pmut));
        WCHAR pp[MAX_PATH], po[MAX_PATH];
        _snwprintf(pp, MAX_PATH, L"%ls\\m3_%llu.csv", g_tmp_root, (unsigned long long)seed);
        _snwprintf(po, MAX_PATH, L"%ls\\m3_%llu_o.tsv", g_tmp_root, (unsigned long long)seed);
        write_file_w(pp, pmut, (DWORD)plen);

        sf_set_ctx(cfg, P, seed, step, "blob_pdh_csv");
        volatile LONG prc = -1; volatile DWORD seh_p = 0;
        if (g_dll.pdh) {
            typedef LONG (WINAPI *ol_t)(LPCWSTR, DWORD, DWORD *, HANDLE, DWORD, LPCWSTR, HANDLE *);
            typedef LONG (WINAPI *cl_t)(HANDLE, DWORD);
            typedef LONG (WINAPI *rl_t)(HANDLE, P8_PDH_RELOG_W *);
            ol_t pOL = (ol_t)(void *)GetProcAddress(g_dll.pdh, "PdhOpenLogW");
            cl_t pCL = (cl_t)(void *)GetProcAddress(g_dll.pdh, "PdhCloseLog");
            rl_t pRL = (rl_t)(void *)GetProcAddress(g_dll.pdh, "PdhRelogW");
            if (pOL && pCL && pRL) {
                SF_TRY {
                    DWORD rt = 1; HANDLE hli = NULL;
                    prc = pOL(pp, 0x00010004, &rt, NULL, 0, NULL, &hli);
                    if (prc == 0 && hli) {
                        P8_PDH_RELOG_W ri; memset(&ri, 0, sizeof(ri));
                        ri.strLog = po; ri.dwFileFormat = 2; ri.dwFlags = 0x00020002;
                        prc = pRL(hli, &ri);
                        if (prc == 0 && ri.hLog) pCL(ri.hLog, 0);
                        pCL(hli, 0);
                    }
                } SF_CATCH(seh_p) {
                } SF_TRY_END;
            }
        }
        DeleteFileW(pp);
        DeleteFileW(po);
        sf_log_step(cfg, P, seed, step++, "blob_pdh_csv", (int64_t)(uint32_t)prc, 0,
                    "seh=0x%08lx", (unsigned long)seh_p);

        /* 5. Mutated PDB OMAP -> SymLoadModuleEx + SymGetOmaps */
        sf_set_ctx(cfg, P, seed, step, "blob_pdb_omap");
        volatile int ores = 0; volatile DWORD seh_o = 0;
        uint8_t *pm = (pdb_seed && pdb_seed_sz > 0) ? (uint8_t *)malloc(pdb_seed_sz + 64) : NULL;
        size_t mlen = 0;
        if (pm) {
            memcpy(pm, pdb_seed, pdb_seed_sz);
            mlen = sf_mutate_blob(&r, pm, pdb_seed_sz, pdb_seed_sz + 64);
        }
        if (pm && g_dll.dbghelp) {
            char mpdb[MAX_PATH + 64], mexe[MAX_PATH + 64];
            snprintf(mpdb, sizeof(mpdb), "%s\\m3_%llu.pdb", g_tmp_root_a, (unsigned long long)seed);
            snprintf(mexe, sizeof(mexe), "%s\\m3_%llu.exe", g_tmp_root_a, (unsigned long long)seed);
            if (write_file_a(mpdb, pm, (DWORD)mlen) && write_pe_for_pdb(mexe, mpdb)) {
                typedef BOOL    (WINAPI *si_t)(HANDLE, PCSTR, BOOL);
                typedef BOOL    (WINAPI *sc_t)(HANDLE);
                typedef DWORD64 (WINAPI *sl_t)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD, void *, DWORD);
                typedef BOOL    (WINAPI *su_t)(HANDLE, DWORD64);
                typedef BOOL    (WINAPI *go_t)(HANDLE, DWORD64, P8_OMAP **, DWORD64 *, P8_OMAP **, DWORD64 *);
                si_t pSI = (si_t)(void *)GetProcAddress(g_dll.dbghelp, "SymInitialize");
                sc_t pSC = (sc_t)(void *)GetProcAddress(g_dll.dbghelp, "SymCleanup");
                sl_t pSL = (sl_t)(void *)GetProcAddress(g_dll.dbghelp, "SymLoadModuleEx");
                su_t pSU = (su_t)(void *)GetProcAddress(g_dll.dbghelp, "SymUnloadModule64");
                go_t pGO = (go_t)(void *)GetProcAddress(g_dll.dbghelp, "SymGetOmaps");
                if (pSI && pSC && pSL && pSU && pGO) {
                    SF_TRY {
                        HANDLE proc = (HANDLE)(ULONG_PTR)0x144300u;
                        if (pSI(proc, NULL, FALSE)) {
                            DWORD64 ob = pSL(proc, NULL, mexe, NULL, 0x26000000ULL, 0x2000, NULL, 0);
                            if (ob) {
                                ores = 1;
                                P8_OMAP *to = NULL, *fr = NULL; DWORD64 ct = 0, cf = 0;
                                if (pGO(proc, ob, &to, &ct, &fr, &cf)) ores = 2;
                                pSU(proc, ob);
                            }
                            pSC(proc);
                        }
                    } SF_CATCH(seh_o) {
                    } SF_TRY_END;
                }
            }
            DeleteFileA(mexe);
            DeleteFileA(mpdb);
        }
        free(pm);
        sf_log_step(cfg, P, seed, step++, "blob_pdb_omap", ores, 0, "seh=0x%08lx", (unsigned long)seh_o);
    }

    free(pdb_seed);
}

static DWORD WINAPI etw_dbg_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD start = GetTickCount();
    while ((DWORD)(GetTickCount() - start) < 150u) {
        if (idx == 0) {
            REGHANDLE rh = 0;
            if (EventRegister(&kEtlProvGuid, NULL, NULL, &rh) == ERROR_SUCCESS) {
                EVENT_DESCRIPTOR ed = { 1, 1, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1 };
                DWORD d = 0x1440u;
                EVENT_DATA_DESCRIPTOR edd;
                EventDataDescCreate(&edd, &d, sizeof(d));
                EventWrite(rh, &ed, 1, &edd);
                EventUnregister(rh);
            }
        } else if (idx == 1 && g_dll.wevtapi) {
            typedef DWORD (WINAPI *bx_t)(LPCWSTR, const void *, DWORD, void *, DWORD, BYTE *, DWORD *, DWORD *);
            bx_t pBX = (bx_t)(void *)GetProcAddress(g_dll.wevtapi, "EvtIntCreateBinXMLFromCustomXML");
            if (pBX) {
                BYTE b[256]; DWORD used = 0, err_info = 0;
                DWORD exc_bx = 0;
                SF_TRY {
                    pBX(L"<Event><System><EventID>1</EventID></System></Event>", NULL, 0, NULL, sizeof(b), b, &used, &err_info);
                } SF_CATCH(exc_bx) { (void)exc_bx; } SF_TRY_END;
            }
        } else if (g_dll.dbghelp) {
            typedef BOOL    (WINAPI *si_t)(HANDLE, PCSTR, BOOL);
            typedef BOOL    (WINAPI *sc_t)(HANDLE);
            typedef DWORD64 (WINAPI *sl_t)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD, void *, DWORD);
            si_t pSI = (si_t)(void *)GetProcAddress(g_dll.dbghelp, "SymInitialize");
            sc_t pSC = (sc_t)(void *)GetProcAddress(g_dll.dbghelp, "SymCleanup");
            sl_t pSL = (sl_t)(void *)GetProcAddress(g_dll.dbghelp, "SymLoadModuleEx");
            if (pSI && pSC && pSL) {
                HANDLE p = (HANDLE)(ULONG_PTR)(0x144800u + idx);
                if (pSI(p, NULL, FALSE)) {
                    pSL(p, NULL, "C:\\mt_v.dll", NULL, 0x20000000ULL, 0x1000, NULL, 1);
                    pSC(p);
                }
            }
        } else {
            Sleep(1);
        }
    }
    CoUninitialize();
    return 0;
}

static void etw_dbg_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, etw_dbg_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "etw_dbg", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * Main Entry Point
 * ============================================================================ */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int prc = sf_parse_args(&cfg, argc, argv);
    if (prc > 0) return 0;
    if (prc < 0) return 2;

    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    init_dyn_dlls();
    sf_veh_begin();

    if (!sf_make_temp_dir(g_tmp_root, MAX_PATH, L"p8s7_fuzz")) {
        fprintf(stderr, "FAIL: sf_make_temp_dir failed\n");
        return 1;
    }
    WideCharToMultiByte(CP_ACP, 0, g_tmp_root, -1, g_tmp_root_a, MAX_PATH, NULL, NULL);
    _snwprintf(g_reg_subkey, 128, L"Software\\TitaniaFuzz_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(g_reg_subkey_a, sizeof(g_reg_subkey_a), "Software\\TitaniaFuzz_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE wd_h = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "media_av")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) media_av_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                media_av_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            media_av_stage3a(&cfg);
            media_av_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "msi_wim")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) msi_wim_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                msi_wim_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            msi_wim_stage3a(&cfg);
            msi_wim_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "etw_dbg")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) etw_dbg_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                etw_dbg_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            etw_dbg_stage3a(&cfg);
            etw_dbg_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd_h);
    sf_veh_end();
    cleanup_reg_tree();
    sf_rm_tree(g_tmp_root);
    MFShutdown();
    CoUninitialize();
    WSACleanup();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8S7_FUZZ_MEDIA_INST_DIAG_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds,
                   (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8S7_FUZZ_MEDIA_INST_DIAG_1440 FAILED (%u failures)\n", cfg.failures);
    return 1;
}
