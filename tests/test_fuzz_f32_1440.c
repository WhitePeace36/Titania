/*
 * test_fuzz_f32_1440.c: Dual-arch regression tests for Pass-1 Wave F32 Win11 26100 parity (#122-#123):
 *   #123 src/dinput.cpp           : Real Win11 216-byte RIFF FORC + 16B GUID + LIST/efct + 140B header + "data"
 *                                   subchunks .ffe writer & parser parity (round-trip, DX5, odd padding, empty,
 *                                   riff_sz high-bit, truncation 0x8007001B, GUID/dwSize DIERR_INVALIDPARAM,
 *                                   bad "data"/DIENVELOPE skip -> DI_OK n=0, corrupt LIST size, legacy LIST efcl)
 *   #122 src/oleaut32_typelib.cpp : CLSID_PSDispatch GetIDsOfNames conformant string NDR bound/NUL failures
 *                                   raise RPC_S_INVALID_BOUND (1734) vs truncated header RPC_X_BAD_STUB_DATA (1783)
 */
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <dinput.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v)
{
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}
static DWORD rd32(const BYTE *p)
{
    return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24);
}

static BOOL write_blob_w(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, buf, len, &w, NULL) && w == len);
    CloseHandle(h);
    return ok;
}

static DWORD read_blob_w(const WCHAR *path, BYTE *buf, DWORD cap)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return (DWORD)-1;
    DWORD sz = GetFileSize(h, NULL), got = 0;
    if (sz == INVALID_FILE_SIZE || sz > cap || (sz > 0 && (!ReadFile(h, buf, sz, &got, NULL) || got != sz))) {
        CloseHandle(h);
        return (DWORD)-1;
    }
    CloseHandle(h);
    return sz;
}

/* =====================================================================
 * #123: DirectInput8 .ffe RIFF FORC Win11 26100 format & parser parity
 * ===================================================================== */
static const GUID kIID_IDirectInput8W_  = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA,0x99,0x5D,0x64,0xED,0x36,0x97,0x00 } };
static const GUID kGUID_SysKeyboard_    = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID kGUID_ConstantForce_  = { 0x13541C20, 0x8E33, 0x11D0, { 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35 } };
static const GUID kGUID_Sine_           = { 0x13541C23, 0x8E33, 0x11D0, { 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35 } };
static const GUID kGUID_FORC_File_      = { 0x5B582552, 0x1234, 0x11D0, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };

typedef struct {
    int count;
    int stop_after;
    char names[4][MAX_PATH];
    GUID guids[4];
    DWORD flags[4];
    DWORD dur[4];
    DWORD gain[4];
    DWORD cAxes[4];
    DWORD axis0[4];
    LONG  dir0[4];
    int   has_env[4];
    DWORD env_atk[4];
    DWORD cbSpec[4];
    BYTE  spec[4][32];
} F32FfeCtx;

static BOOL CALLBACK f32_ffe_cb(LPCDIFILEEFFECT fe, LPVOID pv)
{
    F32FfeCtx *c = (F32FfeCtx *)pv;
    if (c->count < 4 && fe && fe->lpDiEffect) {
        int i = c->count;
        strncpy(c->names[i], fe->szFriendlyName, MAX_PATH - 1);
        c->names[i][MAX_PATH - 1] = 0;
        c->guids[i] = fe->GuidEffect;
        c->flags[i] = fe->lpDiEffect->dwFlags;
        c->dur[i]   = fe->lpDiEffect->dwDuration;
        c->gain[i]  = fe->lpDiEffect->dwGain;
        c->cAxes[i] = fe->lpDiEffect->cAxes;
        c->axis0[i] = (fe->lpDiEffect->cAxes && fe->lpDiEffect->rgdwAxes) ? fe->lpDiEffect->rgdwAxes[0] : 0;
        c->dir0[i]  = (fe->lpDiEffect->cAxes && fe->lpDiEffect->rglDirection) ? fe->lpDiEffect->rglDirection[0] : 0;
        c->has_env[i] = fe->lpDiEffect->lpEnvelope != NULL;
        c->env_atk[i] = fe->lpDiEffect->lpEnvelope ? fe->lpDiEffect->lpEnvelope->dwAttackLevel : 0;
        c->cbSpec[i]  = fe->lpDiEffect->cbTypeSpecificParams;
        if (fe->lpDiEffect->lpvTypeSpecificParams && fe->lpDiEffect->cbTypeSpecificParams <= sizeof(c->spec[i]))
            memcpy(c->spec[i], fe->lpDiEffect->lpvTypeSpecificParams, fe->lpDiEffect->cbTypeSpecificParams);
    }
    c->count++;
    return (c->stop_after > 0 && c->count >= c->stop_after) ? DIENUM_STOP : DIENUM_CONTINUE;
}

static void test_123_ffe_riff_parity(void)
{
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    CHECK(hDi != NULL, "123: LoadLibrary dinput8.dll");
    if (!hDi) return;
    typedef HRESULT (WINAPI *fn_dic)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
    fn_dic pDic = (fn_dic)(void *)GetProcAddress(hDi, "DirectInput8Create");
    CHECK(pDic != NULL, "123: GetProcAddress DirectInput8Create");
    if (!pDic) { FreeLibrary(hDi); return; }

    IDirectInput8W *di = NULL;
    HRESULT hr = pDic(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_IDirectInput8W_, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "123: DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) { FreeLibrary(hDi); return; }

    IDirectInputDevice8W *kb = NULL;
    hr = IDirectInput8_CreateDevice(di, &kGUID_SysKeyboard_, &kb, NULL);
    CHECK(hr == DI_OK && kb != NULL, "123: CreateDevice SysKeyboard hr=0x%08lx", (unsigned long)hr);
    if (!kb) { IDirectInput8_Release(di); FreeLibrary(hDi); return; }

    WCHAR tdir[MAX_PATH], fp[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    _snwprintf(fp, MAX_PATH, L"%ls\\titania_f32_%lu.ffe", tdir, (unsigned long)GetCurrentProcessId());

    /* 1. Exact Win11 216-byte wire format for 1 ConstantForce effect without envelope */
    DWORD ax1[1] = { 0 };
    LONG  dir1[1] = { 1 };
    DICONSTANTFORCE cf = { 5000 };
    DIEFFECT e_seed;
    memset(&e_seed, 0, sizeof(e_seed));
    e_seed.dwSize = sizeof(DIEFFECT);
    e_seed.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS;
    e_seed.dwDuration = 100000;
    e_seed.dwGain = 10000;
    e_seed.dwTriggerButton = DIEB_NOTRIGGER;
    e_seed.cAxes = 1;
    e_seed.rgdwAxes = ax1;
    e_seed.rglDirection = dir1;
    e_seed.cbTypeSpecificParams = sizeof(cf);
    e_seed.lpvTypeSpecificParams = &cf;

    DIFILEEFFECT fe_seed;
    memset(&fe_seed, 0, sizeof(fe_seed));
    fe_seed.dwSize = sizeof(fe_seed);
    fe_seed.GuidEffect = kGUID_ConstantForce_;
    fe_seed.lpDiEffect = &e_seed;
    strcpy(fe_seed.szFriendlyName, "Seed");

    hr = IDirectInputDevice8_WriteEffectToFile(kb, fp, 1, &fe_seed, 0);
    CHECK(hr == DI_OK, "123: WriteEffectToFile 1-effect hr=0x%08lx", (unsigned long)hr);

    BYTE base[512];
    DWORD base_len = read_blob_w(fp, base, sizeof(base));
    CHECK(base_len == 216u, "123: exact Win11 .ffe length == 216 (got %lu)", (unsigned long)base_len);
    if (base_len == 216u) {
        CHECK(memcmp(base + 0, "RIFF", 4) == 0 && rd32(base + 4) == 208u && memcmp(base + 8, "FORC", 4) == 0,
              "123: RIFF/208/FORC header");
        CHECK(memcmp(base + 12, &kGUID_FORC_File_, 16) == 0, "123: 16B FORC format GUID at offset 12");
        CHECK(memcmp(base + 28, "LIST", 4) == 0 && rd32(base + 32) == 180u && memcmp(base + 36, "efct", 4) == 0,
              "123: LIST/180/efct at offset 28");
        CHECK(strcmp((const char *)(base + 40), "Seed") == 0 && base[44] == 0 && base[103] == 0,
              "123: 64B NUL-padded friendly name at offset 40");
        CHECK(rd32(base + 104) == 56u && rd32(base + 132) == 1u && rd32(base + 144) == 0u && rd32(base + 148) == 4u,
              "123: 56B DIEFFECT_32 at offset 104");
        CHECK(memcmp(base + 160, &kGUID_ConstantForce_, 16) == 0 && rd32(base + 176) == 0u,
              "123: GuidEffect + reserved 0 at offset 160..179");
        CHECK(memcmp(base + 180, "data", 4) == 0 && rd32(base + 184) == 4u &&
              memcmp(base + 192, "data", 4) == 0 && rd32(base + 196) == 4u &&
              memcmp(base + 204, "data", 4) == 0 && rd32(base + 208) == 4u &&
              rd32(base + 212) == 5000u,
              "123: three 12B data subchunks (axes/dirs/spec) at offset 180..215");
    }

    F32FfeCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
    CHECK(hr == DI_OK && ctx.count == 1 && strcmp(ctx.names[0], "Seed") == 0 &&
          IsEqualGUID(&ctx.guids[0], &kGUID_ConstantForce_) && ctx.dur[0] == 100000u &&
          ctx.gain[0] == 10000u && ctx.cAxes[0] == 1u && ctx.axis0[0] == 0u && ctx.dir0[0] == 1 &&
          ctx.has_env[0] == 0 && ctx.cbSpec[0] == 4u && rd32(ctx.spec[0]) == 5000u,
          "123: 1-effect roundtrip hr=0x%08lx n=%d name=%s", (unsigned long)hr, ctx.count, ctx.names[0]);

    /* 2. 2-effect round-trip with DIENVELOPE + odd-sized 5B spec (RIFF pad) + DIENUM_STOP */
    DIENVELOPE env = { sizeof(DIENVELOPE), 1234, 50000, 4321, 60000 };
    BYTE odd_spec[5] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
    DIEFFECT e2_a = e_seed;
    e2_a.lpEnvelope = &env;
    DIEFFECT e2_b = e_seed;
    e2_b.cAxes = 0;
    e2_b.rgdwAxes = NULL;
    e2_b.rglDirection = NULL;
    e2_b.cbTypeSpecificParams = sizeof(odd_spec);
    e2_b.lpvTypeSpecificParams = odd_spec;
    DIFILEEFFECT fes2[2];
    memset(fes2, 0, sizeof(fes2));
    fes2[0].dwSize = sizeof(DIFILEEFFECT); fes2[0].GuidEffect = kGUID_ConstantForce_; fes2[0].lpDiEffect = &e2_a; strcpy(fes2[0].szFriendlyName, "WithEnv");
    fes2[1].dwSize = sizeof(DIFILEEFFECT); fes2[1].GuidEffect = kGUID_Sine_;          fes2[1].lpDiEffect = &e2_b; strcpy(fes2[1].szFriendlyName, "OddSpecNoAxes");

    hr = IDirectInputDevice8_WriteEffectToFile(kb, fp, 2, fes2, 0);
    CHECK(hr == DI_OK, "123: WriteEffectToFile 2-effect hr=0x%08lx", (unsigned long)hr);
    memset(&ctx, 0, sizeof(ctx));
    hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
    CHECK(hr == DI_OK && ctx.count == 2 &&
          strcmp(ctx.names[0], "WithEnv") == 0 && ctx.has_env[0] == 1 && ctx.env_atk[0] == 1234u &&
          strcmp(ctx.names[1], "OddSpecNoAxes") == 0 && ctx.has_env[1] == 0 && ctx.cAxes[1] == 0u &&
          ctx.cbSpec[1] == 5u && memcmp(ctx.spec[1], odd_spec, 5) == 0,
          "123: 2-effect + env + odd-spec + 0-axes roundtrip hr=0x%08lx n=%d", (unsigned long)hr, ctx.count);

    memset(&ctx, 0, sizeof(ctx));
    ctx.stop_after = 1;
    hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
    CHECK(hr == DI_OK && ctx.count == 1, "123: DIENUM_STOP stops after 1st effect (n=%d)", ctx.count);

    /* 3. Empty 0-entry .ffe (28 bytes) -> DI_OK, n=0 */
    hr = IDirectInputDevice8_WriteEffectToFile(kb, fp, 0, NULL, 0);
    CHECK(hr == DI_OK, "123: WriteEffectToFile 0 entries hr=0x%08lx", (unsigned long)hr);
    BYTE empty_raw[64];
    DWORD empty_len = read_blob_w(fp, empty_raw, sizeof(empty_raw));
    CHECK(empty_len == 28u, "123: 0-entry .ffe length == 28 (got %lu)", (unsigned long)empty_len);
    memset(&ctx, 0, sizeof(ctx));
    hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
    CHECK(hr == DI_OK && ctx.count == 0, "123: 0-entry EnumEffectsInFile DI_OK n=0 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

    /* 4. Win11 26100 mutation & error parity on base 216-byte blob */
    if (base_len == 216u) {
        BYTE mut[320];

        /* 4a. High-bit riff_sz mutation (s=16 m=3 flip@7) on >= 28B file succeeds */
        memcpy(mut, base, base_len);
        mut[7] ^= 0x08u;
        CHECK(write_blob_w(fp, mut, base_len), "123: write riff_sz high-bit mut");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 1, "123: riff_sz>file_size on 216B file -> DI_OK n=1 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

        /* 4b. Truncated 12B RIFF with riff_sz=208 -> 0x8007001B; 20B with riff_sz=12 -> DIERR_INVALIDPARAM */
        CHECK(write_blob_w(fp, base, 12), "123: write 12B trunc");
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == (HRESULT)0x8007001Bu, "123: 12B trunc RIFF -> 0x8007001B (got 0x%08lx)", (unsigned long)hr);

        memcpy(mut, base, 20);
        wr32(mut + 4, 12u);
        CHECK(write_blob_w(fp, mut, 20), "123: write 20B short GUID");
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DIERR_INVALIDPARAM, "123: 20B riff_sz=12 -> DIERR_INVALIDPARAM (got 0x%08lx)", (unsigned long)hr);

        /* 4c. Bad FORC GUID -> DIERR_INVALIDPARAM */
        memcpy(mut, base, base_len);
        mut[13] ^= 0x01u;
        CHECK(write_blob_w(fp, mut, base_len), "123: write bad FORC GUID");
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DIERR_INVALIDPARAM, "123: bad FORC GUID -> DIERR_INVALIDPARAM (got 0x%08lx)", (unsigned long)hr);

        /* 4d. Truncated 140B effect header (len=178) -> 0x8007001B */
        CHECK(write_blob_w(fp, base, 178), "123: write 178B trunc hdr");
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == (HRESULT)0x8007001Bu, "123: truncated 140B effect hdr -> 0x8007001B (got 0x%08lx)", (unsigned long)hr);

        /* 4e. DX5 dwSize=52 succeeds; bad dwSize=48 returns DIERR_INVALIDPARAM */
        memcpy(mut, base, base_len);
        wr32(mut + 104, 52u);
        CHECK(write_blob_w(fp, mut, base_len), "123: write DX5 dwSize=52");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 1, "123: DX5 dwSize=52 -> DI_OK n=1 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

        wr32(mut + 104, 48u);
        CHECK(write_blob_w(fp, mut, base_len), "123: write bad dwSize=48");
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DIERR_INVALIDPARAM, "123: bad dwSize=48 -> DIERR_INVALIDPARAM (got 0x%08lx)", (unsigned long)hr);

        /* 4f. Corrupt "data" tag / mismatched data length / truncated data payload -> DI_OK with n=0 */
        memcpy(mut, base, base_len);
        mut[183] = 'X'; /* "datX" */
        CHECK(write_blob_w(fp, mut, base_len), "123: write corrupt data tag");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 0, "123: bad data tag skips effect -> DI_OK n=0 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

        memcpy(mut, base, base_len);
        wr32(mut + 208, 8u); /* spec data says 8B vs cbSpec=4 */
        CHECK(write_blob_w(fp, mut, base_len), "123: write mismatched data sz");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 0, "123: mismatched data sz skips effect -> DI_OK n=0 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

        /* 4g. Corrupt LIST size (csz=1 and csz=0x7F0000B4) -> DI_OK n=1 without loop/double-emit */
        memcpy(mut, base, base_len);
        wr32(mut + 32, 1u);
        CHECK(write_blob_w(fp, mut, base_len), "123: write csz=1");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 1, "123: corrupt LIST csz=1 -> DI_OK n=1 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

        wr32(mut + 32, 0x7F0000B4u);
        CHECK(write_blob_w(fp, mut, base_len), "123: write huge csz");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 1, "123: corrupt huge LIST csz -> DI_OK n=1 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

        /* 4h. Unknown chunk + non-efct LIST before valid LIST/efct are skipped cleanly */
        BYTE pre[28 + 12 + 12 + 188];
        memcpy(pre, base, 28);
        wr32(pre + 4, (DWORD)(sizeof(pre) - 8));
        memcpy(pre + 28, "JUNK", 4); wr32(pre + 32, 4u); wr32(pre + 36, 0x12345678u);
        memcpy(pre + 40, "LIST", 4); wr32(pre + 44, 4u); memcpy(pre + 48, "skip", 4);
        memcpy(pre + 52, base + 28, 188);
        CHECK(write_blob_w(fp, pre, sizeof(pre)), "123: write JUNK+LIST/skip+efct");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 1 && strcmp(ctx.names[0], "Seed") == 0,
              "123: skipped JUNK+LIST/skip -> DI_OK n=1 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);

        /* 4i. Legacy direct offset-12 LIST/efcl -> LIST/eff  container still accepted */
        BYTE efcl[12 + 8 + 4 + 8 + 4 + 8 + 56];
        memset(efcl, 0, sizeof(efcl));
        memcpy(efcl + 0, "RIFF", 4); wr32(efcl + 4, (DWORD)(sizeof(efcl) - 8)); memcpy(efcl + 8, "FORC", 4);
        memcpy(efcl + 12, "LIST", 4); wr32(efcl + 16, (DWORD)(sizeof(efcl) - 20)); memcpy(efcl + 20, "efcl", 4);
        memcpy(efcl + 24, "LIST", 4); wr32(efcl + 28, (DWORD)(sizeof(efcl) - 32)); memcpy(efcl + 32, "eff ", 4);
        memcpy(efcl + 36, "data", 4); wr32(efcl + 40, 56u);
        memcpy(efcl + 44, &kGUID_ConstantForce_, 16);
        CHECK(write_blob_w(fp, efcl, sizeof(efcl)), "123: write legacy efcl");
        memset(&ctx, 0, sizeof(ctx));
        hr = IDirectInputDevice8_EnumEffectsInFile(kb, fp, f32_ffe_cb, &ctx, 0);
        CHECK(hr == DI_OK && ctx.count == 1, "123: legacy offset-12 LIST efcl/eff -> DI_OK n=1 (hr=0x%08lx n=%d)", (unsigned long)hr, ctx.count);
    }

    DeleteFileW(fp);
    IDirectInputDevice8_Release(kb);
    IDirectInput8_Release(di);
    FreeLibrary(hDi);
}

/* =====================================================================
 * #122: PSDispatch GetIDsOfNames conformant string NDR exception parity
 * ===================================================================== */
static const GUID kCLSID_PSDispatch_  = { 0x00020420, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_IPSFactoryBuf_ = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID kIID_IRpcChanBuf_   = { 0xD5F56B60, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };

typedef struct { const IRpcChannelBufferVtbl *lpVtbl; LONG refs; } StubChan;
static HRESULT WINAPI sc_qi(IRpcChannelBuffer *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IRpcChanBuf_)) { *o = T; ((StubChan *)T)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sc_ar(IRpcChannelBuffer *T) { return (ULONG)InterlockedIncrement(&((StubChan *)T)->refs); }
static ULONG WINAPI sc_rl(IRpcChannelBuffer *T) { return (ULONG)InterlockedDecrement(&((StubChan *)T)->refs); }
static HRESULT WINAPI sc_getbuf(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, REFIID r)
{
    (void)T; (void)r;
    m->Buffer = CoTaskMemAlloc(m->cbBuffer ? m->cbBuffer : 16);
    return m->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI sc_send(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, ULONG *s) { (void)T; (void)m; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI sc_free(IRpcChannelBuffer *T, RPCOLEMESSAGE *m) { (void)T; if (m->Buffer) { CoTaskMemFree(m->Buffer); m->Buffer = NULL; } return S_OK; }
static HRESULT WINAPI sc_dest(IRpcChannelBuffer *T, DWORD *d, void **p) { (void)T; if (d) *d = MSHCTX_INPROC; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI sc_conn(IRpcChannelBuffer *T) { (void)T; return S_OK; }
static const IRpcChannelBufferVtbl g_sc_vtbl = { sc_qi, sc_ar, sc_rl, sc_getbuf, sc_send, sc_free, sc_dest, sc_conn };

typedef struct { const IDispatchVtbl *lpVtbl; LONG refs; } MockDisp;
static HRESULT WINAPI md_qi(IDispatch *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { *o = T; ((MockDisp *)T)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(IDispatch *T) { return (ULONG)InterlockedIncrement(&((MockDisp *)T)->refs); }
static ULONG WINAPI md_rl(IDispatch *T) { return (ULONG)InterlockedDecrement(&((MockDisp *)T)->refs); }
static HRESULT WINAPI md_gtic(IDispatch *T, UINT *p) { (void)T; *p = 0; return S_OK; }
static HRESULT WINAPI md_gti(IDispatch *T, UINT i, LCID l, ITypeInfo **p) { (void)T; (void)i; (void)l; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gids(IDispatch *T, REFIID r, LPOLESTR *nms, UINT c, LCID l, DISPID *ids)
{
    (void)T; (void)r; (void)l;
    for (UINT i = 0; i < c; i++) ids[i] = (nms[i] && wcscmp(nms[i], L"Hello") == 0) ? 101 : DISPID_UNKNOWN;
    return S_OK;
}
static HRESULT WINAPI md_inv(IDispatch *T, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)T; (void)d; (void)r; (void)l; (void)f; (void)dp; (void)vr; (void)ei; (void)ae;
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl g_md_vtbl = { md_qi, md_ar, md_rl, md_gtic, md_gti, md_gids, md_inv };

static jmp_buf g_jb;
static volatile DWORD g_exc = 0;
static volatile LONG g_armed = 0;
static LONG CALLBACK rpc_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_armed && (c == 1783u || c == 1734u || c == 1733u || c == 1780u)) {
        g_armed = 0;
        g_exc = c;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD call_stub_raw(IRpcStubBuffer *stub, IRpcChannelBuffer *ch, ULONG method, BYTE *buf, ULONG len, HRESULT *out_hr, DISPID *out_dispid0)
{
    RPCOLEMESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.Buffer = buf;
    msg.cbBuffer = len;
    msg.iMethod = method;
    msg.dataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;
    PVOID vh = AddVectoredExceptionHandler(1, rpc_veh);
    g_exc = 0;
    HRESULT hr = S_OK;
    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        hr = IRpcStubBuffer_Invoke(stub, &msg, ch);
        g_armed = 0;
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (out_dispid0) *out_dispid0 = -1;
    if (msg.Buffer && msg.Buffer != buf) {
        if (out_dispid0 && msg.cbBuffer >= 8) *out_dispid0 = (DISPID)rd32((const BYTE *)msg.Buffer + 4);
        CoTaskMemFree(msg.Buffer);
    }
    if (out_hr) *out_hr = hr;
    return g_exc;
}

/* Build IDispatch::GetIDsOfNames (iMethod=5) NDR request for 1 conformant LPOLESTR */
static ULONG build_gids_msg(BYTE *b, DWORD max_c, DWORD off, DWORD act_c, const WCHAR *chars, DWORD nchars)
{
    memset(b, 0, 128);
    ULONG p = 0;
    p += 16;                          /* riid = IID_NULL */
    wr32(b + p, 1u); p += 4;          /* max_names = 1 */
    wr32(b + p, 0x00020000u); p += 4; /* rgszNames[0] referent ptr */
    wr32(b + p, max_c); p += 4;       /* conformant string max_count */
    wr32(b + p, off);   p += 4;       /* offset */
    wr32(b + p, act_c); p += 4;       /* actual_count */
    for (DWORD i = 0; i < nchars; i++) { wr16(b + p, (WORD)chars[i]); p += 2; }
    p = (p + 3u) & ~3u;
    wr32(b + p, 1u); p += 4;          /* cNames = 1 */
    wr32(b + p, 0u); p += 4;          /* lcid = 0 */
    return p;
}

static void test_122_psoa_lpolestr_bounds(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "122: CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    IPSFactoryBuffer *psf = NULL;
    hr = CoGetClassObject(&kCLSID_PSDispatch_, CLSCTX_INPROC_SERVER, NULL, &kIID_IPSFactoryBuf_, (void **)&psf);
    CHECK(hr == S_OK && psf != NULL, "122: CoGetClassObject PSDispatch hr=0x%08lx", (unsigned long)hr);
    if (!psf) { CoUninitialize(); return; }

    MockDisp srv = { &g_md_vtbl, 1 };
    StubChan ch  = { &g_sc_vtbl, 1 };
    IRpcStubBuffer *stub = NULL;
    hr = IPSFactoryBuffer_CreateStub(psf, &IID_IDispatch, (IUnknown *)&srv, &stub);
    CHECK(hr == S_OK && stub != NULL, "122: CreateStub IDispatch hr=0x%08lx", (unsigned long)hr);
    if (stub) {
        BYTE buf[128];
        HRESULT rhr = S_OK;
        DISPID id0 = -1;
        static const WCHAR kHello[6] = { 'H','e','l','l','o', 0 };
        static const WCHAR kNoNul[4] = { 'A','B','C','D' };

        /* Valid GetIDsOfNames round-trip */
        ULONG len = build_gids_msg(buf, 6, 0, 6, kHello, 6);
        DWORD exc = call_stub_raw(stub, (IRpcChannelBuffer *)&ch, 5, buf, len, &rhr, &id0);
        CHECK(exc == 0 && rhr == S_OK && id0 == 101,
              "122: valid GetIDsOfNames exc=%lu hr=0x%08lx id0=%ld", (unsigned long)exc, (unsigned long)rhr, (long)id0);

        /* off != 0 -> RPC_S_INVALID_BOUND (1734) */
        len = build_gids_msg(buf, 6, 1, 6, kHello, 6);
        exc = call_stub_raw(stub, (IRpcChannelBuffer *)&ch, 5, buf, len, &rhr, NULL);
        CHECK(exc == 1734u, "122: lpolestr off!=0 -> 1734 (got %lu)", (unsigned long)exc);

        /* act_c == 0 -> RPC_S_INVALID_BOUND (1734) */
        len = build_gids_msg(buf, 6, 0, 0, kHello, 0);
        exc = call_stub_raw(stub, (IRpcChannelBuffer *)&ch, 5, buf, len, &rhr, NULL);
        CHECK(exc == 1734u, "122: lpolestr act_c==0 -> 1734 (got %lu)", (unsigned long)exc);

        /* act_c > max_c -> RPC_S_INVALID_BOUND (1734) */
        len = build_gids_msg(buf, 4, 0, 6, kHello, 6);
        exc = call_stub_raw(stub, (IRpcChannelBuffer *)&ch, 5, buf, len, &rhr, NULL);
        CHECK(exc == 1734u, "122: lpolestr act_c>max_c -> 1734 (got %lu)", (unsigned long)exc);

        /* act_c * 2 > rem -> RPC_S_INVALID_BOUND (1734) */
        len = build_gids_msg(buf, 200, 0, 200, kHello, 6);
        exc = call_stub_raw(stub, (IRpcChannelBuffer *)&ch, 5, buf, len, &rhr, NULL);
        CHECK(exc == 1734u, "122: lpolestr act_c*2>rem -> 1734 (got %lu)", (unsigned long)exc);

        /* Missing NUL terminator -> RPC_S_INVALID_BOUND (1734) */
        len = build_gids_msg(buf, 4, 0, 4, kNoNul, 4);
        exc = call_stub_raw(stub, (IRpcChannelBuffer *)&ch, 5, buf, len, &rhr, NULL);
        CHECK(exc == 1734u, "122: lpolestr missing NUL -> 1734 (got %lu)", (unsigned long)exc);

        /* Truncated 12B conformant string header (only 8B left after ptr) -> RPC_X_BAD_STUB_DATA (1783) */
        len = build_gids_msg(buf, 6, 0, 6, kHello, 6);
        exc = call_stub_raw(stub, (IRpcChannelBuffer *)&ch, 5, buf, 24u + 8u, &rhr, NULL);
        CHECK(exc == 1783u, "122: lpolestr truncated header -> 1783 (got %lu)", (unsigned long)exc);

        IRpcStubBuffer_Release(stub);
    }
    IPSFactoryBuffer_Release(psf);
    CoUninitialize();
}

int main(void)
{
    test_123_ffe_riff_parity();
    test_122_psoa_lpolestr_bounds();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F32_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F32_1440 OK (%d checks)\n", g_pass);
    return 0;
}
