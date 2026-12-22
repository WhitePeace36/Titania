#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dshow.h>
#include <dvdmedia.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kCLSID_WMAsfReader = { 0x187463a0, 0x5bb7, 0x11d3, { 0xac, 0xbe, 0x00, 0x80, 0xc7, 0x5e, 0x24, 0x6e } };
static const GUID kCLSID_FilterMapper2 = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterMapper3 = { 0xb79bb0b1, 0x33c1, 0x11d1, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75 } };
static const GUID kIID_IBaseFilter = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFileSourceFilter = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterGraph = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IPropertyBag = { 0x55272a00, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const GUID kMEDIATYPE_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMEDIATYPE_Video = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMEDIASUBTYPE_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMEDIASUBTYPE_MP3 = { 0x00000055, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMEDIASUBTYPE_WMV1 = { 0x31564d57, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kFORMAT_VideoInfo = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFORMAT_VideoInfo2 = { 0xf72a76a0, 0xeb0a, 0x11d0, { 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba } };

/* ASF object GUIDs */
static const GUID kAsfHeader     = { 0x75b22630, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };
static const GUID kAsfFileProps  = { 0x8cabdca1, 0xa947, 0x11cf, { 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
static const GUID kAsfStreamProp = { 0xb7dc0791, 0xa9b7, 0x11cf, { 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
static const GUID kAsfBitrateProp= { 0x7bf875ce, 0x468d, 0x11d1, { 0x8d, 0x82, 0x00, 0x60, 0x97, 0xc9, 0xa2, 0xb2 } };
static const GUID kAsfVideoMedia = { 0xbc19efc0, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
static const GUID kAsfAudioMedia = { 0xf8699e40, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };

static void put_u16(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(BYTE *p, uint64_t v) { memcpy(p, &v, 8); }

static BOOL write_synthetic_asf(const WCHAR *path, DWORD max_br, DWORD pkt_sz,
                                DWORD aud_avg_bps, WORD aud_blk, DWORD explicit_vid_br)
{
    BYTE buf[1024];
    memset(buf, 0, sizeof(buf));
    size_t pos = 30;
    DWORD obj_cnt = 0;

    /* File Properties Object (104 bytes) */
    memcpy(buf + pos, &kAsfFileProps, 16);
    put_u64(buf + pos + 16, 104);
    put_u32(buf + pos + 92, pkt_sz);
    put_u32(buf + pos + 96, pkt_sz);
    put_u32(buf + pos + 100, max_br);
    pos += 104;
    obj_cnt++;

    /* Optional Stream Bitrate Properties Object */
    if (explicit_vid_br) {
        size_t sz = 26 + 2 * 6;
        memcpy(buf + pos, &kAsfBitrateProp, 16);
        put_u64(buf + pos + 16, sz);
        put_u16(buf + pos + 24, 2);
        put_u16(buf + pos + 26, 1);
        put_u32(buf + pos + 28, explicit_vid_br);
        put_u16(buf + pos + 32, 2);
        put_u32(buf + pos + 34, aud_avg_bps * 8u);
        pos += sz;
        obj_cnt++;
    }

    /* Video Stream Properties Object (stream 1, 64x48 WMV1) */
    {
        DWORD tlen = 11 + sizeof(BITMAPINFOHEADER);
        size_t sz = 78 + tlen;
        memcpy(buf + pos, &kAsfStreamProp, 16);
        put_u64(buf + pos + 16, sz);
        memcpy(buf + pos + 24, &kAsfVideoMedia, 16);
        put_u32(buf + pos + 64, tlen);
        put_u16(buf + pos + 72, 1);
        BYTE *td = buf + pos + 78;
        put_u32(td + 0, 64);
        put_u32(td + 4, 48);
        td[8] = 2;
        put_u16(td + 9, sizeof(BITMAPINFOHEADER));
        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(BITMAPINFOHEADER);
        bih.biWidth = 64;
        bih.biHeight = 48;
        bih.biPlanes = 1;
        bih.biBitCount = 24;
        bih.biCompression = MAKEFOURCC('W','M','V','1');
        bih.biSizeImage = 64 * 48 * 3;
        memcpy(td + 11, &bih, sizeof(bih));
        pos += sz;
        obj_cnt++;
    }

    /* Audio Stream Properties Object (stream 2, MSAUDIO1) */
    {
        DWORD tlen = sizeof(WAVEFORMATEX) + 4;
        size_t sz = 78 + tlen;
        memcpy(buf + pos, &kAsfStreamProp, 16);
        put_u64(buf + pos + 16, sz);
        memcpy(buf + pos + 24, &kAsfAudioMedia, 16);
        put_u32(buf + pos + 64, tlen);
        put_u16(buf + pos + 72, 2);
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof(wf));
        wf.wFormatTag = 0x160;
        wf.nChannels = 1;
        wf.nSamplesPerSec = 44100;
        wf.nAvgBytesPerSec = aud_avg_bps;
        wf.nBlockAlign = aud_blk;
        wf.wBitsPerSample = 16;
        wf.cbSize = 4;
        memcpy(buf + pos + 78, &wf, sizeof(wf));
        pos += sz;
        obj_cnt++;
    }

    /* Top-level ASF Header Object */
    memcpy(buf, &kAsfHeader, 16);
    put_u64(buf + 16, pos);
    put_u32(buf + 24, obj_cnt);
    buf[28] = 1;
    buf[29] = 2;

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD written = 0;
    BOOL ok = WriteFile(h, buf, (DWORD)pos, &written, NULL) && written == (DWORD)pos;
    CloseHandle(h);
    return ok;
}

static void check_asf_video_bitrate(const WCHAR *path, DWORD expected_br, const char *label)
{
    IBaseFilter *filter = NULL;
    IFileSourceFilter *fsrc = NULL;
    IFilterGraph *graph = NULL;
    IPin *pin = NULL;
    IEnumMediaTypes *en = NULL;
    HRESULT hr;

    hr = CoCreateInstance(&kCLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&filter);
    CHECK(hr == S_OK && filter, "%s: CoCreateInstance(WMAsfReader) hr=%#lx", label, (unsigned long)hr);
    if (!filter) return;

    hr = IBaseFilter_QueryInterface(filter, &kIID_IFileSourceFilter, (void **)&fsrc);
    CHECK(hr == S_OK && fsrc, "%s: QI(IFileSourceFilter) hr=%#lx", label, (unsigned long)hr);
    hr = IFileSourceFilter_Load(fsrc, path, NULL);
    CHECK(hr == S_OK, "%s: Load hr=%#lx", label, (unsigned long)hr);

    hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, (void **)&graph);
    CHECK(hr == S_OK && graph, "%s: CoCreateInstance(FilterGraph) hr=%#lx", label, (unsigned long)hr);
    hr = IFilterGraph_AddFilter(graph, filter, L"asf");
    CHECK(hr == S_OK, "%s: AddFilter hr=%#lx", label, (unsigned long)hr);

    hr = IBaseFilter_FindPin(filter, L"Raw Video 0", &pin);
    CHECK(hr == S_OK && pin, "%s: FindPin(Raw Video 0) hr=%#lx", label, (unsigned long)hr);
    if (pin) {
        hr = IPin_EnumMediaTypes(pin, &en);
        CHECK(hr == S_OK && en, "%s: EnumMediaTypes hr=%#lx", label, (unsigned long)hr);
        if (en) {
            AM_MEDIA_TYPE *mt = NULL;
            int idx = 0;
            while (IEnumMediaTypes_Next(en, 1, &mt, NULL) == S_OK && mt) {
                if (idx == 0) {
                    CHECK(IsEqualGUID(&mt->formattype, &kFORMAT_VideoInfo2), "%s: mt0 formattype", label);
                    CHECK(mt->cbFormat >= sizeof(VIDEOINFOHEADER2) && mt->pbFormat, "%s: mt0 size %lu", label, (unsigned long)mt->cbFormat);
                    if (mt->cbFormat >= sizeof(VIDEOINFOHEADER2) && mt->pbFormat) {
                        const VIDEOINFOHEADER2 *v2 = (const VIDEOINFOHEADER2 *)mt->pbFormat;
                        CHECK(v2->dwBitRate == expected_br, "%s: vih2 dwBitRate=%lu expected=%lu",
                              label, (unsigned long)v2->dwBitRate, (unsigned long)expected_br);
                    }
                } else if (idx == 1) {
                    CHECK(IsEqualGUID(&mt->formattype, &kFORMAT_VideoInfo), "%s: mt1 formattype", label);
                    CHECK(mt->cbFormat >= sizeof(VIDEOINFOHEADER) && mt->pbFormat, "%s: mt1 size %lu", label, (unsigned long)mt->cbFormat);
                    if (mt->cbFormat >= sizeof(VIDEOINFOHEADER) && mt->pbFormat) {
                        const VIDEOINFOHEADER *v1 = (const VIDEOINFOHEADER *)mt->pbFormat;
                        CHECK(v1->dwBitRate == expected_br, "%s: vih1 dwBitRate=%lu expected=%lu",
                              label, (unsigned long)v1->dwBitRate, (unsigned long)expected_br);
                    }
                }
                if (mt->pbFormat) CoTaskMemFree(mt->pbFormat);
                if (mt->pUnk) IUnknown_Release(mt->pUnk);
                CoTaskMemFree(mt);
                idx++;
            }
            CHECK(idx == 2, "%s: expected 2 video media types, got %d", label, idx);
            IEnumMediaTypes_Release(en);
        }
        IPin_Release(pin);
    }

    if (graph) IFilterGraph_Release(graph);
    if (fsrc) IFileSourceFilter_Release(fsrc);
    IBaseFilter_Release(filter);
}

static void test_asf_reader_bitrate(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    DWORD len = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(len > 0 && len < MAX_PATH - 40, "GetTempPathW failed");
    if (!len) return;

    /* Case 1: No Stream Bitrate Properties (test.wmv parameters -> exact Win11 189464 bps) */
    swprintf(path, MAX_PATH, L"%ls\\wave_bl_asf1.wmv", tmp_dir);
    CHECK(write_synthetic_asf(path, 328000, 3200, 16000, 743, 0), "write asf1");
    check_asf_video_bitrate(path, 189464, "asf_no_bitrate_prop");
    DeleteFileW(path);

    /* Case 2: Explicit Stream Bitrate Properties takes precedence */
    swprintf(path, MAX_PATH, L"%ls\\wave_bl_asf2.wmv", tmp_dir);
    CHECK(write_synthetic_asf(path, 500000, 3200, 16000, 743, 250000), "write asf2");
    check_asf_video_bitrate(path, 250000, "asf_explicit_bitrate_prop");
    DeleteFileW(path);

    /* Case 3: Degenerate pkt_sz <= 12 falls back cleanly without division by zero */
    swprintf(path, MAX_PATH, L"%ls\\wave_bl_asf3.wmv", tmp_dir);
    CHECK(write_synthetic_asf(path, 328000, 8, 16000, 743, 0), "write asf3");
    check_asf_video_bitrate(path, 200000, "asf_small_pkt_fallback");
    DeleteFileW(path);

    /* Case 4: block_align == 0 falls back to avg_Bps without division by zero */
    swprintf(path, MAX_PATH, L"%ls\\wave_bl_asf4.wmv", tmp_dir);
    CHECK(write_synthetic_asf(path, 328000, 3200, 16000, 0, 0), "write asf4");
    check_asf_video_bitrate(path, 199248, "asf_zero_block_align");
    DeleteFileW(path);

    /* Case 5: known audio wire rate >= total wire rate -> no unsigned underflow (dwBitRate == 0) */
    swprintf(path, MAX_PATH, L"%ls\\wave_bl_asf5.wmv", tmp_dir);
    CHECK(write_synthetic_asf(path, 100000, 3200, 16000, 743, 0), "write asf5");
    check_asf_video_bitrate(path, 0, "asf_known_exceeds_max_no_underflow");
    DeleteFileW(path);
}

static void test_filter_mapper_builtins_and_dmos(void)
{
    IFilterMapper3 *mapper = NULL;
    IEnumMoniker *en = NULL;
    HRESULT hr;

    hr = CoCreateInstance(&kCLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterMapper3, (void **)&mapper);
    CHECK(hr == S_OK && mapper, "CoCreateInstance(FilterMapper2) hr=%#lx", (unsigned long)hr);
    if (!mapper) return;

    /* 1. MERIT_UNLIKELY, bInputNeeded=TRUE, bRender=FALSE:
     *    must enumerate builtin DMOs in merit order (after MERIT_PREFERRED, before MERIT_UNLIKELY),
     *    and DMO moniker BindToObject(IID_IBaseFilter) must wrap via DMOWrapperFilter. */
    hr = IFilterMapper3_EnumMatchingFilters(mapper, &en, 0, TRUE, 0x400000, TRUE,
                                            0, NULL, NULL, &GUID_NULL, FALSE, FALSE, 0, NULL, NULL, &GUID_NULL);
    CHECK(hr == S_OK && en, "EnumMatchingFilters(UNLIKELY) hr=%#lx", (unsigned long)hr);
    if (en) {
        IMoniker *m = NULL;
        int idx = 0, idx_vr = -1, idx_mp3_dmo = -1, idx_wave_parser = -1;
        int dmo_count = 0, has_wmv_dmo = 0, has_wma_dmo = 0, has_cc_dmo = 0, has_vmr7 = 0;
        IMoniker *bind_dmo = NULL;

        while (IEnumMoniker_Next(en, 1, &m, NULL) == S_OK && m) {
            IPropertyBag *bag = NULL;
            WCHAR *disp = NULL;
            VARIANT var;
            VariantInit(&var);

            hr = IMoniker_GetDisplayName(m, NULL, NULL, &disp);
            CHECK(hr == S_OK && disp, "GetDisplayName hr=%#lx", (unsigned long)hr);

            hr = IMoniker_BindToStorage(m, NULL, NULL, &kIID_IPropertyBag, (void **)&bag);
            CHECK(hr == S_OK && bag, "BindToStorage hr=%#lx", (unsigned long)hr);
            if (bag) {
                hr = IPropertyBag_Read(bag, L"FriendlyName", &var, NULL);
                CHECK(hr == S_OK && var.vt == VT_BSTR && var.bstrVal, "Read(FriendlyName) hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && var.vt == VT_BSTR && var.bstrVal) {
                    if (idx_vr < 0 && !wcscmp(var.bstrVal, L"Video Renderer")) idx_vr = idx;
                    if (!wcscmp(var.bstrVal, L"Video Mixing Renderer")) has_vmr7 = 1;
                    if (!wcscmp(var.bstrVal, L"Wave Parser")) idx_wave_parser = idx;
                    if (!wcscmp(var.bstrVal, L"WMVideo Decoder DMO")) has_wmv_dmo = 1;
                    if (!wcscmp(var.bstrVal, L"WMAudio Decoder DMO")) has_wma_dmo = 1;
                    if (!wcscmp(var.bstrVal, L"Color Converter DMO")) has_cc_dmo = 1;
                    if (!wcscmp(var.bstrVal, L"MP3 Decoder DMO")) {
                        idx_mp3_dmo = idx;
                        if (!bind_dmo) {
                            IMoniker_AddRef(m);
                            bind_dmo = m;
                        }
                    }
                }
                IPropertyBag_Release(bag);
            }
            if (disp && wcsncmp(disp, L"@device:dmo:", 12) == 0)
                dmo_count++;
            if (disp) CoTaskMemFree(disp);
            VariantClear(&var);
            IMoniker_Release(m);
            idx++;
        }
        IEnumMoniker_Release(en);

        CHECK(dmo_count >= 6, "expected >=6 builtin DMOs, got %d", dmo_count);
        CHECK(has_wmv_dmo && has_wma_dmo && has_cc_dmo && idx_mp3_dmo >= 0,
              "missing builtin DMOs (wmv=%d wma=%d cc=%d mp3=%d)", has_wmv_dmo, has_wma_dmo, has_cc_dmo, idx_mp3_dmo);
        CHECK(has_vmr7, "missing Video Mixing Renderer in FilterMapper");
        CHECK(idx_vr >= 0 && idx_mp3_dmo > idx_vr, "DMO (0x600800) must follow Video Renderer (0x800000): vr=%d dmo=%d", idx_vr, idx_mp3_dmo);
        CHECK(idx_wave_parser >= 0 && idx_mp3_dmo < idx_wave_parser, "DMO (0x600800) must precede Wave Parser (0x400000): dmo=%d wave=%d", idx_mp3_dmo, idx_wave_parser);

        if (bind_dmo) {
            IBaseFilter *bf = NULL;
            hr = IMoniker_BindToObject(bind_dmo, NULL, NULL, &kIID_IBaseFilter, (void **)&bf);
            CHECK(hr == S_OK && bf, "DMO moniker BindToObject(IID_IBaseFilter) hr=%#lx", (unsigned long)hr);
            if (bf) IBaseFilter_Release(bf);
            IMoniker_Release(bind_dmo);
        }
    }

    /* 2. bRender=TRUE at MERIT_DO_NOT_USE (0x200000): includes EVR & VMR7, excludes DMOs */
    en = NULL;
    hr = IFilterMapper3_EnumMatchingFilters(mapper, &en, 0, TRUE, 0x200000, TRUE,
                                            0, NULL, NULL, &GUID_NULL, TRUE, FALSE, 0, NULL, NULL, &GUID_NULL);
    CHECK(hr == S_OK && en, "EnumMatchingFilters(bRender=TRUE) hr=%#lx", (unsigned long)hr);
    if (en) {
        IMoniker *m = NULL;
        int has_evr = 0, has_vmr7 = 0, saw_dmo = 0;
        while (IEnumMoniker_Next(en, 1, &m, NULL) == S_OK && m) {
            WCHAR *disp = NULL;
            IPropertyBag *bag = NULL;
            VARIANT var;
            VariantInit(&var);
            if (IMoniker_GetDisplayName(m, NULL, NULL, &disp) == S_OK && disp) {
                if (wcsncmp(disp, L"@device:dmo:", 12) == 0) saw_dmo = 1;
                CoTaskMemFree(disp);
            }
            if (IMoniker_BindToStorage(m, NULL, NULL, &kIID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                if (IPropertyBag_Read(bag, L"FriendlyName", &var, NULL) == S_OK && var.vt == VT_BSTR && var.bstrVal) {
                    if (!wcscmp(var.bstrVal, L"Enhanced Video Renderer")) has_evr = 1;
                    if (!wcscmp(var.bstrVal, L"Video Mixing Renderer")) has_vmr7 = 1;
                }
                IPropertyBag_Release(bag);
            }
            VariantClear(&var);
            IMoniker_Release(m);
        }
        IEnumMoniker_Release(en);
        CHECK(has_evr && has_vmr7, "renderers missing: evr=%d vmr7=%d", has_evr, has_vmr7);
        CHECK(!saw_dmo, "bRender=TRUE must not return DMOs");
    }

    /* 3. MERIT_PREFERRED (0x800000): excludes DMOs (merit 0x600800 < 0x800000) */
    en = NULL;
    hr = IFilterMapper3_EnumMatchingFilters(mapper, &en, 0, TRUE, 0x800000, TRUE,
                                            0, NULL, NULL, &GUID_NULL, FALSE, FALSE, 0, NULL, NULL, &GUID_NULL);
    CHECK(hr == S_OK && en, "EnumMatchingFilters(PREFERRED) hr=%#lx", (unsigned long)hr);
    if (en) {
        IMoniker *m = NULL;
        int saw_dmo = 0;
        while (IEnumMoniker_Next(en, 1, &m, NULL) == S_OK && m) {
            WCHAR *disp = NULL;
            if (IMoniker_GetDisplayName(m, NULL, NULL, &disp) == S_OK && disp) {
                if (wcsncmp(disp, L"@device:dmo:", 12) == 0) saw_dmo = 1;
                CoTaskMemFree(disp);
            }
            IMoniker_Release(m);
        }
        IEnumMoniker_Release(en);
        CHECK(!saw_dmo, "MERIT_PREFERRED must not return 0x600800 DMOs");
    }

    /* 4. Input type filter (MEDIATYPE_Audio / GUID_NULL): includes audio DMOs, excludes video DMOs */
    {
        GUID in_types[2] = { kMEDIATYPE_Audio, GUID_NULL };
        en = NULL;
        hr = IFilterMapper3_EnumMatchingFilters(mapper, &en, 0, FALSE, 0x400000, TRUE,
                                                1, in_types, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(hr == S_OK && en, "EnumMatchingFilters(Audio) hr=%#lx", (unsigned long)hr);
        if (en) {
            IMoniker *m = NULL;
            int has_mp3 = 0, has_wmv = 0;
            while (IEnumMoniker_Next(en, 1, &m, NULL) == S_OK && m) {
                IPropertyBag *bag = NULL;
                VARIANT var;
                VariantInit(&var);
                if (IMoniker_BindToStorage(m, NULL, NULL, &kIID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                    if (IPropertyBag_Read(bag, L"FriendlyName", &var, NULL) == S_OK && var.vt == VT_BSTR && var.bstrVal) {
                        if (!wcscmp(var.bstrVal, L"MP3 Decoder DMO")) has_mp3 = 1;
                        if (!wcscmp(var.bstrVal, L"WMVideo Decoder DMO")) has_wmv = 1;
                    }
                    IPropertyBag_Release(bag);
                }
                VariantClear(&var);
                IMoniker_Release(m);
            }
            IEnumMoniker_Release(en);
            CHECK(has_mp3 && !has_wmv, "audio filter type mismatch: mp3=%d wmv=%d", has_mp3, has_wmv);
        }
    }

    /* 5. Exact subtype match (bExactMatch=TRUE, MEDIATYPE_Audio/MEDIASUBTYPE_MP3):
     *    returns MP3 Decoder DMO, excludes WMAudio Decoder DMO and Resampler DMO. */
    {
        GUID in_types[2] = { kMEDIATYPE_Audio, kMEDIASUBTYPE_MP3 };
        en = NULL;
        hr = IFilterMapper3_EnumMatchingFilters(mapper, &en, 0, TRUE, 0x400000, TRUE,
                                                1, in_types, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(hr == S_OK && en, "EnumMatchingFilters(exact MP3) hr=%#lx", (unsigned long)hr);
        if (en) {
            IMoniker *m = NULL;
            int has_mp3 = 0, has_wma = 0, has_resamp = 0;
            while (IEnumMoniker_Next(en, 1, &m, NULL) == S_OK && m) {
                IPropertyBag *bag = NULL;
                VARIANT var;
                VariantInit(&var);
                if (IMoniker_BindToStorage(m, NULL, NULL, &kIID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                    if (IPropertyBag_Read(bag, L"FriendlyName", &var, NULL) == S_OK && var.vt == VT_BSTR && var.bstrVal) {
                        if (!wcscmp(var.bstrVal, L"MP3 Decoder DMO")) has_mp3 = 1;
                        if (!wcscmp(var.bstrVal, L"WMAudio Decoder DMO")) has_wma = 1;
                        if (!wcscmp(var.bstrVal, L"Resampler DMO")) has_resamp = 1;
                    }
                    IPropertyBag_Release(bag);
                }
                VariantClear(&var);
                IMoniker_Release(m);
            }
            IEnumMoniker_Release(en);
            CHECK(has_mp3 && !has_wma && !has_resamp,
                  "exact MP3 DMO mismatch: mp3=%d wma=%d resamp=%d", has_mp3, has_wma, has_resamp);
        }
    }

    /* 6. Non-exact concrete subtype (bExactMatch=FALSE, MEDIATYPE_Audio/MEDIASUBTYPE_PCM):
     *    includes Resampler DMO, excludes MP3 Decoder DMO and WMAudio Decoder DMO. */
    {
        GUID in_types[2] = { kMEDIATYPE_Audio, kMEDIASUBTYPE_PCM };
        en = NULL;
        hr = IFilterMapper3_EnumMatchingFilters(mapper, &en, 0, FALSE, 0x400000, TRUE,
                                                1, in_types, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(hr == S_OK && en, "EnumMatchingFilters(PCM) hr=%#lx", (unsigned long)hr);
        if (en) {
            IMoniker *m = NULL;
            int has_mp3 = 0, has_wma = 0, has_resamp = 0;
            while (IEnumMoniker_Next(en, 1, &m, NULL) == S_OK && m) {
                IPropertyBag *bag = NULL;
                VARIANT var;
                VariantInit(&var);
                if (IMoniker_BindToStorage(m, NULL, NULL, &kIID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                    if (IPropertyBag_Read(bag, L"FriendlyName", &var, NULL) == S_OK && var.vt == VT_BSTR && var.bstrVal) {
                        if (!wcscmp(var.bstrVal, L"MP3 Decoder DMO")) has_mp3 = 1;
                        if (!wcscmp(var.bstrVal, L"WMAudio Decoder DMO")) has_wma = 1;
                        if (!wcscmp(var.bstrVal, L"Resampler DMO")) has_resamp = 1;
                    }
                    IPropertyBag_Release(bag);
                }
                VariantClear(&var);
                IMoniker_Release(m);
            }
            IEnumMoniker_Release(en);
            CHECK(has_resamp && !has_mp3 && !has_wma,
                  "non-exact PCM DMO mismatch: resamp=%d mp3=%d wma=%d", has_resamp, has_mp3, has_wma);
        }
    }

    /* 7. Exact video subtype match (bExactMatch=TRUE, MEDIATYPE_Video/MEDIASUBTYPE_WMV1):
     *    returns WMVideo Decoder DMO, excludes Color Converter DMO and Resizer DMO. */
    {
        GUID in_types[2] = { kMEDIATYPE_Video, kMEDIASUBTYPE_WMV1 };
        en = NULL;
        hr = IFilterMapper3_EnumMatchingFilters(mapper, &en, 0, TRUE, 0x400000, TRUE,
                                                1, in_types, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(hr == S_OK && en, "EnumMatchingFilters(exact WMV1) hr=%#lx", (unsigned long)hr);
        if (en) {
            IMoniker *m = NULL;
            int has_wmv = 0, has_cc = 0, has_resizer = 0;
            while (IEnumMoniker_Next(en, 1, &m, NULL) == S_OK && m) {
                IPropertyBag *bag = NULL;
                VARIANT var;
                VariantInit(&var);
                if (IMoniker_BindToStorage(m, NULL, NULL, &kIID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                    if (IPropertyBag_Read(bag, L"FriendlyName", &var, NULL) == S_OK && var.vt == VT_BSTR && var.bstrVal) {
                        if (!wcscmp(var.bstrVal, L"WMVideo Decoder DMO")) has_wmv = 1;
                        if (!wcscmp(var.bstrVal, L"Color Converter DMO")) has_cc = 1;
                        if (!wcscmp(var.bstrVal, L"Resizer DMO")) has_resizer = 1;
                    }
                    IPropertyBag_Release(bag);
                }
                VariantClear(&var);
                IMoniker_Release(m);
            }
            IEnumMoniker_Release(en);
            CHECK(has_wmv && !has_cc && !has_resizer,
                  "exact WMV1 DMO mismatch: wmv=%d cc=%d resizer=%d", has_wmv, has_cc, has_resizer);
        }
    }

    IFilterMapper3_Release(mapper);
}

int main(void)
{
    HRESULT hr = CoInitialize(NULL);
    CHECK(SUCCEEDED(hr), "CoInitialize hr=%#lx", (unsigned long)hr);

    test_asf_reader_bitrate();
    test_filter_mapper_builtins_and_dmos();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_BL_MEDIA_1439 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_BL_MEDIA_1439 OK\n");
    return 0;
}
