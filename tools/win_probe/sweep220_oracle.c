/*
 * sweep220_oracle.c - suite "q1440sinks": questions 271, 272 and 284.
 *   sinks    271  MFCreateMPEG4MediaSink, FMPEG4 and 3GP on a file stream, without types to whole types, and the life of the sink
 *   lines    271  mfsession.c check_archive_sink_lifecycle, line by line, on the first sink that comes
 *   mux      272  MFCreateMuxSink by container, the class factory of the MPEG-4 sink
 *   vih      284  MFInitMediaTypeFromVideoInfoHeader by width and height, with a fresh media type and with one used before
 * Frame and output: see q1440.h; helpers of push 16: sweep206_oracle.c.
 */
#define groups groups206
#define main main206
#include "sweep206_oracle.c"
#undef groups
#undef main
#include <amvideo.h>
#include <dvdmedia.h>
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
#define ONE ((void *)(ULONG_PTR)1)
static const char *const sfn[] = { "MFCreateMPEG4MediaSink", "MFCreateFMPEG4MediaSink", "MFCreate3GPMediaSink" };
static HMODULE m_mf, m_plat;
static void m_start(void) { CoInitializeEx(NULL, COINIT_MULTITHREADED); MFStartup(MF_VERSION, MFSTARTUP_FULL); m_mf = LoadLibraryW(L"mf.dll"); m_plat = LoadLibraryW(L"mfplat.dll"); }
/* 0 a temporary file for writing, 1 for reading and writing, 2 memory */
static const char *const stn[] = { "file_WRITE", "file_READWRITE", "memory" };
static IMFByteStream *m_stream(int kind) { IMFByteStream *b = NULL; IStream *mem; if (kind == 2) return make_mem_bytestream(&mem); if (MFCreateTempFile(kind ? MF_ACCESSMODE_READWRITE : MF_ACCESSMODE_WRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &b)) return NULL; return b; }
/* quality: 0 those of mfsession.c, 1 whole, 2 those of the mf unit's test_mpeg4_media_sink, 3 whole with length prefixes instead of start codes */
static const char *const qn[] = { "bare", "whole", "as_the_mf_unit", "whole_with_avcC" };
static IMFMediaType *m_type(int video, int quality)
{
    static const BYTE seq[] = { 0, 0, 0, 1, 0x67, 0x4d, 0x40, 0x0b, 0x96, 0x56, 0x31, 0xb4, 0x20, 0, 0, 0x7d, 0x20, 0, 0x1d, 0x4c, 0x01, 0xb4, 0x11, 0x08, 0xa7, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80 }, avcc[] = { 1, 0x42, 0xc0, 0x0a, 0xff, 0xe1, 0, 23, 0x67, 0x42, 0xc0, 0x0a, 0xd9, 0x04, 0x7b, 0x01, 0x10, 0, 0, 3, 0, 0x10, 0, 0, 3, 3, 0x20, 0xf1, 0x22, 0x64, 0x80, 1, 0, 5, 0x68, 0xcb, 0x83, 0xcb, 0x20 }, aac1[] = { 0, 0, 0x29, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x08 }; IMFMediaType *t;
    if (quality == 0) return video ? video_type(&MFVideoFormat_H264, 64, 48) : audio_type(&MFAudioFormat_AAC, 44100, 2, 16);
    if (quality == 1 || quality == 3) { t = whole_type(video); if (quality == 3 && video) IMFMediaType_SetBlob(t, &MF_MT_MPEG_SEQUENCE_HEADER, avcc, sizeof avcc); return t; }
    MFCreateMediaType(&t);
    if (video) { IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video); IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_H264); IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, (UINT64)96 << 32 | 96); IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, (UINT64)30000 << 32 | 1001); IMFMediaType_SetBlob(t, &MF_MT_MPEG_SEQUENCE_HEADER, seq, sizeof seq); }
    else { IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio); IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFAudioFormat_AAC); IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, 1); IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16); IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100); IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 12000); IMFMediaType_SetUINT32(t, &MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION, 41); IMFMediaType_SetUINT32(t, &MF_MT_AAC_PAYLOAD_TYPE, 0); IMFMediaType_SetBlob(t, &MF_MT_USER_DATA, aac1, sizeof aac1); }
    return t;
}
static const char *was(void *p) { return p == ONE ? "untouched" : p ? "object" : "NULL"; }
static void m_life(IMFMediaSink *s, char *o_, size_t size)
{
    DWORD c = 0, n = 99, i, id; HRESULT h; IMFStreamSink *ss; char o[1400] = ""; IMFMediaType *v = m_type(1, 1);
#define R(...) SAY(" " __VA_ARGS__)
    h = IMFMediaSink_GetCharacteristics(s, &c); R("GetCharacteristics=%lX:%lX", (unsigned long)h, c); h = IMFMediaSink_GetStreamSinkCount(s, &n); R("GetStreamSinkCount=%lX:%lu ids:", (unsigned long)h, n);
    for (i = 0; i < n && i < 4; i++) { ss = NULL; id = 99; if (!IMFMediaSink_GetStreamSinkByIndex(s, i, &ss) && ss) { IMFStreamSink_GetIdentifier(ss, &id); IMFStreamSink_Release(ss); } R("%lu", id); }
    ss = ONE; h = IMFMediaSink_GetStreamSinkByIndex(s, n, &ss); R("GetStreamSinkByIndex(count)=%lX:%s", (unsigned long)h, was(ss)); ss = ONE; h = IMFMediaSink_GetStreamSinkById(s, 99, &ss); R("GetStreamSinkById(99)=%lX:%s", (unsigned long)h, was(ss));
    ss = ONE; g_ret = 0; CALL(IMFMediaSink_AddStreamSink(s, 9, NULL, &ss)); h = g_exc ? (HRESULT)g_exc : (HRESULT)g_ret; R("AddStreamSink(9,NULL)=%s%lX:%s", g_exc ? "raised_" : "", (unsigned long)h, was(ss)); if (ss && ss != ONE) IMFStreamSink_Release(ss);
    ss = ONE; h = IMFMediaSink_AddStreamSink(s, 9, v, &ss); R("AddStreamSink(9,H264)=%lX:%s", (unsigned long)h, was(ss)); if (ss && ss != ONE) IMFStreamSink_Release(ss);
    n = 99; IMFMediaSink_GetStreamSinkCount(s, &n); R("count_now=%lu", n); h = IMFMediaSink_RemoveStreamSink(s, 0); R("RemoveStreamSink(0)=%lX", (unsigned long)h); h = IMFMediaSink_RemoveStreamSink(s, 1); R("RemoveStreamSink(1)=%lX", (unsigned long)h); n = 99; IMFMediaSink_GetStreamSinkCount(s, &n); R("count_now=%lu", n);
    { static const struct { const GUID *g; const char *n; } q[] = { { &IID_IMFFinalizableMediaSink, "Finalizable" }, { &IID_IMFClockStateSink, "ClockStateSink" }, { &IID_IMFMediaEventGenerator, "EventGenerator" }, { &IID_IMFGetService, "GetService" } }; int k; void *p; for (k = 0; k < 4; k++) { p = NULL; h = IMFMediaSink_QueryInterface(s, q[k].g, &p); R("%s=%lX", q[k].n, (unsigned long)h); if (p) IUnknown_Release((IUnknown *)p); } }
    h = IMFMediaSink_Shutdown(s); R("Shutdown=%lX", (unsigned long)h); R("last_Release=%lu", IMFMediaSink_Release(s)); snprintf(o_, size, "%s", o);
}
static void grp_sinks(int arg)
{
    static const char *const an[] = { "no_types", "RGB32", "only_H264", "only_AAC", "both" }; int f, st, a, q; (void)arg;
    for (q = 3; q >= 0; q--) for (f = 0; f < 3; f++) for (st = 0; st < 3; st++) for (a = 0; a < 5; a++) {
        PF(HRESULT, (WINAPI *make))(void *, void *, void *, void **); void *sink = ONE; IMFByteStream *b; char life[1400] = ""; LONGLONG ret; DWORD x; if (a < 2 && q) continue; if (st == 2 && (q == 0 || q == 1)) continue; if (!CASE("%s.%s.%s.%s", sfn[f], stn[st], an[a], a < 2 ? "-" : qn[q])) continue;
        m_start(); make = GET(m_mf, sfn[f]); b = m_stream(st); if (!make || !b) { SKIPROW(make ? "no_stream" : "no_export"); NEXT_PROCESS(); }
        CALL(make(b, a == 1 ? video_type(&MFVideoFormat_RGB32, 64, 48) : a == 2 || a == 4 ? m_type(1, q) : NULL, a >= 3 ? m_type(0, q) : NULL, &sink)); ret = g_ret; x = g_exc; if (!x && !ret && sink && sink != ONE) m_life(sink, life, sizeof life); g_ret = ret; g_exc = x; ROWST("output=%s%s", was(x || ret ? sink : sink), life); NEXT_PROCESS();
    }
}
static void grp_lines(int arg)
{
    int f, q, st; (void)arg;
    for (f = 0; f < 3; f++) if (CASE("%s", sfn[f])) {
        PF(HRESULT, (WINAPI *make))(void *, void *, void *, void **); IMFMediaSink *sink = NULL; HRESULT hr = E_FAIL; char how[120] = "no sink from any types"; m_start(); make = GET(m_mf, sfn[f]); t_begin(0);
        for (q = 0; q < 4 && !sink; q++) for (st = 0; st < 2 && !sink; st++) { hr = make(m_stream(st), m_type(1, q), f == 1 ? NULL : m_type(0, q), (void **)&sink); if (hr) sink = NULL; else sprintf(how, "%s %s, ", qn[q], stn[st]); }
        if (sink) { check_archive_sink_lifecycle(sink, f == 1 ? 1 : 2, TRUE, &MFMediaType_Video, NULL); sprintf(how + strlen(how), "last_Release=%lu", IMFMediaSink_Release(sink)); } t_end(how); NEXT_PROCESS();
    }
}
static void grp_mux(int arg)
{
    static const GUID gt[] = { { 0xdc6cd05d, 0xb9d0, 0x40ef, { 0xbd, 0x35, 0xfa, 0x62, 0x2c, 0x1a, 0xb2, 0x8a } }, { 0x9ba876f1, 0x419f, 0x4b77, { 0xa1, 0xe0, 0x35, 0x95, 0x9d, 0x9d, 0x40, 0x04 } }, { 0x34c50167, 0x4472, 0x4f34, { 0x9e, 0xa0, 0xc4, 0x9f, 0xba, 0xcf, 0x03, 0x7d } }, { 0x6d8d91c3, 0x8c91, 0x4ed1, { 0x87, 0x42, 0x8c, 0x34, 0x7d, 0x5b, 0x44, 0xd0 } }, { 0x132fd27d, 0x0f02, 0x43de, { 0xa3, 0x01, 0x38, 0xfb, 0xbb, 0xb3, 0x83, 0x4e } }, { 0xe438b912, 0x83f1, 0x4de6, { 0x9e, 0x3a, 0x9f, 0xfb, 0xc6, 0xdd, 0x24, 0xd1 } }, { 0x64c3453c, 0x0f26, 0x4741, { 0xbe, 0x63, 0x87, 0xbd, 0xf8, 0xbb, 0x93, 0x5b } }, { 0x430f6f6e, 0xb6bf, 0x4fc1, { 0xa0, 0xbd, 0x9e, 0xe4, 0x6e, 0xee, 0x2a, 0xfb } }, { 0x7edfe8af, 0x402f, 0x4d76, { 0xa3, 0x3c, 0x61, 0x9f, 0xd1, 0x57, 0xd0, 0xf1 } } };
    static const char *const gn[] = { "MPEG4", "FMPEG4_9ba876f1", "3GP", "AC3", "ADTS", "MP3", "WAVE_64c3453c", "ASF", "AVI" }, *const sn[] = { "memory", "file_READWRITE", "file_WRITE", "NULL_stream" }; int i, s, w; (void)arg;
    static const GUID c_mp4 = { 0xa22c4fc7, 0x6e91, 0x4e1d, { 0x89, 0xe9, 0x53, 0xb2, 0x66, 0x7b, 0x72, 0xba } }, i_scf = { 0x37aa1c3b, 0x620f, 0x477e, { 0xbe, 0xf9, 0xac, 0x4a, 0xa8, 0x5b, 0xe9, 0x5d } };
    for (s = 0; s < 4; s++) for (i = 0; i < 9; i++) if (CASE("MFCreateMuxSink.%s.%s", gn[i], sn[s])) {
        PF(HRESULT, (WINAPI *mux))(GUID, IMFAttributes *, IMFByteStream *, IMFMediaSink **); GUID g; void *sink = ONE; char life[1400] = ""; LONGLONG ret; DWORD x; IMFByteStream *b; m_start(); mux = GET(m_mf, "MFCreateMuxSink"); if (!mux) mux = GET(m_plat, "MFCreateMuxSink"); if (!mux) { SKIPROW("no_export"); NEXT_PROCESS(); }
        g = i == 1 ? MFTranscodeContainerType_FMPEG4 : i == 6 ? MFTranscodeContainerType_WAVE : i == 0 ? MFTranscodeContainerType_MPEG4 : i == 2 ? MFTranscodeContainerType_3GP : i == 3 ? MFTranscodeContainerType_AC3 : i == 4 ? MFTranscodeContainerType_ADTS : i == 5 ? MFTranscodeContainerType_MP3 : gt[i]; b = s == 3 ? NULL : m_stream(s == 0 ? 2 : s == 1 ? 1 : 0); if (!b && s < 3) { SKIPROW("no_stream"); NEXT_PROCESS(); }
        CALL(mux(g, NULL, b, (IMFMediaSink **)&sink)); ret = g_ret; x = g_exc; if (!x && !ret && sink && sink != ONE) m_life(sink, life, sizeof life); g_ret = ret; g_exc = x; ROWST("output=%s%s", was(sink), life); NEXT_PROCESS();
    }
    for (w = 0; w < 5; w++) for (s = 0; s < 4; s++) if (CASE("CLSID_MFMPEG4SinkClassFactory.%s.%s", w == 0 ? "no_types" : w == 1 ? "both.whole" : w == 2 ? "both.as_the_mf_unit" : w == 3 ? "only_H264.whole" : "both.bare", sn[s])) {
        IUnknown *u = NULL; void *cf = NULL, *sink = ONE; char life[1400] = ""; LONGLONG ret; DWORD x; HRESULT h; IMFByteStream *b; int q = w == 2 ? 2 : w == 4 ? 0 : 1; m_start(); h = CoCreateInstance(&c_mp4, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u); if (!h) h = IUnknown_QueryInterface(u, &i_scf, &cf); if (h || !cf) { g_ret = h; g_exc = 0; ROWST("NOT_REACHED: %s", u ? "no IMFSinkClassFactory" : "no such class"); NEXT_PROCESS(); }
        b = s == 3 ? NULL : m_stream(s == 0 ? 2 : s == 1 ? 1 : 0); CALL(VT(cf, 3, void *, void *, void *, void **)(cf, b, w ? m_type(1, q) : NULL, w && w != 3 ? m_type(0, q) : NULL, &sink)); ret = g_ret; x = g_exc; if (!x && !ret && sink && sink != ONE) m_life(sink, life, sizeof life); g_ret = ret; g_exc = x; ROWST("output=%s%s", was(sink), life); NEXT_PROCESS();
    }
}

/* ==== 284 ==== */
static void look(IMFMediaType *t, char *o_, size_t size)
{
    static const struct { const char *n; const GUID *g; int kind; } at[] = { { "MAJOR_TYPE", &MF_MT_MAJOR_TYPE, 2 }, { "SUBTYPE", &MF_MT_SUBTYPE, 2 }, { "FRAME_SIZE", &MF_MT_FRAME_SIZE, 1 }, { "PIXEL_ASPECT_RATIO", &MF_MT_PIXEL_ASPECT_RATIO, 1 }, { "FRAME_RATE", &MF_MT_FRAME_RATE, 1 }, { "INTERLACE_MODE", &MF_MT_INTERLACE_MODE, 0 }, { "DEFAULT_STRIDE", &MF_MT_DEFAULT_STRIDE, 0 }, { "FIXED_SIZE_SAMPLES", &MF_MT_FIXED_SIZE_SAMPLES, 0 }, { "ALL_SAMPLES_INDEPENDENT", &MF_MT_ALL_SAMPLES_INDEPENDENT, 0 }, { "SAMPLE_SIZE", &MF_MT_SAMPLE_SIZE, 0 }, { "AVG_BITRATE", &MF_MT_AVG_BITRATE, 0 } }; int i; UINT32 n = 0; char o[900] = "";
    for (i = 0; i < 11; i++) { UINT32 v = 0; UINT64 w = 0; GUID g; HRESULT h = at[i].kind == 0 ? IMFMediaType_GetUINT32(t, at[i].g, &v) : at[i].kind == 1 ? IMFMediaType_GetUINT64(t, at[i].g, &w) : IMFMediaType_GetGUID(t, at[i].g, &g); SAY("%s=", at[i].n); if (h == MF_E_ATTRIBUTENOTFOUND) SAY("- "); else if (h) SAY("%08lX ", (unsigned long)h); else if (at[i].kind == 0) SAY("%d ", (int)v); else if (at[i].kind == 1) SAY("%u/%d ", (unsigned)(w >> 32), (int)(UINT32)w); else SAY("there "); }
    IMFMediaType_GetCount(t, &n); SAY("attributes=%u", n); snprintf(o_, size, "%s", o);
}
static void grp_vih(int arg)
{
    static const struct { int w, h; } wh[] = { { 0, 0 }, { 16, 0 }, { 0, 16 }, { 16, 16 }, { 16, -16 }, { 16, -32 }, { 16, 32 }, { -16, 16 } }; static const char *const sn[] = { "GUID_NULL", "RGB32", "NULL_subtype", "NV12" }; int i, u, s, big; (void)arg; m_start();
    for (big = 0; big < 2; big++) for (u = 0; u < 3; u++) for (s = 0; s < 4; s++) for (i = 0; i < 8; i++) if (CASE("%s.%s.%s.%dx%d", big ? "MFInitMediaTypeFromVideoInfoHeader2" : "MFInitMediaTypeFromVideoInfoHeader", u == 0 ? "new_type" : u == 1 ? "type_used_before_with_64x48" : "as_the_unit.type_used_before_with_0x0", sn[s], wh[i].w, wh[i].h)) {
        IMFMediaType *t = NULL; VIDEOINFOHEADER v; VIDEOINFOHEADER2 v2; char o[900] = ""; LONGLONG ret; DWORD x; const GUID *g = s == 0 ? &GUID_NULL : s == 1 ? &MFVideoFormat_RGB32 : s == 2 ? NULL : &MFVideoFormat_NV12; if (big && (u || s > 1)) { SKIPROW("only_the_first"); continue; } MFCreateMediaType(&t); memset(&v, 0, sizeof v); memset(&v2, 0, sizeof v2);
        if (u == 1) { v.bmiHeader.biWidth = 64; v.bmiHeader.biHeight = 48; } v.bmiHeader.biSize = u == 2 ? 0 : sizeof v.bmiHeader; if (s == 1) { v.bmiHeader.biBitCount = 32; v.bmiHeader.biPlanes = 1; } if (u) MFInitMediaTypeFromVideoInfoHeader(t, &v, sizeof v, g); v.bmiHeader.biWidth = wh[i].w; v.bmiHeader.biHeight = wh[i].h; v2.bmiHeader = v.bmiHeader;
        if (big) CALL(MFInitMediaTypeFromVideoInfoHeader2(t, &v2, sizeof v2, g)); else CALL(MFInitMediaTypeFromVideoInfoHeader(t, &v, sizeof v, g)); ret = g_ret; x = g_exc; look(t, o, sizeof o); g_ret = ret; g_exc = x; ROWST("%s", o); IMFMediaType_Release(t);
    }
}
#ifndef Q220_PART
static const Group groups[] = { { "sinks_env", grp_env, 0, 0, 5000 }, { "lines", grp_lines, 0, 0, 8000 }, { "vih", grp_vih, 0, 0, 6000 }, { "mux", grp_mux, 0, 0, 28000 }, { "sinks", grp_sinks, 0, 0, 45000 } };
int main(int argc, char **argv) { (void)guarded; (void)main206; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sinks"); }
#endif
