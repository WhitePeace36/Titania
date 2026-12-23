/*
 * sweep134_oracle.c - suite "q1440media3": what was left of the media questions of sweep123_oracle.c, which has the helpers:
 * calls with pointers that cannot be read, each in a thread with a time limit, and AvSetMmMaxThreadCharacteristics.
 */
#define main main_123
#define groups groups_123
#include "sweep123_oracle.c"
#undef main
#undef groups
static IMFSinkWriter *b_w; static IMFTransform *b_m; static IMFMediaType *b_in; static DWORD b_id; static int b_i;
static DWORD WINAPI bounded(void *p)
{
    (void)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    switch (b_i) {
    case 0: CALL(IMFTransform_SetInputType(b_m, 0, BAD(IMFMediaType), 0)); break;
    case 1: CALL(IMFTransform_SetInputType(b_m, 0, NULL, 0)); break;
    case 2: CALL(IMFTransform_SetOutputType(b_m, 0, BAD(IMFMediaType), 0)); break;
    case 3: CALL(IMFSinkWriter_SetInputMediaType(b_w, b_id, BAD(IMFMediaType), NULL)); break;
    case 4: CALL(IMFSinkWriter_SetInputMediaType(b_w, b_id, NULL, NULL)); break;
    case 5: CALL(IMFSinkWriter_WriteSample(b_w, b_id, BAD(IMFSample))); break;
    case 6: CALL(IMFSinkWriter_WriteSample(b_w, b_id, NULL)); break;
    case 7: CALL(IMFSinkWriter_GetStatistics(b_w, b_id, BAD(MF_SINK_WRITER_STATISTICS))); break;
    case 8: CALL(IMFSinkWriter_GetStatistics(b_w, b_id, NULL)); break;
    }
    return 0;
}
static DWORD WINAPI after(void *p) { MF_SINK_WRITER_STATISTICS s; (void)p; memset(&s, 0, sizeof s); s.cb = sizeof s; return (DWORD)(b_w ? IMFSinkWriter_GetStatistics(b_w, b_id, &s) : IMFTransform_SetInputType(b_m, 0, b_in, MFT_SET_TYPE_TEST_ONLY)); }
static void grp_media3(int arg)
{
    static const char *const n[] = { "IMFTransform_SetInputType.noaccess", "IMFTransform_SetInputType.null", "IMFTransform_SetOutputType.noaccess", "IMFSinkWriter_SetInputMediaType.noaccess", "IMFSinkWriter_SetInputMediaType.null", "IMFSinkWriter_WriteSample.noaccess", "IMFSinkWriter_WriteSample.null", "IMFSinkWriter_GetStatistics.noaccess", "IMFSinkWriter_GetStatistics.null" };
    WCHAR path[MAX_PATH];
    int k;
    (void)arg;
    start();
    path_in(path, L"w3.mp4");
    for (b_i = 0; b_i < 9; b_i++) for (k = 0; k < 5; k++) {
        HRESULT hr = S_OK;
        HANDLE t;
        DWORD w, c = 1;
        char key[120];
        if (k && b_i > 2) continue;         /* the first three on five objects */
        snprintf(key, sizeof key, b_i < 3 ? "%s.%s" : "%s", n[b_i], g_mn[k]);
        if (!CASE("%s", key)) continue;
        b_w = NULL;
        if (b_i < 3) { b_m = mft(k, &hr); b_in = k < 2 ? vtype(&MFVideoFormat_NV12, 64) : k == 2 ? vtype(&MFVideoFormat_H264, 0) : atype(&MFAudioFormat_PCM, 16, 4, 176400, NULL, 0); }
        else {
            IMFMediaType *out = vtype(&MFVideoFormat_H264, 0);
            b_in = vtype(&MFVideoFormat_NV12, 0);
            IMFMediaType_SetUINT32(out, &MF_MT_AVG_BITRATE, 2000000);
            hr = MFCreateSinkWriterFromURL(path, NULL, NULL, &b_w);
            if (hr == S_OK) hr = IMFSinkWriter_AddStream(b_w, out, &b_id);
            if (hr == S_OK && b_i > 4) hr = IMFSinkWriter_SetInputMediaType(b_w, b_id, b_in, NULL);
            if (hr == S_OK && b_i > 4) hr = IMFSinkWriter_BeginWriting(b_w);
        }
        g_ret = 0; g_exc = 0;
        if (hr != S_OK) { ROWST("setup=%08lX", hr); NEXT_PROCESS(); continue; }
        t = CreateThread(NULL, 0, bounded, NULL, 0, NULL);
        w = WaitForSingleObject(t, 3000);
        if (!w) { t = CreateThread(NULL, 0, after, NULL, 0, NULL); if (WaitForSingleObject(t, 3000)) c = 0xFFFFFFFF; else GetExitCodeThread(t, &c); }
        ROWST("%s next_call=%s%08lX", w ? "THE_CALL_HANGS" : "returned", c == 0xFFFFFFFF ? "HANGS " : "", c);
        NEXT_PROCESS();
    }
    leave();
}

static PF(HANDLE, (WINAPI *a_max))(const WCHAR *, const WCHAR *, DWORD *); static PF(HANDLE, (WINAPI *a_one))(const WCHAR *, DWORD *); static PF(BOOL, (WINAPI *a_rev))(HANDLE);
static DWORD g_ix, g_ix2;
static DWORD WINAPI av_first(void *p) { g_ix = 0; *(HANDLE *)p = a_one(L"Pro Audio", &g_ix); Sleep(3000); return 0; }
static void grp_avrt(int arg)
{
    static const char *const n[] = { "Pro_Audio_and_Games.index_0", "Pro_Audio_and_Games.valid_index_of_another_thread", "second_task_null", "second_task_unknown", "first_task_unknown", "both_unknown", "same_task_twice", "index_null", "after_AvSetMmThreadCharacteristics", "twice", "valid_index_after_revert" };
    HMODULE m = LoadLibraryW(L"avrt.dll");
    int i;
    (void)arg;
    a_max = GET(m, "AvSetMmMaxThreadCharacteristicsW"); a_one = GET(m, "AvSetMmThreadCharacteristicsW"); a_rev = GET(m, "AvRevertMmThreadCharacteristics");
    for (i = 0; i < 11; i++) {
        HANDLE h, o = NULL;
        BOOL r;
        DWORD in, re;
        if (!CASE("AvSetMmMaxThreadCharacteristicsW.%s", n[i])) continue;
        g_ix2 = 0;
        if (i == 1) { CreateThread(NULL, 0, av_first, &o, 0, NULL); Sleep(300); g_ix2 = g_ix; }
        if (i == 8) o = a_one(L"Games", &g_ix2);
        if (i == 9) o = a_max(L"Pro Audio", L"Games", &g_ix2);
        if (i == 10) { o = a_max(L"Pro Audio", L"Games", &g_ix2); a_rev(o); }
        in = g_ix2;
        PCALL(h = a_max(i == 4 || i == 5 ? L"q1440" : L"Pro Audio", i == 2 ? NULL : i == 3 || i == 5 ? L"q1440b" : i == 6 ? L"Pro Audio" : L"Games", i == 7 ? NULL : &g_ix2));
        g_ret = g_ret != 0;
        { LONGLONG a = g_ret; DWORD e = g_err; SetLastError(SEED); r = h ? a_rev(h) : -1; re = GetLastError(); g_ret = a; g_err = e; }
        ROW("first_handle=%d index_before=%s index_after=%s AvRevert=%d/%lX", o != NULL, in ? "set" : "0", g_ix2 == in ? "same" : "changed", r, re);
        NEXT_PROCESS();
    }
}
static const Group groups[] = { { "media3", grp_media3, 0, 0, 60000 }, { "avrt", grp_avrt, 0, 0, 20000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, 2, "q1440media3"); }
