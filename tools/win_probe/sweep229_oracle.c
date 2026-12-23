/*
 * sweep229_oracle.c - suite "q1440life": question 293 and the values of mfsession.c 2786 to 2788, 2852, 2853, 2869, 2870.
 *   fill2    293  StgOpenAsyncDocfileOnIFillLockBytes with odd modes and flags
 *   rpc2     293  RpcMgmtSetServerStackSize(0x10000) in a new process behind one call of pdh.dll or esent.dll each
 *   life     271  the MPEG-4 sinks step by step: events after the start of the clock, BeginFinalize in every order
 * Frame and output: see q1440.h; helpers: sweep220_oracle.c and sweep206_oracle.c.
 */
#define Q220_PART
#include "sweep220_oracle.c"
#include <pdh.h>
static void grp_fill2(int arg)
{
    static const struct { const char *n; DWORD mode, fl; } c[] = { { "mode_FFFF0000", 0xFFFF0000, 0 }, { "mode_0", 0, 0 }, { "mode_FFFFFFFF", 0xFFFFFFFF, 0 }, { "READ_SHARE_EXCLUSIVE.flags_1", STGM_READ | STGM_SHARE_EXCLUSIVE, 1 }, { "READ_SHARE_EXCLUSIVE.flags_FFFFFFFF", STGM_READ | STGM_SHARE_EXCLUSIVE, 0xFFFFFFFF }, { "READ_SHARE_EXCLUSIVE.flags_0", STGM_READ | STGM_SHARE_EXCLUSIVE, 0 } };
    PF(HRESULT, (WINAPI *open))(void *, DWORD, DWORD, void **) = GET(LoadLibraryW(L"ole32.dll"), "StgOpenAsyncDocfileOnIFillLockBytes"); int i, k, m; (void)arg; OleInitialize(NULL); if (!open) { INFO("export", "missing"); return; }
    for (i = 0; i < 6; i++) for (k = 0; k < 2; k++) for (m = 0; m < 2; m++) if (CASE("%s.%s.output_%s_before", c[i].n, k ? "NULL_object" : "object_with_ILockBytes", m ? "NULL" : "1")) {
        Fil f = { fl_vt, 1, 1, 0, NULL }; void *out = m ? NULL : ONE; f.lb = document(); CALL(open(k ? NULL : (void *)&f, c[i].mode, c[i].fl, &out)); ROWST("output=%s QueryInterface_calls=%d references_of_the_object=1->%ld", out_is(out), f.asked, f.refs);
    }
}
static WCHAR b_path[4000]; static PF(LONG, (WINAPI *b_fn))(PDH_BROWSE_DLG_CONFIG_W *); static volatile LONG b_res = 0x7777;
static PDH_STATUS __stdcall b_back(DWORD_PTR p) { (void)p; return 0; }
static DWORD WINAPI b_thread(void *p) { PDH_BROWSE_DLG_CONFIG_W c; (void)p; memset(&c, 0, sizeof c); c.bSingleCounterPerDialog = 1; c.szReturnPathBuffer = b_path; c.cchReturnPathLength = 4000; c.pCallBack = b_back; c.dwDefaultDetailLevel = PERF_DETAIL_WIZARD; b_res = b_fn(&c); return 0; }
static int watch(HANDLE t) { int i, w = 0; for (i = 0; i < 100 && WaitForSingleObject(t, 50); i++) if (i > 10) EnumWindows(shut, (LPARAM)&w); return w; }
static void grp_rpc2(int arg)
{
    static const char *const n[] = { "LoadLibrary_pdh_only", "PdhVbCreateCounterPathList", "PdhVbGetCounterPathFromList", "PdhVbGetCounterPathElements.buffers_of_blanks", "PdhVbGetCounterPathElements.zeroed_buffers", "PdhOpenQueryW", "PdhOpenQueryW_AddEnglishCounterW_CollectQueryData", "PdhEnumObjectsW", "PdhBrowseCountersW", "LoadLibrary_esent_only", "JetCreateInstanceW", "JetInit.instance_0", "JetInit.unknown_instance", "JetOSSnapshotPrepare" }; int i; (void)arg;
    for (i = 0; i < 14; i++) if (CASE("RpcMgmtSetServerStackSize.after.%s", n[i])) {
        HMODULE h = LoadLibraryA(i < 9 ? "pdh.dll" : "esent.dll"), r = LoadLibraryA("rpcrt4.dll"); char o[300] = "", b[6][300]; LONG e = 0; int k, w = -1; HANDLE q = NULL, c = NULL, t; void *fn; PF(LONG, (WINAPI *set))(ULONG) = GET(r, "RpcMgmtSetServerStackSize"); ULONG_PTR inst = i == 12 ? 0x1440 : 0; SetCurrentDirectoryW(g_dir); if (!h || !set) { SKIPROW("no_dll"); NEXT_PROCESS(); }
        TRY switch (i) {
        case 1: fn = GET(h, "PdhVbCreateCounterPathList"); if (fn) { t = CreateThread(NULL, 0, vb_list, fn, 0, NULL); w = watch(t); e = g_vb; } break;
        case 2: { PF(DWORD, (WINAPI *item))(DWORD, char *, DWORD) = GET(h, "PdhVbGetCounterPathFromList"); e = item ? (LONG)item(1, b[5], 256) : -1; break; }
        case 3: case 4: { PF(LONG, (WINAPI *el))(const char *, char *, char *, char *, char *, char *, DWORD) = GET(h, "PdhVbGetCounterPathElements"); for (k = 0; k < 5; k++) { memset(b[k], i == 3 ? ' ' : 0, 300); if (i == 3) b[k][64] = 0; } e = el ? el("\\Processor(_Total)\\% Processor Time", b[0], b[1], b[2], b[3], b[4], 64) : -1; break; }
        case 5: case 6: { PF(LONG, (WINAPI *oq))(const WCHAR *, DWORD_PTR, HANDLE *) = GET(h, "PdhOpenQueryW"); PF(LONG, (WINAPI *ac))(HANDLE, const WCHAR *, DWORD_PTR, HANDLE *) = GET(h, "PdhAddEnglishCounterW"); PF(LONG, (WINAPI *cq))(HANDLE) = GET(h, "PdhCollectQueryData"); e = oq(NULL, 0, &q); if (i == 6) { LONG a = ac(q, L"\\Processor(_Total)\\% Processor Time", 0, &c); SAY("PdhAddEnglishCounterW=%lX ", (unsigned long)a); a = cq(q); SAY("PdhCollectQueryData=%lX ", (unsigned long)a); } break; }
        case 7: { PF(LONG, (WINAPI *eo))(const WCHAR *, const WCHAR *, WCHAR *, DWORD *, DWORD, BOOL) = GET(h, "PdhEnumObjectsW"); DWORD z = 0; e = eo(NULL, NULL, NULL, &z, PERF_DETAIL_WIZARD, FALSE); break; }
        case 8: b_fn = GET(h, "PdhBrowseCountersW"); t = CreateThread(NULL, 0, b_thread, NULL, 0, NULL); w = watch(t); e = b_res; break;
        case 10: e = J(JetCreateInstanceW, ULONG_PTR *, const WCHAR *)(&inst, L"inst293"); break;
        case 11: case 12: e = J(JetInit, ULONG_PTR *)(&inst); break;
        case 13: e = J(JetOSSnapshotPrepare, ULONG_PTR *, ULONG)(&inst, 0); break; default: break; } CATCH if (g_exc) SAY("exception_%08lX ", (unsigned long)g_exc);
        CALL(set(0x10000)); g_err = SEED; ROW("the_call=%lX windows_closed=%d %s", (unsigned long)e, w > 0 ? 1 : w, o); NEXT_PROCESS();
    }
}
static const char *ev_name(MediaEventType t) { static char b[4][12]; static int k; if (t == MEStreamSinkStarted) return "Started"; if (t == MEStreamSinkStopped) return "Stopped"; if (t == MEStreamSinkPaused) return "Paused"; if (t == MEStreamSinkRequestSample) return "RequestSample"; if (t == MEStreamSinkMarker) return "Marker"; if (t == MEStreamSinkPrerolled) return "Prerolled"; if (t == MEError) return "MEError"; k = (k + 1) & 3; sprintf(b[k], "%lu", (ULONG)t); return b[k]; }
/* the events that come within ms */
static void events(IMFStreamSink *ss, DWORD ms, char *o, size_t size)
{
    DWORD end = GetTickCount() + ms; int n = 0; IMFMediaEvent *e; HRESULT h; size_t z;
#define PUT(...) do { z = strlen(o); snprintf(o + z, size - z, __VA_ARGS__); } while (0)
    PUT("[");
    while ((LONG)(end - GetTickCount()) > 0) { e = NULL; h = IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &e); if (h == MF_E_NO_EVENTS_AVAILABLE) { Sleep(10); continue; } if (h || !e) { PUT(" GetEvent=%lX", (unsigned long)h); break; } { MediaEventType t = 0; HRESULT st = 0; IMFMediaEvent_GetType(e, &t); IMFMediaEvent_GetStatus(e, &st); if (n++ < 12) PUT(" %s%s", ev_name(t), st ? "(failed)" : ""); IMFMediaEvent_Release(e); } }
    PUT("%s ] ", n > 12 ? " ..." : "");
}
static void grp_life(int arg)
{
    static const char *const vn[] = { "clock", "clock_then_BeginFinalize", "BeginFinalize", "BeginFinalize_NULL_then_again", "EndFinalize_NULL", "BeginFinalize_twice_at_once", "streams" }; int f, v; (void)arg;
    for (v = 0; v < 7; v++) for (f = 0; f < 3; f++) if (CASE("%s.%s", vn[v], sfn[f])) {
        PF(HRESULT, (WINAPI *make))(void *, void *, void *, void **); IMFMediaSink *s = NULL; IMFStreamSink *ss = NULL, *s2 = NULL; IMFFinalizableMediaSink *fin = NULL; IMFPresentationClock *ck = NULL; IMFPresentationTimeSource *ts = NULL; HRESULT h; char o[1400] = ""; DWORD c = 0, n = 0, w; PROPVARIANT ctx; static AsyncCb cb, c2;
        m_start(); make = GET(m_mf, sfn[f]); h = make(m_stream(0), m_type(1, 1), f == 1 ? NULL : m_type(0, 1), (void **)&s); if (h || !s) { SAY("the_sink=%lX", (unsigned long)h); SKIPROW(o); NEXT_PROCESS(); }
#define ST(what, expr) do { CALL(expr); SAY("%s=%s%lX ", what, g_exc ? "raised_" : "", (unsigned long)(g_exc ? g_exc : (DWORD)g_ret)); } while (0)
        cb.iface.lpVtbl = c2.iface.lpVtbl = &ac_vtbl; cb.ref = c2.ref = 1; cb.done = CreateEventW(NULL, FALSE, FALSE, NULL); c2.done = CreateEventW(NULL, FALSE, FALSE, NULL); IMFMediaSink_GetStreamSinkByIndex(s, 0, &ss); IMFMediaSink_QueryInterface(s, &IID_IMFFinalizableMediaSink, (void **)&fin); ST("GetCharacteristics", IMFMediaSink_GetCharacteristics(s, &c)); SAY("characteristics=%lX ", c);
        if (v < 2) {
            MFCreatePresentationClock(&ck); MFCreateSystemTimeSource(&ts); IMFPresentationClock_SetTimeSource(ck, ts); ST("SetPresentationClock", IMFMediaSink_SetPresentationClock(s, ck)); SAY("events:"); events(ss, 100, o, sizeof o); ST("Start", IMFPresentationClock_Start(ck, 0)); SAY("events:"); events(ss, 1500, o, sizeof o); PropVariantInit(&ctx); ctx.vt = VT_UI4; ctx.ulVal = 0x55AA; ST("PlaceMarker", IMFStreamSink_PlaceMarker(ss, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, &ctx)); SAY("events:"); events(ss, 300, o, sizeof o);
            ST("Flush", IMFStreamSink_Flush(ss)); ST("Pause", IMFPresentationClock_Pause(ck)); SAY("events:"); events(ss, 300, o, sizeof o); ST("Stop", IMFPresentationClock_Stop(ck)); SAY("events:"); events(ss, 300, o, sizeof o);
        }
        if (v == 6) { ST("RemoveStreamSink(1)", IMFMediaSink_RemoveStreamSink(s, 1)); IMFMediaSink_GetStreamSinkCount(s, &n); SAY("count=%lu ", n); s2 = ONE; ST("AddStreamSink(9,H264)", IMFMediaSink_AddStreamSink(s, 9, m_type(1, 1), &s2)); SAY("output=%s ", was(s2)); IMFMediaSink_GetStreamSinkCount(s, &n); SAY("count=%lu ", n); ST("RemoveStreamSink(77)", IMFMediaSink_RemoveStreamSink(s, 77)); ST("RemoveStreamSink(2)", IMFMediaSink_RemoveStreamSink(s, 2)); IMFMediaSink_GetStreamSinkCount(s, &n); SAY("count=%lu ", n); s2 = ONE; ST("AddStreamSink(9,NULL)", IMFMediaSink_AddStreamSink(s, 9, NULL, &s2)); SAY("output=%s ", was(s2)); }
        if (v == 3) { ST("BeginFinalize(NULL)", IMFFinalizableMediaSink_BeginFinalize(fin, NULL, NULL)); Sleep(500); } if (v == 4) { ST("EndFinalize(NULL)", IMFFinalizableMediaSink_EndFinalize(fin, NULL)); }
        if (v && v < 6) { ST("BeginFinalize(callback)", IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL)); if (v == 5) ST("BeginFinalize(callback_2)", IMFFinalizableMediaSink_BeginFinalize(fin, &c2.iface, NULL)); w = WaitForSingleObject(cb.done, 1500); SAY("called_back=%d ", w == 0); if (v == 5) { w = WaitForSingleObject(c2.done, 300); SAY("called_back_2=%d ", w == 0); }
            if (cb.result) { HRESULT st = IMFAsyncResult_GetStatus(cb.result); SAY("status=%lX ", (unsigned long)st); ST("EndFinalize", IMFFinalizableMediaSink_EndFinalize(fin, cb.result)); cb.result = NULL; } if (v != 5) { ST("BeginFinalize_again", IMFFinalizableMediaSink_BeginFinalize(fin, &c2.iface, NULL)); w = WaitForSingleObject(c2.done, 300); SAY("called_back=%d ", w == 0); } SAY("events:"); events(ss, 50, o, sizeof o); }
        ST("Shutdown", IMFMediaSink_Shutdown(s)); ST("Shutdown_again", IMFMediaSink_Shutdown(s)); ST("GetStreamSinkCount", IMFMediaSink_GetStreamSinkCount(s, &n)); g_ret = 0; g_exc = 0; ROWST("%s", o); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "life_env", grp_env, 0, 0, 5000 }, { "fill2", grp_fill2, 0, 0, 4000 }, { "rpc2", grp_rpc2, 0, 0, 25000 }, { "life", grp_life, 0, 0, 50000 } };
int main(int argc, char **argv) { (void)guarded; (void)main206; (void)grp_sinks; (void)grp_lines; (void)grp_mux; (void)grp_vih; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440life"); }
