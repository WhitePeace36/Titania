/*
 * sweep334_oracle.c - suite "q1440last": RSLM-6: For Each over a Dictionary that grows in the loop (cscript);  RED3-16: AddSourceFilter and RenderFile with addresses and missing files.
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <dshow.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "strmiids.lib")
#pragma comment(lib, "uuid.lib")
#endif
static void sv_work(int m) { (void)m; }
static void grp_each(int arg)
{
    static const struct { const char *n, *ext, *t; } s[] = {
        { "vbs.dictionary.add_each_turn", "vbs", "Set d=CreateObject(\"Scripting.Dictionary\"):d.Add 1,1:d.Add 2,2:n=0:s=\"\":For Each k In d:n=n+1:s=s&\" \"&k:If n>=100 Then Exit For\r\nd.Add 100+n,1:Next:WScript.Echo \"turns=\" & n & \" count=\" & d.Count & \" keys:\" & Left(s,60)" },
        { "vbs.dictionary.add_in_the_first_turn", "vbs", "Set d=CreateObject(\"Scripting.Dictionary\"):d.Add 1,1:d.Add 2,2:n=0:s=\"\":For Each k In d:n=n+1:s=s&\" \"&k:If n=1 Then d.Add 9,1\r\nNext:WScript.Echo \"turns=\" & n & \" count=\" & d.Count & \" keys:\" & s" },
        { "vbs.dictionary.add_in_the_last_turn", "vbs", "Set d=CreateObject(\"Scripting.Dictionary\"):d.Add 1,1:d.Add 2,2:n=0:s=\"\":For Each k In d:n=n+1:s=s&\" \"&k:If n=2 Then d.Add 9,1\r\nNext:WScript.Echo \"turns=\" & n & \" count=\" & d.Count & \" keys:\" & s" },
        { "vbs.dictionary.remove_the_next", "vbs", "Set d=CreateObject(\"Scripting.Dictionary\"):d.Add 1,1:d.Add 2,2:d.Add 3,3:n=0:s=\"\":For Each k In d:n=n+1:s=s&\" \"&k:If n=1 Then d.Remove 2\r\nNext:WScript.Echo \"turns=\" & n & \" count=\" & d.Count & \" keys:\" & s" },
        { "vbs.dictionary.remove_the_current", "vbs", "Set d=CreateObject(\"Scripting.Dictionary\"):d.Add 1,1:d.Add 2,2:d.Add 3,3:n=0:s=\"\":For Each k In d:n=n+1:s=s&\" \"&k:If n<4 And d.Exists(k) Then d.Remove k\r\nNext:WScript.Echo \"turns=\" & n & \" count=\" & d.Count & \" keys:\" & s" },
        { "vbs.dictionary.removeall", "vbs", "Set d=CreateObject(\"Scripting.Dictionary\"):d.Add 1,1:d.Add 2,2:d.Add 3,3:n=0:s=\"\":For Each k In d:n=n+1:s=s&\" \"&k:d.RemoveAll:Next:WScript.Echo \"turns=\" & n & \" count=\" & d.Count & \" keys:\" & s" },
        { "vbs.dictionary.Keys", "vbs", "Set d=CreateObject(\"Scripting.Dictionary\"):d.Add 1,1:d.Add 2,2:n=0:s=\"\":For Each k In d.Keys:n=n+1:s=s&\" \"&k:d.Add 100+n,1:Next:WScript.Echo \"turns=\" & n & \" count=\" & d.Count & \" keys:\" & s" },
        { "vbs.array.redim_in_the_loop", "vbs", "ReDim a(2):a(0)=1:a(1)=2:a(2)=3:n=0:s=\"\":On Error Resume Next:For Each k In a:n=n+1:s=s&\" \"&k:If n=1 Then ReDim Preserve a(5)\r\nNext:WScript.Echo \"turns=\" & n & \" ubound=\" & UBound(a) & \" keys:\" & s & \" err=\" & Err.Number" },
        { "js.enumerator.add_each_turn", "js", "var d=new ActiveXObject('Scripting.Dictionary');d.Add(1,1);d.Add(2,2);var n=0,s='';for(var e=new Enumerator(d);!e.atEnd()&&n<100;e.moveNext()){n++;s+=' '+e.item();d.Add(100+n,1);}WScript.Echo('turns='+n+' count='+d.Count+' keys:'+s.substr(0,60));" } }; int i; (void)arg;
    for (i = 0; i < 9; i++) if (CASE("%s", s[i].n)) { WCHAR f[MAX_PATH], c[2 * MAX_PATH], nm[20], o[MAX_PATH]; char out[600] = ""; HANDLE h, r; DWORD g = 0, e = 999; STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; _snwprintf(nm, 20, L"s%d.%hs", i, s[i].ext); path_in(f, nm); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, s[i].t, (DWORD)strlen(s[i].t), &g, NULL); CloseHandle(h); r = CreateFileW(path_in(o, L"o.txt"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
        memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = r; _snwprintf(c, 2 * MAX_PATH, L"cscript.exe //nologo \"%ls\"", f); o_[0] = 0; if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, g_dir, &si, &pi)) { if (WaitForSingleObject(pi.hProcess, 8000)) { TerminateProcess(pi.hProcess, 0xDEAD); SAY("ended by force "); } GetExitCodeProcess(pi.hProcess, &e); } SetFilePointer(r, 0, NULL, FILE_BEGIN); ReadFile(r, out, 599, &g, NULL); out[g] = 0; CloseHandle(r); { char *p; for (p = out; *p; p++) if (*p == '\r' || *p == '\n' || *p == '\t') *p = ' '; if ((p = strstr(out, "s0.")) != NULL || (p = strstr(out, ".vbs(")) != NULL) memmove(out, p, strlen(p) + 1); } SAY("exit code=%lX %s", e, out); put_row(); }
}
static void grp_render(int arg)
{
    static const struct { const char *n; const WCHAR *u; } u[] = { { "http_refused.avi", L"http://127.0.0.1:9/x.avi" }, { "http_refused.mp3", L"http://127.0.0.1:9/x.mp3" }, { "http_refused.no_extension", L"http://127.0.0.1:9/x" }, { "https_refused.avi", L"https://127.0.0.1:9/x.avi" }, { "mms", L"mms://127.0.0.1/x" }, { "rtsp", L"rtsp://127.0.0.1:9/x" }, { "file_url_missing.avi", L"file:///C:/none.avi" }, { "file_url_missing.mp3", L"file:///C:/none.mp3" }, { "unknown_protocol", L"q1440://x/y.avi" }, { "missing.avi", L"C:\\none.avi" }, { "missing.mp3", L"C:\\none.mp3" }, { "missing.mp2", L"C:\\none.mp2" }, { "missing.mpa", L"C:\\none.mpa" }, { "missing.mpg", L"C:\\none.mpg" }, { "missing.wmv", L"C:\\none.wmv" }, { "missing.asf", L"C:\\none.asf" }, { "missing.wma", L"C:\\none.wma" }, { "missing.mid", L"C:\\none.mid" }, { "missing.wav", L"C:\\none.wav" }, { "missing.mp4", L"C:\\none.mp4" }, { "missing.xyz", L"C:\\none.xyz" }, { "missing.no_extension", L"C:\\none" }, { "missing_folder.avi", L"C:\\nofolder\\none.avi" }, { "a_folder", L"C:\\Windows" }, { "empty", L"" }, { "bad_characters", L"C:\\a|b?.avi" }, { "colon_only", L"abc:def" } }; int i, k; (void)arg;
    for (i = 0; i < 27; i++) for (k = 0; k < 2; k++) if (CASE("%s.%s", k ? "RenderFile" : "AddSourceFilter", u[i].n)) { IGraphBuilder *g = NULL; IBaseFilter *f = NULL; HRESULT h; DWORD t; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); h = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g); o_[0] = 0; if (!g) { SAY("no graph %08lX", (unsigned long)h); put_row(); NEXT_PROCESS(); } t = GetTickCount(); h = k ? IGraphBuilder_RenderFile(g, u[i].u, NULL) : IGraphBuilder_AddSourceFilter(g, u[i].u, L"s", &f); t = GetTickCount() - t; SAY("%08lX%s", (unsigned long)h, t > 1500 ? " after more than 1.5 s" : ""); if (f) { CLSID c; WCHAR w[50]; if (IBaseFilter_GetClassID(f, &c) == S_OK) { StringFromGUID2(&c, w, 50); SAY(" filter %ls", w); } } put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "each", grp_each, 0, 0, 30000 }, { "render", grp_render, 0, 0, 50000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440last"); }
