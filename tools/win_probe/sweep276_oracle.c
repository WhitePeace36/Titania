/*
 * sweep276_oracle.c - suite "q1440read2": calls of which Titania assumes that a bad pointer ends in an access violation or an error.
 *   lookup  (LR-8) WSALookupServiceNext with a result buffer or a length that is bad, and what the next good call gives
 *   rpc     (LR-9) RpcEpResolveBinding with a bad interface, a bad endpoint table and a good one
 *   others  (LR-10) dbghelp, event tracing, shell links, printers, NdrDllGetClassObject
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#define USE_STUBLESS_PROXY
#include "q1440.h"
#include <initguid.h>
#include <objbase.h>
#include <shlobj.h>
#include <rpcproxy.h>
#include <svcguid.h>
#include <evntrace.h>
#include <winspool.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

static char o_[3000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
#define BAD ((void *)0x1000)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
/* a call inside a row: its result or the exception */
#define ASK(n, expr) do { CALL((DWORD)(expr)); if (g_exc) SAY(" %s=EXC:%08lX", n, (unsigned long)g_exc); else { SAY(" %s=%08lX", n, (unsigned long)g_ret); if (g_err != SEED) SAY("/%lu", (unsigned long)g_err); } g_exc = 0; } while (0)

/* ==== lookup (LR-8) ==== */
static void grp_lookup(int arg)
{
    static const char *const cn[] = { "result_PAGE_NOACCESS_length_enough", "result_PAGE_READONLY_length_enough", "result_1000h_length_enough", "one_byte_too_short", "length_0", "length_at_1000h", "read_only_length_that_is_too_short", "read_only_length_that_is_enough", "length_at_1000h_closed_handle", "result_NULL_length_0", "result_NULL_length_enough", "only_the_last_page_of_the_result_is_bad", "handle_1440h" };
    static const char *const hn[] = { "a_name", "an_address" }; WSADATA wd; int a, i, k; GUID host = SVCID_INET_HOSTADDRBYNAME; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    for (a = 0; a < 2; a++) for (k = 0; k < 2; k++) for (i = 0; i < 13; i++) if ((!k || i == 0 || i == 3 || i == 5) && CASE("WSALookupServiceNext%c.%s.%s", a ? 'A' : 'W', hn[k], cn[i])) {
        static char buf[8192]; WSAQUERYSETW q; WSAQUERYSETA qa; HANDLE h = NULL; DWORD need = 0, len, fl = LUP_RETURN_NAME | LUP_RETURN_ADDR | LUP_RETURN_BLOB, old, *pl = &len; int r; void *res = buf; BYTE *na, *pg; HANDLE use; o_[0] = 0;
        memset(&q, 0, sizeof q); q.dwSize = sizeof q; q.lpszServiceInstanceName = (WCHAR *)(k ? L"127.0.0.1" : L"localhost"); q.lpServiceClassId = &host; q.dwNameSpace = NS_DNS; memset(&qa, 0, sizeof qa); qa.dwSize = sizeof qa; qa.lpszServiceInstanceName = (char *)(k ? "127.0.0.1" : "localhost"); qa.lpServiceClassId = &host; qa.dwNameSpace = NS_DNS;
        r = a ? WSALookupServiceBeginA(&qa, fl, &h) : WSALookupServiceBeginW(&q, fl, &h); if (r) { SAY("Begin=%d/%d", r, WSAGetLastError()); put_row(); continue; }
#define NEXT(h, l, b) (a ? WSALookupServiceNextA(h, 0, l, (WSAQUERYSETA *)(b)) : WSALookupServiceNextW(h, 0, l, (WSAQUERYSETW *)(b)))
        { HANDLE h2 = NULL; r = a ? WSALookupServiceBeginA(&qa, fl, &h2) : WSALookupServiceBeginW(&q, fl, &h2); need = 0; WSASetLastError(0); r = NEXT(h2, &need, buf); SAY("length 0 in another query=%d/%d needs=%s |", r, WSAGetLastError(), need > sizeof q ? "more_than_the_structure" : need ? "little" : "0"); WSALookupServiceEnd(h2); }
        use = h; len = sizeof buf; pg = VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); (void)na;
        switch (i) { case 0: VirtualProtect(pg, 0x4000, PAGE_NOACCESS, &old); res = pg; break; case 1: VirtualProtect(pg, 0x4000, PAGE_READONLY, &old); res = pg; break; case 2: res = BAD; break; case 3: len = need - 1; break; case 4: len = 0; break; case 5: pl = BAD; break; case 6: *(DWORD *)pg = 8; pl = (DWORD *)pg; VirtualProtect(pg, 0x1000, PAGE_READONLY, &old); break; case 7: *(DWORD *)pg = sizeof buf; pl = (DWORD *)pg; VirtualProtect(pg, 0x1000, PAGE_READONLY, &old); break; case 8: pl = BAD; WSALookupServiceEnd(h); break; case 9: res = NULL; len = 0; break; case 10: res = NULL; break; case 11: VirtualProtect(pg + 0x1000, 0x3000, PAGE_NOACCESS, &old); res = pg + 0x1000 - 64; break; default: use = (HANDLE)(ULONG_PTR)0x1440; }
        CALL(NEXT(use, pl, res)); if (g_exc) SAY(" the call=EXC:%08lX", (unsigned long)g_exc); else SAY(" the call=%d/%lu", (int)g_ret, (unsigned long)g_err); SAY(" length afterwards=%s", pl == BAD ? "-" : *pl == need ? "needed" : *pl == need - 1 ? "needed-1" : *pl == sizeof buf ? "kept(8192)" : *pl == 8 ? "kept(8)" : !*pl ? "0" : "other");
        if (i != 8) { len = sizeof buf; CALL(NEXT(h, &len, buf)); if (g_exc) SAY(" | the next good call=EXC:%08lX", (unsigned long)g_exc); else { SAY(" | the next good call=%d/%lu", (int)g_ret, g_ret ? (unsigned long)g_err : 0UL); if (!g_ret) SAY(" name=%s addresses=%lu", a ? (((WSAQUERYSETA *)buf)->lpszServiceInstanceName ? "given" : "none") : ((WSAQUERYSETW *)buf)->lpszServiceInstanceName ? "given" : "none", ((WSAQUERYSETW *)buf)->dwNumberOfCsAddrs); } len = sizeof buf; CALL(NEXT(h, &len, buf)); if (g_exc) SAY(" the one after=EXC:%08lX", (unsigned long)g_exc); else SAY(" the one after=%d/%lu", (int)g_ret, g_ret ? (unsigned long)g_err : 0UL); CALL(WSALookupServiceEnd(h)); }
        put_row(); VirtualFree(pg, 0, MEM_RELEASE);
    }
}

/* ==== rpc (LR-9) ==== */
static RPC_PROTSEQ_ENDPOINT e_good[1], e_bad[1], e_badseq[1], e_other[1];
static void grp_rpc(int arg)
{
    static const char *const in[] = { "interface_at_1000h", "interface_PAGE_NOACCESS", "table_at_1000h", "endpoint_string_at_1000h", "protocol_string_at_1000h", "table_names_the_endpoint", "table_names_another_protocol", "no_table_and_nobody_registered", "interface_Length_0", "interface_NULL" }, *const bn[] = { "ncalrpc.no_endpoint", "ncalrpc.with_an_endpoint", "ncacn_np.no_endpoint", "ncacn_ip_tcp.no_endpoint" };
    static const RPC_SYNTAX_IDENTIFIER ndr = { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 } }; int i, b; (void)arg;
    e_good[0].RpcProtocolSequence = (unsigned char *)"ncalrpc"; e_good[0].Endpoint = (unsigned char *)"q1440table"; e_bad[0].RpcProtocolSequence = (unsigned char *)"ncalrpc"; e_bad[0].Endpoint = BAD; e_badseq[0].RpcProtocolSequence = BAD; e_badseq[0].Endpoint = (unsigned char *)"q1440table"; e_other[0].RpcProtocolSequence = (unsigned char *)"ncadg_ip_udp"; e_other[0].Endpoint = (unsigned char *)"1440";
    for (b = 0; b < 4; b++) for (i = 0; i < 10; i++) if ((b < 2 || i == 5 || i == 7) && CASE("RpcEpResolveBinding.%s.%s", bn[b], in[i])) {
        RPC_CLIENT_INTERFACE f; RPC_BINDING_HANDLE h = NULL; WCHAR *s = NULL; void *u = &f; DWORD old; RPC_STATUS r; o_[0] = 0; memset(&f, 0, sizeof f); f.Length = sizeof f; f.InterfaceId.SyntaxGUID.Data1 = 0x14400009; f.InterfaceId.SyntaxGUID.Data4[0] = 9; f.InterfaceId.SyntaxVersion.MajorVersion = 1; f.TransferSyntax = ndr;
        switch (i) { case 0: u = BAD; break; case 1: u = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); VirtualProtect(u, 0x1000, PAGE_NOACCESS, &old); break; case 2: f.RpcProtseqEndpointCount = 1; f.RpcProtseqEndpoint = BAD; break; case 3: f.RpcProtseqEndpointCount = 1; f.RpcProtseqEndpoint = e_bad; break; case 4: f.RpcProtseqEndpointCount = 1; f.RpcProtseqEndpoint = e_badseq; break; case 5: f.RpcProtseqEndpointCount = 1; f.RpcProtseqEndpoint = e_good; if (b == 2) { static RPC_PROTSEQ_ENDPOINT e[1]; e[0].RpcProtocolSequence = (unsigned char *)"ncacn_np"; e[0].Endpoint = (unsigned char *)"\\pipe\\q1440table"; f.RpcProtseqEndpoint = e; } if (b == 3) { static RPC_PROTSEQ_ENDPOINT e[1]; e[0].RpcProtocolSequence = (unsigned char *)"ncacn_ip_tcp"; e[0].Endpoint = (unsigned char *)"1440"; f.RpcProtseqEndpoint = e; } break; case 6: f.RpcProtseqEndpointCount = 1; f.RpcProtseqEndpoint = e_other; break; case 8: f.Length = 0; break; case 9: u = NULL; break; default: break; }
        r = RpcBindingFromStringBindingW((RPC_WSTR)(b == 0 ? L"ncalrpc:" : b == 1 ? L"ncalrpc:[q1440given]" : b == 2 ? L"ncacn_np:" : L"ncacn_ip_tcp:127.0.0.1"), &h); SAY("binding=%ld", r); if (r) { put_row(); continue; }
        ASK("RpcEpResolveBinding", RpcEpResolveBinding(h, (RPC_IF_HANDLE)u)); SAY("(%lld)", (long long)g_ret); r = RpcBindingToStringBindingW(h, (RPC_WSTR *)&s); SAY(" afterwards=%ld \"%ls\"", r, !r && s ? s : L""); ASK("a_second_time", RpcEpResolveBinding(h, (RPC_IF_HANDLE)u)); RpcBindingFree(&h); put_row(); NEXT_PROCESS();
    }
}

/* ==== others (LR-10) ==== */
typedef struct { ULONG SizeOfStruct, TypeIndex; ULONG64 Reserved[2]; ULONG info, Size; ULONG64 ModBase; ULONG Flags; ULONG64 Value, Address; ULONG Register, Scope, Tag, NameLen, MaxNameLen; char Name[1]; } SymI;
static const GUID mine_iid = { 0x14400001, 1, 2, { 3 } };
static int __stdcall mine_look(const IID *g, int *x) { if (memcmp(g, &mine_iid, 16)) return 0; *x = 0; return 1; }
static void grp_others(int arg)
{
    static const char *const sn[] = { "SymFromAddr.displacement_1000h", "SymFromAddrW.displacement_1000h", "SymFromAddr.symbol_1000h", "SymFromAddrW.symbol_1000h", "SymFromIndex.symbol_1000h", "SymFromIndexW.symbol_1000h", "SymFromAddr.name_room_is_not_there", "SymFromAddrW.name_room_is_not_there", "SymFromName.name_1000h", "SymFromAddr.good" }; HMODULE d = LoadLibraryW(L"dbghelp.dll"); int i, k; (void)arg;
    { PF(BOOL, (WINAPI *init))(HANDLE, PCSTR, BOOL) = GET(d, "SymInitialize"); PF(BOOL, (WINAPI *fa))(HANDLE, DWORD64, DWORD64 *, SymI *) = GET(d, "SymFromAddr"); PF(BOOL, (WINAPI *fw))(HANDLE, DWORD64, DWORD64 *, SymI *) = GET(d, "SymFromAddrW"); PF(BOOL, (WINAPI *xa))(HANDLE, ULONG64, DWORD, SymI *) = GET(d, "SymFromIndex"); PF(BOOL, (WINAPI *xw))(HANDLE, ULONG64, DWORD, SymI *) = GET(d, "SymFromIndexW"); PF(BOOL, (WINAPI *fn))(HANDLE, PCSTR, SymI *) = GET(d, "SymFromName"); PF(DWORD, (WINAPI *so))(DWORD) = GET(d, "SymSetOptions"); HANDLE p = (HANDLE)(ULONG_PTR)0x1440; BYTE *na, *g = guarded(0x1000, 0x1000, &na); DWORD64 at = (ULONG_PTR)GET(g_nt, "NtClose"); (void)g;
      for (i = 0; i < 10; i++) if (CASE("%s", sn[i])) { union { SymI s; char room[600]; } u; DWORD64 dis = 9; BOOL a, b; SymI *cut; const DWORD head = offsetof(SymI, Name); o_[0] = 0; so(0x10000 | 2 | 0x80000 /* never a dialog */); p = GetCurrentProcess(); a = init(p, NULL, TRUE); memset(&u, 0, sizeof u); u.s.SizeOfStruct = sizeof(SymI); u.s.MaxNameLen = 100; b = fa(p, at, &dis, &u.s); SAY("SymInitialize=%d a good one=%d displacement=%lu name=%.20s |", a, b, (DWORD)dis, u.s.Name);
          cut = (SymI *)(((ULONG_PTR)na - head - 8) & ~(ULONG_PTR)7); memset(cut, 0, head); cut->SizeOfStruct = sizeof(SymI); cut->MaxNameLen = 100;
          switch (i) { case 0: ASK("call", fa(p, at, BAD, &u.s)); break; case 1: ASK("call", fw(p, at, BAD, &u.s)); break; case 2: ASK("call", fa(p, at, &dis, BAD)); break; case 3: ASK("call", fw(p, at, &dis, BAD)); break; case 4: ASK("call", xa(p, u.s.ModBase, u.s.info, BAD)); break; case 5: ASK("call", xw(p, u.s.ModBase, u.s.info, BAD)); break; case 6: ASK("call", fa(p, at + 1, &dis, cut)); break; case 7: ASK("call", fw(p, at + 1, &dis, cut)); break; case 8: ASK("call", fn(p, BAD, &u.s)); break; default: ASK("call", fa(p, at + 1, &dis, &u.s)); SAY(" displacement=%lu", (DWORD)dis); } if (i == 6 || i == 7) SAY(" NameLen=%lu", cut->NameLen); put_row(); NEXT_PROCESS(); } }
    for (i = 0; i < 5; i++) if (CASE("%s", i == 0 ? "EnableTrace.GUID_1000h" : i == 1 ? "EnableTraceEx2.GUID_1000h" : i == 2 ? "EnableTraceEx2.parameters_1000h" : i == 3 ? "EnableTrace.GUID_NULL" : "EnableTraceEx2.GUID_NULL")) {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } pr; TRACEHANDLE h = 0; ULONG r; static const GUID g = { 0x14400003, 1, 2, { 3 } }; o_[0] = 0; memset(&pr, 0, sizeof pr); pr.p.Wnode.BufferSize = sizeof pr; pr.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID; pr.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE; pr.p.LoggerNameOffset = sizeof pr.p; r = StartTraceW(&h, L"q1440trace", &pr.p); SAY("StartTraceW=%lu", r);
        switch (i) { case 0: ASK("call", EnableTrace(TRUE, 0, 0, BAD, h)); break; case 1: ASK("call", EnableTraceEx2(h, BAD, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0, 0, 0, NULL)); break; case 2: ASK("call", EnableTraceEx2(h, &g, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0, 0, 0, BAD)); break; case 3: ASK("call", EnableTrace(TRUE, 0, 0, NULL, h)); break; default: ASK("call", EnableTraceEx2(h, NULL, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0, 0, 0, NULL)); }
        ASK("a good one", EnableTraceEx2(h, &g, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0, 0, 0, NULL)); r = ControlTraceW(h, NULL, &pr.p, EVENT_TRACE_CONTROL_STOP); SAY(" stop=%lu", r); put_row(); }
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (i = 0; i < 9; i++) if (CASE("%s", i == 0 ? "IShellLinkA.GetArguments.1000h" : i == 1 ? "IShellLinkW.GetArguments.1000h" : i == 2 ? "IPersistFile.Save.1000h" : i == 3 ? "IPersistFile.Load.1000h" : i == 4 ? "IShellLinkA.SetArguments.1000h" : i == 5 ? "IShellLinkW.SetArguments.1000h" : i == 6 ? "IShellLinkA.GetPath.1000h" : i == 7 ? "IPersistFile.GetCurFile.1000h" : "IShellLinkA.GetArguments.two_bytes_before_a_bad_page")) {
        IShellLinkA *a = NULL; IShellLinkW *w = NULL; IPersistFile *f = NULL; char b[64] = ""; BYTE *na; o_[0] = 0; guarded(0x1000, 0x1000, &na); SAY("create=%08lX", (unsigned long)CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkA, (void **)&a)); if (!a) { put_row(); continue; } a->lpVtbl->QueryInterface(a, &IID_IShellLinkW, (void **)&w); a->lpVtbl->QueryInterface(a, &IID_IPersistFile, (void **)&f); ASK("SetArguments", a->lpVtbl->SetArguments(a, "/q1440 arguments"));
        switch (i) { case 0: ASK("call", a->lpVtbl->GetArguments(a, BAD, 32)); break; case 1: ASK("call", w->lpVtbl->GetArguments(w, BAD, 32)); break; case 2: ASK("call", f->lpVtbl->Save(f, BAD, TRUE)); break; case 3: ASK("call", f->lpVtbl->Load(f, BAD, STGM_READ)); break; case 4: ASK("call", a->lpVtbl->SetArguments(a, BAD)); break; case 5: ASK("call", w->lpVtbl->SetArguments(w, BAD)); break; case 6: a->lpVtbl->SetPath(a, "C:\\Windows\\explorer.exe"); ASK("call", a->lpVtbl->GetPath(a, BAD, 60, NULL, 0)); break; case 7: ASK("call", f->lpVtbl->GetCurFile(f, BAD)); break; default: ASK("call", a->lpVtbl->GetArguments(a, (char *)na - 2, 32)); }
        ASK("GetArguments afterwards", a->lpVtbl->GetArguments(a, b, sizeof b)); SAY(" \"%s\"", b); put_row(); NEXT_PROCESS(); }
    for (i = 0; i < 4; i++) if (CASE("%s", i == 0 ? "EnumPrinterDataExW.key_1000h" : i == 1 ? "EnumPrinterDataExW.values_1000h" : i == 2 ? "GetPrinterDataExW.value_name_1000h" : "EnumPrinterDataExW.needed_1000h")) {
        HMODULE s = LoadLibraryW(L"winspool.drv"); PF(BOOL, (WINAPI *ep))(DWORD, WCHAR *, DWORD, BYTE *, DWORD, DWORD *, DWORD *) = GET(s, "EnumPrintersW"); PF(BOOL, (WINAPI *op))(WCHAR *, HANDLE *, void *) = GET(s, "OpenPrinterW"); PF(DWORD, (WINAPI *st))(HANDLE, const WCHAR *, const WCHAR *, DWORD, BYTE *, DWORD) = GET(s, "SetPrinterDataExW"); PF(DWORD, (WINAPI *en))(HANDLE, const WCHAR *, BYTE *, DWORD, DWORD *, DWORD *) = GET(s, "EnumPrinterDataExW"); PF(DWORD, (WINAPI *gd))(HANDLE, const WCHAR *, const WCHAR *, DWORD *, BYTE *, DWORD, DWORD *) = GET(s, "GetPrinterDataExW");
        static BYTE pb[65536]; BYTE vb[512]; DWORD need = 0, n = 0, v = 1440, c = 0; HANDLE h = NULL; o_[0] = 0; ep(2, NULL, 4, pb, sizeof pb, &need, &n); SAY("printers=%s", n ? "some" : "none"); if (!n || !op(((PRINTER_INFO_4W *)pb)->pPrinterName, &h, NULL)) { SAY(" OpenPrinterW: error %lu", GetLastError()); put_row(); continue; } SAY(" SetPrinterDataExW=%lu", st(h, L"q1440", L"value", REG_DWORD, (BYTE *)&v, 4));
        switch (i) { case 0: ASK("call", en(h, BAD, vb, sizeof vb, &need, &c)); break; case 1: ASK("call", en(h, L"q1440", BAD, 512, &need, &c)); break; case 2: ASK("call", gd(h, L"q1440", BAD, &n, vb, sizeof vb, &need)); break; default: ASK("call", en(h, L"q1440", vb, sizeof vb, BAD, &c)); } c = 0; ASK("a good one", en(h, L"q1440", vb, sizeof vb, &need, &c)); SAY(" values=%lu", c); { PF(DWORD, (WINAPI *dk))(HANDLE, const WCHAR *) = GET(s, "DeletePrinterKeyW"); if (dk) dk(h, L"q1440"); } put_row(); NEXT_PROCESS(); }
    for (k = 0; k < 7; k++) if (CASE("NdrDllGetClassObject.%s", k == 0 ? "list_1000h" : k == 1 ? "second_entry_1000h" : k == 2 ? "list_of_stubs_1000h" : k == 3 ? "stub_1000h" : k == 4 ? "proxy_1000h" : k == 5 ? "good" : "result_1000h")) {
        PF(HRESULT, (WINAPI *get))(const void *, const void *, void **, const ProxyFileInfo **, const CLSID *, CStdPSFactoryBuffer *) = GET(GetModuleHandleW(L"rpcrt4.dll"), "NdrDllGetClassObject"); static const PRPC_STUB_FUNCTION table[] = { NULL }; static CInterfaceStubVtbl stub; static struct { const void *info; const IID *iid; void *m[4]; } proxy = { NULL, &mine_iid, { NULL, NULL, NULL, (void *)(LONG_PTR)-1 } }; static const void *proxies[2], *stubs[2], *names[2] = { "IMine" }, *one[2] = { (void *)0x1000 }; static CStdPSFactoryBuffer fac; const ProxyFileInfo info = { (const PCInterfaceProxyVtblList *)proxies, (const PCInterfaceStubVtblList *)stubs, (const PCInterfaceName *)names, NULL, mine_look, 1, 2, NULL, 0, 0, 0 }, bad = { (const PCInterfaceProxyVtblList *)(k == 4 ? one : proxies), k == 2 ? BAD : (const PCInterfaceStubVtblList *)(k == 3 ? one : stubs), (const PCInterfaceName *)names, NULL, mine_look, 1, 2, NULL, 0, 0, 0 }; const ProxyFileInfo *good[2], *second[3], *deep[2]; void *o = NULL;
        o_[0] = 0; stub.header.piid = &mine_iid; stub.header.DispatchTableCount = 4; stub.header.pDispatchTable = (const PRPC_STUB_FUNCTION *)table; proxies[0] = &proxy; stubs[0] = &stub; good[0] = &info; good[1] = NULL; second[0] = &info; second[1] = BAD; second[2] = NULL; deep[0] = &bad; deep[1] = NULL;
        ASK("call", get(&mine_iid, &IID_IPSFactoryBuffer, k == 6 ? BAD : &o, k == 0 ? BAD : k == 1 ? second : k == 5 || k == 6 ? good : deep, NULL, &fac)); SAY(" object=%s factory_table=%s", !o ? "NULL" : o == &fac ? "the_factory" : "another", fac.lpVtbl ? "set" : "0"); o = NULL; ASK("a good one afterwards", get(&mine_iid, &IID_IPSFactoryBuffer, &o, good, NULL, &fac)); SAY(" object=%s", !o ? "NULL" : o == &fac ? "the_factory" : "another"); put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "lookup", grp_lookup, 0, 0, 25000 }, { "rpc", grp_rpc, 0, 0, 25000 }, { "others", grp_others, 0, 0, 35000 } };
int main(int argc, char **argv) { (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440read2"); }
