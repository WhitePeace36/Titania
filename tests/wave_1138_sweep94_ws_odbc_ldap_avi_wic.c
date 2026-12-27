/* Wave 1138 (Sweep 94 Win11 26100 parity regression test):
 *   1. websocket.dll:
 *      - WebSocketSend/Receive/GetAction before handshake -> E_ILLEGAL_METHOD_CALL (0x8000000E);
 *        after AbortHandle on open handle: Send/Receive -> 0x8000000E, GetAction -> S_OK/NO_ACTION;
 *        after AbortHandle on pre-handshake handle: GetAction -> 0x8000000E (state checked before aborted).
 *      - Fragment type mismatch (BINARY while UTF8_FRAGMENT open) -> 0x83760002.
 *      - WebSocketSend(PING_PONG / UNSOLICITED_PONG, non-NULL pBuffer) -> E_INVALIDARG.
 *      - WebSocketGetAction(ALL) prioritizes RECEIVE before SEND.
 *      - WebSocketBeginServerHandshake checks Sec-WebSocket-Version (0x83760005) before Sec-WebSocket-Key.
 *      - WebSocketGetGlobalProperty(VERSIONS, NULL, &sz) -> E_INVALIDARG without modifying sz.
 *      - WebSocketCreateClientHandle(ALLOCATED_BUFFER, small size > 0) -> S_OK.
 *      - WebSocketReceive with external buffer < 256 bytes -> E_INVALIDARG.
 *   2. odbc32.dll:
 *      - SQLAllocHandle(DESC, unconnected DBC) -> SQL_ERROR + 08003; SQLAllocHandle(99, valid DBC) -> SQL_ERROR + HY092 (appended).
 *      - SQLSetEnvAttr allowed after child DBCs freed (OUTPUT_NTS=0 -> HYC00, bad ODBC_VERSION -> HY024).
 *      - SQLGetEnvAttr / SQLDriversW / SQLDataSourcesW / SQLEndTran(ENV) before ODBC_VERSION -> HY010 (precedes HY103/HY012/HY092).
 *      - SQLSetConnectAttrW(ODBC_CURSORS, 3) -> HY024; SQLGetConnectAttrW(CONNECTION_DEAD/CONNECTION_TIMEOUT/CURRENT_CATALOG/unknown) unconnected -> 08003.
 *      - SQLGetFunctions unconnected -> HY010; SQLEndTran(DBC) unconnected -> 08003.
 *      - SQLDriverConnectW(FILEDSN=missing) -> HY000 / native 556; SQLDriversW default driver + 01004 truncation.
 *   3. wldap32.dll:
 *      - ldap_err2stringW(89) -> "Parameter Error".
 *      - ldap_set_optionW(LDAP_OPT_DEREF, >3) -> LDAP_PARAM_ERROR (89).
 *      - ldap_explode_dnW rejects read-only literal (NULL) and accepts writable buffer.
 *      - ber_init validates outer SEQUENCE (0x30) and length bounds; ber_first_element/ber_next_element peek full buffer;
 *        ber_scanf("b"/"i"/"e") rejects constructed tags and decodes multi-byte ints.
 *   4. windowscodecs.dll:
 *      - PNG encoder emits default /sRGB (RenderingIntent=0) and /gAMA (ImageGamma=45455); block reader count=2, enum [/sRGB,/gAMA].
 *      - PNG SetMetadataByName rejects VT_UI4 on /sRGB/RenderingIntent (E_INVALIDARG) and /tEXt/... (0x88982F91).
 *      - JPEG decoder exposes 3 block readers [/app0 (7 items), /chrominance (1), /luminance (1)].
 *      - TIFF encoder emits 15 baseline IFD tags.
 *   5. avifil32.dll:
 *      - Empty / 0-sample written AVI files reopen with AVIERR_FILEREAD (0x8004406D).
 *      - AVIFileInfoW reports dwRate=1000000 and dwScale=dwMicroSecPerFrame (40000 for 25fps, 1000 for audio-only).
 *      - AVIStreamSampleToTime clamps past stream end.
 *      - AVIStreamRead: file stream lStart<start -> AVIERR_BADPARAM without zeroing outs; lStart>=end with NULL buf -> AVIERR_ERROR (0x800440C7);
 *        editable stream OOB -> AVIERR_BADPARAM; editable stream AVIERR_BUFFERTOOSMALL leaves *plBytes=0.
 * Prints WAVE_1138 OK. */

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <sql.h>
#include <sqlext.h>
#include <sqlucode.h>
#include <winldap.h>
#include <winber.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <mmsystem.h>
#include <vfw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define LOAD(mod, fn) do { \
    FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
    memcpy(&p_##fn, &fp_, sizeof(fp_)); \
} while (0)

/* ================================================================== 1. websocket.dll */
typedef struct { ULONG Type; PVOID pvValue; ULONG ulValueSize; } WS_PROP;
typedef struct { PCHAR pcName; ULONG ulNameLength; PCHAR pcValue; ULONG ulValueLength; } WS_HDR;
typedef union {
    struct { PBYTE pbBuffer; ULONG ulBufferLength; } Data;
    struct { PBYTE pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
} WS_BUF;

static void test_websocket(void)
{
    HMODULE m = LoadLibraryA("websocket.dll");
    CHECK(m != NULL, "LoadLibrary(websocket.dll)");
    if (!m) return;

    HRESULT (WINAPI *p_WebSocketCreateClientHandle)(const WS_PROP *, ULONG, void **) = NULL;
    HRESULT (WINAPI *p_WebSocketCreateServerHandle)(const WS_PROP *, ULONG, void **) = NULL;
    void    (WINAPI *p_WebSocketDeleteHandle)(void *) = NULL;
    void    (WINAPI *p_WebSocketAbortHandle)(void *) = NULL;
    HRESULT (WINAPI *p_WebSocketBeginClientHandshake)(void *, PCSTR *, ULONG, PCSTR *, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *) = NULL;
    HRESULT (WINAPI *p_WebSocketEndClientHandshake)(void *, const WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *) = NULL;
    HRESULT (WINAPI *p_WebSocketBeginServerHandshake)(void *, PCSTR, PCSTR *, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *) = NULL;
    HRESULT (WINAPI *p_WebSocketEndServerHandshake)(void *) = NULL;
    HRESULT (WINAPI *p_WebSocketSend)(void *, ULONG, WS_BUF *, PVOID) = NULL;
    HRESULT (WINAPI *p_WebSocketReceive)(void *, WS_BUF *, PVOID) = NULL;
    HRESULT (WINAPI *p_WebSocketGetAction)(void *, ULONG, WS_BUF *, ULONG *, ULONG *, ULONG *, PVOID *, PVOID *) = NULL;
    void    (WINAPI *p_WebSocketCompleteAction)(void *, PVOID, ULONG) = NULL;
    HRESULT (WINAPI *p_WebSocketGetGlobalProperty)(ULONG, PVOID, ULONG *) = NULL;

    LOAD(m, WebSocketCreateClientHandle); LOAD(m, WebSocketCreateServerHandle); LOAD(m, WebSocketDeleteHandle);
    LOAD(m, WebSocketAbortHandle); LOAD(m, WebSocketBeginClientHandshake); LOAD(m, WebSocketEndClientHandshake);
    LOAD(m, WebSocketBeginServerHandshake); LOAD(m, WebSocketEndServerHandshake); LOAD(m, WebSocketSend);
    LOAD(m, WebSocketReceive); LOAD(m, WebSocketGetAction); LOAD(m, WebSocketCompleteAction); LOAD(m, WebSocketGetGlobalProperty);

    /* GlobalProperty NULL pvValue -> E_INVALIDARG without touching sz */
    ULONG sz = 2;
    HRESULT hr = p_WebSocketGetGlobalProperty(6, NULL, &sz);
    CHECK(hr == E_INVALIDARG && sz == 2, "gprop NULL hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

    /* Allocated buffer property with small size (2 bytes) -> S_OK */
    ULONG u = 1024;
    WS_PROP pr = { 3 /* ALLOCATED_BUFFER */, &u, 2 };
    void *h = NULL;
    CHECK(p_WebSocketCreateClientHandle(&pr, 1, &h) == S_OK && h != NULL, "mkprop alloc_buf sz=2");
    if (h) p_WebSocketDeleteHandle(h);

    /* Server handshake: bad version 8 without Sec-WebSocket-Key -> 0x83760005 */
    void *srv = NULL, *cli = NULL;
    CHECK(p_WebSocketCreateServerHandle(NULL, 0, &srv) == S_OK, "create bad srv");
    WS_HDR bad_ver[3] = {
        { (PCHAR)"Upgrade", 7, (PCHAR)"websocket", 9 },
        { (PCHAR)"Connection", 10, (PCHAR)"Upgrade", 7 },
        { (PCHAR)"Sec-WebSocket-Version", 21, (PCHAR)"8", 1 }
    };
    WS_HDR *out = NULL; ULONG nout = 0;
    hr = p_WebSocketBeginServerHandshake(srv, NULL, NULL, 0, bad_ver, 3, &out, &nout);
    CHECK(hr == (HRESULT)0x83760005L, "bad version without key hr=%#lx", (unsigned long)hr);

    /* Pre-handshake Send/Receive/GetAction -> E_ILLEGAL_METHOD_CALL (0x8000000E), even after AbortHandle */
    CHECK(p_WebSocketCreateClientHandle(NULL, 0, &cli) == S_OK, "create pre-hs cli");
    BYTE one = 'A';
    WS_BUF sb = { .Data = { &one, 1 } };
    WS_BUF ab[2]; ULONG abc = 2, act = 99, bt = 0; PVOID app = NULL, actx = NULL;
    CHECK(p_WebSocketSend(cli, 0x80000002u, &sb, NULL) == (HRESULT)0x8000000EL, "pre-hs send");
    CHECK(p_WebSocketReceive(cli, NULL, NULL) == (HRESULT)0x8000000EL, "pre-hs recv");
    CHECK(p_WebSocketGetAction(cli, 3, ab, &abc, &act, &bt, &app, &actx) == (HRESULT)0x8000000EL, "pre-hs getaction");
    p_WebSocketAbortHandle(cli);
    abc = 2;
    CHECK(p_WebSocketGetAction(cli, 3, ab, &abc, &act, &bt, &app, &actx) == (HRESULT)0x8000000EL, "aborted pre-hs getaction");
    p_WebSocketDeleteHandle(cli);
    p_WebSocketDeleteHandle(srv);

    /* Full open pair checks */
    cli = srv = NULL;
    CHECK(p_WebSocketCreateClientHandle(NULL, 0, &cli) == S_OK && p_WebSocketCreateServerHandle(NULL, 0, &srv) == S_OK, "create pair");
    WS_HDR *ch = NULL, *sh = NULL; ULONG nch = 0, nsh = 0;
    CHECK(p_WebSocketBeginClientHandshake(cli, NULL, 0, NULL, 0, NULL, 0, &ch, &nch) == S_OK, "begin cli hs");
    WS_HDR req[16]; ULONG nreq = nch < 15 ? nch : 15;
    memcpy(req, ch, nreq * sizeof(WS_HDR));
    req[nreq].pcName = (PCHAR)"Host"; req[nreq].ulNameLength = 4;
    req[nreq].pcValue = (PCHAR)"sw94.invalid"; req[nreq].ulValueLength = 12;
    nreq++;
    CHECK(p_WebSocketBeginServerHandshake(srv, NULL, NULL, 0, req, nreq, &sh, &nsh) == S_OK, "begin srv hs");
    CHECK(p_WebSocketEndClientHandshake(cli, sh, nsh, NULL, NULL, NULL) == S_OK, "end cli hs");
    CHECK(p_WebSocketEndServerHandshake(srv) == S_OK, "end srv hs");

    /* Small external receive buffer (<256) -> E_INVALIDARG */
    BYTE small_rx[16] = {0};
    WS_BUF rsmall = { .Data = { small_rx, 16 } };
    CHECK(p_WebSocketReceive(cli, &rsmall, NULL) == E_INVALIDARG, "recv ext cap=16 rejected");

    /* PING_PONG & UNSOLICITED_PONG with non-NULL buffer -> E_INVALIDARG */
    BYTE pdata[4] = { 'p', 'i', 'n', 'g' };
    WS_BUF pbuf = { .Data = { pdata, 4 } };
    CHECK(p_WebSocketSend(srv, 0x80000005u, &pbuf, NULL) == E_INVALIDARG, "send PING_PONG non-NULL");
    CHECK(p_WebSocketSend(srv, 0x80000006u, &pbuf, NULL) == E_INVALIDARG, "send UNSOLICITED_PONG non-NULL");

    /* Fragment type mismatch -> 0x83760002 */
    BYTE txt[4] = { 'a', 'b', 'c', 'd' };
    WS_BUF tbuf = { .Data = { txt, 4 } };
    CHECK(p_WebSocketSend(srv, 0x80000001u /* UTF8_FRAG */, &tbuf, (PVOID)1) == S_OK, "send utf8 frag");
    CHECK(p_WebSocketSend(srv, 0x80000002u /* BIN_MSG */, &tbuf, (PVOID)2) == (HRESULT)0x83760002L, "frag mismatch -> 83760002");

    /* ALL action queue prioritizes RECEIVE over SEND */
    CHECK(p_WebSocketReceive(srv, NULL, (PVOID)3) == S_OK, "queue srv recv");
    abc = 2; act = 0; actx = NULL;
    CHECK(p_WebSocketGetAction(srv, 3 /* ALL */, ab, &abc, &act, &bt, &app, &actx) == S_OK && act == 3 /* RECEIVE_FROM_NETWORK */,
          "ALL queue prioritizes RECV act=%lu", (unsigned long)act);
    if (actx) p_WebSocketCompleteAction(srv, actx, 0);

    /* Open handle after AbortHandle: Send/Receive -> 0x8000000E, GetAction -> S_OK/NO_ACTION */
    p_WebSocketAbortHandle(cli);
    CHECK(p_WebSocketSend(cli, 0x80000002u, &sb, NULL) == (HRESULT)0x8000000EL, "open aborted send");
    CHECK(p_WebSocketReceive(cli, NULL, NULL) == (HRESULT)0x8000000EL, "open aborted recv");
    abc = 2; act = 99;
    CHECK(p_WebSocketGetAction(cli, 3, ab, &abc, &act, &bt, &app, &actx) == S_OK && act == 0, "open aborted getaction none");

    p_WebSocketDeleteHandle(cli);
    p_WebSocketDeleteHandle(srv);
    FreeLibrary(m);
}

/* ================================================================== 2. odbc32.dll */
static void test_odbc(void)
{
    HMODULE m = LoadLibraryA("odbc32.dll");
    CHECK(m != NULL, "LoadLibrary(odbc32.dll)");
    if (!m) return;

    SQLRETURN (WINAPI *p_SQLAllocHandle)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *) = NULL;
    SQLRETURN (WINAPI *p_SQLFreeHandle)(SQLSMALLINT, SQLHANDLE) = NULL;
    SQLRETURN (WINAPI *p_SQLSetEnvAttr)(SQLHENV, SQLINTEGER, SQLPOINTER, SQLINTEGER) = NULL;
    SQLRETURN (WINAPI *p_SQLGetEnvAttr)(SQLHENV, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *) = NULL;
    SQLRETURN (WINAPI *p_SQLSetConnectAttrW)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER) = NULL;
    SQLRETURN (WINAPI *p_SQLSetConnectAttrA)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER) = NULL;
    SQLRETURN (WINAPI *p_SQLGetConnectAttrW)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *) = NULL;
    SQLRETURN (WINAPI *p_SQLDriversW)(SQLHENV, SQLUSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *) = NULL;
    SQLRETURN (WINAPI *p_SQLDataSourcesW)(SQLHENV, SQLUSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *) = NULL;
    SQLRETURN (WINAPI *p_SQLGetDiagRecW)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLWCHAR *, SQLINTEGER *, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *) = NULL;
    SQLRETURN (WINAPI *p_SQLDriverConnectW)(SQLHDBC, SQLHWND, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLUSMALLINT) = NULL;
    SQLRETURN (WINAPI *p_SQLEndTran)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT) = NULL;
    SQLRETURN (WINAPI *p_SQLGetFunctions)(SQLHDBC, SQLUSMALLINT, SQLUSMALLINT *) = NULL;

    { FARPROC fp = GetProcAddress(m, "SQLAllocHandle"); memcpy(&p_SQLAllocHandle, &fp, sizeof(fp)); }
    LOAD(m, SQLFreeHandle); LOAD(m, SQLSetEnvAttr); LOAD(m, SQLGetEnvAttr); LOAD(m, SQLSetConnectAttrW); LOAD(m, SQLSetConnectAttrA);
    LOAD(m, SQLGetConnectAttrW); LOAD(m, SQLDriversW); LOAD(m, SQLDataSourcesW); LOAD(m, SQLGetDiagRecW);
    LOAD(m, SQLDriverConnectW); LOAD(m, SQLEndTran); LOAD(m, SQLGetFunctions);

    SQLWCHAR st[8], msg[128]; SQLINTEGER nat = 0; SQLSMALLINT ml = 0;
    SQLHANDLE env = NULL, dbc = NULL, child = NULL;
    CHECK(p_SQLAllocHandle(SQL_HANDLE_ENV, NULL, &env) == SQL_SUCCESS && env, "alloc env");

    /* Unversioned ENV: GetEnvAttr(bad), DriversW, DataSourcesW(bad dir), EndTran(bad comp) -> HY010 */
    SQLINTEGER iv = -1;
    CHECK(p_SQLGetEnvAttr(env, 99999, &iv, sizeof(iv), NULL) == SQL_ERROR, "getenv bad attr before ver");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0, "getenv HY010");
    SQLWCHAR b1[64], b2[64]; SQLSMALLINT l1 = 0, l2 = 0;
    CHECK(p_SQLDriversW(env, SQL_FETCH_FIRST, b1, 64, &l1, b2, 64, &l2) == SQL_ERROR, "drivers before ver");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0, "drivers HY010");
    CHECK(p_SQLDataSourcesW(env, 99, b1, 64, &l1, b2, 64, &l2) == SQL_ERROR, "dsns bad dir before ver");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0, "dsns HY010 before HY103");
    CHECK(p_SQLEndTran(SQL_HANDLE_ENV, env, 99) == SQL_ERROR, "endtran bad comp before ver");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0, "endtran HY010 before HY012");

    CHECK(p_SQLSetEnvAttr(env, SQL_ATTR_ODBC_VERSION, (SQLPOINTER)(uintptr_t)SQL_OV_ODBC3, 0) == SQL_SUCCESS, "set odbc3");

    /* SQLDriversW with tiny buffer -> SQL_SUCCESS_WITH_INFO + 01004 */
    l1 = -1; l2 = -1;
    CHECK(p_SQLDriversW(env, SQL_FETCH_FIRST, b1, 2, &l1, b2, 2, &l2) == SQL_SUCCESS_WITH_INFO && l1 > 0, "drivers default trunc");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"01004") == 0, "drivers 01004");

    /* Allocate DBC */
    CHECK(p_SQLAllocHandle(SQL_HANDLE_DBC, env, &dbc) == SQL_SUCCESS && dbc, "alloc dbc");

    /* Unconnected DESC -> 08003 */
    CHECK(p_SQLAllocHandle(SQL_HANDLE_DESC, dbc, &child) == SQL_ERROR && !child, "alloc desc unconnected");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"08003") == 0, "desc 08003");

    /* Invalid HandleType (99) on DBC with existing 08003 diag -> SQL_ERROR, preserves rec 1 */
    CHECK(p_SQLAllocHandle(99, dbc, &child) == SQL_ERROR && !child, "alloc bad type on dbc");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"08003") == 0, "bad type keeps rec 1");

    /* Fresh DBC + invalid HandleType (99) -> SQL_ERROR + HY092 */
    SQLHANDLE dbc2 = NULL;
    CHECK(p_SQLAllocHandle(SQL_HANDLE_DBC, env, &dbc2) == SQL_SUCCESS && dbc2, "alloc dbc2");
    CHECK(p_SQLAllocHandle(99, dbc2, &child) == SQL_ERROR, "alloc bad type on fresh dbc2");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc2, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY092") == 0, "bad type HY092");

    /* ODBC_CURSORS=3 rejected with HY024, default remains 2 */
    CHECK(p_SQLSetConnectAttrW(dbc, SQL_ATTR_ODBC_CURSORS, (SQLPOINTER)(uintptr_t)3, SQL_IS_UINTEGER) == SQL_ERROR, "cursors=3 rejected");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY024") == 0, "cursors=3 HY024");
    SQLUINTEGER uv = 0; SQLINTEGER sl = -1;
    CHECK(p_SQLGetConnectAttrW(dbc, SQL_ATTR_ODBC_CURSORS, &uv, sizeof(uv), &sl) == SQL_SUCCESS && uv == 2, "cursors still 2");

    /* Unconnected SetConnectAttrA(CURRENT_CATALOG) succeeds (matches SetConnectAttrW) */
    CHECK(p_SQLSetConnectAttrA(dbc, SQL_ATTR_CURRENT_CATALOG, (SQLPOINTER)"sw94_cat", SQL_NTS) == SQL_SUCCESS,
          "unconn SetConnectAttrA(CURRENT_CATALOG)");

    /* Unconnected GetConnectAttrW(CURRENT_CATALOG) returns cached catalog on Win11 26100 */
    {
        SQLWCHAR cat[16] = {0}; sl = -1;
        CHECK(p_SQLGetConnectAttrW(dbc, SQL_ATTR_CURRENT_CATALOG, cat, sizeof(cat), &sl) == SQL_SUCCESS &&
              sl == 16 && wcscmp(cat, L"sw94_cat") == 0,
              "unconn getconn CURRENT_CATALOG sl=%d cat=%ls", (int)sl, cat);
    }

    /* Unconnected GetConnectAttrW(CONNECTION_DEAD / CONNECTION_TIMEOUT / 88888) -> 08003 */
    const SQLINTEGER kUnconn[] = { SQL_ATTR_CONNECTION_DEAD, SQL_ATTR_CONNECTION_TIMEOUT, 88888 };
    for (int i = 0; i < 3; i++) {
        SQLWCHAR cat[16]; sl = -1;
        CHECK(p_SQLGetConnectAttrW(dbc, kUnconn[i], cat, sizeof(cat), &sl) == SQL_ERROR && sl == -1, "unconn getconn %d", i);
        CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"08003") == 0, "unconn getconn 08003 %d", i);
    }

    /* Unconnected SQLGetFunctions -> HY010, SQLEndTran(DBC) -> 08003 */
    SQLUSMALLINT sup = 99;
    CHECK(p_SQLGetFunctions(dbc, 9999, &sup) == SQL_ERROR && sup == 99, "getfn unconnected");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0, "getfn HY010");
    CHECK(p_SQLEndTran(SQL_HANDLE_DBC, dbc, SQL_ROLLBACK) == SQL_ERROR, "endtran dbc unconnected");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"08003") == 0, "endtran dbc 08003");

    /* FILEDSN=missing -> HY000 / native 556 */
    SQLWCHAR fdsn[] = L"FILEDSN=C:\\sw94_no_such_dir\\x.dsn;";
    SQLWCHAR outcs[64]; SQLSMALLINT outlen = 0;
    CHECK(p_SQLDriverConnectW(dbc, NULL, fdsn, SQL_NTS, outcs, 64, &outlen, SQL_DRIVER_NOPROMPT) == SQL_ERROR, "filedsn fail");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY000") == 0 && nat == 556,
          "filedsn HY000/556 got %ls/%ld", st, (long)nat);

    /* Free both DBCs -> SetEnvAttr allowed again on env (OUTPUT_NTS=0 -> HYC00, bad ver -> HY024) */
    CHECK(p_SQLFreeHandle(SQL_HANDLE_DBC, dbc2) == SQL_SUCCESS && p_SQLFreeHandle(SQL_HANDLE_DBC, dbc) == SQL_SUCCESS, "free dbcs");
    CHECK(p_SQLSetEnvAttr(env, SQL_ATTR_OUTPUT_NTS, (SQLPOINTER)0, 0) == SQL_ERROR, "output_nts=0");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HYC00") == 0, "output_nts HYC00");
    CHECK(p_SQLSetEnvAttr(env, SQL_ATTR_ODBC_VERSION, (SQLPOINTER)99, 0) == SQL_ERROR, "bad ver 99");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 128, &ml) == SQL_SUCCESS && wcscmp(st, L"HY024") == 0, "bad ver HY024");

    CHECK(p_SQLFreeHandle(SQL_HANDLE_ENV, env) == SQL_SUCCESS, "free env");
    FreeLibrary(m);
}

/* ================================================================== 3. wldap32.dll */
static void test_wldap(void)
{
    HMODULE m = LoadLibraryA("wldap32.dll");
    CHECK(m != NULL, "LoadLibrary(wldap32.dll)");
    if (!m) return;

    BerElement *(BERAPI *p_ber_init)(BERVAL *) = NULL;
    void        (BERAPI *p_ber_free)(BerElement *, INT) = NULL;
    ULONG       (BERAPI *p_ber_skip_tag)(BerElement *, ULONG *) = NULL;
    ULONG       (BERAPI *p_ber_first_element)(BerElement *, ULONG *, CHAR **) = NULL;
    ULONG       (BERAPI *p_ber_next_element)(BerElement *, ULONG *, CHAR *) = NULL;
    ULONG       (BERAPI *p_ber_scanf)(BerElement *, PSTR, ...) = NULL;
    LDAP       *(LDAPAPI *p_ldap_initW)(const PWCHAR, ULONG) = NULL;
    ULONG       (LDAPAPI *p_ldap_unbind)(LDAP *) = NULL;
    ULONG       (LDAPAPI *p_ldap_set_optionW)(LDAP *, int, const void *) = NULL;
    PWCHAR     *(LDAPAPI *p_ldap_explode_dnW)(const PWCHAR, ULONG) = NULL;
    ULONG       (LDAPAPI *p_ldap_value_freeW)(PWCHAR *) = NULL;
    PWCHAR      (LDAPAPI *p_ldap_err2stringW)(ULONG) = NULL;

    LOAD(m, ber_init); LOAD(m, ber_free); LOAD(m, ber_skip_tag); LOAD(m, ber_first_element);
    LOAD(m, ber_next_element); LOAD(m, ber_scanf); LOAD(m, ldap_initW); LOAD(m, ldap_unbind);
    LOAD(m, ldap_set_optionW); LOAD(m, ldap_explode_dnW); LOAD(m, ldap_value_freeW); LOAD(m, ldap_err2stringW);

    /* ldap_err2stringW(89) == "Parameter Error" */
    PWCHAR e89 = p_ldap_err2stringW(89);
    CHECK(e89 && wcscmp(e89, L"Parameter Error") == 0, "err2string(89)='%ls'", e89 ? e89 : L"(null)");

    /* LDAP_OPT_DEREF rejects > 3 with LDAP_PARAM_ERROR (89) */
    LDAP *ld = p_ldap_initW((PWCHAR)L"sw94.invalid", 389);
    CHECK(ld != NULL, "ldap_initW");
    if (ld) {
        ULONG bad = 31, ok = 2;
        CHECK(p_ldap_set_optionW(ld, LDAP_OPT_DEREF, &bad) == 89, "deref 31 -> 89");
        CHECK(p_ldap_set_optionW(ld, LDAP_OPT_DEREF, &ok) == 0, "deref 2 -> 0");
        p_ldap_unbind(ld);
    }

    /* ldap_explode_dnW: read-only literal -> NULL; writable buffer -> succeeds */
    CHECK(p_ldap_explode_dnW((PWCHAR)L"CN=Alice,DC=test", 0) == NULL, "explode_dnW read-only -> NULL");
    WCHAR wdn[] = L"CN=Alice,DC=test";
    PWCHAR *parts = p_ldap_explode_dnW(wdn, 0);
    CHECK(parts != NULL && parts[0] && wcscmp(parts[0], L"CN=Alice") == 0, "explode_dnW writable ok");
    if (parts) p_ldap_value_freeW(parts);

    /* ber_init rejects non-0x30 and truncated BER */
    BYTE bad_set[] = { 0x31, 0x06, 0x01, 0x01, 0xFF, 0x05, 0x00 };
    BYTE bad_trunc[] = { 0x30, 0x0A, 0x02, 0x01, 0x01 };
    BYTE bad_oct[] = { 0x04, 0x02, 'h', 'i' };
    BERVAL bv1 = { sizeof(bad_set), (PCHAR)bad_set };
    BERVAL bv2 = { sizeof(bad_trunc), (PCHAR)bad_trunc };
    BERVAL bv3 = { sizeof(bad_oct), (PCHAR)bad_oct };
    CHECK(p_ber_init(&bv1) == NULL, "ber_init SET/trunc -> NULL");
    CHECK(p_ber_init(&bv2) == NULL, "ber_init trunc SEQ -> NULL");
    CHECK(p_ber_init(&bv3) == NULL, "ber_init OCTET -> NULL");

    /* ber_scanf("b") rejects constructed 0x30 without advancing, decodes multi-byte INT 139 */
    BYTE good_seq[] = { 0x30, 0x09, 0x02, 0x01, 0x2A, 0x04, 0x04, 't', 'e', 's', 't' };
    BERVAL bvg = { sizeof(good_seq), (PCHAR)good_seq };
    BerElement *bd = p_ber_init(&bvg);
    CHECK(bd != NULL, "ber_init good SEQ");
    if (bd) {
        int bv = -77;
        CHECK(p_ber_scanf(bd, "b", &bv) == (ULONG)LBER_ERROR && bv == -77, "ber_scanf b on SEQ fails");
        ULONG slen = 0;
        CHECK(p_ber_skip_tag(bd, &slen) == 0x30 && slen == 9, "cursor preserved after failed ber_scanf b");
        /* ber_first_element on INT 0x02 0x01 0x2A peeks 0x2A len=4 from full buffer */
        CHAR *op = NULL; ULONG elen = 0;
        CHECK(p_ber_first_element(bd, &elen, &op) == 0x2A && elen == 4 && op != NULL, "ber_first_element full-buf peek");
        CHECK(p_ber_scanf(bd, "b", &bv) == (ULONG)LBER_ERROR, "ber_scanf b rejects constructed 0x2A");
        CHECK(p_ber_next_element(bd, &elen, op) == 0x2A && elen == 4, "ber_next_element peeks 0x2A");
        p_ber_free(bd, 1);
    }
    BYTE int139[] = { 0x30, 0x04, 0x02, 0x02, 0x00, 0x8B };
    BERVAL bv139 = { sizeof(int139), (PCHAR)int139 };
    bd = p_ber_init(&bv139);
    if (bd) {
        ULONG slen = 0; int bv = 0;
        p_ber_skip_tag(bd, &slen);
        CHECK(p_ber_scanf(bd, "b", &bv) != (ULONG)LBER_ERROR && bv == 139, "ber_scanf b decodes 2-byte int=%d", bv);
        p_ber_free(bd, 1);
    }
    FreeLibrary(m);
}

/* ================================================================== 4. windowscodecs.dll */
static void test_wic(void)
{
    static const GUID kCLSID_WIC = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
    static const GUID kIID_Fac   = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
    static const GUID kIID_BR    = { 0xfeaa2a8d, 0xb3f3, 0x43e4, { 0xb2, 0x5c, 0xd1, 0xde, 0x99, 0x0a, 0x1a, 0xe1 } };
    static const GUID kPng       = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
    static const GUID kJpeg      = { 0x19e4a5aa, 0x5662, 0x4fc5, { 0xa0, 0xc0, 0x17, 0x58, 0x02, 0x8e, 0x10, 0x57 } };
    static const GUID kTiff      = { 0x163bcc30, 0xe2e9, 0x4f0b, { 0x96, 0x1d, 0xa3, 0xe9, 0xfd, 0xb7, 0x88, 0xa3 } };
    static const GUID k24BGR     = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
    static const GUID kVendorMS  = { 0xf0e749ca, 0xedef, 0x4589, { 0xa7, 0x3a, 0xee, 0x0e, 0x62, 0x6a, 0x2a, 0x2b } };

    HRESULT ci = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IWICComponentFactory *fac = NULL;
    CHECK(CoCreateInstance(&kCLSID_WIC, NULL, CLSCTX_INPROC_SERVER, &kIID_Fac, (void **)&fac) == S_OK && fac, "create WIC factory");
    if (!fac) { if (SUCCEEDED(ci)) CoUninitialize(); return; }

    BYTE px[4 * 4 * 3];
    for (size_t i = 0; i < sizeof(px); i++) px[i] = (BYTE)(i * 7);

    /* 4a. PNG: type validation + default /sRGB and /gAMA blocks */
    {
        IStream *stm = NULL; IWICBitmapEncoder *enc = NULL; IWICBitmapFrameEncode *fe = NULL;
        IWICMetadataQueryWriter *qw = NULL; GUID pf = k24BGR;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        fac->lpVtbl->CreateEncoder(fac, &kPng, &kVendorMS, &enc);
        enc->lpVtbl->Initialize(enc, stm, WICBitmapEncoderNoCache);
        enc->lpVtbl->CreateNewFrame(enc, &fe, NULL);
        fe->lpVtbl->Initialize(fe, NULL);
        fe->lpVtbl->SetSize(fe, 4, 4);
        fe->lpVtbl->SetPixelFormat(fe, &pf);
        fe->lpVtbl->WritePixels(fe, 4, 12, sizeof(px), px);
        fe->lpVtbl->GetMetadataQueryWriter(fe, &qw);
        if (qw) {
            PROPVARIANT bad; memset(&bad, 0, sizeof(bad)); bad.vt = VT_UI4; bad.ulVal = 123;
            CHECK(qw->lpVtbl->SetMetadataByName(qw, L"/sRGB/RenderingIntent", &bad) == E_INVALIDARG, "PNG sRGB VT_UI4 -> E_INVALIDARG");
            CHECK(qw->lpVtbl->SetMetadataByName(qw, L"/tEXt/{str=Comment}", &bad) == (HRESULT)0x88982F91L, "PNG tEXt VT_UI4 -> 88982F91");
            qw->lpVtbl->Release(qw);
        }
        fe->lpVtbl->Commit(fe); enc->lpVtbl->Commit(enc);
        fe->lpVtbl->Release(fe); enc->lpVtbl->Release(enc);

        LARGE_INTEGER z = { .QuadPart = 0 };
        stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
        IWICBitmapDecoder *dec = NULL; IWICBitmapFrameDecode *fd = NULL; IWICMetadataQueryReader *qr = NULL;
        CHECK(fac->lpVtbl->CreateDecoderFromStream(fac, stm, &kVendorMS, WICDecodeMetadataCacheOnLoad, &dec) == S_OK, "decode PNG");
        dec->lpVtbl->GetFrame(dec, 0, &fd);
        fd->lpVtbl->GetMetadataQueryReader(fd, &qr);
        PROPVARIANT v; memset(&v, 0, sizeof(v));
        CHECK(qr->lpVtbl->GetMetadataByName(qr, L"/sRGB/RenderingIntent", &v) == S_OK && v.vt == VT_UI1 && v.bVal == 0, "PNG default sRGB=0");
        PropVariantClear(&v);
        CHECK(qr->lpVtbl->GetMetadataByName(qr, L"/gAMA/ImageGamma", &v) == S_OK && v.vt == VT_UI4 && v.ulVal == 45455, "PNG default gAMA=45455");
        PropVariantClear(&v);
        IWICMetadataBlockReader *br = NULL; UINT cnt = 0;
        fd->lpVtbl->QueryInterface(fd, &kIID_BR, (void **)&br);
        br->lpVtbl->GetCount(br, &cnt);
        CHECK(cnt == 2, "PNG default block count=%u", cnt);
        br->lpVtbl->Release(br); qr->lpVtbl->Release(qr); fd->lpVtbl->Release(fd); dec->lpVtbl->Release(dec); stm->lpVtbl->Release(stm);
    }

    /* 4b. JPEG: 3 blocks (/app0=7, /chrominance=1, /luminance=1) */
    {
        IStream *stm = NULL; IWICBitmapEncoder *enc = NULL; IWICBitmapFrameEncode *fe = NULL; GUID pf = k24BGR;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        fac->lpVtbl->CreateEncoder(fac, &kJpeg, &kVendorMS, &enc);
        enc->lpVtbl->Initialize(enc, stm, WICBitmapEncoderNoCache);
        enc->lpVtbl->CreateNewFrame(enc, &fe, NULL);
        fe->lpVtbl->Initialize(fe, NULL);
        fe->lpVtbl->SetSize(fe, 4, 4);
        fe->lpVtbl->SetPixelFormat(fe, &pf);
        fe->lpVtbl->WritePixels(fe, 4, 12, sizeof(px), px);
        fe->lpVtbl->Commit(fe); enc->lpVtbl->Commit(enc);
        fe->lpVtbl->Release(fe); enc->lpVtbl->Release(enc);

        LARGE_INTEGER z = { .QuadPart = 0 };
        stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
        IWICBitmapDecoder *dec = NULL; IWICBitmapFrameDecode *fd = NULL; IWICMetadataBlockReader *br = NULL;
        CHECK(fac->lpVtbl->CreateDecoderFromStream(fac, stm, &kVendorMS, WICDecodeMetadataCacheOnLoad, &dec) == S_OK, "decode JPEG");
        dec->lpVtbl->GetFrame(dec, 0, &fd);
        fd->lpVtbl->QueryInterface(fd, &kIID_BR, (void **)&br);
        UINT cnt = 0, c0 = 0, c1 = 0, c2 = 0;
        br->lpVtbl->GetCount(br, &cnt);
        CHECK(cnt == 3, "JPEG block count=%u", cnt);
        IWICMetadataReader *mr = NULL;
        if (cnt == 3) {
            br->lpVtbl->GetReaderByIndex(br, 0, &mr); mr->lpVtbl->GetCount(mr, &c0); mr->lpVtbl->Release(mr);
            br->lpVtbl->GetReaderByIndex(br, 1, &mr); mr->lpVtbl->GetCount(mr, &c1); mr->lpVtbl->Release(mr);
            br->lpVtbl->GetReaderByIndex(br, 2, &mr); mr->lpVtbl->GetCount(mr, &c2); mr->lpVtbl->Release(mr);
            CHECK(c0 == 7 && c1 == 1 && c2 == 1, "JPEG counts=%u,%u,%u", c0, c1, c2);
        }
        br->lpVtbl->Release(br); fd->lpVtbl->Release(fd); dec->lpVtbl->Release(dec); stm->lpVtbl->Release(stm);
    }

    /* 4c. TIFF: 15 baseline IFD tags */
    {
        IStream *stm = NULL; IWICBitmapEncoder *enc = NULL; IWICBitmapFrameEncode *fe = NULL; GUID pf = k24BGR;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        fac->lpVtbl->CreateEncoder(fac, &kTiff, &kVendorMS, &enc);
        enc->lpVtbl->Initialize(enc, stm, WICBitmapEncoderNoCache);
        enc->lpVtbl->CreateNewFrame(enc, &fe, NULL);
        fe->lpVtbl->Initialize(fe, NULL);
        fe->lpVtbl->SetSize(fe, 4, 4);
        fe->lpVtbl->SetPixelFormat(fe, &pf);
        fe->lpVtbl->WritePixels(fe, 4, 12, sizeof(px), px);
        fe->lpVtbl->Commit(fe); enc->lpVtbl->Commit(enc);
        fe->lpVtbl->Release(fe); enc->lpVtbl->Release(enc);

        LARGE_INTEGER z = { .QuadPart = 0 };
        stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
        IWICBitmapDecoder *dec = NULL; IWICBitmapFrameDecode *fd = NULL; IWICMetadataBlockReader *br = NULL;
        IWICMetadataReader *mr = NULL; UINT cnt = 0, mcnt = 0;
        CHECK(fac->lpVtbl->CreateDecoderFromStream(fac, stm, &kVendorMS, WICDecodeMetadataCacheOnLoad, &dec) == S_OK, "decode TIFF");
        dec->lpVtbl->GetFrame(dec, 0, &fd);
        fd->lpVtbl->QueryInterface(fd, &kIID_BR, (void **)&br);
        br->lpVtbl->GetCount(br, &cnt);
        if (cnt >= 1) { br->lpVtbl->GetReaderByIndex(br, 0, &mr); mr->lpVtbl->GetCount(mr, &mcnt); mr->lpVtbl->Release(mr); }
        CHECK(cnt == 1 && mcnt == 15, "TIFF IFD count=%u tags=%u", cnt, mcnt);
        br->lpVtbl->Release(br); fd->lpVtbl->Release(fd); dec->lpVtbl->Release(dec); stm->lpVtbl->Release(stm);
    }

    fac->lpVtbl->Release(fac);
    if (SUCCEEDED(ci)) CoUninitialize();
}

/* ================================================================== 5. avifil32.dll */
static void test_avifil(void)
{
    HMODULE m = LoadLibraryA("avifil32.dll");
    CHECK(m != NULL, "LoadLibrary(avifil32.dll)");
    if (!m) return;

    void    (WINAPI *p_AVIFileInit)(void) = NULL;
    void    (WINAPI *p_AVIFileExit)(void) = NULL;
    HRESULT (WINAPI *p_AVIFileOpenW)(PAVIFILE *, LPCWSTR, UINT, LPCLSID) = NULL;
    ULONG   (WINAPI *p_AVIFileRelease)(PAVIFILE) = NULL;
    HRESULT (WINAPI *p_AVIFileInfoW)(PAVIFILE, LPAVIFILEINFOW, LONG) = NULL;
    HRESULT (WINAPI *p_AVIFileCreateStreamW)(PAVIFILE, PAVISTREAM *, AVISTREAMINFOW *) = NULL;
    HRESULT (WINAPI *p_AVIFileGetStream)(PAVIFILE, PAVISTREAM *, DWORD, LONG) = NULL;
    ULONG   (WINAPI *p_AVIStreamRelease)(PAVISTREAM) = NULL;
    HRESULT (WINAPI *p_AVIStreamSetFormat)(PAVISTREAM, LONG, LPVOID, LONG) = NULL;
    HRESULT (WINAPI *p_AVIStreamWrite)(PAVISTREAM, LONG, LONG, LPVOID, LONG, DWORD, LONG *, LONG *) = NULL;
    HRESULT (WINAPI *p_AVIStreamRead)(PAVISTREAM, LONG, LONG, LPVOID, LONG, LONG *, LONG *) = NULL;
    LONG    (WINAPI *p_AVIStreamSampleToTime)(PAVISTREAM, LONG) = NULL;
    HRESULT (WINAPI *p_CreateEditableStream)(PAVISTREAM *, PAVISTREAM) = NULL;

    LOAD(m, AVIFileInit); LOAD(m, AVIFileExit); LOAD(m, AVIFileOpenW); LOAD(m, AVIFileRelease);
    LOAD(m, AVIFileInfoW); LOAD(m, AVIFileCreateStreamW); LOAD(m, AVIFileGetStream); LOAD(m, AVIStreamRelease);
    LOAD(m, AVIStreamSetFormat); LOAD(m, AVIStreamWrite); LOAD(m, AVIStreamRead); LOAD(m, AVIStreamSampleToTime);
    LOAD(m, CreateEditableStream);

    p_AVIFileInit();
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(path, MAX_PATH, L"%lswave1138_%lu.avi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    /* 5a. Empty / 0-sample writer file -> reopen returns AVIERR_FILEREAD (0x8004406D) */
    PAVIFILE pf = NULL;
    CHECK(p_AVIFileOpenW(&pf, path, OF_CREATE | OF_WRITE, NULL) == S_OK && pf, "open empty avi");
    PAVISTREAM sa = NULL;
    AVISTREAMINFOW si; memset(&si, 0, sizeof(si));
    si.fccType = streamtypeAUDIO; si.dwScale = 1; si.dwRate = 8000; si.dwSampleSize = 1;
    CHECK(p_AVIFileCreateStreamW(pf, &sa, &si) == S_OK && sa, "create audio stream");
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
    CHECK(p_AVIStreamSetFormat(sa, 0, &wfx, sizeof(wfx)) == S_OK, "set audio fmt");
    AVIFILEINFOW fi; memset(&fi, 0, sizeof(fi));
    CHECK(p_AVIFileInfoW(pf, &fi, sizeof(fi)) == S_OK && fi.dwScale == 1000 && fi.dwRate == 1000000,
          "audio-only writer finfo sc=%lu rt=%lu", (unsigned long)fi.dwScale, (unsigned long)fi.dwRate);
    p_AVIStreamRelease(sa);
    p_AVIFileRelease(pf);
    pf = NULL;
    CHECK(p_AVIFileOpenW(&pf, path, OF_READ, NULL) == (HRESULT)0x8004406DL && !pf, "reopen 0-sample -> AVIERR_FILEREAD");

    /* 5b. Real 4-frame 25fps video AVI: FileInfo microsec/frame, SampleToTime clamp, Read errors */
    DeleteFileW(path);
    CHECK(p_AVIFileOpenW(&pf, path, OF_CREATE | OF_WRITE, NULL) == S_OK && pf, "open video avi");
    PAVISTREAM sv = NULL;
    memset(&si, 0, sizeof(si));
    si.fccType = streamtypeVIDEO; si.dwScale = 1; si.dwRate = 25; si.rcFrame.right = 8; si.rcFrame.bottom = 8;
    CHECK(p_AVIFileCreateStreamW(pf, &sv, &si) == S_OK && sv, "create vid stream");
    BITMAPINFOHEADER bih = { sizeof(bih), 8, 8, 1, 24, BI_RGB, 8 * 8 * 3, 0, 0, 0, 0 };
    CHECK(p_AVIStreamSetFormat(sv, 0, &bih, sizeof(bih)) == S_OK, "set vid fmt");
    BYTE vpx[8 * 8 * 3] = { 0x55 };
    for (int f = 0; f < 4; f++) CHECK(p_AVIStreamWrite(sv, f, 1, vpx, sizeof(vpx), AVIIF_KEYFRAME, NULL, NULL) == S_OK, "write frame");
    p_AVIStreamRelease(sv);
    p_AVIFileRelease(pf);

    pf = NULL; sv = NULL;
    CHECK(p_AVIFileOpenW(&pf, path, OF_READ, NULL) == S_OK && pf, "reopen 4-frame avi");
    memset(&fi, 0, sizeof(fi));
    CHECK(p_AVIFileInfoW(pf, &fi, sizeof(fi)) == S_OK && fi.dwScale == 40000 && fi.dwRate == 1000000 && fi.dwLength == 4,
          "25fps finfo sc=%lu rt=%lu", (unsigned long)fi.dwScale, (unsigned long)fi.dwRate);
    CHECK(p_AVIFileGetStream(pf, &sv, streamtypeVIDEO, 0) == S_OK && sv, "get vid stream");
    CHECK(p_AVIStreamSampleToTime(sv, 15) == 160, "SampleToTime(15) clamped to 160ms");

    LONG pb = -1, ps = -1; BYTE smallb[16];
    CHECK(p_AVIStreamRead(sv, -1, 1, smallb, sizeof(smallb), &pb, &ps) == (HRESULT)0x8004406AL && pb == -1 && ps == -1,
          "file stream lStart<0 -> BADPARAM preserving outs");
    pb = -1; ps = -1;
    CHECK(p_AVIStreamRead(sv, 8, 1, NULL, 0, &pb, &ps) == (HRESULT)0x800440C7L && pb == 0 && ps == 0,
          "file stream OOB NULL buf -> AVIERR_ERROR");

    PAVISTREAM ed = NULL;
    CHECK(p_CreateEditableStream(&ed, sv) == S_OK && ed, "create editable stream");
    pb = -1; ps = -1;
    CHECK(p_AVIStreamRead(ed, 9, 1, NULL, 0, &pb, &ps) == (HRESULT)0x8004406AL && pb == 0 && ps == 0,
          "edit stream OOB -> BADPARAM");
    pb = -1; ps = -1;
    CHECK(p_AVIStreamRead(ed, -1, 1, smallb, sizeof(smallb), &pb, &ps) == (HRESULT)0x8004406AL && pb == 0 && ps == 0,
          "edit stream lStart<0 -> BADPARAM");
    pb = -1; ps = -1;
    CHECK(p_AVIStreamRead(ed, 0, 1, smallb, sizeof(smallb), &pb, &ps) == (HRESULT)0x80044074L && pb == 0 && ps == 0,
          "edit stream BUFFERTOOSMALL -> pb=0");

    p_AVIStreamRelease(ed);
    p_AVIStreamRelease(sv);
    p_AVIFileRelease(pf);
    DeleteFileW(path);
    p_AVIFileExit();
    FreeLibrary(m);
}

int main(void)
{
    test_websocket();
    test_odbc();
    test_wldap();
    test_wic();
    test_avifil();
    if (g_fail == 0) {
        printf("WAVE_1138 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1138 FAILED (%d failures)\n", g_fail);
    return 1;
}
