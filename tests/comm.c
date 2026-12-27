/* Serial ports: CreateFile("COMn") and the communications API (src/comm.cpp).
 * run_tests.sh runs this under tests/serial_loop.py, which links dosdevices/com7 to a pseudo
 * terminal that echoes everything written to it (a loopback plug). The BuildCommDCB table is
 * Windows-observed (Wine's dlls/kernel32/tests/comm.c). */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define PORT "COM7"

static HANDLE open_port(BOOL ovl)
{
    return CreateFileA(PORT, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, ovl ? FILE_FLAG_OVERLAPPED : 0, NULL);
}
static void set_timeouts(HANDLE h, DWORD ri, DWORD rm, DWORD rc, DWORD wm, DWORD wc)
{
    COMMTIMEOUTS t = { ri, rm, rc, wm, wc };
    CHECK(SetCommTimeouts(h, &t));
}
/* everything echoed so far, so the next test starts empty */
static void drain(HANDLE h)
{
    Sleep(60);
    CHECK(PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR));
}

static void test_open(void)
{
    SetLastError(0xdeadbeef);
    HANDLE h = CreateFileA("COM255", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    h = open_port(FALSE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(GetFileType(h) == FILE_TYPE_CHAR);
    /* a serial port is exclusive */
    SetLastError(0xdeadbeef);
    HANDLE h2 = open_port(FALSE);
    CHECK(h2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(h);
    h = CreateFileA("\\\\.\\" PORT, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    h = CreateFileW(L"com7:", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
}

static void test_not_comm(void)
{
    DCB dcb; COMMTIMEOUTS to; DWORD v;
    char path[MAX_PATH]; GetTempPathA(sizeof path, path); strcat(path, "tt_comm_file.txt");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(!GetCommState(f, &dcb) && GetLastError() == ERROR_INVALID_FUNCTION);
    SetLastError(0xdeadbeef);
    CHECK(!SetCommMask(f, EV_RXCHAR) && GetLastError() == ERROR_INVALID_FUNCTION);
    SetLastError(0xdeadbeef);
    CHECK(!GetCommTimeouts(f, &to) && GetLastError() == ERROR_INVALID_FUNCTION);
    CloseHandle(f);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!GetCommState(ev, &dcb) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    SetLastError(0xdeadbeef);
    CHECK(!GetCommModemStatus(INVALID_HANDLE_VALUE, &v) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!PurgeComm(NULL, PURGE_RXCLEAR) && GetLastError() == ERROR_INVALID_HANDLE);
    /* cygwin probes stdin this way */
    SetLastError(0xdeadbeef);
    CHECK(!GetCommState(GetStdHandle(STD_INPUT_HANDLE), &dcb) && (GetLastError() == ERROR_INVALID_HANDLE || GetLastError() == ERROR_INVALID_FUNCTION));
}

static void test_state(void)
{
    HANDLE h = open_port(FALSE);
    DCB dcb, d2;
    memset(&dcb, 0xcc, sizeof dcb);
    CHECK(GetCommState(h, &dcb));
    CHECK(dcb.DCBlength == sizeof(DCB) && dcb.fBinary == 1 && dcb.ByteSize >= 5 && dcb.ByteSize <= 8);
    dcb.BaudRate = 115200; dcb.ByteSize = 8; dcb.Parity = NOPARITY; dcb.StopBits = ONESTOPBIT;
    dcb.fParity = FALSE; dcb.fOutX = dcb.fInX = FALSE; dcb.fOutxCtsFlow = FALSE; dcb.fRtsControl = RTS_CONTROL_ENABLE; dcb.fDtrControl = DTR_CONTROL_ENABLE;
    dcb.EvtChar = '!'; dcb.XonLim = 100; dcb.XoffLim = 200; dcb.fOutxDsrFlow = TRUE; dcb.fNull = FALSE; dcb.ErrorChar = 0x3f; dcb.EofChar = 0x1a;
    CHECK(SetCommState(h, &dcb));
    memset(&d2, 0, sizeof d2);
    CHECK(GetCommState(h, &d2));
    CHECK(d2.BaudRate == 115200 && d2.ByteSize == 8 && d2.Parity == NOPARITY && d2.StopBits == ONESTOPBIT && !d2.fOutX && !d2.fInX);
    /* fields the driver keeps */
    CHECK(d2.EvtChar == '!' && d2.XonLim == 100 && d2.XoffLim == 200 && d2.fOutxDsrFlow && d2.ErrorChar == 0x3f && d2.EofChar == 0x1a);
    /* any rate, 7E2, mark, space, 5 bits with 1.5 stop bits, XON/XOFF, RTS/CTS */
    dcb.BaudRate = 12345; dcb.ByteSize = 7; dcb.Parity = EVENPARITY; dcb.StopBits = TWOSTOPBITS; dcb.fParity = TRUE;
    CHECK(SetCommState(h, &dcb) && GetCommState(h, &d2));
    CHECK(d2.BaudRate == 12345 && d2.ByteSize == 7 && d2.Parity == EVENPARITY && d2.StopBits == TWOSTOPBITS && d2.fParity);
    dcb.Parity = MARKPARITY; CHECK(SetCommState(h, &dcb) && GetCommState(h, &d2) && d2.Parity == MARKPARITY);
    dcb.Parity = SPACEPARITY; CHECK(SetCommState(h, &dcb) && GetCommState(h, &d2) && d2.Parity == SPACEPARITY);
    dcb.Parity = ODDPARITY; dcb.ByteSize = 5; dcb.StopBits = ONE5STOPBITS;
    CHECK(SetCommState(h, &dcb) && GetCommState(h, &d2) && d2.ByteSize == 5 && d2.StopBits == ONE5STOPBITS && d2.Parity == ODDPARITY);
    dcb.ByteSize = 8; dcb.StopBits = ONESTOPBIT; dcb.Parity = NOPARITY; dcb.fParity = FALSE;
    dcb.fOutX = dcb.fInX = TRUE; dcb.XonChar = 0x11; dcb.XoffChar = 0x13; dcb.fOutxCtsFlow = TRUE; dcb.fRtsControl = RTS_CONTROL_HANDSHAKE;
    CHECK(SetCommState(h, &dcb) && GetCommState(h, &d2));
    CHECK(d2.fOutX && d2.fInX && d2.XonChar == 0x11 && d2.XoffChar == 0x13 && d2.fOutxCtsFlow && d2.fRtsControl == RTS_CONTROL_HANDSHAKE);

    /* what the driver refuses leaves the state as it was */
    struct { BYTE size, parity, stop; DWORD baud; } bad[] = {
        { 4, 0, 0, 9600 }, { 9, 0, 0, 9600 }, { 255, 0, 0, 9600 }, { 8, 5, 0, 9600 }, { 8, 0, 3, 9600 },
        { 5, 0, TWOSTOPBITS, 9600 }, { 8, 0, ONE5STOPBITS, 9600 }, { 8, 0, 0, 0 },
    };
    for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
        DCB b = dcb; b.ByteSize = bad[i].size; b.Parity = bad[i].parity; b.StopBits = bad[i].stop; b.BaudRate = bad[i].baud;
        SetLastError(0xdeadbeef);
        BOOL ok = SetCommState(h, &b);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER);
        if (ok) printf("  bad DCB %d accepted\n", i);
    }
    DCB b = dcb; b.XonChar = b.XoffChar = 0x11;   /* XON/XOFF flow control with one character for both */
    SetLastError(0xdeadbeef);
    CHECK(!SetCommState(h, &b) && GetLastError() == ERROR_INVALID_PARAMETER);
    b.fOutX = b.fInX = FALSE;   /* without XON/XOFF flow control the characters do not matter */
    CHECK(SetCommState(h, &b));
    CHECK(GetCommState(h, &d2) && d2.BaudRate == dcb.BaudRate && d2.ByteSize == 8 && d2.Parity == NOPARITY);
    DWORD err = 0xdeadbeef;
    CHECK(ClearCommError(h, &err, NULL) && !(err & CE_MODE));
    SetLastError(0xdeadbeef);
    CHECK(!GetCommState(h, NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!SetCommState(h, NULL) && GetLastError() == ERROR_NOACCESS);
    /* leave it at 115200 8N1, no flow control */
    dcb.fOutX = dcb.fInX = FALSE; dcb.fOutxCtsFlow = FALSE; dcb.fOutxDsrFlow = FALSE; dcb.fRtsControl = RTS_CONTROL_ENABLE; dcb.BaudRate = 115200; dcb.EvtChar = 0;
    CHECK(SetCommState(h, &dcb));
    CloseHandle(h);
}

static HANDLE late_h;
static DWORD WINAPI late_writer(void *p) { DWORD n; (void)p; Sleep(150); WriteFile(late_h, "lt", 2, &n, NULL); return 0; }
static void test_timeouts(void)
{
    HANDLE h = open_port(FALSE);
    COMMTIMEOUTS t = { 1, 2, 3, 4, 5 }, g;
    memset(&g, 0xcc, sizeof g);
    CHECK(GetCommTimeouts(h, &g));
    CHECK(SetCommTimeouts(h, &t) && GetCommTimeouts(h, &g) && !memcmp(&t, &g, sizeof t));
    COMMTIMEOUTS bad = { MAXDWORD, MAXDWORD, MAXDWORD, 0, 0 };
    SetLastError(0xdeadbeef);
    CHECK(!SetCommTimeouts(h, &bad) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetCommTimeouts(h, &g) && !memcmp(&t, &g, sizeof t));
    SetLastError(0xdeadbeef);
    CHECK(!SetCommTimeouts(h, NULL) && GetLastError() == ERROR_NOACCESS);

    char buf[32]; DWORD n = 0xdeadbeef;
    /* a timed-out read succeeds with what came (nothing here) and leaves the last error alone */
    set_timeouts(h, 0, 0, 200, 0, 0);
    DWORD t0 = GetTickCount();
    SetLastError(0xdeadbeef);
    BOOL ok = ReadFile(h, buf, sizeof buf, &n, NULL);
    DWORD dt = GetTickCount() - t0;
    CHECK(ok && n == 0 && GetLastError() == 0xdeadbeef);
    CHECK(dt >= 150 && dt < 1000);
    /* MAXDWORD, 0, 0: at once */
    set_timeouts(h, MAXDWORD, 0, 0, 0, 0);
    t0 = GetTickCount();
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == 0 && GetTickCount() - t0 < 100);
    /* MAXDWORD, MAXDWORD, c: what is there at once */
    set_timeouts(h, MAXDWORD, MAXDWORD, 300, 0, 0);
    CHECK(WriteFile(h, "abc", 3, &n, NULL) && n == 3);
    Sleep(100);
    t0 = GetTickCount();
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == 3 && !memcmp(buf, "abc", 3) && GetTickCount() - t0 < 100);
    /* ... else the wait for the first byte ends at the constant */
    t0 = GetTickCount();
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == 0);
    dt = GetTickCount() - t0;
    CHECK(dt >= 250 && dt < 1500);
    /* MAXDWORD, m, c (bug: a plain total timeout): bytes queued when the read starts come back at once */
    set_timeouts(h, MAXDWORD, 0, 500, 0, 0);
    CHECK(WriteFile(h, "12345", 5, &n, NULL) && n == 5);
    Sleep(100);
    t0 = GetTickCount();
    memset(buf, 0, sizeof buf);
    CHECK(ReadFile(h, buf, 100 < sizeof buf ? 100 : sizeof buf, &n, NULL) && n == 5 && !memcmp(buf, "12345", 5));
    CHECK(GetTickCount() - t0 < 300);
    /* ... from an empty queue it waits for all bytes until the total timeout, also when some came meanwhile */
    late_h = h;
    HANDLE th = CreateThread(NULL, 0, late_writer, NULL, 0, NULL);
    t0 = GetTickCount();
    CHECK(ReadFile(h, buf, 8, &n, NULL) && n == 2 && !memcmp(buf, "lt", 2));
    dt = GetTickCount() - t0;
    CHECK(dt >= 400 && dt < 2000);
    WaitForSingleObject(th, 2000); CloseHandle(th);
    /* the interval timeout ends a read after a gap in the data */
    set_timeouts(h, 100, 0, 0, 0, 0);
    CHECK(WriteFile(h, "wxyz", 4, &n, NULL));
    t0 = GetTickCount();
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == 4 && !memcmp(buf, "wxyz", 4));
    dt = GetTickCount() - t0;
    CHECK(dt >= 80 && dt < 1500);
    /* all zero: the read waits for every byte */
    set_timeouts(h, 0, 0, 0, 0, 0);
    CHECK(WriteFile(h, "hello", 5, &n, NULL) && n == 5);
    memset(buf, 0, sizeof buf);
    CHECK(ReadFile(h, buf, 5, &n, NULL) && n == 5 && !memcmp(buf, "hello", 5));
    /* zero-byte transfers are invalid on a serial port */
    n = 0xdeadbeef; SetLastError(0xdeadbeef);
    CHECK(!WriteFile(h, "x", 0, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && n == 0);
    n = 0xdeadbeef; SetLastError(0xdeadbeef);
    CHECK(!ReadFile(h, buf, 0, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && n == 0);
    CloseHandle(h);
}

static void test_queues(void)
{
    HANDLE h = open_port(FALSE);
    DWORD n, err;
    COMSTAT st;
    drain(h);
    memset(&st, 0xcc, sizeof st); err = 0xdeadbeef;
    CHECK(ClearCommError(h, &err, &st) && err == 0 && st.cbInQue == 0 && st.cbOutQue == 0);
    CHECK(WriteFile(h, "123456", 6, &n, NULL) && n == 6);
    Sleep(150);
    CHECK(ClearCommError(h, &err, &st) && st.cbInQue == 6 && err == 0);
    CHECK(ClearCommError(h, NULL, NULL));
    CHECK(PurgeComm(h, PURGE_RXCLEAR));
    CHECK(ClearCommError(h, &err, &st) && st.cbInQue == 0);
    SetLastError(0xdeadbeef);
    CHECK(!PurgeComm(h, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!PurgeComm(h, 0x10) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(PurgeComm(h, PURGE_TXABORT | PURGE_RXABORT | PURGE_TXCLEAR | PURGE_RXCLEAR));

    COMMPROP p;
    memset(&p, 0xcc, sizeof p);
    CHECK(GetCommProperties(h, &p));
    CHECK(p.wPacketLength == sizeof p && p.dwServiceMask == SP_SERIALCOMM && p.dwProvSubType == PST_RS232 && p.dwCurrentRxQueue == 4096);
    CHECK((p.dwSettableBaud & BAUD_115200) && (p.dwSettableBaud & BAUD_USER) && p.wSettableData == 0x0F && (p.dwProvCapabilities & PCF_TOTALTIMEOUTS));
    CHECK(SetupComm(h, 8192, 1024));
    CHECK(GetCommProperties(h, &p) && p.dwCurrentRxQueue == 8192 && p.dwCurrentTxQueue == 1024);
    CHECK(SetupComm(h, 16, 16));   /* the input queue does not shrink */
    CHECK(GetCommProperties(h, &p) && p.dwCurrentRxQueue == 8192 && p.dwCurrentTxQueue == 16);
    /* H20-S6-39: no artificial 64 MiB queue cap — >64 MiB succeeds (or fails cleanly with OOM, never ERROR_INVALID_PARAMETER) */
    SetLastError(0xdeadbeef);
    if (SetupComm(h, 65u << 20, 0)) {
        CHECK(GetCommProperties(h, &p) && p.dwCurrentRxQueue >= (65u << 20));
    } else {
        CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    }
    CloseHandle(h);
    h = open_port(FALSE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(SetupComm(h, 8192, 1024));
    SetLastError(0xdeadbeef);
    CHECK(!GetCommProperties(h, NULL) && GetLastError() == ERROR_NOACCESS);
    /* data kept while the queue grows */
    CHECK(WriteFile(h, "keep", 4, &n, NULL));
    Sleep(100);
    CHECK(SetupComm(h, 16384, 0));
    char buf[8] = { 0 };
    set_timeouts(h, MAXDWORD, 0, 0, 0, 0);
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == 4 && !memcmp(buf, "keep", 4));
    /* the input queue fills, the rest waits in the device until there is room */
    CHECK(SetupComm(h, 0, 0));
    CloseHandle(h);
}

static void test_lines(void)
{
    HANDLE h = open_port(FALSE);
    DWORD st = 0xdeadbeef;
    /* a pseudo terminal has no modem lines: none asserted */
    CHECK(GetCommModemStatus(h, &st) && st == 0);
    SetLastError(0xdeadbeef);
    CHECK(!GetCommModemStatus(h, NULL) && GetLastError() == ERROR_NOACCESS);
    for (DWORD f = SETXOFF; f <= CLRBREAK; f++) CHECK(EscapeCommFunction(h, f));
    CHECK(EscapeCommFunction(h, SETXON));
    SetLastError(0xdeadbeef);
    CHECK(!EscapeCommFunction(h, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!EscapeCommFunction(h, 10) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetCommBreak(h) && ClearCommBreak(h));
    drain(h);
    CHECK(TransmitCommChar(h, 'q'));
    char c = 0; DWORD n;
    set_timeouts(h, 0, 0, 1000, 0, 0);
    CHECK(ReadFile(h, &c, 1, &n, NULL) && n == 1 && c == 'q');
    CloseHandle(h);
}

static void test_config(void)
{
    HANDLE h = open_port(FALSE);
    char raw[128];
    COMMCONFIG *cc = (COMMCONFIG *)raw;
    DWORD size = 10;
    SetLastError(0xdeadbeef);
    CHECK(!GetCommConfig(h, cc, &size) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && size == sizeof(COMMCONFIG));
    size = sizeof raw;
    CHECK(GetCommConfig(h, cc, &size) && size == sizeof(COMMCONFIG) && cc->dwSize == sizeof(COMMCONFIG) && cc->wVersion == 1);
    CHECK(cc->dwProviderSubType == PST_RS232 && cc->dcb.BaudRate == 115200);
    cc->dcb.BaudRate = 57600;
    CHECK(SetCommConfig(h, cc, sizeof(COMMCONFIG)));
    DCB d; CHECK(GetCommState(h, &d) && d.BaudRate == 57600);
    SetLastError(0xdeadbeef);
    CHECK(!SetCommConfig(h, cc, 8) && GetLastError() == ERROR_INVALID_PARAMETER);
    cc->dcb.ByteSize = 3;
    SetLastError(0xdeadbeef);
    CHECK(!SetCommConfig(h, cc, sizeof(COMMCONFIG)) && GetLastError() == ERROR_INVALID_PARAMETER);
    d.BaudRate = 115200; CHECK(SetCommState(h, &d));
    CloseHandle(h);

    /* defaults: 9600 8N1 until SetDefaultCommConfig stores others */
    size = sizeof raw;
    CHECK(GetDefaultCommConfigA(PORT, cc, &size) && size == sizeof(COMMCONFIG));
    CHECK(cc->dcb.BaudRate == 9600 && cc->dcb.ByteSize == 8 && cc->dcb.Parity == NOPARITY && cc->dcb.StopBits == ONESTOPBIT && cc->dcb.fBinary);
    cc->dcb.BaudRate = 38400;
    CHECK(SetDefaultCommConfigW(L"COM7", cc, sizeof(COMMCONFIG)));
    memset(raw, 0, sizeof raw); size = sizeof raw;
    CHECK(GetDefaultCommConfigW(L"COM7", cc, &size) && cc->dcb.BaudRate == 38400);
    size = 4;
    SetLastError(0xdeadbeef);
    CHECK(!GetDefaultCommConfigA(PORT, cc, &size) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && size == sizeof(COMMCONFIG));
    size = sizeof raw;
    SetLastError(0xdeadbeef);
    CHECK(!GetDefaultCommConfigA("COM255", cc, &size) && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!GetDefaultCommConfigA("LPT1", cc, &size) && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!SetDefaultCommConfigA(PORT, cc, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
    cc->dcb.BaudRate = 9600;
    CHECK(SetDefaultCommConfigA(PORT, cc, sizeof(COMMCONFIG)));
}

static void test_events_sync(void)
{
    HANDLE h = open_port(FALSE);
    DWORD m = 0xdeadbeef, n;
    drain(h);
    SetLastError(0xdeadbeef);
    CHECK(!SetCommMask(h, 0x2000) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetCommMask(h, 0) && GetCommMask(h, &m) && m == 0);
    /* nothing to wait for */
    SetLastError(0xdeadbeef);
    CHECK(!WaitCommEvent(h, &m, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetCommMask(h, EV_RXCHAR | EV_TXEMPTY) && GetCommMask(h, &m) && m == (EV_RXCHAR | EV_TXEMPTY));
    CHECK(WriteFile(h, "e", 1, &n, NULL));
    Sleep(100);
    m = 0;
    CHECK(WaitCommEvent(h, &m, NULL) && (m & EV_RXCHAR) && (m & EV_TXEMPTY));
    /* EV_RXFLAG: the event character arrived */
    DCB d; CHECK(GetCommState(h, &d)); d.EvtChar = '!'; CHECK(SetCommState(h, &d));
    drain(h);
    CHECK(SetCommMask(h, EV_RXFLAG));
    CHECK(WriteFile(h, "ab!", 3, &n, NULL));
    m = 0;
    CHECK(WaitCommEvent(h, &m, NULL) && m == EV_RXFLAG);
    /* fNull: received null bytes are dropped */
    drain(h);
    d.fNull = TRUE; d.EvtChar = 0; CHECK(SetCommState(h, &d));
    CHECK(WriteFile(h, "a\0b", 3, &n, NULL) && n == 3);
    char buf[8] = { 0 };
    set_timeouts(h, 100, 0, 1000, 0, 0);
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == 2 && !memcmp(buf, "ab", 2));
    d.fNull = FALSE; CHECK(SetCommState(h, &d));
    CloseHandle(h);
}

static HANDLE wait_h;
static DWORD wait_mask, wait_ok;
static DWORD WINAPI waiter(void *p) { (void)p; wait_mask = 0xdeadbeef; wait_ok = WaitCommEvent(wait_h, &wait_mask, NULL); return 0; }

static void test_wait_abort(void)
{
    /* a synchronous WaitCommEvent ends when another thread sets a new mask, with mask 0 */
    wait_h = open_port(FALSE);
    drain(wait_h);
    CHECK(SetCommMask(wait_h, EV_CTS));
    HANDLE t = CreateThread(NULL, 0, waiter, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT);
    CHECK(SetCommMask(wait_h, EV_DSR));
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
    CHECK(wait_ok && wait_mask == 0);
    CloseHandle(t);
    CloseHandle(wait_h);
}

static void test_overlapped(void)
{
    HANDLE h = open_port(TRUE);
    CHECK(h != INVALID_HANDLE_VALUE);
    DWORD n, m, m2;
    drain(h);
    OVERLAPPED ov = { 0 }, ov2 = { 0 }, ovr = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ovr.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    /* an overlapped handle needs an OVERLAPPED */
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(h, "x", 1, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(h, &m, 1, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetCommMask(h, EV_RXCHAR));
    SetLastError(0xdeadbeef);
    CHECK(!WaitCommEvent(h, &m, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* a pending wait; a second one is refused; SetCommMask ends the first with mask 0 */
    m = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!WaitCommEvent(h, &m, &ov) && GetLastError() == ERROR_IO_PENDING);
    SetLastError(0xdeadbeef);
    CHECK(!WaitCommEvent(h, &m2, &ov2) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(WaitForSingleObject(ov.hEvent, 100) == WAIT_TIMEOUT);
    CHECK(SetCommMask(h, EV_RXCHAR));
    CHECK(WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(h, &ov, &n, FALSE) && n == sizeof(DWORD) && m == 0);

    /* a pending wait ends with the data */
    m = 0;
    CHECK(!WaitCommEvent(h, &m, &ov) && GetLastError() == ERROR_IO_PENDING);
    OVERLAPPED ovw = { 0 }; ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL w = WriteFile(h, "z", 1, &n, &ovw);
    CHECK(w || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ovw, &n, TRUE) && n == 1);
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(h, &ov, &n, FALSE) && n == sizeof(DWORD) && m == EV_RXCHAR);
    drain(h);

    /* without an event GetOverlappedResult waits for the operation itself (review 584 G7) */
    OVERLAPPED ovn = { 0 };
    m = 0xdeadbeef;
    CHECK(!WaitCommEvent(h, &m, &ovn) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!GetOverlappedResultEx(h, &ovn, &n, 20, FALSE) && GetLastError() == WAIT_TIMEOUT);
    CHECK(SetCommMask(h, EV_RXCHAR));
    CHECK(GetOverlappedResult(h, &ovn, &n, TRUE) && n == sizeof(DWORD) && m == 0);

    /* a new mask keeps the recorded events it still asks for (bug: SetCommMask forgot all of them) */
    CHECK(SetCommMask(h, 0) && SetCommMask(h, EV_RXCHAR));
    w = WriteFile(h, "k", 1, &n, &ovw);
    CHECK(w || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ovw, &n, TRUE) && n == 1);
    Sleep(100);
    CHECK(SetCommMask(h, EV_RXCHAR | EV_CTS));
    m = 0;
    BOOL wr = WaitCommEvent(h, &m, &ov);
    CHECK(wr || GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(ov.hEvent, 200) == WAIT_OBJECT_0 && m == EV_RXCHAR);
    /* ... and drops those it no longer asks for */
    w = WriteFile(h, "k", 1, &n, &ovw);
    CHECK(w || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ovw, &n, TRUE) && n == 1);
    Sleep(100);
    CHECK(SetCommMask(h, EV_CTS));
    m = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!WaitCommEvent(h, &m, &ov) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(ov.hEvent, 150) == WAIT_TIMEOUT);
    CHECK(SetCommMask(h, EV_RXCHAR));
    CHECK(GetOverlappedResult(h, &ov, &n, TRUE) && m == 0);
    drain(h);

    /* zero-byte transfers with a byte offset succeed with nothing (bug: ERROR_INVALID_PARAMETER); without one,
     * and at -1 for a read or -2, they fail and leave the OVERLAPPED alone */
    char zb[4];
    ovr.Offset = 5; ovr.OffsetHigh = 0; ResetEvent(ovr.hEvent);
    n = 0xdeadbeef;
    CHECK(ReadFile(h, zb, 0, &n, &ovr) && n == 0 && WaitForSingleObject(ovr.hEvent, 0) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(h, &ovr, &n, FALSE) && n == 0);
    ovw.Offset = ovw.OffsetHigh = 0xFFFFFFFF;   /* FILE_WRITE_TO_END_OF_FILE */
    CHECK(WriteFile(h, "x", 0, &n, &ovw) && n == 0);
    ovr.Offset = ovr.OffsetHigh = 0xFFFFFFFF; ovr.Internal = 0x1234; ovr.InternalHigh = 0x5678;
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(h, zb, 0, &n, &ovr) && GetLastError() == ERROR_INVALID_PARAMETER && ovr.Internal == 0x1234 && ovr.InternalHigh == 0x5678);
    ovw.Offset = 0xFFFFFFFE; ovw.Internal = 0x1234;
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(h, "x", 0, &n, &ovw) && GetLastError() == ERROR_INVALID_PARAMETER && ovw.Internal == 0x1234);
    ovr.Offset = ovr.OffsetHigh = 0; ovw.Offset = ovw.OffsetHigh = 0;
    {
        typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;   /* Status is 4 bytes */
        typedef LONG (WINAPI *ntrw_t)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);
        ntrw_t ntr = (ntrw_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtReadFile");
        ntrw_t ntw = (ntrw_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteFile");
        IOSB io; LARGE_INTEGER off;
        io.Status = -1; io.Information = (ULONG_PTR)-1;
        CHECK(ntr && ntr(h, NULL, NULL, NULL, &io, zb, 0, NULL, NULL) == (LONG)0xC000000D && io.Status == -1 && io.Information == (ULONG_PTR)-1);
        off.QuadPart = -2;
        CHECK(ntw && ntw(h, NULL, NULL, NULL, &io, zb, 0, &off, NULL) == (LONG)0xC000000D && io.Status == -1);
        off.QuadPart = -1;
        CHECK(ntr(h, NULL, NULL, NULL, &io, zb, 0, &off, NULL) == (LONG)0xC000000D && io.Status == -1);
        CHECK(ntw(h, NULL, NULL, NULL, &io, zb, 0, &off, NULL) == 0 && io.Status == 0 && io.Information == 0);
        off.QuadPart = 7; io.Status = -1;
        CHECK(ntr(h, NULL, NULL, NULL, &io, zb, 0, &off, NULL) == 0 && io.Status == 0 && io.Information == 0);
    }

    /* a pending read completes when the bytes come */
    set_timeouts(h, 0, 0, 0, 0, 0);
    char buf[16] = { 0 };
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(h, buf, 4, &n, &ovr) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(ovr.hEvent, 100) == WAIT_TIMEOUT);
    w = WriteFile(h, "data", 4, &n, &ovw);
    CHECK(w || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ovw, &n, TRUE) && n == 4);
    CHECK(GetOverlappedResult(h, &ovr, &n, TRUE) && n == 4 && !memcmp(buf, "data", 4));

    /* CancelIoEx ends a pending read: ERROR_OPERATION_ABORTED */
    CHECK(!ReadFile(h, buf, 4, &n, &ovr) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CancelIoEx(h, &ovr));
    SetLastError(0xdeadbeef);
    CHECK(!GetOverlappedResult(h, &ovr, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED && n == 0);
    SetLastError(0xdeadbeef);
    CHECK(!CancelIoEx(h, &ovr) && GetLastError() == ERROR_NOT_FOUND);
    /* PurgeComm(PURGE_RXABORT) does too */
    CHECK(!ReadFile(h, buf, 4, &n, &ovr) && GetLastError() == ERROR_IO_PENDING);
    CHECK(PurgeComm(h, PURGE_RXABORT));
    CHECK(!GetOverlappedResult(h, &ovr, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);

    /* EV_TXEMPTY after a write, recorded even when the wait comes later */
    CHECK(SetCommMask(h, EV_TXEMPTY));
    w = WriteFile(h, "tx", 2, &n, &ovw);
    CHECK(w || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ovw, &n, TRUE) && n == 2);
    CHECK(FlushFileBuffers(h));
    Sleep(50);
    m = 0;
    BOOL r = WaitCommEvent(h, &m, &ov);
    CHECK(r || GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0 && (m & EV_TXEMPTY));
    drain(h);

    /* a completion port gets the packet */
    HANDLE port = CreateIoCompletionPort(h, NULL, 77, 0);
    CHECK(port != NULL);
    set_timeouts(h, MAXDWORD, 0, 0, 0, 0);
    w = WriteFile(h, "pk", 2, &n, &ovw);
    CHECK(w || GetLastError() == ERROR_IO_PENDING);
    ULONG_PTR key; OVERLAPPED *got;
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 1000) && key == 77 && got == &ovw && n == 2);
    Sleep(100);
    r = ReadFile(h, buf, sizeof buf, &n, &ovr);
    CHECK(r && n == 2);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 1000) && got == &ovr && n == 2 && !memcmp(buf, "pk", 2));

    /* the last CloseHandle ends a pending read */
    set_timeouts(h, 0, 0, 0, 0, 0);
    CHECK(!ReadFile(h, buf, 4, &n, &ovr) && GetLastError() == ERROR_IO_PENDING);
    CloseHandle(h);
    CHECK(WaitForSingleObject(ovr.hEvent, 1000) == WAIT_OBJECT_0 && ovr.Internal == 0xC0000120 /* STATUS_CANCELLED */);
    CloseHandle(port);
    CloseHandle(ov.hEvent); CloseHandle(ov2.hEvent); CloseHandle(ovr.hEvent); CloseHandle(ovw.hEvent);
}

/* ---- BuildCommDCB: Windows-observed results for an all-zero and an all-0xff DCB ---- */
typedef struct {
    const char *s; BOOL ok;
    DWORD baud; BYTE size, parity, stop;               /* expected with the zero DCB */
    BYTE outx, inx, octs, odsr, dtr, rts, idsr;          /* expected with the zero DCB */
    DWORD wconst; BOOL to_zeroed;                        /* timeouts: written constant, all zeroed (0xff start) */
} bcase;
static const bcase cases[] = {
    { "baud=9600 parity=e data=5 stop=1 xon=on odsr=off octs=off dtr=on rts=on idsr=on", TRUE, 9600, 5, 2, 0, 1, 1, 0, 0, 1, 1, 1, 0, FALSE },
    { "baud=0 parity=M data=6 stop=1.5 xon=off odsr=on octs=ON dtr=off rts=off idsr=OFF", TRUE, 0, 6, 3, 1, 0, 0, 1, 1, 0, 0, 0, 0, FALSE },
    { "BAUD=4000000000 parity=n data=7 stop=2 to=off", TRUE, 4000000000u, 7, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, TRUE },
    { "Baud=115200 Parity=O Data=8 To=On", TRUE, 115200, 8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 60000, TRUE },
    { "PaRiTy=s           Data=7          DTR=on", TRUE, 0, 7, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0, FALSE },
    { "data=4", FALSE }, { "data=9", FALSE }, { "parity=no", FALSE }, { "stop=0", FALSE }, { "stop=1.501", FALSE },
    { "stop=3", FALSE }, { "to=foobar", FALSE }, { " baud=9600", FALSE }, { "baud= 9600", FALSE }, { "baud=9600,data=8", FALSE },
    { "11,n,8,1", TRUE, 110, 8, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "30 ,E, 5,1.5", TRUE, 300, 5, 2, 1, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "60, m, 6, 2 ", TRUE, 600, 6, 3, 2, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "12 , o , 7 , 1", TRUE, 1200, 7, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "24,s,8,1.5", TRUE, 2400, 8, 4, 1, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "48,n,8,1,p", TRUE, 4800, 8, 0, 0, 0, 0, 1, 1, 2, 2, 0, 0, FALSE },
    { "96,N,8,1 , x ", TRUE, 9600, 8, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, FALSE },
    { "19, e, 7, 1, x", TRUE, 19200, 7, 2, 0, 1, 1, 0, 0, 1, 1, 0, 0, FALSE },
    { "0,M,7,1,P", TRUE, 0, 7, 3, 0, 0, 0, 1, 1, 2, 2, 0, 0, FALSE },
    { "4000000000,O,7,1.5,X", TRUE, 4000000000u, 7, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, FALSE },
    { "96,N,8,1 to=on", FALSE }, { "96,NO,8,1", FALSE }, { "96,N,4,1", FALSE }, { "96,N,9,1", FALSE },
    { "96,N,8,0", FALSE }, { "96,N,8,3", FALSE }, { "96,N,8,1,K", FALSE }, { "COM0:baud=115200", FALSE },
    { "COMx:baud=38400 data=8", TRUE, 38400, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, FALSE },
    { "COMx  :to=on stop=1.5", TRUE, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 60000, TRUE },
    { "COMx:               baud=12345     data=7", TRUE, 12345, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, FALSE },
    { "COMx : xon=on odsr=off", TRUE, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, FALSE },
    { "COM0:9600,N,8,1", FALSE },
    { "COMx:9600,N,8,1", TRUE, 9600, 8, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "COMx:  11,E,7,2", TRUE, 110, 7, 2, 2, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "COMx  :19,M,5,1", TRUE, 19200, 5, 3, 0, 0, 0, 0, 0, 1, 1, 0, 0, FALSE },
    { "COMx  :    57600,S,6,2,x", TRUE, 57600, 6, 4, 2, 1, 1, 0, 0, 1, 1, 0, 0, FALSE },
};

static void test_build(void)
{
    for (int i = 0; i < (int)(sizeof cases / sizeof *cases); i++) {
        const bcase *c = &cases[i];
        DCB d; COMMTIMEOUTS to;
        memset(&d, 0, sizeof d); memset(&to, 0xff, sizeof to);
        SetLastError(0xdeadbeef);
        BOOL ok = BuildCommDCBAndTimeoutsA(c->s, &d, &to);
        DWORD e = GetLastError();
        int bad = ok != c->ok || e != (c->ok ? 0xdeadbeef : ERROR_INVALID_PARAMETER);
        if (c->ok)
            bad |= d.DCBlength != 0 || d.BaudRate != c->baud || d.ByteSize != c->size || d.Parity != c->parity || d.StopBits != c->stop ||
                   d.fOutX != c->outx || d.fInX != c->inx || d.fOutxCtsFlow != c->octs || d.fOutxDsrFlow != c->odsr ||
                   d.fDtrControl != c->dtr || d.fRtsControl != c->rts || d.fDsrSensitivity != c->idsr || d.fBinary || d.fParity ||
                   (c->to_zeroed ? (to.ReadIntervalTimeout || to.ReadTotalTimeoutMultiplier || to.ReadTotalTimeoutConstant ||
                                    to.WriteTotalTimeoutMultiplier || to.WriteTotalTimeoutConstant != c->wconst)
                                 : to.WriteTotalTimeoutConstant != 0xFFFFFFFF);
        else {
            DCB z; memset(&z, 0, sizeof z);
            bad |= memcmp(&d, &z, sizeof d) != 0 || to.ReadIntervalTimeout != 0xFFFFFFFF;   /* nothing written */
        }
        /* the 0xff DCB: only the named fields change; old-style strings set the flow fields */
        DCB f; memset(&f, 0xff, sizeof f);
        WCHAR w[128]; MultiByteToWideChar(CP_ACP, 0, c->s, -1, w, 128);
        SetLastError(0xdeadbeef);
        ok = BuildCommDCBW(w, &f);
        bad |= ok != c->ok;
        if (c->ok) bad |= f.DCBlength != 0xFFFFFFFF || f.fBinary != 1 || f.fParity != 1 || f.XonChar != (char)0xff || f.wReserved1 != 0xffff;
        if (bad) { printf("FAIL BuildCommDCB(\"%s\"): ok %d err %lu baud %lu size %u parity %u stop %u\n", c->s, ok, e, d.BaudRate, d.ByteSize, d.Parity, d.StopBits); fails++; }
    }
    /* untouched fields of the 0xff DCB for some rows (Windows-observed) */
    DCB f; memset(&f, 0xff, sizeof f);
    CHECK(BuildCommDCBA("COMx:baud=38400 data=8", &f) && f.Parity == 0xff && f.StopBits == 0 && f.fDtrControl == 3 && f.fRtsControl == 3 && f.BaudRate == 38400);
    memset(&f, 0xff, sizeof f);
    CHECK(BuildCommDCBA("PaRiTy=s           Data=7          DTR=on", &f) && f.BaudRate == 0xFFFFFFFF && f.StopBits == 0 && f.fDtrControl == 1 && f.fRtsControl == 3);
    memset(&f, 0xff, sizeof f);
    CHECK(BuildCommDCBA("11,n,8,1", &f) && f.fOutxCtsFlow == 0 && f.fOutxDsrFlow == 0 && f.fDsrSensitivity == 1 && f.fTXContinueOnXoff == 1 && f.fOutX == 0);
    /* misuse */
    DCB d;
    SetLastError(0xdeadbeef);
    CHECK(!BuildCommDCBA(NULL, &d) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* Win11 26100 (S133-RP-02): empty string succeeds with LastError and DCB untouched */
    DCB d0; memset(&d, 0x5A, sizeof d); d.BaudRate = 777; d0 = d;
    SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBA("", &d) && GetLastError() == 0xdeadbeef && memcmp(&d, &d0, sizeof d) == 0);
    /* without a timeouts pointer "to=" still parses */
    memset(&d, 0, sizeof d);
    CHECK(BuildCommDCBA("baud=1200 to=on", &d) && d.BaudRate == 1200);
    /* mode.com: two stop bits at 110 baud when the string names none */
    memset(&d, 0, sizeof d);
    CHECK(BuildCommDCBA("baud=110", &d) && d.StopBits == TWOSTOPBITS);
}

int main(void)
{
    test_build();
    test_not_comm();
    HANDLE h = open_port(FALSE);
    if (h == INVALID_HANDLE_VALUE) { printf("FAIL: no loopback port %s (run under tests/serial_loop.py)\n", PORT); return 1; }
    CloseHandle(h);
    test_open();
    test_state();
    test_timeouts();
    test_queues();
    test_lines();
    test_config();
    test_events_sync();
    test_wait_abort();
    test_overlapped();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("COMM OK\n");
    return 0;
}
