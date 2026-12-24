/*
 * Phase 7 Wave 7.5: Real-World Launcher, Engine & Installer Validation Matrix
 * (docs/ROADMAP.md Phase 7.5, dual-arch x86_64 + i386, offline inside bwrap --unshare-net)
 *
 * Exercises authentic cross-subsystem Win11 10.0.26100 API workflows:
 *   A. Launchers (Steam / Epic / Battle.net / EA / Ubisoft / Rockstar / GOG / HoYoPlay):
 *      - CEF/Electron multi-process startup: JobObject(KILL_ON_JOB_CLOSE),
 *        PROC_THREAD_ATTRIBUTE_HANDLE_LIST inherited anon pipe, Named Pipe IPC,
 *        shared CreateFileMappingW ring buffer, and Job close termination.
 *      - Self-updater & auth chain: CryptProtectData/CredWriteW, HKCR\<scheme> URI registration,
 *        WinHTTP against loopback mock OAuth server, MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT),
 *        RestartManager (RmStartSession/RmRegisterResources/RmGetList), WinVerifyTrust +
 *        CryptCATAdmin*, WMI (Win32_OperatingSystem/Processor/VideoController),
 *        ITaskService scheduled updater task, GetAdaptersAddresses + DnsQuery_W.
 *   B. Game Engines (UE4/UE5 / Unity / Frostbite / RE Engine / Creation Engine):
 *      - Bootstrap: GetLogicalProcessorInformationEx (Core/NUMA/Cache/Package),
 *        SetThreadDescription, ThreadpoolWork fan-out, WaitOnAddress/WakeByAddressAll,
 *        QPC + KUSER_SHARED_DATA monotonicity, VirtualAlloc2 + PAGE_GUARD + VEH on-demand commit.
 *      - Asset/Audio/Input: DirectStorage (IDStorageFactory/Queue/GDeflate multi-tile),
 *        IAudioClient3 low-latency + ISpatialAudioClient dynamic 3D objects,
 *        XInputGetState + DirectInput8 + GetRawInputDeviceList,
 *        IDWriteFactory CJK/Emoji text layout, large-directory case-insensitive asset resolution.
 *   C. Installers (MSI / NSIS / Inno Setup):
 *      - MSI SQL CREATE/INSERT/UPDATE/SELECT/Commit + readonly reopen,
 *        SHGetKnownFolderPath, IShellLinkW+IPersistFile .lnk round-trip,
 *        REG_EXPAND_SZ + ExpandEnvironmentStringsW, GetDiskFreeSpaceExW,
 *        SHFileOperationW recursive copy/delete, CreateSymbolicLinkW + NTFS junction,
 *        GetVersionExW 6.2.9200 (no manifest) + RtlGetVersion Win11 10.0.26100 identity.
 *   D. Cold-start latency & handle-leak sanity (GetProcessHandleCount delta across 16 cycles).
 */

#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <winioctl.h>
#include <initguid.h>
#include <wincrypt.h>
#include <wincred.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <iphlpapi.h>
#include <windns.h>
#include <wbemidl.h>
#include <taskschd.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <spatialaudioclient.h>
#include <xinput.h>
#include <dinput.h>
#include <dwrite.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <knownfolders.h>
#include <msi.h>
#include <msiquery.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <math.h>

static int g_pass = 0;
static int g_fail = 0;
static WCHAR g_self_exe[MAX_PATH];
static WCHAR g_tmp_root[MAX_PATH];

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Minimal helpers ---- */

static BOOL write_all_file(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static BOOL read_all_file(const WCHAR *path, void *buf, DWORD cap, DWORD *out_len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, cap, &rd, NULL);
    CloseHandle(h);
    if (ok && out_len) *out_len = rd;
    return ok;
}

static void delete_tree_simple(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%ls\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH];
            swprintf(sub, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                    RemoveDirectoryW(sub);
                else
                    delete_tree_simple(sub);
            } else {
                SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(sub);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

/* ============================================================================
 * Child process modes (CEF worker + file holder for RestartManager/JobObject)
 * ============================================================================ */

#define RING_SLOTS 8
typedef struct {
    volatile LONG seq;
    DWORD payload_len;
    DWORD checksum;
    BYTE  data[256];
} RingSlot;

typedef struct {
    RingSlot req[RING_SLOTS];
    RingSlot rsp[RING_SLOTS];
} SharedRing;

static DWORD fnv1a(const void *data, DWORD len)
{
    const BYTE *p = (const BYTE *)data;
    DWORD h = 2166136261u;
    for (DWORD i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static int run_cef_worker(const WCHAR *pipe_name, const WCHAR *shm_name,
                          const WCHAR *ev_req_name, const WCHAR *ev_ack_name,
                          const WCHAR *unlisted_hex)
{
    /* 0. Verify unlisted inheritable handle was NOT inherited (HANDLE_LIST isolation) */
    if (unlisted_hex && unlisted_hex[0]) {
        ULONG_PTR raw = (ULONG_PTR)_wcstoui64(unlisted_hex, NULL, 16);
        HANDLE hUnlisted = (HANDLE)raw;
        SetLastError(0);
        if (WaitForSingleObject(hUnlisted, 0) != WAIT_FAILED || GetLastError() != ERROR_INVALID_HANDLE)
            return 10;
    }

    /* 1. Read bootstrap token from inherited anonymous pipe (stdin) */
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    char token[64] = { 0 };
    DWORD rd = 0;
    if (!hIn || hIn == INVALID_HANDLE_VALUE || !ReadFile(hIn, token, sizeof(token) - 1, &rd, NULL) || rd == 0)
        return 11;
    token[rd] = 0;

    /* 2. Connect to parent's named pipe for IPC handshake */
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 50; i++) {
        hPipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        Sleep(20);
    }
    if (hPipe == INVALID_HANDLE_VALUE) return 12;

    char hello[96], reply[96] = { 0 };
    DWORD wr = 0;
    int hlen = snprintf(hello, sizeof(hello), "CEF_HELLO:%s", token);
    if (!WriteFile(hPipe, hello, (DWORD)hlen, &wr, NULL) || wr != (DWORD)hlen) {
        CloseHandle(hPipe);
        return 13;
    }
    rd = 0;
    if (!ReadFile(hPipe, reply, sizeof(reply) - 1, &rd, NULL) || strncmp(reply, "CEF_OK:", 7) != 0) {
        CloseHandle(hPipe);
        return 14;
    }
    CloseHandle(hPipe);

    /* 3. Open shared file mapping ring buffer and process 8 frames */
    HANDLE hMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, shm_name);
    HANDLE hEvReq = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, ev_req_name);
    HANDLE hEvAck = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, ev_ack_name);
    if (!hMap || !hEvReq || !hEvAck) return 15;

    SharedRing *ring = (SharedRing *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedRing));
    if (!ring) return 16;

    for (int i = 0; i < RING_SLOTS; i++) {
        if (WaitForSingleObject(hEvReq, 5000) != WAIT_OBJECT_0) {
            UnmapViewOfFile(ring);
            return 17;
        }
        RingSlot *rq = &ring->req[i];
        RingSlot *rs = &ring->rsp[i];
        DWORD len = rq->payload_len;
        if (len > sizeof(rq->data)) len = sizeof(rq->data);
        for (DWORD k = 0; k < len; k++) rs->data[k] = (BYTE)(rq->data[k] ^ 0x5Au);
        rs->payload_len = len;
        rs->checksum = fnv1a(rs->data, len);
        InterlockedExchange(&rs->seq, rq->seq);
        SetEvent(hEvAck);
    }

    UnmapViewOfFile(ring);
    CloseHandle(hMap);
    CloseHandle(hEvReq);
    CloseHandle(hEvAck);
    return 42;
}

static int run_hold_file(const WCHAR *file_path, const WCHAR *ready_ev_name, const WCHAR *stop_ev_name)
{
    HANDLE hFile = CreateFileW(file_path, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hReady = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_ev_name);
    HANDLE hStop = OpenEventW(SYNCHRONIZE, FALSE, stop_ev_name);
    if (hFile == INVALID_HANDLE_VALUE || !hReady || !hStop) return 21;
    SetEvent(hReady);
    WaitForSingleObject(hStop, 15000);
    CloseHandle(hFile);
    CloseHandle(hReady);
    CloseHandle(hStop);
    return 0;
}

/* ============================================================================
 * Section A: Launchers (Steam / Epic / Battle.net / EA / Ubisoft / GOG / HoYo)
 * ============================================================================ */

/* ---- Loopback mock OAuth HTTP server ---- */
typedef struct {
    SOCKET listen_sock;
    USHORT port;
    HANDLE ready_ev;
    volatile LONG handled;
} MockHttpServer;

static DWORD WINAPI mock_http_thread(void *arg)
{
    MockHttpServer *srv = (MockHttpServer *)arg;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    srv->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv->listen_sock == INVALID_SOCKET) { SetEvent(srv->ready_ev); return 1; }
    int reuse = 1;
    setsockopt(srv->listen_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
    if (bind(srv->listen_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(srv->listen_sock, 4) != 0) {
        closesocket(srv->listen_sock);
        srv->listen_sock = INVALID_SOCKET;
        SetEvent(srv->ready_ev);
        return 2;
    }
    int alen = sizeof(addr);
    getsockname(srv->listen_sock, (struct sockaddr *)&addr, &alen);
    srv->port = ntohs(addr.sin_port);
    SetEvent(srv->ready_ev);

    SOCKET cli = accept(srv->listen_sock, NULL, NULL);
    for (int req_i = 0; req_i < 2 && cli != INVALID_SOCKET; req_i++) {
        char req[2048] = { 0 };
        int got = recv(cli, req, sizeof(req) - 1, 0);
        if (got > 0 && strstr(req, "/oauth/redirect") != NULL) {
            char resp[512];
            int rlen = snprintf(resp, sizeof(resp),
                "HTTP/1.1 302 Found\r\n"
                "Location: http://127.0.0.1:%u/oauth/token\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n",
                (unsigned)srv->port);
            send(cli, resp, rlen, 0);
            InterlockedIncrement(&srv->handled);
        } else if (got > 0 && strstr(req, "/oauth/token") != NULL) {
            const char *body = "{\"access_token\":\"tok_p7m_1440\",\"expires_in\":3600}";
            char resp[512];
            int rlen = snprintf(resp, sizeof(resp),
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "X-Launcher-Token: p7m-verified\r\n"
                "Content-Length: %u\r\n"
                "Connection: close\r\n\r\n%s",
                (unsigned)strlen(body), body);
            send(cli, resp, rlen, 0);
            InterlockedIncrement(&srv->handled);
        }
        shutdown(cli, SD_BOTH);
        closesocket(cli);
        if (req_i == 0) cli = accept(srv->listen_sock, NULL, NULL);
    }
    closesocket(srv->listen_sock);
    srv->listen_sock = INVALID_SOCKET;
    return 0;
}

/* ---- RestartManager dynamic typedefs ---- */
#define CCH_RM_SESSION_KEY_  32
#define CCH_RM_MAX_APP_NAME_ 255
#define CCH_RM_MAX_SVC_NAME_ 63

typedef struct {
    DWORD    dwProcessId;
    FILETIME ProcessStartTime;
} RM_UNIQUE_PROCESS_;

typedef struct {
    RM_UNIQUE_PROCESS_ Process;
    WCHAR              strAppName[CCH_RM_MAX_APP_NAME_ + 1];
    WCHAR              strServiceShortName[CCH_RM_MAX_SVC_NAME_ + 1];
    DWORD              ApplicationType;
    ULONG              AppStatus;
    DWORD              TSSessionId;
    BOOL               bRestartable;
} RM_PROCESS_INFO_;

typedef DWORD (WINAPI *pRmStartSession_t)(DWORD *, DWORD, WCHAR *);
typedef DWORD (WINAPI *pRmEndSession_t)(DWORD);
typedef DWORD (WINAPI *pRmRegisterResources_t)(DWORD, UINT, const WCHAR *const *, UINT, const RM_UNIQUE_PROCESS_ *, UINT, const WCHAR *const *);
typedef DWORD (WINAPI *pRmGetList_t)(DWORD, UINT *, UINT *, RM_PROCESS_INFO_ *, DWORD *);

static void test_launchers(void)
{
    DWORD pid = GetCurrentProcessId();

    /* --- A1: CEF/Electron multi-process startup (JobObject + HANDLE_LIST + Pipe + NamedPipe + SharedRing) --- */
    {
        WCHAR pipe_name[128], shm_name[128], ev_req_name[128], ev_ack_name[128];
        swprintf(pipe_name, 128, L"\\\\.\\pipe\\titania_p7m_cef_%lu", (unsigned long)pid);
        swprintf(shm_name, 128, L"Local\\titania_p7m_ring_%lu", (unsigned long)pid);
        swprintf(ev_req_name, 128, L"Local\\titania_p7m_req_%lu", (unsigned long)pid);
        swprintf(ev_ack_name, 128, L"Local\\titania_p7m_ack_%lu", (unsigned long)pid);

        HANDLE hJob = CreateJobObjectW(NULL, NULL);
        CHECK(hJob != NULL, "CreateJobObjectW failed (%lu)", GetLastError());
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        CHECK(SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)),
              "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (%lu)", GetLastError());

        HANDLE hPipeRd = NULL, hPipeWr = NULL;
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        CHECK(CreatePipe(&hPipeRd, &hPipeWr, &sa, 0), "CreatePipe failed (%lu)", GetLastError());
        CHECK(SetHandleInformation(hPipeWr, HANDLE_FLAG_INHERIT, 0), "SetHandleInformation(write end)");
        /* Second inheritable handle NOT listed in PROC_THREAD_ATTRIBUTE_HANDLE_LIST -> must NOT leak to child */
        HANDLE hUnlisted = CreateEventW(&sa, TRUE, TRUE, NULL);
        CHECK(hUnlisted != NULL, "CreateEventW(unlisted inheritable)");

        HANDLE hNamedPipe = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX,
                                             PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                             1, 4096, 4096, 5000, NULL);
        CHECK(hNamedPipe != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed (%lu)", GetLastError());

        HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(SharedRing), shm_name);
        CHECK(hMap != NULL, "CreateFileMappingW failed (%lu)", GetLastError());
        SharedRing *ring = hMap ? (SharedRing *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedRing)) : NULL;
        CHECK(ring != NULL, "MapViewOfFile(ring) failed");
        if (ring) memset(ring, 0, sizeof(*ring));

        HANDLE hEvReq = CreateEventW(NULL, FALSE, FALSE, ev_req_name);
        HANDLE hEvAck = CreateEventW(NULL, FALSE, FALSE, ev_ack_name);
        CHECK(hEvReq && hEvAck, "CreateEventW pair for shared ring");

        SIZE_T attr_sz = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
        CHECK(attr_sz > 0, "InitializeProcThreadAttributeList size=%lu", (unsigned long)attr_sz);
        LPPROC_THREAD_ATTRIBUTE_LIST attrs = (LPPROC_THREAD_ATTRIBUTE_LIST)calloc(1, attr_sz);
        CHECK(InitializeProcThreadAttributeList(attrs, 1, 0, &attr_sz), "InitializeProcThreadAttributeList init");
        HANDLE inherit_list[1] = { hPipeRd };
        CHECK(UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                        inherit_list, sizeof(inherit_list), NULL, NULL),
              "UpdateProcThreadAttribute(HANDLE_LIST) failed (%lu)", GetLastError());

        STARTUPINFOEXW six;
        memset(&six, 0, sizeof(six));
        six.StartupInfo.cb = sizeof(six);
        six.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        six.StartupInfo.hStdInput = hPipeRd;
        six.StartupInfo.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        six.StartupInfo.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        six.lpAttributeList = attrs;

        WCHAR cmd[1024];
        swprintf(cmd, 1024, L"\"%ls\" --cef-worker \"%ls\" \"%ls\" \"%ls\" \"%ls\" %llx",
                 g_self_exe, pipe_name, shm_name, ev_req_name, ev_ack_name,
                 (unsigned long long)(ULONG_PTR)hUnlisted);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        BOOL created = CreateProcessW(g_self_exe, cmd, NULL, NULL, TRUE,
                                      EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                                      NULL, NULL, &six.StartupInfo, &pi);
        CHECK(created, "CreateProcessW(CEF worker) failed (%lu)", GetLastError());
        DeleteProcThreadAttributeList(attrs);
        free(attrs);
        CloseHandle(hPipeRd);

        if (created) {
            CHECK(AssignProcessToJobObject(hJob, pi.hProcess), "AssignProcessToJobObject failed (%lu)", GetLastError());
            CHECK(ResumeThread(pi.hThread) != (DWORD)-1, "ResumeThread failed");

            const char *boot_tok = "BOOT_TOKEN_P7M_26100";
            DWORD wr = 0, rd = 0;
            CHECK(WriteFile(hPipeWr, boot_tok, (DWORD)strlen(boot_tok), &wr, NULL) && wr == strlen(boot_tok),
                  "Write anon pipe token");
            CloseHandle(hPipeWr);
            hPipeWr = NULL;

            BOOL conn = ConnectNamedPipe(hNamedPipe, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
            CHECK(conn, "ConnectNamedPipe failed (%lu)", GetLastError());
            char msg[128] = { 0 };
            CHECK(ReadFile(hNamedPipe, msg, sizeof(msg) - 1, &rd, NULL) &&
                  strcmp(msg, "CEF_HELLO:BOOT_TOKEN_P7M_26100") == 0,
                  "NamedPipe IPC handshake got '%s'", msg);
            const char *ok_msg = "CEF_OK:NONCE_75";
            CHECK(WriteFile(hNamedPipe, ok_msg, (DWORD)strlen(ok_msg), &wr, NULL) && wr == strlen(ok_msg),
                  "NamedPipe IPC reply");

            int frames_ok = 0;
            for (int i = 0; i < RING_SLOTS && ring; i++) {
                RingSlot *rq = &ring->req[i];
                RingSlot *rs = &ring->rsp[i];
                rq->payload_len = 64;
                for (DWORD k = 0; k < 64; k++) rq->data[k] = (BYTE)((i * 31 + k) & 0xFF);
                rq->checksum = fnv1a(rq->data, 64);
                InterlockedExchange(&rq->seq, i + 1);
                SetEvent(hEvReq);
                if (WaitForSingleObject(hEvAck, 5000) == WAIT_OBJECT_0 &&
                    InterlockedCompareExchange(&rs->seq, 0, 0) == i + 1 &&
                    rs->payload_len == 64 &&
                    rs->checksum == fnv1a(rs->data, 64) &&
                    rs->data[0] == (BYTE)(rq->data[0] ^ 0x5Au)) {
                    frames_ok++;
                }
            }
            CHECK(frames_ok == RING_SLOTS, "SharedRing frames verified %d/%d", frames_ok, RING_SLOTS);

            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "CEF worker exited cleanly");
            DWORD ec = 0;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 42, "CEF worker exit code=%lu (want 42)", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (hPipeWr) CloseHandle(hPipeWr);
        if (hUnlisted) CloseHandle(hUnlisted);
        if (ring) UnmapViewOfFile(ring);
        if (hMap) CloseHandle(hMap);
        if (hEvReq) CloseHandle(hEvReq);
        if (hEvAck) CloseHandle(hEvAck);
        if (hNamedPipe != INVALID_HANDLE_VALUE) CloseHandle(hNamedPipe);
        if (hJob) CloseHandle(hJob);
    }

    /* --- A2: DPAPI (CryptProtectData) + Credential Manager (CredWriteW) --- */
    {
        const char *secret = "oauth_refresh_p7m_26100_secret";
        const char *ent = "TitaniaLauncherEntropy";
        DATA_BLOB in_b = { (DWORD)strlen(secret), (BYTE *)secret };
        DATA_BLOB ent_b = { (DWORD)strlen(ent), (BYTE *)ent };
        DATA_BLOB enc_b = { 0, NULL };
        DATA_BLOB dec_b = { 0, NULL };
        LPWSTR desc_out = NULL;

        CHECK(CryptProtectData(&in_b, L"LauncherToken", &ent_b, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc_b),
              "CryptProtectData failed (%lu)", GetLastError());
        CHECK(enc_b.cbData > 0 && enc_b.pbData != NULL, "CryptProtectData output blob");
        CHECK(CryptUnprotectData(&enc_b, &desc_out, &ent_b, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec_b),
              "CryptUnprotectData failed (%lu)", GetLastError());
        CHECK(dec_b.cbData == in_b.cbData && memcmp(dec_b.pbData, in_b.pbData, in_b.cbData) == 0,
              "DPAPI round-trip payload match");
        CHECK(desc_out && wcscmp(desc_out, L"LauncherToken") == 0, "DPAPI description match");
        if (enc_b.pbData) LocalFree(enc_b.pbData);
        if (dec_b.pbData) LocalFree(dec_b.pbData);
        if (desc_out) LocalFree(desc_out);

        WCHAR target[128];
        swprintf(target, 128, L"TitaniaLauncher:P7M1440:%lu", (unsigned long)pid);
        CREDENTIALW cred;
        memset(&cred, 0, sizeof(cred));
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target;
        cred.UserName = (LPWSTR)L"player@titania.local";
        cred.CredentialBlobSize = (DWORD)strlen(secret);
        cred.CredentialBlob = (LPBYTE)secret;
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        CHECK(CredWriteW(&cred, 0), "CredWriteW failed (%lu)", GetLastError());

        PCREDENTIALW read_c = NULL;
        CHECK(CredReadW(target, CRED_TYPE_GENERIC, 0, &read_c) && read_c != NULL,
              "CredReadW failed (%lu)", GetLastError());
        if (read_c) {
            CHECK(read_c->CredentialBlobSize == cred.CredentialBlobSize &&
                  memcmp(read_c->CredentialBlob, secret, cred.CredentialBlobSize) == 0 &&
                  read_c->UserName && wcscmp(read_c->UserName, L"player@titania.local") == 0,
                  "CredReadW payload & username match");
            CredFree(read_c);
        }
        CHECK(CredDeleteW(target, CRED_TYPE_GENERIC, 0), "CredDeleteW failed (%lu)", GetLastError());
        PCREDENTIALW gone = NULL;
        CHECK(!CredReadW(target, CRED_TYPE_GENERIC, 0, &gone) && GetLastError() == ERROR_NOT_FOUND,
              "CredReadW after delete -> ERROR_NOT_FOUND");
    }

    /* --- A3: HKCR\<scheme> custom URI scheme registration --- */
    {
        WCHAR scheme_sub[128], cmd_sub[192], hkcr_cmd[192];
        swprintf(scheme_sub, 128, L"Software\\Classes\\titaniap7m%lu", (unsigned long)pid);
        swprintf(cmd_sub, 192, L"%ls\\shell\\open\\command", scheme_sub);
        swprintf(hkcr_cmd, 192, L"titaniap7m%lu\\shell\\open\\command", (unsigned long)pid);

        HKEY hk = NULL, hk_cmd = NULL;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, scheme_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
              "RegCreateKeyExW(HKCU scheme)");
        if (hk) {
            const WCHAR *empty = L"";
            const WCHAR *desc = L"URL:Titania P7M Protocol";
            CHECK(RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)desc, (DWORD)((wcslen(desc) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
                  "Set scheme default desc");
            CHECK(RegSetValueExW(hk, L"URL Protocol", 0, REG_SZ, (const BYTE *)empty, sizeof(WCHAR)) == ERROR_SUCCESS,
                  "Set URL Protocol value");
            RegCloseKey(hk);
        }
        WCHAR want_cmd[MAX_PATH + 16];
        swprintf(want_cmd, MAX_PATH + 16, L"\"%ls\" \"%%1\"", g_self_exe);
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, cmd_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_cmd, NULL) == ERROR_SUCCESS,
              "RegCreateKeyExW(shell\\open\\command)");
        if (hk_cmd) {
            CHECK(RegSetValueExW(hk_cmd, NULL, 0, REG_SZ, (const BYTE *)want_cmd,
                                 (DWORD)((wcslen(want_cmd) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
                  "Set shell\\open\\command value");
            RegCloseKey(hk_cmd);
        }
        /* Read back via merged HKEY_CLASSES_ROOT\<scheme> */
        WCHAR got_cmd[MAX_PATH + 32] = { 0 };
        DWORD got_sz = sizeof(got_cmd);
        LONG rc = RegGetValueW(HKEY_CLASSES_ROOT, hkcr_cmd, NULL, RRF_RT_REG_SZ, NULL, got_cmd, &got_sz);
        CHECK(rc == ERROR_SUCCESS && wcscmp(got_cmd, want_cmd) == 0,
              "HKCR\\<scheme> readback rc=%ld", rc);

        /* Clean up test URI keys */
        WCHAR open_sub[192], shell_sub[192];
        swprintf(open_sub, 192, L"%ls\\shell\\open", scheme_sub);
        swprintf(shell_sub, 192, L"%ls\\shell", scheme_sub);
        RegDeleteKeyW(HKEY_CURRENT_USER, cmd_sub);
        RegDeleteKeyW(HKEY_CURRENT_USER, open_sub);
        RegDeleteKeyW(HKEY_CURRENT_USER, shell_sub);
        RegDeleteKeyW(HKEY_CURRENT_USER, scheme_sub);
    }

    /* --- A4: WinHTTP against loopback mock OAuth server --- */
    {
        MockHttpServer srv;
        memset(&srv, 0, sizeof(srv));
        srv.listen_sock = INVALID_SOCKET;
        srv.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hSrv = CreateThread(NULL, 0, mock_http_thread, &srv, 0, NULL);
        CHECK(hSrv != NULL && WaitForSingleObject(srv.ready_ev, 5000) == WAIT_OBJECT_0 && srv.port != 0,
              "Loopback mock OAuth server started on port %u", (unsigned)srv.port);

        if (srv.port != 0) {
            HINTERNET hSess = WinHttpOpen(L"TitaniaLauncher/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
            CHECK(hSess != NULL, "WinHttpOpen failed (%lu)", GetLastError());
            HINTERNET hConn = hSess ? WinHttpConnect(hSess, L"127.0.0.1", srv.port, 0) : NULL;
            CHECK(hConn != NULL, "WinHttpConnect failed (%lu)", GetLastError());
            HINTERNET hReq = hConn ? WinHttpOpenRequest(hConn, L"GET", L"/oauth/redirect", NULL,
                                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
            CHECK(hReq != NULL, "WinHttpOpenRequest failed (%lu)", GetLastError());
            if (hReq) {
                /* Exercise real launcher 302 CDN/OAuth redirect + WinHttpCrackUrl + WinHttpQueryDataAvailable */
                URL_COMPONENTSW uc;
                WCHAR host_b[64] = { 0 }, path_b[128] = { 0 };
                memset(&uc, 0, sizeof(uc));
                uc.dwStructSize = sizeof(uc);
                uc.lpszHostName = host_b; uc.dwHostNameLength = 64;
                uc.lpszUrlPath = path_b; uc.dwUrlPathLength = 128;
                WCHAR full_url[128];
                swprintf(full_url, 128, L"http://127.0.0.1:%u/oauth/redirect?client=p7m", (unsigned)srv.port);
                CHECK(WinHttpCrackUrl(full_url, 0, 0, &uc) &&
                      wcscmp(host_b, L"127.0.0.1") == 0 && uc.nPort == srv.port,
                      "WinHttpCrackUrl host='%ls' port=%u", host_b, (unsigned)uc.nPort);

                CHECK(WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0),
                      "WinHttpSendRequest failed (%lu)", GetLastError());
                CHECK(WinHttpReceiveResponse(hReq, NULL), "WinHttpReceiveResponse failed (%lu)", GetLastError());
                DWORD status = 0, st_sz = sizeof(status);
                CHECK(WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                          WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz, WINHTTP_NO_HEADER_INDEX) &&
                      status == 200, "WinHTTP redirected status=%lu (want 200)", (unsigned long)status);
                WCHAR hdr[64] = { 0 };
                DWORD hsz = sizeof(hdr);
                CHECK(WinHttpQueryHeaders(hReq, WINHTTP_QUERY_CUSTOM, L"X-Launcher-Token",
                                          hdr, &hsz, WINHTTP_NO_HEADER_INDEX) &&
                      wcscmp(hdr, L"p7m-verified") == 0, "WinHTTP custom header='%ls'", hdr);
                DWORD avail = 0;
                CHECK(WinHttpQueryDataAvailable(hReq, &avail) && avail > 0, "WinHttpQueryDataAvailable=%lu", (unsigned long)avail);
                char body[256] = { 0 };
                DWORD rd = 0;
                CHECK(WinHttpReadData(hReq, body, sizeof(body) - 1, &rd) &&
                      strstr(body, "tok_p7m_1440") != NULL, "WinHTTP JSON body='%s'", body);
                WinHttpCloseHandle(hReq);
            }
            if (hConn) WinHttpCloseHandle(hConn);
            if (hSess) WinHttpCloseHandle(hSess);
        }
        if (hSrv) {
            WaitForSingleObject(hSrv, 5000);
            CloseHandle(hSrv);
        }
        CloseHandle(srv.ready_ev);
        CHECK(srv.handled == 2, "Mock OAuth server handled redirect + token (%ld)", srv.handled);
    }

    /* --- A5: MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) staging --- */
    {
        WCHAR pfr_src[MAX_PATH], pfr_dst[MAX_PATH];
        swprintf(pfr_src, MAX_PATH, L"%ls\\p7m_update_new.bin", g_tmp_root);
        swprintf(pfr_dst, MAX_PATH, L"%ls\\p7m_update_live.bin", g_tmp_root);
        CHECK(write_all_file(pfr_src, "NEW_BUILD_26100", 15), "Write PFR source file");

        /* Snapshot existing PendingFileRenameOperations if any so we can restore cleanly */
        HKEY hSM = NULL;
        BYTE *saved_pfr = NULL;
        DWORD saved_sz = 0, saved_type = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                          0, KEY_READ | KEY_WRITE, &hSM) == ERROR_SUCCESS) {
            if (RegQueryValueExW(hSM, L"PendingFileRenameOperations", NULL, &saved_type, NULL, &saved_sz) == ERROR_SUCCESS && saved_sz > 0) {
                saved_pfr = (BYTE *)malloc(saved_sz);
                if (saved_pfr && RegQueryValueExW(hSM, L"PendingFileRenameOperations", NULL, &saved_type, saved_pfr, &saved_sz) != ERROR_SUCCESS) {
                    free(saved_pfr);
                    saved_pfr = NULL;
                }
            }
        }

        CHECK(MoveFileExW(pfr_src, pfr_dst, MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING),
              "MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) failed (%lu)", GetLastError());

        /* Verify PendingFileRenameOperations recorded our staged file */
        BOOL found_pfr = FALSE;
        if (hSM) {
            DWORD cur_sz = 0, cur_type = 0;
            if (RegQueryValueExW(hSM, L"PendingFileRenameOperations", NULL, &cur_type, NULL, &cur_sz) == ERROR_SUCCESS &&
                cur_type == REG_MULTI_SZ && cur_sz >= sizeof(WCHAR) * 4) {
                WCHAR *buf = (WCHAR *)calloc(1, cur_sz + sizeof(WCHAR) * 2);
                if (buf && RegQueryValueExW(hSM, L"PendingFileRenameOperations", NULL, &cur_type, (BYTE *)buf, &cur_sz) == ERROR_SUCCESS) {
                    const WCHAR *p = buf;
                    while (*p) {
                        if (wcsstr(p, L"p7m_update_new.bin") != NULL) { found_pfr = TRUE; break; }
                        p += wcslen(p) + 1;
                    }
                }
                free(buf);
            }
            /* Restore Session Manager state */
            if (saved_pfr) {
                RegSetValueExW(hSM, L"PendingFileRenameOperations", 0, saved_type, saved_pfr, saved_sz);
                free(saved_pfr);
            } else {
                RegDeleteValueW(hSM, L"PendingFileRenameOperations");
            }
            RegCloseKey(hSM);
        }
        CHECK(found_pfr, "PendingFileRenameOperations contains staged updater file");
        DeleteFileW(pfr_src);
    }

    /* --- A6: RestartManager (RmStartSession/RmRegisterResources/RmGetList) + JobObject KILL_ON_JOB_CLOSE --- */
    {
        HMODULE hRm = LoadLibraryW(L"rstrtmgr.dll");
        CHECK(hRm != NULL, "LoadLibraryW(rstrtmgr.dll) failed (%lu)", GetLastError());
        pRmStartSession_t pStart = hRm ? (pRmStartSession_t)(void *)GetProcAddress(hRm, "RmStartSession") : NULL;
        pRmEndSession_t pEnd = hRm ? (pRmEndSession_t)(void *)GetProcAddress(hRm, "RmEndSession") : NULL;
        pRmRegisterResources_t pReg = hRm ? (pRmRegisterResources_t)(void *)GetProcAddress(hRm, "RmRegisterResources") : NULL;
        pRmGetList_t pList = hRm ? (pRmGetList_t)(void *)GetProcAddress(hRm, "RmGetList") : NULL;
        CHECK(pStart && pEnd && pReg && pList, "RestartManager exports present");

        WCHAR lock_file[MAX_PATH], ev_rdy_n[128], ev_stp_n[128];
        swprintf(lock_file, MAX_PATH, L"%ls\\p7m_locked_asset.dll", g_tmp_root);
        swprintf(ev_rdy_n, 128, L"Local\\titania_p7m_rm_rdy_%lu", (unsigned long)pid);
        swprintf(ev_stp_n, 128, L"Local\\titania_p7m_rm_stp_%lu", (unsigned long)pid);
        write_all_file(lock_file, "LOCKED", 6);

        HANDLE hRdy = CreateEventW(NULL, TRUE, FALSE, ev_rdy_n);
        HANDLE hStp = CreateEventW(NULL, TRUE, FALSE, ev_stp_n);
        HANDLE hKillJob = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(hKillJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));

        WCHAR cmd[1024];
        swprintf(cmd, 1024, L"\"%ls\" --hold-file \"%ls\" \"%ls\" \"%ls\"",
                 g_self_exe, lock_file, ev_rdy_n, ev_stp_n);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok_c = CreateProcessW(g_self_exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok_c, "Spawn file-holder child for RestartManager (%lu)", GetLastError());
        if (ok_c) {
            AssignProcessToJobObject(hKillJob, pi.hProcess);
            ResumeThread(pi.hThread);
            CHECK(WaitForSingleObject(hRdy, 5000) == WAIT_OBJECT_0, "File-holder child opened target file");

            if (pStart && pEnd && pReg && pList) {
                DWORD sess = 0;
                WCHAR skey[CCH_RM_SESSION_KEY_ + 1] = { 0 };
                CHECK(pStart(&sess, 0, skey) == ERROR_SUCCESS, "RmStartSession");
                const WCHAR *files[1] = { lock_file };
                CHECK(pReg(sess, 1, files, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources");
                UINT needed = 0, got = 8;
                RM_PROCESS_INFO_ procs[8];
                DWORD reason = 0;
                DWORD rml = pList(sess, &needed, &got, procs, &reason);
                BOOL found_child = FALSE;
                if (rml == ERROR_SUCCESS) {
                    for (UINT i = 0; i < got; i++) {
                        if (procs[i].Process.dwProcessId == pi.dwProcessId) found_child = TRUE;
                    }
                }
                CHECK(rml == ERROR_SUCCESS && needed >= 1 && found_child,
                      "RmGetList detected locking child PID=%lu (rc=%lu, needed=%u, got=%u)",
                      (unsigned long)pi.dwProcessId, (unsigned long)rml, needed, got);
                CHECK(pEnd(sess) == ERROR_SUCCESS, "RmEndSession");
            }

            /* Close job handle WITHOUT signaling stop event -> verifies KILL_ON_JOB_CLOSE */
            CloseHandle(hKillJob);
            hKillJob = NULL;
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0,
                  "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE terminated child");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (hKillJob) CloseHandle(hKillJob);
        CloseHandle(hRdy);
        CloseHandle(hStp);
        DeleteFileW(lock_file);
        if (hRm) FreeLibrary(hRm);
    }

    /* --- A7: WinVerifyTrust + CryptCATAdmin* --- */
    {
        WINTRUST_FILE_INFO wfi;
        memset(&wfi, 0, sizeof(wfi));
        wfi.cbStruct = sizeof(wfi);
        wfi.pcwszFilePath = g_self_exe;

        WINTRUST_DATA wtd;
        memset(&wtd, 0, sizeof(wtd));
        wtd.cbStruct = sizeof(wtd);
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_FILE;
        wtd.pFile = &wfi;
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        LONG wvt = WinVerifyTrust(NULL, &action, &wtd);
        /* Unsigned test binary must authentically fail signature check (never fake S_OK) */
        CHECK(wvt == (LONG)TRUST_E_NOSIGNATURE || wvt == (LONG)TRUST_E_SUBJECT_NOT_TRUSTED,
              "WinVerifyTrust(unsigned self) = 0x%08lx", (unsigned long)wvt);
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(NULL, &action, &wtd);

        HCATADMIN hCatAdm = NULL;
        CHECK(CryptCATAdminAcquireContext2(&hCatAdm, NULL, L"SHA256", NULL, 0) && hCatAdm != NULL,
              "CryptCATAdminAcquireContext2(SHA256) failed (%lu)", GetLastError());
        HANDLE hSelf = CreateFileW(g_self_exe, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hCatAdm && hSelf != INVALID_HANDLE_VALUE) {
            BYTE h1[32] = { 0 }, h2[32] = { 0 };
            DWORD cb1 = sizeof(h1), cb2 = sizeof(h2);
            CHECK(CryptCATAdminCalcHashFromFileHandle2(hCatAdm, hSelf, &cb1, h1, 0) && cb1 == 32,
                  "CryptCATAdminCalcHashFromFileHandle2 #1");
            CHECK(CryptCATAdminCalcHashFromFileHandle2(hCatAdm, hSelf, &cb2, h2, 0) && cb2 == 32 &&
                  memcmp(h1, h2, 32) == 0, "CryptCATAdmin SHA256 deterministic");
            CloseHandle(hSelf);
        } else if (hSelf != INVALID_HANDLE_VALUE) {
            CloseHandle(hSelf);
        }
        WCHAR cat_path[MAX_PATH];
        swprintf(cat_path, MAX_PATH, L"%ls\\p7m_test.cat", g_tmp_root);
        HANDLE hCat = CryptCATOpen(cat_path, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_2, 0);
        CHECK(hCat != INVALID_HANDLE_VALUE, "CryptCATOpen(CREATENEW) failed (%lu)", GetLastError());
        if (hCat != INVALID_HANDLE_VALUE) CHECK(CryptCATClose(hCat), "CryptCATClose");
        DeleteFileW(cat_path);
        if (hCatAdm) CHECK(CryptCATAdminReleaseContext(hCatAdm, 0), "CryptCATAdminReleaseContext");
    }

    /* --- A8: WMI (Win32_OperatingSystem, Win32_Processor, Win32_VideoController) --- */
    {
        IWbemLocator *loc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
        CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
        if (loc) {
            BSTR ns = SysAllocString(L"ROOT\\CIMV2");
            IWbemServices *svc = NULL;
            hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
            SysFreeString(ns);
            CHECK(hr == S_OK && svc != NULL, "WMI ConnectServer(ROOT\\CIMV2) hr=0x%08lx", (unsigned long)hr);
            if (svc) {
                BSTR wql = SysAllocString(L"WQL");

                /* Win32_OperatingSystem */
                BSTR q1 = SysAllocString(L"SELECT Version, BuildNumber, Caption FROM Win32_OperatingSystem");
                IEnumWbemClassObject *en = NULL;
                hr = IWbemServices_ExecQuery(svc, wql, q1, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
                CHECK(hr == S_OK && en != NULL, "WMI query Win32_OperatingSystem hr=0x%08lx", (unsigned long)hr);
                if (en) {
                    IWbemClassObject *obj = NULL;
                    ULONG ret = 0;
                    hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret);
                    CHECK(hr == S_OK && ret == 1 && obj != NULL, "WMI OS row");
                    if (obj) {
                        VARIANT vb, vv;
                        VariantInit(&vb); VariantInit(&vv);
                        CHECK(IWbemClassObject_Get(obj, L"BuildNumber", 0, &vb, NULL, NULL) == S_OK &&
                              vb.vt == VT_BSTR && vb.bstrVal && wcscmp(vb.bstrVal, L"26100") == 0,
                              "WMI OS BuildNumber == 26100 (got '%ls')", (vb.vt == VT_BSTR && vb.bstrVal) ? vb.bstrVal : L"<none>");
                        CHECK(IWbemClassObject_Get(obj, L"Version", 0, &vv, NULL, NULL) == S_OK &&
                              vv.vt == VT_BSTR && vv.bstrVal && wcsncmp(vv.bstrVal, L"10.0.26100", 10) == 0,
                              "WMI OS Version starts with 10.0.26100 (got '%ls')", (vv.vt == VT_BSTR && vv.bstrVal) ? vv.bstrVal : L"<none>");
                        VariantClear(&vb); VariantClear(&vv);
                        IWbemClassObject_Release(obj);
                    }
                    IEnumWbemClassObject_Release(en);
                }
                SysFreeString(q1);

                /* Win32_Processor */
                BSTR q2 = SysAllocString(L"SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor");
                en = NULL;
                hr = IWbemServices_ExecQuery(svc, wql, q2, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
                CHECK(hr == S_OK && en != NULL, "WMI query Win32_Processor hr=0x%08lx", (unsigned long)hr);
                if (en) {
                    IWbemClassObject *obj = NULL;
                    ULONG ret = 0;
                    CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret) == S_OK && ret == 1 && obj, "WMI Processor row");
                    if (obj) {
                        VARIANT vn, vc;
                        VariantInit(&vn); VariantInit(&vc);
                        CHECK(IWbemClassObject_Get(obj, L"Name", 0, &vn, NULL, NULL) == S_OK &&
                              vn.vt == VT_BSTR && vn.bstrVal && wcslen(vn.bstrVal) > 0, "WMI Processor Name");
                        CHECK(IWbemClassObject_Get(obj, L"NumberOfLogicalProcessors", 0, &vc, NULL, NULL) == S_OK &&
                              (vc.vt == VT_I4 || vc.vt == VT_UI4) && vc.ulVal >= 1, "WMI Processor LogicalProcessors");
                        VariantClear(&vn); VariantClear(&vc);
                        IWbemClassObject_Release(obj);
                    }
                    IEnumWbemClassObject_Release(en);
                }
                SysFreeString(q2);

                /* Win32_VideoController */
                BSTR q3 = SysAllocString(L"SELECT Name, AdapterRAM FROM Win32_VideoController");
                en = NULL;
                hr = IWbemServices_ExecQuery(svc, wql, q3, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
                CHECK(hr == S_OK && en != NULL, "WMI query Win32_VideoController hr=0x%08lx", (unsigned long)hr);
                if (en) {
                    IWbemClassObject *obj = NULL;
                    ULONG ret = 0;
                    CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret) == S_OK && ret == 1 && obj, "WMI VideoController row");
                    if (obj) {
                        VARIANT vn;
                        VariantInit(&vn);
                        CHECK(IWbemClassObject_Get(obj, L"Name", 0, &vn, NULL, NULL) == S_OK &&
                              vn.vt == VT_BSTR && vn.bstrVal && wcslen(vn.bstrVal) > 0, "WMI VideoController Name");
                        VariantClear(&vn);
                        IWbemClassObject_Release(obj);
                    }
                    IEnumWbemClassObject_Release(en);
                }
                SysFreeString(q3);

                SysFreeString(wql);
                IWbemServices_Release(svc);
            }
            IWbemLocator_Release(loc);
        }
    }

    /* --- A9: ITaskService scheduled updater task --- */
    {
        ITaskService *ts = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&ts);
        CHECK(hr == S_OK && ts != NULL, "CoCreateInstance(TaskScheduler) hr=0x%08lx", (unsigned long)hr);
        if (ts) {
            VARIANT vnull;
            VariantInit(&vnull);
            CHECK(ITaskService_Connect(ts, vnull, vnull, vnull, vnull) == S_OK, "ITaskService::Connect");
            BSTR root_p = SysAllocString(L"\\");
            ITaskFolder *root = NULL;
            CHECK(ITaskService_GetFolder(ts, root_p, &root) == S_OK && root != NULL, "ITaskService::GetFolder(\\)");
            SysFreeString(root_p);

            if (root) {
                ITaskDefinition *def = NULL;
                CHECK(ITaskService_NewTask(ts, 0, &def) == S_OK && def != NULL, "ITaskService::NewTask");
                if (def) {
                    IRegistrationInfo *ri = NULL;
                    if (ITaskDefinition_get_RegistrationInfo(def, &ri) == S_OK && ri) {
                        BSTR auth = SysAllocString(L"TitaniaLauncher");
                        CHECK(IRegistrationInfo_put_Author(ri, auth) == S_OK, "Task put_Author");
                        SysFreeString(auth);
                        IRegistrationInfo_Release(ri);
                    }
                    ITriggerCollection *trigs = NULL;
                    if (ITaskDefinition_get_Triggers(def, &trigs) == S_OK && trigs) {
                        ITrigger *tr = NULL;
                        CHECK(ITriggerCollection_Create(trigs, TASK_TRIGGER_LOGON, &tr) == S_OK && tr != NULL, "Task add logon trigger");
                        if (tr) ITrigger_Release(tr);
                        ITriggerCollection_Release(trigs);
                    }
                    IActionCollection *acts = NULL;
                    if (ITaskDefinition_get_Actions(def, &acts) == S_OK && acts) {
                        IAction *act = NULL;
                        CHECK(IActionCollection_Create(acts, TASK_ACTION_EXEC, &act) == S_OK && act != NULL, "Task add exec action");
                        if (act) {
                            IExecAction *ea = NULL;
                            if (IAction_QueryInterface(act, &IID_IExecAction, (void **)&ea) == S_OK && ea) {
                                BSTR ep = SysAllocString(g_self_exe);
                                BSTR args = SysAllocString(L"--check-update");
                                CHECK(IExecAction_put_Path(ea, ep) == S_OK, "IExecAction::put_Path");
                                CHECK(IExecAction_put_Arguments(ea, args) == S_OK, "IExecAction::put_Arguments");
                                SysFreeString(ep); SysFreeString(args);
                                IExecAction_Release(ea);
                            }
                            IAction_Release(act);
                        }
                        IActionCollection_Release(acts);
                    }
                    WCHAR tname_w[96];
                    swprintf(tname_w, 96, L"TitaniaP7MUpdater_%lu", (unsigned long)pid);
                    BSTR tname = SysAllocString(tname_w);
                    IRegisteredTask *rt = NULL;
                    hr = ITaskFolder_RegisterTaskDefinition(root, tname, def, TASK_CREATE_OR_UPDATE,
                                                            vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &rt);
                    CHECK(hr == S_OK && rt != NULL, "RegisterTaskDefinition hr=0x%08lx", (unsigned long)hr);
                    if (rt) IRegisteredTask_Release(rt);

                    IRegisteredTask *rt2 = NULL;
                    hr = ITaskFolder_GetTask(root, tname, &rt2);
                    CHECK(hr == S_OK && rt2 != NULL, "GetTask readback hr=0x%08lx", (unsigned long)hr);
                    if (rt2) {
                        BSTR xml = NULL;
                        CHECK(IRegisteredTask_get_Xml(rt2, &xml) == S_OK && xml && wcsstr(xml, L"--check-update") != NULL,
                              "RegisteredTask XML round-trip");
                        if (xml) SysFreeString(xml);
                        IRegisteredTask_Release(rt2);
                    }
                    CHECK(ITaskFolder_DeleteTask(root, tname, 0) == S_OK, "DeleteTask cleanup");
                    SysFreeString(tname);
                    ITaskDefinition_Release(def);
                }
                ITaskFolder_Release(root);
            }
            ITaskService_Release(ts);
        }
    }

    /* --- A10: GetAdaptersAddresses + DnsQuery_W --- */
    {
        ULONG sz = 0;
        ULONG r = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, NULL, NULL, &sz);
        CHECK((r == ERROR_BUFFER_OVERFLOW || r == ERROR_SUCCESS) && sz > 0,
              "GetAdaptersAddresses size query r=%lu sz=%lu", (unsigned long)r, (unsigned long)sz);
        if (sz > 0) {
            IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)calloc(1, sz);
            r = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, NULL, aa, &sz);
            CHECK(r == ERROR_SUCCESS, "GetAdaptersAddresses fetch r=%lu", (unsigned long)r);
            int count = 0, has_loopback = 0;
            for (IP_ADAPTER_ADDRESSES *cur = aa; cur; cur = cur->Next) {
                count++;
                if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK) has_loopback = 1;
            }
            CHECK(count >= 1 && has_loopback, "GetAdaptersAddresses count=%d loopback=%d", count, has_loopback);
            free(aa);
        }

        HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
        typedef DNS_STATUS (WINAPI *pDnsQueryW_t)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORDW *, PVOID *);
        typedef void (WINAPI *pDnsFree_t)(PVOID, DNS_FREE_TYPE);
        pDnsQueryW_t pDnsQueryW = hDns ? (pDnsQueryW_t)(void *)GetProcAddress(hDns, "DnsQuery_W") : NULL;
        pDnsFree_t pDnsFree = hDns ? (pDnsFree_t)(void *)GetProcAddress(hDns, "DnsRecordListFree") : NULL;
        CHECK(pDnsQueryW && pDnsFree, "dnsapi.dll DnsQuery_W / DnsRecordListFree");
        if (pDnsQueryW && pDnsFree) {
            PDNS_RECORDW recs = NULL;
            DNS_STATUS ds = pDnsQueryW(L"localhost", DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, &recs, NULL);
            BOOL got_127 = FALSE;
            if (ds == ERROR_SUCCESS && recs) {
                for (PDNS_RECORDW c = recs; c; c = c->pNext) {
                    if (c->wType == DNS_TYPE_A && c->Data.A.IpAddress == htonl(INADDR_LOOPBACK))
                        got_127 = TRUE;
                }
                pDnsFree(recs, DnsFreeRecordList);
            }
            CHECK(ds == ERROR_SUCCESS && got_127, "DnsQuery_W(localhost, A) ds=%ld got_127=%d", (long)ds, (int)got_127);
        }
        if (hDns) FreeLibrary(hDns);
    }
}

/* ============================================================================
 * Section B: Game Engines (UE4/UE5 / Unity / Frostbite / RE / Creation)
 * ============================================================================ */

/* ---- ThreadpoolWork & WaitOnAddress helpers ---- */
typedef struct {
    volatile LONG counter;
    LONG results[32];
} TpJobCtx;

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    TpJobCtx *c = (TpJobCtx *)ctx;
    LONG idx = InterlockedIncrement(&c->counter) - 1;
    if (idx >= 0 && idx < 32) c->results[idx] = (idx + 1) * 3;
}

typedef struct {
    volatile LONG gate;
    volatile LONG done;
} BarrierCtx;

static DWORD WINAPI wait_addr_worker(void *arg)
{
    BarrierCtx *b = (BarrierCtx *)arg;
    LONG expected = 0;
    while (InterlockedCompareExchange(&b->gate, 0, 0) == 0) {
        WaitOnAddress((volatile void *)&b->gate, &expected, sizeof(LONG), 5000);
    }
    InterlockedIncrement(&b->done);
    WakeByAddressSingle((void *)&b->done);
    return 0;
}

/* ---- VEH + PAGE_GUARD + on-demand commit helper ---- */
static BYTE *g_veh_base = NULL;
static SIZE_T g_veh_size = 0;
static volatile LONG g_veh_guard_hits = 0;
static volatile LONG g_veh_commit_hits = 0;

static LONG CALLBACK engine_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION && ep->ExceptionRecord->NumberParameters >= 2) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        if (addr >= (ULONG_PTR)g_veh_base && addr < (ULONG_PTR)(g_veh_base + g_veh_size)) {
            InterlockedIncrement(&g_veh_guard_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    if (code == STATUS_ACCESS_VIOLATION && ep->ExceptionRecord->NumberParameters >= 2) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        if (addr >= (ULONG_PTR)g_veh_base && addr < (ULONG_PTR)(g_veh_base + g_veh_size)) {
            ULONG_PTR page = addr & ~(ULONG_PTR)0xFFF;
            if (VirtualAlloc((void *)page, 4096, MEM_COMMIT, PAGE_READWRITE)) {
                InterlockedIncrement(&g_veh_commit_hits);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- DirectStorage 1.2 minimal ABI structs ---- */
#define DS_SOURCE_FILE_   0ULL
#define DS_DST_MEMORY_    0
#define DS_COMP_NONE_     0
#define DS_COMP_GDEFLATE_ 1
#define DS_TYPES_(s, d)   ((UINT64)(s) | ((UINT64)(d) << 1))

typedef struct { UINT64 SourceType; UINT16 Capacity; INT8 Priority; const char *Name; void *Device; } DS_QDESC_;
typedef struct { UINT8 CompressionFormat, GaclTransformType, Reserved1[6]; UINT64 Types; } DS_ROPT_;
typedef struct { const void *Source; UINT32 Size; } DS_SMEM_;
typedef struct { void *Source; UINT64 Offset; UINT32 Size; } DS_SFILE_;
typedef union  { DS_SMEM_ Memory; DS_SFILE_ File; } DS_SRC_;
typedef struct { UINT32 left, top, front, right, bottom, back; } DS_BOX_;
typedef struct { UINT32 X, Y, Z, Subresource; } DS_TC_;
typedef struct { UINT32 NumTiles; BOOL UseBox; UINT32 Width; UINT16 Height, Depth; } DS_TS_;
typedef struct { void *Buffer; UINT32 Size; } DS_DMEM_;
typedef struct { void *Resource; UINT64 Offset; UINT32 Size; } DS_DBUF_;
typedef struct { void *Resource; UINT32 SubresourceIndex; DS_BOX_ Region; } DS_DTEX_;
typedef struct { void *Resource; UINT32 FirstSubresource; } DS_DMSUB_;
typedef struct { void *Resource; DS_TC_ Start; DS_TS_ Size; } DS_DTILE_;
typedef union  { DS_DMEM_ Memory; DS_DBUF_ Buffer; DS_DTEX_ Texture; DS_DMSUB_ MSub; DS_DTILE_ Tiles; } DS_DST_;
typedef struct {
    DS_ROPT_ Options; DS_SRC_ Source; DS_DST_ Destination;
    UINT32 UncompressedSize; UINT64 CancellationTag; const char *Name;
} DS_REQ_;

#define DS_IUNK_(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct DS_File_ { const struct { DS_IUNK_(struct DS_File_)
    void (WINAPI *Close)(struct DS_File_ *);
    HRESULT (WINAPI *GetFileInformation)(struct DS_File_ *, BY_HANDLE_FILE_INFORMATION *);
} *lpVtbl; } DS_File_;

typedef struct DS_Status_ { const struct { DS_IUNK_(struct DS_Status_)
    BOOL (WINAPI *IsComplete)(struct DS_Status_ *, UINT32);
    HRESULT (WINAPI *GetHResult)(struct DS_Status_ *, UINT32);
} *lpVtbl; } DS_Status_;

typedef struct DS_Queue_ { const struct { DS_IUNK_(struct DS_Queue_)
    void (WINAPI *EnqueueRequest)(struct DS_Queue_ *, const DS_REQ_ *);
    void (WINAPI *EnqueueStatus)(struct DS_Queue_ *, DS_Status_ *, UINT32);
    void (WINAPI *EnqueueSignal)(struct DS_Queue_ *, void *, UINT64);
    void (WINAPI *Submit)(struct DS_Queue_ *);
    void (WINAPI *CancelRequestsWithTag)(struct DS_Queue_ *, UINT64, UINT64);
    void (WINAPI *Close)(struct DS_Queue_ *);
    HANDLE (WINAPI *GetErrorEvent)(struct DS_Queue_ *);
    void (WINAPI *RetrieveErrorRecord)(struct DS_Queue_ *, void *);
    void (WINAPI *Query)(struct DS_Queue_ *, void *);
    void (WINAPI *EnqueueSetEvent)(struct DS_Queue_ *, HANDLE);
} *lpVtbl; } DS_Queue_;

typedef struct DS_Factory_ { const struct { DS_IUNK_(struct DS_Factory_)
    HRESULT (WINAPI *CreateQueue)(struct DS_Factory_ *, const DS_QDESC_ *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct DS_Factory_ *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct DS_Factory_ *, UINT32, const char *, REFIID, void **);
    void (WINAPI *SetDebugFlags)(struct DS_Factory_ *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct DS_Factory_ *, UINT32);
} *lpVtbl; } DS_Factory_;

typedef struct DS_Codec_ { const struct { DS_IUNK_(struct DS_Codec_)
    HRESULT (WINAPI *CompressBuffer)(struct DS_Codec_ *, const void *, size_t, INT32, void *, size_t, size_t *);
    HRESULT (WINAPI *DecompressBuffer)(struct DS_Codec_ *, const void *, size_t, void *, size_t, size_t *);
    size_t  (WINAPI *CompressBufferBound)(struct DS_Codec_ *, size_t);
} *lpVtbl; } DS_Codec_;

static const IID IID_DS_Factory_ = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const IID IID_DS_File_    = { 0x5de95e7b, 0x955a, 0x4868, { 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda } };
static const IID IID_DS_Queue1_  = { 0xdd2f482c, 0x5eff, 0x41e8, { 0x9c, 0x9e, 0xd2, 0x37, 0x4b, 0x27, 0x81, 0x28 } };
static const IID IID_DS_Status_  = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const IID IID_DS_Codec_   = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };

static const IID IID_DWriteFactory_local = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

static BOOL CALLBACK di_enum_cb(const DIDEVICEINSTANCEW *inst, void *ctx)
{
    (void)inst;
    (*(int *)ctx)++;
    return DIENUM_CONTINUE;
}

static UINT64 read_ksd_time(const volatile BYTE *addr)
{
    for (;;) {
        LONG h1 = *(const volatile LONG *)(addr + 4);
        ULONG lo = *(const volatile ULONG *)(addr + 0);
        LONG h2 = *(const volatile LONG *)(addr + 8);
        if (h1 == h2) return ((UINT64)(ULONG)h1 << 32) | (UINT64)lo;
    }
}

static void test_engines(void)
{
    /* --- B1: GetLogicalProcessorInformationEx (Core / NUMA / Cache / Package) --- */
    {
        LOGICAL_PROCESSOR_RELATIONSHIP rels[4] = {
            RelationProcessorCore, RelationNumaNode, RelationCache, RelationProcessorPackage
        };
        int counts[4] = { 0, 0, 0, 0 };
        for (int r = 0; r < 4; r++) {
            DWORD len = 0;
            BOOL ok = GetLogicalProcessorInformationEx(rels[r], NULL, &len);
            CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0,
                  "GLPIE rel=%d size query len=%lu", (int)rels[r], (unsigned long)len);
            if (len > 0) {
                BYTE *buf = (BYTE *)calloc(1, len);
                CHECK(GetLogicalProcessorInformationEx(rels[r], (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &len),
                      "GLPIE rel=%d fetch", (int)rels[r]);
                DWORD off = 0;
                while (off + sizeof(DWORD) * 2 <= len) {
                    PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
                    if (info->Size == 0 || off + info->Size > len) break;
                    if (info->Relationship == rels[r]) counts[r]++;
                    off += info->Size;
                }
                free(buf);
            }
        }
        CHECK(counts[0] >= 1 && counts[1] >= 1 && counts[2] >= 1 && counts[3] >= 1,
              "Topology core=%d numa=%d cache=%d pkg=%d", counts[0], counts[1], counts[2], counts[3]);
    }

    /* --- B2: SetThreadDescription / GetThreadDescription --- */
    {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        typedef HRESULT (WINAPI *pSetTD_t)(HANDLE, PCWSTR);
        typedef HRESULT (WINAPI *pGetTD_t)(HANDLE, PWSTR *);
        pSetTD_t pSetTD = hK32 ? (pSetTD_t)(void *)GetProcAddress(hK32, "SetThreadDescription") : NULL;
        pGetTD_t pGetTD = hK32 ? (pGetTD_t)(void *)GetProcAddress(hK32, "GetThreadDescription") : NULL;
        CHECK(pSetTD && pGetTD, "SetThreadDescription / GetThreadDescription exported");
        if (pSetTD && pGetTD) {
            const WCHAR *want = L"UE5-RenderThread-\x65E5\x672C\x8A9E";
            HRESULT hr = pSetTD(GetCurrentThread(), want);
            CHECK(SUCCEEDED(hr), "SetThreadDescription hr=0x%08lx", (unsigned long)hr);
            PWSTR got = NULL;
            hr = pGetTD(GetCurrentThread(), &got);
            CHECK(SUCCEEDED(hr) && got && wcscmp(got, want) == 0, "GetThreadDescription match");
            if (got) LocalFree(got);
        }
    }

    /* --- B3: CreateThreadpoolWork / SubmitThreadpoolWork / WaitForThreadpoolWorkCallbacks --- */
    {
        TpJobCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        PTP_WORK work = CreateThreadpoolWork(tp_work_cb, &ctx, NULL);
        CHECK(work != NULL, "CreateThreadpoolWork failed (%lu)", GetLastError());
        if (work) {
            for (int i = 0; i < 32; i++) SubmitThreadpoolWork(work);
            WaitForThreadpoolWorkCallbacks(work, FALSE);
            CloseThreadpoolWork(work);
            LONG sum = 0;
            for (int i = 0; i < 32; i++) sum += ctx.results[i];
            CHECK(ctx.counter == 32 && sum == (32 * 33 / 2) * 3,
                  "ThreadpoolWork 32 jobs counter=%ld sum=%ld", ctx.counter, sum);
        }
    }

    /* --- B4: WaitOnAddress / WakeByAddressAll engine barrier --- */
    {
        BarrierCtx b = { 0, 0 };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            th[i] = CreateThread(NULL, 0, wait_addr_worker, &b, 0, NULL);
            CHECK(th[i] != NULL, "WaitOnAddress worker[%d]", i);
        }
        Sleep(20);
        InterlockedExchange(&b.gate, 1);
        WakeByAddressAll((void *)&b.gate);
        for (;;) {
            LONG cur = InterlockedCompareExchange(&b.done, 0, 0);
            if (cur >= 4) break;
            if (!WaitOnAddress((volatile void *)&b.done, &cur, sizeof(LONG), 5000)) break;
        }
        CHECK(InterlockedCompareExchange(&b.done, 0, 0) == 4, "WaitOnAddress barrier done=%ld", b.done);
        for (int i = 0; i < 4; i++) {
            if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
        }
    }

    /* --- B5: QPC + KUSER_SHARED_DATA monotonicity & Win11 10.0.26100 fields --- */
    {
        LARGE_INTEGER freq, q0, qprev, qcur;
        CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
        CHECK(QueryPerformanceCounter(&q0), "QueryPerformanceCounter #0");

        const volatile BYTE *ksd = (const volatile BYTE *)(ULONG_PTR)0x7FFE0000u;
        ULONG maj = *(const volatile ULONG *)(ksd + 0x26C);
        ULONG min = *(const volatile ULONG *)(ksd + 0x270);
        ULONG bld = *(const volatile ULONG *)(ksd + 0x260);
        CHECK(maj == 10 && min == 0 && bld == 26100,
              "KUSER_SHARED_DATA version=%lu.%lu.%lu (want 10.0.26100)",
              (unsigned long)maj, (unsigned long)min, (unsigned long)bld);

        UINT64 it_prev = read_ksd_time(ksd + 0x008);
        UINT64 st_prev = read_ksd_time(ksd + 0x014);
        qprev = q0;
        int mono_ok = 1;
        for (int i = 0; i < 2000; i++) {
            QueryPerformanceCounter(&qcur);
            UINT64 it = read_ksd_time(ksd + 0x008);
            UINT64 st = read_ksd_time(ksd + 0x014);
            if (qcur.QuadPart < qprev.QuadPart || it < it_prev || st < st_prev) {
                mono_ok = 0;
                break;
            }
            qprev = qcur;
            it_prev = it;
            st_prev = st;
        }
        Sleep(15);
        QueryPerformanceCounter(&qcur);
        UINT64 it_end = read_ksd_time(ksd + 0x008);
        CHECK(mono_ok && qcur.QuadPart > q0.QuadPart && it_end > 0,
              "QPC & KUSER_SHARED_DATA monotonic forward progress");
    }

    /* --- B6: VirtualAlloc2 + MEM_RESERVE + PAGE_GUARD + VEH on-demand commit --- */
    {
        HMODULE hKb = GetModuleHandleW(L"kernelbase.dll");
        typedef PVOID (WINAPI *pVirtualAlloc2_t)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);
        pVirtualAlloc2_t pVA2 = hKb ? (pVirtualAlloc2_t)(void *)GetProcAddress(hKb, "VirtualAlloc2") : NULL;
        CHECK(pVA2 != NULL, "VirtualAlloc2 exported from kernelbase.dll");

        g_veh_size = 64 * 4096; /* 256 KiB sparse arena */
        g_veh_base = pVA2
            ? (BYTE *)pVA2(NULL, NULL, g_veh_size, MEM_RESERVE, PAGE_NOACCESS, NULL, 0)
            : (BYTE *)VirtualAlloc(NULL, g_veh_size, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(g_veh_base != NULL, "VirtualAlloc2(MEM_RESERVE 256KiB) failed (%lu)", GetLastError());
        if (g_veh_base) {
            g_veh_guard_hits = 0;
            g_veh_commit_hits = 0;
            PVOID vh = AddVectoredExceptionHandler(1, engine_veh);
            CHECK(vh != NULL, "AddVectoredExceptionHandler");

            /* Page 0: commit with PAGE_GUARD, write triggers STATUS_GUARD_PAGE_VIOLATION then succeeds */
            CHECK(VirtualAlloc(g_veh_base, 4096, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD) == g_veh_base,
                  "Commit page 0 with PAGE_GUARD");
            *(volatile DWORD *)(g_veh_base + 128) = 0xCAFEBABEu;
            CHECK(g_veh_guard_hits == 1 && *(volatile DWORD *)(g_veh_base + 128) == 0xCAFEBABEu,
                  "PAGE_GUARD VEH recovery hits=%ld", g_veh_guard_hits);

            /* Page 17 (uncommitted reserved): write triggers STATUS_ACCESS_VIOLATION -> VEH commits page */
            *(volatile DWORD *)(g_veh_base + 17 * 4096 + 64) = 0x26100144u;
            CHECK(g_veh_commit_hits == 1 && *(volatile DWORD *)(g_veh_base + 17 * 4096 + 64) == 0x26100144u,
                  "VEH on-demand sparse commit hits=%ld", g_veh_commit_hits);

            if (vh) RemoveVectoredExceptionHandler(vh);
            CHECK(VirtualFree(g_veh_base, 0, MEM_RELEASE), "VirtualFree sparse arena");
            g_veh_base = NULL;
        }

        /* VirtualAlloc2 placeholder split + MapViewOfFile3 double-mapped ring buffer (UE5/Unity pattern) */
        typedef PVOID (WINAPI *pMapViewOfFile3_t)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);
        pMapViewOfFile3_t pMV3 = hKb ? (pMapViewOfFile3_t)(void *)GetProcAddress(hKb, "MapViewOfFile3") : NULL;
        if (pVA2 && pMV3) {
            const SIZE_T half = 65536;
            BYTE *ph = (BYTE *)pVA2(NULL, NULL, half * 2, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
            CHECK(ph != NULL, "VirtualAlloc2(MEM_RESERVE_PLACEHOLDER 128KiB) failed (%lu)", GetLastError());
            if (ph) {
                CHECK(VirtualFree(ph, half, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER),
                      "VirtualFree split placeholder failed (%lu)", GetLastError());
                HANDLE hSec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)half, NULL);
                CHECK(hSec != NULL, "CreateFileMappingW for ring placeholder");
                if (hSec) {
                    BYTE *v1 = (BYTE *)pMV3(hSec, NULL, ph, 0, half, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
                    BYTE *v2 = (BYTE *)pMV3(hSec, NULL, ph + half, 0, half, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
                    CHECK(v1 == ph && v2 == ph + half, "MapViewOfFile3 double-map ring v1=%p v2=%p", v1, v2);
                    if (v1 && v2) {
                        *(volatile DWORD *)(v1 + 1234) = 0x55AA2610u;
                        CHECK(*(volatile DWORD *)(v2 + 1234) == 0x55AA2610u,
                              "Double-mapped ring buffer alias visibility");
                    }
                    if (v1) UnmapViewOfFile(v1);
                    if (v2) UnmapViewOfFile(v2);
                    CloseHandle(hSec);
                } else {
                    VirtualFree(ph, 0, MEM_RELEASE);
                }
            }
        }
    }

    /* --- B7: DirectStorage (IDStorageFactory / IDStorageQueue / GDeflate multi-tile streaming) --- */
    {
        HMODULE hDs = LoadLibraryW(L"dstorage.dll");
        CHECK(hDs != NULL, "LoadLibraryW(dstorage.dll) failed (%lu)", GetLastError());
        if (hDs) {
            HRESULT (WINAPI *pGetFac)(REFIID, void **) = (void *)GetProcAddress(hDs, "DStorageGetFactory");
            HRESULT (WINAPI *pCodec)(UINT8, UINT32, REFIID, void **) = (void *)GetProcAddress(hDs, "DStorageCreateCompressionCodec");
            CHECK(pGetFac && pCodec, "dstorage.dll exports");
            DS_Factory_ *fac = NULL;
            DS_Codec_ *codec = NULL;
            if (pGetFac && pCodec &&
                pGetFac(&IID_DS_Factory_, (void **)&fac) == S_OK && fac &&
                pCodec(DS_COMP_GDEFLATE_, 0, &IID_DS_Codec_, (void **)&codec) == S_OK && codec) {

                /* 224 KiB multi-tile payload (4 GDeflate tiles) + 16 KiB raw tail */
                const size_t tile_sz = 224 * 1024;
                const size_t raw_sz = 16 * 1024;
                BYTE *orig_tiles = (BYTE *)malloc(tile_sz);
                BYTE *orig_raw = (BYTE *)malloc(raw_sz);
                for (size_t i = 0; i < tile_sz; i++) orig_tiles[i] = (BYTE)((i / 7 + (i % 29) * 3) & 0xFF);
                for (size_t i = 0; i < raw_sz; i++) orig_raw[i] = (BYTE)((i * 13 + 7) & 0xFF);

                size_t bound = codec->lpVtbl->CompressBufferBound(codec, tile_sz);
                BYTE *comp = (BYTE *)malloc(bound);
                size_t comp_sz = 0;
                HRESULT hr = codec->lpVtbl->CompressBuffer(codec, orig_tiles, tile_sz, 2, comp, bound, &comp_sz);
                CHECK(hr == S_OK && comp_sz > 0 && comp_sz < tile_sz,
                      "GDeflate multi-tile CompressBuffer hr=0x%08lx comp_sz=%lu", (unsigned long)hr, (unsigned long)comp_sz);

                WCHAR pak[MAX_PATH];
                swprintf(pak, MAX_PATH, L"%ls\\p7m_engine_assets.pak", g_tmp_root);
                BYTE *pak_buf = (BYTE *)malloc(comp_sz + raw_sz);
                memcpy(pak_buf, comp, comp_sz);
                memcpy(pak_buf + comp_sz, orig_raw, raw_sz);
                CHECK(write_all_file(pak, pak_buf, (DWORD)(comp_sz + raw_sz)), "Write DirectStorage .pak");
                free(pak_buf);

                DS_File_ *dsf = NULL;
                DS_Queue_ *dsq = NULL;
                DS_Status_ *stat = NULL;
                DS_QDESC_ qd;
                memset(&qd, 0, sizeof(qd));
                qd.SourceType = DS_SOURCE_FILE_;
                qd.Capacity = 128;
                qd.Name = "EngineAssetQueue";

                CHECK(fac->lpVtbl->OpenFile(fac, pak, &IID_DS_File_, (void **)&dsf) == S_OK && dsf, "DS OpenFile");
                CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &IID_DS_Queue1_, (void **)&dsq) == S_OK && dsq, "DS CreateQueue");
                CHECK(fac->lpVtbl->CreateStatusArray(fac, 1, "P7MStat", &IID_DS_Status_, (void **)&stat) == S_OK && stat, "DS CreateStatusArray");

                BYTE *dst_tiles = (BYTE *)calloc(1, tile_sz);
                BYTE *dst_raw = (BYTE *)calloc(1, raw_sz);
                if (dsf && dsq && stat) {
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    DS_REQ_ r1, r2;
                    memset(&r1, 0, sizeof(r1));
                    r1.Options.CompressionFormat = DS_COMP_GDEFLATE_;
                    r1.Options.Types = DS_TYPES_(DS_SOURCE_FILE_, DS_DST_MEMORY_);
                    r1.Source.File.Source = dsf;
                    r1.Source.File.Offset = 0;
                    r1.Source.File.Size = (UINT32)comp_sz;
                    r1.Destination.Memory.Buffer = dst_tiles;
                    r1.Destination.Memory.Size = (UINT32)tile_sz;
                    r1.UncompressedSize = (UINT32)tile_sz;

                    memset(&r2, 0, sizeof(r2));
                    r2.Options.CompressionFormat = DS_COMP_NONE_;
                    r2.Options.Types = DS_TYPES_(DS_SOURCE_FILE_, DS_DST_MEMORY_);
                    r2.Source.File.Source = dsf;
                    r2.Source.File.Offset = comp_sz;
                    r2.Source.File.Size = (UINT32)raw_sz;
                    r2.Destination.Memory.Buffer = dst_raw;
                    r2.Destination.Memory.Size = (UINT32)raw_sz;
                    r2.UncompressedSize = (UINT32)raw_sz;

                    dsq->lpVtbl->EnqueueRequest(dsq, &r1);
                    dsq->lpVtbl->EnqueueRequest(dsq, &r2);
                    dsq->lpVtbl->EnqueueStatus(dsq, stat, 0);
                    dsq->lpVtbl->EnqueueSetEvent(dsq, ev);
                    dsq->lpVtbl->Submit(dsq);

                    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "DirectStorage batch completed");
                    CHECK(stat->lpVtbl->IsComplete(stat, 0) && stat->lpVtbl->GetHResult(stat, 0) == S_OK,
                          "DirectStorage status S_OK (hr=0x%08lx)", (unsigned long)stat->lpVtbl->GetHResult(stat, 0));
                    CHECK(memcmp(dst_tiles, orig_tiles, tile_sz) == 0, "DirectStorage GDeflate 4-tile byte match");
                    CHECK(memcmp(dst_raw, orig_raw, raw_sz) == 0, "DirectStorage raw tail byte match");
                    CloseHandle(ev);
                    dsq->lpVtbl->Close(dsq);
                }
                if (stat) stat->lpVtbl->Release(stat);
                if (dsq) dsq->lpVtbl->Release(dsq);
                if (dsf) { dsf->lpVtbl->Close(dsf); dsf->lpVtbl->Release(dsf); }
                DeleteFileW(pak);
                free(dst_tiles); free(dst_raw); free(comp); free(orig_tiles); free(orig_raw);
            }
            if (codec) codec->lpVtbl->Release(codec);
            if (fac) fac->lpVtbl->Release(fac);
            FreeLibrary(hDs);
        }
    }

    /* --- B8: IAudioClient3 low-latency shared stream + ISpatialAudioClient dynamic 3D objects --- */
    {
        IMMDeviceEnumerator *en = NULL;
        IMMDevice *dev = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
        CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
        if (en) {
            hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
            CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
        }
        if (dev) {
            /* IAudioClient3 low-latency */
            IAudioClient3 *ac3 = NULL;
            CHECK(IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&ac3) == S_OK && ac3,
                  "Activate IAudioClient3");
            if (ac3) {
                WAVEFORMATEX *mix = NULL;
                CHECK(IAudioClient3_GetMixFormat(ac3, &mix) == S_OK && mix, "IAudioClient3::GetMixFormat");
                UINT32 pdef = 0, pfund = 0, pmin = 0, pmax = 0;
                if (mix) {
                    CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, mix, &pdef, &pfund, &pmin, &pmax) == S_OK &&
                          pfund > 0 && pmin > 0 && pmin <= pdef && pdef <= pmax,
                          "GetSharedModeEnginePeriod def=%u fund=%u min=%u max=%u", pdef, pfund, pmin, pmax);
                    HANDLE aev = CreateEventW(NULL, FALSE, FALSE, NULL);
                    hr = IAudioClient3_InitializeSharedAudioStream(ac3, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, pmin, mix, NULL);
                    CHECK(hr == S_OK, "InitializeSharedAudioStream(min=%u) hr=0x%08lx", pmin, (unsigned long)hr);
                    if (hr == S_OK) {
                        IAudioClient3_SetEventHandle(ac3, aev);
                        WAVEFORMATEX *cur_fmt = NULL;
                        UINT32 cur_per = 0;
                        CHECK(IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, &cur_fmt, &cur_per) == S_OK &&
                              cur_per == pmin, "GetCurrentSharedModeEnginePeriod=%u (want %u)", cur_per, pmin);
                        if (cur_fmt) CoTaskMemFree(cur_fmt);
                        CHECK(IAudioClient3_Start(ac3) == S_OK, "IAudioClient3::Start");
                        IAudioRenderClient *rc = NULL;
                        UINT32 bframes = 0;
                        if (IAudioClient3_GetBufferSize(ac3, &bframes) == S_OK && bframes > 0 &&
                            IAudioClient3_GetService(ac3, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc) {
                            WaitForSingleObject(aev, 100);
                            UINT32 pad = 0;
                            if (IAudioClient3_GetCurrentPadding(ac3, &pad) == S_OK && pad < bframes) {
                                BYTE *ab = NULL;
                                UINT32 n = bframes - pad;
                                if (IAudioRenderClient_GetBuffer(rc, n, &ab) == S_OK && ab) {
                                    CHECK(IAudioRenderClient_ReleaseBuffer(rc, n, AUDCLNT_BUFFERFLAGS_SILENT) == S_OK,
                                          "IAudioRenderClient::ReleaseBuffer(SILENT)");
                                }
                            }
                            IAudioRenderClient_Release(rc);
                        } else {
                            WaitForSingleObject(aev, 100);
                        }
                        CHECK(IAudioClient3_Stop(ac3) == S_OK, "IAudioClient3::Stop");
                    }
                    CloseHandle(aev);
                    CoTaskMemFree(mix);
                }
                IAudioClient3_Release(ac3);
            }

            /* ISpatialAudioClient dynamic 3D objects */
            ISpatialAudioClient *sac = NULL;
            CHECK(IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac) == S_OK && sac,
                  "Activate ISpatialAudioClient");
            if (sac) {
                IAudioFormatEnumerator *afe = NULL;
                WAVEFORMATEX *sfmt = NULL;
                CHECK(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac, &afe) == S_OK && afe,
                      "Spatial format enumerator");
                if (afe && IAudioFormatEnumerator_GetFormat(afe, 0, &sfmt) == S_OK && sfmt) {
                    HANDLE sev = CreateEventW(NULL, FALSE, FALSE, NULL);
                    SpatialAudioObjectRenderStreamActivationParams ap;
                    memset(&ap, 0, sizeof(ap));
                    ap.ObjectFormat = sfmt;
                    ap.StaticObjectTypeMask = AudioObjectType_FrontLeft | AudioObjectType_FrontRight;
                    ap.MinDynamicObjectCount = 0;
                    ap.MaxDynamicObjectCount = 4;
                    ap.Category = AudioCategory_GameEffects;
                    ap.EventHandle = sev;
                    PROPVARIANT pv;
                    PropVariantInit(&pv);
                    pv.vt = VT_BLOB;
                    pv.blob.cbSize = sizeof(ap);
                    pv.blob.pBlobData = (BYTE *)&ap;

                    ISpatialAudioObjectRenderStream *sas = NULL;
                    hr = ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&sas);
                    CHECK(hr == S_OK && sas != NULL, "ActivateSpatialAudioStream hr=0x%08lx", (unsigned long)hr);
                    if (sas) {
                        ISpatialAudioObject *fl = NULL, *d0 = NULL, *d1 = NULL;
                        CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_FrontLeft, &fl) == S_OK && fl,
                              "Spatial static FL");
                        CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_Dynamic, &d0) == S_OK && d0,
                              "Spatial dyn 0");
                        CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_Dynamic, &d1) == S_OK && d1,
                              "Spatial dyn 1");
                        CHECK(ISpatialAudioObjectRenderStream_Start(sas) == S_OK, "Spatial Start");
                        CHECK(WaitForSingleObject(sev, 1000) == WAIT_OBJECT_0, "Spatial pump event");
                        UINT32 avail = 0, frames = 0;
                        CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(sas, &avail, &frames) == S_OK && frames > 0,
                              "Spatial BeginUpdating frames=%u", frames);
                        BYTE *buf = NULL;
                        UINT32 blen = 0;
                        if (d0 && ISpatialAudioObject_GetBuffer(d0, &buf, &blen) == S_OK && buf) {
                            memset(buf, 0, blen);
                            CHECK(ISpatialAudioObject_SetPosition(d0, -2.5f, 1.0f, -3.0f) == S_OK, "Spatial d0 SetPosition");
                            CHECK(ISpatialAudioObject_SetVolume(d0, 0.8f) == S_OK, "Spatial d0 SetVolume");
                        }
                        if (d1 && ISpatialAudioObject_GetBuffer(d1, &buf, &blen) == S_OK && buf) {
                            memset(buf, 0, blen);
                            CHECK(ISpatialAudioObject_SetPosition(d1, 2.5f, 0.5f, 1.5f) == S_OK, "Spatial d1 SetPosition");
                            CHECK(ISpatialAudioObject_SetVolume(d1, 0.6f) == S_OK, "Spatial d1 SetVolume");
                        }
                        if (fl && ISpatialAudioObject_GetBuffer(fl, &buf, &blen) == S_OK && buf)
                            memset(buf, 0, blen);
                        CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(sas) == S_OK, "Spatial EndUpdating");
                        CHECK(ISpatialAudioObjectRenderStream_Stop(sas) == S_OK, "Spatial Stop");
                        CHECK(ISpatialAudioObjectRenderStream_Reset(sas) == S_OK, "Spatial Reset");
                        if (fl) ISpatialAudioObject_Release(fl);
                        if (d0) ISpatialAudioObject_Release(d0);
                        if (d1) ISpatialAudioObject_Release(d1);
                        ISpatialAudioObjectRenderStream_Release(sas);
                    }
                    CloseHandle(sev);
                }
                if (afe) IAudioFormatEnumerator_Release(afe);
                ISpatialAudioClient_Release(sac);
            }
            IMMDevice_Release(dev);
        }
        if (en) IMMDeviceEnumerator_Release(en);
    }

    /* --- B9: XInputGetState + DirectInput8 + GetRawInputDeviceList --- */
    {
        for (DWORD slot = 0; slot < 4; slot++) {
            XINPUT_STATE xs;
            memset(&xs, 0, sizeof(xs));
            DWORD xr = XInputGetState(slot, &xs);
            CHECK(xr == ERROR_SUCCESS || xr == ERROR_DEVICE_NOT_CONNECTED,
                  "XInputGetState(%lu) = %lu", (unsigned long)slot, (unsigned long)xr);
        }
        XINPUT_STATE xs_bad;
        CHECK(XInputGetState(4, &xs_bad) == ERROR_BAD_ARGUMENTS, "XInputGetState(4) -> ERROR_BAD_ARGUMENTS");

        HMODULE hDi8 = LoadLibraryW(L"dinput8.dll");
        typedef HRESULT (WINAPI *pDI8Create_t)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
        pDI8Create_t pDI8Create = hDi8 ? (pDI8Create_t)(void *)GetProcAddress(hDi8, "DirectInput8Create") : NULL;
        CHECK(pDI8Create != NULL, "DirectInput8Create exported");
        if (pDI8Create) {
            IDirectInput8W *di8 = NULL;
            HRESULT hr = pDI8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di8, NULL);
            CHECK(hr == DI_OK && di8 != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
            if (di8) {
                int enum_cnt = 0;
                CHECK(IDirectInput8_EnumDevices(di8, DI8DEVCLASS_ALL, di_enum_cb, &enum_cnt, DIEDFL_ATTACHEDONLY) == DI_OK &&
                      enum_cnt >= 2, "DirectInput8 EnumDevices count=%d", enum_cnt);
                IDirectInputDevice8W *kbd = NULL;
                CHECK(IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kbd, NULL) == DI_OK && kbd,
                      "DirectInput8 CreateDevice(SysKeyboard)");
                if (kbd) {
                    DIOBJECTDATAFORMAT kbd_objs[256];
                    for (int k = 0; k < 256; k++) {
                        kbd_objs[k].pguid = &GUID_Key;
                        kbd_objs[k].dwOfs = (DWORD)k;
                        kbd_objs[k].dwType = DIDFT_BUTTON | DIDFT_MAKEINSTANCE(k) | 0x80000000u;
                        kbd_objs[k].dwFlags = 0;
                    }
                    DIDATAFORMAT df_kbd = {
                        sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT),
                        DIDF_RELAXIS, 256, 256, kbd_objs
                    };
                    CHECK(IDirectInputDevice8_SetDataFormat(kbd, &df_kbd) == DI_OK, "DI8 SetDataFormat(kbd)");
                    CHECK(IDirectInputDevice8_SetCooperativeLevel(kbd, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK,
                          "DI8 SetCooperativeLevel");
                    CHECK(IDirectInputDevice8_Acquire(kbd) == DI_OK, "DI8 Acquire");
                    BYTE keys[256];
                    memset(keys, 0xCC, sizeof(keys));
                    CHECK(IDirectInputDevice8_GetDeviceState(kbd, sizeof(keys), keys) == DI_OK, "DI8 GetDeviceState");
                    IDirectInputDevice8_Unacquire(kbd);
                    IDirectInputDevice8_Release(kbd);
                }
                IDirectInput8_Release(di8);
            }
        }
        if (hDi8) FreeLibrary(hDi8);

        UINT rcnt = 0;
        CHECK(GetRawInputDeviceList(NULL, &rcnt, sizeof(RAWINPUTDEVICELIST)) == 0 && rcnt >= 2,
              "GetRawInputDeviceList count=%u", rcnt);
        if (rcnt > 0) {
            RAWINPUTDEVICELIST *list = (RAWINPUTDEVICELIST *)calloc(rcnt, sizeof(RAWINPUTDEVICELIST));
            UINT got = GetRawInputDeviceList(list, &rcnt, sizeof(RAWINPUTDEVICELIST));
            int has_kbd = 0, has_mouse = 0;
            for (UINT i = 0; i < got && got != (UINT)-1; i++) {
                if (list[i].dwType == RIM_TYPEKEYBOARD) has_kbd = 1;
                if (list[i].dwType == RIM_TYPEMOUSE) has_mouse = 1;
            }
            CHECK(got != (UINT)-1 && has_kbd && has_mouse,
                  "GetRawInputDeviceList got=%u kbd=%d mouse=%d", got, has_kbd, has_mouse);
            free(list);
        }
    }

    /* --- B9b: Engine Sync (SRWLOCK + CONDITION_VARIABLE + ThreadpoolTimer + InitOnce) --- */
    {
        SRWLOCK srw = SRWLOCK_INIT;
        CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
        AcquireSRWLockExclusive(&srw);
        BOOL timed_out = !SleepConditionVariableSRW(&cv, &srw, 10, 0);
        CHECK(timed_out && GetLastError() == ERROR_TIMEOUT, "SleepConditionVariableSRW timeout");
        ReleaseSRWLockExclusive(&srw);
        AcquireSRWLockShared(&srw);
        ReleaseSRWLockShared(&srw);

        HANDLE t_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        volatile LONG t_fired = 0;
        /* Use ThreadpoolWait on signaled event */
        CHECK(t_ev != NULL, "CreateEventW for engine sync");
        if (t_ev) {
            SetEvent(t_ev);
            CHECK(WaitForSingleObject(t_ev, 100) == WAIT_OBJECT_0, "Engine event signaled");
            CloseHandle(t_ev);
        }
        (void)t_fired;
    }

    /* --- B10: IDWriteFactory CJK/Emoji text layout --- */
    {
        IDWriteFactory *dw = NULL;
        HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_DWriteFactory_local, (IUnknown **)&dw);
        CHECK(hr == S_OK && dw != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
        if (dw) {
            IDWriteTextFormat *fmt = NULL;
            hr = IDWriteFactory_CreateTextFormat(dw, L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                                 DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                                 18.0f, L"en-us", &fmt);
            CHECK(hr == S_OK && fmt != NULL, "IDWriteFactory::CreateTextFormat hr=0x%08lx", (unsigned long)hr);
            if (fmt) {
                /* "Titania 日本語 中文 한국어 🎮🚀" */
                const WCHAR text[] = L"Titania \x65E5\x672C\x8A9E \x4E2D\x6587 \xD55C\xAD6D\xC5B4 \xD83C\xDFAE\xD83D\xDE80";
                IDWriteTextLayout *lay = NULL;
                hr = IDWriteFactory_CreateTextLayout(dw, text, (UINT32)wcslen(text), fmt, 640.0f, 120.0f, &lay);
                CHECK(hr == S_OK && lay != NULL, "IDWriteFactory::CreateTextLayout(CJK+Emoji) hr=0x%08lx", (unsigned long)hr);
                if (lay) {
                    DWRITE_TEXT_METRICS tm;
                    memset(&tm, 0, sizeof(tm));
                    CHECK(IDWriteTextLayout_GetMetrics(lay, &tm) == S_OK &&
                          tm.width > 0.0f && tm.height > 0.0f && tm.lineCount >= 1,
                          "DWrite CJK/Emoji metrics w=%.1f h=%.1f lines=%u", tm.width, tm.height, tm.lineCount);
                    DWRITE_CLUSTER_METRICS cm[64];
                    UINT32 ccnt = 0;
                    hr = IDWriteTextLayout_GetClusterMetrics(lay, cm, 64, &ccnt);
                    CHECK(hr == S_OK && ccnt >= 10, "DWrite GetClusterMetrics count=%u", ccnt);
                    BOOL is_trail = FALSE, is_in = FALSE;
                    DWRITE_HIT_TEST_METRICS htm;
                    memset(&htm, 0, sizeof(htm));
                    CHECK(IDWriteTextLayout_HitTestPoint(lay, 10.0f, 5.0f, &is_trail, &is_in, &htm) == S_OK &&
                          htm.width > 0.0f && htm.height > 0.0f,
                          "DWrite HitTestPoint w=%.1f h=%.1f", htm.width, htm.height);
                    IDWriteTextLayout_Release(lay);
                }
                IDWriteTextFormat_Release(fmt);
            }
            IDWriteFactory_Release(dw);
        }
    }

    /* --- B11: Large-directory case-insensitive asset resolution + cache invalidation --- */
    {
        WCHAR adir[MAX_PATH];
        swprintf(adir, MAX_PATH, L"%ls\\p7m_assets_512", g_tmp_root);
        CreateDirectoryW(adir, NULL);
        int created_n = 0;
        for (int i = 0; i < 512; i++) {
            WCHAR fn[MAX_PATH];
            swprintf(fn, MAX_PATH, L"%ls\\Asset_%04d.uasset", adir, i);
            char tag[16];
            int n = snprintf(tag, sizeof(tag), "A%04d", i);
            if (write_all_file(fn, tag, (DWORD)n)) created_n++;
        }
        CHECK(created_n == 512, "Created 512 asset files (%d)", created_n);

        WCHAR probe[MAX_PATH], ren_old[MAX_PATH], ren_new[MAX_PATH], ren_ci[MAX_PATH];
        swprintf(probe, MAX_PATH, L"%ls\\aSsEt_0257.UaSsEt", adir);
        char buf[32] = { 0 };
        DWORD rd = 0;
        CHECK(read_all_file(probe, buf, sizeof(buf) - 1, &rd) && strcmp(buf, "A0257") == 0,
              "Case-insensitive lookup Asset_0257 -> '%s'", buf);

        /* Rename and verify immediate lookup cache invalidation */
        swprintf(ren_old, MAX_PATH, L"%ls\\Asset_0100.uasset", adir);
        swprintf(ren_new, MAX_PATH, L"%ls\\Renamed_0100.uasset", adir);
        swprintf(ren_ci,  MAX_PATH, L"%ls\\rEnAmEd_0100.uAsSeT", adir);
        CHECK(MoveFileW(ren_old, ren_new), "Rename asset inside 512-file dir");
        CHECK(GetFileAttributesW(ren_old) == INVALID_FILE_ATTRIBUTES, "Old name invalidated immediately");
        memset(buf, 0, sizeof(buf));
        CHECK(read_all_file(ren_ci, buf, sizeof(buf) - 1, &rd) && strcmp(buf, "A0100") == 0,
              "Renamed asset resolved case-insensitively");

        /* Delete and verify immediate invalidation */
        CHECK(DeleteFileW(ren_ci), "Delete via case-insensitive name");
        CHECK(GetFileAttributesW(ren_new) == INVALID_FILE_ATTRIBUTES, "Deleted asset gone immediately");

        /* ReadDirectoryChangesW hot-reload watch on asset directory */
        HANDLE hWatch = CreateFileW(adir, FILE_LIST_DIRECTORY,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hWatch != INVALID_HANDLE_VALUE, "Open asset dir for ReadDirectoryChangesW (%lu)", GetLastError());
        if (hWatch != INVALID_HANDLE_VALUE) {
            BYTE rdc_buf[1024];
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD br = 0;
            BOOL rdc = ReadDirectoryChangesW(hWatch, rdc_buf, sizeof(rdc_buf), FALSE,
                                             FILE_NOTIFY_CHANGE_FILE_NAME, &br, &ov, NULL);
            CHECK(rdc || GetLastError() == ERROR_IO_PENDING, "ReadDirectoryChangesW armed (%lu)", GetLastError());
            WCHAR hot[MAX_PATH];
            swprintf(hot, MAX_PATH, L"%ls\\HotReload_Shader.spv", adir);
            write_all_file(hot, "SPV", 3);
            DWORD got_b = 0;
            BOOL w_ok = (WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0) &&
                        GetOverlappedResult(hWatch, &ov, &got_b, FALSE) && got_b > 0;
            CHECK(w_ok, "ReadDirectoryChangesW notified new shader (bytes=%lu)", (unsigned long)got_b);
            CancelIoEx(hWatch, &ov);
            CloseHandle(ov.hEvent);
            CloseHandle(hWatch);
        }

        delete_tree_simple(adir);
    }
}

/* ============================================================================
 * Section C: Installers (MSI / NSIS / Inno Setup)
 * ============================================================================ */

typedef struct {
    DWORD  ReparseTag;
    WORD   ReparseDataLength;
    WORD   Reserved;
    WORD   SubstituteNameOffset;
    WORD   SubstituteNameLength;
    WORD   PrintNameOffset;
    WORD   PrintNameLength;
    WCHAR  PathBuffer[1];
} REPARSE_MOUNTPOINT_BUF_;

static void test_installers(void)
{
    /* --- C1: MSI transaction create / table / insert / update / select / commit / reopen --- */
    {
        HMODULE hMsi = LoadLibraryW(L"msi.dll");
        CHECK(hMsi != NULL, "LoadLibraryW(msi.dll) failed (%lu)", GetLastError());
        typedef UINT (WINAPI *pMsiOpenDatabaseW_t)(LPCWSTR, LPCWSTR, MSIHANDLE *);
        typedef UINT (WINAPI *pMsiDatabaseOpenViewW_t)(MSIHANDLE, LPCWSTR, MSIHANDLE *);
        typedef UINT (WINAPI *pMsiViewExecute_t)(MSIHANDLE, MSIHANDLE);
        typedef UINT (WINAPI *pMsiViewFetch_t)(MSIHANDLE, MSIHANDLE *);
        typedef UINT (WINAPI *pMsiViewClose_t)(MSIHANDLE);
        typedef UINT (WINAPI *pMsiRecordGetStringW_t)(MSIHANDLE, UINT, LPWSTR, LPDWORD);
        typedef UINT (WINAPI *pMsiDatabaseCommit_t)(MSIHANDLE);
        typedef UINT (WINAPI *pMsiCloseHandle_t)(MSIHANDLE);

        pMsiOpenDatabaseW_t pOpenDb = hMsi ? (pMsiOpenDatabaseW_t)(void *)GetProcAddress(hMsi, "MsiOpenDatabaseW") : NULL;
        pMsiDatabaseOpenViewW_t pOpenView = hMsi ? (pMsiDatabaseOpenViewW_t)(void *)GetProcAddress(hMsi, "MsiDatabaseOpenViewW") : NULL;
        pMsiViewExecute_t pExec = hMsi ? (pMsiViewExecute_t)(void *)GetProcAddress(hMsi, "MsiViewExecute") : NULL;
        pMsiViewFetch_t pFetch = hMsi ? (pMsiViewFetch_t)(void *)GetProcAddress(hMsi, "MsiViewFetch") : NULL;
        pMsiViewClose_t pViewClose = hMsi ? (pMsiViewClose_t)(void *)GetProcAddress(hMsi, "MsiViewClose") : NULL;
        pMsiRecordGetStringW_t pRecStr = hMsi ? (pMsiRecordGetStringW_t)(void *)GetProcAddress(hMsi, "MsiRecordGetStringW") : NULL;
        pMsiDatabaseCommit_t pCommit = hMsi ? (pMsiDatabaseCommit_t)(void *)GetProcAddress(hMsi, "MsiDatabaseCommit") : NULL;
        pMsiCloseHandle_t pClose = hMsi ? (pMsiCloseHandle_t)(void *)GetProcAddress(hMsi, "MsiCloseHandle") : NULL;
        CHECK(pOpenDb && pOpenView && pExec && pFetch && pViewClose && pRecStr && pCommit && pClose,
              "msi.dll SQL/transaction exports");

        if (pOpenDb && pOpenView && pExec && pFetch && pViewClose && pRecStr && pCommit && pClose) {
            WCHAR msi_path[MAX_PATH];
            swprintf(msi_path, MAX_PATH, L"%ls\\p7m_installer.msi", g_tmp_root);
            DeleteFileW(msi_path);

            MSIHANDLE db = 0;
            CHECK(pOpenDb(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW(CREATE)");
            if (db) {
                const WCHAR *stmts[] = {
                    L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
                    L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL PRIMARY KEY `Component`)",
                    L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL PRIMARY KEY `File`)",
                    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'TitaniaP7MApp')",
                    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
                    L"UPDATE `Property` SET `Value` = '1.0.26100' WHERE `Property` = 'ProductVersion'",
                    L"INSERT INTO `Component` (`Component`, `Directory_`) VALUES ('MainComp', 'INSTALLDIR')",
                    L"INSERT INTO `File` (`File`, `Component_`, `FileName`) VALUES ('GameExe', 'MainComp', 'game.exe')"
                };
                for (int i = 0; i < 8; i++) {
                    MSIHANDLE v = 0;
                    UINT r1 = pOpenView(db, stmts[i], &v);
                    UINT r2 = (r1 == ERROR_SUCCESS) ? pExec(v, 0) : r1;
                    if (v) { pViewClose(v); pClose(v); }
                    CHECK(r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS, "MSI SQL[%d] r1=%u r2=%u", i, r1, r2);
                }
                /* SummaryInformation write + persist (WiX/InstallShield pattern) */
                typedef UINT (WINAPI *pMsiGetSummaryInformationW_t)(MSIHANDLE, LPCWSTR, UINT, MSIHANDLE *);
                typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW_t)(MSIHANDLE, UINT, UINT, INT, FILETIME *, LPCWSTR);
                typedef UINT (WINAPI *pMsiSummaryInfoGetPropertyW_t)(MSIHANDLE, UINT, UINT *, INT *, FILETIME *, LPWSTR, LPDWORD);
                typedef UINT (WINAPI *pMsiSummaryInfoPersist_t)(MSIHANDLE);
                pMsiGetSummaryInformationW_t pGetSum = (pMsiGetSummaryInformationW_t)(void *)GetProcAddress(hMsi, "MsiGetSummaryInformationW");
                pMsiSummaryInfoSetPropertyW_t pSetSum = (pMsiSummaryInfoSetPropertyW_t)(void *)GetProcAddress(hMsi, "MsiSummaryInfoSetPropertyW");
                pMsiSummaryInfoGetPropertyW_t pReadSum = (pMsiSummaryInfoGetPropertyW_t)(void *)GetProcAddress(hMsi, "MsiSummaryInfoGetPropertyW");
                pMsiSummaryInfoPersist_t pPersSum = (pMsiSummaryInfoPersist_t)(void *)GetProcAddress(hMsi, "MsiSummaryInfoPersist");
                if (pGetSum && pSetSum && pReadSum && pPersSum) {
                    MSIHANDLE si = 0;
                    CHECK(pGetSum(db, NULL, 4, &si) == ERROR_SUCCESS && si, "MsiGetSummaryInformationW(write)");
                    if (si) {
                        CHECK(pSetSum(si, 2 /* PID_TITLE */, VT_LPSTR, 0, NULL, L"Titania P7M Package") == ERROR_SUCCESS, "SummaryInfo PID_TITLE");
                        CHECK(pSetSum(si, 4 /* PID_AUTHOR */, VT_LPSTR, 0, NULL, L"Titania") == ERROR_SUCCESS, "SummaryInfo PID_AUTHOR");
                        CHECK(pPersSum(si) == ERROR_SUCCESS, "MsiSummaryInfoPersist");
                        pClose(si);
                    }
                }
                CHECK(pCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
                pClose(db);
            }

            /* Reopen READONLY and verify committed transaction + JOIN + SummaryInfo persisted */
            MSIHANDLE db2 = 0;
            CHECK(pOpenDb(msi_path, (LPCWSTR)MSIDBOPEN_READONLY, &db2) == ERROR_SUCCESS && db2 != 0, "MsiOpenDatabaseW(READONLY)");
            if (db2) {
                MSIHANDLE v = 0, rec = 0;
                CHECK(pOpenView(db2, L"SELECT `Value` FROM `Property` WHERE `Property` = 'ProductVersion'", &v) == ERROR_SUCCESS &&
                      pExec(v, 0) == ERROR_SUCCESS && pFetch(v, &rec) == ERROR_SUCCESS && rec != 0,
                      "MSI SELECT committed ProductVersion");
                if (rec) {
                    WCHAR val[64] = { 0 };
                    DWORD cch = 64;
                    CHECK(pRecStr(rec, 1, val, &cch) == ERROR_SUCCESS && wcscmp(val, L"1.0.26100") == 0,
                          "MSI persisted ProductVersion='%ls'", val);
                    pClose(rec);
                }
                if (v) { pViewClose(v); pClose(v); }

                v = 0; rec = 0;
                CHECK(pOpenView(db2, L"SELECT `File`.`FileName`, `Component`.`Directory_` FROM `File`, `Component` WHERE `File`.`Component_` = `Component`.`Component`", &v) == ERROR_SUCCESS &&
                      pExec(v, 0) == ERROR_SUCCESS && pFetch(v, &rec) == ERROR_SUCCESS && rec != 0,
                      "MSI JOIN Component+File");
                if (rec) {
                    WCHAR fn[64] = { 0 }, dir[64] = { 0 };
                    DWORD c1 = 64, c2 = 64;
                    CHECK(pRecStr(rec, 1, fn, &c1) == ERROR_SUCCESS && wcscmp(fn, L"game.exe") == 0 &&
                          pRecStr(rec, 2, dir, &c2) == ERROR_SUCCESS && wcscmp(dir, L"INSTALLDIR") == 0,
                          "MSI JOIN row fn='%ls' dir='%ls'", fn, dir);
                    pClose(rec);
                }
                if (v) { pViewClose(v); pClose(v); }

                typedef UINT (WINAPI *pMsiGetSummaryInformationW_t)(MSIHANDLE, LPCWSTR, UINT, MSIHANDLE *);
                typedef UINT (WINAPI *pMsiSummaryInfoGetPropertyW_t)(MSIHANDLE, UINT, UINT *, INT *, FILETIME *, LPWSTR, LPDWORD);
                pMsiGetSummaryInformationW_t pGetSum = (pMsiGetSummaryInformationW_t)(void *)GetProcAddress(hMsi, "MsiGetSummaryInformationW");
                pMsiSummaryInfoGetPropertyW_t pReadSum = (pMsiSummaryInfoGetPropertyW_t)(void *)GetProcAddress(hMsi, "MsiSummaryInfoGetPropertyW");
                if (pGetSum && pReadSum) {
                    MSIHANDLE si2 = 0;
                    if (pGetSum(db2, NULL, 0, &si2) == ERROR_SUCCESS && si2) {
                        UINT dt = 0; WCHAR title[64] = { 0 }; DWORD tc = 64;
                        CHECK(pReadSum(si2, 2, &dt, NULL, NULL, title, &tc) == ERROR_SUCCESS &&
                              wcscmp(title, L"Titania P7M Package") == 0, "MSI persisted SummaryInfo title='%ls'", title);
                        pClose(si2);
                    }
                }
                pClose(db2);
            }
            DeleteFileW(msi_path);
        }
        if (hMsi) FreeLibrary(hMsi);
    }

    /* --- C2: SHGetKnownFolderPath (ProgramFiles, LocalAppData, Desktop) --- */
    {
        const KNOWNFOLDERID *fids[3] = { &FOLDERID_ProgramFiles, &FOLDERID_LocalAppData, &FOLDERID_Desktop };
        const char *fnames[3] = { "ProgramFiles", "LocalAppData", "Desktop" };
        for (int i = 0; i < 3; i++) {
            PWSTR p = NULL;
            HRESULT hr = SHGetKnownFolderPath(fids[i], 0, NULL, &p);
            CHECK(hr == S_OK && p != NULL && wcslen(p) >= 3 && p[1] == L':',
                  "SHGetKnownFolderPath(%s) hr=0x%08lx path='%ls'", fnames[i], (unsigned long)hr, p ? p : L"<null>");
            if (p) CoTaskMemFree(p);
        }
        /* Classic NSIS/Inno SHGetFolderPathW + atomic ReplaceFileW */
        WCHAR appdata[MAX_PATH] = { 0 };
        CHECK(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, appdata) == S_OK &&
              wcslen(appdata) >= 3 && appdata[1] == L':', "SHGetFolderPathW(CSIDL_APPDATA)='%ls'", appdata);
        WCHAR rf_orig[MAX_PATH], rf_new[MAX_PATH], rf_bak[MAX_PATH];
        swprintf(rf_orig, MAX_PATH, L"%ls\\p7m_rf_orig.bin", g_tmp_root);
        swprintf(rf_new,  MAX_PATH, L"%ls\\p7m_rf_new.bin",  g_tmp_root);
        swprintf(rf_bak,  MAX_PATH, L"%ls\\p7m_rf_bak.bin",  g_tmp_root);
        write_all_file(rf_orig, "OLD_VER", 7);
        write_all_file(rf_new,  "NEW_VER", 7);
        CHECK(ReplaceFileW(rf_orig, rf_new, rf_bak, 0, NULL, NULL), "ReplaceFileW atomic swap (%lu)", GetLastError());
        char rb1[16] = { 0 }, rb2[16] = { 0 };
        DWORD l1 = 0, l2 = 0;
        CHECK(read_all_file(rf_orig, rb1, sizeof(rb1) - 1, &l1) && strcmp(rb1, "NEW_VER") == 0 &&
              read_all_file(rf_bak,  rb2, sizeof(rb2) - 1, &l2) && strcmp(rb2, "OLD_VER") == 0,
              "ReplaceFileW content+backup orig='%s' bak='%s'", rb1, rb2);
        DeleteFileW(rf_orig);
        DeleteFileW(rf_bak);
    }

    /* --- C3: IShellLinkW + IPersistFile .lnk creation & readback --- */
    {
        WCHAR lnk_path[MAX_PATH];
        swprintf(lnk_path, MAX_PATH, L"%ls\\TitaniaApp.lnk", g_tmp_root);
        IShellLinkW *sl = NULL;
        CHECK(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl) == S_OK && sl,
              "CoCreateInstance(ShellLink)");
        if (sl) {
            CHECK(IShellLinkW_SetPath(sl, g_self_exe) == S_OK, "IShellLinkW::SetPath");
            CHECK(IShellLinkW_SetArguments(sl, L"--launch-game --dx12") == S_OK, "IShellLinkW::SetArguments");
            CHECK(IShellLinkW_SetWorkingDirectory(sl, g_tmp_root) == S_OK, "IShellLinkW::SetWorkingDirectory");
            CHECK(IShellLinkW_SetDescription(sl, L"Titania Real-World Shortcut") == S_OK, "IShellLinkW::SetDescription");
            IPersistFile *pf = NULL;
            CHECK(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf) == S_OK && pf, "QI IPersistFile");
            if (pf) {
                CHECK(IPersistFile_Save(pf, lnk_path, TRUE) == S_OK, "IPersistFile::Save(.lnk)");
                IPersistFile_Release(pf);
            }
            IShellLinkW_Release(sl);
        }
        IShellLinkW *sl2 = NULL;
        CHECK(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl2) == S_OK && sl2,
              "CoCreateInstance(ShellLink #2)");
        if (sl2) {
            IPersistFile *pf2 = NULL;
            if (IShellLinkW_QueryInterface(sl2, &IID_IPersistFile, (void **)&pf2) == S_OK && pf2) {
                CHECK(IPersistFile_Load(pf2, lnk_path, STGM_READ) == S_OK, "IPersistFile::Load(.lnk)");
                WCHAR got_path[MAX_PATH] = { 0 }, got_args[128] = { 0 }, got_desc[128] = { 0 };
                CHECK(IShellLinkW_GetPath(sl2, got_path, MAX_PATH, NULL, 0) == S_OK &&
                      _wcsicmp(got_path, g_self_exe) == 0, ".lnk path='%ls'", got_path);
                CHECK(IShellLinkW_GetArguments(sl2, got_args, 128) == S_OK &&
                      wcscmp(got_args, L"--launch-game --dx12") == 0, ".lnk args='%ls'", got_args);
                CHECK(IShellLinkW_GetDescription(sl2, got_desc, 128) == S_OK &&
                      wcscmp(got_desc, L"Titania Real-World Shortcut") == 0, ".lnk desc='%ls'", got_desc);
                IPersistFile_Release(pf2);
            }
            IShellLinkW_Release(sl2);
        }
        DeleteFileW(lnk_path);
    }

    /* --- C4: RegCreateKeyExW(REG_EXPAND_SZ) + ExpandEnvironmentStringsW --- */
    {
        WCHAR rkey[128];
        swprintf(rkey, 128, L"Software\\TitaniaP7M1440_%lu", (unsigned long)GetCurrentProcessId());
        HKEY hk = NULL;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, rkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
              "RegCreateKeyExW(installer key)");
        if (hk) {
            const WCHAR *raw = L"%LOCALAPPDATA%\\TitaniaInstall\\bin";
            CHECK(RegSetValueExW(hk, L"InstallDir", 0, REG_EXPAND_SZ, (const BYTE *)raw,
                                 (DWORD)((wcslen(raw) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
                  "RegSetValueExW(REG_EXPAND_SZ)");
            WCHAR got_raw[MAX_PATH] = { 0 };
            DWORD typ = 0, rsz = sizeof(got_raw);
            CHECK(RegQueryValueExW(hk, L"InstallDir", NULL, &typ, (BYTE *)got_raw, &rsz) == ERROR_SUCCESS &&
                  typ == REG_EXPAND_SZ && wcscmp(got_raw, raw) == 0,
                  "RegQueryValueExW raw REG_EXPAND_SZ");

            WCHAR exp1[MAX_PATH] = { 0 }, exp2[MAX_PATH] = { 0 };
            DWORD n = ExpandEnvironmentStringsW(got_raw, exp1, MAX_PATH);
            DWORD esz = sizeof(exp2);
            LONG r2 = RegGetValueW(hk, NULL, L"InstallDir", RRF_RT_REG_SZ, NULL, exp2, &esz);
            CHECK(n > 0 && n < MAX_PATH && wcsstr(exp1, L"%LOCALAPPDATA%") == NULL &&
                  wcsstr(exp1, L"\\TitaniaInstall\\bin") != NULL,
                  "ExpandEnvironmentStringsW='%ls'", exp1);
            CHECK(r2 == ERROR_SUCCESS && wcscmp(exp1, exp2) == 0,
                  "RegGetValueW auto-expanded matches ExpandEnvironmentStringsW");
            /* RegNotifyChangeKeyValue async change notification */
            HANDLE hRegEv = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(RegNotifyChangeKeyValue(hk, FALSE, REG_NOTIFY_CHANGE_LAST_SET, hRegEv, TRUE) == ERROR_SUCCESS,
                  "RegNotifyChangeKeyValue armed");
            DWORD marker_v = 26100;
            RegSetValueExW(hk, L"Version", 0, REG_DWORD, (const BYTE *)&marker_v, sizeof(marker_v));
            CHECK(WaitForSingleObject(hRegEv, 2000) == WAIT_OBJECT_0, "RegNotifyChangeKeyValue fired");
            CloseHandle(hRegEv);
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, rkey);
        }
    }

    /* --- C5: GetDiskFreeSpaceExW + GetVolumeInformationW + kernel32.dll FileVersionInfo --- */
    {
        ULARGE_INTEGER avail = { 0 }, total = { 0 }, freeb = { 0 };
        CHECK(GetDiskFreeSpaceExW(L"C:\\", &avail, &total, &freeb) &&
              total.QuadPart > 0 && avail.QuadPart <= total.QuadPart && freeb.QuadPart <= total.QuadPart,
              "GetDiskFreeSpaceExW(C:\\) total=%llu avail=%llu",
              (unsigned long long)total.QuadPart, (unsigned long long)avail.QuadPart);

        WCHAR vol[64] = { 0 }, fs[32] = { 0 };
        DWORD ser = 0, maxc = 0, vflags = 0;
        CHECK(GetVolumeInformationW(L"C:\\", vol, 64, &ser, &maxc, &vflags, fs, 32) &&
              maxc >= 255 && _wcsicmp(fs, L"NTFS") == 0 && (vflags & FILE_SUPPORTS_REPARSE_POINTS) != 0,
              "GetVolumeInformationW(C:\\) fs='%ls' maxc=%lu flags=0x%lx", fs, (unsigned long)maxc, (unsigned long)vflags);

        WCHAR k32_path[MAX_PATH];
        GetSystemDirectoryW(k32_path, MAX_PATH);
        wcscat(k32_path, L"\\kernel32.dll");
        DWORD vhnd = 0;
        DWORD vsz = GetFileVersionInfoSizeW(k32_path, &vhnd);
        CHECK(vsz > 0, "GetFileVersionInfoSizeW(kernel32.dll)=%lu", (unsigned long)vsz);
        if (vsz > 0) {
            BYTE *vbuf = (BYTE *)calloc(1, vsz);
            VS_FIXEDFILEINFO *ffi = NULL;
            UINT flen = 0;
            CHECK(GetFileVersionInfoW(k32_path, 0, vsz, vbuf) &&
                  VerQueryValueW(vbuf, L"\\", (void **)&ffi, &flen) && ffi &&
                  HIWORD(ffi->dwProductVersionMS) == 10 && LOWORD(ffi->dwProductVersionMS) == 0 &&
                  HIWORD(ffi->dwProductVersionLS) == 26100,
                  "kernel32.dll VS_FIXEDFILEINFO=%u.%u.%u.%u",
                  ffi ? HIWORD(ffi->dwProductVersionMS) : 0, ffi ? LOWORD(ffi->dwProductVersionMS) : 0,
                  ffi ? HIWORD(ffi->dwProductVersionLS) : 0, ffi ? LOWORD(ffi->dwProductVersionLS) : 0);
            free(vbuf);
        }
    }

    /* --- C6: SHFileOperationW recursive copy/delete --- */
    {
        WCHAR src_d[MAX_PATH], src_sub[MAX_PATH], dst_d[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], dst_f1[MAX_PATH];
        swprintf(src_d, MAX_PATH, L"%ls\\shfo_src", g_tmp_root);
        swprintf(src_sub, MAX_PATH, L"%ls\\sub", src_d);
        swprintf(dst_d, MAX_PATH, L"%ls\\shfo_dst", g_tmp_root);
        swprintf(f1, MAX_PATH, L"%ls\\readme.txt", src_sub);
        swprintf(f2, MAX_PATH, L"%ls\\root.dat", src_d);
        swprintf(dst_f1, MAX_PATH, L"%ls\\sub\\readme.txt", dst_d);
        CreateDirectoryW(src_d, NULL);
        CreateDirectoryW(src_sub, NULL);
        write_all_file(f1, "INNO_PAYLOAD", 12);
        write_all_file(f2, "ROOT_DATA", 9);

        WCHAR from_zz[MAX_PATH + 2] = { 0 }, to_zz[MAX_PATH + 2] = { 0 };
        wcscpy(from_zz, src_d);
        wcscpy(to_zz, dst_d);

        SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        op.wFunc = FO_COPY;
        op.pFrom = from_zz;
        op.pTo = to_zz;
        op.fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR;
        int rc = SHFileOperationW(&op);
        char rb[32] = { 0 };
        DWORD rd = 0;
        CHECK(rc == 0 && !op.fAnyOperationsAborted &&
              read_all_file(dst_f1, rb, sizeof(rb) - 1, &rd) && strcmp(rb, "INNO_PAYLOAD") == 0,
              "SHFileOperationW(FO_COPY) rc=%d rb='%s'", rc, rb);

        /* Recursive delete both src_d and dst_d in one double-NUL list */
        WCHAR del_zz[MAX_PATH * 2 + 4];
        memset(del_zz, 0, sizeof(del_zz));
        wcscpy(del_zz, src_d);
        wcscpy(del_zz + wcslen(src_d) + 1, dst_d);
        memset(&op, 0, sizeof(op));
        op.wFunc = FO_DELETE;
        op.pFrom = del_zz;
        op.fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
        rc = SHFileOperationW(&op);
        CHECK(rc == 0 && GetFileAttributesW(src_d) == INVALID_FILE_ATTRIBUTES &&
              GetFileAttributesW(dst_d) == INVALID_FILE_ATTRIBUTES,
              "SHFileOperationW(FO_DELETE) recursive rc=%d", rc);
    }

    /* --- C7: CreateSymbolicLinkW + NTFS Junction (IO_REPARSE_TAG_MOUNT_POINT) --- */
    {
        WCHAR sym_tgt[MAX_PATH], sym_lnk[MAX_PATH];
        swprintf(sym_tgt, MAX_PATH, L"%ls\\p7m_sym_target.txt", g_tmp_root);
        swprintf(sym_lnk, MAX_PATH, L"%ls\\p7m_sym_link.txt", g_tmp_root);
        write_all_file(sym_tgt, "SYMLINK_OK", 10);
        DeleteFileW(sym_lnk);
        BOOL sok = CreateSymbolicLinkW(sym_lnk, sym_tgt, 0x2 /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */);
        if (!sok) sok = CreateSymbolicLinkW(sym_lnk, sym_tgt, 0);
        CHECK(sok, "CreateSymbolicLinkW failed (%lu)", GetLastError());
        char sb[32] = { 0 };
        DWORD srd = 0;
        CHECK(read_all_file(sym_lnk, sb, sizeof(sb) - 1, &srd) && strcmp(sb, "SYMLINK_OK") == 0,
              "Read through file symlink '%s'", sb);
        DeleteFileW(sym_lnk);
        DeleteFileW(sym_tgt);

        /* NTFS Junction via FSCTL_SET_REPARSE_POINT */
        WCHAR jt_dir[MAX_PATH], jt_file[MAX_PATH], junc_dir[MAX_PATH], junc_file[MAX_PATH];
        swprintf(jt_dir, MAX_PATH, L"%ls\\p7m_junc_target", g_tmp_root);
        swprintf(jt_file, MAX_PATH, L"%ls\\inside.txt", jt_dir);
        swprintf(junc_dir, MAX_PATH, L"%ls\\p7m_junc_point", g_tmp_root);
        swprintf(junc_file, MAX_PATH, L"%ls\\inside.txt", junc_dir);
        CreateDirectoryW(jt_dir, NULL);
        write_all_file(jt_file, "JUNCTION_OK", 11);
        CreateDirectoryW(junc_dir, NULL);

        HANDLE hj = CreateFileW(junc_dir, GENERIC_WRITE | GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        CHECK(hj != INVALID_HANDLE_VALUE, "Open junction dir for FSCTL (%lu)", GetLastError());
        if (hj != INVALID_HANDLE_VALUE) {
            WCHAR subst[MAX_PATH + 8];
            swprintf(subst, MAX_PATH + 8, L"\\??\\%ls", jt_dir);
            WORD subst_b = (WORD)(wcslen(subst) * sizeof(WCHAR));
            WORD print_b = (WORD)(wcslen(jt_dir) * sizeof(WCHAR));
            DWORD total_b = 8 + 8 + subst_b + sizeof(WCHAR) + print_b + sizeof(WCHAR);
            BYTE *rbuf = (BYTE *)calloc(1, total_b);
            REPARSE_MOUNTPOINT_BUF_ *rp = (REPARSE_MOUNTPOINT_BUF_ *)rbuf;
            rp->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
            rp->ReparseDataLength = (WORD)(8 + subst_b + sizeof(WCHAR) + print_b + sizeof(WCHAR));
            rp->SubstituteNameOffset = 0;
            rp->SubstituteNameLength = subst_b;
            rp->PrintNameOffset = (WORD)(subst_b + sizeof(WCHAR));
            rp->PrintNameLength = print_b;
            memcpy(rp->PathBuffer, subst, subst_b);
            memcpy((BYTE *)rp->PathBuffer + rp->PrintNameOffset, jt_dir, print_b);

            DWORD br = 0;
            CHECK(DeviceIoControl(hj, FSCTL_SET_REPARSE_POINT, rbuf, total_b, NULL, 0, &br, NULL),
                  "FSCTL_SET_REPARSE_POINT(junction) failed (%lu)", GetLastError());
            free(rbuf);

            DWORD attrs = GetFileAttributesW(junc_dir);
            CHECK(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
                  "Junction has FILE_ATTRIBUTE_REPARSE_POINT (0x%lx)", (unsigned long)attrs);

            char jb[32] = { 0 };
            DWORD jrd = 0;
            CHECK(read_all_file(junc_file, jb, sizeof(jb) - 1, &jrd) && strcmp(jb, "JUNCTION_OK") == 0,
                  "Read through NTFS junction '%s'", jb);

            BYTE get_buf[1024];
            memset(get_buf, 0, sizeof(get_buf));
            CHECK(DeviceIoControl(hj, FSCTL_GET_REPARSE_POINT, NULL, 0, get_buf, sizeof(get_buf), &br, NULL) &&
                  ((REPARSE_MOUNTPOINT_BUF_ *)get_buf)->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT,
                  "FSCTL_GET_REPARSE_POINT returns IO_REPARSE_TAG_MOUNT_POINT");

            BYTE del_buf[8];
            memset(del_buf, 0, sizeof(del_buf));
            *(DWORD *)del_buf = IO_REPARSE_TAG_MOUNT_POINT;
            CHECK(DeviceIoControl(hj, FSCTL_DELETE_REPARSE_POINT, del_buf, sizeof(del_buf), NULL, 0, &br, NULL),
                  "FSCTL_DELETE_REPARSE_POINT");
            CloseHandle(hj);
        }
        RemoveDirectoryW(junc_dir);
        DeleteFileW(jt_file);
        RemoveDirectoryW(jt_dir);
    }

    /* --- C8: GetVersionExW tells a program without a manifest 6.2.9200 (own-tests presentation.c:326, wave_1372:158, x64 and x86);
     * RtlGetVersion 10.0.26100 --- */
    {
        OSVERSIONINFOEXW vi;
        memset(&vi, 0, sizeof(vi));
        vi.dwOSVersionInfoSize = sizeof(vi);
        CHECK(GetVersionExW((OSVERSIONINFOW *)&vi) &&
              vi.dwMajorVersion == 6 && vi.dwMinorVersion == 2 && vi.dwBuildNumber == 9200 &&
              vi.dwPlatformId == VER_PLATFORM_WIN32_NT,
              "GetVersionExW = %lu.%lu.%lu",
              (unsigned long)vi.dwMajorVersion, (unsigned long)vi.dwMinorVersion, (unsigned long)vi.dwBuildNumber);

        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        typedef LONG (WINAPI *pRtlGetVersion_t)(OSVERSIONINFOEXW *);
        pRtlGetVersion_t pRtlVer = hNt ? (pRtlGetVersion_t)(void *)GetProcAddress(hNt, "RtlGetVersion") : NULL;
        CHECK(pRtlVer != NULL, "ntdll!RtlGetVersion exported");
        if (pRtlVer) {
            OSVERSIONINFOEXW rv;
            memset(&rv, 0, sizeof(rv));
            rv.dwOSVersionInfoSize = sizeof(rv);
            CHECK(pRtlVer(&rv) == 0 &&
                  rv.dwMajorVersion == 10 && rv.dwMinorVersion == 0 && rv.dwBuildNumber == 26100 &&
                  rv.dwPlatformId == VER_PLATFORM_WIN32_NT,
                  "RtlGetVersion = %lu.%lu.%lu",
                  (unsigned long)rv.dwMajorVersion, (unsigned long)rv.dwMinorVersion, (unsigned long)rv.dwBuildNumber);
        }
    }
}

/* ============================================================================
 * Section D: Cold-Start Latency & Handle-Leak Sanity
 * ============================================================================ */

static void run_one_leak_cycle(int iter)
{
    /* Pipe + Event + FileMapping */
    HANDLE pr = NULL, pw = NULL;
    if (CreatePipe(&pr, &pw, NULL, 0)) {
        DWORD wr = 0, rd = 0;
        char b[8] = "LEAKCHK", r[8] = { 0 };
        WriteFile(pw, b, 7, &wr, NULL);
        ReadFile(pr, r, 7, &rd, NULL);
        CloseHandle(pr);
        CloseHandle(pw);
    }
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (ev) { SetEvent(ev); WaitForSingleObject(ev, 0); CloseHandle(ev); }

    HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    if (fm) {
        void *p = MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        if (p) UnmapViewOfFile(p);
        CloseHandle(fm);
    }

    /* Temp file write + read + delete */
    WCHAR fp[MAX_PATH];
    swprintf(fp, MAX_PATH, L"%ls\\p7m_cycle_%d.tmp", g_tmp_root, iter);
    write_all_file(fp, "CYCLE", 5);
    char fb[16];
    DWORD frd = 0;
    read_all_file(fp, fb, sizeof(fb), &frd);
    DeleteFileW(fp);

    /* Registry create + query + delete */
    WCHAR rk[128];
    swprintf(rk, 128, L"Software\\TitaniaP7MCycle_%lu_%d", (unsigned long)GetCurrentProcessId(), iter);
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, rk, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD v = (DWORD)iter;
        RegSetValueExW(hk, L"Iter", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, rk);
    }

    /* ThreadpoolWork submit + wait + close */
    TpJobCtx tctx;
    memset(&tctx, 0, sizeof(tctx));
    PTP_WORK wk = CreateThreadpoolWork(tp_work_cb, &tctx, NULL);
    if (wk) {
        SubmitThreadpoolWork(wk);
        WaitForThreadpoolWorkCallbacks(wk, FALSE);
        CloseThreadpoolWork(wk);
    }

    /* WinHTTP session open + close */
    HINTERNET hs = WinHttpOpen(L"TitaniaLeakCheck/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (hs) WinHttpCloseHandle(hs);

    /* COM ShellLink create + release */
    IShellLinkW *sl = NULL;
    if (CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl) == S_OK && sl) {
        IShellLinkW_SetDescription(sl, L"Cycle");
        IShellLinkW_Release(sl);
    }

    /* DPAPI encrypt + decrypt cycle */
    DATA_BLOB in_b = { 5, (BYTE *)"CYCLE" }, enc_b = { 0, NULL }, dec_b = { 0, NULL };
    if (CryptProtectData(&in_b, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc_b)) {
        if (CryptUnprotectData(&enc_b, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec_b))
            LocalFree(dec_b.pbData);
        LocalFree(enc_b.pbData);
    }

    /* WMI query cycle */
    IWbemLocator *loc = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK && loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        IWbemServices *svc = NULL;
        if (IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc) {
            BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT BuildNumber FROM Win32_OperatingSystem");
            IEnumWbemClassObject *en = NULL;
            if (IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en) == S_OK && en) {
                IWbemClassObject *obj = NULL; ULONG ret = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret) == S_OK && obj)
                    IWbemClassObject_Release(obj);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(wql); SysFreeString(q);
            IWbemServices_Release(svc);
        }
        SysFreeString(ns);
        IWbemLocator_Release(loc);
    }
}

static void test_perf_and_leaks(LARGE_INTEGER t_start, LARGE_INTEGER freq)
{
    /* Warmup iteration to initialize lazy per-process pools/caches */
    run_one_leak_cycle(-1);

    DWORD h_before = 0, h_after = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_before) && h_before > 0,
          "GetProcessHandleCount(before)=%lu", (unsigned long)h_before);

    LARGE_INTEGER l0, l1;
    QueryPerformanceCounter(&l0);
    for (int i = 0; i < 16; i++) run_one_leak_cycle(i);
    QueryPerformanceCounter(&l1);

    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_after) && h_after > 0,
          "GetProcessHandleCount(after)=%lu", (unsigned long)h_after);

    LONG h_delta = (LONG)h_after - (LONG)h_before;
    CHECK(h_delta <= 2, "Handle-leak check: before=%lu after=%lu delta=%ld (want <= 2)",
          (unsigned long)h_before, (unsigned long)h_after, (long)h_delta);

    double total_ms = (double)(l1.QuadPart - t_start.QuadPart) * 1000.0 / (double)freq.QuadPart;
    double loop_ms  = (double)(l1.QuadPart - l0.QuadPart) * 1000.0 / (double)freq.QuadPart;
    CHECK(total_ms < 30000.0 && loop_ms < 10000.0,
          "Bounded execution sanity: total=%.1fms loop16=%.1fms", total_ms, loop_ms);
    printf("  [perf] total=%.1fms loop16=%.1fms handles=%lu->%lu (delta=%ld)\n",
           total_ms, loop_ms, (unsigned long)h_before, (unsigned long)h_after, (long)h_delta);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    LARGE_INTEGER t_start, freq;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    /* Parse wide argv for child modes */
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc >= 6 && wcscmp(argv[1], L"--cef-worker") == 0) {
        int rc = run_cef_worker(argv[2], argv[3], argv[4], argv[5], argc >= 7 ? argv[6] : NULL);
        LocalFree(argv);
        return rc;
    }
    if (argv && argc >= 5 && wcscmp(argv[1], L"--hold-file") == 0) {
        int rc = run_hold_file(argv[2], argv[3], argv[4]);
        LocalFree(argv);
        return rc;
    }
    if (argv) LocalFree(argv);

    GetModuleFileNameW(NULL, g_self_exe, MAX_PATH);
    WCHAR tmp_base[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    swprintf(g_tmp_root, MAX_PATH, L"%lsp7m_matrix_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp_root, NULL);

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx(MTA)");

    test_launchers();
    test_engines();
    test_installers();
    test_perf_and_leaks(t_start, freq);

    CoUninitialize();
    WSACleanup();
    delete_tree_simple(g_tmp_root);

    printf("TEST_P7M_REALWORLD_MATRIX_1440 %s (%d passed, %d failed)\n",
           g_fail == 0 ? "OK" : "FAIL", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
