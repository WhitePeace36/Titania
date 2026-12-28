/* Regression test for Whole-Codebase P0 Unimplemented Stubs Wave 4:
 *  1. src/dplay.cpp       (DP8 Peer/Client/Server Connect+Send+SendTo, Lobby, Voice 3D buffers)
 *  2. src/mmdevapi.cpp    (ActivateAudioInterfaceAsync VAD\Process_Loopback)
 *  3. src/wintrust_cat.cpp (WTHelperIsChainedToMicrosoft*, TrustOpenStores, TrustDecode,
 *                           ComputeFirstPageHash, WTConvertCertCtxToChainInfo)
 *  4. src/crypt32_ext.cpp (CryptExportPublicKeyInfoFromBCryptKeyHandle, I_PFXDecrypt,
 *                           CryptRetrieveTimeStamp, CertGetServerOcspResponseContext)
 *  5. src/comdlg.cpp      (OFN_ENABLETEMPLATEHANDLE in-proc fallback, IFileSaveDialog properties)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <commdlg.h>
#include <shobjidl.h>
#include <propsys.h>
#include <propvarutil.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. DirectPlay8 / Lobby / Voice */

static const GUID kCLSID_DP8Server  = { 0xDA825E1B, 0x6830, 0x43D7, { 0x83,0x5D,0x0B,0x5A,0xD8,0x29,0x56,0xA2 } };
static const GUID kCLSID_DP8Client  = { 0x743F1DC6, 0x5ABA, 0x429F, { 0x8B,0xDF,0xC5,0x4D,0x03,0x25,0x3D,0xC2 } };
static const GUID kCLSID_DP8Peer    = { 0x286F484D, 0x375E, 0x4458, { 0xA2,0x72,0xB1,0x38,0xE2,0xF8,0x0A,0x6A } };
static const GUID kCLSID_DP8Address = { 0x934A9523, 0xA3CA, 0x4BC5, { 0xAD,0xA0,0xD6,0xD9,0x5D,0x97,0x94,0x21 } };
static const GUID kCLSID_DP8SP_TCP  = { 0xEBFE7BA0, 0x628D, 0x11D2, { 0xAE,0x0F,0x00,0x60,0x97,0xB0,0x14,0x11 } };
static const GUID kCLSID_DP8LobCli  = { 0x3B2B6775, 0x70B6, 0x45AF, { 0x8D,0xEA,0xA2,0x09,0xC6,0x95,0x59,0xF3 } };
static const GUID kCLSID_DPVoiceCli = { 0xB9F3EB85, 0xB781, 0x4AC1, { 0x8D,0x90,0x93,0xA0,0x5E,0xE3,0x7D,0x7D } };

static const GUID kIID_IDP8Server   = { 0x5102DACE, 0x241B, 0x11D3, { 0xAE,0xA7,0x00,0x60,0x97,0xB0,0x14,0x11 } };
static const GUID kIID_IDP8Client   = { 0x5102DACD, 0x241B, 0x11D3, { 0xAE,0xA7,0x00,0x60,0x97,0xB0,0x14,0x11 } };
static const GUID kIID_IDP8Peer     = { 0x5102DACF, 0x241B, 0x11D3, { 0xAE,0xA7,0x00,0x60,0x97,0xB0,0x14,0x11 } };
static const GUID kIID_IDP8Address  = { 0x83783300, 0x4063, 0x4C8A, { 0x9D,0xB3,0x82,0x83,0x0A,0x7F,0xEB,0x31 } };
static const GUID kIID_IDP8LobCli   = { 0x819074A2, 0x016C, 0x11D3, { 0xAE,0x14,0x00,0x60,0x97,0xB0,0x14,0x11 } };
static const GUID kIID_IDPVoiceCli  = { 0x1DFDC8EA, 0xBCF7, 0x41D6, { 0xB2,0x95,0xAB,0x64,0xB3,0xB2,0x33,0x06 } };
static const GUID kIID_IDS3DBuf     = { 0x279AFA86, 0x4981, 0x11CE, { 0xA5,0x21,0x00,0x20,0xAF,0x0B,0xE5,0x60 } };
static const GUID kTestAppGuid      = { 0x11223344, 0x5566, 0x7788, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01 } };

typedef struct { DWORD dwBufferSize; BYTE *pBufferData; } T_DPN_BUFFER_DESC;
typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers;
    WCHAR *pwszSessionName, *pwszPassword;
    void *pvReservedData; DWORD dwReservedDataSize;
    void *pvApplicationReservedData; DWORD dwApplicationReservedDataSize;
} T_DPN_APPLICATION_DESC;
typedef struct { DWORD dwSize, dpnidPlayer; void *pvPlayerContext; } T_DPNMSG_CREATE_PLAYER;
typedef struct { DWORD dwSize, hAsyncOp; void *pvUserContext; HRESULT hResultCode; void *pvReply; DWORD dwReplySize; DWORD dpnidLocal; } T_DPNMSG_CONNECT_COMPLETE;
typedef struct { DWORD dwSize, dpnidSender; void *pvPlayerContext; BYTE *pReceiveData; DWORD dwReceiveDataSize; DWORD hBufferHandle; } T_DPNMSG_RECEIVE;
typedef struct { DWORD dwSize, hAsyncOp; void *pvUserContext; HRESULT hResultCode; DWORD dwSendTime; } T_DPNMSG_SEND_COMPLETE;
typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidApplication;
    void *pdplConnectionSettings;
    void *pvLobbyConnectData;
    DWORD dwLobbyConnectDataSize;
} T_DPL_CONNECT_INFO;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumHosts)(void *, void *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *Send)(void *, const T_DPN_BUFFER_DESC *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetCliInfo)(void *, const void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSrvInfo)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSrvAddr)(void *, void **, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
    HRESULT (WINAPI *ReturnBuffer)(void *, DWORD, DWORD);
} T_DP8ClientVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetSrvInfo)(void *, const void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetCliInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetCliAddr)(void *, DWORD, void **, DWORD);
    HRESULT (WINAPI *GetLocalHostAddrs)(void *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *SetAppDesc)(void *, const void *, DWORD);
    HRESULT (WINAPI *Host)(void *, const void *, void **, DWORD, const void *, const void *, void *, DWORD);
    HRESULT (WINAPI *SendTo)(void *, DWORD, const T_DPN_BUFFER_DESC *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CreateGroup)(void *, const void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *DestroyGroup)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *AddP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *RemP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetGrpInfo)(void *, DWORD, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetGrpInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumPG)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumGM)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_DP8ServerVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SendTo)(void *, DWORD, const T_DPN_BUFFER_DESC *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *Host)(void *, const void *, void **, DWORD, const void *, const void *, void *, DWORD);
    HRESULT (WINAPI *GetAppDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetAppDesc)(void *, const void *, DWORD);
    HRESULT (WINAPI *CreateGroup)(void *, const void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *DestroyGroup)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *AddP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *RemP2G)(void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetGrpInfo)(void *, DWORD, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetGrpInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumPG)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumGM)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *SetPeerInfo)(void *, const void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetPeerInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetPeerAddr)(void *, DWORD, void **, DWORD);
    HRESULT (WINAPI *GetLocalHostAddrs)(void *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_DP8PeerVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumLocal)(void *, GUID *, BYTE *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *ConnectApp)(void *, void *, void *, DWORD *, DWORD, DWORD);
    HRESULT (WINAPI *Send)(void *, DWORD, BYTE *, DWORD, DWORD);
    HRESULT (WINAPI *ReleaseApp)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_DP8LobCliVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *Connect)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *Disconnect)(void *, DWORD);
    HRESULT (WINAPI *GetSessionDesc)(void *, void *);
    HRESULT (WINAPI *GetClientCfg)(void *, void *);
    HRESULT (WINAPI *SetClientCfg)(void *, void *);
    HRESULT (WINAPI *GetCaps)(void *, void *);
    HRESULT (WINAPI *GetCompTypes)(void *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *SetTargets)(void *, DWORD *, DWORD, DWORD);
    HRESULT (WINAPI *GetTargets)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *Create3DBuf)(void *, DWORD, void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *Delete3DBuf)(void *, DWORD, void **);
} T_DPVCliVtbl;

typedef struct {
    int connect_cnt;
    int create_player_cnt;
    int recv_cnt;
    int send_complete_cnt;
    int hold_next_buf;
    DWORD held_buf_handle;
    BYTE *held_buf_ptr;
    DWORD last_player_id;
    DWORD local_id;
    DWORD last_sender_id;
    char last_recv[64];
    DWORD last_recv_len;
} Dp8State;

static HRESULT WINAPI test_dp8_handler(void *uctx, DWORD msgid, void *msg)
{
    Dp8State *st = (Dp8State *)uctx;
    if (!st || !msg) return S_OK;
    if (msgid == 0xFFFF0005u /* DPN_MSGID_CONNECT_COMPLETE */) {
        T_DPNMSG_CONNECT_COMPLETE *cc = (T_DPNMSG_CONNECT_COMPLETE *)msg;
        if (cc->hResultCode == S_OK) {
            st->connect_cnt++;
            st->local_id = cc->dpnidLocal;
        }
    } else if (msgid == 0xFFFF0007u /* DPN_MSGID_CREATE_PLAYER */) {
        T_DPNMSG_CREATE_PLAYER *cp = (T_DPNMSG_CREATE_PLAYER *)msg;
        st->create_player_cnt++;
        st->last_player_id = cp->dpnidPlayer;
    } else if (msgid == 0xFFFF0015u /* DPN_MSGID_RECEIVE */) {
        T_DPNMSG_RECEIVE *r = (T_DPNMSG_RECEIVE *)msg;
        st->recv_cnt++;
        st->last_sender_id = r->dpnidSender;
        st->last_recv_len = r->dwReceiveDataSize;
        DWORD n = r->dwReceiveDataSize < sizeof(st->last_recv) - 1 ? r->dwReceiveDataSize : sizeof(st->last_recv) - 1;
        if (r->pReceiveData && n) memcpy(st->last_recv, r->pReceiveData, n);
        st->last_recv[n] = 0;
        if (st->hold_next_buf) {
            st->hold_next_buf = 0;
            st->held_buf_handle = r->hBufferHandle;
            st->held_buf_ptr = r->pReceiveData;
            return (HRESULT)0x0015800Eu; /* DPNSUCCESS_PENDING */
        }
    } else if (msgid == 0xFFFF0018u /* DPN_MSGID_SEND_COMPLETE */) {
        T_DPNMSG_SEND_COMPLETE *sc = (T_DPNMSG_SEND_COMPLETE *)msg;
        if (sc->hResultCode == S_OK) st->send_complete_cnt++;
    }
    return S_OK;
}

static void test_dplay(void)
{
    void *srv = NULL, *cli = NULL, *addr_h = NULL, *addr_d = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DP8Server, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Server, &srv);
    CHECK(hr == S_OK && srv, "DP8Server create hr=0x%lx", (unsigned long)hr);
    hr = CoCreateInstance(&kCLSID_DP8Client, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Client, &cli);
    CHECK(hr == S_OK && cli, "DP8Client create hr=0x%lx", (unsigned long)hr);
    CoCreateInstance(&kCLSID_DP8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Address, &addr_h);
    CoCreateInstance(&kCLSID_DP8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Address, &addr_d);
    if (srv && cli && addr_h && addr_d) {
        T_DP8ServerVtbl *sv = *(T_DP8ServerVtbl **)srv;
        T_DP8ClientVtbl *cv = *(T_DP8ClientVtbl **)cli;
        Dp8State sst = {0}, cst = {0};
        CHECK(sv->Initialize(srv, &sst, (void *)test_dp8_handler, 0) == S_OK, "DP8Server Init");
        CHECK(cv->Initialize(cli, &cst, (void *)test_dp8_handler, 0) == S_OK, "DP8Client Init");

        T_DPN_APPLICATION_DESC desc = {0};
        desc.dwSize = sizeof(desc);
        desc.guidApplication = kTestAppGuid;
        desc.pwszSessionName = L"Wave4Session";
        void *devs[1] = { addr_d };
        CHECK(sv->Host(srv, &desc, devs, 1, NULL, NULL, NULL, 0) == S_OK, "DP8Server Host");

        DWORD op = 0;
        hr = cv->Connect(cli, &desc, addr_h, addr_d, NULL, NULL, NULL, 0, NULL, &op, 0x80000000u /* DPNOP_SYNC */);
        CHECK(hr == S_OK && cst.connect_cnt == 1 && cst.local_id >= 2,
              "DP8Client Connect hr=0x%lx cnt=%d id=%lu", (unsigned long)hr, cst.connect_cnt, cst.local_id);
        CHECK(sst.create_player_cnt >= 2 && sst.last_player_id == cst.local_id,
              "DP8Server got CREATE_PLAYER for client: cnt=%d last=%lu local=%lu",
              sst.create_player_cnt, sst.last_player_id, cst.local_id);

        const char *msg_c2s = "hello-server-dp8";
        T_DPN_BUFFER_DESC bd = { (DWORD)strlen(msg_c2s), (BYTE *)msg_c2s };
        DWORD send_op = 0;
        hr = cv->Send(cli, &bd, 1, 0, NULL, &send_op, 0);
        CHECK(hr == (HRESULT)0x0015800Eu && send_op != 0, "DP8Client::Send hr=0x%lx op=%lu", (unsigned long)hr, send_op);
        CHECK(cst.send_complete_cnt == 1, "DP8Client got SEND_COMPLETE (%d)", cst.send_complete_cnt);
        CHECK(sst.recv_cnt == 1 && sst.last_sender_id == cst.local_id && strcmp(sst.last_recv, msg_c2s) == 0,
              "DP8Server got RECEIVE cnt=%d sender=%lu data='%s'", sst.recv_cnt, sst.last_sender_id, sst.last_recv);

        const char *msg_s2c = "reply-client-dp8";
        T_DPN_BUFFER_DESC bd2 = { (DWORD)strlen(msg_s2c), (BYTE *)msg_s2c };
        cst.hold_next_buf = 1;
        hr = sv->SendTo(srv, cst.local_id, &bd2, 1, 0, NULL, NULL, 0x80000000u /* DPNSEND_SYNC */);
        CHECK(hr == S_OK, "DP8Server::SendTo hr=0x%lx", (unsigned long)hr);
        CHECK(cst.recv_cnt == 1 && strcmp(cst.last_recv, msg_s2c) == 0,
              "DP8Client got RECEIVE cnt=%d data='%s'", cst.recv_cnt, cst.last_recv);
        /* Verify held DPNSUCCESS_PENDING buffer stays readable until ReturnBuffer */
        CHECK(cst.held_buf_handle != 0 && cst.held_buf_ptr != NULL &&
              memcmp(cst.held_buf_ptr, msg_s2c, strlen(msg_s2c)) == 0,
              "DP8Client held pending buffer valid");
        CHECK(cv->ReturnBuffer(cli, cst.held_buf_handle, 0) == S_OK, "DP8Client ReturnBuffer");

        cv->Close(cli, 0);
        sv->Close(srv, 0);
    }

    /* Legacy IDirectPlayLobby3::RunApplication DPLCONNECTION size check */
    HMODULE hdp = LoadLibraryA("dplayx.dll");
    if (hdp) {
        typedef HRESULT (WINAPI *dplc_t)(const GUID *, void **, void *, void *, DWORD);
        dplc_t pDPLC = (dplc_t)GetProcAddress(hdp, "DirectPlayLobbyCreateW");
        void *dpl = NULL;
        if (pDPLC && pDPLC(NULL, &dpl, NULL, NULL, 0) == S_OK && dpl) {
            typedef HRESULT (WINAPI *runapp_t)(void *, DWORD, DWORD *, void *, HANDLE);
            void **lvt = *(void ***)dpl;
            runapp_t pRunApp = (runapp_t)lvt[10];
            struct { DWORD dwSize, dwFlags; void *lpSessionDesc; void *lpPlayerName; GUID guidSP; void *lpAddress; DWORD dwAddressSize; } dpc;
            memset(&dpc, 0, sizeof(dpc));
            BYTE sdesc[80] = {0};
            memcpy(sdesc + 24, &kTestAppGuid, sizeof(GUID));
            dpc.lpSessionDesc = sdesc;
            DWORD app_id = 0;
            /* Undersized dwSize (missing lpPlayerName) returns E_FAIL (0x80004005) on Win11 26100 */
            dpc.dwSize = (DWORD)(sizeof(dpc) - sizeof(void *));
            hr = pRunApp(dpl, 0, &app_id, &dpc, NULL);
            CHECK(hr == E_FAIL, "dpl_RunApplication undersized DPLCONNECTION -> 0x%lx", (unsigned long)hr);
            /* Full DPLCONNECTION with unregistered GUID -> DPERR_UNKNOWNAPPLICATION (not E_NOTIMPL) */
            dpc.dwSize = sizeof(dpc);
            hr = pRunApp(dpl, 0, &app_id, &dpc, NULL);
            CHECK(hr == (HRESULT)0x88770078u, "dpl_RunApplication unregistered GUID -> 0x%lx", (unsigned long)hr);
            ((IUnknown *)dpl)->lpVtbl->Release((IUnknown *)dpl);
        }
    }

    /* Peer-to-peer Connect + SendTo(ALL) */
    void *p1 = NULL, *p2 = NULL;
    CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &p1);
    CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &p2);
    if (p1 && p2 && addr_h && addr_d) {
        T_DP8PeerVtbl *pv1 = *(T_DP8PeerVtbl **)p1;
        T_DP8PeerVtbl *pv2 = *(T_DP8PeerVtbl **)p2;
        Dp8State st1 = {0}, st2 = {0};
        CHECK(pv1->Initialize(p1, &st1, (void *)test_dp8_handler, 0) == S_OK, "DP8Peer1 Init");
        CHECK(pv2->Initialize(p2, &st2, (void *)test_dp8_handler, 0) == S_OK, "DP8Peer2 Init");
        T_DPN_APPLICATION_DESC desc = {0};
        desc.dwSize = sizeof(desc);
        desc.guidApplication = kTestAppGuid;
        void *devs[1] = { addr_d };
        CHECK(pv1->Host(p1, &desc, devs, 1, NULL, NULL, NULL, 0) == S_OK, "DP8Peer1 Host");
        hr = pv2->Connect(p2, &desc, addr_h, addr_d, NULL, NULL, NULL, 0, NULL, NULL, NULL, 0x80000000u);
        CHECK(hr == S_OK && st2.connect_cnt == 1, "DP8Peer2 Connect hr=0x%lx cnt=%d", (unsigned long)hr, st2.connect_cnt);
        const char *pmsg = "peer-broadcast";
        T_DPN_BUFFER_DESC bd = { (DWORD)strlen(pmsg), (BYTE *)pmsg };
        hr = pv2->SendTo(p2, 0 /* DPNID_ALL_PLAYERS_GROUP */, &bd, 1, 0, NULL, NULL, 0x80000008u /* SYNC|NOLOOPBACK */);
        CHECK(hr == S_OK, "DP8Peer2 SendTo hr=0x%lx", (unsigned long)hr);
        CHECK(st1.recv_cnt == 1 && strcmp(st1.last_recv, pmsg) == 0,
              "DP8Peer1 got RECEIVE cnt=%d data='%s'", st1.recv_cnt, st1.last_recv);
        pv2->Close(p2, 0);
        pv1->Close(p1, 0);
    }
    if (p2) ((IUnknown *)p2)->lpVtbl->Release((IUnknown *)p2);
    if (p1) ((IUnknown *)p1)->lpVtbl->Release((IUnknown *)p1);

    /* DP8 LobbyClient::ConnectApplication (no longer E_NOTIMPL) */
    void *lc = NULL;
    if (CoCreateInstance(&kCLSID_DP8LobCli, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8LobCli, &lc) == S_OK && lc) {
        T_DP8LobCliVtbl *lv = *(T_DP8LobCliVtbl **)lc;
        Dp8State lst = {0};
        CHECK(lv->Initialize(lc, &lst, (void *)test_dp8_handler, 0) == S_OK, "DP8LobCli Init");
        T_DPL_CONNECT_INFO ci = {0};
        ci.dwSize = sizeof(ci);
        ci.guidApplication = kTestAppGuid;
        DWORD hApp = 0;
        hr = lv->ConnectApp(lc, &ci, NULL, &hApp, 1000, 0);
        CHECK(hr != E_NOTIMPL, "DP8LobCli::ConnectApplication not E_NOTIMPL (hr=0x%lx)", (unsigned long)hr);
        lv->Close(lc, 0);
        ((IUnknown *)lc)->lpVtbl->Release((IUnknown *)lc);
    }

    /* DirectPlayVoice 3D buffer Create/Delete */
    void *dpv = NULL;
    hr = CoCreateInstance(&kCLSID_DPVoiceCli, NULL, CLSCTX_INPROC_SERVER, &kIID_IDPVoiceCli, &dpv);
    CHECK(hr == S_OK && dpv != NULL, "DPVoiceCli create hr=0x%lx", (unsigned long)hr);
    if (dpv) {
        T_DPVCliVtbl *vv = *(T_DPVCliVtbl **)dpv;
        CHECK(vv->Initialize(dpv, cli, (void *)test_dp8_handler, NULL, NULL, 0) == S_OK, "DPVCli Init");
        void *buf3d = NULL;
        hr = vv->Create3DBuf(dpv, 1, NULL, 0, 0, &buf3d);
        CHECK(hr == S_OK && buf3d != NULL, "DPVCli::Create3DSoundBuffer hr=0x%lx buf=%p", (unsigned long)hr, buf3d);
        if (buf3d) {
            void *q3d = NULL;
            HRESULT qhr = ((IUnknown *)buf3d)->lpVtbl->QueryInterface((IUnknown *)buf3d, &kIID_IDS3DBuf, &q3d);
            CHECK(qhr == S_OK && q3d != NULL, "3D buffer implements IDirectSound3DBuffer hr=0x%lx", (unsigned long)qhr);
            if (q3d) ((IUnknown *)q3d)->lpVtbl->Release((IUnknown *)q3d);
            hr = vv->Delete3DBuf(dpv, 1, &buf3d);
            CHECK(hr == S_OK && buf3d == NULL, "DPVCli::Delete3DSoundBuffer hr=0x%lx", (unsigned long)hr);
        }
        ((IUnknown *)dpv)->lpVtbl->Release((IUnknown *)dpv);
    }

    if (addr_d) ((IUnknown *)addr_d)->lpVtbl->Release((IUnknown *)addr_d);
    if (addr_h) ((IUnknown *)addr_h)->lpVtbl->Release((IUnknown *)addr_h);
    if (cli) ((IUnknown *)cli)->lpVtbl->Release((IUnknown *)cli);
    if (srv) ((IUnknown *)srv)->lpVtbl->Release((IUnknown *)srv);
}

/* ================================================================== 2. WASAPI Process Loopback */

typedef struct {
    DWORD TargetProcessId;
    DWORD ProcessLoopbackMode;
} T_PROCESS_LOOPBACK_PARAMS;
typedef struct {
    DWORD ActivationType;
    T_PROCESS_LOOPBACK_PARAMS ProcessLoopbackParams;
} T_ACTIVATION_PARAMS;

typedef struct {
    IActivateAudioInterfaceCompletionHandler iface;
    LONG refs;
    HANDLE done;
    HRESULT result;
    IUnknown *unk;
} LoopHandler;

static HRESULT STDMETHODCALLTYPE lh_qi(IActivateAudioInterfaceCompletionHandler *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActivateAudioInterfaceCompletionHandler) || IsEqualIID(iid, &IID_IAgileObject)) {
        *out = This; InterlockedIncrement(&((LoopHandler *)This)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE lh_addref(IActivateAudioInterfaceCompletionHandler *This) { return InterlockedIncrement(&((LoopHandler *)This)->refs); }
static ULONG STDMETHODCALLTYPE lh_release(IActivateAudioInterfaceCompletionHandler *This) { return InterlockedDecrement(&((LoopHandler *)This)->refs); }
static HRESULT STDMETHODCALLTYPE lh_completed(IActivateAudioInterfaceCompletionHandler *This, IActivateAudioInterfaceAsyncOperation *op)
{
    LoopHandler *h = (LoopHandler *)This;
    IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, &h->result, &h->unk);
    SetEvent(h->done);
    return S_OK;
}
static IActivateAudioInterfaceCompletionHandlerVtbl g_lh_vtbl = { lh_qi, lh_addref, lh_release, lh_completed };

static HRESULT run_activate_loopback(PROPVARIANT *pv, REFIID iid, IUnknown **out)
{
    *out = NULL;
    HMODULE hm = LoadLibraryA("mmdevapi.dll");
    if (!hm) return E_FAIL;
    typedef HRESULT (WINAPI *aaia_t)(LPCWSTR, REFIID, PROPVARIANT *, IActivateAudioInterfaceCompletionHandler *, IActivateAudioInterfaceAsyncOperation **);
    aaia_t fn = (aaia_t)GetProcAddress(hm, "ActivateAudioInterfaceAsync");
    if (!fn) return E_FAIL;
    LoopHandler h = { { &g_lh_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, NULL };
    IActivateAudioInterfaceAsyncOperation *op = NULL;
    HRESULT hr = fn(L"VAD\\Process_Loopback", iid, pv, &h.iface, &op);
    if (FAILED(hr) || !op) { CloseHandle(h.done); return hr; }
    WaitForSingleObject(h.done, 5000);
    *out = h.unk;
    HRESULT res = h.result;
    IActivateAudioInterfaceAsyncOperation_Release(op);
    CloseHandle(h.done);
    return res;
}

static void test_process_loopback(void)
{
    IUnknown *unk = NULL;
    /* NULL params -> E_INVALIDARG (Win11 26100) */
    HRESULT hr = run_activate_loopback(NULL, &IID_IAudioClient, &unk);
    CHECK(hr == E_INVALIDARG && !unk, "ProcessLoopback NULL params -> 0x%lx", (unsigned long)hr);

    /* Invalid mode -> E_INVALIDARG */
    T_ACTIVATION_PARAMS bad_ap = { 1 /* PROCESS_LOOPBACK */, { GetCurrentProcessId(), 99 } };
    PROPVARIANT pv = {0};
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof(bad_ap);
    pv.blob.pBlobData = (BYTE *)&bad_ap;
    hr = run_activate_loopback(&pv, &IID_IAudioClient, &unk);
    CHECK(hr == E_INVALIDARG && !unk, "ProcessLoopback bad mode -> 0x%lx", (unsigned long)hr);

    /* Valid INCLUDE_TARGET_PROCESS_TREE -> S_OK + working IAudioClient */
    T_ACTIVATION_PARAMS ap = { 1 /* PROCESS_LOOPBACK */, { GetCurrentProcessId(), 0 /* INCLUDE */ } };
    pv.blob.cbSize = sizeof(ap);
    pv.blob.pBlobData = (BYTE *)&ap;
    hr = run_activate_loopback(&pv, &IID_IAudioClient, &unk);
    CHECK(hr == S_OK && unk != NULL, "ProcessLoopback INCLUDE -> 0x%lx unk=%p", (unsigned long)hr, unk);
    if (unk) {
        IAudioClient *ac = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IAudioClient, (void **)&ac) == S_OK && ac, "ProcessLoopback QI IAudioClient");
        if (ac) {
            WAVEFORMATEX *wf = NULL;
            HRESULT mhr = IAudioClient_GetMixFormat(ac, &wf);
            CHECK(mhr == S_OK && wf && wf->nChannels > 0, "ProcessLoopback GetMixFormat hr=0x%lx", (unsigned long)mhr);
            if (wf) {
                HRESULT ihr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 200000, 0, wf, NULL);
                CHECK(ihr == S_OK, "ProcessLoopback Initialize hr=0x%lx", (unsigned long)ihr);
                IAudioCaptureClient *cap = NULL;
                HRESULT shr = IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cap);
                CHECK(shr == S_OK && cap != NULL, "ProcessLoopback GetService IAudioCaptureClient hr=0x%lx", (unsigned long)shr);
                if (cap) IAudioCaptureClient_Release(cap);
                CoTaskMemFree(wf);
            }
            IAudioClient_Release(ac);
        }
        IUnknown_Release(unk);
    }

    /* Unsupported IID -> E_NOINTERFACE */
    hr = run_activate_loopback(&pv, &IID_IMMDevice, &unk);
    CHECK(hr == E_NOINTERFACE && !unk, "ProcessLoopback IID_IMMDevice -> 0x%lx", (unsigned long)hr);
}

/* ================================================================== 3. WinTrust Cat Helpers */

static PCCERT_CONTEXT make_self_signed_cert(const char *ocsp_url)
{
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hprov = 0;
    HCRYPTKEY hkey = 0;
    WCHAR cname[64];
    wsprintfW(cname, L"TitaniaW4Test_%lu_%lu", GetCurrentProcessId(), GetTickCount());
    if (!CryptAcquireContextW(&hprov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    if (!CryptGenKey(hprov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hkey)) {
        CryptAcquireContextW(&hprov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
        return NULL;
    }
    BYTE subj_buf[128];
    DWORD subj_cb = sizeof(subj_buf);
    CERT_NAME_BLOB subj = { subj_cb, subj_buf };
    PCCERT_CONTEXT cert = NULL;
    if (CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaWave4Test", CERT_X500_NAME_STR, NULL, subj_buf, &subj.cbData, NULL)) {
        CERT_EXTENSION ext = {0};
        CERT_EXTENSIONS exts = {0};
        BYTE aia_der[256];
        DWORD aia_cb = sizeof(aia_der);
        if (ocsp_url) {
            WCHAR wurl[128];
            MultiByteToWideChar(CP_UTF8, 0, ocsp_url, -1, wurl, 128);
            CERT_ACCESS_DESCRIPTION desc = {0};
            desc.pszAccessMethod = (LPSTR)szOID_PKIX_OCSP;
            desc.AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
            desc.AccessLocation.pwszURL = wurl;
            CERT_AUTHORITY_INFO_ACCESS aia = { 1, &desc };
            if (CryptEncodeObject(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia, aia_der, &aia_cb)) {
                ext.pszObjId = (LPSTR)szOID_AUTHORITY_INFO_ACCESS;
                ext.fCritical = FALSE;
                ext.Value.cbData = aia_cb;
                ext.Value.pbData = aia_der;
                exts.cExtension = 1;
                exts.rgExtension = &ext;
            }
        }
        CRYPT_KEY_PROV_INFO kpi = {0};
        kpi.pwszContainerName = cname;
        kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
        kpi.dwProvType = PROV_RSA_AES;
        kpi.dwKeySpec = AT_SIGNATURE;
        CRYPT_ALGORITHM_IDENTIFIER sig_alg = {0};
        sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
        cert = CertCreateSelfSignCertificate(hprov, &subj, 0, &kpi, &sig_alg, NULL, NULL, exts.cExtension ? &exts : NULL);
    }
    if (hkey) CryptDestroyKey(hkey);
    CryptReleaseContext(hprov, 0);
    return cert;
}

static int g_td_alloc_calls = 0;
static void *WINAPI td_custom_alloc(DWORD n) { g_td_alloc_calls++; return LocalAlloc(LPTR, n); }

static void test_wintrust_cat(PCCERT_CONTEXT test_cert)
{
    HMODULE hw = LoadLibraryA("wintrust.dll");
    CHECK(hw != NULL, "LoadLibrary wintrust.dll");
    if (!hw) return;

    /* TrustOpenStores */
    typedef BOOL (WINAPI *tos_t)(void *, DWORD *, HCERTSTORE *, DWORD);
    tos_t pTrustOpenStores = (tos_t)GetProcAddress(hw, "TrustOpenStores");
    CHECK(pTrustOpenStores != NULL, "TrustOpenStores exported");
    if (pTrustOpenStores) {
        DWORD nstores = 0;
        CHECK(pTrustOpenStores(NULL, &nstores, NULL, 0) && nstores > 0, "TrustOpenStores count=%lu", nstores);
        if (nstores > 0 && nstores <= 16) {
            HCERTSTORE stores[16] = {0};
            DWORD got = nstores;
            CHECK(pTrustOpenStores(NULL, &got, stores, 0) && got == nstores && stores[0] != NULL,
                  "TrustOpenStores open got=%lu s0=%p", got, stores[0]);
            for (DWORD i = 0; i < got; i++) if (stores[i]) CertCloseStore(stores[i], 0);
        }
    }

    /* TrustDecode + TrustFreeDecode (incl. custom pfnAlloc leak check on size query) */
    typedef BOOL (WINAPI *td_t)(void *, DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void **, DWORD *, DWORD);
    typedef void (WINAPI *tfd_t)(void *, void *);
    td_t pTrustDecode = (td_t)GetProcAddress(hw, "TrustDecode");
    tfd_t pTrustFreeDecode = (tfd_t)GetProcAddress(hw, "TrustFreeDecode");
    CHECK(pTrustDecode && pTrustFreeDecode, "TrustDecode/TrustFreeDecode exported");
    if (pTrustDecode && pTrustFreeDecode) {
        /* DER BasicConstraints2: SEQUENCE { BOOLEAN TRUE } */
        static const BYTE bc_der[] = { 0x30, 0x03, 0x01, 0x01, 0xFF };
        DWORD q_cb = 0;
        g_td_alloc_calls = 0;
        BOOL qok = pTrustDecode((void *)td_custom_alloc, X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_der, sizeof(bc_der), 0, NULL, &q_cb, 0);
        CHECK(qok && q_cb >= sizeof(CERT_BASIC_CONSTRAINTS2_INFO) && g_td_alloc_calls == 0,
              "TrustDecode size query with custom pfnAlloc ok=%d cb=%lu allocs=%d", qok, q_cb, g_td_alloc_calls);
        void *decoded = NULL;
        DWORD dec_cb = 0;
        BOOL ok = pTrustDecode(NULL, X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_der, sizeof(bc_der), 0, &decoded, &dec_cb, 0);
        CHECK(ok && decoded != NULL && dec_cb >= sizeof(CERT_BASIC_CONSTRAINTS2_INFO),
              "TrustDecode BasicConstraints2 ok=%d cb=%lu gle=%lu", ok, dec_cb, GetLastError());
        if (decoded) {
            CERT_BASIC_CONSTRAINTS2_INFO *bc = (CERT_BASIC_CONSTRAINTS2_INFO *)decoded;
            CHECK(bc->fCA == TRUE, "TrustDecode fCA=%d", bc->fCA);
            pTrustFreeDecode(NULL, decoded);
        }
    }

    /* ComputeFirstPageHash + exact 4096-byte zero-padded Authenticode page-0 SHA-256 reference check */
    typedef DWORD (WINAPI *cfph_t)(LPCWSTR, LPCWSTR, BYTE *, DWORD);
    cfph_t pComputeFirstPageHash = (cfph_t)GetProcAddress(hw, "ComputeFirstPageHash");
    CHECK(pComputeFirstPageHash != NULL, "ComputeFirstPageHash exported");
    if (pComputeFirstPageHash) {
        WCHAR self_path[MAX_PATH] = {0};
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        SetLastError(0x55AA1234u);
        DWORD sz_ret = pComputeFirstPageHash(L"SHA256", self_path, NULL, 0);
        CHECK(sz_ret == 32 && GetLastError() == 0x55AA1234u,
              "ComputeFirstPageHash size query ret=%lu gle=%#lx", sz_ret, GetLastError());
        BYTE h1[32] = {0}, h2[32] = {0};
        DWORD r1 = pComputeFirstPageHash(L"SHA256", self_path, h1, sizeof(h1));
        CHECK(r1 == 32 && GetLastError() == 0,
              "ComputeFirstPageHash SHA256 ret=%lu gle=%lu", r1, GetLastError());
        DWORD r2 = pComputeFirstPageHash(L"SHA256", self_path, h2, sizeof(h2));
        CHECK(r2 == 32 && memcmp(h1, h2, 32) == 0,
              "ComputeFirstPageHash deterministic");
        /* Reference Authenticode page-0 hash: header bytes up to SizeOfHeaders (omitting CheckSum & CertTable), zero-padded to 4096 */
        HANDLE hf = CreateFileW(self_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE page[4096] = {0};
            DWORD got = 0;
            if (ReadFile(hf, page, sizeof(page), &got, NULL) && got >= 256) {
                DWORD e_lfanew = *(DWORD *)(page + 0x3C);
                DWORD opt_off = e_lfanew + 24;
                WORD magic = *(WORD *)(page + opt_off);
                DWORD sz_hdrs = *(DWORD *)(page + opt_off + 60);
                DWORD dirs_off = opt_off + (magic == 0x20B ? 112 : 96);
                DWORD csum_off = opt_off + 64;
                DWORD cert_off = dirs_off + 4 * 8;
                DWORD hdr_end = sz_hdrs < got ? sz_hdrs : got;
                BYTE packed[4096] = {0};
                DWORD outp = 0;
                for (DWORD i = 0; i < hdr_end && outp < 4096; i++) {
                    if ((i >= csum_off && i < csum_off + 4) || (i >= cert_off && i < cert_off + 8)) continue;
                    packed[outp++] = page[i];
                }
                /* Remaining bytes up to 4096 are already zero-padded */
                BCRYPT_ALG_HANDLE sh = NULL;
                BYTE ref_hash[32] = {0};
                if (BCryptOpenAlgorithmProvider(&sh, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
                    BCryptHash(sh, NULL, 0, packed, 4096, ref_hash, sizeof(ref_hash));
                    BCryptCloseAlgorithmProvider(sh, 0);
                    CHECK(memcmp(h1, ref_hash, 32) == 0, "ComputeFirstPageHash matches 4096-byte zero-padded reference SHA-256");
                }
            }
            CloseHandle(hf);
        }
    }

    /* WTConvertCertCtxToChainInfo */
    typedef BOOL (WINAPI *wtcc_t)(PCCERT_CONTEXT, void *, DWORD);
    wtcc_t pWTConvert = (wtcc_t)GetProcAddress(hw, "WTConvertCertCtxToChainInfo");
    CHECK(pWTConvert != NULL, "WTConvertCertCtxToChainInfo exported");
    if (pWTConvert && test_cert) {
        PCCERT_CHAIN_CONTEXT chain = NULL;
        BOOL ok = pWTConvert(test_cert, &chain, 0);
        CHECK(ok && chain != NULL && chain->cChain > 0,
              "WTConvertCertCtxToChainInfo ok=%d chain=%p gle=%lu", ok, (void *)chain, GetLastError());
        if (chain) CertFreeCertificateChain(chain);
    }

    /* WTHelperIsChainedToMicrosoft */
    typedef BOOL (WINAPI *wtms_t)(PCCERT_CONTEXT, void *, BOOL);
    wtms_t pIsMs = (wtms_t)GetProcAddress(hw, "WTHelperIsChainedToMicrosoft");
    CHECK(pIsMs != NULL, "WTHelperIsChainedToMicrosoft exported");
    if (pIsMs && test_cert) {
        SetLastError(0);
        CHECK(pIsMs(test_cert, NULL, FALSE) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "WTHelperIsChainedToMicrosoft(cert, NULL) -> FALSE, ERROR_INVALID_PARAMETER");
        /* Check against a Microsoft Root CA in the system ROOT store (arg 2 is HCERTSTORE hSiblingStore) */
        HCERTSTORE hRoot = CertOpenSystemStoreW(0, L"ROOT");
        if (hRoot) {
            CHECK(pIsMs(test_cert, hRoot, FALSE) == FALSE, "Self-signed cert is NOT chained to Microsoft");
            PCCERT_CONTEXT cur = NULL;
            int found_ms = 0;
            while ((cur = CertEnumCertificatesInStore(hRoot, cur)) != NULL) {
                char name[256] = {0};
                CertGetNameStringA(cur, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, sizeof(name));
                if (strstr(name, "Microsoft Root Certificate Authority 2010") ||
                    strstr(name, "Microsoft Root Certificate Authority 2011")) {
                    found_ms = 1;
                    CHECK(pIsMs(cur, hRoot, FALSE) == TRUE, "Microsoft Root CA '%s' IS chained to Microsoft", name);
                    CertFreeCertificateContext(cur);
                    break;
                }
            }
            CHECK(found_ms, "Found Microsoft Root CA in system ROOT store");
            CertCloseStore(hRoot, 0);
        }
    }
}

/* ================================================================== 4. Crypt32 Ext */

/* Minimal loopback HTTP server for RFC 3161 TSA and OCSP tests */
typedef struct {
    SOCKET lsock;
    WORD port;
    HANDLE ready;
    int mode; /* 0 = TSA, 1 = OCSP */
    BYTE fixed_resp[1024];
    DWORD fixed_resp_len;
} LoopHttpCtx;

/* Helper: append DER TLV to buffer */
static size_t der_tlv_write(BYTE *dst, BYTE tag, const BYTE *val, size_t len)
{
    size_t pos = 0;
    dst[pos++] = tag;
    if (len < 128) {
        dst[pos++] = (BYTE)len;
    } else if (len < 256) {
        dst[pos++] = 0x81; dst[pos++] = (BYTE)len;
    } else {
        dst[pos++] = 0x82; dst[pos++] = (BYTE)(len >> 8); dst[pos++] = (BYTE)(len & 0xFF);
    }
    if (len) memcpy(dst + pos, val, len);
    return pos + len;
}

/* Build a valid RFC 3161 TimeStampResp wrapping the client's messageImprint (and nonce) */
static size_t build_tsa_resp(const BYTE *req, size_t req_len, BYTE *out)
{
    /* Locate messageImprint SEQUENCE inside TimeStampReq:
     * TimeStampReq ::= SEQUENCE { version INT(1), messageImprint SEQ { algId SEQ, hashedMsg OCTET }, ... } */
    if (req_len < 12 || req[0] != 0x30) return 0;
    size_t p = 1;
    if (req[p] & 0x80) p += 1 + (req[p] & 0x7F); else p += 1;
    /* skip version INTEGER */
    if (p + 2 >= req_len || req[p] != 0x02) return 0;
    p += 2 + req[p + 1];
    /* messageImprint SEQUENCE */
    if (p + 2 >= req_len || req[p] != 0x30) return 0;
    size_t mi_start = p;
    size_t mi_hlen = 2, mi_vlen = req[p + 1];
    if (mi_vlen & 0x80) {
        size_t nb = mi_vlen & 0x7F;
        mi_vlen = 0;
        for (size_t i = 0; i < nb; i++) mi_vlen = (mi_vlen << 8) | req[p + 2 + i];
        mi_hlen = 2 + nb;
    }
    size_t mi_tot = mi_hlen + mi_vlen;
    if (mi_start + mi_tot > req_len) return 0;
    p += mi_tot;
    /* optional policy OID (0x06), optional nonce INTEGER (0x02) */
    const BYTE *nonce_tlv = NULL;
    size_t nonce_tot = 0;
    while (p + 2 <= req_len) {
        BYTE t = req[p];
        size_t hl = 2, vl = req[p + 1];
        if (vl & 0x80) {
            size_t nb = vl & 0x7F;
            vl = 0;
            for (size_t i = 0; i < nb; i++) vl = (vl << 8) | req[p + 2 + i];
            hl = 2 + nb;
        }
        if (p + hl + vl > req_len) break;
        if (t == 0x02) { nonce_tlv = req + p; nonce_tot = hl + vl; }
        p += hl + vl;
    }

    /* Build TSTInfo ::= SEQUENCE { version=1, policy OID, messageImprint, serial=1, genTime, [nonce] } */
    BYTE tst_body[512];
    size_t tb = 0;
    static const BYTE ver1[] = { 0x02, 0x01, 0x01 };
    static const BYTE pol[]  = { 0x06, 0x04, 0x2A, 0x03, 0x04, 0x01 }; /* 1.2.3.4.1 */
    static const BYTE ser1[] = { 0x02, 0x01, 0x07 };
    static const BYTE gtm[]  = { 0x18, 0x0F, '2','0','2','6','0','1','0','1','0','0','0','0','0','0','Z' };
    memcpy(tst_body + tb, ver1, sizeof(ver1)); tb += sizeof(ver1);
    memcpy(tst_body + tb, pol, sizeof(pol)); tb += sizeof(pol);
    memcpy(tst_body + tb, req + mi_start, mi_tot); tb += mi_tot;
    memcpy(tst_body + tb, ser1, sizeof(ser1)); tb += sizeof(ser1);
    memcpy(tst_body + tb, gtm, sizeof(gtm)); tb += sizeof(gtm);
    if (nonce_tlv && nonce_tot < 64) { memcpy(tst_body + tb, nonce_tlv, nonce_tot); tb += nonce_tot; }

    BYTE tst_seq[540];
    size_t tst_len = der_tlv_write(tst_seq, 0x30, tst_body, tb);

    /* Wrap TSTInfo in OCTET STRING -> [0] EXPLICIT -> encapContentInfo (id-ct-TSTInfo 1.2.840.113549.1.9.16.1.4) */
    BYTE tst_oct[560], tst_ctx0[570], encap_body[600], encap_seq[620];
    size_t oct_len = der_tlv_write(tst_oct, 0x04, tst_seq, tst_len);
    size_t c0_len = der_tlv_write(tst_ctx0, 0xA0, tst_oct, oct_len);
    static const BYTE oid_tst[] = { 0x06, 0x0B, 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x09,0x10,0x01,0x04 };
    memcpy(encap_body, oid_tst, sizeof(oid_tst));
    memcpy(encap_body + sizeof(oid_tst), tst_ctx0, c0_len);
    size_t encap_len = der_tlv_write(encap_seq, 0x30, encap_body, sizeof(oid_tst) + c0_len);

    /* SignedData ::= SEQUENCE { version=3, digestAlgs SET{}, encapContentInfo, signerInfos SET{} } */
    BYTE sd_body[700], sd_seq[720], sd_ctx0[740];
    size_t sb = 0;
    static const BYTE ver3[] = { 0x02, 0x01, 0x03 };
    static const BYTE empty_set[] = { 0x31, 0x00 };
    memcpy(sd_body + sb, ver3, sizeof(ver3)); sb += sizeof(ver3);
    memcpy(sd_body + sb, empty_set, sizeof(empty_set)); sb += sizeof(empty_set);
    memcpy(sd_body + sb, encap_seq, encap_len); sb += encap_len;
    memcpy(sd_body + sb, empty_set, sizeof(empty_set)); sb += sizeof(empty_set);
    size_t sd_len = der_tlv_write(sd_seq, 0x30, sd_body, sb);
    size_t sdc0_len = der_tlv_write(sd_ctx0, 0xA0, sd_seq, sd_len);

    /* ContentInfo ::= SEQUENCE { id-signedData 1.2.840.113549.1.7.2, [0] SignedData } */
    static const BYTE oid_sd[] = { 0x06, 0x09, 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x02 };
    BYTE ci_body[780], ci_seq[800];
    memcpy(ci_body, oid_sd, sizeof(oid_sd));
    memcpy(ci_body + sizeof(oid_sd), sd_ctx0, sdc0_len);
    size_t ci_len = der_tlv_write(ci_seq, 0x30, ci_body, sizeof(oid_sd) + sdc0_len);

    /* TimeStampResp ::= SEQUENCE { PKIStatusInfo { status = 0 }, timeStampToken } */
    static const BYTE status_ok[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    BYTE resp_body[850];
    memcpy(resp_body, status_ok, sizeof(status_ok));
    memcpy(resp_body + sizeof(status_ok), ci_seq, ci_len);
    return der_tlv_write(out, 0x30, resp_body, sizeof(status_ok) + ci_len);
}

static DWORD WINAPI loop_http_thread(void *arg)
{
    LoopHttpCtx *c = (LoopHttpCtx *)arg;
    SetEvent(c->ready);
    SOCKET cs = accept(c->lsock, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    BYTE buf[4096];
    int total = 0, hdr_end = -1, clen = 0;
    for (;;) {
        int r = recv(cs, (char *)buf + total, (int)sizeof(buf) - total - 1, 0);
        if (r <= 0) break;
        total += r;
        buf[total] = 0;
        if (hdr_end < 0) {
            char *sep = strstr((char *)buf, "\r\n\r\n");
            if (sep) {
                hdr_end = (int)(sep - (char *)buf) + 4;
                char *cl = strstr((char *)buf, "Content-Length:");
                if (!cl) cl = strstr((char *)buf, "content-length:");
                if (cl) clen = atoi(cl + 15);
            }
        }
        if (hdr_end >= 0 && total >= hdr_end + clen) break;
    }
    BYTE resp[1024];
    size_t rlen = 0;
    const char *ctype = "application/octet-stream";
    if (c->mode == 0 && hdr_end >= 0 && clen > 0) {
        rlen = build_tsa_resp(buf + hdr_end, (size_t)clen, resp);
        ctype = "application/timestamp-reply";
    } else if (c->mode == 1) {
        rlen = c->fixed_resp_len;
        memcpy(resp, c->fixed_resp, rlen);
        ctype = "application/ocsp-response";
    }
    char hdr[256];
    int hlen = wsprintfA(hdr, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                         ctype, (unsigned long)rlen);
    send(cs, hdr, hlen, 0);
    if (rlen) send(cs, (const char *)resp, (int)rlen, 0);
    closesocket(cs);
    return 0;
}

static HANDLE start_loop_http(LoopHttpCtx *c, int mode)
{
    memset(c, 0, sizeof(*c));
    c->mode = mode;
    c->lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c->lsock == INVALID_SOCKET) return NULL;
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(c->lsock, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(c->lsock, 2) != 0) {
        closesocket(c->lsock);
        return NULL;
    }
    int slen = sizeof(sa);
    getsockname(c->lsock, (struct sockaddr *)&sa, &slen);
    c->port = ntohs(sa.sin_port);
    c->ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, loop_http_thread, c, 0, NULL);
    WaitForSingleObject(c->ready, 3000);
    return th;
}

static void test_crypt32_ext(void)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "LoadLibrary crypt32.dll");
    if (!hc) return;

    /* 4a. CryptExportPublicKeyInfoFromBCryptKeyHandle (RSA + ECDSA_P256) */
    typedef BOOL (WINAPI *exp_bk_t)(BCRYPT_KEY_HANDLE, DWORD, LPCSTR, DWORD, void *, PCERT_PUBLIC_KEY_INFO, DWORD *);
    exp_bk_t pExpBK = (exp_bk_t)GetProcAddress(hc, "CryptExportPublicKeyInfoFromBCryptKeyHandle");
    CHECK(pExpBK != NULL, "CryptExportPublicKeyInfoFromBCryptKeyHandle exported");
    if (pExpBK) {
        /* Win11 26100 S136-RP-03 exact error codes: NULL key -> STATUS_INVALID_HANDLE, enc==0 -> ERROR_FILE_NOT_FOUND */
        DWORD zcb = 0;
        CHECK(!pExpBK(NULL, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &zcb) && GetLastError() == 0xC0000008u,
              "ExportBCrypt NULL key gle=0x%lx", GetLastError());
        BCRYPT_ALG_HANDLE halg = NULL;
        BCRYPT_KEY_HANDLE hkey = NULL;
        /* RSA 1024 */
        if (BCryptOpenAlgorithmProvider(&halg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0) {
            if (BCryptGenerateKeyPair(halg, &hkey, 1024, 0) == 0 && BCryptFinalizeKeyPair(hkey, 0) == 0) {
                zcb = 0;
                CHECK(!pExpBK(hkey, 0, NULL, 0, NULL, NULL, &zcb) && GetLastError() == ERROR_FILE_NOT_FOUND,
                      "ExportBCrypt enc=0 gle=%lu", GetLastError());
                DWORD cb = 0;
                CHECK(pExpBK(hkey, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb) && cb > sizeof(CERT_PUBLIC_KEY_INFO),
                      "ExportBCrypt RSA size cb=%lu gle=%lu", cb, GetLastError());
                PCERT_PUBLIC_KEY_INFO info = (PCERT_PUBLIC_KEY_INFO)calloc(1, cb);
                CHECK(info && pExpBK(hkey, X509_ASN_ENCODING, NULL, 0, NULL, info, &cb),
                      "ExportBCrypt RSA fill gle=%lu", GetLastError());
                if (info) {
                    CHECK(info->Algorithm.pszObjId && strcmp(info->Algorithm.pszObjId, szOID_RSA_RSA) == 0,
                          "ExportBCrypt RSA OID='%s'", info->Algorithm.pszObjId ? info->Algorithm.pszObjId : "(null)");
                    CHECK(info->PublicKey.cbData > 100 && info->PublicKey.pbData && info->PublicKey.pbData[0] == 0x30,
                          "ExportBCrypt RSA DER cb=%lu", info->PublicKey.cbData);
                    free(info);
                }
                BCryptDestroyKey(hkey);
            }
            BCryptCloseAlgorithmProvider(halg, 0);
        }
        /* ECDSA_P256 */
        halg = NULL; hkey = NULL;
        if (BCryptOpenAlgorithmProvider(&halg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) == 0) {
            if (BCryptGenerateKeyPair(halg, &hkey, 256, 0) == 0 && BCryptFinalizeKeyPair(hkey, 0) == 0) {
                DWORD cb = 0;
                CHECK(pExpBK(hkey, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb) && cb > sizeof(CERT_PUBLIC_KEY_INFO),
                      "ExportBCrypt ECDSA size cb=%lu gle=%lu", cb, GetLastError());
                PCERT_PUBLIC_KEY_INFO info = (PCERT_PUBLIC_KEY_INFO)calloc(1, cb);
                CHECK(info && pExpBK(hkey, X509_ASN_ENCODING, NULL, 0, NULL, info, &cb),
                      "ExportBCrypt ECDSA fill gle=%lu", GetLastError());
                if (info) {
                    CHECK(info->Algorithm.pszObjId && strcmp(info->Algorithm.pszObjId, "1.2.840.10045.2.1") == 0,
                          "ExportBCrypt ECDSA OID='%s'", info->Algorithm.pszObjId ? info->Algorithm.pszObjId : "(null)");
                    CHECK(info->PublicKey.cbData == 65 && info->PublicKey.pbData && info->PublicKey.pbData[0] == 0x04,
                          "ExportBCrypt ECDSA point cb=%lu b0=0x%02x",
                          info->PublicKey.cbData, info->PublicKey.pbData ? info->PublicKey.pbData[0] : 0);
                    free(info);
                }
                BCryptDestroyKey(hkey);
            }
            BCryptCloseAlgorithmProvider(halg, 0);
        }
        /* Generic BCRYPT_ECDSA_ALGORITHM with nistP256 -> succeeds */
        halg = NULL; hkey = NULL;
        if (BCryptOpenAlgorithmProvider(&halg, L"ECDSA", NULL, 0) == 0) {
            if (BCryptSetProperty(halg, L"ECCCurveName", (PUCHAR)L"nistP256", sizeof(L"nistP256"), 0) == 0 &&
                BCryptGenerateKeyPair(halg, &hkey, 256, 0) == 0 && BCryptFinalizeKeyPair(hkey, 0) == 0) {
                DWORD cb = 0;
                CHECK(pExpBK(hkey, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb) && cb > sizeof(CERT_PUBLIC_KEY_INFO),
                      "ExportBCrypt generic ECDSA nistP256 size cb=%lu gle=%lu", cb, GetLastError());
                BCryptDestroyKey(hkey);
            }
            BCryptCloseAlgorithmProvider(halg, 0);
        }
        /* Generic BCRYPT_ECDH_ALGORITHM with curve25519 -> supported as X25519 (OID 1.3.101.110, Win11 26100 p8s2 L45) */
        halg = NULL; hkey = NULL;
        if (BCryptOpenAlgorithmProvider(&halg, L"ECDH", NULL, 0) == 0) {
            if (BCryptSetProperty(halg, L"ECCCurveName", (PUCHAR)L"curve25519", sizeof(L"curve25519"), 0) == 0 &&
                BCryptGenerateKeyPair(halg, &hkey, 255, 0) == 0 && BCryptFinalizeKeyPair(hkey, 0) == 0) {
                DWORD cb = 0;
                SetLastError(0x55AA1234u);
                CHECK(pExpBK(hkey, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb) && GetLastError() == 0 && cb > sizeof(CERT_PUBLIC_KEY_INFO),
                      "ExportBCrypt curve25519 size cb=%lu gle=%lu", cb, GetLastError());
                PCERT_PUBLIC_KEY_INFO info = (PCERT_PUBLIC_KEY_INFO)calloc(1, cb);
                if (info) {
                    CHECK(pExpBK(hkey, X509_ASN_ENCODING, NULL, 0, NULL, info, &cb) &&
                          info->Algorithm.pszObjId && strcmp(info->Algorithm.pszObjId, "1.3.101.110") == 0 &&
                          info->PublicKey.cbData == 32,
                          "ExportBCrypt curve25519 fill OID=%s cb=%lu",
                          info->Algorithm.pszObjId ? info->Algorithm.pszObjId : "(null)", info->PublicKey.cbData);
                    free(info);
                }
                BCryptDestroyKey(hkey);
            }
            BCryptCloseAlgorithmProvider(halg, 0);
        }
    }
    /* 4b. I_PFXDecrypt (Win11 9-arg @36 PBES2 PBKDF2-HMAC-SHA256 + AES-128-CBC decrypt round-trip) */
    typedef BOOL (WINAPI *pfxdec_t)(LPCSTR, const BYTE *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, LPCWSTR, DWORD);
    pfxdec_t pPfxDec = (pfxdec_t)GetProcAddress(hc, "I_PFXDecrypt");
    CHECK(pPfxDec != NULL, "I_PFXDecrypt exported");
    if (pPfxDec) {
        static const BYTE salt[8] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 };
        static const BYTE iv[16]  = { 16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1 };
        static const WCHAR pwd_w[] = L"TitaniaPfxPwd";
        static const char pwd_u8[] = "TitaniaPfxPwd";
        const char *plain = "Titania-PFX-Secret-Payload!";
        BYTE key[16] = {0};
        BCRYPT_ALG_HANDLE hprf = NULL;
        if (BCryptOpenAlgorithmProvider(&hprf, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
            BCryptDeriveKeyPBKDF2(hprf, (PUCHAR)pwd_u8, (ULONG)strlen(pwd_u8), (PUCHAR)salt, sizeof(salt), 1000, key, sizeof(key), 0);
            BCryptCloseAlgorithmProvider(hprf, 0);
        }
        BYTE iv_copy[16]; memcpy(iv_copy, iv, 16);
        BYTE ct[64] = {0}; ULONG ct_len = 0;
        BCRYPT_ALG_HANDLE aes = NULL; BCRYPT_KEY_HANDLE akey = NULL;
        if (BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) {
            BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
            if (BCryptGenerateSymmetricKey(aes, &akey, NULL, 0, key, sizeof(key), 0) == 0) {
                BCryptEncrypt(akey, (PUCHAR)plain, (ULONG)strlen(plain), NULL, iv_copy, 16, ct, sizeof(ct), &ct_len, BCRYPT_BLOCK_PADDING);
                BCryptDestroyKey(akey);
            }
            BCryptCloseAlgorithmProvider(aes, 0);
        }
        /* DER PBES2-params: PBKDF2(salt=8B, iter=1000=0x03E8, prf=hmacWithSHA256) + aes128-CBC(iv=16B) */
        static const BYTE pbes2_params[] = {
            0x30, 0x4A,
              0x30, 0x29,
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C,
                0x30, 0x1C,
                  0x04, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                  0x02, 0x02, 0x03, 0xE8,
                  0x30, 0x0C,
                    0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09,
                    0x05, 0x00,
              0x30, 0x1D,
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
                0x04, 0x10, 16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1
        };
        CHECK(ct_len > 0, "BCryptEncrypt produced ct_len=%lu", ct_len);
        if (ct_len > 0) {
            DWORD out_cb = 0;
            CHECK(pPfxDec("1.2.840.113549.1.5.13", pbes2_params, sizeof(pbes2_params), ct, ct_len, NULL, &out_cb,
                          pwd_w, (DWORD)(wcslen(pwd_w) * sizeof(WCHAR))) && out_cb == strlen(plain),
                  "I_PFXDecrypt size query cb=%lu gle=%lu", out_cb, GetLastError());
            BYTE out[64] = {0};
            out_cb = sizeof(out);
            CHECK(pPfxDec("1.2.840.113549.1.5.13", pbes2_params, sizeof(pbes2_params), ct, ct_len, out, &out_cb,
                          pwd_w, (DWORD)(wcslen(pwd_w) * sizeof(WCHAR))) && out_cb == strlen(plain) &&
                  memcmp(out, plain, strlen(plain)) == 0,
                  "I_PFXDecrypt round-trip cb=%lu gle=%lu", out_cb, GetLastError());
        }
    }

    /* 4c. CryptRetrieveTimeStamp over loopback RFC 3161 HTTP */
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    typedef struct {
        DWORD cbEncoded;
        BYTE *pbEncoded;
        struct {
            DWORD dwVersion;
            LPSTR pszTSAPolicyId;
            CRYPT_ALGORITHM_IDENTIFIER HashAlgorithm;
            CRYPT_DER_BLOB HashedMessage;
            CRYPT_INTEGER_BLOB SerialNumber;
            FILETIME ftTime;
            void *pvAccuracy;
            BOOL fOrdering;
            CRYPT_DER_BLOB Nonce;
            CRYPT_DER_BLOB Tsa;
            DWORD cExtension;
            PCERT_EXTENSION rgExtension;
        } *pTimeStamp;
    } T_TS_CTX;
    typedef BOOL (WINAPI *rts_t)(LPCWSTR, DWORD, DWORD, LPCSTR, const void *, const BYTE *, DWORD, T_TS_CTX **, PCCERT_CONTEXT *, HCERTSTORE *);
    rts_t pRetrieveTS = (rts_t)GetProcAddress(hc, "CryptRetrieveTimeStamp");
    CHECK(pRetrieveTS != NULL, "CryptRetrieveTimeStamp exported");
    if (pRetrieveTS) {
        LoopHttpCtx srv;
        HANDLE th = start_loop_http(&srv, 0);
        CHECK(th != NULL && srv.port != 0, "Loopback TSA server port=%u", srv.port);
        if (th) {
            WCHAR url[128];
            wsprintfW(url, L"http://127.0.0.1:%u/tsa", srv.port);
            const BYTE data[] = "timestamp-this-data";
            T_TS_CTX *tctx = NULL;
            BOOL ok = pRetrieveTS(url, 0, 5000, szOID_NIST_sha256, NULL, data, sizeof(data) - 1, &tctx, NULL, NULL);
            CHECK(ok && tctx != NULL && tctx->cbEncoded > 0 && tctx->pTimeStamp != NULL,
                  "CryptRetrieveTimeStamp ok=%d ctx=%p gle=%lu", ok, (void *)tctx, GetLastError());
            /* CryptVerifyTimeStampSignature: unsigned token must FAIL */
            typedef BOOL (WINAPI *vts_t)(const BYTE *, DWORD, const BYTE *, DWORD, HCERTSTORE, T_TS_CTX **, PCCERT_CONTEXT *, HCERTSTORE *);
            vts_t pVerifyTS = (vts_t)GetProcAddress(hc, "CryptVerifyTimeStampSignature");
            CHECK(pVerifyTS != NULL, "CryptVerifyTimeStampSignature exported");
            if (tctx && tctx->pTimeStamp) {
                CHECK(tctx->pTimeStamp->HashedMessage.cbData == 32,
                      "TimeStamp HashedMessage cb=%lu", tctx->pTimeStamp->HashedMessage.cbData);
                CHECK(tctx->pTimeStamp->dwVersion == 1, "TimeStamp dwVersion=%lu", tctx->pTimeStamp->dwVersion);
                if (pVerifyTS) {
                    T_TS_CTX *vctx = NULL;
                    CHECK(!pVerifyTS(tctx->pbEncoded, tctx->cbEncoded, data, sizeof(data) - 1, NULL, &vctx, NULL, NULL),
                          "CryptVerifyTimeStampSignature rejects unsigned token");
                    if (vctx) CryptMemFree(vctx);
                }
                CryptMemFree(tctx);
            }
            closesocket(srv.lsock);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            CloseHandle(srv.ready);

            /* CryptVerifyTimeStampSignature on a real CMS-signed TSTInfo token (valid vs tampered vs empty-data) */
            if (pVerifyTS) {
                PCCERT_CONTEXT scert = make_self_signed_cert(NULL);
                if (scert) {
                    BYTE msg_hash[32] = {0};
                    BCRYPT_ALG_HANDLE sh = NULL;
                    if (BCryptOpenAlgorithmProvider(&sh, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
                        BCryptHash(sh, NULL, 0, (PUCHAR)data, sizeof(data) - 1, msg_hash, sizeof(msg_hash));
                        BCryptCloseAlgorithmProvider(sh, 0);
                    }
                    /* Build DER TSTInfo with fractional genTime */
                    BYTE mi_alg[] = { 0x30, 0x0D, 0x06, 0x09, 0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01, 0x05, 0x00 };
                    BYTE mi_h[40], mi_body[64], mi_seq[70];
                    size_t mhl = der_tlv_write(mi_h, 0x04, msg_hash, 32);
                    memcpy(mi_body, mi_alg, sizeof(mi_alg));
                    memcpy(mi_body + sizeof(mi_alg), mi_h, mhl);
                    size_t msl = der_tlv_write(mi_seq, 0x30, mi_body, sizeof(mi_alg) + mhl);
                    BYTE tst_b[160], tst_der[180];
                    size_t tb = 0;
                    static const BYTE v1[] = { 0x02, 0x01, 0x01 };
                    static const BYTE pol[] = { 0x06, 0x04, 0x2A, 0x03, 0x04, 0x01 };
                    static const BYTE ser[] = { 0x02, 0x01, 0x09 };
                    static const BYTE gtm[] = { 0x18, 0x13, '2','0','2','6','0','2','2','8','1','2','3','4','5','6','.','5','0','0','Z' };
                    memcpy(tst_b + tb, v1, sizeof(v1)); tb += sizeof(v1);
                    memcpy(tst_b + tb, pol, sizeof(pol)); tb += sizeof(pol);
                    memcpy(tst_b + tb, mi_seq, msl); tb += msl;
                    memcpy(tst_b + tb, ser, sizeof(ser)); tb += sizeof(ser);
                    memcpy(tst_b + tb, gtm, sizeof(gtm)); tb += sizeof(gtm);
                    size_t tst_len = der_tlv_write(tst_der, 0x30, tst_b, tb);

                    /* CMS-sign TSTInfo with inner OID id-ct-TSTInfo (1.2.840.113549.1.9.16.1.4) */
                    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hprov = 0;
                    DWORD kspec = 0; BOOL free_prov = FALSE;
                    if (CryptAcquireCertificatePrivateKey(scert, 0, NULL, &hprov, &kspec, &free_prov)) {
                        CMSG_SIGNER_ENCODE_INFO sei = {0};
                        sei.cbSize = sizeof(sei);
                        sei.pCertInfo = scert->pCertInfo;
                        sei.hCryptProv = hprov;
                        sei.dwKeySpec = kspec;
                        sei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
                        CERT_BLOB cblob = { scert->cbCertEncoded, scert->pbCertEncoded };
                        CMSG_SIGNED_ENCODE_INFO sinfo = {0};
                        sinfo.cbSize = sizeof(sinfo);
                        sinfo.cSigners = 1;
                        sinfo.rgSigners = &sei;
                        sinfo.cCertEncoded = 1;
                        sinfo.rgCertEncoded = &cblob;
                        HCRYPTMSG hmsg = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                              CMSG_CMS_ENCAPSULATED_CONTENT_FLAG, CMSG_SIGNED, &sinfo,
                                                              "1.2.840.113549.1.9.16.1.4", NULL);
                        if (hmsg) {
                            if (CryptMsgUpdate(hmsg, tst_der, (DWORD)tst_len, TRUE)) {
                                DWORD enc_cb = 0;
                                if (CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, NULL, &enc_cb) && enc_cb > 0) {
                                    BYTE *enc = (BYTE *)malloc(enc_cb);
                                    if (enc && CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, enc, &enc_cb)) {
                                        T_TS_CTX *vctx = NULL;
                                        PCCERT_CONTEXT tsa_c = NULL;
                                        CHECK(pVerifyTS(enc, enc_cb, data, sizeof(data) - 1, NULL, &vctx, &tsa_c, NULL) &&
                                              vctx != NULL && tsa_c != NULL,
                                              "CryptVerifyTimeStampSignature accepts valid CMS-signed token gle=%lu", GetLastError());
                                        if (vctx) CryptMemFree(vctx);
                                        if (tsa_c) CertFreeCertificateContext(tsa_c);
                                        /* Empty data (data != NULL, data_len == 0) must FAIL hash check */
                                        CHECK(!pVerifyTS(enc, enc_cb, (const BYTE *)"", 0, NULL, NULL, NULL, NULL),
                                              "CryptVerifyTimeStampSignature rejects empty-data mismatch");
                                        /* Tampered signature byte must FAIL */
                                        enc[enc_cb - 1] ^= 0xFF;
                                        CHECK(!pVerifyTS(enc, enc_cb, data, sizeof(data) - 1, NULL, NULL, NULL, NULL),
                                              "CryptVerifyTimeStampSignature rejects tampered token");
                                    }
                                    free(enc);
                                }
                            }
                            CryptMsgClose(hmsg);
                        }
                        if (free_prov) CryptReleaseContext(hprov, 0);
                    }
                    CertFreeCertificateContext(scert);
                }
            }
        }
    }

    /* 4d. CertGetServerOcspResponseContext over loopback HTTP */
    typedef struct { DWORD cbSize; BYTE *pbEncodedOcspResponse; DWORD cbEncodedOcspResponse; } T_OCSP_CTX;
    typedef HANDLE (WINAPI *coso_t)(PCCERT_CHAIN_CONTEXT, DWORD, void *);
    typedef void   (WINAPI *ccso_t)(HANDLE, DWORD);
    typedef const T_OCSP_CTX *(WINAPI *cgso_t)(HANDLE, DWORD, void *);
    typedef void   (WINAPI *casoc_t)(const T_OCSP_CTX *);
    typedef void   (WINAPI *cfsoc_t)(const T_OCSP_CTX *);
    coso_t  pOpenOcsp  = (coso_t)GetProcAddress(hc, "CertOpenServerOcspResponse");
    ccso_t  pCloseOcsp = (ccso_t)GetProcAddress(hc, "CertCloseServerOcspResponse");
    cgso_t  pGetOcsp   = (cgso_t)GetProcAddress(hc, "CertGetServerOcspResponseContext");
    casoc_t pAddRefCtx = (casoc_t)GetProcAddress(hc, "CertAddRefServerOcspResponseContext");
    cfsoc_t pFreeCtx   = (cfsoc_t)GetProcAddress(hc, "CertFreeServerOcspResponseContext");
    if (pOpenOcsp && pCloseOcsp && pGetOcsp && pAddRefCtx && pFreeCtx) {
        LoopHttpCtx osrv;
        HANDLE oth = start_loop_http(&osrv, 1);
        /* Valid minimal DER OCSPResponse: SEQUENCE { ENUMERATED 0 (successful) } */
        static const BYTE ocsp_ok_der[] = { 0x30, 0x03, 0x0A, 0x01, 0x00 };
        memcpy(osrv.fixed_resp, ocsp_ok_der, sizeof(ocsp_ok_der));
        osrv.fixed_resp_len = sizeof(ocsp_ok_der);
        if (oth) {
            char ourl[128];
            wsprintfA(ourl, "http://127.0.0.1:%u/ocsp", osrv.port);
            PCCERT_CONTEXT ocert = make_self_signed_cert(ourl);
            CHECK(ocert != NULL, "Self-signed cert with OCSP AIA created");
            if (ocert) {
                CERT_CHAIN_PARA cp = { sizeof(cp) };
                PCCERT_CHAIN_CONTEXT ch = NULL;
                if (CertGetCertificateChain(NULL, ocert, NULL, NULL, &cp, 0, NULL, &ch) && ch) {
                    HANDLE ho = pOpenOcsp(ch, 0, NULL);
                    CHECK(ho != NULL, "CertOpenServerOcspResponse");
                    if (ho) {
                        const T_OCSP_CTX *octx = pGetOcsp(ho, 0, NULL);
                        CHECK(octx != NULL && octx->cbSize == sizeof(T_OCSP_CTX) &&
                              octx->cbEncodedOcspResponse == sizeof(ocsp_ok_der) &&
                              memcmp(octx->pbEncodedOcspResponse, ocsp_ok_der, sizeof(ocsp_ok_der)) == 0,
                              "CertGetServerOcspResponseContext ctx=%p gle=%lu", (const void *)octx, GetLastError());
                        if (octx) {
                            pAddRefCtx(octx);
                            pFreeCtx(octx);
                            pFreeCtx(octx);
                        }
                        pCloseOcsp(ho, 0);
                    }
                    CertFreeCertificateChain(ch);
                }
                CertFreeCertificateContext(ocert);
            }
            closesocket(osrv.lsock);
            WaitForSingleObject(oth, 3000);
            CloseHandle(oth);
            CloseHandle(osrv.ready);
        }
    }
    WSACleanup();
}

/* ================================================================== 5. ComDlg */

static volatile int g_ofn_tmpl_seen = 0;

static DWORD WINAPI ofn_cancel_thread(void *arg)
{
    (void)arg;
    HWND host = NULL;
    for (int i = 0; i < 150; i++) {
        host = FindWindowW(L"TitaniaOfnHost", L"Wave4TmplOnly");
        if (host) {
            HWND child = GetWindow(host, GW_CHILD);
            while (child) {
                if (GetDlgItem(child, 7777) != NULL) {
                    g_ofn_tmpl_seen = 1;
                    PostMessageW(host, WM_COMMAND, IDCANCEL, 0);
                    return 0;
                }
                child = GetWindow(child, GW_HWNDNEXT);
            }
            if (i > 40) {
                PostMessageW(host, WM_COMMAND, IDCANCEL, 0);
                return 0;
            }
        }
        Sleep(10);
    }
    return 0;
}

static HRESULT STDMETHODCALLTYPE failps_qi(IPropertyStore *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyStore)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE failps_ref(IPropertyStore *This) { (void)This; return 1; }
static HRESULT STDMETHODCALLTYPE failps_getcount(IPropertyStore *This, DWORD *c) { (void)This; (void)c; return E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE failps_getat(IPropertyStore *This, DWORD i, PROPERTYKEY *k) { (void)This; (void)i; (void)k; return E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE failps_getval(IPropertyStore *This, REFPROPERTYKEY k, PROPVARIANT *v) { (void)This; (void)k; (void)v; return E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE failps_setval(IPropertyStore *This, REFPROPERTYKEY k, REFPROPVARIANT v) { (void)This; (void)k; (void)v; return E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE failps_commit(IPropertyStore *This) { (void)This; return E_ACCESSDENIED; }
static IPropertyStoreVtbl g_failps_vtbl = { failps_qi, failps_ref, failps_ref, failps_getcount, failps_getat, failps_getval, failps_setval, failps_commit };

static void test_comdlg(void)
{
    /* 5a. GetOpenFileNameW with OFN_ENABLETEMPLATEHANDLE (NO OFN_ENABLEHOOK) -> routes to in-process dialog */
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE hdr;
        WORD menu, cls, title; /* 18 + 6 = 24 bytes (already DWORD-aligned) */
        DLGITEMTEMPLATE item;
        WORD icls_ff, icls_static;
        WORD ititle;
        WORD iextra;
    } tmpl;
#pragma pack(pop)
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.hdr.style = WS_CHILD | DS_CONTROL;
    tmpl.hdr.cdit = 1;
    tmpl.hdr.cx = 80;
    tmpl.hdr.cy = 20;
    tmpl.item.style = WS_CHILD | WS_VISIBLE;
    tmpl.item.x = 2; tmpl.item.y = 2; tmpl.item.cx = 40; tmpl.item.cy = 10;
    tmpl.item.id = 7777;
    tmpl.icls_ff = 0xFFFF;
    tmpl.icls_static = 0x0082; /* Static */

    WCHAR fbuf[MAX_PATH] = {0};
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hInstance = (HINSTANCE)&tmpl;
    ofn.lpstrFile = fbuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = L"Wave4TmplOnly";
    ofn.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATEHANDLE | OFN_NOCHANGEDIR;

    g_ofn_tmpl_seen = 0;
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    typedef BOOL (WINAPI *gofnw_t)(LPOPENFILENAMEW);
    typedef DWORD (WINAPI *cdee_t)(void);
    gofnw_t pGetOpenFileNameW = hcd ? (gofnw_t)GetProcAddress(hcd, "GetOpenFileNameW") : NULL;
    cdee_t pCommDlgExtendedError = hcd ? (cdee_t)GetProcAddress(hcd, "CommDlgExtendedError") : NULL;
    CHECK(pGetOpenFileNameW && pCommDlgExtendedError, "comdlg32 exports");
    HANDLE cth = CreateThread(NULL, 0, ofn_cancel_thread, NULL, 0, NULL);
    BOOL ok = pGetOpenFileNameW ? pGetOpenFileNameW(&ofn) : TRUE;
    DWORD cderr = pCommDlgExtendedError ? pCommDlgExtendedError() : 0xDEAD;
    if (cth) { WaitForSingleObject(cth, 3000); CloseHandle(cth); }
    CHECK(!ok && cderr == 0 && g_ofn_tmpl_seen == 1,
          "OFN_ENABLETEMPLATEHANDLE in-proc dialog ok=%d cderr=0x%lx tmpl_seen=%d", ok, cderr, g_ofn_tmpl_seen);

    /* OFN_ENABLETEMPLATE* missing hInstance / lpTemplateName must fail with CDERR_NOHINSTANCE / CDERR_NOTEMPLATE */
    if (pGetOpenFileNameW && pCommDlgExtendedError) {
        OPENFILENAMEW bad = {0};
        bad.lStructSize = sizeof(bad);
        bad.lpstrFile = fbuf;
        bad.nMaxFile = MAX_PATH;
        bad.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATEHANDLE;
        CHECK(!pGetOpenFileNameW(&bad) && pCommDlgExtendedError() == 0x0004 /* CDERR_NOHINSTANCE */,
              "OFN_ENABLETEMPLATEHANDLE NULL hInstance -> 0x%lx", pCommDlgExtendedError());
        bad.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATE;
        CHECK(!pGetOpenFileNameW(&bad) && pCommDlgExtendedError() == 0x0004 /* CDERR_NOHINSTANCE */,
              "OFN_ENABLETEMPLATE NULL hInstance -> 0x%lx", pCommDlgExtendedError());
        bad.hInstance = GetModuleHandleW(NULL);
        CHECK(!pGetOpenFileNameW(&bad) && pCommDlgExtendedError() == 0x0006 /* CDERR_FINDRESFAILURE */,
              "OFN_ENABLETEMPLATE NULL lpTemplateName -> 0x%lx", pCommDlgExtendedError());
    }

    /* 5b. IFileSaveDialog SetProperties / SetCollectedProperties / GetProperties / ApplyProperties */
    IFileSaveDialog *fsd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&fsd);
    CHECK(hr == S_OK && fsd != NULL, "CoCreate FileSaveDialog hr=0x%lx", (unsigned long)hr);
    if (fsd) {
        /* Before SetProperties/SetCollectedProperties -> E_UNEXPECTED */
        IPropertyStore *ps = (IPropertyStore *)(ULONG_PTR)0xdeadbeef;
        CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED && ps == (IPropertyStore *)(ULONG_PTR)0xdeadbeef,
              "GetProperties before Set -> E_UNEXPECTED");

        /* Win11 26100 (p8s5 fsd_getprop_coll): SetCollectedProperties(NULL, FALSE) succeeds
         * without enabling property collection, so GetProperties stays E_UNEXPECTED and leaves *ppStore untouched. */
        CHECK(IFileSaveDialog_SetCollectedProperties(fsd, NULL, FALSE) == S_OK, "SetCollectedProperties");
        ps = (IPropertyStore *)(ULONG_PTR)0xdeadbeef;
        CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED && ps == (IPropertyStore *)(ULONG_PTR)0xdeadbeef,
              "GetProperties after SetCollectedProperties(NULL, FALSE) -> E_UNEXPECTED");

        /* SetProperties stores caller's IPropertyStore; before Show() Win11 26100 GetProperties stays E_UNEXPECTED. */
        IPropertyStore *ps_in = NULL;
        HMODULE hps = LoadLibraryA("propsys.dll");
        typedef HRESULT (WINAPI *pscmps_t)(REFIID, void **);
        pscmps_t pPSCreateMem = hps ? (pscmps_t)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
        hr = pPSCreateMem ? pPSCreateMem(&IID_IPropertyStore, (void **)&ps_in) : E_FAIL;
        CHECK(hr == S_OK && ps_in != NULL, "PSCreateMemoryPropertyStore hr=0x%lx", (unsigned long)hr);
        if (ps_in) {
            PROPERTYKEY pk = { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } }, 2 /* PIDSI_TITLE */ };
            PROPVARIANT val;
            PropVariantInit(&val);
            val.vt = VT_LPWSTR;
            val.pwszVal = L"Wave4Title";
            CHECK(IPropertyStore_SetValue(ps_in, &pk, &val) == S_OK, "SetValue PKEY_Title");
            CHECK(IFileSaveDialog_SetProperties(fsd, ps_in) == S_OK, "SetProperties");
            IPropertyStore *ps_out = (IPropertyStore *)(ULONG_PTR)0xdeadbeef;
            CHECK(IFileSaveDialog_GetProperties(fsd, &ps_out) == E_UNEXPECTED &&
                  ps_out == (IPropertyStore *)(ULONG_PTR)0xdeadbeef,
                  "GetProperties before Show -> E_UNEXPECTED");

            /* ApplyProperties on a real temp file IShellItem */
            WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
            GetTempPathW(MAX_PATH, tdir);
            GetTempFileNameW(tdir, L"w4p", 0, tfile);
            IShellItem *si = NULL;
            if (SHCreateItemFromParsingName(tfile, NULL, &IID_IShellItem, (void **)&si) == S_OK && si) {
                CHECK(IFileSaveDialog_ApplyProperties(fsd, si, ps_in, NULL, NULL) == S_OK, "ApplyProperties on real item");
                IPropertyStore fail_ps = { &g_failps_vtbl };
                CHECK(IFileSaveDialog_ApplyProperties(fsd, si, &fail_ps, NULL, NULL) == E_ACCESSDENIED,
                      "ApplyProperties propagates IPropertyStore error");
                IShellItem2 *si2 = NULL;
                if (IShellItem_QueryInterface(si, &IID_IShellItem2, (void **)&si2) == S_OK && si2) {
                    IPropertyStore *item_ps = NULL;
                    if (IShellItem2_GetPropertyStore(si2, GPS_DEFAULT, &IID_IPropertyStore, (void **)&item_ps) == S_OK && item_ps) {
                        PROPVARIANT applied;
                        PropVariantInit(&applied);
                        CHECK(IPropertyStore_GetValue(item_ps, &pk, &applied) == S_OK && applied.vt == VT_LPWSTR &&
                              applied.pwszVal && wcscmp(applied.pwszVal, L"Wave4Title") == 0,
                              "ApplyProperties propagated PKEY_Title vt=%u", applied.vt);
                        PropVariantClear(&applied);
                        IPropertyStore_Release(item_ps);
                    }
                    IShellItem2_Release(si2);
                }
                IShellItem_Release(si);
            }
            DeleteFileW(tfile);
            IPropertyStore_Release(ps_in);
        }

        /* Win11 26100 parity: RemoveAllControlItems stays E_NOTIMPL */
        IFileDialogCustomize *fdc = NULL;
        if (IFileSaveDialog_QueryInterface(fsd, &IID_IFileDialogCustomize, (void **)&fdc) == S_OK && fdc) {
            CHECK(IFileDialogCustomize_AddComboBox(fdc, 20) == S_OK, "AddComboBox");
            CHECK(IFileDialogCustomize_RemoveAllControlItems(fdc, 20) == E_NOTIMPL, "RemoveAllControlItems Win11 E_NOTIMPL");
            IFileDialogCustomize_Release(fdc);
        }
        IFileSaveDialog_Release(fsd);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dplay();
    test_process_loopback();
    PCCERT_CONTEXT cert = make_self_signed_cert(NULL);
    CHECK(cert != NULL, "make_self_signed_cert");
    test_wintrust_cat(cert);
    if (cert) CertFreeCertificateContext(cert);
    test_crypt32_ext();
    test_comdlg();
    CoUninitialize();
    if (g_fails) {
        printf("TEST_STUBS_P0_W4_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_STUBS_P0_W4_1440 OK\n");
    return 0;
}
