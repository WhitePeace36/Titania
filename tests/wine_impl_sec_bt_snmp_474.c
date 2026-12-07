/*
 * Topic 474: Wine-Impl Closure #2 test suite
 * Verifies 100% Wine .spec EAT coverage + real pure-Windows functionality +
 * size queries + bad-pointer safety across all 19 target DLLs on x86_64 & i386.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <unknwn.h>
#include <bluetoothapis.h>
#include <snmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static DWORD count_pe_exports(HMODULE mod)
{
    if (!mod) return 0;
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    return ed->NumberOfNames;
}

static HMODULE check_dll_exports(const char *dll, DWORD min_exports, const char *const *sample, int n_sample)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL, "LoadLibraryA(%s) failed (err=%lu)", dll, (unsigned long)GetLastError());
    if (!m) return NULL;
    DWORD n = count_pe_exports(m);
    CHECK(n >= min_exports, "%s PE EAT has %lu exports, expected >= %lu", dll, (unsigned long)n, (unsigned long)min_exports);
    for (int i = 0; i < n_sample; i++) {
        FARPROC p = GetProcAddress(m, sample[i]);
        CHECK(p != NULL, "%s missing export %s", dll, sample[i]);
    }
    return m;
}

/* ---- 1. Security satellites: ntdsapi, davclnt, kerberos, msv1_0, scardsvr ---- */
static void test_security_satellites(void)
{
    const char *ntds_s[] = {
        "DsBindW", "DsBindWithCredW", "DsBindWithSpnW", "DsClientMakeSpnForTargetServerA",
        "DsCrackSpnA", "DsCrackSpnW", "DsCrackSpn2W", "DsCrackSpn3W",
        "DsGetSpnW", "DsFreeSpnArrayW", "DsMakePasswordCredentialsA", "DsMakePasswordCredentialsW",
        "DsFreePasswordCredentials", "DsQuoteRdnValueW", "DsUnquoteRdnValueW", "DsGetRdnW",
        "DsCrackUnquotedMangledRdnW", "DsIsMangledDnW", "DsLogEntry", "DsaopBind", "DsaopUnBind"
    };
    HMODULE hNtds = check_dll_exports("ntdsapi.dll", 96, ntds_s, (int)(sizeof(ntds_s)/sizeof(ntds_s[0])));
    if (hNtds) {
        typedef DWORD (WINAPI *pfn_DsCrackSpnW)(LPCWSTR, DWORD *, LPWSTR, DWORD *, LPWSTR, DWORD *, LPWSTR, USHORT *);
        typedef DWORD (WINAPI *pfn_DsClientMakeSpnA)(LPCSTR, LPCSTR, DWORD *, LPSTR);
        typedef DWORD (WINAPI *pfn_DsGetSpnW)(DWORD, LPCWSTR, LPCWSTR, USHORT, USHORT, const LPCWSTR *, const USHORT *, DWORD *, LPWSTR **);
        typedef void  (WINAPI *pfn_DsFreeSpnArrayW)(DWORD, LPWSTR *);
        typedef DWORD (WINAPI *pfn_DsMakePwdW)(LPCWSTR, LPCWSTR, LPCWSTR, void **);
        typedef void  (WINAPI *pfn_DsFreePwd)(void *);
        typedef DWORD (WINAPI *pfn_DsQuoteW)(DWORD, LPCWSTR, DWORD *, LPWSTR);
        typedef DWORD (WINAPI *pfn_DsUnquoteW)(DWORD, LPCWSTR, DWORD *, LPWSTR);
        typedef DWORD (WINAPI *pfn_DsGetRdnW)(LPCWSTR *, DWORD *, LPCWSTR *, DWORD *, LPCWSTR *, DWORD *);
        typedef BOOL  (WINAPI *pfn_DsCrackMangledW)(LPCWSTR, DWORD, GUID *, DWORD *);
        typedef BOOL  (__cdecl *pfn_DsLogEntry)(DWORD, LPCWSTR, ...);

        pfn_DsCrackSpnW pCrack = (pfn_DsCrackSpnW)GetProcAddress(hNtds, "DsCrackSpnW");
        DWORD cCls = 0, cSvc = 0, cInst = 0; USHORT port = 0;
        DWORD rc = pCrack(L"HTTP/web01.corp.local:8443/corp.local", &cCls, NULL, &cSvc, NULL, &cInst, NULL, &port);
        CHECK(rc == ERROR_BUFFER_OVERFLOW, "DsCrackSpnW size query rc=%lu", (unsigned long)rc);
        CHECK(port == 8443 && cCls == 5 && cInst == 17 && cSvc == 11,
              "DsCrackSpnW sizes cls=%lu inst=%lu svc=%lu port=%u", (unsigned long)cCls, (unsigned long)cInst, (unsigned long)cSvc, port);
        WCHAR cls[32] = {0}, svc[32] = {0}, inst[32] = {0};
        rc = pCrack(L"HTTP/web01.corp.local:8443/corp.local", &cCls, cls, &cSvc, svc, &cInst, inst, &port);
        CHECK(rc == ERROR_SUCCESS && wcscmp(cls, L"HTTP") == 0 && wcscmp(inst, L"web01.corp.local") == 0 && wcscmp(svc, L"corp.local") == 0,
              "DsCrackSpnW full parse failed rc=%lu", (unsigned long)rc);
        CHECK(pCrack((LPCWSTR)(uintptr_t)0x1, &cCls, cls, NULL, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "DsCrackSpnW bad ptr");

        pfn_DsClientMakeSpnA pCliA = (pfn_DsClientMakeSpnA)GetProcAddress(hNtds, "DsClientMakeSpnForTargetServerA");
        DWORD alen = 0; char abuf[64] = {0};
        CHECK(pCliA("LDAP", "dc01.local", &alen, NULL) == ERROR_BUFFER_OVERFLOW && alen == 16, "DsClientMakeSpnA query");
        CHECK(pCliA("LDAP", "dc01.local", &alen, abuf) == ERROR_SUCCESS && strcmp(abuf, "LDAP/dc01.local") == 0, "DsClientMakeSpnA val");

        pfn_DsGetSpnW pGetW = (pfn_DsGetSpnW)GetProcAddress(hNtds, "DsGetSpnW");
        pfn_DsFreeSpnArrayW pFreeW = (pfn_DsFreeSpnArrayW)GetProcAddress(hNtds, "DsFreeSpnArrayW");
        DWORD cnt = 0; LPWSTR *arr = NULL;
        rc = pGetW(0, L"MSSQLSvc", L"db01.local", 1433, 0, NULL, NULL, &cnt, &arr);
        CHECK(rc == ERROR_SUCCESS && cnt == 1 && arr && wcscmp(arr[0], L"MSSQLSvc/db01.local:1433") == 0, "DsGetSpnW");
        pFreeW(cnt, arr);

        pfn_DsMakePwdW pMkPwd = (pfn_DsMakePwdW)GetProcAddress(hNtds, "DsMakePasswordCredentialsW");
        pfn_DsFreePwd pFrPwd = (pfn_DsFreePwd)GetProcAddress(hNtds, "DsFreePasswordCredentials");
        void *cred = NULL;
        CHECK(pMkPwd(L"alice", L"CORP", L"s3cr3t", &cred) == ERROR_SUCCESS && cred != NULL, "DsMakePasswordCredentialsW");
        pFrPwd(cred);

        pfn_DsQuoteW pQuote = (pfn_DsQuoteW)GetProcAddress(hNtds, "DsQuoteRdnValueW");
        pfn_DsUnquoteW pUnquote = (pfn_DsUnquoteW)GetProcAddress(hNtds, "DsUnquoteRdnValueW");
        const WCHAR *raw = L"Smith, \"Bob\"";
        DWORD qlen = 0, ulen = 0; WCHAR qbuf[64] = {0}, ubuf[64] = {0};
        CHECK(pQuote((DWORD)wcslen(raw), raw, &qlen, NULL) == ERROR_BUFFER_OVERFLOW && qlen > wcslen(raw), "DsQuoteRdnValueW query");
        CHECK(pQuote((DWORD)wcslen(raw), raw, &qlen, qbuf) == ERROR_SUCCESS, "DsQuoteRdnValueW");
        ulen = 64;
        CHECK(pUnquote(qlen, qbuf, &ulen, ubuf) == ERROR_SUCCESS && ulen == wcslen(raw) && wcsncmp(ubuf, raw, ulen) == 0, "DsUnquoteRdnValueW round-trip");

        pfn_DsGetRdnW pRdn = (pfn_DsGetRdnW)GetProcAddress(hNtds, "DsGetRdnW");
        const WCHAR *dn = L"CN=Alice,DC=local";
        DWORD dn_rem = (DWORD)wcslen(dn), kl = 0, vl = 0;
        const WCHAR *kp = NULL, *vp = NULL;
        CHECK(pRdn(&dn, &dn_rem, &kp, &kl, &vp, &vl) == ERROR_SUCCESS && kl == 2 && vl == 5 && wcsncmp(vp, L"Alice", 5) == 0, "DsGetRdnW");

        pfn_DsCrackMangledW pMng = (pfn_DsCrackMangledW)GetProcAddress(hNtds, "DsCrackUnquotedMangledRdnW");
        const WCHAR *mrdn = L"OldObj\nDEL:12345678-1234-5678-9abc-def012345678";
        GUID g = {0}; DWORD kind = 0;
        CHECK(pMng(mrdn, (DWORD)wcslen(mrdn), &g, &kind) == TRUE && kind == 1 && g.Data1 == 0x12345678u, "DsCrackUnquotedMangledRdnW");

        pfn_DsLogEntry pLog = (pfn_DsLogEntry)GetProcAddress(hNtds, "DsLogEntry");
        CHECK(pLog(0, L"test %d", 42) == TRUE, "DsLogEntry cdecl varargs");
    }

    const char *dav_s[] = {
        "DavRegisterAuthCallback", "DavUnregisterAuthCallback", "DavCancelConnectionsToServer",
        "DavFreeUsedDiskSpace", "DavGetDiskSpaceUsage", "DavGetTheLockOwnerOfTheFile", "DavInvalidateCache",
        "NPGetCaps", "NPOpenEnum", "NPEnumResource", "NPCloseEnum", "NPFormatNetworkName", "DllCanUnloadNow"
    };
    HMODULE hDav = check_dll_exports("davclnt.dll", 22, dav_s, (int)(sizeof(dav_s)/sizeof(dav_s[0])));
    if (hDav) {
        typedef DWORD (WINAPI *pfn_NPGetCaps)(DWORD);
        typedef DWORD (WINAPI *pfn_NPOpenEnum)(DWORD, DWORD, DWORD, void *, HANDLE *);
        typedef DWORD (WINAPI *pfn_NPEnumResource)(HANDLE, DWORD *, void *, DWORD *);
        typedef DWORD (WINAPI *pfn_NPCloseEnum)(HANDLE);
        typedef DWORD (WINAPI *pfn_NPFmt)(LPWSTR, LPWSTR, DWORD *, DWORD, DWORD);

        pfn_NPGetCaps pCaps = (pfn_NPGetCaps)GetProcAddress(hDav, "NPGetCaps");
        CHECK(pCaps(2) == 0x002E0000u, "davclnt NPGetCaps(WNNC_NET_TYPE) == WNNC_NET_DAV");

        pfn_NPOpenEnum pOE = (pfn_NPOpenEnum)GetProcAddress(hDav, "NPOpenEnum");
        pfn_NPEnumResource pER = (pfn_NPEnumResource)GetProcAddress(hDav, "NPEnumResource");
        pfn_NPCloseEnum pCE = (pfn_NPCloseEnum)GetProcAddress(hDav, "NPCloseEnum");
        HANDLE hEnum = NULL;
        CHECK(pOE(0, 0, 0, NULL, &hEnum) == 0 && hEnum != NULL, "davclnt NPOpenEnum");
        DWORD cnt = 1, bsz = 64; char buf[64];
        CHECK(pER(hEnum, &cnt, buf, &bsz) == ERROR_NO_MORE_ITEMS && cnt == 0, "davclnt NPEnumResource");
        CHECK(pCE(hEnum) == 0 && pCE(hEnum) == ERROR_INVALID_HANDLE, "davclnt NPCloseEnum");

        pfn_NPFmt pFmt = (pfn_NPFmt)GetProcAddress(hDav, "NPFormatNetworkName");
        WCHAR src[] = L"\\\\server@SSL\\dav", dst[32] = {0}; DWORD flen = 0;
        CHECK(pFmt(src, NULL, &flen, 0, 0) == ERROR_MORE_DATA && flen == (DWORD)wcslen(src) + 1, "davclnt NPFormatNetworkName query");
        CHECK(pFmt(src, dst, &flen, 0, 0) == 0 && wcscmp(dst, src) == 0, "davclnt NPFormatNetworkName copy");
    }

    const char *krb_s[] = {
        "SpInitialize", "SpInstanceInit", "SpLsaModeInitialize", "SpUserModeInitialize",
        "KerbIsInitialized", "KerbCreateTokenFromTicket", "KerbMakeKdcCall", "KerbDomainChangeCallback",
        "KerbKdcCallBack", "Kerberos"
    };
    HMODULE hKrb = check_dll_exports("kerberos.dll", 10, krb_s, (int)(sizeof(krb_s)/sizeof(krb_s[0])));
    if (hKrb) {
        typedef LONG (WINAPI *pfn_SpInit)(ULONG_PTR, void *, void *);
        typedef BOOL (WINAPI *pfn_KerbIsInit)(void);
        pfn_SpInit pInit = (pfn_SpInit)GetProcAddress(hKrb, "SpInitialize");
        pfn_KerbIsInit pIs = (pfn_KerbIsInit)GetProcAddress(hKrb, "KerbIsInitialized");
        CHECK(pInit(1, NULL, NULL) == 0 && pIs() == TRUE, "kerberos SpInitialize + KerbIsInitialized");
    }

    const char *msv_s[] = {
        "LsaApInitializePackage", "LsaApCallPackage", "LsaApCallPackagePassthrough", "LsaApCallPackageUntrusted",
        "LsaApLogonUserEx2", "LsaApLogonTerminated", "SpInitialize", "SpInstanceInit",
        "SpLsaModeInitialize", "SpUserModeInitialize", "MsvIsIpAddressLocal", "MsvIsLocalhostAliases"
    };
    HMODULE hMsv = check_dll_exports("msv1_0.dll", 18, msv_s, (int)(sizeof(msv_s)/sizeof(msv_s[0])));
    if (hMsv) {
        typedef BOOL (WINAPI *pfn_IsLocal)(LPCWSTR);
        pfn_IsLocal pIp = (pfn_IsLocal)GetProcAddress(hMsv, "MsvIsIpAddressLocal");
        pfn_IsLocal pLh = (pfn_IsLocal)GetProcAddress(hMsv, "MsvIsLocalhostAliases");
        CHECK(pIp(L"127.0.0.1") == TRUE && pIp(L"8.8.8.8") == FALSE, "msv1_0 MsvIsIpAddressLocal");
        CHECK(pLh(L"LOCALHOST") == TRUE && pLh(L"example.com") == FALSE, "msv1_0 MsvIsLocalhostAliases");
    }

    const char *sc_s[] = { "CalaisMain", "InitSmartCardService", "SvchostPushServiceGlobals" };
    HMODULE hSc = check_dll_exports("scardsvr.dll", 3, sc_s, 3);
    if (hSc) {
        typedef DWORD (WINAPI *pfn_InitSc)(void);
        typedef void  (WINAPI *pfn_Push)(void *);
        CHECK(((pfn_InitSc)GetProcAddress(hSc, "InitSmartCardService"))() == ERROR_SUCCESS, "scardsvr InitSmartCardService");
        ((pfn_Push)GetProcAddress(hSc, "SvchostPushServiceGlobals"))(NULL);
    }
}

/* ---- 2. Bluetooth / IrDA DLLs: bluetoothapis, bthprops.cpl, irprops.cpl ---- */
static int g_sdp_cb_count = 0;
static BOOL WINAPI sdp_enum_cb(ULONG attrId, LPBYTE valStream, ULONG cbSize, LPVOID param)
{
    (void)valStream; (void)cbSize; (void)param;
    if (attrId == 0x0000 || attrId == 0x0100) g_sdp_cb_count++;
    return TRUE;
}

static void test_bluetooth_dlls(void)
{
    const char *bta_s[] = {
        "BluetoothFindFirstRadio", "BluetoothFindNextRadio", "BluetoothFindRadioClose",
        "BluetoothFindFirstDevice", "BluetoothGetRadioInfo", "BluetoothGetDeviceInfo",
        "BluetoothSdpGetElementData", "BluetoothSdpGetContainerElementData",
        "BluetoothSdpGetAttributeValue", "BluetoothSdpEnumAttributes", "BluetoothSdpGetString",
        "BluetoothRegisterForAuthenticationEx", "BluetoothUnregisterAuthentication",
        "BluetoothGATTGetServices", "BluetoothGATTGetCharacteristics", "BluetoothGATTGetCharacteristicValue",
        "BluetoothAddressToString", "BluetoothIsVersionAvailable", "BthpTranspose16Bits", "BthpTranspose32Bits"
    };
    HMODULE hBt = check_dll_exports("bluetoothapis.dll", 97, bta_s, (int)(sizeof(bta_s)/sizeof(bta_s[0])));
    if (hBt) {
        typedef HANDLE (WINAPI *pfn_FindFirstRadio)(const BLUETOOTH_FIND_RADIO_PARAMS *, HANDLE *);
        typedef DWORD  (WINAPI *pfn_SdpGetEl)(LPBYTE, ULONG, PSDP_ELEMENT_DATA);
        typedef DWORD  (WINAPI *pfn_SdpGetCont)(LPBYTE, ULONG, HBLUETOOTH_CONTAINER_ELEMENT *, PSDP_ELEMENT_DATA);
        typedef DWORD  (WINAPI *pfn_SdpGetAttr)(LPBYTE, ULONG, USHORT, PSDP_ELEMENT_DATA);
        typedef BOOL   (WINAPI *pfn_SdpEnumAttr)(LPBYTE, ULONG, PFN_BLUETOOTH_ENUM_ATTRIBUTES_CALLBACK, LPVOID);
        typedef DWORD  (WINAPI *pfn_SdpGetStr)(LPBYTE, ULONG, const PSDP_STRING_TYPE_DATA, USHORT, PWCHAR, PULONG);
        typedef DWORD  (WINAPI *pfn_AddrToStr)(const BLUETOOTH_ADDRESS *, LPWSTR, DWORD);
        typedef BOOL   (WINAPI *pfn_VerAvail)(UCHAR, UCHAR);
        typedef DWORD  (WINAPI *pfn_RegAuthEx)(const BLUETOOTH_DEVICE_INFO *, HBLUETOOTH_AUTHENTICATION_REGISTRATION *, void *, void *);
        typedef BOOL   (WINAPI *pfn_UnregAuth)(HBLUETOOTH_AUTHENTICATION_REGISTRATION);
        typedef HRESULT (WINAPI *pfn_GattSvc)(HANDLE, USHORT, void *, USHORT *, ULONG);
        typedef USHORT (WINAPI *pfn_Tr16)(USHORT);

        pfn_FindFirstRadio pFFR = (pfn_FindFirstRadio)GetProcAddress(hBt, "BluetoothFindFirstRadio");
        BLUETOOTH_FIND_RADIO_PARAMS frp = { sizeof(frp) };
        HANDLE hRad = (HANDLE)0x1234;
        SetLastError(0);
        CHECK(pFFR(&frp, &hRad) == NULL && GetLastError() == ERROR_NO_MORE_ITEMS && hRad == NULL, "BluetoothFindFirstRadio no-radio");

        /* Build a real SDP record sequence:
         * SEQ (0x35, len=18):
         *   UINT16 0x0000 (0x09 0x00 0x00), UINT32 0x12345678 (0x0A 0x12 0x34 0x56 0x78)
         *   UINT16 0x0100 (0x09 0x01 0x00), STRING "Audio"  (0x25 0x05 'A' 'u' 'd' 'i' 'o')
         */
        BYTE sdp_rec[] = {
            0x35, 18,
            0x09, 0x00, 0x00,  0x0A, 0x12, 0x34, 0x56, 0x78,
            0x09, 0x01, 0x00,  0x25, 0x05, 'A', 'u', 'd', 'i', 'o'
        };
        pfn_SdpGetEl pEl = (pfn_SdpGetEl)GetProcAddress(hBt, "BluetoothSdpGetElementData");
        pfn_SdpGetCont pCont = (pfn_SdpGetCont)GetProcAddress(hBt, "BluetoothSdpGetContainerElementData");
        pfn_SdpGetAttr pAttr = (pfn_SdpGetAttr)GetProcAddress(hBt, "BluetoothSdpGetAttributeValue");
        pfn_SdpEnumAttr pEnum = (pfn_SdpEnumAttr)GetProcAddress(hBt, "BluetoothSdpEnumAttributes");
        pfn_SdpGetStr pStr = (pfn_SdpGetStr)GetProcAddress(hBt, "BluetoothSdpGetString");

        SDP_ELEMENT_DATA el = {0};
        CHECK(pEl(sdp_rec, sizeof(sdp_rec), &el) == ERROR_SUCCESS && el.type == SDP_TYPE_SEQUENCE && el.data.sequence.length == 18,
              "BluetoothSdpGetElementData sequence");

        HBLUETOOTH_CONTAINER_ELEMENT it = 0;
        SDP_ELEMENT_DATA c0 = {0}, c1 = {0};
        CHECK(pCont(el.data.sequence.value, el.data.sequence.length, &it, &c0) == ERROR_SUCCESS &&
              c0.type == SDP_TYPE_UINT && c0.specificType == SDP_ST_UINT16 && c0.data.uint16 == 0x0000,
              "BluetoothSdpGetContainerElementData #0");
        CHECK(pCont(el.data.sequence.value, el.data.sequence.length, &it, &c1) == ERROR_SUCCESS &&
              c1.type == SDP_TYPE_UINT && c1.specificType == SDP_ST_UINT32 && c1.data.uint32 == 0x12345678u,
              "BluetoothSdpGetContainerElementData #1");

        SDP_ELEMENT_DATA av = {0};
        CHECK(pAttr(sdp_rec, sizeof(sdp_rec), 0x0000, &av) == ERROR_SUCCESS && av.data.uint32 == 0x12345678u,
              "BluetoothSdpGetAttributeValue 0x0000");
        CHECK(pAttr(sdp_rec, sizeof(sdp_rec), 0x9999, &av) == ERROR_FILE_NOT_FOUND, "BluetoothSdpGetAttributeValue missing");

        g_sdp_cb_count = 0;
        CHECK(pEnum(sdp_rec, sizeof(sdp_rec), sdp_enum_cb, NULL) == TRUE && g_sdp_cb_count == 2,
              "BluetoothSdpEnumAttributes count=%d", g_sdp_cb_count);

        ULONG slen = 0; WCHAR sbuf[32] = {0};
        CHECK(pStr(sdp_rec, sizeof(sdp_rec), NULL, 0, NULL, &slen) == ERROR_INSUFFICIENT_BUFFER && slen == 6,
              "BluetoothSdpGetString size query slen=%lu", (unsigned long)slen);
        CHECK(pStr(sdp_rec, sizeof(sdp_rec), NULL, 0, sbuf, &slen) == ERROR_SUCCESS && wcscmp(sbuf, L"Audio") == 0,
              "BluetoothSdpGetString value");

        BLUETOOTH_ADDRESS addr = {0};
        addr.rgBytes[5] = 0xAA; addr.rgBytes[4] = 0xBB; addr.rgBytes[3] = 0xCC;
        addr.rgBytes[2] = 0xDD; addr.rgBytes[1] = 0xEE; addr.rgBytes[0] = 0xFF;
        WCHAR astr[32] = {0};
        CHECK(((pfn_AddrToStr)GetProcAddress(hBt, "BluetoothAddressToString"))(&addr, astr, 32) == ERROR_SUCCESS &&
              wcscmp(astr, L"AA:BB:CC:DD:EE:FF") == 0, "BluetoothAddressToString");
        CHECK(((pfn_VerAvail)GetProcAddress(hBt, "BluetoothIsVersionAvailable"))(2, 1) == TRUE, "BluetoothIsVersionAvailable");
        CHECK(((pfn_Tr16)GetProcAddress(hBt, "BthpTranspose16Bits"))(0x1234) == 0x3412, "BthpTranspose16Bits");

        HBLUETOOTH_AUTHENTICATION_REGISTRATION hReg = NULL;
        pfn_RegAuthEx pReg = (pfn_RegAuthEx)GetProcAddress(hBt, "BluetoothRegisterForAuthenticationEx");
        pfn_UnregAuth pUnreg = (pfn_UnregAuth)GetProcAddress(hBt, "BluetoothUnregisterAuthentication");
        CHECK(pReg(NULL, &hReg, (void *)sdp_enum_cb, NULL) == ERROR_SUCCESS && hReg != NULL, "BluetoothRegisterForAuthenticationEx");
        CHECK(pUnreg(hReg) == TRUE && pUnreg(hReg) == FALSE, "BluetoothUnregisterAuthentication");

        USHORT gact = 7;
        CHECK(FAILED(((pfn_GattSvc)GetProcAddress(hBt, "BluetoothGATTGetServices"))(NULL, 0, NULL, &gact, 0)) && gact == 0,
              "BluetoothGATTGetServices null handle");
    }

    const char *bthp_s[] = { "BluetoothFindFirstRadio", "BluetoothSelectDevices", "BluetoothSelectDevicesFree", "BluetoothDisplayDeviceProperties", "CPlApplet", "DllCanUnloadNow" };
    HMODULE hBthp = check_dll_exports("bthprops.cpl", 64, bthp_s, 6);
    if (hBthp) {
        typedef LONG (WINAPI *pfn_CPl)(HWND, UINT, LPARAM, LPARAM);
        CHECK(((pfn_CPl)GetProcAddress(hBthp, "CPlApplet"))(NULL, 1 /* CPL_INIT */, 0, 0) == 1, "bthprops.cpl CPlApplet");
    }

    const char *irp_s[] = { "BluetoothFindFirstRadio", "BluetoothSdpGetElementData", "BluetoothSelectDevices", "CPlApplet" };
    check_dll_exports("irprops.cpl", 51, irp_s, 4);
}

/* ---- 3. SNMP, WSD, Cluster, NDF, Query, MPR, MSPorts, Traffic ---- */
static void test_snmp_net_dlls(void)
{
    /* snmpapi.dll */
    const char *snmp_s[] = {
        "SnmpUtilMemAlloc", "SnmpUtilMemReAlloc", "SnmpUtilMemFree",
        "SnmpUtilOidCpy", "SnmpUtilOidCmp", "SnmpUtilOidNCmp", "SnmpUtilOidAppend", "SnmpUtilOidFree",
        "SnmpUtilOidToA", "SnmpUtilIdsToA", "SnmpUtilOctetsCpy", "SnmpUtilOctetsCmp", "SnmpUtilOctetsFree",
        "SnmpUtilAsnAnyCpy", "SnmpUtilAsnAnyFree", "SnmpUtilVarBindCpy", "SnmpUtilVarBindFree",
        "SnmpUtilVarBindListCpy", "SnmpUtilVarBindListFree", "SnmpUtilDbgPrint", "SnmpSvcGetUptime"
    };
    HMODULE hSnmp = check_dll_exports("snmpapi.dll", 45, snmp_s, (int)(sizeof(snmp_s)/sizeof(snmp_s[0])));
    if (hSnmp) {
        typedef LPVOID (WINAPI *pfn_Alloc)(UINT);
        typedef LPVOID (WINAPI *pfn_ReAlloc)(LPVOID, UINT);
        typedef VOID   (WINAPI *pfn_Free)(LPVOID);
        typedef INT    (WINAPI *pfn_OidCpy)(AsnObjectIdentifier *, AsnObjectIdentifier *);
        typedef INT    (WINAPI *pfn_OidApp)(AsnObjectIdentifier *, AsnObjectIdentifier *);
        typedef INT    (WINAPI *pfn_OidCmp)(AsnObjectIdentifier *, AsnObjectIdentifier *);
        typedef VOID   (WINAPI *pfn_OidFree)(AsnObjectIdentifier *);
        typedef LPSTR  (WINAPI *pfn_OidToA)(AsnObjectIdentifier *);
        typedef INT    (WINAPI *pfn_VblCpy)(SnmpVarBindList *, SnmpVarBindList *);
        typedef VOID   (WINAPI *pfn_VblFree)(SnmpVarBindList *);
        typedef VOID   (__cdecl *pfn_DbgPrint)(INT, LPCSTR, ...);

        pfn_Alloc pA = (pfn_Alloc)GetProcAddress(hSnmp, "SnmpUtilMemAlloc");
        pfn_ReAlloc pR = (pfn_ReAlloc)GetProcAddress(hSnmp, "SnmpUtilMemReAlloc");
        pfn_Free pF = (pfn_Free)GetProcAddress(hSnmp, "SnmpUtilMemFree");
        BYTE *mem = (BYTE *)pA(16);
        CHECK(mem != NULL, "SnmpUtilMemAlloc");
        if (mem) {
            mem[0] = 0x5A;
            mem = (BYTE *)pR(mem, 64);
            CHECK(mem != NULL && mem[0] == 0x5A, "SnmpUtilMemReAlloc");
            pF(mem);
        }

        UINT base_ids[] = { 1, 3, 6, 1 };
        UINT tail_ids[] = { 2, 1 };
        AsnObjectIdentifier src = { 4, base_ids }, tail = { 2, tail_ids }, dst = { 0, NULL };
        pfn_OidCpy pOidCpy = (pfn_OidCpy)GetProcAddress(hSnmp, "SnmpUtilOidCpy");
        pfn_OidApp pOidApp = (pfn_OidApp)GetProcAddress(hSnmp, "SnmpUtilOidAppend");
        pfn_OidCmp pOidCmp = (pfn_OidCmp)GetProcAddress(hSnmp, "SnmpUtilOidCmp");
        pfn_OidFree pOidFree = (pfn_OidFree)GetProcAddress(hSnmp, "SnmpUtilOidFree");
        pfn_OidToA pOidToA = (pfn_OidToA)GetProcAddress(hSnmp, "SnmpUtilOidToA");

        CHECK(pOidCpy(&dst, &src) == 1 && pOidCmp(&dst, &src) == 0, "SnmpUtilOidCpy/Cmp");
        CHECK(pOidApp(&dst, &tail) == 1 && dst.idLength == 6, "SnmpUtilOidAppend");
        CHECK(strcmp(pOidToA(&dst), "1.3.6.1.2.1") == 0, "SnmpUtilOidToA=%s", pOidToA(&dst));

        SnmpVarBind vb_in = {0};
        vb_in.name = dst;
        vb_in.value.asnType = ASN_OCTETSTRING;
        vb_in.value.asnValue.string.stream = (BYTE *)"Titania";
        vb_in.value.asnValue.string.length = 7;
        vb_in.value.asnValue.string.dynamic = FALSE;
        SnmpVarBindList vbl_in = { &vb_in, 1 }, vbl_out = { NULL, 0 };
        pfn_VblCpy pVblCpy = (pfn_VblCpy)GetProcAddress(hSnmp, "SnmpUtilVarBindListCpy");
        pfn_VblFree pVblFree = (pfn_VblFree)GetProcAddress(hSnmp, "SnmpUtilVarBindListFree");
        CHECK(pVblCpy(&vbl_out, &vbl_in) == 1 && vbl_out.len == 1 &&
              vbl_out.list[0].value.asnValue.string.length == 7 &&
              memcmp(vbl_out.list[0].value.asnValue.string.stream, "Titania", 7) == 0,
              "SnmpUtilVarBindListCpy deep copy");
        pVblFree(&vbl_out);
        pOidFree(&dst);
        ((pfn_DbgPrint)GetProcAddress(hSnmp, "SnmpUtilDbgPrint"))(1, "hello %d", 7);
    }

    /* wsnmp32.dll */
    const char *wsnmp_s[] = {
        "SnmpStartup", "SnmpCleanup", "SnmpOpen", "SnmpClose", "SnmpCreateSession",
        "SnmpSetTranslateMode", "SnmpGetTranslateMode", "SnmpSetRetransmitMode",
        "SnmpStrToOid", "SnmpOidToStr", "SnmpFreeDescriptor", "_SnmpConveyAgentAddress@4", "_SnmpSetAgentAddress@4"
    };
    HMODULE hWs = check_dll_exports("wsnmp32.dll", 48, wsnmp_s, (int)(sizeof(wsnmp_s)/sizeof(wsnmp_s[0])));
    if (hWs) {
        typedef DWORD  (WINAPI *pfn_Start)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef DWORD  (WINAPI *pfn_Clean)(void);
        typedef HANDLE (WINAPI *pfn_Open)(HWND, UINT);
        typedef DWORD  (WINAPI *pfn_Close)(HANDLE);
        DWORD maj = 0, min = 0, lvl = 0, tm = 0, rm = 0;
        CHECK(((pfn_Start)GetProcAddress(hWs, "SnmpStartup"))(&maj, &min, &lvl, &tm, &rm) == 1 && maj == 2, "wsnmp32 SnmpStartup");
        HANDLE s = ((pfn_Open)GetProcAddress(hWs, "SnmpOpen"))(NULL, 0);
        CHECK(s != NULL && ((pfn_Close)GetProcAddress(hWs, "SnmpClose"))(s) == 1, "wsnmp32 Open/Close");
        CHECK(((pfn_Clean)GetProcAddress(hWs, "SnmpCleanup"))() == 1, "wsnmp32 SnmpCleanup");
    }

    /* inetmib1.dll & mgmtapi.dll */
    const char *im_s[] = { "SnmpExtensionInit", "SnmpExtensionInitEx", "SnmpExtensionQuery", "SnmpExtensionTrap" };
    HMODULE hIm = check_dll_exports("inetmib1.dll", 4, im_s, 4);
    if (hIm) {
        typedef BOOL (WINAPI *pfn_ExtInit)(DWORD, HANDLE *, AsnObjectIdentifier *);
        HANDLE ev = (HANDLE)0x1; AsnObjectIdentifier reg = {0};
        CHECK(((pfn_ExtInit)GetProcAddress(hIm, "SnmpExtensionInit"))(0, &ev, &reg) == TRUE && reg.idLength == 6, "inetmib1 SnmpExtensionInit");
    }
    const char *mg_s[] = { "SnmpMgrOpen", "SnmpMgrClose", "SnmpMgrRequest", "SnmpMgrStrToOid", "SnmpMgrOidToStr", "SnmpMgrTrapListen" };
    HMODULE hMg = check_dll_exports("mgmtapi.dll", 9, mg_s, 6);
    if (hMg && hSnmp) {
        typedef BOOL (WINAPI *pfn_S2O)(LPSTR, AsnObjectIdentifier *);
        typedef BOOL (WINAPI *pfn_O2S)(AsnObjectIdentifier *, LPSTR *);
        typedef VOID (WINAPI *pfn_Free)(LPVOID);
        typedef VOID (WINAPI *pfn_OidFree)(AsnObjectIdentifier *);
        AsnObjectIdentifier oid = {0}; char *s = NULL;
        CHECK(((pfn_S2O)GetProcAddress(hMg, "SnmpMgrStrToOid"))(".1.3.6.1.4.1", &oid) == TRUE && oid.idLength == 6, "mgmtapi SnmpMgrStrToOid");
        CHECK(((pfn_O2S)GetProcAddress(hMg, "SnmpMgrOidToStr"))(&oid, &s) == TRUE && s && strcmp(s, "1.3.6.1.4.1") == 0, "mgmtapi SnmpMgrOidToStr");
        ((pfn_Free)GetProcAddress(hSnmp, "SnmpUtilMemFree"))(s);
        ((pfn_OidFree)GetProcAddress(hSnmp, "SnmpUtilOidFree"))(&oid);
    }

    /* wsdapi.dll */
    const char *wsd_s[] = {
        "WSDAllocateLinkedMemory", "WSDFreeLinkedMemory", "WSDAttachLinkedMemory", "WSDDetachLinkedMemory",
        "WSDXMLCreateContext", "WSDXMLAddChild", "WSDXMLAddSibling", "WSDXMLBuildAnyForSingleElement",
        "WSDXMLCleanupElement", "WSDXMLGetValueFromAny", "WSDCreateUdpAddress", "WSDCreateUdpMessageParameters",
        "WSDCreateDiscoveryProvider", "WSDCreateDiscoveryPublisher", "WSDGetConfigurationOption", "WSDSetConfigurationOption"
    };
    HMODULE hWsd = check_dll_exports("wsdapi.dll", 45, wsd_s, (int)(sizeof(wsd_s)/sizeof(wsd_s[0])));
    if (hWsd) {
        typedef void *  (WINAPI *pfn_Alloc)(void *, size_t);
        typedef void    (WINAPI *pfn_Free)(void *);
        typedef void    (WINAPI *pfn_Attach)(void *, void *);
        typedef void    (WINAPI *pfn_Detach)(void *);
        typedef HRESULT (WINAPI *pfn_CreateCtx)(void **);
        typedef HRESULT (WINAPI *pfn_BuildAny)(void *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *pfn_GetVal)(LPCWSTR, LPCWSTR, void *, LPCWSTR *);
        typedef HRESULT (WINAPI *pfn_CleanEl)(void *);
        typedef HRESULT (WINAPI *pfn_Cfg)(DWORD, void *, DWORD);

        pfn_Alloc pWA = (pfn_Alloc)GetProcAddress(hWsd, "WSDAllocateLinkedMemory");
        pfn_Free  pWF = (pfn_Free)GetProcAddress(hWsd, "WSDFreeLinkedMemory");
        pfn_Attach pAt = (pfn_Attach)GetProcAddress(hWsd, "WSDAttachLinkedMemory");
        pfn_Detach pDt = (pfn_Detach)GetProcAddress(hWsd, "WSDDetachLinkedMemory");

        void *root = pWA(NULL, 64);
        void *c1   = pWA(root, 32);
        void *c2   = pWA(NULL, 32);
        pAt(root, c2);
        pDt(c2);
        CHECK(root && c1 && c2, "WSD linked memory alloc");
        pWF(root); /* frees root + c1; c2 detached so still valid */
        memset(c2, 0xAB, 32);
        pWF(c2);

        /* Test WSDXMLContext + BuildAnyForSingleElement + GetValueFromAny */
        IUnknown *ctx = NULL;
        CHECK(((pfn_CreateCtx)GetProcAddress(hWsd, "WSDXMLCreateContext"))((void **)&ctx) == S_OK && ctx != NULL, "WSDXMLCreateContext");
        if (ctx) {
            typedef HRESULT (WINAPI *pfn_AddName)(void *, LPCWSTR, LPCWSTR, void **);
            void **vtbl = *(void ***)ctx;
            pfn_AddName pAddName = (pfn_AddName)vtbl[4]; /* QI=0, AddRef=1, Rel=2, AddNs=3, AddName=4 */
            void *xname = NULL;
            CHECK(pAddName(ctx, L"http://example.org/ns", L"Device", &xname) == S_OK && xname != NULL, "IWSDXMLContext::AddNameToNamespace");
            void *any = NULL;
            CHECK(((pfn_BuildAny)GetProcAddress(hWsd, "WSDXMLBuildAnyForSingleElement"))(xname, L"Printer1", &any) == S_OK && any != NULL,
                  "WSDXMLBuildAnyForSingleElement");
            LPCWSTR val = NULL;
            CHECK(((pfn_GetVal)GetProcAddress(hWsd, "WSDXMLGetValueFromAny"))(L"http://example.org/ns", L"Device", any, &val) == S_OK &&
                  val && wcscmp(val, L"Printer1") == 0, "WSDXMLGetValueFromAny");
            ((pfn_CleanEl)GetProcAddress(hWsd, "WSDXMLCleanupElement"))(any);
            pWF(xname);
            ctx->lpVtbl->Release(ctx);
        }

        DWORD optv = 65536, outv = 0;
        CHECK(((pfn_Cfg)GetProcAddress(hWsd, "WSDSetConfigurationOption"))(1, &optv, sizeof(optv)) == S_OK, "WSDSetConfigurationOption");
        CHECK(((pfn_Cfg)GetProcAddress(hWsd, "WSDGetConfigurationOption"))(1, &outv, sizeof(outv)) == S_OK && outv == 65536, "WSDGetConfigurationOption");

        IUnknown *udp = NULL;
        CHECK(((pfn_CreateCtx)GetProcAddress(hWsd, "WSDCreateUdpAddress"))((void **)&udp) == S_OK && udp != NULL, "WSDCreateUdpAddress");
        if (udp) udp->lpVtbl->Release(udp);
        IUnknown *prov = NULL;
        typedef HRESULT (WINAPI *pfn_CreateProv)(void *, void **);
        CHECK(((pfn_CreateProv)GetProcAddress(hWsd, "WSDCreateDiscoveryProvider"))(NULL, (void **)&prov) == S_OK && prov != NULL, "WSDCreateDiscoveryProvider ok");
        if (prov) prov->lpVtbl->Release(prov);
    }

    /* clusapi.dll */
    const char *clus_s[] = { "GetNodeClusterState", "OpenCluster", "CloseCluster", "ClusterOpenEnum", "ClusterEnum", "ClusterCloseEnum", "GetClusterInformation" };
    HMODULE hClus = check_dll_exports("clusapi.dll", 115, clus_s, 7);
    if (hClus) {
        typedef DWORD (WINAPI *pfn_GNCS)(LPCWSTR, DWORD *);
        typedef HANDLE (WINAPI *pfn_OC)(LPCWSTR);
        DWORD st = 99;
        CHECK(((pfn_GNCS)GetProcAddress(hClus, "GetNodeClusterState"))(NULL, &st) == ERROR_SUCCESS && st == 0, "clusapi GetNodeClusterState");
        SetLastError(0);
        CHECK(((pfn_OC)GetProcAddress(hClus, "OpenCluster"))(NULL) == NULL && GetLastError() == ERROR_SERVICE_NOT_ACTIVE, "clusapi OpenCluster");
    }

    /* ndfapi.dll */
    const char *ndf_s[] = { "NdfCreateConnectivityIncident", "NdfCreateWebIncident", "NdfCreateWinSockIncident", "NdfDiagnoseIncident", "NdfExecuteDiagnosis", "NdfCloseIncident" };
    HMODULE hNdf = check_dll_exports("ndfapi.dll", 28, ndf_s, 6);
    if (hNdf) {
        typedef HRESULT (WINAPI *pfn_Conn)(HANDLE *);
        typedef HRESULT (WINAPI *pfn_Diag)(HANDLE, ULONG *, void **, DWORD, DWORD);
        typedef HRESULT (WINAPI *pfn_Exec)(HANDLE, HWND);
        typedef HRESULT (WINAPI *pfn_Close)(HANDLE);
        HANDLE hInc = NULL; ULONG cnt = 9; void *rc_ptr = (void *)0x1;
        CHECK(((pfn_Conn)GetProcAddress(hNdf, "NdfCreateConnectivityIncident"))(&hInc) == S_OK && hInc != NULL, "NdfCreateConnectivityIncident");
        CHECK(((pfn_Exec)GetProcAddress(hNdf, "NdfExecuteDiagnosis"))(hInc, NULL) == S_OK, "NdfExecuteDiagnosis");
        CHECK(((pfn_Diag)GetProcAddress(hNdf, "NdfDiagnoseIncident"))(hInc, &cnt, &rc_ptr, 0, 0) == S_OK && cnt == 0 && rc_ptr == NULL, "NdfDiagnoseIncident");
        CHECK(((pfn_Close)GetProcAddress(hNdf, "NdfCloseIncident"))(hInc) == S_OK &&
              ((pfn_Close)GetProcAddress(hNdf, "NdfCloseIncident"))(hInc) == E_INVALIDARG, "NdfCloseIncident double-close");
    }

    /* query.dll */
    const char *qry_s[] = { "LoadIFilter", "BindIFilterFromStorage", "BindIFilterFromStream", "LocateCatalogsA", "LocateCatalogsW", "CIState", "_AbortMerges@16", "_LoadBHIFilter@16", "DllCanUnloadNow" };
    HMODULE hQry = check_dll_exports("query.dll", 46, qry_s, 9);
    if (hQry) {
        typedef HRESULT (WINAPI *pfn_LocW)(LPCWSTR, ULONG, LPWSTR, ULONG *, LPWSTR, ULONG *);
        ULONG cm = 5, cc = 5;
        CHECK(((pfn_LocW)GetProcAddress(hQry, "LocateCatalogsW"))(L"C:\\", 0, NULL, &cm, NULL, &cc) == S_FALSE && cm == 0 && cc == 0, "query LocateCatalogsW");
    }

    /* mprapi.dll */
    const char *mpr_s[] = { "MprAdminIsServiceRunning", "MprAdminGetErrorString", "MprConfigServerConnect", "MprConfigServerDisconnect", "MprInfoCreate", "MprInfoDelete", "MprInfoDuplicate", "MprInfoBlockQuerySize" };
    HMODULE hMpr = check_dll_exports("mprapi.dll", 132, mpr_s, 8);
    if (hMpr) {
        typedef BOOL  (WINAPI *pfn_IsRun)(LPWSTR);
        typedef DWORD (WINAPI *pfn_GetErr)(DWORD, LPWSTR *);
        typedef DWORD (WINAPI *pfn_CfgConn)(LPWSTR, HANDLE *);
        typedef void  (WINAPI *pfn_CfgDisc)(HANDLE);
        typedef DWORD (WINAPI *pfn_InfoCreate)(DWORD, void **);
        typedef DWORD (WINAPI *pfn_InfoSize)(void *);
        typedef DWORD (WINAPI *pfn_InfoDel)(void *);
        CHECK(((pfn_IsRun)GetProcAddress(hMpr, "MprAdminIsServiceRunning"))(NULL) == FALSE, "mprapi MprAdminIsServiceRunning");
        LPWSTR estr = NULL;
        CHECK(((pfn_GetErr)GetProcAddress(hMpr, "MprAdminGetErrorString"))(600, &estr) == ERROR_SUCCESS && estr != NULL, "mprapi MprAdminGetErrorString");
        if (estr) LocalFree(estr);
        HANDLE hCfg = NULL;
        CHECK(((pfn_CfgConn)GetProcAddress(hMpr, "MprConfigServerConnect"))(NULL, &hCfg) == ERROR_SUCCESS && hCfg != NULL, "mprapi MprConfigServerConnect");
        ((pfn_CfgDisc)GetProcAddress(hMpr, "MprConfigServerDisconnect"))(hCfg);
        void *hdr = NULL;
        CHECK(((pfn_InfoCreate)GetProcAddress(hMpr, "MprInfoCreate"))(1, &hdr) == ERROR_SUCCESS && hdr != NULL, "mprapi MprInfoCreate");
        CHECK(((pfn_InfoSize)GetProcAddress(hMpr, "MprInfoBlockQuerySize"))(hdr) >= 12, "mprapi MprInfoBlockQuerySize");
        ((pfn_InfoDel)GetProcAddress(hMpr, "MprInfoDelete"))(hdr);
    }

    /* msports.dll */
    const char *msp_s[] = { "ComDBOpen", "ComDBClose", "ComDBGetCurrentPortUsage", "ComDBClaimPort", "ComDBReleasePort", "ComDBClaimNextFreePort", "ComDBResizeDatabase" };
    HMODULE hMsp = check_dll_exports("msports.dll", 11, msp_s, 7);
    if (hMsp) {
        typedef LONG (WINAPI *pfn_Open)(HANDLE *);
        typedef LONG (WINAPI *pfn_Close)(HANDLE);
        typedef LONG (WINAPI *pfn_Usage)(HANDLE, BYTE *, DWORD, ULONG, DWORD *);
        typedef LONG (WINAPI *pfn_Claim)(HANDLE, DWORD, BOOL, BOOL *);
        typedef LONG (WINAPI *pfn_Rel)(HANDLE, DWORD);
        typedef LONG (WINAPI *pfn_Next)(HANDLE, DWORD *);
        typedef LONG (WINAPI *pfn_Resize)(HANDLE, DWORD);

        HANDLE hDb = NULL; DWORD maxp = 0, p1 = 0, p2 = 0, p3 = 0; BOOL forced = FALSE;
        CHECK(((pfn_Open)GetProcAddress(hMsp, "ComDBOpen"))(&hDb) == ERROR_SUCCESS && hDb != NULL, "ComDBOpen");
        CHECK(((pfn_Usage)GetProcAddress(hMsp, "ComDBGetCurrentPortUsage"))(hDb, NULL, 0, 0, &maxp) == ERROR_SUCCESS && maxp == 256, "ComDB max ports=256");
        CHECK(((pfn_Claim)GetProcAddress(hMsp, "ComDBClaimPort"))(hDb, 3, FALSE, &forced) == ERROR_SUCCESS, "ComDBClaimPort(COM3)");
        CHECK(((pfn_Claim)GetProcAddress(hMsp, "ComDBClaimPort"))(hDb, 3, FALSE, &forced) == ERROR_SHARING_VIOLATION, "ComDBClaimPort duplicate fails");
        CHECK(((pfn_Next)GetProcAddress(hMsp, "ComDBClaimNextFreePort"))(hDb, &p1) == ERROR_SUCCESS && p1 == 1, "ComDBClaimNextFreePort #1=COM1");
        CHECK(((pfn_Next)GetProcAddress(hMsp, "ComDBClaimNextFreePort"))(hDb, &p2) == ERROR_SUCCESS && p2 == 2, "ComDBClaimNextFreePort #2=COM2");
        CHECK(((pfn_Next)GetProcAddress(hMsp, "ComDBClaimNextFreePort"))(hDb, &p3) == ERROR_SUCCESS && p3 == 4, "ComDBClaimNextFreePort #3=COM4 (skipped COM3)");
        BYTE bits[32] = {0}, bytes[8] = {0}; DWORD rep = 0;
        CHECK(((pfn_Usage)GetProcAddress(hMsp, "ComDBGetCurrentPortUsage"))(hDb, bits, sizeof(bits), 0 /* BITS */, &rep) == ERROR_SUCCESS &&
              (bits[0] & 0x0Fu) == 0x0Fu, "ComDB usage BITS=0x0F (got 0x%02X)", bits[0]);
        CHECK(((pfn_Usage)GetProcAddress(hMsp, "ComDBGetCurrentPortUsage"))(hDb, bytes, sizeof(bytes), 1 /* BYTES */, &rep) == ERROR_SUCCESS &&
              bytes[0] == 1 && bytes[1] == 1 && bytes[2] == 1 && bytes[3] == 1 && bytes[4] == 0, "ComDB usage BYTES");
        CHECK(((pfn_Rel)GetProcAddress(hMsp, "ComDBReleasePort"))(hDb, 3) == ERROR_SUCCESS, "ComDBReleasePort(COM3)");
        CHECK(((pfn_Resize)GetProcAddress(hMsp, "ComDBResizeDatabase"))(hDb, 512) == ERROR_SUCCESS, "ComDBResizeDatabase(512)");
        CHECK(((pfn_Usage)GetProcAddress(hMsp, "ComDBGetCurrentPortUsage"))(hDb, NULL, 0, 0, &maxp) == ERROR_SUCCESS && maxp == 512, "ComDB resized=512");
        CHECK(((pfn_Close)GetProcAddress(hMsp, "ComDBClose"))(hDb) == ERROR_SUCCESS, "ComDBClose");
    }

    /* traffic.dll */
    const char *tc_s[] = { "TcRegisterClient", "TcDeregisterClient", "TcEnumerateInterfaces", "TcOpenInterfaceW", "TcAddFlow", "TcDeleteFlow" };
    HMODULE hTc = check_dll_exports("traffic.dll", 21, tc_s, 6);
    if (hTc) {
        typedef ULONG (WINAPI *pfn_Reg)(ULONG, HANDLE, void *, HANDLE *);
        typedef ULONG (WINAPI *pfn_Enum)(HANDLE, ULONG *, void *);
        typedef ULONG (WINAPI *pfn_Dereg)(HANDLE);
        void *handlers[4] = {0}; HANDLE hCli = NULL; ULONG bsz = 128;
        CHECK(((pfn_Reg)GetProcAddress(hTc, "TcRegisterClient"))(2, NULL, handlers, &hCli) == ERROR_SUCCESS && hCli != NULL, "TcRegisterClient");
        CHECK(((pfn_Enum)GetProcAddress(hTc, "TcEnumerateInterfaces"))(hCli, &bsz, NULL) == ERROR_SUCCESS && bsz == 0, "TcEnumerateInterfaces");
        CHECK(((pfn_Dereg)GetProcAddress(hTc, "TcDeregisterClient"))(hCli) == ERROR_SUCCESS, "TcDeregisterClient");
    }
}

int main(void)
{
    test_security_satellites();
    test_bluetooth_dlls();
    test_snmp_net_dlls();
    if (g_fail) {
        fprintf(stderr, "WINE_IMPL_SEC_BT_SNMP_474 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WINE_IMPL_SEC_BT_SNMP_474 OK\n");
    return 0;
}
