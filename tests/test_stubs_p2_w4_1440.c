/*
 * Regression tests for Slice 5-6 P2 Stubs Wave 4 (10 src/ files):
 *   1. snmp_net_ext.cpp        : wsdapi.dll 13 host/proxy/transport/attachment/fault factories (+ query.dll Win11 E_NOTIMPL)
 *   2. p3_kernel_sat.cpp       : tbs.dll /dev/tpmrm0+TCG log, virtdisk.dll VHD/VHDX create/expand/resize/compact/attach/detach/merge/mirror,
 *                                cldapi.dll oplock/convert/hydrate/dehydrate/revert, wofutil.dll WIM entries + WofSetFileDataLocation
 *   3. media_mv2_dlls.cpp      : drvstore.dll FileRepository scan/find/enum/offline/package, mfperfhelper.dll ETW,
 *                                non-scheduling gamemode.dll / mdmregistration.dll helpers
 *   4. mfplay.cpp              : IMFPMediaPlayer negative playback rates (SetRate / GetSupportedRates)
 *   5. p2_launcher_ui_classes  : Shell Folder/FolderItems/FolderItemVerbs/FolderItemVerb get_Application/get_Parent/Filter/InvokeVerbEx,
 *                                IActiveIMMApp::InstallIMEA/W, IRunnableTask::Suspend/Resume
 *   6. explorer.cpp            : IShellView::GetItemObject(SVGIO_SELECTION/SVGIO_ALLVIEW), IShellBrowser::InsertMenusSB/SetMenuSB/RemoveMenusSB
 *   7. shcore_ext.cpp          : StreamOverRas LockRegion/UnlockRegion -> STG_E_INVALIDFUNCTION
 *   8. p3_nobuiltin_a.cpp      : feclient.dll CREATE_FOR_DIR, EdpDplUpgradePinInfo, GetLockSessionWrappedKey/UnwrappedKey (+ wdscore Win11 E_NOTIMPL)
 *   9. rasapi32_pbk.cpp        : Uncapped phonebook (> 8192 lines per entry preserved across read-modify-write)
 *  10. rasapi32.cpp            : RasRegisterEntryChangeNotification (local write + external inotify modification)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void make_temp_dir(WCHAR *out, size_t cap, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(out, cap, L"%ls%ls_%lu", tmp, tag, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(out, NULL);
}

static void remove_tree_simple(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    _snwprintf(pat, MAX_PATH, L"%ls\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH];
            _snwprintf(sub, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_tree_simple(sub);
            else DeleteFileW(sub);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * 1. snmp_net_ext.cpp: wsdapi.dll + query.dll
 * ========================================================================= */
typedef struct {
    const WCHAR *Uri;
    const WCHAR *PreferredPrefix;
    void *Names;
    WORD NamesCount;
    WORD Encoding;
} WSDXML_NS_T_;

typedef struct {
    void *Space;
    const WCHAR *LocalName;
} WSDXML_NAME_T_;

typedef struct WSD_LOC_STR_ {
    const WCHAR *lang;
    const WCHAR *String;
} WSD_LOC_STR_;

typedef struct WSD_LOC_STR_LIST_ {
    struct WSD_LOC_STR_LIST_ *Next;
    WSD_LOC_STR_ *Element;
} WSD_LOC_STR_LIST_;

typedef struct {
    WSDXML_NAME_T_ *Value;
    void *Subcode;
} WSD_FAULT_CODE_;

typedef struct {
    WSD_LOC_STR_LIST_ *Text;
} WSD_FAULT_REASON_;

typedef struct {
    WSD_FAULT_CODE_ *Code;
    WSD_FAULT_REASON_ *Reason;
    const WCHAR *Node;
    const WCHAR *Role;
    void *Detail;
} WSD_SOAP_FAULT_T_;

static void test_wsdapi_query(void)
{
    HMODULE hw = LoadLibraryW(L"wsdapi.dll");
    CHECK(hw != NULL, "LoadLibraryW(wsdapi.dll)");
    if (hw) {
        typedef HRESULT (WINAPI *pHost)(const WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *pHost2)(const WCHAR *, void *, void *, DWORD, void **);
        typedef HRESULT (WINAPI *pProxy)(const WCHAR *, const WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *pProxyAdv)(const WCHAR *, void *, const WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *pHttpTr)(void *, void **);
        typedef HRESULT (WINAPI *pUdpTr)(void **);
        typedef HRESULT (WINAPI *pOutAtt)(void **);
        typedef HRESULT (WINAPI *pMeta)(void *, void *, void **);
        typedef HRESULT (WINAPI *pGenFault)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *pGenFaultEx)(void *, void *, void *, const WCHAR *, void **);
        typedef HRESULT (WINAPI *pProcFault)(const void *, void *, void **);
        typedef void (WINAPI *pFreeLinked)(void *);

        pHost fHost = (pHost)(void *)GetProcAddress(hw, "WSDCreateDeviceHost");
        pHost2 fHost2 = (pHost2)(void *)GetProcAddress(hw, "WSDCreateDeviceHost2");
        pHost2 fHostAdv = (pHost2)(void *)GetProcAddress(hw, "WSDCreateDeviceHostAdvanced");
        pProxy fProxy = (pProxy)(void *)GetProcAddress(hw, "WSDCreateDeviceProxy");
        pProxyAdv fProxyAdv = (pProxyAdv)(void *)GetProcAddress(hw, "WSDCreateDeviceProxyAdvanced");
        pUdpTr fHttpAddr = (pUdpTr)(void *)GetProcAddress(hw, "WSDCreateHttpAddress");
        pHttpTr fHttpTr = (pHttpTr)(void *)GetProcAddress(hw, "WSDCreateHttpTransport");
        pUdpTr fUdpTr = (pUdpTr)(void *)GetProcAddress(hw, "WSDCreateUdpTransport");
        pOutAtt fOutAtt = (pOutAtt)(void *)GetProcAddress(hw, "WSDCreateOutboundAttachment");
        pMeta fMeta = (pMeta)(void *)GetProcAddress(hw, "WSDCreateMetadataAgent");
        pGenFault fGenFault = (pGenFault)(void *)GetProcAddress(hw, "WSDGenerateFault");
        pGenFaultEx fGenFaultEx = (pGenFaultEx)(void *)GetProcAddress(hw, "WSDGenerateFaultEx");
        pProcFault fProcFault = (pProcFault)(void *)GetProcAddress(hw, "WSDProcessFault");
        pFreeLinked fFree = (pFreeLinked)(void *)GetProcAddress(hw, "WSDFreeLinkedMemory");
        pUdpTr fXmlCtx = (pUdpTr)(void *)GetProcAddress(hw, "WSDXMLCreateContext");
        CHECK(fHost && fHost2 && fHostAdv && fProxy && fProxyAdv && fHttpTr && fUdpTr &&
              fOutAtt && fMeta && fGenFault && fGenFaultEx && fProcFault && fFree && fXmlCtx, "wsdapi exports");

        if (fHost && fHost2 && fHostAdv && fProxy && fProxyAdv && fHttpTr && fUdpTr &&
            fOutAtt && fMeta && fGenFault && fGenFaultEx && fProcFault && fFree && fXmlCtx) {
            void *obj = NULL;
            CHECK(fHost(L"urn:uuid:1111", NULL, NULL) == E_POINTER, "WSDCreateDeviceHost(NULL out)");
            CHECK(fHost(L"", NULL, &obj) == E_FAIL, "WSDCreateDeviceHost(empty id -> E_FAIL, Win11 S149-OPEN-4)");
            CHECK(fHost(L"urn:uuid:1111", NULL, &obj) == S_OK && obj != NULL, "WSDCreateDeviceHost ok");
            if (obj) {
                /* Init(slot 3: 4 args!), Start(slot 4), RegisterService(slot 9), GetService(slot 16), Stop(slot 5), Terminate(slot 6) */
                void **vt = *(void ***)obj;
                HRESULT hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void *, void **, DWORD))vt[3])(obj, L"urn:uuid:reinit", NULL, NULL, 0);
                CHECK(hr == S_OK, "IWSDDeviceHost::Init(4-arg) hr=0x%lx", (unsigned long)hr);
                hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void *, void **, DWORD))vt[3])(obj, L"urn:uuid:reinit", NULL, NULL, 1);
                CHECK(hr == E_INVALIDARG, "IWSDDeviceHost::Init(cnt=1,NULL) hr=0x%lx", (unsigned long)hr);
                hr = ((HRESULT (WINAPI *)(void *, ULONGLONG, const void *, void *))vt[4])(obj, 1, NULL, NULL);
                CHECK(hr == S_OK, "IWSDDeviceHost::Start hr=0x%lx", (unsigned long)hr);
                hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void *))vt[9])(obj, L"svc0", NULL);
                CHECK(hr == S_OK, "IWSDDeviceHost::RegisterService hr=0x%lx", (unsigned long)hr);
                void *got = (void *)1;
                hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt[16])(obj, L"svc0", &got);
                CHECK(hr == S_OK && got == NULL, "IWSDDeviceHost::GetService hr=0x%lx", (unsigned long)hr);
                CHECK(((HRESULT (WINAPI *)(void *))vt[5])(obj) == S_OK, "IWSDDeviceHost::Stop");
                CHECK(((HRESULT (WINAPI *)(void *))vt[6])(obj) == S_OK, "IWSDDeviceHost::Terminate");
                ((ULONG (WINAPI *)(void *))vt[2])(obj);
            }
            obj = NULL;
            CHECK(fHost2(L"urn:uuid:1112", NULL, NULL, 0, &obj) == S_OK && obj != NULL, "WSDCreateDeviceHost2");
            if (obj) ((ULONG (WINAPI *)(void *))(*(void ***)obj)[2])(obj);
            obj = NULL;
            CHECK(fHostAdv(L"urn:uuid:1113", NULL, NULL, 0, &obj) == S_OK && obj != NULL, "WSDCreateDeviceHostAdvanced");
            if (obj) ((ULONG (WINAPI *)(void *))(*(void ***)obj)[2])(obj);

            obj = NULL;
            CHECK(fProxy(L"urn:uuid:dev1", L"urn:uuid:loc1", NULL, &obj) == E_FAIL && obj == NULL,
                  "WSDCreateDeviceProxy(no transport -> E_FAIL, Win11 S149-OPEN-4)");
            obj = NULL;
            CHECK(fProxyAdv(L"urn:uuid:dev2", NULL, L"urn:uuid:loc2", NULL, &obj) == E_FAIL && obj == NULL,
                  "WSDCreateDeviceProxyAdvanced(NULL addr -> E_FAIL)");
            void *haddr = NULL;
            CHECK(fHttpAddr && fHttpAddr(&haddr) == S_OK && haddr != NULL, "WSDCreateHttpAddress");
            if (haddr) {
                obj = NULL;
                CHECK(fProxyAdv(L"urn:uuid:dev2", haddr, L"urn:uuid:loc2", NULL, &obj) == S_OK && obj != NULL,
                      "WSDCreateDeviceProxyAdvanced(with addr)");
                if (obj) ((ULONG (WINAPI *)(void *))(*(void ***)obj)[2])(obj);
            }

            obj = NULL;
            CHECK(fHttpTr(NULL, &obj) == E_INVALIDARG && obj == NULL, "WSDCreateHttpTransport(NULL -> E_INVALIDARG, Win11 S149-OPEN-4)");
            if (haddr) {
                obj = NULL;
                CHECK(fHttpTr(haddr, &obj) == S_OK && obj != NULL, "WSDCreateHttpTransport(with addr)");
                if (obj) ((ULONG (WINAPI *)(void *))(*(void ***)obj)[2])(obj);
                ((ULONG (WINAPI *)(void *))(*(void ***)haddr)[2])(haddr);
            }

            obj = NULL;
            CHECK(fUdpTr(&obj) == S_OK && obj != NULL, "WSDCreateUdpTransport");
            if (obj) {
                void **vt = *(void ***)obj;
                CHECK(((HRESULT (WINAPI *)(void *, void *))vt[5])(obj, NULL) == S_OK, "UdpTransport::Bind");
                CHECK(((HRESULT (WINAPI *)(void *))vt[7])(obj) == S_OK, "UdpTransport::Stop");
                ((ULONG (WINAPI *)(void *))vt[2])(obj);
            }

            obj = NULL;
            CHECK(fOutAtt(&obj) == S_OK && obj != NULL, "WSDCreateOutboundAttachment");
            if (obj) {
                static const GUID IID_IWSDAttachment_ = { 0x5d55a616, 0x9df8, 0x4b09, { 0xb1,0x56,0x9b,0xa3,0x51,0xa4,0x8b,0x76 } };
                static const GUID IID_IWSDInboundAttachment_ = { 0x5bd6ca65, 0x233c, 0x4fb8, { 0x9f,0x7a,0x26,0x41,0x61,0x96,0x55,0xc9 } };
                void **vt = *(void ***)obj;
                void *qi_att = NULL, *qi_in = (void *)1;
                CHECK(((HRESULT (WINAPI *)(void *, const GUID *, void **))vt[0])(obj, &IID_IWSDAttachment_, &qi_att) == S_OK && qi_att != NULL,
                      "OutboundAttachment QI IID_IWSDAttachment -> S_OK");
                if (qi_att) ((ULONG (WINAPI *)(void *))(*(void ***)qi_att)[2])(qi_att);
                CHECK(((HRESULT (WINAPI *)(void *, const GUID *, void **))vt[0])(obj, &IID_IWSDInboundAttachment_, &qi_in) == E_NOINTERFACE && qi_in == NULL,
                      "OutboundAttachment QI IID_IWSDInboundAttachment -> E_NOINTERFACE");
                DWORD wr = 0;
                const BYTE payload[4] = { 1, 2, 3, 4 };
                CHECK(((HRESULT (WINAPI *)(void *, const BYTE *, DWORD, DWORD *))vt[3])(obj, payload, 4, &wr) == S_OK && wr == 4,
                      "OutboundAttachment::Write");
                CHECK(((HRESULT (WINAPI *)(void *))vt[4])(obj) == S_OK, "OutboundAttachment::Close");
                CHECK(((HRESULT (WINAPI *)(void *, const BYTE *, DWORD, DWORD *))vt[3])(obj, payload, 4, &wr) == E_FAIL,
                      "OutboundAttachment::Write after Close fails");
                ((ULONG (WINAPI *)(void *))vt[2])(obj);
            }

            obj = NULL;
            CHECK(fMeta(NULL, NULL, &obj) == S_OK && obj != NULL, "WSDCreateMetadataAgent");
            if (obj) ((ULONG (WINAPI *)(void *))(*(void ***)obj)[2])(obj);

            WSD_SOAP_FAULT_T_ *flt = NULL;
            CHECK(fGenFault(L"Sender", L"BadArg", L"Invalid input", L"detail", NULL, (void **)&flt) == E_INVALIDARG && flt == NULL,
                  "WSDGenerateFault(NULL pContext -> E_INVALIDARG, Win11 #95a)");
            void *xml_ctx = NULL;
            CHECK(fXmlCtx(&xml_ctx) == S_OK && xml_ctx != NULL, "WSDXMLCreateContext");
            CHECK(xml_ctx && fGenFault(L"Sender", L"BadArg", L"Invalid input", L"detail", xml_ctx, (void **)&flt) == S_OK && flt != NULL,
                  "WSDGenerateFault(valid pContext)");
            if (xml_ctx) ((ULONG (WINAPI *)(void *))(*(void ***)xml_ctx)[2])(xml_ctx);
            if (flt) {
                CHECK(flt->Code && flt->Code->Value && flt->Code->Value->LocalName &&
                      wcscmp(flt->Code->Value->LocalName, L"Sender") == 0, "Fault code matches");
                CHECK(flt->Reason && flt->Reason->Text && flt->Reason->Text->Element &&
                      wcscmp(flt->Reason->Text->Element->String, L"Invalid input") == 0, "Fault reason matches");
                WSD_SOAP_FAULT_T_ *proc = NULL;
                CHECK(fProcFault(flt, NULL, (void **)&proc) == S_OK && proc != NULL, "WSDProcessFault");
                if (proc) {
                    CHECK(proc->Code && proc->Code->Value && wcscmp(proc->Code->Value->LocalName, L"Sender") == 0,
                          "Processed fault code matches");
                    fFree(proc);
                }
                fFree(flt);
            }

            /* WSDGenerateFaultEx: >256 reasons (no artificial cap) + cyclic list + NULL Space/ppFault rejection */
            {
                WSDXML_NS_T_ cns = { L"http://www.w3.org/2003/05/soap-envelope", L"soap", NULL, 0, 0 };
                WSDXML_NAME_T_ cname_bad = { NULL, L"Receiver" };
                WSDXML_NAME_T_ cname = { &cns, L"Receiver" };
                WSD_LOC_STR_ els[300];
                WSD_LOC_STR_LIST_ nodes[300];
                for (int i = 0; i < 300; i++) {
                    els[i].lang = L"en-US";
                    els[i].String = L"reason";
                    nodes[i].Element = &els[i];
                    nodes[i].Next = (i + 1 < 300) ? &nodes[i + 1] : NULL;
                }
                WSD_SOAP_FAULT_T_ *bigf = NULL;
                CHECK(fGenFaultEx(&cname_bad, NULL, &nodes[0], NULL, (void **)&bigf) == E_INVALIDARG && bigf == NULL,
                      "WSDGenerateFaultEx(NULL Space -> E_INVALIDARG, Win11 S149-OPEN-12)");
                CHECK(fGenFaultEx(&cname, NULL, &nodes[0], NULL, NULL) == E_INVALIDARG,
                      "WSDGenerateFaultEx(NULL ppFault -> E_INVALIDARG, Win11 S149-OPEN-12)");
                CHECK(fGenFaultEx(&cname, NULL, &nodes[0], NULL, (void **)&bigf) == S_OK && bigf != NULL,
                      "WSDGenerateFaultEx(300 reasons) succeeds");
                if (bigf) {
                    int ncnt = 0;
                    WSD_LOC_STR_LIST_ *cur = bigf->Reason ? bigf->Reason->Text : NULL;
                    while (cur && ncnt < 400) { ncnt++; cur = cur->Next; }
                    CHECK(ncnt == 300, "WSDGenerateFaultEx cloned all 300 reasons (got %d)", ncnt);
                    fFree(bigf);
                }
                /* Cyclic list must be rejected cleanly */
                nodes[1].Next = &nodes[0];
                WSD_SOAP_FAULT_T_ *cycf = (WSD_SOAP_FAULT_T_ *)1;
                CHECK(fGenFaultEx(&cname, NULL, &nodes[0], NULL, (void **)&cycf) == E_INVALIDARG && cycf == NULL,
                      "WSDGenerateFaultEx rejects cyclic reason list");
            }
        }
        FreeLibrary(hw);
    }

    HMODULE hq = LoadLibraryW(L"query.dll");
    CHECK(hq != NULL, "LoadLibraryW(query.dll)");
    if (hq) {
        typedef HRESULT (WINAPI *pCI)(const WCHAR *, const WCHAR *, void *);
        typedef HRESULT (WINAPI *pLoadIF)(const WCHAR *, void *, void **);
        pCI fCI = (pCI)(void *)GetProcAddress(hq, "CIState");
        pLoadIF fIF = (pLoadIF)(void *)GetProcAddress(hq, "LoadIFilter");
        DWORD st[16] = {0};
        CHECK(fCI && fCI(L"System", NULL, st) == E_NOTIMPL, "query CIState E_NOTIMPL");
        void *unk = NULL;
        CHECK(fIF && fIF(L"", NULL, &unk) == E_FAIL, "LoadIFilter empty -> E_FAIL (S145-OPEN-5)");
        CHECK(fIF && fIF(L"C:\\missing_s145.xyz", NULL, &unk) == E_FAIL, "LoadIFilter missing .xyz -> E_FAIL (S145-OPEN-5)");
        CHECK(fIF && fIF(L"C:\\missing_s145.txt", NULL, NULL) == (HRESULT)0x80041703u, "LoadIFilter .txt NULL out -> FILTER_E_ACCESS (S145-OPEN-5)");
        CHECK(fIF && fIF(L"C:\\missing_s149.bin", NULL, NULL) == E_POINTER, "LoadIFilter .bin NULL out -> E_POINTER (S149-OPEN-12)");
        CHECK(fIF && fIF(L"C:\\missing_s149.bin", NULL, &unk) == S_OK && unk != NULL, "LoadIFilter .bin -> S_OK null filter (S149-OPEN-12)");
        if (unk) ((ULONG (WINAPI *)(void *))(*(void ***)unk)[2])(unk);
        FreeLibrary(hq);
    }
}

/* =========================================================================
 * 2. p3_kernel_sat.cpp: tbs, virtdisk, cldapi, wofutil
 * ========================================================================= */
typedef struct { ULONG DeviceId; GUID VendorId; } VST_;
typedef struct {
    DWORD Version;
    DWORD Pad;
    GUID UniqueId;
    ULONGLONG MaximumSize;
    ULONG BlockSizeInBytes;
    ULONG SectorSizeInBytes;
    const WCHAR *ParentPath;
    const WCHAR *SourcePath;
} CVD_V1_;
typedef struct { DWORD Version; DWORD Pad; ULONGLONG NewSize; } EX_VD_;
typedef struct { DWORD Version; DWORD Pad; ULONGLONG VirtualSize; ULONGLONG PhysicalSize; ULONG BlockSize; ULONG SectorSize; } VD_SIZE_;
typedef struct { DWORD Version; ULONG MergeDepth; } MERGE_VD_;
typedef struct { DWORD Version; const WCHAR *MirrorPath; } MIRROR_VD_;

static void test_p3_kernel_sat(const WCHAR *tdir)
{
    /* tbs.dll */
    HMODULE ht = LoadLibraryW(L"tbs.dll");
    CHECK(ht != NULL, "LoadLibraryW(tbs.dll)");
    if (ht) {
        typedef UINT32 (WINAPI *pSub)(void *, UINT32, UINT32, const BYTE *, UINT32, BYTE *, UINT32 *);
        typedef UINT32 (WINAPI *pLog)(void *, BYTE *, UINT32 *);
        pSub fSub = (pSub)(void *)GetProcAddress(ht, "Tbsip_Submit_Command");
        pLog fLog = (pLog)(void *)GetProcAddress(ht, "Tbsi_Get_TCG_Log");
        CHECK(fSub && fLog, "tbs exports");
        if (fSub && fLog) {
            BYTE cmd[10] = { 0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x7A };
            BYTE res[64] = {0};
            UINT32 rlen = sizeof(res);
            CHECK(fSub((void *)(uintptr_t)0x1234, 0, 200, cmd, 10, res, &rlen) == 0x80284004u /* TBS_E_INVALID_CONTEXT */,
                  "Tbsip_Submit_Command invalid ctx");
            UINT32 llen = 0;
            UINT32 lr = fLog(NULL, NULL, &llen);
            CHECK(lr == 0x8028400Fu /* TBS_E_TPM_NOT_FOUND */ || lr == 0x80284005u /* TBS_E_BUFFER_TOO_SMALL */ || lr == 0,
                  "Tbsi_Get_TCG_Log rc=0x%08lx", (unsigned long)lr);
        }
        FreeLibrary(ht);
    }

    /* virtdisk.dll */
    HMODULE hv = LoadLibraryW(L"virtdisk.dll");
    CHECK(hv != NULL, "LoadLibraryW(virtdisk.dll)");
    if (hv) {
        typedef DWORD (WINAPI *pCreate)(VST_ *, const WCHAR *, DWORD, void *, DWORD, ULONG, void *, void *, HANDLE *);
        typedef DWORD (WINAPI *pOpen)(VST_ *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
        typedef DWORD (WINAPI *pAttach)(HANDLE, void *, DWORD, ULONG, void *, void *);
        typedef DWORD (WINAPI *pDetach)(HANDLE, DWORD, ULONG);
        typedef DWORD (WINAPI *pExpand)(HANDLE, DWORD, void *, void *);
        typedef DWORD (WINAPI *pCompact)(HANDLE, DWORD, void *, void *);
        typedef DWORD (WINAPI *pMerge)(HANDLE, DWORD, void *, void *);
        typedef DWORD (WINAPI *pMirror)(HANDLE, DWORD, void *, void *);
        typedef DWORD (WINAPI *pBreakMirror)(HANDLE);
        typedef DWORD (WINAPI *pAddPar)(HANDLE, const WCHAR *);
        typedef DWORD (WINAPI *pGetInfo)(HANDLE, ULONG *, void *, ULONG *);
        typedef DWORD (WINAPI *pPhys)(HANDLE, ULONG *, WCHAR *);
        typedef DWORD (WINAPI *pAllPhys)(ULONG *, WCHAR *);

        pCreate fCreate = (pCreate)(void *)GetProcAddress(hv, "CreateVirtualDisk");
        pOpen fOpen = (pOpen)(void *)GetProcAddress(hv, "OpenVirtualDisk");
        pAttach fAttach = (pAttach)(void *)GetProcAddress(hv, "AttachVirtualDisk");
        pDetach fDetach = (pDetach)(void *)GetProcAddress(hv, "DetachVirtualDisk");
        pExpand fExpand = (pExpand)(void *)GetProcAddress(hv, "ExpandVirtualDisk");
        pExpand fResize = (pExpand)(void *)GetProcAddress(hv, "ResizeVirtualDisk");
        pCompact fCompact = (pCompact)(void *)GetProcAddress(hv, "CompactVirtualDisk");
        pMerge fMerge = (pMerge)(void *)GetProcAddress(hv, "MergeVirtualDisk");
        pMirror fMirror = (pMirror)(void *)GetProcAddress(hv, "MirrorVirtualDisk");
        pBreakMirror fBreak = (pBreakMirror)(void *)GetProcAddress(hv, "BreakMirrorVirtualDisk");
        pAddPar fAddPar = (pAddPar)(void *)GetProcAddress(hv, "AddVirtualDiskParent");
        pGetInfo fInfo = (pGetInfo)(void *)GetProcAddress(hv, "GetVirtualDiskInformation");
        pPhys fPhys = (pPhys)(void *)GetProcAddress(hv, "GetVirtualDiskPhysicalPath");
        pAllPhys fAllPhys = (pAllPhys)(void *)GetProcAddress(hv, "GetAllAttachedVirtualDiskPhysicalPaths");

        WCHAR vhd_path[MAX_PATH], vhdx_path[MAX_PATH], mir_path[MAX_PATH];
        _snwprintf(vhd_path, MAX_PATH, L"%ls\\test1440.vhd", tdir);
        _snwprintf(vhdx_path, MAX_PATH, L"%ls\\test1440.vhdx", tdir);
        _snwprintf(mir_path, MAX_PATH, L"%ls\\mirror1440.vhd", tdir);

        VST_ vst = { 2 /* VHD */, {0} };
        CVD_V1_ cvd;
        memset(&cvd, 0, sizeof(cvd));
        cvd.Version = 99;
        HANDLE hbad = INVALID_HANDLE_VALUE;
        CHECK(fCreate(&vst, vhd_path, 0, NULL, 0, 0, &cvd, NULL, &hbad) == ERROR_INVALID_PARAMETER,
              "CreateVirtualDisk bad Version=99 -> 87 (S145-OPEN-6)");
        cvd.Version = 1;
        cvd.MaximumSize = 2ull * 1024ull * 1024ull;
        cvd.SectorSizeInBytes = 512;
        HANDLE hvd = INVALID_HANDLE_VALUE;
        CHECK(fCreate(&vst, vhd_path, 0, NULL, 0, 0, &cvd, NULL, &hvd) == 0 && hvd != INVALID_HANDLE_VALUE,
              "CreateVirtualDisk VHD");
        if (hvd != INVALID_HANDLE_VALUE) {
            VD_SIZE_ sz = {0}; sz.Version = 1;
            ULONG isz = sizeof(sz), used = 0;
            CHECK(fInfo(hvd, &isz, &sz, &used) == 0 && sz.VirtualSize == 2ull * 1024ull * 1024ull,
                  "GetVirtualDiskInformation(SIZE) VHD");
            EX_VD_ ex = { 1, 0, 4ull * 1024ull * 1024ull };
            CHECK(fExpand(hvd, 0, &ex, NULL) == 0, "ExpandVirtualDisk VHD 4MiB");
            /* Verify old "conectix" footer at 2 MiB was zeroed on expand */
            {
                HANDLE vh = CreateFileW(vhd_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(vh != INVALID_HANDLE_VALUE, "open expanded VHD to verify zeroed old footer");
                if (vh != INVALID_HANDLE_VALUE) {
                    BYTE old_ftr[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
                    DWORD rd = 0;
                    SetFilePointer(vh, 2 * 1024 * 1024, NULL, FILE_BEGIN);
                    CHECK(ReadFile(vh, old_ftr, sizeof(old_ftr), &rd, NULL) && rd == sizeof(old_ftr) &&
                          memcmp(old_ftr, "\0\0\0\0\0\0\0\0", 8) == 0, "VHD expand zeroed old footer at 2MiB");
                    CloseHandle(vh);
                }
            }
            isz = sizeof(sz); sz.Version = 1;
            CHECK(fInfo(hvd, &isz, &sz, &used) == 0 && sz.VirtualSize == 4ull * 1024ull * 1024ull, "VHD expanded to 4MiB");
            ex.NewSize = 3ull * 1024ull * 1024ull;
            CHECK(fResize(hvd, 0, &ex, NULL) == 0, "ResizeVirtualDisk VHD 3MiB");
            DWORD cver = 1;
            CHECK(fCompact(hvd, 0, &cver, NULL) == 0, "CompactVirtualDisk VHD");
            CHECK(fAttach(hvd, NULL, 0, 0, NULL, NULL) == 0, "AttachVirtualDisk VHD");
            WCHAR pbuf[128] = {0}; ULONG psz = sizeof(pbuf);
            CHECK(fPhys(hvd, &psz, pbuf) == 0 && wcsncmp(pbuf, L"\\\\.\\PhysicalDrive", 17) == 0,
                  "GetVirtualDiskPhysicalPath attached");
            WCHAR abuf[256] = {0}; ULONG asz = sizeof(abuf);
            CHECK(fAllPhys(&asz, abuf) == 0 && wcscmp(abuf, pbuf) == 0, "GetAllAttachedVirtualDiskPhysicalPaths");
            MIRROR_VD_ mp = { 1, mir_path };
            CHECK(fMirror(hvd, 0, &mp, NULL) == 0, "MirrorVirtualDisk");
            CHECK(fBreak(hvd) == 0, "BreakMirrorVirtualDisk");
            CHECK(fDetach(hvd, 0, 0) == 0, "DetachVirtualDisk");
            psz = sizeof(pbuf);
            CHECK(fPhys(hvd, &psz, pbuf) == 55 /* ERROR_DEV_NOT_EXIST */, "GetVirtualDiskPhysicalPath after detach");
            CloseHandle(hvd);
        }

        /* VHDX create + expand + reopen + merge */
        VST_ vstx = { 3 /* VHDX */, {0} };
        cvd.MaximumSize = 4ull * 1024ull * 1024ull;
        HANDLE hvx = INVALID_HANDLE_VALUE;
        CHECK(fCreate(&vstx, vhdx_path, 0, NULL, 0, 0, &cvd, NULL, &hvx) == 0 && hvx != INVALID_HANDLE_VALUE,
              "CreateVirtualDisk VHDX");
        if (hvx != INVALID_HANDLE_VALUE) {
            /* VHDX log at 2 MiB + 1 MiB requires file size >= 3 MiB */
            {
                HANDLE xh = CreateFileW(vhdx_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                if (xh != INVALID_HANDLE_VALUE) {
                    DWORD xsz = GetFileSize(xh, NULL);
                    CHECK(xsz >= 3u * 1024u * 1024u, "VHDX file size >= 3 MiB (got %lu)", (unsigned long)xsz);
                    CloseHandle(xh);
                }
            }
            EX_VD_ ex = { 1, 0, 8ull * 1024ull * 1024ull };
            CHECK(fExpand(hvx, 0, &ex, NULL) == 0, "ExpandVirtualDisk VHDX 8MiB");
            CHECK(fAddPar(hvx, mir_path) == 0, "AddVirtualDiskParent");
            MERGE_VD_ mg = { 1, 1 };
            CHECK(fMerge(hvx, 0, &mg, NULL) == 0, "MergeVirtualDisk");
            /* Verify MergeVirtualDisk truncated larger parent (3MiB+512) to child size (3MiB) */
            {
                HANDLE xh = CreateFileW(vhdx_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                HANDLE mh = CreateFileW(mir_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                if (xh != INVALID_HANDLE_VALUE && mh != INVALID_HANDLE_VALUE) {
                    CHECK(GetFileSize(mh, NULL) == GetFileSize(xh, NULL), "MergeVirtualDisk truncated parent to child size");
                }
                if (xh != INVALID_HANDLE_VALUE) CloseHandle(xh);
                if (mh != INVALID_HANDLE_VALUE) CloseHandle(mh);
            }
            CloseHandle(hvx);
            HANDLE hvx2 = INVALID_HANDLE_VALUE;
            CHECK(fOpen(&vstx, vhdx_path, 0, 0, NULL, &hvx2) == 0 && hvx2 != INVALID_HANDLE_VALUE, "OpenVirtualDisk VHDX");
            if (hvx2 != INVALID_HANDLE_VALUE) {
                VD_SIZE_ sz = {0}; sz.Version = 1; ULONG isz = sizeof(sz);
                CHECK(fInfo(hvx2, &isz, &sz, NULL) == 0 && sz.VirtualSize == 8ull * 1024ull * 1024ull,
                      "Reopened VHDX size == 8MiB");
                CloseHandle(hvx2);
            }
        }
        FreeLibrary(hv);
    }

    /* cldapi.dll */
    HMODULE hcf = LoadLibraryW(L"cldapi.dll");
    CHECK(hcf != NULL, "LoadLibraryW(cldapi.dll)");
    if (hcf) {
        typedef HRESULT (WINAPI *pOpenOp)(const WCHAR *, DWORD, HANDLE *);
        typedef void (WINAPI *pClose)(HANDLE);
        typedef HRESULT (WINAPI *pConv)(HANDLE, const void *, DWORD, DWORD, LONGLONG *, void *);
        typedef HRESULT (WINAPI *pRev)(HANDLE, DWORD, void *);
        typedef HRESULT (WINAPI *pHyd)(HANDLE, LONGLONG, LONGLONG, DWORD, void *);
        typedef HRESULT (WINAPI *pInfo)(HANDLE, DWORD, void *, DWORD, DWORD *);
        pOpenOp fOpenOp = (pOpenOp)(void *)GetProcAddress(hcf, "CfOpenFileWithOplock");
        pClose fClose = (pClose)(void *)GetProcAddress(hcf, "CfCloseHandle");
        pConv fConv = (pConv)(void *)GetProcAddress(hcf, "CfConvertToPlaceholder");
        pRev fRev = (pRev)(void *)GetProcAddress(hcf, "CfRevertPlaceholder");
        pHyd fHyd = (pHyd)(void *)GetProcAddress(hcf, "CfHydratePlaceholder");
        pHyd fDeh = (pHyd)(void *)GetProcAddress(hcf, "CfDehydratePlaceholder");
        pInfo fInfo = (pInfo)(void *)GetProcAddress(hcf, "CfGetPlaceholderInfo");

        WCHAR cpath[MAX_PATH];
        _snwprintf(cpath, MAX_PATH, L"%ls\\cloud1440.dat", tdir);
        HANDLE cf = CreateFileW(cpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (cf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(cf, "hello cloud file", 16, &wr, NULL);
            CloseHandle(cf);
        }
        HANDLE ph = INVALID_HANDLE_VALUE;
        /* S146-OPEN-13 / S146-RP-17: NULL/"" -> 0x8007007B, missing -> 0x80070002 */
        CHECK(fOpenOp(NULL, 0, &ph) == (HRESULT)0x8007007Bu, "CfOpenFileWithOplock(NULL) -> 0x8007007B (S146-OPEN-13)");
        CHECK(fOpenOp(L"", 0, &ph) == (HRESULT)0x8007007Bu, "CfOpenFileWithOplock(\"\") -> 0x8007007B (S146-OPEN-13)");
        WCHAR cmiss[MAX_PATH];
        _snwprintf(cmiss, MAX_PATH, L"%ls\\no_such_cf1440.dat", tdir);
        CHECK(fOpenOp(cmiss, 0, &ph) == (HRESULT)0x80070002u, "CfOpenFileWithOplock(missing) -> 0x80070002 (S146-OPEN-13)");
        CHECK(fOpenOp(cpath, 0x02 /* WRITE_ACCESS */, &ph) == S_OK && ph != INVALID_HANDLE_VALUE, "CfOpenFileWithOplock");
        if (ph != INVALID_HANDLE_VALUE) {
            BYTE ibuf[128] = {0}; DWORD retl = 0;
            void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
            if (ro_page) {
                CHECK(fConv(ph, "x", 1, 0, (LONGLONG *)ro_page, NULL) == E_POINTER,
                      "CfConvertToPlaceholder unwritable usn -> E_POINTER");
                CHECK(fInfo(ph, 0, ibuf, sizeof(ibuf), (DWORD *)ro_page) == E_POINTER,
                      "CfGetPlaceholderInfo unwritable ret_len -> E_POINTER");
                VirtualFree(ro_page, 0, MEM_RELEASE);
            }
            CHECK(fInfo(ph, 0, ibuf, sizeof(ibuf), &retl) == (HRESULT)0x80070001u, "CfGetPlaceholderInfo before convert (Win11 S149-OPEN-13)");
            const char id[] = "cloud-id-1440";
            LONGLONG usn = 0;
            CHECK(fConv(ph, id, (DWORD)sizeof(id), 1, &usn, NULL) == S_OK, "CfConvertToPlaceholder");
            CHECK(fInfo(ph, 0, ibuf, sizeof(ibuf), &retl) == S_OK && retl == 28 + sizeof(id) &&
                  memcmp(ibuf + 28, id, sizeof(id)) == 0, "CfGetPlaceholderInfo after convert");
            CHECK(fDeh(ph, 0, -1, 0, NULL) == S_OK, "CfDehydratePlaceholder");
            CHECK(fHyd(ph, 0, -1, 0, NULL) == S_OK, "CfHydratePlaceholder");
            CHECK(fRev(ph, 0, NULL) == S_OK, "CfRevertPlaceholder");
            CHECK(fHyd(ph, 0, -1, 0, NULL) == (HRESULT)0x80070178u, "CfHydratePlaceholder after revert");
            fClose(ph);
        }
        FreeLibrary(hcf);
    }

    /* wofutil.dll */
    HMODULE hwof = LoadLibraryW(L"wofutil.dll");
    CHECK(hwof != NULL, "LoadLibraryW(wofutil.dll)");
    if (hwof) {
        typedef HRESULT (WINAPI *pAdd)(const WCHAR *, const WCHAR *, DWORD, DWORD, ULONGLONG *);
        typedef HRESULT (WINAPI *pSusp)(const WCHAR *, ULONGLONG);
        typedef HRESULT (WINAPI *pUpd)(const WCHAR *, ULONGLONG, const WCHAR *);
        typedef HRESULT (WINAPI *pRem)(const WCHAR *, ULONGLONG);
        typedef HRESULT (WINAPI *pSet)(HANDLE, ULONG, void *, ULONG);
        typedef HRESULT (WINAPI *pIsExt)(const WCHAR *, BOOL *, ULONG *, void *, ULONG *);
        pAdd fAdd = (pAdd)(void *)GetProcAddress(hwof, "WofWimAddEntry");
        pSusp fSusp = (pSusp)(void *)GetProcAddress(hwof, "WofWimSuspendEntry");
        pUpd fUpd = (pUpd)(void *)GetProcAddress(hwof, "WofWimUpdateEntry");
        pRem fRem = (pRem)(void *)GetProcAddress(hwof, "WofWimRemoveEntry");
        pSet fSet = (pSet)(void *)GetProcAddress(hwof, "WofSetFileDataLocation");
        pIsExt fIsExt = (pIsExt)(void *)GetProcAddress(hwof, "WofIsExternalFile");

        ULONGLONG dsid = 0;
        WCHAR wim_p[MAX_PATH];
        _snwprintf(wim_p, MAX_PATH, L"%ls\\test1440.wim", tdir);
        CHECK(fAdd(L"C:\\", wim_p, 1, 1, &dsid) == (HRESULT)0x80070002u && dsid == 0, "WofWimAddEntry missing -> 0x80070002 (Win11 S149-OPEN-14)");
        HANDLE hwim = CreateFileW(wim_p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hwim != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hwim, "MSWIM\0\0\0", 8, &w, NULL); CloseHandle(hwim); }
        CHECK(fAdd(L"C:\\", wim_p, 1, 1, &dsid) == S_OK && dsid > 0, "WofWimAddEntry");
        CHECK(fSusp(L"C:\\", dsid) == S_OK, "WofWimSuspendEntry");
        CHECK(fUpd(L"C:\\", dsid, L"C:\\test2.wim") == S_OK, "WofWimUpdateEntry");
        CHECK(fRem(L"C:\\", dsid) == S_OK, "WofWimRemoveEntry");
        CHECK(fRem(L"C:\\", dsid) == (HRESULT)0x80070002u, "WofWimRemoveEntry twice fails");
        DeleteFileW(wim_p);

        WCHAR wpath[MAX_PATH];
        _snwprintf(wpath, MAX_PATH, L"%ls\\wof1440.bin", tdir);
        BOOL ext0 = FALSE; ULONG prov0 = 0;
        CHECK(fIsExt(L"", &ext0, &prov0, NULL, NULL) == (HRESULT)0x80070003u,
              "WofIsExternalFile(L\"\") -> 0x80070003 (S145-OPEN-7)");
        typedef BOOL (WINAPI *pShouldComp)(const WCHAR *, ULONG *);
        pShouldComp fComp = (pShouldComp)(void *)GetProcAddress(hwof, "WofShouldCompressBinaries");
        SetLastError(12345);
        ULONG alg0 = 7;
        CHECK(fComp && fComp(NULL, &alg0) == FALSE && GetLastError() == 12345,
              "WofShouldCompressBinaries(NULL) keeps LastError (S145-OPEN-7)");
        HANDLE wf = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        if (wf != INVALID_HANDLE_VALUE) {
            DWORD comp_info[2] = { 1 /* WOF_FILE_COMPRESSION_INFO_V1 */, 2 /* LZX */ };
            CHECK(fSet(wf, 2 /* WOF_PROVIDER_FILE */, comp_info, 0xFFFFFFFCu) == (HRESULT)0x80070158u,
                  "WofSetFileDataLocation tiny file overflow length -> 0x80070158 (Win11 S149-OPEN-14)");
            BYTE wbuf[8192]; memset(wbuf, 'W', sizeof(wbuf));
            DWORD wr = 0; WriteFile(wf, wbuf, sizeof(wbuf), &wr, NULL);
            CHECK(fSet(wf, 2 /* WOF_PROVIDER_FILE */, comp_info, sizeof(comp_info)) == S_OK, "WofSetFileDataLocation");
            BOOL ext = FALSE; ULONG prov = 0, blen = sizeof(comp_info);
            DWORD out_info[2] = {0};
            CHECK(fIsExt(wpath, &ext, &prov, out_info, &blen) == S_OK && ext == TRUE && prov == 2 &&
                  out_info[0] == 1 && out_info[1] == 2, "WofIsExternalFile reads back metadata");
            CloseHandle(wf);
        }
        FreeLibrary(hwof);
    }
}

/* =========================================================================
 * 3. media_mv2_dlls.cpp: drvstore, mfperfhelper, gamemode, mdmregistration
 * ========================================================================= */
static int g_ds_enum_hits = 0;
static BOOL WINAPI ds_enum_cb(HANDLE h, const WCHAR *inf_path, void *info, void *ctx)
{
    (void)h; (void)info; (void)ctx;
    if (inf_path && wcsstr(inf_path, L"sample1440.inf")) g_ds_enum_hits++;
    return TRUE;
}
static BOOL WINAPI ds_off_enum_w(const WCHAR *inf_name, const WCHAR *full_path, void *ctx)
{
    (void)full_path;
    if (inf_name && _wcsicmp(inf_name, L"sample1440.inf") == 0) (*(int *)ctx)++;
    return TRUE;
}
static void WINAPI gm_dummy_cb(void *ctx) { (void)ctx; }

static void test_media_mv2(const WCHAR *tdir)
{
    /* drvstore.dll against a temporary sysroot DriverStore\FileRepository */
    WCHAR d1[MAX_PATH], d2[MAX_PATH], d3[MAX_PATH], d4[MAX_PATH], infp[MAX_PATH];
    _snwprintf(d1, MAX_PATH, L"%ls\\System32", tdir); CreateDirectoryW(d1, NULL);
    _snwprintf(d2, MAX_PATH, L"%ls\\DriverStore", d1); CreateDirectoryW(d2, NULL);
    _snwprintf(d3, MAX_PATH, L"%ls\\FileRepository", d2); CreateDirectoryW(d3, NULL);
    _snwprintf(d4, MAX_PATH, L"%ls\\sample1440.inf_amd64_001", d3); CreateDirectoryW(d4, NULL);
    _snwprintf(infp, MAX_PATH, L"%ls\\sample1440.inf", d4);
    HANDLE hf = CreateFileW(infp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char txt[] = "[Version]\r\nClass=Display\r\nProvider=Titania\r\nDriverVer=01/01/2026,1.0.0.0\r\n";
        DWORD wr = 0;
        WriteFile(hf, txt, (DWORD)(sizeof(txt) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    HMODULE hds = LoadLibraryW(L"drvstore.dll");
    CHECK(hds != NULL, "LoadLibraryW(drvstore.dll)");
    if (hds) {
        typedef HANDLE (WINAPI *pOpen)(const WCHAR *, const WCHAR *, DWORD, void *);
        typedef BOOL (WINAPI *pClose)(HANDLE);
        typedef BOOL (WINAPI *pFind)(HANDLE, const WCHAR *, WORD, const WCHAR *, DWORD, WCHAR *, DWORD, void *);
        typedef BOOL (WINAPI *pEnum)(HANDLE, DWORD, void *, void *);
        typedef DWORD (WINAPI *pOffFindW)(const WCHAR *, DWORD, const WCHAR *, WORD, const WCHAR *, WCHAR *, DWORD *, const WCHAR *);
        typedef DWORD (WINAPI *pOffEnumW)(void *, void *, const WCHAR *);
        typedef HANDLE (WINAPI *pDpOpen)(const WCHAR *, WORD, const WCHAR *, DWORD, void *);
        typedef BOOL (WINAPI *pDpVer)(HANDLE, void *);
        pOpen fOpen = (pOpen)(void *)GetProcAddress(hds, "DriverStoreOpenW");
        pClose fClose = (pClose)(void *)GetProcAddress(hds, "DriverStoreClose");
        pFind fFind = (pFind)(void *)GetProcAddress(hds, "DriverStoreFindW");
        pEnum fEnum = (pEnum)(void *)GetProcAddress(hds, "DriverStoreEnumW");
        pOffFindW fOffFindW = (pOffFindW)(void *)GetProcAddress(hds, "DriverStoreOfflineFindDriverPackageW");
        pOffEnumW fOffEnumW = (pOffEnumW)(void *)GetProcAddress(hds, "DriverStoreOfflineEnumDriverPackageW");
        pDpOpen fDpOpen = (pDpOpen)(void *)GetProcAddress(hds, "DriverPackageOpenW");
        pClose fDpClose = (pClose)(void *)GetProcAddress(hds, "DriverPackageClose");
        pDpVer fDpVer = (pDpVer)(void *)GetProcAddress(hds, "DriverPackageGetVersionInfoW");

        SetLastError(12345);
        CHECK(fOpen(tdir, NULL, 0x80000000u, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "DriverStoreOpenW bad flags -> NULL/87 (S145-OPEN-8)");
        SetLastError(12345);
        CHECK(fClose(NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "DriverStoreClose(NULL) -> FALSE/87 (S145-OPEN-8)");
        SetLastError(12345);
        HANDLE ds = fOpen(tdir, NULL, 0, NULL);
        CHECK(ds != NULL && GetLastError() == 0, "DriverStoreOpenW(sysroot) clears LastError (S145-OPEN-8)");
        if (ds) {
            WCHAR found[MAX_PATH] = {0};
            CHECK(fFind(ds, L"sample1440.inf", 0, NULL, 0, found, MAX_PATH, NULL) == TRUE &&
                  wcsstr(found, L"sample1440.inf") != NULL, "DriverStoreFindW found sample1440.inf");
            g_ds_enum_hits = 0;
            CHECK(fEnum(ds, 0, (void *)ds_enum_cb, NULL) == TRUE && g_ds_enum_hits == 1, "DriverStoreEnumW hits=%d", g_ds_enum_hits);
            SetLastError(12345);
            CHECK(fClose(ds) == TRUE && GetLastError() == 0, "DriverStoreClose clears LastError (S145-OPEN-8)");
        }
        WCHAR off_out[MAX_PATH] = {0}; DWORD off_cch = MAX_PATH;
        CHECK(fOffFindW(L"sample1440.inf", 0, NULL, 0, NULL, off_out, &off_cch, tdir) == 0 &&
              wcsstr(off_out, L"sample1440.inf") != NULL, "DriverStoreOfflineFindDriverPackageW");
        int off_hits = 0;
        CHECK(fOffEnumW((void *)ds_off_enum_w, &off_hits, tdir) == 0 && off_hits == 1, "DriverStoreOfflineEnumDriverPackageW");
        HANDLE dp = fDpOpen(infp, 0, NULL, 0, NULL);
        CHECK(dp != NULL, "DriverPackageOpenW");
        if (dp) {
            DWORD vbuf[16] = { sizeof(vbuf) };
            CHECK(fDpVer(dp, vbuf) == TRUE, "DriverPackageGetVersionInfoW");
            CHECK(fDpClose(dp) == TRUE, "DriverPackageClose");
        }
        FreeLibrary(hds);
    }

    /* mfperfhelper.dll over etw.cpp */
    HMODULE hmf = LoadLibraryW(L"mfperfhelper.dll");
    CHECK(hmf != NULL, "LoadLibraryW(mfperfhelper.dll)");
    if (hmf) {
        typedef HRESULT (WINAPI *pOrd)(void);
        pOrd o1 = (pOrd)(void *)GetProcAddress(hmf, MAKEINTRESOURCEA(1));
        pOrd o42 = (pOrd)(void *)GetProcAddress(hmf, MAKEINTRESOURCEA(42));
        CHECK(o1 && o1() == S_OK, "mfperfhelper #1 -> S_OK");
        CHECK(o42 && o42() == S_OK, "mfperfhelper #42 -> S_OK");
        FreeLibrary(hmf);
    }

    /* gamemode.dll (non-scheduling helpers only) */
    HMODULE hgm = LoadLibraryW(L"gamemode.dll");
    CHECK(hgm != NULL, "LoadLibraryW(gamemode.dll)");
    if (hgm) {
        typedef HRESULT (WINAPI *pReg)(void *, void *, void **);
        typedef HRESULT (WINAPI *pUnreg)(void *);
        typedef HRESULT (WINAPI *pPolStr)(const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *pPolU64)(const WCHAR *, ULONGLONG);
        typedef HRESULT (WINAPI *pSetFse)(BOOL);
        pReg fReg = (pReg)(void *)GetProcAddress(hgm, "RegisterGamingFullScreenExperienceChangeNotification");
        pUnreg fUnreg = (pUnreg)(void *)GetProcAddress(hgm, "UnregisterGamingFullScreenExperienceChangeNotification");
        pPolStr fPolStr = (pPolStr)(void *)GetProcAddress(hgm, "MsixvcUpdatePolicyString");
        pPolU64 fPolU64 = (pPolU64)(void *)GetProcAddress(hgm, "MsixvcUpdatePolicyUInt64");
        pSetFse fSetFse = (pSetFse)(void *)GetProcAddress(hgm, "SetGamingFullScreenExperience");
        void *tok = NULL;
        CHECK(fReg((void *)gm_dummy_cb, NULL, &tok) == S_OK && tok != NULL, "gamemode Register notification");
        CHECK(fUnreg(tok) == S_OK, "gamemode Unregister notification");
        CHECK(FAILED(fUnreg(tok)), "gamemode double Unregister fails");
        CHECK(fPolStr(L"TestKey", L"TestVal") == S_OK, "MsixvcUpdatePolicyString");
        CHECK(fPolU64(L"TestU64", 42) == S_OK, "MsixvcUpdatePolicyUInt64");
        CHECK(FAILED(fSetFse(TRUE)), "SetGamingFullScreenExperience stays unsupported");
        FreeLibrary(hgm);
    }

    /* mdmregistration.dll */
    HMODULE hmdm = LoadLibraryW(L"mdmregistration.dll");
    CHECK(hmdm != NULL, "LoadLibraryW(mdmregistration.dll)");
    if (hmdm) {
        typedef HRESULT (WINAPI *pSetCfg)(const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *pGetCfg)(const WCHAR *, DWORD *, WCHAR *);
        typedef HRESULT (WINAPI *pSetExt)(BOOL);
        pSetCfg fSetCfg = (pSetCfg)(void *)GetProcAddress(hmdm, "SetDeviceManagementConfigInfo");
        pGetCfg fGetCfg = (pGetCfg)(void *)GetProcAddress(hmdm, "GetDeviceManagementConfigInfo");
        pSetExt fSetExt = (pSetExt)(void *)GetProcAddress(hmdm, "SetManagedExternally");
        CHECK(fSetCfg(L"Prov1440", L"CfgValue") == S_OK, "SetDeviceManagementConfigInfo");
        WCHAR cbuf[64] = {0}; DWORD clen = 64;
        CHECK(fGetCfg(L"Prov1440", &clen, cbuf) == S_OK && wcscmp(cbuf, L"CfgValue") == 0, "GetDeviceManagementConfigInfo roundtrip");
        CHECK(fSetExt(FALSE) == S_OK, "SetManagedExternally");
        FreeLibrary(hmdm);
    }
}

/* =========================================================================
 * 4. mfplay.cpp: negative playback rates
 * ========================================================================= */
static void test_mfplay_neg_rate(void)
{
    HMODULE hm = LoadLibraryW(L"mfplay.dll");
    CHECK(hm != NULL, "LoadLibraryW(mfplay.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *pCreate)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
    pCreate fCreate = (pCreate)(void *)GetProcAddress(hm, "MFPCreateMediaPlayer");
    void *pl = NULL;
    CHECK(fCreate && fCreate(NULL, FALSE, 0, NULL, NULL, &pl) == S_OK && pl != NULL, "MFPCreateMediaPlayer");
    if (pl) {
        void **vt = *(void ***)pl;
        /* IMFPMediaPlayer: SetRate=slot 10, GetRate=slot 11, GetSupportedRates=slot 12, Shutdown=slot 38 */
        /* Win11 26100 (S149-RP-29): without media, GetSupportedRates(FALSE) -> 0xC00D36D0, SetRate(-9.0f) -> S_OK */
        float slow = 1.0f, fast = 1.0f;
        HRESULT hr = ((HRESULT (WINAPI *)(void *, BOOL, float *, float *))vt[12])(pl, FALSE, &slow, &fast);
        CHECK(hr == (HRESULT)0xC00D36D0u, "GetSupportedRates(reverse) hr=0x%lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -1.0f);
        CHECK(hr == S_OK, "SetRate(-1.0f) hr=0x%lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -9.0f);
        CHECK(hr == S_OK, "SetRate(-9.0f) hr=0x%lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *, float))vt[10])(pl, 0.0f);
        CHECK(hr == (HRESULT)0xC00D3702u /* MF_E_OUT_OF_RANGE */, "SetRate(0.0f) out of range");
        ((HRESULT (WINAPI *)(void *))vt[38])(pl);
        ((ULONG (WINAPI *)(void *))vt[2])(pl);
    }
    FreeLibrary(hm);
}

/* =========================================================================
 * 5. p2_launcher_ui_classes.cpp: Shell Automation + ActiveIMM + IRunnableTask
 * ========================================================================= */
static const GUID CLSID_CActiveIMM_ = { 0x4955DD33, 0xB159, 0x11D0, { 0x8F,0xCF,0x00,0xAA,0x00,0x6B,0xCC,0x59 } };
static const GUID IID_IActiveIMMApp_ = { 0x08C0E040, 0x62D1, 0x11D1, { 0x93,0x26,0x00,0x60,0xB0,0x67,0xB8,0x6E } };
static const GUID CLSID_CompCatCacheDaemon_ = { 0x8C7461EF, 0x2B13, 0x11D2, { 0xBE,0x35,0x30,0x78,0x30,0x2C,0x20,0x30 } };
static const GUID IID_IRunnableTask_ = { 0x85788D00, 0x6807, 0x11D0, { 0xB8,0x10,0x00,0xC0,0x4F,0xD7,0x06,0xEC } };
static const GUID CLSID_Shell_ = { 0x13709620, 0xC279, 0x11CE, { 0xA4,0x9E,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID IID_IShellDispatch_ = { 0xD8F015C0, 0xC278, 0x11CE, { 0xA4,0x9E,0x44,0x45,0x53,0x54,0x00,0x00 } };

static void test_launcher_ui(const WCHAR *tdir)
{
    /* IActiveIMMApp::InstallIMEA (slot 39) / InstallIMEW (slot 40) */
    void *imm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CActiveIMM_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveIMMApp_, &imm);
    CHECK(hr == S_OK && imm != NULL, "CoCreateInstance(CActiveIMM) hr=0x%lx", (unsigned long)hr);
    if (imm) {
        void **vt = *(void ***)imm;
        HKL hkl = NULL;
        hr = ((HRESULT (WINAPI *)(void *, WCHAR *, WCHAR *, HKL *))vt[40])(imm, (WCHAR *)L"testime1440.ime", (WCHAR *)L"Test IME 1440", &hkl);
        CHECK(hr == S_OK && hkl != NULL, "IActiveIMMApp::InstallIMEW hr=0x%lx", (unsigned long)hr);
        HKL hkla = NULL;
        hr = ((HRESULT (WINAPI *)(void *, char *, char *, HKL *))vt[39])(imm, (char *)"testime1440a.ime", (char *)"Test IME A", &hkla);
        CHECK(hr == S_OK && hkla != NULL, "IActiveIMMApp::InstallIMEA hr=0x%lx", (unsigned long)hr);
        ((ULONG (WINAPI *)(void *))vt[2])(imm);
    }

    /* CompCatCacheDaemon IRunnableTask::Suspend(5) / Resume(6) / IsRunning(7) */
    void *rt = NULL;
    hr = CoCreateInstance(&CLSID_CompCatCacheDaemon_, NULL, CLSCTX_INPROC_SERVER, &IID_IRunnableTask_, &rt);
    CHECK(hr == S_OK && rt != NULL, "CoCreateInstance(CompCatCacheDaemon) hr=0x%lx", (unsigned long)hr);
    if (rt) {
        void **vt = *(void ***)rt;
        CHECK(((HRESULT (WINAPI *)(void *))vt[5])(rt) == E_NOTIMPL, "IRunnableTask::Suspend -> E_NOTIMPL");
        CHECK(((ULONG (WINAPI *)(void *))vt[7])(rt) == 0 /* IRTIR_TASK_NOT_RUNNING */, "IsRunning == NOT_RUNNING");
        CHECK(((HRESULT (WINAPI *)(void *))vt[6])(rt) == E_FAIL, "IRunnableTask::Resume -> E_FAIL");
        CHECK(((ULONG (WINAPI *)(void *))vt[7])(rt) == 0, "IsRunning == NOT_RUNNING after Resume");
        CHECK(((HRESULT (WINAPI *)(void *))vt[6])(rt) == E_FAIL, "IRunnableTask::Resume repeated -> E_FAIL");
        ((ULONG (WINAPI *)(void *))vt[2])(rt);
    }

    /* Shell Folder / FolderItems / FolderItemVerbs / FolderItemVerb */
    WCHAR f1[MAX_PATH], f2[MAX_PATH];
    _snwprintf(f1, MAX_PATH, L"%ls\\alpha.txt", tdir);
    _snwprintf(f2, MAX_PATH, L"%ls\\beta.dat", tdir);
    HANDLE h1 = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    HANDLE h2 = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

    void *sh = NULL;
    hr = CoCreateInstance(&CLSID_Shell_, NULL, CLSCTX_INPROC_SERVER, &IID_IShellDispatch_, &sh);
    CHECK(hr == S_OK && sh != NULL, "CoCreateInstance(Shell) hr=0x%lx", (unsigned long)hr);
    if (sh) {
        void **svt = *(void ***)sh;
        VARIANT vdir; VariantInit(&vdir);
        vdir.vt = VT_BSTR; vdir.bstrVal = SysAllocString(tdir);
        void *fld = NULL;
        /* IShellDispatch::NameSpace = slot 9 */
        hr = ((HRESULT (WINAPI *)(void *, VARIANT, void **))svt[9])(sh, vdir, &fld);
        VariantClear(&vdir);
        CHECK(hr == S_OK && fld != NULL, "Shell::NameSpace hr=0x%lx", (unsigned long)hr);
        if (fld) {
            void **fvt = *(void ***)fld;
            /* Folder: get_Parent=slot 9, Items=slot 11 */
            IDispatch *fpar = NULL;
            hr = ((HRESULT (WINAPI *)(void *, IDispatch **))fvt[9])(fld, &fpar);
            CHECK(hr == S_OK && fpar != NULL, "Folder::get_Parent hr=0x%lx", (unsigned long)hr);
            if (fpar) IDispatch_Release(fpar);

            void *items = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void **))fvt[11])(fld, &items);
            CHECK(hr == S_OK && items != NULL, "Folder::Items hr=0x%lx", (unsigned long)hr);
            if (items) {
                void **ivt = *(void ***)items;
                /* FolderItems3: get_Count=7, get_Application=8, get_Parent=9, Item=10, _NewEnum=11, InvokeVerbEx=12, Filter=13 */
                IDispatch *ipar = NULL;
                hr = ((HRESULT (WINAPI *)(void *, IDispatch **))ivt[9])(items, &ipar);
                CHECK(hr == S_OK && ipar != NULL, "FolderItems::get_Parent hr=0x%lx", (unsigned long)hr);
                if (ipar) IDispatch_Release(ipar);

                LONG orig_cnt = 0;
                CHECK(((HRESULT (WINAPI *)(void *, LONG *))ivt[7])(items, &orig_cnt) == S_OK && orig_cnt >= 2,
                      "FolderItems initial count=%ld (>=2)", (long)orig_cnt);
                void *enu = NULL;
                CHECK(((HRESULT (WINAPI *)(void *, void **))ivt[11])(items, &enu) == S_OK && enu != NULL, "FolderItems::_NewEnum");
                if (enu) {
                    /* IEnumVARIANT::Skip = slot 4 */
                    CHECK(((HRESULT (WINAPI *)(void *, ULONG))(*(void ***)enu)[4])(enu, 2) == S_OK, "Enum::Skip(2)");
                }

                BSTR spec = SysAllocString(L"*.txt");
                CHECK(((HRESULT (WINAPI *)(void *, LONG, BSTR))ivt[13])(items, 0x40 /* SHCONTF_NONFOLDERS */, spec) == S_OK,
                      "FolderItems::Filter(*.txt)");
                SysFreeString(spec);
                LONG cnt = 0;
                CHECK(((HRESULT (WINAPI *)(void *, LONG *))ivt[7])(items, &cnt) == S_OK && cnt == 1,
                      "FolderItems filtered count=%ld", (long)cnt);
                if (enu) {
                    /* pos_(2) > entries_.size()(1) must NOT underflow size_t! */
                    CHECK(((HRESULT (WINAPI *)(void *, ULONG))(*(void ***)enu)[4])(enu, 1) == S_FALSE,
                          "Enum::Skip(1) after Filter shrink -> S_FALSE (no underflow)");
                    ((ULONG (WINAPI *)(void *))(*(void ***)enu)[2])(enu);
                }

                /* Widen/reset Filter restores all entries */
                BSTR all_spec = SysAllocString(L"*");
                CHECK(((HRESULT (WINAPI *)(void *, LONG, BSTR))ivt[13])(items, 0, all_spec) == S_OK,
                      "FolderItems::Filter(0, *) restore");
                SysFreeString(all_spec);
                LONG rest_cnt = 0;
                CHECK(((HRESULT (WINAPI *)(void *, LONG *))ivt[7])(items, &rest_cnt) == S_OK && rest_cnt == orig_cnt,
                      "FolderItems restored count=%ld == orig %ld", (long)rest_cnt, (long)orig_cnt);

                /* Re-apply *.txt filter so Item(0) is alpha.txt */
                BSTR spec2 = SysAllocString(L"*.txt");
                CHECK(((HRESULT (WINAPI *)(void *, LONG, BSTR))ivt[13])(items, 0x40, spec2) == S_OK, "re-filter *.txt");
                SysFreeString(spec2);

                VARIANT vidx; VariantInit(&vidx); vidx.vt = VT_I4; vidx.lVal = 0;
                void *item = NULL;
                hr = ((HRESULT (WINAPI *)(void *, VARIANT, void **))ivt[10])(items, vidx, &item);
                CHECK(hr == S_OK && item != NULL, "FolderItems::Item(0)");
                if (item) {
                    void **itvt = *(void ***)item;
                    /* FolderItem: Verbs = slot 22 */
                    void *verbs = NULL;
                    hr = ((HRESULT (WINAPI *)(void *, void **))itvt[22])(item, &verbs);
                    CHECK(hr == S_OK && verbs != NULL, "FolderItem::Verbs");
                    if (verbs) {
                        void **vvt = *(void ***)verbs;
                        /* FolderItemVerbs: get_Application=8, get_Parent=9, Item=10 */
                        IDispatch *vapp = NULL, *vpar = NULL;
                        CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))vvt[8])(verbs, &vapp) == S_OK && vapp != NULL, "FolderItemVerbs::get_Application");
                        CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))vvt[9])(verbs, &vpar) == S_OK && vpar != NULL, "FolderItemVerbs::get_Parent");
                        if (vapp) IDispatch_Release(vapp);
                        if (vpar) IDispatch_Release(vpar);
                        void *verb = NULL;
                        hr = ((HRESULT (WINAPI *)(void *, VARIANT, void **))vvt[10])(verbs, vidx, &verb);
                        CHECK(hr == S_OK && verb != NULL, "FolderItemVerbs::Item(0)");
                        if (verb) {
                            void **vbvt = *(void ***)verb;
                            /* FolderItemVerb: get_Application=7, get_Parent=8 */
                            IDispatch *bapp = NULL, *bpar = NULL;
                            CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))vbvt[7])(verb, &bapp) == S_OK && bapp != NULL, "FolderItemVerb::get_Application");
                            CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))vbvt[8])(verb, &bpar) == S_OK && bpar != NULL, "FolderItemVerb::get_Parent");
                            if (bapp) IDispatch_Release(bapp);
                            if (bpar) IDispatch_Release(bpar);
                            ((ULONG (WINAPI *)(void *))vbvt[2])(verb);
                        }
                        ((ULONG (WINAPI *)(void *))vvt[2])(verbs);
                    }
                    ((ULONG (WINAPI *)(void *))itvt[2])(item);
                }
                ((ULONG (WINAPI *)(void *))ivt[2])(items);
            }
            ((ULONG (WINAPI *)(void *))fvt[2])(fld);
        }
        ((ULONG (WINAPI *)(void *))svt[2])(sh);
    }
}

/* =========================================================================
 * 6. explorer.cpp: IShellView::GetItemObject + IShellBrowser menu methods
 * ========================================================================= */
static const GUID CLSID_ShellWindows_ = { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4,0x42,0x00,0xA0,0xC9,0x0A,0x8F,0x39 } };
static const GUID IID_IShellWindows_ = { 0x85CB6900, 0x4D95, 0x11CF, { 0x96,0x0C,0x00,0x80,0xC7,0xF4,0xEE,0x85 } };
static const GUID IID_IServiceProvider_ = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA } };
static const GUID SID_STopLevelBrowser_ = { 0x4C96BE40, 0x915C, 0x11CF, { 0x99,0xD3,0x00,0xAA,0x00,0x4A,0xE8,0x37 } };
static const GUID IID_IShellBrowser_ = { 0x000214E2, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IDataObject_ = { 0x0000010E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IContextMenu_ = { 0x000214E4, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static void test_explorer(void)
{
    void *sw = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellWindows_, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows_, &sw);
    CHECK(hr == S_OK && sw != NULL, "CoCreateInstance(ShellWindows) hr=0x%lx", (unsigned long)hr);
    if (!sw) return;
    void **swvt = *(void ***)sw;
    VARIANT loc, empty;
    VariantInit(&loc); VariantInit(&empty);
    loc.vt = VT_I4; loc.lVal = 0 /* CSIDL_DESKTOP */;
    LONG hwnd = 0;
    IDispatch *desk = NULL;
    /* FindWindowSW = slot 15 */
    hr = ((HRESULT (WINAPI *)(void *, VARIANT *, VARIANT *, int, LONG *, int, IDispatch **))swvt[15])(
        sw, &loc, &empty, 8 /* SWC_DESKTOP */, &hwnd, 1 /* SWFO_NEEDDISPATCH */, &desk);
    CHECK(hr == S_OK && desk != NULL, "FindWindowSW(DESKTOP) hr=0x%lx", (unsigned long)hr);
    if (desk) {
        void *sp = NULL;
        hr = IDispatch_QueryInterface(desk, &IID_IServiceProvider_, &sp);
        CHECK(hr == S_OK && sp != NULL, "Desktop QI IServiceProvider");
        if (sp) {
            void *sb = NULL;
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *, void **))(*(void ***)sp)[3])(
                sp, &SID_STopLevelBrowser_, &IID_IShellBrowser_, &sb);
            CHECK(hr == S_OK && sb != NULL, "QueryService IShellBrowser");
            if (sb) {
                void **sbvt = *(void ***)sb;
                /* IShellBrowser: QueryActiveShellView=15 (InsertMenusSB/SetMenuSB/RemoveMenusSB are local-only HMENU methods) */
                void *sv = NULL;
                hr = ((HRESULT (WINAPI *)(void *, void **))sbvt[15])(sb, &sv);
                CHECK(hr == S_OK && sv != NULL, "QueryActiveShellView");
                if (sv) {
                    void **svvt = *(void ***)sv;
                    /* IShellView::GetItemObject = slot 15 */
                    void *dobj = NULL, *dobj_all = NULL, *bg = NULL;
                    hr = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 1 /* SVGIO_SELECTION */, &IID_IDataObject_, &dobj);
                    CHECK(FAILED(hr) && dobj == NULL, "GetItemObject(SVGIO_SELECTION empty, IDataObject) hr=0x%lx", (unsigned long)hr);
                    if (dobj) ((ULONG (WINAPI *)(void *))(*(void ***)dobj)[2])(dobj);

                    hr = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 2 /* SVGIO_ALLVIEW */, &IID_IDataObject_, &dobj_all);
                    CHECK(hr == S_OK && dobj_all != NULL, "GetItemObject(SVGIO_ALLVIEW, IDataObject) hr=0x%lx", (unsigned long)hr);
                    if (dobj_all) ((ULONG (WINAPI *)(void *))(*(void ***)dobj_all)[2])(dobj_all);

                    hr = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 0 /* SVGIO_BACKGROUND */, &IID_IDispatch, &bg);
                    CHECK(hr == S_OK && bg != NULL, "GetItemObject(SVGIO_BACKGROUND, IDispatch) hr=0x%lx", (unsigned long)hr);
                    if (bg) ((ULONG (WINAPI *)(void *))(*(void ***)bg)[2])(bg);
                    ((ULONG (WINAPI *)(void *))svvt[2])(sv);
                }
                ((ULONG (WINAPI *)(void *))sbvt[2])(sb);
            }
            ((ULONG (WINAPI *)(void *))(*(void ***)sp)[2])(sp);
        }
        IDispatch_Release(desk);
    }
    ((ULONG (WINAPI *)(void *))swvt[2])(sw);
}

/* =========================================================================
 * 7. shcore_ext.cpp: StreamOverRas LockRegion / UnlockRegion -> STG_E_INVALIDFUNCTION
 * ========================================================================= */
static const GUID IID_IRandomAccessStream_ = { 0x905A0FE1, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
typedef struct MockRas_ { const void **vt; LONG refs; } MockRas_;
static HRESULT WINAPI mr_qi(MockRas_ *t, const GUID *riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IRandomAccessStream_)) {
        InterlockedIncrement(&t->refs); *ppv = t; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mr_ar(MockRas_ *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mr_rel(MockRas_ *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mr_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mr_get_size(MockRas_ *t, ULONGLONG *sz) { (void)t; *sz = 0; return S_OK; }
static HRESULT WINAPI mr_get_pos(MockRas_ *t, ULONGLONG *p) { (void)t; *p = 0; return S_OK; }
static HRESULT WINAPI mr_seek(MockRas_ *t, ULONGLONG p) { (void)t; (void)p; return S_OK; }
static HRESULT WINAPI mr_can(MockRas_ *t, BYTE *b) { (void)t; *b = 1; return S_OK; }
static const void *kMockRasVt[15] = {
    (void *)mr_qi, (void *)mr_ar, (void *)mr_rel,
    (void *)mr_stub, (void *)mr_stub, (void *)mr_stub,
    (void *)mr_get_size, (void *)mr_stub, (void *)mr_stub, (void *)mr_stub,
    (void *)mr_get_pos, (void *)mr_seek, (void *)mr_stub, (void *)mr_can, (void *)mr_can
};

static void test_shcore_lock(const WCHAR *tdir)
{
    HMODULE hs = LoadLibraryW(L"shcore.dll");
    CHECK(hs != NULL, "LoadLibraryW(shcore.dll)");
    if (!hs) return;
    typedef HRESULT (WINAPI *pWrap)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pOnFile)(const WCHAR *, DWORD, const GUID *, void **);
    pWrap fWrap = (pWrap)(void *)GetProcAddress(hs, "CreateStreamOverRandomAccessStream");
    pOnFile fOnFile = (pOnFile)(void *)GetProcAddress(hs, "CreateRandomAccessStreamOnFile");
    MockRas_ ras = { kMockRasVt, 1 };
    IStream *stm = NULL;
    CHECK(fWrap && fWrap(&ras, &IID_IStream, (void **)&stm) == S_OK && stm != NULL, "CreateStreamOverRandomAccessStream");
    if (stm) {
        ULARGE_INTEGER u0 = {0}, u1; u1.QuadPart = 16;
        CHECK(IStream_LockRegion(stm, u0, u1, LOCK_EXCLUSIVE) == E_NOTIMPL, "StreamOverRas::LockRegion == E_NOTIMPL (S146-OPEN-14)");
        CHECK(IStream_UnlockRegion(stm, u0, u1, LOCK_EXCLUSIVE) == E_NOTIMPL, "StreamOverRas::UnlockRegion == E_NOTIMPL (S146-OPEN-14)");
        IStream_Release(stm);
    }
    /* S146-OPEN-14 / S146-RP-18: CreateStreamOverRandomAccessStream over read-only FileStream */
    if (fWrap && fOnFile) {
        WCHAR rpath[MAX_PATH];
        _snwprintf(rpath, MAX_PATH, L"%ls\\ras146.bin", tdir);
        HANDLE rf = CreateFileW(rpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (rf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(rf, "RAS146", 6, &wr, NULL);
            CloseHandle(rf);
        }
        IUnknown *fras = NULL;
        CHECK(fOnFile(rpath, 0 /* Read */, &IID_IRandomAccessStream_, (void **)&fras) == S_OK && fras != NULL,
              "CreateRandomAccessStreamOnFile(Read)");
        if (fras) {
            IStream *fstm = NULL;
            CHECK(fWrap(fras, &IID_IStream, (void **)&fstm) == S_OK && fstm != NULL, "CreateStreamOverRandomAccessStream(file)");
            if (fstm) {
                char buf[16] = {0}; ULONG rd = 0;
                ULARGE_INTEGER u0 = {0}, u1; u1.QuadPart = 4;
                IStream *cl = NULL;
                CHECK(IStream_Read(fstm, buf, 6, &rd) == S_OK && rd == 6 && memcmp(buf, "RAS146", 6) == 0, "file RAS Read");
                CHECK(IStream_Commit(fstm, 0) == E_NOTIMPL, "file RAS Commit -> E_NOTIMPL (S146-OPEN-14)");
                CHECK(IStream_Revert(fstm) == E_NOTIMPL, "file RAS Revert -> E_NOTIMPL (S146-OPEN-14)");
                CHECK(IStream_LockRegion(fstm, u0, u1, LOCK_EXCLUSIVE) == E_NOTIMPL, "file RAS LockRegion -> E_NOTIMPL (S146-OPEN-14)");
                CHECK(IStream_UnlockRegion(fstm, u0, u1, LOCK_EXCLUSIVE) == E_NOTIMPL, "file RAS UnlockRegion -> E_NOTIMPL (S146-OPEN-14)");
                CHECK(IStream_Clone(fstm, &cl) == E_NOTIMPL && cl == NULL, "file RAS Clone -> E_NOTIMPL (S146-OPEN-14)");
                IStream_Release(fstm);
            }
            IUnknown_Release(fras);
        }
    }
    FreeLibrary(hs);
}

/* =========================================================================
 * 8. p3_nobuiltin_a.cpp: feclient + wdscore
 * ========================================================================= */
static int g_fe_dir_cb_calls = 0;
static DWORD WINAPI fe_dir_export_cb(BYTE *buf, void *ctx, ULONG len)
{
    (void)buf; (void)ctx;
    if (len == 0) g_fe_dir_cb_calls++;
    return 0;
}
static DWORD WINAPI fe_dir_import_cb(BYTE *buf, void *ctx, ULONG *len)
{
    (void)buf; (void)ctx;
    *len = 0;
    return 0;
}

static void test_nobuiltin_a(const WCHAR *tdir)
{
    HMODULE hfe = LoadLibraryW(L"feclient.dll");
    CHECK(hfe != NULL, "LoadLibraryW(feclient.dll)");
    if (hfe) {
        typedef DWORD (WINAPI *pOpenRaw)(const WCHAR *, ULONG, void **);
        typedef DWORD (WINAPI *pReadRaw)(void *, void *, void *);
        typedef DWORD (WINAPI *pWriteRaw)(void *, void *, void *);
        typedef void (WINAPI *pCloseRaw)(void *);
        typedef HRESULT (WINAPI *pUpdPin)(const void *, const void *, DWORD, DWORD);
        typedef DWORD (WINAPI *pWrapKey)(const void *, DWORD, void *, DWORD *, DWORD, void *, void *);
        pOpenRaw fOpen = (pOpenRaw)(void *)GetProcAddress(hfe, "EfsClientOpenFileRaw");
        pReadRaw fRead = (pReadRaw)(void *)GetProcAddress(hfe, "EfsClientReadFileRaw");
        pWriteRaw fWrite = (pWriteRaw)(void *)GetProcAddress(hfe, "EfsClientWriteFileRaw");
        pCloseRaw fClose = (pCloseRaw)(void *)GetProcAddress(hfe, "EfsClientCloseFileRaw");
        pUpdPin fUpdPin = (pUpdPin)(void *)GetProcAddress(hfe, "EdpDplUpgradePinInfo");
        pWrapKey fWrap = (pWrapKey)(void *)GetProcAddress(hfe, "GetLockSessionWrappedKey");
        pWrapKey fUnwrap = (pWrapKey)(void *)GetProcAddress(hfe, "GetLockSessionUnwrappedKey");

        WCHAR rdir[MAX_PATH];
        _snwprintf(rdir, MAX_PATH, L"%ls\\efsrawdir", tdir);
        void *ctx = NULL;
        CHECK(fOpen(rdir, 0x03 /* CREATE_FOR_IMPORT | CREATE_FOR_DIR */, &ctx) == 0 && ctx != NULL, "EfsClientOpenFileRaw(CREATE_FOR_DIR import)");
        if (ctx) {
            CHECK(fWrite((void *)fe_dir_import_cb, NULL, ctx) == 0, "EfsClientWriteFileRaw(dir)");
            fClose(ctx);
        }
        ctx = NULL;
        CHECK(fOpen(rdir, 0x02 /* CREATE_FOR_DIR export */, &ctx) == 0 && ctx != NULL, "EfsClientOpenFileRaw(CREATE_FOR_DIR export)");
        if (ctx) {
            g_fe_dir_cb_calls = 0;
            CHECK(fRead((void *)fe_dir_export_cb, NULL, ctx) == 0 && g_fe_dir_cb_calls == 1, "EfsClientReadFileRaw(dir)");
            fClose(ctx);
        }

        const BYTE pin[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(fUpdPin(NULL, pin, sizeof(pin), 0) == (HRESULT)0x80070032u, "EdpDplUpgradePinInfo -> 0x80070032 (Win11 S149-OPEN-15)");

        const BYTE secret[16] = "LockSessionKey!!";
        DWORD wlen = 0;
        CHECK(fWrap(secret, 16, NULL, &wlen, 0, NULL, NULL) == ERROR_INSUFFICIENT_BUFFER && wlen > 0,
              "GetLockSessionWrappedKey size query");
        BYTE *wbuf = (BYTE *)malloc(wlen);
        CHECK(wbuf && fWrap(secret, 16, wbuf, &wlen, 0, NULL, NULL) == 0, "GetLockSessionWrappedKey wrap");
        DWORD ulen = 0;
        CHECK(fUnwrap(wbuf, wlen, NULL, &ulen, 0, NULL, NULL) == ERROR_INSUFFICIENT_BUFFER && ulen == 16,
              "GetLockSessionUnwrappedKey size query");
        BYTE ubuf[32] = {0};
        CHECK(fUnwrap(wbuf, wlen, ubuf, &ulen, 0, NULL, NULL) == 0 && ulen == 16 && memcmp(ubuf, secret, 16) == 0,
              "GetLockSessionUnwrappedKey roundtrip");
        free(wbuf);
        FreeLibrary(hfe);
    }

    HMODULE hwds = LoadLibraryW(L"wdscore.dll");
    CHECK(hwds != NULL, "LoadLibraryW(wdscore.dll)");
    if (hwds) {
        typedef HRESULT (WINAPI *pCr)(const WCHAR *, DWORD, void **);
        typedef void (WINAPI *pDs)(void *);
        pCr fCr = (pCr)(void *)GetProcAddress(hwds, "WdsLogCreate");
        pDs fDs = (pDs)(void *)GetProcAddress(hwds, "WdsLogDestroy");
        void *hl = NULL;
        CHECK(fCr && fCr(L"C:\\test1440.log", 0, &hl) == S_OK && hl != NULL, "WdsLogCreate");
        CHECK(fDs != NULL, "WdsLogDestroy export");
        if (fDs) {
            fDs(hl);
            fDs(NULL);
        }
        FreeLibrary(hwds);
    }
}

/* =========================================================================
 * 9 & 10. rasapi32_pbk.cpp (> 8192 lines uncapped) + rasapi32.cpp (inotify + local)
 * ========================================================================= */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    DWORD dwfOptions;
    DWORD dwCountryID;
    DWORD dwCountryCode;
    WCHAR szAreaCode[11];
    WCHAR szLocalPhoneNumber[129];
    DWORD dwAlternateOffset;
    BYTE  ipaddr[4];
    BYTE  ipaddrDns[4];
    BYTE  ipaddrDnsAlt[4];
    BYTE  ipaddrWins[4];
    BYTE  ipaddrWinsAlt[4];
    DWORD dwFrameSize;
    DWORD dwfNetProtocols;
    DWORD dwFramingProtocol;
    WCHAR szScript[MAX_PATH];
    WCHAR szAutodialDll[MAX_PATH];
    WCHAR szAutodialFunc[MAX_PATH];
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
    WCHAR szX25PadType[33];
    WCHAR szX25Address[201];
    WCHAR szX25Facilities[201];
    WCHAR szX25UserData[201];
    DWORD dwChannels;
    DWORD dwReserved1;
    DWORD dwReserved2;
} RASENTRYW_V4_;
#pragma pack(pop)

static void WINAPI w4_ras_notif_cb(void *ctx)
{
    if (ctx) SetEvent((HANDLE)ctx);
}

static void test_rasapi32(const WCHAR *tdir)
{
    HMODULE hr = LoadLibraryW(L"rasapi32.dll");
    CHECK(hr != NULL, "LoadLibraryW(rasapi32.dll)");
    if (!hr) return;

    typedef DWORD (WINAPI *pGetProps)(const WCHAR *, const WCHAR *, void *, DWORD *, BYTE *, DWORD *);
    typedef DWORD (WINAPI *pSetProps)(const WCHAR *, const WCHAR *, void *, DWORD, BYTE *, DWORD);
    typedef DWORD (WINAPI *pRegNotif)(const WCHAR *, const WCHAR *, DWORD, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *pUnregNotif)(HANDLE);
    pGetProps fGet = (pGetProps)(void *)GetProcAddress(hr, "RasGetEntryPropertiesW");
    pSetProps fSet = (pSetProps)(void *)GetProcAddress(hr, "RasSetEntryPropertiesW");
    pRegNotif fReg = (pRegNotif)(void *)GetProcAddress(hr, "RasRegisterEntryChangeNotification");
    pUnregNotif fUnreg = (pUnregNotif)(void *)GetProcAddress(hr, "RasUnregisterEntryChangeNotification");

    /* #9: Uncapped phonebook with 9000 lines (> old LINES_MAX=8192) */
    WCHAR big_pbk[MAX_PATH];
    _snwprintf(big_pbk, MAX_PATH, L"%ls\\big9000.pbk", tdir);
    HANDLE hf = CreateFileW(big_pbk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create big9000.pbk");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char hdr[] = "[BigEntry]\r\nEncoding=1\r\nType=2\r\n";
        WriteFile(hf, hdr, (DWORD)(sizeof(hdr) - 1), &wr, NULL);
        char chunk[4096];
        size_t pos = 0;
        for (int i = 0; i < 9000; i++) {
            int n = _snprintf(chunk + pos, sizeof(chunk) - pos, "CustomKey%04d=Val%04d\r\n", i, i);
            pos += (size_t)n;
            if (pos > sizeof(chunk) - 64) { WriteFile(hf, chunk, (DWORD)pos, &wr, NULL); pos = 0; }
        }
        if (pos) WriteFile(hf, chunk, (DWORD)pos, &wr, NULL);
        const char tail[] = "MEDIA=rastapi\r\nPort=VPN1-0\r\nDevice=WAN Miniport (IKEv2)\r\nDEVICE=vpn\r\nPhoneNumber=10.0.0.1\r\n";
        WriteFile(hf, tail, (DWORD)(sizeof(tail) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    RASENTRYW_V4_ e;
    memset(&e, 0, sizeof(e));
    e.dwSize = sizeof(e);
    DWORD cb = sizeof(e);
    DWORD rc = fGet(big_pbk, L"BigEntry", &e, &cb, NULL, NULL);
    CHECK(rc == 0 && wcscmp(e.szLocalPhoneNumber, L"10.0.0.1") == 0,
          "RasGetEntryPropertiesW on >8192-line entry rc=%lu num=%ls", (unsigned long)rc, e.szLocalPhoneNumber);

    /* Modify entry and verify CustomKey8999 survived (no truncation at 8192 lines) */
    wcscpy(e.szLocalPhoneNumber, L"10.0.0.2");
    rc = fSet(big_pbk, L"BigEntry", &e, sizeof(e), NULL, 0);
    CHECK(rc == 0, "RasSetEntryPropertiesW on >8192-line entry rc=%lu", (unsigned long)rc);

    HANDLE rf = CreateFileW(big_pbk, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(rf != INVALID_HANDLE_VALUE, "reopen big9000.pbk");
    if (rf != INVALID_HANDLE_VALUE) {
        DWORD fsz = GetFileSize(rf, NULL);
        char *all = (char *)malloc(fsz + 1);
        DWORD rd = 0;
        CHECK(all && ReadFile(rf, all, fsz, &rd, NULL) && rd == fsz, "read rewritten big9000.pbk");
        if (all) {
            all[fsz] = 0;
            CHECK(strstr(all, "CustomKey8999=Val8999") != NULL, "line #8999 preserved past old 8192 cap");
            CHECK(strstr(all, "PhoneNumber=10.0.0.2") != NULL, "updated phone number written");
            free(all);
        }
        CloseHandle(rf);
    }

    /* #10: RasRegisterEntryChangeNotification (@24) + Unregister (@4) (local write + external inotify) */
    WCHAR watch_pbk[MAX_PATH];
    _snwprintf(watch_pbk, MAX_PATH, L"%ls\\watch1440.pbk", tdir);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hNotif = NULL;
    CHECK(fReg(watch_pbk, NULL, 0, (void *)w4_ras_notif_cb, ev, &hNotif) == 0 && hNotif != NULL, "RasRegisterEntryChangeNotification");
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "event initially unsignaled");

    /* Local write via RasSetEntryPropertiesW signals event */
    memset(&e, 0, sizeof(e));
    e.dwSize = sizeof(e);
    wcscpy(e.szLocalPhoneNumber, L"5551440");
    wcscpy(e.szDeviceType, L"vpn");
    wcscpy(e.szDeviceName, L"WAN Miniport (IKEv2)");
    CHECK(fSet(watch_pbk, L"WatchEntry", &e, sizeof(e), NULL, 0) == 0, "RasSetEntryPropertiesW(watch_pbk)");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "local write signaled notification event");

    /* External direct file write triggers inotify signaling */
    ResetEvent(ev);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "event reset cleanly");
    HANDLE extf = CreateFileW(watch_pbk, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(extf != INVALID_HANDLE_VALUE, "open watch_pbk for external append");
    if (extf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(extf, "\r\n; external change\r\n", 21, &wr, NULL);
        CloseHandle(extf);
    }
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "external modification signaled notification via inotify");

    /* Unregister by opaque notification handle stops notifications */
    CHECK(fUnreg(hNotif) == 0, "RasUnregisterEntryChangeNotification");
    ResetEvent(ev);
    wcscpy(e.szLocalPhoneNumber, L"5551441");
    CHECK(fSet(watch_pbk, L"WatchEntry", &e, sizeof(e), NULL, 0) == 0, "post-unregister write");
    CHECK(WaitForSingleObject(ev, 100) == WAIT_TIMEOUT, "no signal after unregister");
    CloseHandle(ev);

    FreeLibrary(hr);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WCHAR tdir[MAX_PATH] = {0};
    make_temp_dir(tdir, MAX_PATH, L"tt_p2w4");

    test_wsdapi_query();
    test_p3_kernel_sat(tdir);
    test_media_mv2(tdir);
    test_mfplay_neg_rate();
    test_launcher_ui(tdir);
    test_explorer();
    test_shcore_lock(tdir);
    test_nobuiltin_a(tdir);
    test_rasapi32(tdir);

    remove_tree_simple(tdir);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_STUBS_P2_W4_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_STUBS_P2_W4_1440 OK\n");
    return 0;
}
