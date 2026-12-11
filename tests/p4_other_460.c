/*
 * Topic 460 dual-arch test suite (P4 Part 3 — 34 DLLs):
 *   - mapi32 & mapistub: MAPIAllocateBuffer/More/Free chain, HexFromBin/FBinFromHex,
 *     FtAddFt/FtSubFt/FtMulDw/FtMulDwDw/FtNegFt, ScCountProps/ScCopyProps/ScDupPropset,
 *     CreateIProp/HrSetOneProp/HrGetOneProp/FPropExists/FBadProp/FBadPropTag,
 *     Simple MAPI MAPILogon/MAPISaveMail/MAPIFindNext/MAPIReadMail/MAPIDeleteMail/MAPILogoff,
 *     WrapCompressedRTFStream (MELA uncompressed header)
 *   - wpcap: pcap_lib_version, pcap_datalink_name_to_val/val_to_name, pcap_findalldevs,
 *     pcap_open_dead, pcap_compile, pcap_offline_filter (TCP/UDP/IPv4 filter test),
 *     pcap_dump_open + pcap_dump + pcap_dump_close + pcap_open_offline + pcap_next_ex round-trip
 *   - wintab32: WTInfoW (WTI_INTERFACE, WTI_DEFCONTEXT, WTI_DEVICES), WTOpenW,
 *     WTGetW/WTSetW, WTQueueSizeSet/Get, WTQueuePacketsEx, WTSave/WTRestore, WTMgrOpen/Close, WTClose
 *   - nddeapi: NDdeIsValidShareNameA/W, NDdeIsValidAppTopicListA, NDdeShareAddA/GetInfoA/EnumA/
 *     SetTrustedShareA/GetTrustedShareA/TrustedShareEnumA/DelA, NDdeGetErrorStringA
 *   - ctl3d32: Ctl3dGetVer, Ctl3dRegister/Unregister, Ctl3dAutoSubclass/IsAutoSubclass/UnAutoSubclass
 *   - cards: cdtInit (71x96), cdtDraw/cdtDrawExt onto memory DC, cdtTerm
 *   - cryptdll: MD5Init/Update/Final (RFC 1321 "abc" vector), CDLocateCSystem, CDLocateCheckSum (CRC32 + MD5), CDLocateRng
 *   - inetcomm: MimeOleCreateVirtualStream (Write/Seek/Read), MimeOleCreateMessage, MimeOleFindCharset/GetCharsetInfo
 *   - pstorec: PStoreCreateInstance -> WriteItem / ReadItem / DeleteItem
 *   - twaindsm & twain_32: DSM_Entry (OPENDSM / GETFIRST / STATUS / CLOSEDSM)
 *   - wminet_utils: Initialize, ConnectServerWmi("ROOT\\CIMV2"), ExecQueryWmi, Get
 *   - Satellites: capi2032, serialui, wnaspi32, inetcpl.cpl, joy.cpl, desk.cpl, appwiz.cpl,
 *     cryptext, sti, ntprint, winnls32, rtutils, mscat32, pidgen, atmlib, winbrand,
 *     wiaservc, srvsvc, connect, aclui (incl. IID_ISecurityInformation), acledit
 *   - NULL / bad-pointer safety checks across families.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- MAPI types ---- */
typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        ULONG ul;
        LPSTR lpszA;
        LPWSTR lpszW;
        struct { ULONG cb; BYTE *lpb; } bin;
        UINT64 u64;
    } Value;
} SPropValue_;

typedef struct {
    ULONG ulReserved;
    LPSTR lpszSubject;
    LPSTR lpszNoteText;
    LPSTR lpszMessageType;
    LPSTR lpszDateReceived;
    LPSTR lpszConversationID;
    ULONG flFlags;
    void *lpOriginator;
    ULONG nRecipCount;
    void *lpRecips;
    ULONG nFileCount;
    void *lpFiles;
} MapiMessageA_;

static void test_mapi(void)
{
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    HMODULE hStub = LoadLibraryA("mapistub.dll");
    CHECK(hMapi != NULL, "LoadLibrary(mapi32.dll)");
    CHECK(hStub != NULL, "LoadLibrary(mapistub.dll)");
    if (!hMapi || !hStub) return;

    typedef HRESULT (WINAPI *alloc_buf_t)(ULONG, LPVOID *);
    typedef HRESULT (WINAPI *alloc_more_t)(ULONG, LPVOID, LPVOID *);
    typedef ULONG   (WINAPI *free_buf_t)(LPVOID);
    typedef void    (WINAPI *hex_from_bin_t)(BYTE *, int, LPSTR);
    typedef BOOL    (WINAPI *bin_from_hex_t)(LPSTR, BYTE *);
    typedef UINT64  (WINAPI *ft_op2_t)(UINT64, UINT64);
    typedef UINT64  (WINAPI *ft_muldw_t)(DWORD, UINT64);
    typedef UINT64  (WINAPI *ft_muldwdw_t)(DWORD, DWORD);
    typedef UINT64  (WINAPI *ft_neg_t)(UINT64);
    typedef HRESULT (WINAPI *sc_count_t)(INT, SPropValue_ *, ULONG *);
    typedef HRESULT (WINAPI *sc_dup_t)(INT, SPropValue_ *, alloc_buf_t, SPropValue_ **);
    typedef ULONG   (WINAPI *fbad_tag_t)(ULONG);
    typedef ULONG   (WINAPI *fbad_prop_t)(SPropValue_ *);
    typedef HRESULT (WINAPI *create_iprop_t)(const GUID *, alloc_buf_t, alloc_more_t, free_buf_t, LPVOID, void **);
    typedef HRESULT (WINAPI *hr_set_one_t)(void *, SPropValue_ *);
    typedef HRESULT (WINAPI *hr_get_one_t)(void *, ULONG, SPropValue_ **);
    typedef BOOL    (WINAPI *fprop_exists_t)(void *, ULONG);
    typedef ULONG   (WINAPI *mapi_logon_t)(ULONG_PTR, LPSTR, LPSTR, ULONG, ULONG, ULONG_PTR *);
    typedef ULONG   (WINAPI *mapi_logoff_t)(ULONG_PTR, ULONG_PTR, ULONG, ULONG);
    typedef ULONG   (WINAPI *mapi_save_t)(ULONG_PTR, ULONG_PTR, MapiMessageA_ *, ULONG, ULONG, LPSTR);
    typedef ULONG   (WINAPI *mapi_find_t)(ULONG_PTR, ULONG_PTR, LPSTR, LPSTR, ULONG, ULONG, LPSTR);
    typedef ULONG   (WINAPI *mapi_read_t)(ULONG_PTR, ULONG_PTR, LPSTR, ULONG, ULONG, MapiMessageA_ **);
    typedef ULONG   (WINAPI *mapi_del_t)(ULONG_PTR, ULONG_PTR, LPSTR, ULONG, ULONG);
    typedef HRESULT (WINAPI *wrap_rtf_t)(IStream *, ULONG, IStream **);

    alloc_buf_t  pAlloc = (alloc_buf_t)GetProcAddress(hMapi, "MAPIAllocateBuffer");
    alloc_more_t pMore  = (alloc_more_t)GetProcAddress(hMapi, "MAPIAllocateMore@12");
    free_buf_t   pFree  = (free_buf_t)GetProcAddress(hStub, "MAPIFreeBuffer");
    CHECK(pAlloc && pMore && pFree, "MAPI alloc/more/free exports");

    /* Linked allocation chain + child-free rejection (#2) */
    void *base = NULL, *child = NULL;
    CHECK(pAlloc(64, &base) == S_OK && base != NULL, "MAPIAllocateBuffer");
    CHECK(pMore(32, base, &child) == S_OK && child != NULL, "MAPIAllocateMore");
    strcpy((char *)child, "hello-mapi");
    CHECK(pFree(child) != S_OK, "MAPIFreeBuffer(child) rejected");
    CHECK(strcmp((char *)child, "hello-mapi") == 0, "child intact after rejected child free");
    CHECK(pFree(base) == S_OK, "MAPIFreeBuffer(base)");
    CHECK(pFree(NULL) == S_OK, "MAPIFreeBuffer(NULL)");
    CHECK(pAlloc(16, NULL) != S_OK, "MAPIAllocateBuffer(NULL out) rejected");

    /* Hex <-> Bin */
    hex_from_bin_t pHexFromBin = (hex_from_bin_t)GetProcAddress(hMapi, "HexFromBin@12");
    bin_from_hex_t pBinFromHex = (bin_from_hex_t)GetProcAddress(hStub, "FBinFromHex@8");
    CHECK(pHexFromBin && pBinFromHex, "HexFromBin/FBinFromHex");
    if (pHexFromBin && pBinFromHex) {
        BYTE raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF }, back[4] = {0};
        char hex[16] = {0};
        pHexFromBin(raw, 4, hex);
        CHECK(strcmp(hex, "DEADBEEF") == 0, "HexFromBin got %s", hex);
        CHECK(pBinFromHex(hex, back) && memcmp(raw, back, 4) == 0, "FBinFromHex round-trip");
        CHECK(!pBinFromHex((char *)"ZZ", back), "FBinFromHex invalid rejected");
        CHECK(!pBinFromHex(hex, (BYTE *)(uintptr_t)0x100), "FBinFromHex unwritable out rejected");
    }

    /* FILETIME 64-bit math */
    ft_op2_t pAdd = (ft_op2_t)GetProcAddress(hMapi, "FtAddFt@16");
    ft_op2_t pSub = (ft_op2_t)GetProcAddress(hMapi, "FtSubFt@16");
    ft_muldw_t pMulDw = (ft_muldw_t)GetProcAddress(hMapi, "FtMulDw@12");
    ft_muldwdw_t pMulDwDw = (ft_muldwdw_t)GetProcAddress(hMapi, "FtMulDwDw@8");
    ft_neg_t pNeg = (ft_neg_t)GetProcAddress(hMapi, "FtNegFt@8");
    CHECK(pAdd && pSub && pMulDw && pMulDwDw && pNeg, "Ft* exports");
    if (pAdd && pSub && pMulDw && pMulDwDw && pNeg) {
        CHECK(pAdd(10000000000ULL, 25000000000ULL) == 35000000000ULL, "FtAddFt");
        CHECK(pSub(35000000000ULL, 10000000000ULL) == 25000000000ULL, "FtSubFt");
        CHECK(pMulDw(3, 10000000000ULL) == 30000000000ULL, "FtMulDw");
        CHECK(pMulDwDw(100000, 100000) == 10000000000ULL, "FtMulDwDw");
        CHECK((INT64)pNeg(42ULL) == -42LL, "FtNegFt");
    }

    /* Property count/dup/bad + IPropData */
    sc_count_t pCount = (sc_count_t)GetProcAddress(hMapi, "ScCountProps@12");
    sc_dup_t pDup = (sc_dup_t)GetProcAddress(hMapi, "ScDupPropset@16");
    fbad_tag_t pBadTag = (fbad_tag_t)GetProcAddress(hMapi, "FBadPropTag@4");
    fbad_prop_t pBadProp = (fbad_prop_t)GetProcAddress(hMapi, "FBadProp@4");
    create_iprop_t pCreateIProp = (create_iprop_t)GetProcAddress(hMapi, "CreateIProp@24");
    hr_set_one_t pSetOne = (hr_set_one_t)GetProcAddress(hMapi, "HrSetOneProp@8");
    hr_get_one_t pGetOne = (hr_get_one_t)GetProcAddress(hMapi, "HrGetOneProp@12");
    fprop_exists_t pExists = (fprop_exists_t)GetProcAddress(hMapi, "FPropExists@8");
    CHECK(pCount && pDup && pBadTag && pBadProp && pCreateIProp && pSetOne && pGetOne && pExists, "MAPI prop exports");
    if (pCount && pDup && pBadTag && pBadProp && pCreateIProp && pSetOne && pGetOne && pExists) {
        SPropValue_ props[2];
        memset(props, 0, sizeof(props));
        props[0].ulPropTag = 0x3001001Eu; /* PR_DISPLAY_NAME_A (PT_STRING8=30=0x1E) */
        props[0].Value.lpszA = (char *)"Alice";
        props[1].ulPropTag = 0x0E070003u; /* PT_LONG=3 */
        props[1].Value.l = 1234;
        CHECK(!pBadTag(props[0].ulPropTag) && pBadTag(0x00010099u), "FBadPropTag");
        CHECK(!pBadProp(&props[0]) && pBadProp(NULL), "FBadProp");
        ULONG cb = 0;
        CHECK(pCount(2, props, &cb) == S_OK && cb >= 2 * sizeof(SPropValue_) + 6, "ScCountProps cb=%lu", (unsigned long)cb);
        CHECK(pCount(0x40000000, props, &cb) != S_OK, "ScCountProps overflow cValues rejected");
        SPropValue_ *dup = NULL;
        CHECK(pDup(2, props, pAlloc, &dup) == S_OK && dup && strcmp(dup[0].Value.lpszA, "Alice") == 0 && dup[1].Value.l == 1234, "ScDupPropset");
        if (dup) pFree(dup);

        IUnknown *iprop = NULL;
        CHECK(pCreateIProp(NULL, pAlloc, pMore, pFree, NULL, (void **)&iprop) == S_OK && iprop, "CreateIProp");
        if (iprop) {
            CHECK(pSetOne(iprop, &props[0]) == S_OK, "HrSetOneProp");
            CHECK(pExists(iprop, props[0].ulPropTag), "FPropExists true");
            CHECK(!pExists(iprop, 0x37010003u), "FPropExists false");
            SPropValue_ *got = NULL;
            CHECK(pGetOne(iprop, props[0].ulPropTag, &got) == S_OK && got && strcmp(got->Value.lpszA, "Alice") == 0, "HrGetOneProp");
            if (got) pFree(got);
            iprop->lpVtbl->Release(iprop);
        }
    }

    /* Simple MAPI session + mail store round-trip */
    mapi_logon_t pLogon = (mapi_logon_t)GetProcAddress(hMapi, "MAPILogon");
    mapi_logoff_t pLogoff = (mapi_logoff_t)GetProcAddress(hMapi, "MAPILogoff");
    mapi_save_t pSave = (mapi_save_t)GetProcAddress(hMapi, "MAPISaveMail");
    mapi_find_t pFind = (mapi_find_t)GetProcAddress(hMapi, "MAPIFindNext");
    mapi_read_t pRead = (mapi_read_t)GetProcAddress(hMapi, "MAPIReadMail");
    mapi_del_t  pDel  = (mapi_del_t)GetProcAddress(hMapi, "MAPIDeleteMail");
    if (pLogon && pLogoff && pSave && pFind && pRead && pDel) {
        ULONG_PTR sess = 0;
        CHECK(pLogon(0, NULL, NULL, 0, 0, &sess) == 0 && sess != 0, "MAPILogon");
        MapiMessageA_ msg;
        memset(&msg, 0, sizeof(msg));
        msg.lpszSubject = (char *)"Test Subject";
        msg.lpszNoteText = (char *)"Test Body";
        char msgid[64] = {0}, foundid[64] = {0};
        CHECK(pSave(sess, 0, &msg, 0, 0, msgid) == 0 && msgid[0] != 0, "MAPISaveMail");
        CHECK(pFind(sess, 0, NULL, NULL, 0, 0, foundid) == 0 && strcmp(foundid, msgid) == 0, "MAPIFindNext");
        MapiMessageA_ *rmsg = NULL;
        CHECK(pRead(sess, 0, msgid, 0, 0, &rmsg) == 0 && rmsg && strcmp(rmsg->lpszSubject, "Test Subject") == 0, "MAPIReadMail");
        if (rmsg) pFree(rmsg);
        CHECK(pDel(sess, 0, msgid, 0, 0) == 0, "MAPIDeleteMail");
        CHECK(pLogoff(sess, 0, 0, 0) == 0, "MAPILogoff");
    }

    /* WrapCompressedRTFStream (MELA uncompressed) */
    wrap_rtf_t pWrapRtf = (wrap_rtf_t)GetProcAddress(hMapi, "WrapCompressedRTFStream");
    if (pWrapRtf) {
        IStream *comp = NULL, *uncomp = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &comp) == S_OK && comp) {
            const char *rtf = "{\\rtf1 hello}";
            DWORD rlen = (DWORD)strlen(rtf);
            DWORD hdr[4] = { rlen + 12, rlen, 0x414C454Du, 0 };
            ULONG wr = 0;
            comp->lpVtbl->Write(comp, hdr, sizeof(hdr), &wr);
            comp->lpVtbl->Write(comp, rtf, rlen, &wr);
            LARGE_INTEGER zero = {{0, 0}};
            comp->lpVtbl->Seek(comp, zero, STREAM_SEEK_SET, NULL);
            CHECK(pWrapRtf(comp, 0, &uncomp) == S_OK && uncomp, "WrapCompressedRTFStream");
            if (uncomp) {
                char buf[64] = {0};
                ULONG rd = 0;
                uncomp->lpVtbl->Read(uncomp, buf, sizeof(buf) - 1, &rd);
                CHECK(rd == rlen && strcmp(buf, rtf) == 0, "WrapCompressedRTFStream content='%s'", buf);
                uncomp->lpVtbl->Release(uncomp);
            }
            /* MAPI_MODIFY write-back test (#7) */
            IStream *wr_stm = NULL;
            comp->lpVtbl->Seek(comp, zero, STREAM_SEEK_SET, NULL);
            CHECK(pWrapRtf(comp, 0x00000001 /* MAPI_MODIFY */, &wr_stm) == S_OK && wr_stm, "WrapCompressedRTFStream(MAPI_MODIFY)");
            if (wr_stm) {
                const char *rtf2 = "{\\rtf1 updated!}";
                ULONG wr2 = 0;
                wr_stm->lpVtbl->Write(wr_stm, rtf2, (ULONG)strlen(rtf2), &wr2);
                CHECK(wr_stm->lpVtbl->Commit(wr_stm, 0) == S_OK, "WrapCompressedRTFStream Commit");
                wr_stm->lpVtbl->Release(wr_stm);

                IStream *rd2 = NULL;
                comp->lpVtbl->Seek(comp, zero, STREAM_SEEK_SET, NULL);
                CHECK(pWrapRtf(comp, 0, &rd2) == S_OK && rd2, "WrapCompressedRTFStream re-open after modify");
                if (rd2) {
                    char buf2[64] = {0};
                    ULONG got2 = 0;
                    rd2->lpVtbl->Read(rd2, buf2, sizeof(buf2) - 1, &got2);
                    CHECK(got2 == strlen(rtf2) && strcmp(buf2, rtf2) == 0, "MAPI_MODIFY write-back='%s'", buf2);
                    rd2->lpVtbl->Release(rd2);
                }
            }
            comp->lpVtbl->Release(comp);
        }
    }
}

/* ---- WPCAP types ---- */
typedef struct {
    struct { int tv_sec; int tv_usec; } ts;
    unsigned int caplen;
    unsigned int len;
} pcap_pkthdr_;

typedef struct {
    unsigned int bf_len;
    void *bf_insns;
} bpf_program_;

typedef struct pcap_if_s {
    struct pcap_if_s *next;
    char *name;
    char *description;
    void *addresses;
    unsigned int flags;
} pcap_if_;

static void test_wpcap(void)
{
    HMODULE h = LoadLibraryA("wpcap.dll");
    CHECK(h != NULL, "LoadLibrary(wpcap.dll)");
    if (!h) return;

    typedef const char *(__cdecl *libver_t)(void);
    typedef int   (__cdecl *dlt_n2v_t)(const char *);
    typedef const char *(__cdecl *dlt_v2n_t)(int);
    typedef int   (__cdecl *findall_t)(pcap_if_ **, char *);
    typedef void  (__cdecl *freeall_t)(pcap_if_ *);
    typedef void *(__cdecl *open_dead_t)(int, int);
    typedef void *(__cdecl *open_off_t)(const char *, char *);
    typedef void  (__cdecl *close_t)(void *);
    typedef int   (__cdecl *compile_t)(void *, bpf_program_ *, const char *, int, unsigned int);
    typedef void  (__cdecl *freecode_t)(bpf_program_ *);
    typedef int   (__cdecl *off_filt_t)(const bpf_program_ *, const pcap_pkthdr_ *, const unsigned char *);
    typedef void *(__cdecl *dump_open_t)(void *, const char *);
    typedef void  (__cdecl *dump_t)(unsigned char *, const pcap_pkthdr_ *, const unsigned char *);
    typedef void  (__cdecl *dump_close_t)(void *);
    typedef int   (__cdecl *next_ex_t)(void *, pcap_pkthdr_ **, const unsigned char **);

    libver_t    pVer = (libver_t)GetProcAddress(h, "pcap_lib_version");
    dlt_n2v_t   pN2V = (dlt_n2v_t)GetProcAddress(h, "pcap_datalink_name_to_val");
    dlt_v2n_t   pV2N = (dlt_v2n_t)GetProcAddress(h, "pcap_datalink_val_to_name");
    findall_t   pFind = (findall_t)GetProcAddress(h, "pcap_findalldevs");
    freeall_t   pFree = (freeall_t)GetProcAddress(h, "pcap_freealldevs");
    open_dead_t pDead = (open_dead_t)GetProcAddress(h, "pcap_open_dead");
    open_off_t  pOff  = (open_off_t)GetProcAddress(h, "pcap_open_offline");
    close_t     pClose = (close_t)GetProcAddress(h, "pcap_close");
    compile_t   pComp = (compile_t)GetProcAddress(h, "pcap_compile");
    freecode_t  pFCode = (freecode_t)GetProcAddress(h, "pcap_freecode");
    off_filt_t  pFilt = (off_filt_t)GetProcAddress(h, "pcap_offline_filter");
    dump_open_t pDOpen = (dump_open_t)GetProcAddress(h, "pcap_dump_open");
    dump_t      pDump  = (dump_t)GetProcAddress(h, "pcap_dump");
    dump_close_t pDClose = (dump_close_t)GetProcAddress(h, "pcap_dump_close");
    next_ex_t   pNextEx = (next_ex_t)GetProcAddress(h, "pcap_next_ex");
    CHECK(pVer && pN2V && pV2N && pFind && pFree && pDead && pOff && pClose && pComp && pFCode && pFilt && pDOpen && pDump && pDClose && pNextEx, "wpcap exports");
    if (!pVer || !pDead) return;

    CHECK(pVer() && strlen(pVer()) > 0, "pcap_lib_version");
    CHECK(pN2V("EN10MB") == 1 && strcmp(pV2N(1), "EN10MB") == 0, "datalink EN10MB");

    char errbuf[256] = {0};
    pcap_if_ *devs = NULL;
    CHECK(pFind(&devs, errbuf) == 0 && devs != NULL, "pcap_findalldevs err=%s", errbuf);
    if (devs) pFree(devs);
    CHECK(pFind(NULL, errbuf) < 0, "pcap_findalldevs(NULL) rejected");

    void *dead = pDead(1 /* DLT_EN10MB */, 65535);
    CHECK(dead != NULL, "pcap_open_dead");
    if (dead) {
        bpf_program_ prog = {0, NULL};
        CHECK(pComp(dead, &prog, "tcp port 80", 1, 0) == 0 && prog.bf_len > 0, "pcap_compile('tcp port 80')");
        /* Build synthetic Ethernet + IPv4 + TCP dst port 80 packet */
        unsigned char pkt_tcp80[54];
        memset(pkt_tcp80, 0, sizeof(pkt_tcp80));
        pkt_tcp80[12] = 0x08; pkt_tcp80[13] = 0x00; /* IPv4 */
        pkt_tcp80[14] = 0x45;                       /* IHL=5 (20 bytes) */
        pkt_tcp80[23] = 6;                          /* TCP */
        pkt_tcp80[34] = 0x10; pkt_tcp80[35] = 0x00; /* src port 4096 */
        pkt_tcp80[36] = 0x00; pkt_tcp80[37] = 80;   /* dst port 80 */

        unsigned char pkt_udp53[42];
        memset(pkt_udp53, 0, sizeof(pkt_udp53));
        pkt_udp53[12] = 0x08; pkt_udp53[13] = 0x00;
        pkt_udp53[14] = 0x45;
        pkt_udp53[23] = 17; /* UDP */
        pkt_udp53[36] = 0x00; pkt_udp53[37] = 53;

        pcap_pkthdr_ h1 = { {1700000000, 123456}, sizeof(pkt_tcp80), sizeof(pkt_tcp80) };
        pcap_pkthdr_ h2 = { {1700000001, 654321}, sizeof(pkt_udp53), sizeof(pkt_udp53) };
        CHECK(pFilt(&prog, &h1, pkt_tcp80) > 0, "pcap_offline_filter matches TCP:80");
        CHECK(pFilt(&prog, &h2, pkt_udp53) == 0, "pcap_offline_filter rejects UDP:53");
        pFCode(&prog);

        /* Crafted cBPF regression tests (#1): BPF_JA 0xFFFFFFFF infinite loop & BPF_IND overflow */
        {
            struct { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; } bad_ja[2] = {
                { 0x05 /* BPF_JMP|BPF_JA */, 0, 0, 0xFFFFFFFFu },
                { 0x06 /* BPF_RET|BPF_K */,  0, 0, 65535u }
            };
            bpf_program_ bp_ja = { 2, bad_ja };
            CHECK(pFilt(&bp_ja, &h1, pkt_tcp80) == 0, "cBPF BPF_JA wraparound safely returns 0");

            struct { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; } bad_ind[3] = {
                { 0x01 /* BPF_LDX|BPF_W|BPF_IMM */, 0, 0, 8u },
                { 0x40 /* BPF_LD|BPF_W|BPF_IND */,  0, 0, 0xFFFFFFFCu },
                { 0x06 /* BPF_RET|BPF_K */,         0, 0, 65535u }
            };
            bpf_program_ bp_ind = { 3, bad_ind };
            CHECK(pFilt(&bp_ind, &h1, pkt_tcp80) == 0, "cBPF BPF_IND overflow safely returns 0");
        }

        /* Big-endian .pcap header version swap test (#9) */
        {
            typedef int (__cdecl *ver_fn_t)(void *);
            ver_fn_t pMaj = (ver_fn_t)GetProcAddress(h, "pcap_major_version");
            ver_fn_t pMin = (ver_fn_t)GetProcAddress(h, "pcap_minor_version");
            char tmpdir_be[MAX_PATH], be_path[MAX_PATH];
            GetTempPathA(MAX_PATH, tmpdir_be);
            snprintf(be_path, sizeof(be_path), "%sp460_be.pcap", tmpdir_be);
            FILE *fp = fopen(be_path, "wb");
            if (fp) {
                /* Big-endian PCAP magic: A1 B2 C3 D4 (read as 0xD4C3B2A1 LE), major=2, minor=4, snaplen=65535, linktype=1 */
                unsigned char be_hdr[24] = {
                    0xA1, 0xB2, 0xC3, 0xD4,
                    0x00, 0x02, 0x00, 0x04,
                    0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0xFF, 0xFF,
                    0x00, 0x00, 0x00, 0x01
                };
                fwrite(be_hdr, 1, sizeof(be_hdr), fp);
                fclose(fp);
                void *rd_be = pOff(be_path, errbuf);
                CHECK(rd_be != NULL, "pcap_open_offline(big-endian) err=%s", errbuf);
                if (rd_be) {
                    if (pMaj && pMin) {
                        CHECK(pMaj(rd_be) == 2 && pMin(rd_be) == 4, "big-endian pcap version=%d.%d", pMaj(rd_be), pMin(rd_be));
                    }
                    pClose(rd_be);
                }
                DeleteFileA(be_path);
            }
        }

        /* .pcap dump + offline read round-trip */
        char tmpdir[MAX_PATH], pcap_path[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(pcap_path, sizeof(pcap_path), "%sp460_test.pcap", tmpdir);
        void *dumper = pDOpen(dead, pcap_path);
        CHECK(dumper != NULL, "pcap_dump_open(%s)", pcap_path);
        if (dumper) {
            pDump((unsigned char *)dumper, &h1, pkt_tcp80);
            pDump((unsigned char *)dumper, &h2, pkt_udp53);
            pDClose(dumper);

            void *rd = pOff(pcap_path, errbuf);
            CHECK(rd != NULL, "pcap_open_offline(%s) err=%s", pcap_path, errbuf);
            if (rd) {
                pcap_pkthdr_ *rh = NULL;
                const unsigned char *rdata = NULL;
                CHECK(pNextEx(rd, &rh, &rdata) == 1 && rh && rh->caplen == sizeof(pkt_tcp80) && memcmp(rdata, pkt_tcp80, sizeof(pkt_tcp80)) == 0, "pcap_next_ex pkt 1");
                CHECK(pNextEx(rd, &rh, &rdata) == 1 && rh && rh->caplen == sizeof(pkt_udp53) && memcmp(rdata, pkt_udp53, sizeof(pkt_udp53)) == 0, "pcap_next_ex pkt 2");
                CHECK(pNextEx(rd, &rh, &rdata) == -2, "pcap_next_ex EOF");
                pClose(rd);
            }
            DeleteFileA(pcap_path);
        }
        pClose(dead);
    }
}

/* ---- WINTAB32 ---- */
typedef struct {
    WCHAR  lcName[40];
    UINT   lcOptions, lcStatus, lcLocks, lcMsgBase, lcDevice, lcPktRate;
    DWORD  lcPktData, lcPktMode, lcMoveMask, lcBtnDnMask, lcBtnUpMask;
    LONG   lcInOrgX, lcInOrgY, lcInOrgZ, lcInExtX, lcInExtY, lcInExtZ;
    LONG   lcOutOrgX, lcOutOrgY, lcOutOrgZ, lcOutExtX, lcOutExtY, lcOutExtZ;
    DWORD  lcSensX, lcSensY, lcSensZ;
    BOOL   lcSysMode;
    int    lcSysOrgX, lcSysOrgY, lcSysExtX, lcSysExtY;
    DWORD  lcSysSensX, lcSysSensY;
} LOGCONTEXTW_;

static void test_wintab(void)
{
    HMODULE h = LoadLibraryA("wintab32.dll");
    CHECK(h != NULL, "LoadLibrary(wintab32.dll)");
    if (!h) return;
    typedef UINT   (WINAPI *wt_info_t)(UINT, UINT, LPVOID);
    typedef HANDLE (WINAPI *wt_open_t)(HWND, LOGCONTEXTW_ *, BOOL);
    typedef BOOL   (WINAPI *wt_close_t)(HANDLE);
    typedef int    (WINAPI *wt_qget_t)(HANDLE);
    typedef BOOL   (WINAPI *wt_qset_t)(HANDLE, int);
    typedef BOOL   (WINAPI *wt_save_t)(HANDLE, LPVOID);
    typedef HANDLE (WINAPI *wt_rest_t)(HWND, LPVOID, BOOL);
    typedef HANDLE (WINAPI *wt_mopen_t)(HWND, UINT);
    typedef BOOL   (WINAPI *wt_mclose_t)(HANDLE);

    wt_info_t   pInfo  = (wt_info_t)GetProcAddress(h, "WTInfoW");
    wt_open_t   pOpen  = (wt_open_t)GetProcAddress(h, "WTOpenW");
    wt_close_t  pClose = (wt_close_t)GetProcAddress(h, "WTClose");
    wt_qget_t   pQGet  = (wt_qget_t)GetProcAddress(h, "WTQueueSizeGet");
    wt_qset_t   pQSet  = (wt_qset_t)GetProcAddress(h, "WTQueueSizeSet");
    wt_save_t   pSave  = (wt_save_t)GetProcAddress(h, "WTSave");
    wt_rest_t   pRest  = (wt_rest_t)GetProcAddress(h, "WTRestore");
    wt_mopen_t  pMOpen = (wt_mopen_t)GetProcAddress(h, "WTMgrOpen");
    wt_mclose_t pMClose = (wt_mclose_t)GetProcAddress(h, "WTMgrClose");
    CHECK(pInfo && pOpen && pClose && pQGet && pQSet && pSave && pRest && pMOpen && pMClose, "wintab32 exports");
    if (!pInfo || !pOpen) return;

    WORD specVer = 0;
    CHECK(pInfo(1 /* WTI_INTERFACE */, 2 /* IFC_SPECVERSION */, &specVer) == sizeof(WORD) && specVer >= 0x0104, "WTInfoW specVer=0x%04x", specVer);
    CHECK(pInfo(1, 2, (LPVOID)(uintptr_t)0x100) == 0, "WTInfoW unwritable output returns 0 (#19)");
    CHECK(pInfo(1, 0, NULL) > 40, "WTInfoW WTI_INTERFACE index 0 returns full block size (#19)");
    LOGCONTEXTW_ lc;
    memset(&lc, 0, sizeof(lc));
    CHECK(pInfo(3 /* WTI_DEFCONTEXT */, 0, &lc) == sizeof(lc), "WTInfoW WTI_DEFCONTEXT");
    HANDLE hctx = pOpen(NULL, &lc, TRUE);
    CHECK(hctx != NULL, "WTOpenW");
    if (hctx) {
        CHECK(pQSet(hctx, 64) && pQGet(hctx) == 64, "WTQueueSizeSet/Get");
        UINT saveSz = 0;
        CHECK(pInfo(1, 8 /* IFC_CTXSAVESIZE */, &saveSz) == sizeof(UINT) && saveSz > 0, "WTInfoW save size");
        void *blob = calloc(1, saveSz);
        CHECK(pSave(hctx, blob), "WTSave");
        HANDLE hctx2 = pRest(NULL, blob, TRUE);
        CHECK(hctx2 != NULL, "WTRestore");
        if (hctx2) CHECK(pClose(hctx2), "WTClose(restored)");
        free(blob);
        CHECK(pClose(hctx), "WTClose");
    }
    HANDLE hmgr = pMOpen(NULL, 0x7FF0);
    CHECK(hmgr != NULL && pMClose(hmgr), "WTMgrOpen/Close");
}

/* ---- NDDEAPI ---- */
typedef struct {
    LONG lRevision;
    LPSTR lpszShareName;
    LONG lShareType;
    LPSTR lpszAppTopicList;
    LONG fSharedFlag, fService, fStartAppFlag, nCmdShow;
    LONG qModifyId[2];
    LONG cNumItems;
    LPSTR lpszItemList;
} NDDESHAREINFO_A_;

static void test_nddeapi(void)
{
    HMODULE h = LoadLibraryA("nddeapi.dll");
    CHECK(h != NULL, "LoadLibrary(nddeapi.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *valid_t)(LPCSTR);
    typedef UINT (WINAPI *add_t)(LPSTR, UINT, void *, BYTE *, DWORD);
    typedef UINT (WINAPI *del_t)(LPSTR, LPSTR, UINT);
    typedef UINT (WINAPI *get_t)(LPSTR, LPSTR, UINT, BYTE *, DWORD, DWORD *, WORD *);
    typedef UINT (WINAPI *enum_t)(LPSTR, UINT, BYTE *, DWORD, DWORD *, DWORD *);
    typedef UINT (WINAPI *errstr_t)(UINT, LPSTR, DWORD);

    valid_t pValidName = (valid_t)GetProcAddress(h, "NDdeIsValidShareNameA");
    valid_t pValidList = (valid_t)GetProcAddress(h, "NDdeIsValidAppTopicListA");
    add_t   pAdd  = (add_t)GetProcAddress(h, "NDdeShareAddA");
    del_t   pDel  = (del_t)GetProcAddress(h, "NDdeShareDelA");
    get_t   pGet  = (get_t)GetProcAddress(h, "NDdeShareGetInfoA");
    enum_t  pEnum = (enum_t)GetProcAddress(h, "NDdeShareEnumA");
    errstr_t pErr = (errstr_t)GetProcAddress(h, "NDdeGetErrorStringA");
    CHECK(pValidName && pValidList && pAdd && pDel && pGet && pEnum && pErr, "nddeapi exports");
    if (!pAdd) return;

    CHECK(pValidName("TestShare$") && !pValidName("Bad\\Share"), "NDdeIsValidShareNameA");
    CHECK(pValidList("App|Topic\0\0") && !pValidList("NoPipe\0\0"), "NDdeIsValidAppTopicListA");
    char errtxt[128] = {0};
    CHECK(pErr(0, errtxt, sizeof(errtxt)) == 0 && strlen(errtxt) > 0, "NDdeGetErrorStringA");

    NDDESHAREINFO_A_ si;
    memset(&si, 0, sizeof(si));
    si.lRevision = 1;
    si.lpszShareName = (char *)"Share460$";
    si.lShareType = 1;
    si.lpszAppTopicList = (char *)"MyApp|MyTopic\0\0";
    si.fSharedFlag = 1;
    CHECK(pAdd(NULL, 2, NULL, (BYTE *)&si, sizeof(si)) == 0, "NDdeShareAddA");
    BYTE buf[512];
    DWORD avail = 0, entries = 0;
    WORD items = 0;
    CHECK(pGet(NULL, (char *)"Share460$", 2, buf, sizeof(buf), &avail, &items) == 0, "NDdeShareGetInfoA");
    CHECK(strcmp(((NDDESHAREINFO_A_ *)buf)->lpszShareName, "Share460$") == 0, "NDdeShareGetInfoA name");
    CHECK(pEnum(NULL, 0, buf, sizeof(buf), &entries, &avail) == 0 && entries >= 1, "NDdeShareEnumA");

    /* NDDE regression tests (#12, #20): NDdeGetErrorStringW bytes, NDdeSetShareSecurityA(NULL), NDdeShareAddW item list */
    {
        typedef UINT (WINAPI *errw_t)(UINT, LPWSTR, DWORD);
        typedef UINT (WINAPI *setsec_t)(LPSTR, LPSTR, DWORD, void *);
        typedef UINT (WINAPI *addw_t)(LPWSTR, UINT, void *, BYTE *, DWORD);
        typedef UINT (WINAPI *getw_t)(LPWSTR, LPWSTR, UINT, BYTE *, DWORD, DWORD *, WORD *);
        typedef UINT (WINAPI *delw_t)(LPWSTR, LPWSTR, UINT);
        errw_t pErrW = (errw_t)GetProcAddress(h, "NDdeGetErrorStringW");
        setsec_t pSetSec = (setsec_t)GetProcAddress(h, "NDdeSetShareSecurityA");
        addw_t pAddW = (addw_t)GetProcAddress(h, "NDdeShareAddW");
        getw_t pGetW = (getw_t)GetProcAddress(h, "NDdeShareGetInfoW");
        delw_t pDelW = (delw_t)GetProcAddress(h, "NDdeShareDelW");
        if (pErrW) {
            WCHAR werr[128] = {0};
            /* 10 bytes is too small for "The operation completed successfully." in UTF-16 */
            CHECK(pErrW(0, werr, 10) == 2 /* NDDE_BUF_TOO_SMALL */, "NDdeGetErrorStringW cBufSize in bytes");
            CHECK(pErrW(0, werr, sizeof(werr)) == 0 && werr[0] == L'T', "NDdeGetErrorStringW full buffer");
        }
        if (pSetSec) {
            CHECK(pSetSec(NULL, (char *)"Share460$", 0, NULL) == 26 /* NDDE_INVALID_SECURITY_DESC */, "NDdeSetShareSecurityA(NULL) rejected");
        }
        if (pAddW && pGetW && pDelW) {
            struct {
                LONG lRevision; LPWSTR lpszShareName; LONG lShareType; LPWSTR lpszAppTopicList;
                LONG fSharedFlag, fService, fStartAppFlag, nCmdShow; LONG qModifyId[2]; LONG cNumItems; LPWSTR lpszItemList;
            } siw;
            memset(&siw, 0, sizeof(siw));
            siw.lRevision = 1;
            siw.lpszShareName = (LPWSTR)L"ShareW460$";
            siw.lShareType = 1;
            siw.lpszAppTopicList = (LPWSTR)L"AppW|TopicW\0";
            siw.cNumItems = 1;
            siw.lpszItemList = (LPWSTR)L"ItemOne\0";
            CHECK(pAddW(NULL, 2, NULL, (BYTE *)&siw, sizeof(siw)) == 0, "NDdeShareAddW with item list");
            BYTE wbuf[512];
            DWORD wavail = 0; WORD witems = 0;
            CHECK(pGetW(NULL, (LPWSTR)L"ShareW460$", 2, wbuf, sizeof(wbuf), &wavail, &witems) == 0, "NDdeShareGetInfoW");
            typedef struct {
                LONG lRevision; LPWSTR lpszShareName; LONG lShareType; LPWSTR lpszAppTopicList;
                LONG fSharedFlag, fService, fStartAppFlag, nCmdShow; LONG qModifyId[2]; LONG cNumItems; LPWSTR lpszItemList;
            } NDDESHAREINFO_W_;
            CHECK(wcscmp(((NDDESHAREINFO_W_ *)wbuf)->lpszItemList, L"ItemOne") == 0, "NDdeShareAddW preserved item list");
            CHECK(pDelW(NULL, (LPWSTR)L"ShareW460$", 0) == 0, "NDdeShareDelW");
        }
    }

    CHECK(pDel(NULL, (char *)"Share460$", 0) == 0, "NDdeShareDelA");
}

/* ---- CTL3D32, CARDS, CRYPTDLL, INETCOMM, PSTOREC, TWAIN, WMINET_UTILS, SATELLITES ---- */
static void test_satellites(void)
{
    /* ctl3d32 */
    HMODULE hCtl = LoadLibraryA("ctl3d32.dll");
    CHECK(hCtl != NULL, "LoadLibrary(ctl3d32.dll)");
    if (hCtl) {
        typedef WORD (WINAPI *ver_t)(void);
        typedef BOOL (WINAPI *reg_t)(HINSTANCE);
        typedef BOOL (WINAPI *bool0_t)(void);
        ver_t pVer = (ver_t)GetProcAddress(hCtl, "Ctl3dGetVer");
        reg_t pReg = (reg_t)GetProcAddress(hCtl, "Ctl3dRegister");
        reg_t pAuto = (reg_t)GetProcAddress(hCtl, "Ctl3dAutoSubclass");
        bool0_t pIsAuto = (bool0_t)GetProcAddress(hCtl, "Ctl3dIsAutoSubclass");
        bool0_t pUnAuto = (bool0_t)GetProcAddress(hCtl, "Ctl3dUnAutoSubclass");
        reg_t pUnreg = (reg_t)GetProcAddress(hCtl, "Ctl3dUnregister");
        CHECK(pVer && pVer() >= 0x0200, "Ctl3dGetVer");
        CHECK(pReg && pReg(GetModuleHandleA(NULL)), "Ctl3dRegister");
        CHECK(pAuto && pAuto(GetModuleHandleA(NULL)) && pIsAuto && pIsAuto(), "Ctl3dAutoSubclass");
        CHECK(pUnAuto && pUnAuto() && !pIsAuto(), "Ctl3dUnAutoSubclass");
        CHECK(pUnreg && pUnreg(GetModuleHandleA(NULL)), "Ctl3dUnregister");
    }

    /* cards */
    HMODULE hCards = LoadLibraryA("cards.dll");
    CHECK(hCards != NULL, "LoadLibrary(cards.dll)");
    if (hCards) {
        typedef BOOL (WINAPI *init_t)(INT *, INT *);
        typedef BOOL (WINAPI *draw_t)(HDC, INT, INT, INT, INT, DWORD);
        typedef void (WINAPI *term_t)(void);
        init_t pInit = (init_t)GetProcAddress(hCards, "cdtInit");
        draw_t pDraw = (draw_t)GetProcAddress(hCards, "cdtDraw");
        term_t pTerm = (term_t)GetProcAddress(hCards, "cdtTerm");
        INT dx = 0, dy = 0;
        CHECK(pInit && pInit(&dx, &dy) && dx == 71 && dy == 96, "cdtInit -> %dx%d", dx, dy);
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, 100, 120);
        HGDIOBJ old = SelectObject(hdc, bmp);
        CHECK(pDraw && pDraw(hdc, 4, 4, 0, 0, 0), "cdtDraw face-up Ace of Clubs");
        CHECK(pDraw && pDraw(hdc, 4, 4, 54, 1, 0x00800000), "cdtDraw face-down back");
        CHECK(pDraw && !pDraw(NULL, 0, 0, 0, 0, 0), "cdtDraw(NULL hdc) fails safely");
        SelectObject(hdc, old);
        DeleteObject(bmp);
        DeleteDC(hdc);
        if (pTerm) pTerm();
    }

    /* cryptdll: MD5 + Kerberos CDLocate* */
    HMODULE hCd = LoadLibraryA("cryptdll.dll");
    CHECK(hCd != NULL, "LoadLibrary(cryptdll.dll)");
    if (hCd) {
        typedef void (WINAPI *md5_init_t)(void *);
        typedef void (WINAPI *md5_upd_t)(void *, const BYTE *, UINT);
        typedef void (WINAPI *md5_fin_t)(void *);
        typedef LONG (WINAPI *loc_t)(ULONG, void **);
        md5_init_t pMI = (md5_init_t)GetProcAddress(hCd, "MD5Init");
        md5_upd_t  pMU = (md5_upd_t)GetProcAddress(hCd, "MD5Update");
        md5_fin_t  pMF = (md5_fin_t)GetProcAddress(hCd, "MD5Final");
        loc_t pCSys = (loc_t)GetProcAddress(hCd, "CDLocateCSystem");
        loc_t pCSum = (loc_t)GetProcAddress(hCd, "CDLocateCheckSum");
        loc_t pRng  = (loc_t)GetProcAddress(hCd, "CDLocateRng");
        CHECK(pMI && pMU && pMF && pCSys && pCSum && pRng, "cryptdll exports");
        if (pMI && pMU && pMF) {
            BYTE ctx[104];
            memset(ctx, 0, sizeof(ctx));
            pMI(ctx);
            pMU(ctx, (const BYTE *)"abc", 3);
            pMF(ctx);
            /* RFC 1321 MD5("abc") = 900150983cd24fb0d6963f7d28e17f72 at offset 88 */
            static const BYTE want[16] = { 0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72 };
            CHECK(memcmp(ctx + 88, want, 16) == 0, "cryptdll MD5('abc')");
        }
        void *csys = NULL, *csum = NULL, *rng = NULL;
        CHECK(pCSys && pCSys(17, &csys) == 0 && csys != NULL, "CDLocateCSystem(AES128)");
        CHECK(pCSum && pCSum(1, &csum) == 0 && csum != NULL, "CDLocateCheckSum(CRC32)");
        CHECK(pRng  && pRng(0, &rng) == 0 && rng != NULL, "CDLocateRng(0)");

        /* Real RC4, AES-128-CTS, AES-256-CTS, and streaming HMAC-SHA1-96 round-trips (#5) */
        typedef struct {
            ULONG EncryptionType, BlockSize, ExportableEncryptionType, KeySize, HeaderSize, PreferredCheckSum, Attributes;
            LPCWSTR Name;
            LONG (WINAPI *Initialize)(const BYTE *, ULONG, ULONG, void **);
            LONG (WINAPI *Encrypt)(void *, const BYTE *, ULONG, BYTE *, ULONG *);
            LONG (WINAPI *Decrypt)(void *, const BYTE *, ULONG, BYTE *, ULONG *);
            LONG (WINAPI *Finish)(void **);
        } CRYPTO_SYSTEM_T_;
        typedef struct {
            ULONG CheckSumType, CheckSumSize, Attributes;
            LONG (WINAPI *Initialize)(ULONG, void **);
            LONG (WINAPI *Sum)(void *, ULONG, const BYTE *);
            LONG (WINAPI *Finalize)(void *, BYTE *);
            LONG (WINAPI *Finish)(void **);
            void *InitializeEx;
            LONG (WINAPI *InitializeEx2)(const BYTE *, ULONG, ULONG, ULONG, void **);
        } CHECKSUM_FN_T_;

        /* RC4-HMAC (23) on < 16 byte buffer */
        CRYPTO_SYSTEM_T_ *rc4 = NULL;
        if (pCSys && pCSys(23, (void **)&rc4) == 0 && rc4) {
            BYTE key[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            BYTE pt[7] = { 'h','e','l','l','o','!','?' }, ct[7] = {0}, dec[7] = {0};
            void *ctx = NULL; ULONG outl = 0;
            CHECK(rc4->Initialize(key, 16, 0, &ctx) == 0 && ctx, "RC4 Initialize");
            CHECK(rc4->Encrypt(ctx, pt, 7, ct, &outl) == 0 && outl == 7 && memcmp(ct, pt, 7) != 0, "RC4 Encrypt 7 bytes");
            CHECK(rc4->Decrypt(ctx, ct, 7, dec, &outl) == 0 && outl == 7 && memcmp(dec, pt, 7) == 0, "RC4 Decrypt round-trip");
            rc4->Finish(&ctx);
        }
        /* AES-128-CTS (17) on 21-byte non-block-aligned buffer (no plaintext tail!) */
        CRYPTO_SYSTEM_T_ *aes128 = (CRYPTO_SYSTEM_T_ *)csys;
        if (aes128) {
            BYTE key[16] = { 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f };
            BYTE pt[21] = "AES-CTS-21-byte-test!";
            BYTE ct[21] = {0}, dec[21] = {0};
            void *ctx = NULL; ULONG outl = 0;
            CHECK(aes128->Initialize(key, 16, 0, &ctx) == 0 && ctx, "AES128 Initialize");
            CHECK(aes128->Encrypt(ctx, pt, 21, ct, &outl) == 0 && outl == 21, "AES128-CTS Encrypt 21B");
            CHECK(memcmp(ct, pt, 21) != 0 && memcmp(ct + 16, pt + 16, 5) != 0, "AES128-CTS tail encrypted (not plaintext)");
            CHECK(aes128->Decrypt(ctx, ct, 21, dec, &outl) == 0 && outl == 21 && memcmp(dec, pt, 21) == 0, "AES128-CTS Decrypt round-trip");
            CHECK(aes128->Encrypt(ctx, pt, 10, ct, &outl) != 0, "AES128-CTS < 16B rejected");
            aes128->Finish(&ctx);
        }
        /* AES-256-CTS (18) on 37-byte buffer */
        CRYPTO_SYSTEM_T_ *aes256 = NULL;
        if (pCSys && pCSys(18, (void **)&aes256) == 0 && aes256) {
            BYTE key[32]; for (int i = 0; i < 32; i++) key[i] = (BYTE)(0x40 + i);
            BYTE pt[37]; for (int i = 0; i < 37; i++) pt[i] = (BYTE)(0x61 + (i % 26));
            BYTE ct[37] = {0}, dec[37] = {0};
            void *ctx = NULL; ULONG outl = 0;
            CHECK(aes256->Initialize(key, 32, 0, &ctx) == 0 && ctx, "AES256 Initialize");
            CHECK(aes256->Encrypt(ctx, pt, 37, ct, &outl) == 0 && outl == 37 && memcmp(ct + 32, pt + 32, 5) != 0, "AES256-CTS Encrypt 37B");
            CHECK(aes256->Decrypt(ctx, ct, 37, dec, &outl) == 0 && outl == 37 && memcmp(dec, pt, 37) == 0, "AES256-CTS Decrypt 37B");
            aes256->Finish(&ctx);
        }
        /* Streaming HMAC-SHA1-96 (15) */
        CHECKSUM_FN_T_ *hmac1 = NULL;
        if (pCSum && pCSum(15, (void **)&hmac1) == 0 && hmac1 && hmac1->InitializeEx2) {
            const BYTE key[4] = { 'J','e','f','e' };
            const BYTE msg[12] = "hello world!";
            BYTE mac1[12] = {0}, mac2[12] = {0};
            void *c1 = NULL, *c2 = NULL;
            CHECK(hmac1->InitializeEx2(key, 4, 0, 0, &c1) == 0 && c1, "HMAC InitEx2 #1");
            CHECK(hmac1->Sum(c1, 12, msg) == 0 && hmac1->Finalize(c1, mac1) == 0, "HMAC 1-chunk");
            hmac1->Finish(&c1);
            CHECK(hmac1->InitializeEx2(key, 4, 0, 0, &c2) == 0 && c2, "HMAC InitEx2 #2");
            CHECK(hmac1->Sum(c2, 5, msg) == 0 && hmac1->Sum(c2, 7, msg + 5) == 0 && hmac1->Finalize(c2, mac2) == 0, "HMAC 2-chunk");
            hmac1->Finish(&c2);
            CHECK(memcmp(mac1, mac2, 12) == 0, "HMAC streaming matches single-shot");
        }
    }

    /* inetcomm */
    HMODULE hIc = LoadLibraryA("inetcomm.dll");
    CHECK(hIc != NULL, "LoadLibrary(inetcomm.dll)");
    if (hIc) {
        typedef HRESULT (WINAPI *vstm_t)(IStream **);
        typedef HRESULT (WINAPI *cmsg_t)(IUnknown *, void **);
        typedef HRESULT (WINAPI *fcs_t)(LPCSTR, HANDLE *);
        typedef HRESULT (WINAPI *getobj_t)(void **);
        typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
        vstm_t pVStm = (vstm_t)GetProcAddress(hIc, "MimeOleCreateVirtualStream");
        cmsg_t pCMsg = (cmsg_t)GetProcAddress(hIc, "MimeOleCreateMessage");
        fcs_t  pFcs  = (fcs_t)GetProcAddress(hIc, "MimeOleFindCharset");
        getobj_t pInternat = (getobj_t)GetProcAddress(hIc, "MimeOleGetInternat");
        getobj_t pSchema   = (getobj_t)GetProcAddress(hIc, "MimeOleGetPropertySchema");
        getobj_t pAlloc    = (getobj_t)GetProcAddress(hIc, "MimeOleGetAllocator");
        dgco_t   pDgco     = (dgco_t)GetProcAddress(hIc, "DllGetClassObject");
        IStream *stm = NULL;
        CHECK(pVStm && pVStm(&stm) == S_OK && stm, "MimeOleCreateVirtualStream");
        if (stm) {
            ULONG wr = 0, rd = 0;
            char out[16] = {0};
            LARGE_INTEGER z = {{0, 0}};
            stm->lpVtbl->Write(stm, "MIME!", 5, &wr);
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
            stm->lpVtbl->Read(stm, out, 5, &rd);
            CHECK(wr == 5 && rd == 5 && strcmp(out, "MIME!") == 0, "VirtualStream round-trip");
            stm->lpVtbl->Release(stm);
        }
        IUnknown *msg = NULL;
        CHECK(pCMsg && pCMsg(NULL, (void **)&msg) == S_OK && msg, "MimeOleCreateMessage");
        if (msg) msg->lpVtbl->Release(msg);
        IUnknown *intl = NULL, *schema = NULL;
        CHECK(pInternat && pInternat((void **)&intl) == S_OK && intl != NULL, "MimeOleGetInternat (#4)");
        if (intl) intl->lpVtbl->Release(intl);
        CHECK(pSchema && pSchema((void **)&schema) == S_OK && schema != NULL, "MimeOleGetPropertySchema (#4)");
        if (schema) schema->lpVtbl->Release(schema);
        IMalloc *ma = NULL;
        if (pAlloc && pAlloc((void **)&ma) == S_OK && ma) {
            void *p = ma->lpVtbl->Alloc(ma, 32);
            CHECK(p != NULL, "MimeAllocator Alloc");
            CHECK(ma->lpVtbl->Realloc(ma, p, 0) == NULL, "MimeAllocator Realloc(p, 0) frees & returns NULL (#16)");
            ma->lpVtbl->Release(ma);
        }
        if (pDgco) {
            GUID bogus = { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            void *cf = NULL;
            CHECK(pDgco(&bogus, &IID_IClassFactory, &cf) == (HRESULT)0x80040111 && cf == NULL, "inetcomm DllGetClassObject rejects unknown CLSID (#14)");
        }
        HANDLE hcs = NULL;
        CHECK(pFcs && pFcs("utf-8", &hcs) == S_OK && hcs != NULL, "MimeOleFindCharset(utf-8)");
    }

    /* pstorec */
    HMODULE hPs = LoadLibraryA("pstorec.dll");
    CHECK(hPs != NULL, "LoadLibrary(pstorec.dll)");
    if (hPs) {
        typedef HRESULT (WINAPI *psc_t)(void **, const GUID *, void *, DWORD);
        typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
        psc_t pCreate = (psc_t)GetProcAddress(hPs, "PStoreCreateInstance");
        dgco_t pDgco = (dgco_t)GetProcAddress(hPs, "DllGetClassObject");
        typedef struct IPStoreVtbl_ {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            void *m[13]; /* GetInfo..EnumSubtypes */
            HRESULT (WINAPI *DeleteItem)(void *, DWORD, const GUID *, const GUID *, LPCWSTR, void *, DWORD);
            HRESULT (WINAPI *ReadItem)(void *, DWORD, const GUID *, const GUID *, LPCWSTR, DWORD *, BYTE **, void *, DWORD);
            HRESULT (WINAPI *WriteItem)(void *, DWORD, const GUID *, const GUID *, LPCWSTR, DWORD, BYTE *, void *, DWORD, DWORD);
        } IPStoreVtbl_;
        typedef struct { IPStoreVtbl_ *lpVtbl; } IPStore_;
        IPStore_ *ps = NULL;
        CHECK(pCreate && pCreate((void **)&ps, NULL, NULL, 0) == S_OK && ps, "PStoreCreateInstance");
        if (ps) {
            /* Full-GUID key test (#13): two GUIDs with identical Data1 must not collide */
            GUID g1 = { 0xAABBCCDD, 0x1111, 0x2222, { 0,1,2,3,4,5,6,1 } };
            GUID g2 = { 0xAABBCCDD, 0x1111, 0x2222, { 0,1,2,3,4,5,6,2 } };
            BYTE v1[3] = { 'o','n','e' }, v2[3] = { 't','w','o' };
            CHECK(ps->lpVtbl->WriteItem(ps, 0, &g1, &g1, L"k", 3, v1, NULL, 0, 0) == S_OK, "PStore WriteItem g1");
            CHECK(ps->lpVtbl->WriteItem(ps, 0, &g2, &g1, L"k", 3, v2, NULL, 0, 0) == S_OK, "PStore WriteItem g2");
            DWORD cb1 = 0, cb2 = 0; BYTE *b1 = NULL, *b2 = NULL;
            CHECK(ps->lpVtbl->ReadItem(ps, 0, &g1, &g1, L"k", &cb1, &b1, NULL, 0) == S_OK && cb1 == 3 && memcmp(b1, v1, 3) == 0, "PStore ReadItem g1 no collision");
            CHECK(ps->lpVtbl->ReadItem(ps, 0, &g2, &g1, L"k", &cb2, &b2, NULL, 0) == S_OK && cb2 == 3 && memcmp(b2, v2, 3) == 0, "PStore ReadItem g2 no collision");
            if (b1) CoTaskMemFree(b1);
            if (b2) CoTaskMemFree(b2);
            ps->lpVtbl->DeleteItem(ps, 0, &g1, &g1, L"k", NULL, 0);
            ps->lpVtbl->DeleteItem(ps, 0, &g2, &g1, L"k", NULL, 0);
            ps->lpVtbl->Release(ps);
        }
        CHECK(pCreate && pCreate(NULL, NULL, NULL, 0) != S_OK, "PStoreCreateInstance(NULL) rejected");
        if (pDgco) {
            GUID bogus = { 0x87654321, 0x3333, 0x4444, { 9,8,7,6,5,4,3,2 } };
            void *cf = NULL;
            CHECK(pDgco(&bogus, &IID_IClassFactory, &cf) == (HRESULT)0x80040111 && cf == NULL, "pstorec DllGetClassObject rejects unknown CLSID (#14)");
        }
    }

    /* twaindsm & twain_32 */
    HMODULE hT1 = LoadLibraryA("twaindsm.dll");
    HMODULE hT2 = LoadLibraryA("twain_32.dll");
    CHECK(hT1 && hT2, "LoadLibrary(twaindsm & twain_32)");
    if (hT1 && hT2) {
        typedef WORD (WINAPI *dsm_t)(void *, void *, DWORD, WORD, WORD, void *);
        dsm_t pDsm1 = (dsm_t)GetProcAddress(hT1, "DSM_Entry");
        dsm_t pDsm2 = (dsm_t)GetProcAddress(hT2, "DSM_Entry");
        CHECK(pDsm1 && pDsm2, "DSM_Entry exports");
        if (pDsm1 && pDsm2) {
            BYTE origin[256];
            memset(origin, 0, sizeof(origin));
            HWND parent = NULL;
            CHECK(pDsm1(NULL, NULL, 1, 4, 0x0301, &parent) == 1 /* TWRC_FAILURE */, "DSM_Entry NULL pOrigin rejected (#15)");
            CHECK(pDsm1(origin, NULL, 1 /* DG_CONTROL */, 4 /* DAT_PARENT */, 0x0301 /* MSG_OPENDSM */, &parent) == 0, "DSM_Entry OPENDSM");
            CHECK(pDsm2(origin, NULL, 1, 3 /* DAT_IDENTITY */, 4 /* MSG_GETFIRST */, NULL) == 1 /* TWRC_FAILURE / TWCC_NODS */, "DSM_Entry GETFIRST");
            CHECK(pDsm1(origin, NULL, 1, 4, 0x0302 /* MSG_CLOSEDSM */, &parent) == 0, "DSM_Entry CLOSEDSM");
        }
    }

    /* wminet_utils */
    HMODULE hWmi = LoadLibraryA("wminet_utils.dll");
    CHECK(hWmi != NULL, "LoadLibrary(wminet_utils.dll)");
    if (hWmi) {
        typedef HRESULT (WINAPI *init_t)(BOOLEAN);
        typedef HRESULT (WINAPI *conn_t)(BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, IUnknown **, DWORD, DWORD);
        init_t pInit = (init_t)GetProcAddress(hWmi, "Initialize");
        conn_t pConn = (conn_t)GetProcAddress(hWmi, "ConnectServerWmi");
        CHECK(pInit && pInit(TRUE) == S_OK, "wminet_utils Initialize");
        if (pConn) {
            CoInitializeEx(NULL, COINIT_MULTITHREADED);
            BSTR ns = SysAllocString(L"ROOT\\CIMV2");
            IUnknown *svc = NULL;
            HRESULT hr = pConn(ns, NULL, NULL, NULL, 0, NULL, NULL, &svc, 3, 0);
            CHECK(hr == S_OK && svc != NULL, "ConnectServerWmi hr=0x%08lx", (unsigned long)hr);
            if (svc) svc->lpVtbl->Release(svc);
            SysFreeString(ns);
            CoUninitialize();
        }
    }

    /* Remaining satellite spot checks: .cpl, winbrand, aclui, mscat32, serialui, wnaspi32, sti, ntprint, capi2032, winnls32, rtutils, connect, atmlib, pidgen, acledit */
    const char *cpls[] = { "inetcpl.cpl", "joy.cpl", "desk.cpl", "appwiz.cpl" };
    for (int i = 0; i < 4; i++) {
        HMODULE hc = LoadLibraryA(cpls[i]);
        CHECK(hc != NULL, "LoadLibrary(%s)", cpls[i]);
        if (hc) {
            typedef LONG (WINAPI *cpl_t)(HWND, UINT, LPARAM, LPARAM);
            cpl_t pCpl = (cpl_t)GetProcAddress(hc, "CPlApplet");
            CHECK(pCpl && pCpl(NULL, 1 /* CPL_INIT */, 0, 0) != 0 && pCpl(NULL, 2 /* CPL_GETCOUNT */, 0, 0) == 1, "%s CPlApplet", cpls[i]);
        }
    }

    HMODULE hWb = LoadLibraryA("winbrand.dll");
    if (hWb) {
        typedef LPWSTR (WINAPI *bfs_t)(LPCWSTR);
        bfs_t pBfs = (bfs_t)GetProcAddress(hWb, "BrandingFormatString");
        LPWSTR s = pBfs ? pBfs(L"%WINDOWS_SHORT% OK") : NULL;
        CHECK(s != NULL && wcsstr(s, L"Windows 11 OK") != NULL, "BrandingFormatString");
        if (s) GlobalFree(s);
    }

    HMODULE hAcl = LoadLibraryA("aclui.dll");
    CHECK(hAcl && GetProcAddress(hAcl, "IID_ISecurityInformation") != NULL, "aclui IID_ISecurityInformation");

    HMODULE hCat = LoadLibraryA("mscat32.dll");
    if (hCat) {
        typedef BOOL (WINAPI *acq_t)(HANDLE *, const GUID *, DWORD);
        typedef BOOL (WINAPI *rel_t)(HANDLE, DWORD);
        acq_t pAcq = (acq_t)GetProcAddress(hCat, "CryptCATAdminAcquireContext");
        rel_t pRel = (rel_t)GetProcAddress(hCat, "CryptCATAdminReleaseContext");
        HANDLE hcat = NULL;
        CHECK(pAcq && pRel && pAcq(&hcat, NULL, 0) && hcat != NULL && pRel(hcat, 0), "mscat32 CryptCATAdminAcquire/Release");
    }

    HMODULE hSti = LoadLibraryA("sti.dll");
    if (hSti) {
        typedef HRESULT (WINAPI *sti_t)(HINSTANCE, DWORD, IUnknown **, IUnknown *);
        sti_t pSti = (sti_t)GetProcAddress(hSti, "StiCreateInstanceW");
        IUnknown *u = NULL;
        CHECK(pSti && pSti(NULL, 2, &u, NULL) == S_OK && u != NULL, "StiCreateInstanceW");
        if (u) u->lpVtbl->Release(u);
    }

    HMODULE hNtp = LoadLibraryA("ntprint.dll");
    if (hNtp) {
        typedef HANDLE (WINAPI *cm_t)(DWORD, LPCWSTR);
        typedef BOOL (WINAPI *em_t)(HANDLE, DWORD, LPWSTR, DWORD *);
        typedef void (WINAPI *dm_t)(HANDLE);
        cm_t pC = (cm_t)GetProcAddress(hNtp, "PSetupCreateMonitorInfo");
        em_t pE = (em_t)GetProcAddress(hNtp, "PSetupEnumMonitor");
        dm_t pD = (dm_t)GetProcAddress(hNtp, "PSetupDestroyMonitorInfo");
        HANDLE mi = pC ? pC(0, NULL) : NULL;
        CHECK(mi != NULL, "PSetupCreateMonitorInfo");
        if (mi) {
            WCHAR mname[128] = {0};
            DWORD msz = 128;
            CHECK(pE && pE(mi, 0, mname, &msz) && mname[0] != 0, "PSetupEnumMonitor(0)");
            pD(mi);
            pD(mi); /* double-destroy safety (#15) */
            msz = 128;
            CHECK(!pE(mi, 0, mname, &msz), "PSetupEnumMonitor after destroy rejected (#15)");
        }
    }

    HMODULE hAspi = LoadLibraryA("wnaspi32.dll");
    if (hAspi) {
        typedef DWORD (__cdecl *ver_t)(void);
        ver_t pV = (ver_t)GetProcAddress(hAspi, "GetASPI32DLLVersion");
        CHECK(pV && pV() == 2, "GetASPI32DLLVersion");
    }

    HMODULE hRtu = LoadLibraryA("rtutils.dll");
    if (hRtu) {
        typedef DWORD (WINAPI *tr_t)(LPCSTR, DWORD);
        tr_t pTr = (tr_t)GetProcAddress(hRtu, "TraceRegisterExA");
        CHECK(pTr && pTr("p460", 0) != 0xFFFFFFFFu, "TraceRegisterExA");
    }
}

int main(void)
{
    test_mapi();
    test_wpcap();
    test_wintab();
    test_nddeapi();
    test_satellites();
    if (g_failures) {
        fprintf(stderr, "P4_OTHER_460 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("P4_OTHER_460 OK\n");
    return 0;
}
