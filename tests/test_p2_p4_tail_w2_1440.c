/*
 * Phase 2 Wave 2J (tests/test_p2_p4_tail_w2_1440.c):
 * Comprehensive dual-arch (x86_64 & i386) regression test covering all 139 newly
 * implemented P4 exports across 6 DLLs:
 *   - wpcap       (48 exports: BPF VM/validate/image/dump, eproto_db, pcap_version,
 *                  dump_hopen/append/file/flush/ftell/ftell64, hopen_offline*,
 *                  open_dead/offline_with_tstamp_precision, createsrcstr, sendqueue*,
 *                  oid_get/set, remoteact_*, ether_aton/hostton/next_etherent, etc.)
 *   - ntprint     (32 exports: ClassInstall32, PSetup* printer device info list,
 *                  INF driver build/select/DriverInfo3/LocalDataField, monitors, ICM)
 *   - cryptext    (22 exports: CryptExtAdd* / CryptExtOpen* A+W with real cert/file + error cases)
 *   - inetcpl.cpl (19 exports: AddInternetPropertySheets*, ClearMyTracksByProcessW,
 *                  GetAddSitesDisplayUrl, ResetIEtoDefaults, dialog launchers + bad-arg checks)
 *   - connect     (12 exports: live connectivity, GUID checks, IsUniqueConnectionName,
 *                  RegisterPageWithPage / UnregisterPagesLink / UnregisterPage)
 *   - acledit     (6 exports: EditAuditInfo/OwnerInfo/PermissionInfo, SedDiscretionary/System/TakeOwnership)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

/* ---- wpcap ABI structs ---- */
struct win_timeval { int32_t tv_sec; int32_t tv_usec; };
struct win_pcap_pkthdr { struct win_timeval ts; uint32_t caplen; uint32_t len; };
struct win_pcap_stat { uint32_t ps_recv, ps_drop, ps_ifdrop, ps_capt, ps_sent, ps_netdrop; };
struct win_bpf_insn { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct win_bpf_program { uint32_t bf_len; struct win_bpf_insn *bf_insns; };
struct win_pcap_samp { int method; int value; };
struct win_pcap_send_queue { uint32_t maxlen; uint32_t len; char *buffer; };
struct win_pcap_etherent { uint8_t addr[6]; char name[122]; };
struct win_eproto { const char *s; uint16_t p; };

/* Concurrent lazy-init worker context (Finding 3 regression test) */
struct RaceCtx {
    void *handle;
    void *(__cdecl *fn_ptr)(void *);
    HANDLE (__cdecl *fn_ev)(void *);
    void *out_ptr;
    HANDLE out_ev;
};

static DWORD WINAPI race_get_worker(LPVOID arg)
{
    struct RaceCtx *c = (struct RaceCtx *)arg;
    if (c->fn_ptr) c->out_ptr = c->fn_ptr(c->handle);
    if (c->fn_ev) c->out_ev = c->fn_ev(c->handle);
    return 0;
}

static void test_wpcap(void)
{
    HMODULE h = LoadLibraryA("wpcap.dll");
    CHECK(h != NULL, "LoadLibrary(wpcap.dll)");
    if (!h) return;

    /* Data exports */
    const struct win_eproto *ep = (const struct win_eproto *)GetProcAddress(h, "eproto_db");
    const char *ver = (const char *)GetProcAddress(h, "pcap_version");
    CHECK(ep != NULL, "eproto_db resolved");
    CHECK(ver != NULL && strlen(ver) > 5, "pcap_version resolved & non-empty");
    if (ep) {
        int found_ip = 0, found_arp = 0;
        for (int i = 0; ep[i].s != NULL && i < 64; i++) {
            if (strcmp(ep[i].s, "ip") == 0 && ep[i].p == 0x0800) found_ip = 1;
            if (strcmp(ep[i].s, "arp") == 0 && ep[i].p == 0x0806) found_arp = 1;
        }
        CHECK(found_ip && found_arp, "eproto_db has ip/0x0800 and arp/0x0806");
    }

    /* BPF helpers */
    typedef uint32_t (__cdecl *bpf_filter_t)(const struct win_bpf_insn *, const uint8_t *, uint32_t, uint32_t);
    typedef int (__cdecl *bpf_validate_t)(const struct win_bpf_insn *, int);
    typedef char *(__cdecl *bpf_image_t)(const struct win_bpf_insn *, int);
    typedef void (__cdecl *bpf_dump_t)(const struct win_bpf_program *, int);
    typedef int (__cdecl *compile_nopcap_t)(int, int, struct win_bpf_program *, const char *, int, uint32_t);
    typedef void (__cdecl *freecode_t)(struct win_bpf_program *);

    bpf_filter_t fn_filter = (bpf_filter_t)GetProcAddress(h, "bpf_filter");
    bpf_validate_t fn_validate = (bpf_validate_t)GetProcAddress(h, "bpf_validate");
    bpf_image_t fn_image = (bpf_image_t)GetProcAddress(h, "bpf_image");
    bpf_dump_t fn_dump = (bpf_dump_t)GetProcAddress(h, "bpf_dump");
    compile_nopcap_t fn_comp_np = (compile_nopcap_t)GetProcAddress(h, "pcap_compile_nopcap");
    freecode_t fn_freecode = (freecode_t)GetProcAddress(h, "pcap_freecode");
    CHECK(fn_filter && fn_validate && fn_image && fn_dump && fn_comp_np && fn_freecode, "BPF exports resolved");

    if (fn_filter && fn_validate && fn_image && fn_dump && fn_comp_np && fn_freecode) {
        struct win_bpf_program prog = {0, NULL};
        CHECK(fn_comp_np(1500, 1 /* DLT_EN10MB */, &prog, "ip", 1, 0) == 0, "pcap_compile_nopcap(ip)");
        CHECK(prog.bf_len >= 3 && prog.bf_insns != NULL, "compiled ip program non-empty");
        CHECK(fn_validate(prog.bf_insns, (int)prog.bf_len) == 1, "bpf_validate accepts compiled program");
        CHECK(fn_validate(NULL, 1) == 0 && fn_validate(prog.bf_insns, 0) == 0, "bpf_validate rejects invalid args");

        /* Invalid program (div by zero, non-RET end) */
        struct win_bpf_insn bad_div[2] = { { 0x34 /* ALU|DIV|K */, 0, 0, 0 }, { 0x06 /* RET|K */, 0, 0, 0 } };
        CHECK(fn_validate(bad_div, 2) == 0, "bpf_validate rejects div-by-zero");
        struct win_bpf_insn bad_end[1] = { { 0x00 /* LD|W|IMM */, 0, 0, 1 } };
        CHECK(fn_validate(bad_end, 1) == 0, "bpf_validate rejects non-RET ending");
        /* Finding 4 regression: upper 8 bits of 16-bit opcode must be rejected */
        struct win_bpf_insn bad_hi[1] = { { 0xFF06 /* garbage high byte + RET|K */, 0, 0, 1500 } };
        CHECK(fn_validate(bad_hi, 1) == 0, "bpf_validate rejects nonzero upper opcode byte");
        uint8_t dummy_pkt[16] = {0};
        CHECK(fn_filter(bad_hi, dummy_pkt, 16, 16) == 0, "bpf_filter rejects nonzero upper opcode byte");

        /* Craft IPv4 Ethernet packet vs ARP packet */
        uint8_t ip_pkt[34]; memset(ip_pkt, 0, sizeof(ip_pkt)); ip_pkt[12] = 0x08; ip_pkt[13] = 0x00;
        uint8_t arp_pkt[34]; memset(arp_pkt, 0, sizeof(arp_pkt)); arp_pkt[12] = 0x08; arp_pkt[13] = 0x06;
        CHECK(fn_filter(prog.bf_insns, ip_pkt, sizeof(ip_pkt), sizeof(ip_pkt)) == 1500, "bpf_filter matches IPv4");
        CHECK(fn_filter(prog.bf_insns, arp_pkt, sizeof(arp_pkt), sizeof(arp_pkt)) == 0, "bpf_filter rejects ARP");
        CHECK(fn_filter(NULL, ip_pkt, sizeof(ip_pkt), sizeof(ip_pkt)) == 0xFFFFFFFFu, "bpf_filter NULL accepts all");

        char *img = fn_image(&prog.bf_insns[0], 0);
        CHECK(img != NULL && strstr(img, "(000)") != NULL, "bpf_image formats insn 0");
        CHECK(fn_image(NULL, 0) == NULL, "bpf_image NULL safe");
        fn_dump(&prog, 0);
        fn_dump(NULL, 0);
        fn_freecode(&prog);
    }

    /* pcap_createsrcstr + pcap_parsesrcstr round-trip */
    typedef int (__cdecl *createsrc_t)(char *, int, const char *, const char *, const char *, char *);
    typedef int (__cdecl *parsesrc_t)(const char *, int *, char *, char *, char *, char *);
    createsrc_t fn_mksrc = (createsrc_t)GetProcAddress(h, "pcap_createsrcstr");
    parsesrc_t fn_psrc = (parsesrc_t)GetProcAddress(h, "pcap_parsesrcstr");
    CHECK(fn_mksrc && fn_psrc, "createsrcstr/parsesrcstr resolved");
    if (fn_mksrc && fn_psrc) {
        char src[512] = {0}, err[256] = {0};
        CHECK(fn_mksrc(src, 3, "10.0.0.1", "2002", "eth0", err) == 0, "pcap_createsrcstr remote");
        CHECK(strcmp(src, "rpcap://10.0.0.1:2002/eth0") == 0, "createsrcstr exact remote string");
        int ty = 0; char rh[256] = {0}, rp[256] = {0}, rn[256] = {0};
        CHECK(fn_psrc(src, &ty, rh, rp, rn, err) == 0 && ty == 3 && strcmp(rh, "10.0.0.1") == 0 && strcmp(rp, "2002") == 0 && strcmp(rn, "eth0") == 0, "parsesrcstr round-trip");
        CHECK(fn_mksrc(src, 1, NULL, NULL, "C:\\cap.pcap", err) == 0 && strcmp(src, "file://C:\\cap.pcap") == 0, "createsrcstr file");
        /* Finding 8 regression: PCAP_SRC_IFLOCAL round-trip */
        CHECK(fn_mksrc(src, 2, NULL, NULL, "eth0", err) == 0 && strcmp(src, "rpcap://eth0") == 0, "createsrcstr local");
        ty = 0; rh[0] = rp[0] = rn[0] = '\0';
        CHECK(fn_psrc(src, &ty, rh, rp, rn, err) == 0 && ty == 2 && strcmp(rn, "eth0") == 0 && rh[0] == '\0', "parsesrcstr round-trip local");
        CHECK(fn_mksrc(NULL, 1, NULL, NULL, "a", err) < 0, "createsrcstr NULL buf fails");
        CHECK(fn_mksrc(src, 99, NULL, NULL, "a", err) < 0, "createsrcstr bad type fails");
    }

    /* Dead handle with nano precision, datalink_ext, val_to_description_or_dlt, modes, OIDs, stats_ex, dump/offline round-trip */
    typedef void *(__cdecl *open_dead_p_t)(int, int, uint32_t);
    typedef void (__cdecl *close_t)(void *);
    typedef int (__cdecl *get_prec_t)(void *);
    typedef int (__cdecl *dlt_ext_t)(void *);
    typedef const char *(__cdecl *dlt_desc_t)(int);
    typedef void *(__cdecl *dump_hopen_t)(void *, intptr_t);
    typedef void *(__cdecl *dump_open_app_t)(void *, const char *);
    typedef void (__cdecl *dump_t)(uint8_t *, const struct win_pcap_pkthdr *, const uint8_t *);
    typedef int (__cdecl *dump_flush_t)(void *);
    typedef int32_t (__cdecl *dump_ftell_t)(void *);
    typedef int64_t (__cdecl *dump_ftell64_t)(void *);
    typedef void *(__cdecl *dump_file_t)(void *);
    typedef void (__cdecl *dump_close_t)(void *);
    typedef void *(__cdecl *open_off_p_t)(const char *, uint32_t, char *);
    typedef void *(__cdecl *hopen_off_t)(intptr_t, char *);
    typedef void *(__cdecl *hopen_off_p_t)(intptr_t, uint32_t, char *);
    typedef int (__cdecl *next_ex_t)(void *, struct win_pcap_pkthdr **, const uint8_t **);
    typedef void *(__cdecl *pcap_file_t)(void *);
    typedef int (__cdecl *pcap_fileno_t)(void *);
    typedef HANDLE (__cdecl *pcap_getevent_t)(void *);
    typedef int (__cdecl *pcap_is_swapped_t)(void *);
    typedef int (__cdecl *pcap_inject_t)(void *, const void *, size_t);
    typedef int (__cdecl *pcap_live_dump_t)(void *, char *, int, int);
    typedef int (__cdecl *pcap_live_dump_ended_t)(void *, int);
    typedef int (__cdecl *oid_get_t)(void *, uint32_t, void *, size_t *);
    typedef int (__cdecl *oid_set_t)(void *, uint32_t, const void *, size_t *);
    typedef void (__cdecl *perror_t)(void *, const char *);
    typedef int (__cdecl *setdir_t)(void *, int);
    typedef int (__cdecl *setmintocopy_t)(void *, int);
    typedef int (__cdecl *setmode_t)(void *, int);
    typedef struct win_pcap_samp *(__cdecl *setsamp_t)(void *);
    typedef int (__cdecl *setubuf_t)(void *, int);
    typedef struct win_pcap_stat *(__cdecl *stats_ex_t)(void *, int *);

    open_dead_p_t fn_dead_p = (open_dead_p_t)GetProcAddress(h, "pcap_open_dead_with_tstamp_precision");
    close_t fn_close = (close_t)GetProcAddress(h, "pcap_close");
    get_prec_t fn_gprec = (get_prec_t)GetProcAddress(h, "pcap_get_tstamp_precision");
    dlt_ext_t fn_dltext = (dlt_ext_t)GetProcAddress(h, "pcap_datalink_ext");
    dlt_desc_t fn_dltdesc = (dlt_desc_t)GetProcAddress(h, "pcap_datalink_val_to_description_or_dlt");
    dump_hopen_t fn_dhopen = (dump_hopen_t)GetProcAddress(h, "pcap_dump_hopen");
    dump_open_app_t fn_dapp = (dump_open_app_t)GetProcAddress(h, "pcap_dump_open_append");
    dump_t fn_dump_pkt = (dump_t)GetProcAddress(h, "pcap_dump");
    dump_flush_t fn_dflush = (dump_flush_t)GetProcAddress(h, "pcap_dump_flush");
    dump_ftell_t fn_dftell = (dump_ftell_t)GetProcAddress(h, "pcap_dump_ftell");
    dump_ftell64_t fn_dftell64 = (dump_ftell64_t)GetProcAddress(h, "pcap_dump_ftell64");
    dump_file_t fn_dfile = (dump_file_t)GetProcAddress(h, "pcap_dump_file");
    dump_close_t fn_dclose = (dump_close_t)GetProcAddress(h, "pcap_dump_close");
    open_off_p_t fn_ooff_p = (open_off_p_t)GetProcAddress(h, "pcap_open_offline_with_tstamp_precision");
    hopen_off_t fn_hoff = (hopen_off_t)GetProcAddress(h, "pcap_hopen_offline");
    hopen_off_p_t fn_hoff_p = (hopen_off_p_t)GetProcAddress(h, "pcap_hopen_offline_with_tstamp_precision");
    next_ex_t fn_nextex = (next_ex_t)GetProcAddress(h, "pcap_next_ex");
    pcap_file_t fn_pfile = (pcap_file_t)GetProcAddress(h, "pcap_file");
    pcap_fileno_t fn_pfileno = (pcap_fileno_t)GetProcAddress(h, "pcap_fileno");
    pcap_getevent_t fn_getev = (pcap_getevent_t)GetProcAddress(h, "pcap_getevent");
    pcap_is_swapped_t fn_swapped = (pcap_is_swapped_t)GetProcAddress(h, "pcap_is_swapped");
    pcap_inject_t fn_inject = (pcap_inject_t)GetProcAddress(h, "pcap_inject");
    pcap_live_dump_t fn_ldump = (pcap_live_dump_t)GetProcAddress(h, "pcap_live_dump");
    pcap_live_dump_ended_t fn_ldump_end = (pcap_live_dump_ended_t)GetProcAddress(h, "pcap_live_dump_ended");
    oid_get_t fn_oid_get = (oid_get_t)GetProcAddress(h, "pcap_oid_get_request");
    oid_set_t fn_oid_set = (oid_set_t)GetProcAddress(h, "pcap_oid_set_request");
    perror_t fn_perror = (perror_t)GetProcAddress(h, "pcap_perror");
    setdir_t fn_setdir = (setdir_t)GetProcAddress(h, "pcap_setdirection");
    setmintocopy_t fn_setmtc = (setmintocopy_t)GetProcAddress(h, "pcap_setmintocopy");
    setmode_t fn_setmode = (setmode_t)GetProcAddress(h, "pcap_setmode");
    setsamp_t fn_setsamp = (setsamp_t)GetProcAddress(h, "pcap_setsampling");
    setubuf_t fn_setubuf = (setubuf_t)GetProcAddress(h, "pcap_setuserbuffer");
    stats_ex_t fn_statsex = (stats_ex_t)GetProcAddress(h, "pcap_stats_ex");

    CHECK(fn_dead_p && fn_close && fn_gprec && fn_dltext && fn_dltdesc, "dead/dlt exports resolved");
    CHECK(fn_dhopen && fn_dapp && fn_dump_pkt && fn_dflush && fn_dftell && fn_dftell64 && fn_dfile && fn_dclose, "dump exports resolved");
    CHECK(fn_ooff_p && fn_hoff && fn_hoff_p && fn_nextex && fn_pfile && fn_pfileno && fn_getev && fn_swapped, "offline exports resolved");
    CHECK(fn_inject && fn_ldump && fn_ldump_end && fn_oid_get && fn_oid_set && fn_perror, "misc wpcap exports resolved");
    CHECK(fn_setdir && fn_setmtc && fn_setmode && fn_setsamp && fn_setubuf && fn_statsex, "config/stats exports resolved");

    CHECK(fn_dead_p(1, 65535, 99) == NULL, "open_dead_with_tstamp_precision rejects bad precision");
    void *dead = fn_dead_p(1 /* DLT_EN10MB */, 65535, 1 /* NANO */);
    CHECK(dead != NULL, "pcap_open_dead_with_tstamp_precision(NANO)");
    if (dead) {
        CHECK(fn_gprec(dead) == 1, "dead handle has NANO precision");
        CHECK(fn_dltext(dead) == 1, "pcap_datalink_ext == 1");
        CHECK(strcmp(fn_dltdesc(1), "Ethernet") == 0, "dlt_val_to_desc_or_dlt known");
        CHECK(strcmp(fn_dltdesc(9876), "DLT 9876") == 0, "dlt_val_to_desc_or_dlt unknown fallback");
        CHECK(fn_setdir(dead, 1) == 0 && fn_setdir(dead, 9) < 0, "pcap_setdirection valid/invalid");
        CHECK(fn_setmtc(dead, 4096) == 0 && fn_setmtc(dead, -1) < 0, "pcap_setmintocopy valid/invalid");
        CHECK(fn_setmode(dead, 1) == 0 && fn_setmode(dead, 9) < 0, "pcap_setmode valid/invalid");
        CHECK(fn_setubuf(dead, 65536) == 0 && fn_setubuf(dead, 0) < 0, "pcap_setuserbuffer valid/invalid");
        struct win_pcap_samp *samp = fn_setsamp(dead);
        CHECK(samp != NULL, "pcap_setsampling non-null");
        if (samp) { samp->method = 1; samp->value = 5; CHECK(fn_setsamp(dead)->value == 5, "sampling struct persists"); }

        uint32_t mtu = 0; size_t oid_len = sizeof(mtu);
        CHECK(fn_oid_get(dead, 0x00010106u, &mtu, &oid_len) == 0 && mtu == 1500 && oid_len == 4, "pcap_oid_get_request MTU=1500");
        uint32_t flt = 0x29u, flt_out = 0; oid_len = 4;
        CHECK(fn_oid_set(dead, 0x0001010Eu, &flt, &oid_len) == 0, "pcap_oid_set_request packet filter");
        CHECK(fn_oid_get(dead, 0x0001010Eu, &flt_out, &oid_len) == 0 && flt_out == 0x29u, "pcap_oid_get_request reflects set");
        CHECK(fn_oid_get(dead, 0xDEADBEEFu, &mtu, &oid_len) < 0, "unknown OID fails");

        int ssz = 0;
        struct win_pcap_stat *st = fn_statsex(dead, &ssz);
        CHECK(st != NULL && ssz == (int)sizeof(struct win_pcap_stat), "pcap_stats_ex returns valid size");
        CHECK(fn_statsex(dead, NULL) == NULL, "pcap_stats_ex NULL size safe");
        CHECK(fn_inject(dead, "abc", 3) < 0, "pcap_inject fails on dead handle");
        CHECK(fn_ldump(dead, "C:\\x.pcap", 1024, 10) < 0, "pcap_live_dump fails cleanly");
        CHECK(fn_ldump_end(dead, 0) == 1, "pcap_live_dump_ended == 1");
        fn_perror(dead, "wpcap-test");

        /* Write pcap via pcap_dump_hopen, append via pcap_dump_open_append, read back via hopen_offline & open_offline_with_tstamp_precision */
        char tmpdir[MAX_PATH] = {0}, cap1[MAX_PATH] = {0};
        GetTempPathA(sizeof(tmpdir), tmpdir);
        snprintf(cap1, sizeof(cap1), "%swpcap_w2_1440.pcap", tmpdir);
        HANDLE hf = CreateFileA(cap1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA for pcap_dump_hopen");
        if (hf != INVALID_HANDLE_VALUE) {
            void *d = fn_dhopen(dead, (intptr_t)hf);
            CHECK(d != NULL, "pcap_dump_hopen succeeded");
            if (d) {
                CHECK(fn_dftell(d) == 24 && fn_dftell64(d) == 24, "ftell/ftell64 == 24 after header");
                CHECK(fn_dfile(d) != NULL, "pcap_dump_file returns guest FILE*");
                uint8_t pkt1[16] = {1,2,3,4,5,6,7,8,9,10,11,12,0x08,0x00,0x45,0x00};
                struct win_pcap_pkthdr hdr = { { 1700000000, 123456000 }, 16, 16 };
                fn_dump_pkt((uint8_t *)d, &hdr, pkt1);
                CHECK(fn_dflush(d) == 0, "pcap_dump_flush");
                CHECK(fn_dftell(d) == 24 + 16 + 16, "ftell == 56 after 1 pkt");
                fn_dclose(d);
            } else {
                CloseHandle(hf);
            }

            /* Append a second packet with pcap_dump_open_append */
            void *d2 = fn_dapp(dead, cap1);
            CHECK(d2 != NULL, "pcap_dump_open_append on existing file");
            if (d2) {
                CHECK(fn_dftell64(d2) == 56, "append positioned at 56");
                uint8_t pkt2[14] = {0xAA,0xBB,0,0,0,0,0,0,0,0,0,0,0x08,0x06};
                struct win_pcap_pkthdr hdr2 = { { 1700000001, 500000000 }, 14, 14 };
                fn_dump_pkt((uint8_t *)d2, &hdr2, pkt2);
                fn_dclose(d2);
            }

            /* Read back via pcap_open_offline_with_tstamp_precision (MICRO downscales nano -> 123456) */
            char err[256] = {0};
            void *off = fn_ooff_p(cap1, 0 /* MICRO */, err);
            CHECK(off != NULL, "pcap_open_offline_with_tstamp_precision(MICRO)");
            if (off) {
                CHECK(fn_swapped(off) == 0, "pcap_is_swapped == 0");
                CHECK(fn_pfile(off) != NULL, "pcap_file returns guest FILE*");
                CHECK(fn_pfileno(off) >= 0, "pcap_fileno >= 0 on offline");
                HANDLE ev = fn_getev(off);
                CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "pcap_getevent signaled for offline");
                CHECK(fn_setdir(off, 1) < 0, "pcap_setdirection fails on savefile");
                struct win_pcap_pkthdr *ph = NULL; const uint8_t *pd = NULL;
                CHECK(fn_nextex(off, &ph, &pd) == 1 && ph && ph->caplen == 16 && ph->ts.tv_usec == 123456, "read pkt 1 with micro precision");
                CHECK(fn_nextex(off, &ph, &pd) == 1 && ph && ph->caplen == 14 && pd[0] == 0xAA, "read appended pkt 2");
                CHECK(fn_nextex(off, &ph, &pd) == -2, "EOF after 2 pkts");
                fn_close(off);
            }

            /* Read back via pcap_hopen_offline_with_tstamp_precision (NANO) and pcap_hopen_offline */
            HANDLE hr1 = CreateFileA(cap1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hr1 != INVALID_HANDLE_VALUE) {
                void *hoff1 = fn_hoff_p((intptr_t)hr1, 1 /* NANO */, err);
                CHECK(hoff1 != NULL, "pcap_hopen_offline_with_tstamp_precision(NANO)");
                if (hoff1) {
                    struct win_pcap_pkthdr *ph = NULL; const uint8_t *pd = NULL;
                    CHECK(fn_nextex(hoff1, &ph, &pd) == 1 && ph && ph->ts.tv_usec == 123456000, "hopen NANO preserves nanoseconds");
                    fn_close(hoff1);
                } else CloseHandle(hr1);
            }
            HANDLE hr2 = CreateFileA(cap1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hr2 != INVALID_HANDLE_VALUE) {
                void *hoff2 = fn_hoff((intptr_t)hr2, err);
                CHECK(hoff2 != NULL, "pcap_hopen_offline");
                if (hoff2) fn_close(hoff2); else CloseHandle(hr2);
            }
            /* Finding 6 regression: pcap_dump_open on NANO handle writes NANO magic, and MICRO append rejects it */
            char cap_nano[MAX_PATH] = {0};
            snprintf(cap_nano, sizeof(cap_nano), "%swpcap_w2_nano_1440.pcap", tmpdir);
            typedef void *(__cdecl *dump_open_t)(void *, const char *);
            dump_open_t fn_dopen = (dump_open_t)GetProcAddress(h, "pcap_dump_open");
            CHECK(fn_dopen != NULL, "pcap_dump_open resolved");
            if (fn_dopen) {
                void *dn = fn_dopen(dead, cap_nano);
                CHECK(dn != NULL, "pcap_dump_open on NANO handle");
                if (dn) {
                    /* Finding 3 regression: concurrent pcap_dump_file returns identical FILE* */
                    struct RaceCtx rc[4]; HANDLE th[4];
                    for (int i = 0; i < 4; i++) {
                        rc[i].handle = dn; rc[i].fn_ptr = fn_dfile; rc[i].fn_ev = NULL; rc[i].out_ptr = NULL; rc[i].out_ev = NULL;
                        th[i] = CreateThread(NULL, 0, race_get_worker, &rc[i], 0, NULL);
                    }
                    WaitForMultipleObjects(4, th, TRUE, 5000);
                    for (int i = 0; i < 4; i++) {
                        CloseHandle(th[i]);
                        CHECK(rc[i].out_ptr != NULL && rc[i].out_ptr == rc[0].out_ptr, "concurrent pcap_dump_file returns single FILE*");
                    }
                    uint8_t npkt[14] = {0};
                    struct win_pcap_pkthdr nhdr = { { 1700000010, 777666555 }, 14, 14 };
                    fn_dump_pkt((uint8_t *)dn, &nhdr, npkt);
                    fn_dclose(dn);
                }
                void *dead_micro = fn_dead_p(1, 65535, 0 /* MICRO */);
                CHECK(dead_micro != NULL, "open MICRO dead handle");
                if (dead_micro) {
                    CHECK(fn_dapp(dead_micro, cap_nano) == NULL, "MICRO dump_open_append rejects NANO file");
                    fn_close(dead_micro);
                }
                void *off_nano = fn_ooff_p(cap_nano, 1 /* NANO */, err);
                CHECK(off_nano != NULL, "open NANO dump offline");
                if (off_nano) {
                    /* Finding 3 regression: concurrent pcap_getevent & pcap_file return identical handles */
                    struct RaceCtx rc[4]; HANDLE th[4];
                    for (int i = 0; i < 4; i++) {
                        rc[i].handle = off_nano; rc[i].fn_ptr = fn_pfile; rc[i].fn_ev = fn_getev; rc[i].out_ptr = NULL; rc[i].out_ev = NULL;
                        th[i] = CreateThread(NULL, 0, race_get_worker, &rc[i], 0, NULL);
                    }
                    WaitForMultipleObjects(4, th, TRUE, 5000);
                    for (int i = 0; i < 4; i++) {
                        CloseHandle(th[i]);
                        CHECK(rc[i].out_ptr != NULL && rc[i].out_ptr == rc[0].out_ptr, "concurrent pcap_file returns single FILE*");
                        CHECK(rc[i].out_ev != NULL && rc[i].out_ev == rc[0].out_ev, "concurrent pcap_getevent returns single HANDLE");
                    }
                    struct win_pcap_pkthdr *ph = NULL; const uint8_t *pd = NULL;
                    CHECK(fn_nextex(off_nano, &ph, &pd) == 1 && ph && ph->ts.tv_usec == 777666555, "NANO dump_open wrote NANO magic & preserved ns");
                    fn_close(off_nano);
                }
                DeleteFileA(cap_nano);
            }

            DeleteFileA(cap1);
        }

        /* Sendqueue alloc / queue / transmit / destroy */
        typedef struct win_pcap_send_queue *(__cdecl *sq_alloc_t)(uint32_t);
        typedef void (__cdecl *sq_destroy_t)(struct win_pcap_send_queue *);
        typedef int (__cdecl *sq_queue_t)(struct win_pcap_send_queue *, const struct win_pcap_pkthdr *, const uint8_t *);
        typedef uint32_t (__cdecl *sq_tx_t)(void *, struct win_pcap_send_queue *, int);
        sq_alloc_t fn_sqa = (sq_alloc_t)GetProcAddress(h, "pcap_sendqueue_alloc");
        sq_destroy_t fn_sqd = (sq_destroy_t)GetProcAddress(h, "pcap_sendqueue_destroy");
        sq_queue_t fn_sqq = (sq_queue_t)GetProcAddress(h, "pcap_sendqueue_queue");
        sq_tx_t fn_sqt = (sq_tx_t)GetProcAddress(h, "pcap_sendqueue_transmit");
        CHECK(fn_sqa && fn_sqd && fn_sqq && fn_sqt, "sendqueue exports resolved");
        if (fn_sqa && fn_sqd && fn_sqq && fn_sqt) {
            CHECK(fn_sqa(0) == NULL, "sendqueue_alloc(0) returns NULL");
            struct win_pcap_send_queue *q = fn_sqa(64);
            CHECK(q != NULL && q->maxlen == 64 && q->len == 0, "sendqueue_alloc(64)");
            if (q) {
                struct win_pcap_pkthdr h1 = { {0, 0}, 8, 8 };
                uint8_t d1[8] = {1,2,3,4,5,6,7,8};
                CHECK(fn_sqq(q, &h1, d1) == 0 && q->len == 24, "sendqueue_queue pkt 1");
                struct win_pcap_pkthdr hbig = { {0, 0}, 60, 60 };
                uint8_t dbig[60] = {0};
                CHECK(fn_sqq(q, &hbig, dbig) < 0, "sendqueue_queue overflow rejected");
                CHECK(fn_sqt(dead, q, 0) == 0, "sendqueue_transmit on dead handle returns 0");
                /* Finding 1 regression: guest-tampered maxlen/buffer/len must not OOB, wrap, or free bad ptr */
                q->maxlen = 0xFFFFFFFFu;
                q->len = 0xFFFFFFF8u;
                q->buffer = (char *)(uintptr_t)0x1234u;
                CHECK(fn_sqq(q, &h1, d1) < 0, "tampered sendqueue_queue rejects overflow safely");
                CHECK(fn_sqt(dead, q, 0) == 0, "tampered sendqueue_transmit handles near-4G len without wrap");
                fn_sqd(q);
            }
        }
        fn_close(dead);
    }

    /* Ether helpers & remoteact */
    typedef uint8_t *(__cdecl *ether_aton_t)(const char *);
    typedef uint8_t *(__cdecl *ether_hostton_t)(const char *);
    typedef struct win_pcap_etherent *(__cdecl *next_etherent_t)(FILE *);
    typedef uintptr_t (__cdecl *rmt_acc_t)(const char *, const char *, const char *, char *, void *, char *);
    typedef uintptr_t (__cdecl *rmt_accex_t)(const char *, const char *, const char *, char *, void *, int, char *);
    typedef int (__cdecl *rmt_list_t)(char *, char, int, char *);
    typedef int (__cdecl *rmt_close_t)(const char *, char *);
    typedef void (__cdecl *rmt_clean_t)(void);

    ether_aton_t fn_eaton = (ether_aton_t)GetProcAddress(h, "pcap_ether_aton");
    ether_hostton_t fn_ehost = (ether_hostton_t)GetProcAddress(h, "pcap_ether_hostton");
    next_etherent_t fn_eent = (next_etherent_t)GetProcAddress(h, "pcap_next_etherent");
    rmt_acc_t fn_racc = (rmt_acc_t)GetProcAddress(h, "pcap_remoteact_accept");
    rmt_accex_t fn_raccex = (rmt_accex_t)GetProcAddress(h, "pcap_remoteact_accept_ex");
    rmt_list_t fn_rlist = (rmt_list_t)GetProcAddress(h, "pcap_remoteact_list");
    rmt_close_t fn_rclose = (rmt_close_t)GetProcAddress(h, "pcap_remoteact_close");
    rmt_clean_t fn_rclean = (rmt_clean_t)GetProcAddress(h, "pcap_remoteact_cleanup");
    CHECK(fn_eaton && fn_ehost && fn_eent && fn_racc && fn_raccex && fn_rlist && fn_rclose && fn_rclean, "ether/remoteact resolved");
    if (fn_eaton && fn_ehost && fn_eent) {
        uint8_t *mac = fn_eaton("aa:bb:cc:1:2:ff");
        CHECK(mac != NULL && mac[0] == 0xAA && mac[3] == 0x01 && mac[5] == 0xFF, "pcap_ether_aton parses MAC");
        if (mac) free(mac);
        CHECK(fn_eaton("not-a-mac") == NULL && fn_eaton(NULL) == NULL, "pcap_ether_aton rejects bad input");
        CHECK(fn_ehost("nonexistent-host-1440") == NULL, "pcap_ether_hostton nonexistent -> NULL");

        char tmpdir[MAX_PATH] = {0}, ethf[MAX_PATH] = {0};
        GetTempPathA(sizeof(tmpdir), tmpdir);
        snprintf(ethf, sizeof(ethf), "%sethers_w2_1440.txt", tmpdir);
        FILE *f = fopen(ethf, "wb");
        if (f) {
            fputs("# comment line\n00:11:22:33:44:55 router.local\n", f);
            fclose(f);
            f = fopen(ethf, "rb");
            if (f) {
                struct win_pcap_etherent *ent = fn_eent(f);
                CHECK(ent != NULL && ent->addr[1] == 0x11 && ent->addr[5] == 0x55 && strcmp(ent->name, "router.local") == 0, "pcap_next_etherent parses file");
                CHECK(fn_eent(f) == NULL, "pcap_next_etherent EOF -> NULL");
                fclose(f);
            }
            DeleteFileA(ethf);
        }
    }
    if (fn_racc && fn_raccex && fn_rlist && fn_rclose && fn_rclean) {
        char err[256] = {0}, hlist[128] = "dirty";
        CHECK(fn_racc("127.0.0.1", "2003", NULL, NULL, NULL, err) == (uintptr_t)-1, "remoteact_accept returns INVALID_SOCKET");
        CHECK(fn_raccex("127.0.0.1", "2003", NULL, NULL, NULL, 1, err) == (uintptr_t)-1, "remoteact_accept_ex returns INVALID_SOCKET");
        CHECK(fn_rlist(hlist, ',', sizeof(hlist), err) == 0 && hlist[0] == '\0', "remoteact_list empty");
        CHECK(fn_rlist(NULL, ',', 10, err) < 0, "remoteact_list NULL buf fails");
        CHECK(fn_rclose("127.0.0.1", err) < 0, "remoteact_close unknown host fails");
        fn_rclean();
    }
    FreeLibrary(h);
}

static void test_ntprint(void)
{
    HMODULE h = LoadLibraryA("ntprint.dll");
    CHECK(h != NULL, "LoadLibrary(ntprint.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *class_inst_t)(DWORD, HANDLE, void *);
    typedef DWORD (WINAPI *this_plat_t)(void);
    typedef HANDLE (WINAPI *create_list_t)(HWND);
    typedef BOOL (WINAPI *destroy_list_t)(HANDLE);
    typedef BOOL (WINAPI *build_drv_t)(HANDLE, LPCWSTR, BOOL);
    typedef BOOL (WINAPI *refresh_t)(HANDLE);
    typedef void *(WINAPI *from_name_t)(HANDLE, LPCWSTR);
    typedef void *(WINAPI *get_sel_t)(HANDLE);
    typedef void (WINAPI *destroy_sel_t)(void *);
    typedef BOOL (WINAPI *presel_t)(HANDLE, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *sel_drv_t)(HANDLE);
    typedef void *(WINAPI *get_di3_t)(void *);
    typedef void (WINAPI *destroy_di3_t)(void *);
    typedef void (WINAPI *free_field_t)(void *);
    typedef BOOL (WINAPI *get_field_t)(void *, DWORD, void *);
    typedef DWORD (WINAPI *get_path_t)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, BOOL, LPWSTR, DWORD);
    typedef HANDLE (WINAPI *create_page_t)(HANDLE, HWND);
    typedef BOOL (WINAPI *sel_btns_t)(HANDLE, DWORD, DWORD);
    typedef BOOL (WINAPI *set_title_t)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *get_inf_t)(HANDLE, LPCWSTR, LPWSTR, DWORD *);
    typedef DWORD (WINAPI *inst_drv_t)(HANDLE, void *, DWORD, LPCWSTR, DWORD, HWND, LPCWSTR);
    typedef BOOL (WINAPI *is_drv_t)(LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL (WINAPI *is_inf_drv_t)(LPCWSTR, void *, DWORD, DWORD);
    typedef BOOL (WINAPI *is_compat_t)(LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL (WINAPI *is_oem_t)(HANDLE, void *);
    typedef BOOL (WINAPI *inst_mon_t)(HWND, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *is_mon_t)(LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *assoc_icm_t)(void *, LPCWSTR);
    typedef BOOL (WINAPI *inst_icm_t)(LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *proc_added_t)(HANDLE, void *, LPCWSTR, HWND);
    typedef void (WINAPI *kill_bad_t)(void);

    class_inst_t fn_ci = (class_inst_t)GetProcAddress(h, "ClassInstall32");
    this_plat_t fn_plat = (this_plat_t)GetProcAddress(h, "PSetupThisPlatform");
    create_list_t fn_cl = (create_list_t)GetProcAddress(h, "PSetupCreatePrinterDeviceInfoList");
    destroy_list_t fn_dl = (destroy_list_t)GetProcAddress(h, "PSetupDestroyPrinterDeviceInfoList");
    build_drv_t fn_build = (build_drv_t)GetProcAddress(h, "PSetupBuildDriversFromPath");
    refresh_t fn_ref = (refresh_t)GetProcAddress(h, "PSetupRefreshDriverList");
    from_name_t fn_fromname = (from_name_t)GetProcAddress(h, "PSetupDriverInfoFromName");
    get_sel_t fn_getsel = (get_sel_t)GetProcAddress(h, "PSetupGetSelectedDriverInfo");
    destroy_sel_t fn_dsel = (destroy_sel_t)GetProcAddress(h, "PSetupDestroySelectedDriverInfo");
    presel_t fn_presel = (presel_t)GetProcAddress(h, "PSetupPreSelectDriver");
    sel_drv_t fn_sel = (sel_drv_t)GetProcAddress(h, "PSetupSelectDriver");
    get_di3_t fn_gdi3 = (get_di3_t)GetProcAddress(h, "PSetupGetDriverInfo3");
    destroy_di3_t fn_ddi3 = (destroy_di3_t)GetProcAddress(h, "PSetupDestroyDriverInfo3");
    free_field_t fn_ffield = (free_field_t)GetProcAddress(h, "PSetupFreeDrvField");
    get_field_t fn_gfield = (get_field_t)GetProcAddress(h, "PSetupGetLocalDataField");
    get_path_t fn_gpath = (get_path_t)GetProcAddress(h, "PSetupGetPathToSearch");
    create_page_t fn_cpage = (create_page_t)GetProcAddress(h, "PSetupCreateDrvSetupPage");
    sel_btns_t fn_btns = (sel_btns_t)GetProcAddress(h, "PSetupSelectDeviceButtons");
    set_title_t fn_title = (set_title_t)GetProcAddress(h, "PSetupSetSelectDevTitleAndInstructions");
    get_inf_t fn_ginf = (get_inf_t)GetProcAddress(h, "PSetupGetDriverInfForPrinter");
    inst_drv_t fn_idrv = (inst_drv_t)GetProcAddress(h, "PSetupInstallPrinterDriver");
    inst_drv_t fn_idrv_web = (inst_drv_t)GetProcAddress(h, "PSetupInstallPrinterDriverFromTheWeb");
    is_drv_t fn_isdrv = (is_drv_t)GetProcAddress(h, "PSetupIsDriverInstalled");
    is_inf_drv_t fn_isinf = (is_inf_drv_t)GetProcAddress(h, "PSetupIsTheDriverFoundInInfInstalled");
    is_compat_t fn_compat = (is_compat_t)GetProcAddress(h, "PSetupIsCompatibleDriver");
    is_oem_t fn_oem = (is_oem_t)GetProcAddress(h, "PSetupIsOemDriver");
    inst_mon_t fn_imon = (inst_mon_t)GetProcAddress(h, "PSetupInstallMonitor");
    is_mon_t fn_ismon = (is_mon_t)GetProcAddress(h, "PSetupIsMonitorInstalled");
    assoc_icm_t fn_aicm = (assoc_icm_t)GetProcAddress(h, "PSetupAssociateICMProfiles");
    inst_icm_t fn_iicm = (inst_icm_t)GetProcAddress(h, "PSetupInstallICMProfiles");
    proc_added_t fn_added = (proc_added_t)GetProcAddress(h, "PSetupProcessPrinterAdded");
    kill_bad_t fn_kill = (kill_bad_t)GetProcAddress(h, "PSetupKillBadUserConnections");

    CHECK(fn_ci && fn_plat && fn_cl && fn_dl && fn_build && fn_ref && fn_fromname && fn_getsel &&
          fn_dsel && fn_presel && fn_sel && fn_gdi3 && fn_ddi3 && fn_ffield && fn_gfield && fn_gpath &&
          fn_cpage && fn_btns && fn_title && fn_ginf && fn_idrv && fn_idrv_web && fn_isdrv && fn_isinf &&
          fn_compat && fn_oem && fn_imon && fn_ismon && fn_aicm && fn_iicm && fn_added && fn_kill,
          "all 32 ntprint exports resolved");

    DWORD plat = fn_plat();
#ifdef _WIN64
    CHECK(plat == 6, "PSetupThisPlatform == 6 (AMD64)");
#else
    CHECK(plat == 1, "PSetupThisPlatform == 1 (X86)");
#endif

    HANDLE dev = fn_cl(NULL);
    CHECK(dev != NULL, "PSetupCreatePrinterDeviceInfoList");
    CHECK(fn_ci(1, dev, NULL) == 0xE000020Eu, "ClassInstall32 returns ERROR_DI_DO_DEFAULT");
    CHECK(fn_ci(1, NULL, NULL) == ERROR_INVALID_PARAMETER, "ClassInstall32 rejects NULL devinfo");

    CHECK(fn_build(dev, NULL, FALSE) == TRUE, "PSetupBuildDriversFromPath(NULL)");
    CHECK(fn_ref(dev) == TRUE, "PSetupRefreshDriverList");
    CHECK(fn_sel(dev) == TRUE, "PSetupSelectDriver");
    void *sel = fn_getsel(dev);
    CHECK(sel != NULL, "PSetupGetSelectedDriverInfo");
    CHECK(fn_oem(dev, sel) == FALSE, "inbox driver is not OEM");

    void *di3 = fn_gdi3(sel);
    CHECK(di3 != NULL, "PSetupGetDriverInfo3");
    fn_ddi3(di3);

    struct { DWORD dwType; LPWSTR pszData; } field = {0, NULL};
    CHECK(fn_gfield(sel, 0, &field) == TRUE && field.pszData != NULL && field.pszData[0] != 0, "PSetupGetLocalDataField");
    fn_ffield(field.pszData);

    WCHAR pbuf[260] = {0};
    CHECK(fn_gpath(NULL, L"Title", L"Disk", L"ntprint.inf", FALSE, pbuf, 260) == ERROR_SUCCESS && pbuf[0] != 0, "PSetupGetPathToSearch");
    CHECK(fn_gpath(NULL, NULL, NULL, NULL, FALSE, pbuf, 2) == ERROR_INSUFFICIENT_BUFFER, "PSetupGetPathToSearch small buf");

    CHECK(fn_btns(dev, 1, 0) == TRUE, "PSetupSelectDeviceButtons");
    CHECK(fn_title(dev, L"Select Printer", L"Sub", L"Pick one") == TRUE, "PSetupSetSelectDevTitleAndInstructions");

    DWORD inf_cch = 0;
    CHECK(fn_ginf(dev, L"Generic / Text Only", NULL, &inf_cch) == FALSE && inf_cch > 5, "PSetupGetDriverInfForPrinter size query");
    WCHAR inf_buf[260] = {0};
    CHECK(fn_ginf(dev, L"Generic / Text Only", inf_buf, &inf_cch) == TRUE && inf_buf[0] != 0, "PSetupGetDriverInfForPrinter copy");

    HANDLE page = fn_cpage(dev, NULL);
    CHECK(page != NULL, "PSetupCreateDrvSetupPage");
    if (page) {
        HMODULE hcc = LoadLibraryA("comctl32.dll");
        if (hcc) {
            typedef BOOL (WINAPI *dpsp_t)(HANDLE);
            dpsp_t fn_dpsp = (dpsp_t)GetProcAddress(hcc, "DestroyPropertySheetPage");
            if (fn_dpsp) fn_dpsp(page);
            FreeLibrary(hcc);
        }
    }

    CHECK(fn_idrv(dev, sel, plat, NULL, 0, NULL, NULL) == ERROR_SUCCESS, "PSetupInstallPrinterDriver");
    CHECK(fn_isinf(NULL, sel, plat, 3) == TRUE, "PSetupIsTheDriverFoundInInfInstalled == TRUE after install");
    CHECK(fn_idrv_web(dev, sel, plat, NULL, 0, NULL, NULL) == ERROR_SUCCESS, "PSetupInstallPrinterDriverFromTheWeb");
    CHECK(fn_compat(NULL, L"Generic / Text Only", plat, 3) == TRUE, "PSetupIsCompatibleDriver matches arch");
    CHECK(fn_compat(NULL, L"Generic / Text Only", 99, 3) == FALSE, "PSetupIsCompatibleDriver rejects bad arch");

    CHECK(fn_ismon(NULL, L"Local Port") == TRUE, "Local Port monitor installed");
    CHECK(fn_ismon(NULL, L"CustomMon1440") == FALSE, "CustomMon1440 not installed yet");
    CHECK(fn_imon(NULL, NULL, L"CustomMon1440") == TRUE, "PSetupInstallMonitor");
    CHECK(fn_ismon(NULL, L"CustomMon1440") == TRUE, "CustomMon1440 installed after PSetupInstallMonitor");

    CHECK(fn_aicm(L"srgb.icm", L"MyPrinter") == TRUE, "PSetupAssociateICMProfiles");
    CHECK(fn_iicm(NULL, L"C:\\srgb.icm") == TRUE, "PSetupInstallICMProfiles");
    CHECK(fn_added(dev, sel, L"MyPrinter", NULL) == TRUE, "PSetupProcessPrinterAdded");
    fn_kill();

    /* Also exercise PSetupPreSelectDriver + PSetupDriverInfoFromName + custom OEM INF */
    WCHAR tmpw[MAX_PATH] = {0}, infw[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpw);
    swprintf(infw, MAX_PATH, L"%sp4_w2_oem_1440.inf", tmpw);
    FILE *fi = _wfopen(infw, L"wb");
    if (fi) {
        fputs("[Version]\nSignature=\"$Windows NT$\"\n[Acme]\n\"Acme Laser 1440\" = ACME_DRV\n", fi);
        fclose(fi);
        CHECK(fn_build(dev, infw, TRUE) == TRUE, "PSetupBuildDriversFromPath parses custom INF");
        CHECK(fn_presel(dev, L"Acme", L"Acme Laser 1440") == TRUE, "PSetupPreSelectDriver finds INF model");
        void *oem_si = fn_fromname(dev, L"Acme Laser 1440");
        CHECK(oem_si != NULL, "PSetupDriverInfoFromName finds INF model");
        if (oem_si) {
            CHECK(fn_oem(dev, oem_si) == TRUE, "PSetupIsOemDriver == TRUE for OEM INF");
            fn_dsel(oem_si);
        }
        DeleteFileW(infw);
    }

    /* Finding 5 regression: guest-mutated NtPrintSelectedDrvInfo string pointers must not crash under lock or on destroy */
    void *sel_tamper = fn_getsel(dev);
    CHECK(sel_tamper != NULL, "PSetupGetSelectedDriverInfo for tamper test");
    if (sel_tamper) {
        struct { DWORD cbSize; LPWSTR pszModelName; LPWSTR pszInfName; LPWSTR pszDriverSection; } *si_view = (void *)sel_tamper;
        si_view->pszModelName = (LPWSTR)(uintptr_t)0x1234u;
        si_view->pszInfName = (LPWSTR)(uintptr_t)0x5678u;
        void *di3_t = fn_gdi3(sel_tamper);
        CHECK(di3_t != NULL, "PSetupGetDriverInfo3 uses host metadata on tampered si");
        if (di3_t) {
            /* Also tamper DRIVER_INFO_3W::pName before destroy */
            struct { DWORD ver; LPWSTR pName; } *d3_view = (void *)di3_t;
            d3_view->pName = (LPWSTR)(uintptr_t)0x9ABCu;
            fn_ddi3(di3_t);
        }
        struct { DWORD dwType; LPWSTR pszData; } ft = {0, NULL};
        CHECK(fn_gfield(sel_tamper, 0, &ft) == TRUE && ft.pszData != NULL && ft.pszData[0] != 0, "PSetupGetLocalDataField safe on tampered si");
        if (ft.pszData) fn_ffield(ft.pszData);
        CHECK(fn_idrv(dev, sel_tamper, plat, NULL, 0, NULL, NULL) == ERROR_SUCCESS, "PSetupInstallPrinterDriver safe on tampered si");
        CHECK(fn_isinf(NULL, sel_tamper, plat, 3) == TRUE, "PSetupIsTheDriverFoundInInfInstalled safe on tampered si");
        fn_dsel(sel_tamper);
    }

    fn_dsel(sel);
    CHECK(fn_dl(dev) == TRUE, "PSetupDestroyPrinterDeviceInfoList");
    CHECK(fn_dl(dev) == FALSE, "double destroy rejected");
    CHECK(fn_isdrv(NULL, NULL, plat, 3) == FALSE, "PSetupIsDriverInstalled NULL fails");
    FreeLibrary(h);
}

static void test_cryptext(void)
{
    HMODULE h = LoadLibraryA("cryptext.dll");
    CHECK(h != NULL, "LoadLibrary(cryptext.dll)");
    if (!h) return;

    const char *a_names[] = {
        "CryptExtAddCER", "CryptExtAddCRL", "CryptExtAddCTL", "CryptExtAddP7R", "CryptExtAddSPC",
        "CryptExtOpenCAT", "CryptExtOpenCRL", "CryptExtOpenCTL", "CryptExtOpenP7R", "CryptExtOpenPKCS7", "CryptExtOpenSTR"
    };
    const char *w_names[] = {
        "CryptExtAddCERW", "CryptExtAddCRLW", "CryptExtAddCTLW", "CryptExtAddP7RW", "CryptExtAddSPCW",
        "CryptExtOpenCATW", "CryptExtOpenCRLW", "CryptExtOpenCTLW", "CryptExtOpenP7RW", "CryptExtOpenPKCS7W", "CryptExtOpenSTRW"
    };
    typedef HRESULT (WINAPI *ext_a_t)(HWND, HINSTANCE, LPCSTR, int);
    typedef HRESULT (WINAPI *ext_w_t)(HWND, HINSTANCE, LPCWSTR, int);

    for (size_t i = 0; i < sizeof(a_names) / sizeof(a_names[0]); i++) {
        ext_a_t fa = (ext_a_t)GetProcAddress(h, a_names[i]);
        ext_w_t fw = (ext_w_t)GetProcAddress(h, w_names[i]);
        CHECK(fa != NULL && fw != NULL, a_names[i]);
        if (fa) {
            CHECK(fa(NULL, NULL, NULL, SW_SHOW) == E_INVALIDARG, "cryptext A NULL -> E_INVALIDARG");
            CHECK(fa(NULL, NULL, "", SW_SHOW) == E_INVALIDARG, "cryptext A empty -> E_INVALIDARG");
            CHECK(FAILED(fa(NULL, NULL, "C:\\no_such_file_1440.cer", SW_SHOW)), "cryptext A nonexistent fails");
        }
        if (fw) {
            CHECK(fw(NULL, NULL, NULL, SW_SHOW) == E_INVALIDARG, "cryptext W NULL -> E_INVALIDARG");
            CHECK(FAILED(fw(NULL, NULL, L"C:\\no_such_file_1440.cer", SW_SHOW)), "cryptext W nonexistent fails");
        }
    }

    /* Verify CryptExtOpenCATW succeeds on an existing file, and Finding 7: CryptExtOpenCRLW preserves CRYPT_E_* */
    WCHAR tmpw[MAX_PATH] = {0}, catw[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpw);
    swprintf(catw, MAX_PATH, L"%stest_w2_1440.cat", tmpw);
    FILE *fc = _wfopen(catw, L"wb");
    if (fc) {
        fputs("not-a-valid-crl-binary-payload", fc);
        fclose(fc);
        ext_w_t fcat = (ext_w_t)GetProcAddress(h, "CryptExtOpenCATW");
        CHECK(fcat && SUCCEEDED(fcat(NULL, NULL, catw, SW_SHOW)), "CryptExtOpenCATW on existing file");
        ext_w_t fcrl = (ext_w_t)GetProcAddress(h, "CryptExtOpenCRLW");
        HRESULT hrcrl = fcrl ? fcrl(NULL, NULL, catw, SW_SHOW) : S_OK;
        CHECK(FAILED(hrcrl) && (((uint32_t)hrcrl & 0xFFFF0000u) == 0x80090000u), "CryptExtOpenCRLW preserves 0x8009xxxx CRYPT_E_* HRESULT");
        DeleteFileW(catw);
    }
    FreeLibrary(h);
}

static int g_pages_added = 0;
static BOOL WINAPI test_add_page_cb(HANDLE hPage, LPARAM lParam)
{
    g_pages_added++;
    /* Finding 2 regression: invoke Win32 syscalls inside guest callback (tests tt::AppCall nesting) */
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(&g_pages_added, &mbi, sizeof(mbi)) == sizeof(mbi), "syscall inside AddInternetPropertySheets callback");
    Sleep(0);
    CHECK(hPage != NULL && lParam == 0x1440, "AddInternetPropertySheets callback args valid");
    /* Return FALSE so AddInternetPropertySheetsEx destroys the page and stops cleanly */
    return FALSE;
}

static void test_inetcpl(void)
{
    HMODULE h = LoadLibraryA("inetcpl.cpl");
    CHECK(h != NULL, "LoadLibrary(inetcpl.cpl)");
    if (!h) return;

    typedef BOOL (WINAPI *add_ps_t)(BOOL (WINAPI *)(HANDLE, LPARAM), LPARAM);
    typedef BOOL (WINAPI *add_psex_t)(BOOL (WINAPI *)(HANDLE, LPARAM), LPARAM, DWORD);
    typedef void (WINAPI *rundll_w_t)(HWND, HINSTANCE, LPCWSTR, int);
    typedef void (WINAPI *rundll_a_t)(HWND, HINSTANCE, LPCSTR, int);
    typedef HRESULT (WINAPI *get_url_t)(LPCWSTR, LPWSTR, DWORD *);
    typedef INT_PTR (WINAPI *dlg1_t)(HWND);
    typedef BOOL (WINAPI *launch1_t)(HWND);
    typedef BOOL (WINAPI *launch2_t)(HWND, DWORD);
    typedef BOOL (WINAPI *launch3_t)(HWND, DWORD, DWORD);
    typedef INT_PTR (WINAPI *fonts2_t)(HWND, LPCSTR);
    typedef INT_PTR (WINAPI *fonts3_t)(HWND, LPCSTR, DWORD);

    add_ps_t fn_aps = (add_ps_t)GetProcAddress(h, "AddInternetPropertySheets");
    add_psex_t fn_apsex = (add_psex_t)GetProcAddress(h, "AddInternetPropertySheetsEx");
    rundll_w_t fn_clear = (rundll_w_t)GetProcAddress(h, "ClearMyTracksByProcessW");
    dlg1_t fn_dpop = (dlg1_t)GetProcAddress(h, "DisplayPopupWindowManagementDialog");
    get_url_t fn_gurl = (get_url_t)GetProcAddress(h, "GetAddSitesDisplayUrl");
    launch2_t fn_imp = (launch2_t)GetProcAddress(h, "ImportExportPFX");
    launch2_t fn_ladd = (launch2_t)GetProcAddress(h, "LaunchAddSitesDialog");
    launch1_t fn_lpriv = (launch1_t)GetProcAddress(h, "LaunchPerSitePrivacyActionDialog");
    launch1_t fn_lpop = (launch1_t)GetProcAddress(h, "LaunchPopupWindowManagementDialog");
    launch2_t fn_lsec = (launch2_t)GetProcAddress(h, "LaunchSecurityDialog");
    launch3_t fn_lsecex = (launch3_t)GetProcAddress(h, "LaunchSecurityDialogEx");
    fonts2_t fn_fnt = (fonts2_t)GetProcAddress(h, "OpenFontsDialog");
    fonts3_t fn_fntex = (fonts3_t)GetProcAddress(h, "OpenFontsDialogEx");
    dlg1_t fn_olang = (dlg1_t)GetProcAddress(h, "OpenLanguageDialog");
    rundll_w_t fn_reset = (rundll_w_t)GetProcAddress(h, "ResetIEtoDefaults");
    rundll_w_t fn_sdbh = (rundll_w_t)GetProcAddress(h, "ShowDeleteBrowsingHistoryDialog");
    launch1_t fn_sfeed = (launch1_t)GetProcAddress(h, "ShowFeedOptionsDialog");
    dlg1_t fn_slang = (dlg1_t)GetProcAddress(h, "ShowLanguageDialog");
    rundll_a_t fn_scert = (rundll_a_t)GetProcAddress(h, "SiteCert_RunFromCmdLine");

    CHECK(fn_aps && fn_apsex && fn_clear && fn_dpop && fn_gurl && fn_imp && fn_ladd && fn_lpriv &&
          fn_lpop && fn_lsec && fn_lsecex && fn_fnt && fn_fntex && fn_olang && fn_reset &&
          fn_sdbh && fn_sfeed && fn_slang && fn_scert, "all 19 inetcpl.cpl exports resolved");

    g_pages_added = 0;
    CHECK(fn_aps(test_add_page_cb, 0x1440) == TRUE && g_pages_added == 1, "AddInternetPropertySheets invokes callback");
    CHECK(fn_apsex(NULL, 0, 0) == FALSE, "AddInternetPropertySheetsEx NULL callback rejected");

    WCHAR ubuf[128] = {0};
    DWORD ulen = 128;
    CHECK(fn_gurl(L"  HTTPS://Example.COM:8443/path?q=1#frag  ", ubuf, &ulen) == S_OK, "GetAddSitesDisplayUrl formats URL");
    CHECK(wcscmp(ubuf, L"https://example.com:8443") == 0 && ulen == 24, "GetAddSitesDisplayUrl exact canonical output");
    DWORD small_sz = 4;
    CHECK(fn_gurl(L"https://example.com/a", ubuf, &small_sz) == (HRESULT)0x8007007Au && small_sz == 20, "GetAddSitesDisplayUrl small buffer");
    CHECK(fn_gurl(NULL, ubuf, &ulen) == E_INVALIDARG, "GetAddSitesDisplayUrl NULL rejected");

    fn_clear(NULL, NULL, L"8", SW_HIDE);
    fn_reset(NULL, NULL, NULL, SW_HIDE);
    fn_sdbh(NULL, NULL, L"2", SW_HIDE);
    fn_scert(NULL, NULL, "", SW_HIDE);

    CHECK(fn_dpop(NULL) == IDCANCEL, "DisplayPopupWindowManagementDialog");
    CHECK(fn_lpop(NULL) == FALSE, "LaunchPopupWindowManagementDialog");
    CHECK(fn_imp(NULL, FALSE) == FALSE, "ImportExportPFX");
    CHECK(fn_ladd(NULL, 2) == FALSE && fn_ladd(NULL, 99) == FALSE, "LaunchAddSitesDialog valid/invalid zone");
    CHECK(fn_lpriv(NULL) == FALSE, "LaunchPerSitePrivacyActionDialog");
    CHECK(fn_lsec(NULL, 3) == FALSE && fn_lsecex(NULL, 3, 0) == FALSE, "LaunchSecurityDialog*");
    CHECK(fn_fnt(NULL, NULL) == IDCANCEL && fn_fntex(NULL, NULL, 0) == IDCANCEL, "OpenFontsDialog*");
    CHECK(fn_olang(NULL) == IDCANCEL && fn_slang(NULL) == IDCANCEL, "Open/ShowLanguageDialog");
    CHECK(fn_sfeed(NULL) == FALSE, "ShowFeedOptionsDialog");
    FreeLibrary(h);
}

static void test_connect(void)
{
    HMODULE h = LoadLibraryA("connect.dll");
    CHECK(h != NULL, "LoadLibrary(connect.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *add_opt_t)(HWND, void *, DWORD);
    typedef HRESULT (WINAPI *wiz6_t)(HWND, DWORD, DWORD, DWORD, HANDLE, LPCWSTR);
    typedef HRESULT (WINAPI *hr0_t)(void);
    typedef HRESULT (WINAPI *hr_guid_t)(const GUID *, BOOL *);
    typedef BOOL (WINAPI *uniq_t)(LPCWSTR);
    typedef HRESULT (WINAPI *reg_page_t)(const GUID *, const GUID *, LPCWSTR, LPCWSTR, DWORD, DWORD, LPCWSTR);
    typedef HRESULT (WINAPI *unreg_page_t)(const GUID *, BOOL);
    typedef HRESULT (WINAPI *unreg_link_t)(const GUID *, const GUID *);

    add_opt_t fn_aopt = (add_opt_t)GetProcAddress(h, "AddConnectionOptionListEntries");
    wiz6_t fn_cvpn = (wiz6_t)GetProcAddress(h, "CreateVPNConnection");
    wiz6_t fn_ginet = (wiz6_t)GetProcAddress(h, "GetInternetConnected");
    wiz6_t fn_gnet = (wiz6_t)GetProcAddress(h, "GetNetworkConnected");
    wiz6_t fn_gvpn = (wiz6_t)GetProcAddress(h, "GetVPNConnected");
    hr0_t fn_hri = (hr0_t)GetProcAddress(h, "HrIsInternetConnected");
    hr_guid_t fn_hrig = (hr_guid_t)GetProcAddress(h, "HrIsInternetConnectedGUID");
    hr_guid_t fn_ig = (hr_guid_t)GetProcAddress(h, "IsInternetConnectedGUID");
    uniq_t fn_uniq = (uniq_t)GetProcAddress(h, "IsUniqueConnectionName");
    reg_page_t fn_reg = (reg_page_t)GetProcAddress(h, "RegisterPageWithPage");
    unreg_page_t fn_unreg = (unreg_page_t)GetProcAddress(h, "UnregisterPage");
    unreg_link_t fn_unlink = (unreg_link_t)GetProcAddress(h, "UnregisterPagesLink");

    CHECK(fn_aopt && fn_cvpn && fn_ginet && fn_gnet && fn_gvpn && fn_hri && fn_hrig &&
          fn_ig && fn_uniq && fn_reg && fn_unreg && fn_unlink, "all 12 connect exports resolved");

    DWORD dummy_opt = 1;
    CHECK(fn_aopt(NULL, &dummy_opt, 0) == S_OK && fn_aopt(NULL, NULL, 0) == E_INVALIDARG, "AddConnectionOptionListEntries");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(fn_cvpn(NULL, 0, 1, 0, ev, L"-HideFinishPage") == (HRESULT)0x800704C7u, "CreateVPNConnection async");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "CreateVPNConnection signaled async event");
    CloseHandle(ev);
    CHECK(fn_cvpn(NULL, 0, 9, 0, NULL, NULL) == E_INVALIDARG, "CreateVPNConnection rejects invalid context flags");

    HRESULT hi = fn_hri();
    CHECK(hi == S_OK || hi == S_FALSE, "HrIsInternetConnected returns S_OK/S_FALSE");
    CHECK(fn_ginet(NULL, 0, 0, 0, NULL, NULL) == hi, "GetInternetConnected consistent with HrIsInternetConnected");
    HRESULT hn = fn_gnet(NULL, 0, 0, 0, NULL, NULL);
    CHECK(hn == S_OK || hn == S_FALSE, "GetNetworkConnected returns S_OK/S_FALSE");
    HRESULT hv = fn_gvpn(NULL, 0, 0, 0, NULL, NULL);
    CHECK(hv == S_OK || hv == S_FALSE, "GetVPNConnected returns S_OK/S_FALSE");

    GUID zero_g = {0};
    GUID nz_g = { 0x12345678, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    BOOL bc = TRUE;
    CHECK(fn_hrig(&zero_g, &bc) == S_FALSE && bc == FALSE, "HrIsInternetConnectedGUID(zero) == S_FALSE");
    CHECK(fn_ig(&nz_g, &bc) == hi, "IsInternetConnectedGUID(nonzero) matches internet state");
    CHECK(fn_hrig(NULL, NULL) == E_INVALIDARG, "HrIsInternetConnectedGUID(NULL) == E_INVALIDARG");
    /* Finding 9 regression: unwritable non-NULL pbConnected returns E_POINTER */
    CHECK(fn_hrig(&nz_g, (BOOL *)(uintptr_t)0x1000u) == E_POINTER, "HrIsInternetConnectedGUID unwritable pbConnected -> E_POINTER");
    CHECK(fn_ig(&nz_g, (BOOL *)(uintptr_t)0x1000u) == E_POINTER, "IsInternetConnectedGUID unwritable pbConnected -> E_POINTER");

    CHECK(fn_uniq(L"UniqueConn_1440_Test") == TRUE, "IsUniqueConnectionName unique");
    CHECK(fn_uniq(L"lo") == FALSE, "IsUniqueConnectionName detects existing lo interface");
    CHECK(fn_uniq(NULL) == FALSE, "IsUniqueConnectionName NULL fails");

    GUID p1 = { 0xAAAA0001, 1, 2, {1,2,3,4,5,6,7,8} };
    GUID c1 = { 0xBBBB0001, 1, 2, {1,2,3,4,5,6,7,8} };
    GUID c2 = { 0xBBBB0002, 1, 2, {1,2,3,4,5,6,7,8} };
    CHECK(fn_reg(&p1, &c1, L"C:\\page1.dll", L"Page 1", 0, 0, NULL) == S_OK, "RegisterPageWithPage p1->c1");
    CHECK(fn_reg(&p1, &c2, L"C:\\page2.dll", L"Page 2", 0, 0, NULL) == S_OK, "RegisterPageWithPage p1->c2");
    CHECK(fn_reg(NULL, &c1, L"x", NULL, 0, 0, NULL) == E_INVALIDARG, "RegisterPageWithPage NULL parent rejected");
    CHECK(fn_unlink(&p1, &c1) == S_OK, "UnregisterPagesLink removes p1->c1");
    CHECK(fn_unlink(&p1, &c1) == S_FALSE, "UnregisterPagesLink second call returns S_FALSE");
    CHECK(fn_unreg(&c2, FALSE) == S_OK, "UnregisterPage removes c2");
    CHECK(fn_unreg(&c2, FALSE) == S_FALSE, "UnregisterPage second call returns S_FALSE");
    FreeLibrary(h);
}

static void test_acledit(void)
{
    HMODULE h = LoadLibraryA("acledit.dll");
    CHECK(h != NULL, "LoadLibrary(acledit.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *edit1_t)(HWND);
    typedef DWORD (WINAPI *sed_dacl_t)(HWND, HINSTANCE, LPWSTR, void *, void *, LPWSTR, void *, ULONG_PTR, void *, BOOL, BOOL, DWORD *, DWORD);
    typedef DWORD (WINAPI *sed_sacl_t)(HWND, HINSTANCE, LPWSTR, void *, void *, LPWSTR, void *, ULONG_PTR, void *, BOOL, DWORD *, DWORD);
    typedef DWORD (WINAPI *sed_own_t)(HWND, HINSTANCE, LPWSTR, LPWSTR, LPWSTR, UINT, void *, ULONG_PTR, void *, BOOL, BOOL, DWORD *, void *, DWORD);

    edit1_t fn_ea = (edit1_t)GetProcAddress(h, "EditAuditInfo");
    edit1_t fn_eo = (edit1_t)GetProcAddress(h, "EditOwnerInfo");
    edit1_t fn_ep = (edit1_t)GetProcAddress(h, "EditPermissionInfo");
    sed_dacl_t fn_sd = (sed_dacl_t)GetProcAddress(h, "SedDiscretionaryAclEditor");
    sed_sacl_t fn_ss = (sed_sacl_t)GetProcAddress(h, "SedSystemAclEditor");
    sed_own_t fn_so = (sed_own_t)GetProcAddress(h, "SedTakeOwnership");

    CHECK(fn_ea && fn_eo && fn_ep && fn_sd && fn_ss && fn_so, "all 6 acledit exports resolved");
    CHECK(fn_ea(NULL) == ERROR_CANCELLED, "EditAuditInfo(NULL)");
    CHECK(fn_eo(NULL) == ERROR_CANCELLED, "EditOwnerInfo(NULL)");
    CHECK(fn_ep(NULL) == ERROR_CANCELLED, "EditPermissionInfo(NULL)");

    DWORD st = 0;
    CHECK(fn_sd(NULL, NULL, NULL, NULL, NULL, L"C:\\test", NULL, 0, NULL, FALSE, FALSE, &st, 0) == ERROR_SUCCESS && st == 2,
          "SedDiscretionaryAclEditor returns NOT_MODIFIED");
    CHECK(fn_sd(NULL, NULL, NULL, NULL, NULL, L"C:\\test", NULL, 0, NULL, FALSE, FALSE, NULL, 0) == ERROR_INVALID_PARAMETER,
          "SedDiscretionaryAclEditor rejects NULL status");

    st = 0;
    CHECK(fn_ss(NULL, NULL, NULL, NULL, NULL, L"C:\\test", NULL, 0, NULL, FALSE, &st, 0) == ERROR_SUCCESS && st == 2,
          "SedSystemAclEditor returns NOT_MODIFIED");
    CHECK(fn_ss(NULL, NULL, NULL, NULL, NULL, L"C:\\test", NULL, 0, NULL, FALSE, NULL, 0) == ERROR_INVALID_PARAMETER,
          "SedSystemAclEditor rejects NULL status");

    st = 0;
    CHECK(fn_so(NULL, NULL, NULL, L"File", L"C:\\test", 1, NULL, 0, NULL, FALSE, FALSE, &st, NULL, 0) == ERROR_SUCCESS && st == 2,
          "SedTakeOwnership returns NOT_MODIFIED");
    CHECK(fn_so(NULL, NULL, NULL, L"File", L"C:\\test", 1, NULL, 0, NULL, FALSE, FALSE, NULL, NULL, 0) == ERROR_INVALID_PARAMETER,
          "SedTakeOwnership rejects NULL status");
    FreeLibrary(h);
}

int main(void)
{
    test_wpcap();
    test_ntprint();
    test_cryptext();
    test_inetcpl();
    test_connect();
    test_acledit();
    if (g_failures == 0) {
        printf("TEST_P2_P4_TAIL_W2_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_P2_P4_TAIL_W2_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}
