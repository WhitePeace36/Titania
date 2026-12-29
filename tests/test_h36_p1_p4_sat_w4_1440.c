/*
 * Regression test for Bug Hunt 34/35/36 P1/P2 P4 Satellites & Tail W4 Batch:
 *   1. src/p4_satellites.cpp:
 *      - H36-UNIFY-01: sat_read_u16 -> tt_peek_guest_wstr (fault-safe & uncapped >32768 WCHARs)
 *      - H36-UNIFY-05: VirtualStreamImpl::CopyTo self-copy overflow-safe + probed out-ptrs
 *      - H36-CIO-05:   MimeBody::SaveToFile tt_save_beside durability (fsync + parent dir fsync)
 *      - H36-SC-07/08: CDFindCommonCSystem / CDFindCommonCSystemWithKey >4096 counts + O((C+K)log K)
 *      - H34-SC-08:    IMimeInternational::MLANG_ConvertInetString >1 MiB input
 *   2. src/p4_tail_w4.cpp:
 *      - H35-AV-05:    RangeListImpl OOM-safe growth, in-place normalize, wrap-safe Load/read_guest_rangelist
 *      - H36-AV-06:    wiasCreateChildAppItem / wiasCreateDrvItem / MimeOleSMimeCapInit / HrAttachDataFromFile poke+rollback
 *      - H36-UNIFY-10: MimeOleInetDateToFileTime RFC 1123/2822/850/asctime, TZ offsets, Win11 <80 pivot, leap/calendar validation
 *      - H34-SC-05:    g_atm_dcs dead-HDC eviction, amortized pruning, no stale-HDC collision
 *      - H34-SC-09:    HrGetLastOpenFileDirectoryW / A dynamic path buffer
 *   3. src/p3_nobuiltin_b.cpp:
 *      - H36-AV-06:    HrDiAddComponentToINetCfg / WSManPluginStartup / WLInvokeProfileUIFromXMLFile poke+rollback
 *      - H36-SC-06:    SvchostChangeSvchostGroup write-only global map removed (validation preserved)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define VCALL(obj, slot, fn_t, ...) (((fn_t)(*(void ***)(obj))[(slot)])((obj), ##__VA_ARGS__))

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) {
        DWORD old = 0;
        memset(p, 0, 4096);
        VirtualProtect(p, 4096, PAGE_READONLY, &old);
    }
    return p;
}

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

static uint64_t ft_to_u64(const FILETIME *ft)
{
    return ((uint64_t)ft->dwHighDateTime << 32) | (uint64_t)ft->dwLowDateTime;
}

/* Mock IRangeList for H35-AV-05 wrap/invalid-buffer checks */
static HRESULT WINAPI mock_rl_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mock_rl_ref(void *self) { (void)self; return 1; }
static HRESULT WINAPI mock_rl_noop(void *self) { (void)self; return S_OK; }
static void *g_mock_rl_buf = NULL;
static ULONG g_mock_rl_sz = 0;
static HRESULT WINAPI mock_rl_save(void *self, BYTE **ppb, ULONG *psz)
{
    (void)self;
    *ppb = (BYTE *)g_mock_rl_buf;
    *psz = g_mock_rl_sz;
    return S_OK;
}
static void *g_mock_rl_vtbl[8] = {
    (void *)mock_rl_qi, (void *)mock_rl_ref, (void *)mock_rl_ref,
    (void *)mock_rl_noop, (void *)mock_rl_noop, (void *)mock_rl_noop, (void *)mock_rl_noop,
    (void *)mock_rl_save
};

static void test_p4_satellites(void *ro_page, void *na_page)
{
    /* 1. H36-UNIFY-01: sat_read_u16 via MimeHtmlProtocol IInternetProtocolInfo */
    static const CLSID clsid_mhtml = { 0x05300401, 0xbcbc, 0x11d0, { 0x85, 0xe3, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
    static const IID iid_prot_info = { 0x79eac9ec, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
    void *pinfo = NULL;
    HRESULT hr = CoCreateInstance(&clsid_mhtml, NULL, CLSCTX_INPROC_SERVER, &iid_prot_info, &pinfo);
    CHECK(SUCCEEDED(hr) && pinfo != NULL, "CoCreateInstance(MimeHtmlProtocol, IInternetProtocolInfo) hr=0x%08lx", (unsigned long)hr);
    if (pinfo) {
        typedef HRESULT (WINAPI *parse_url_t)(void *, LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        typedef HRESULT (WINAPI *combine_url_t)(void *, LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        DWORD cch = 0;
        WCHAR small_out[64];
        /* Faulting URL must return E_INVALIDARG cleanly */
        hr = VCALL(pinfo, 3, parse_url_t, (LPCWSTR)na_page, 3 /* PARSE_SECURITY_URL */, 0, small_out, 64, &cch, 0);
        CHECK(hr == E_INVALIDARG, "ParseUrl(noaccess) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

        /* Uncapped URL > 32768 WCHARs (previously rejected by max_chars=32768) */
        size_t long_len = 40000;
        WCHAR *long_url = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (long_len + 64) * sizeof(WCHAR));
        WCHAR *long_out = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (long_len + 64) * sizeof(WCHAR));
        CHECK(long_url && long_out, "HeapAlloc long_url");
        if (long_url && long_out) {
            const WCHAR pfx[] = L"mhtml:file:///C:/";
            size_t pfx_len = wcslen(pfx);
            memcpy(long_url, pfx, pfx_len * sizeof(WCHAR));
            for (size_t i = pfx_len; i < long_len; i++) long_url[i] = L'a';
            long_url[long_len] = 0;
            cch = 0;
            hr = VCALL(pinfo, 3, parse_url_t, long_url, 3, 0, long_out, (DWORD)(long_len + 64), &cch, 0);
            CHECK(hr == S_OK && cch == (DWORD)(long_len - 6 + 1), "ParseUrl(>32768 WCHARs) hr=0x%08lx cch=%lu", (unsigned long)hr, (unsigned long)cch);
            cch = 0;
            hr = VCALL(pinfo, 4, combine_url_t, long_url, L"part.htm", 0, long_out, (DWORD)(long_len + 64), &cch, 0);
            CHECK(hr == S_OK && cch > 40000, "CombineUrl(>32768 WCHARs) hr=0x%08lx cch=%lu", (unsigned long)hr, (unsigned long)cch);
        }
        if (long_url) HeapFree(GetProcessHeap(), 0, long_url);
        if (long_out) HeapFree(GetProcessHeap(), 0, long_out);
        VCALL(pinfo, 2, ULONG (WINAPI *)(void *));
    }

    /* 2. H36-UNIFY-05: VirtualStreamImpl::CopyTo self-copy + out-pointer probe */
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    CHECK(hic != NULL, "LoadLibraryA(inetcomm.dll)");
    if (hic) {
        typedef HRESULT (WINAPI *create_vstm_t)(IStream **);
        create_vstm_t pCreateVStm = (create_vstm_t)(void *)GetProcAddress(hic, "MimeOleCreateVirtualStream");
        CHECK(pCreateVStm != NULL, "MimeOleCreateVirtualStream");
        if (pCreateVStm) {
            IStream *stm = NULL;
            hr = pCreateVStm(&stm);
            CHECK(SUCCEEDED(hr) && stm != NULL, "MimeOleCreateVirtualStream hr=0x%08lx", (unsigned long)hr);
            if (stm) {
                const char payload[16] = "0123456789ABCDEF";
                ULONG wr = 0;
                LARGE_INTEGER z = {{0, 0}};
                ULARGE_INTEGER np = {{0, 0}}, rd = {{0, 0}}, w2 = {{0, 0}}, cb = {{10, 0}};
                hr = IStream_Write(stm, payload, 16, &wr);
                CHECK(hr == S_OK && wr == 16, "VStream Write");
                hr = IStream_Seek(stm, z, STREAM_SEEK_SET, &np);
                CHECK(hr == S_OK && np.QuadPart == 0, "VStream Seek 0");
                hr = IStream_CopyTo(stm, stm, cb, &rd, &w2);
                CHECK(hr == S_OK && rd.QuadPart == 10 && w2.QuadPart == 10,
                      "VStream self-CopyTo hr=0x%08lx r=%llu w=%llu",
                      (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)w2.QuadPart);
                hr = IStream_Seek(stm, z, STREAM_SEEK_CUR, &np);
                CHECK(hr == S_OK && np.QuadPart == 20, "VStream self-CopyTo moved pos to 20 (got %llu)", (unsigned long long)np.QuadPart);
                hr = IStream_Seek(stm, z, STREAM_SEEK_SET, &np);
                hr = IStream_CopyTo(stm, stm, cb, (ULARGE_INTEGER *)ro_page, &w2);
                CHECK(hr == E_POINTER, "VStream self-CopyTo RO pcbR expected E_POINTER got 0x%08lx", (unsigned long)hr);
                IStream_Release(stm);
            }
        }

        /* 3. H36-CIO-05: MimeBody::SaveToFile tt_save_beside durability path */
        static const CLSID clsid_body = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
        static const IID iid_body = { 0xc558834c, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
        void *body = NULL;
        hr = CoCreateInstance(&clsid_body, NULL, CLSCTX_INPROC_SERVER, &iid_body, &body);
        CHECK(SUCCEEDED(hr) && body != NULL, "CoCreateInstance(IMimeBody) hr=0x%08lx", (unsigned long)hr);
        if (body) {
            IStream *dstm = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &dstm) == S_OK && dstm) {
                const char new_data[] = "DURABLE_BESIDE_CONTENT_1440";
                ULONG wr = 0;
                LARGE_INTEGER z = {{0, 0}};
                IStream_Write(dstm, new_data, (ULONG)strlen(new_data), &wr);
                IStream_Seek(dstm, z, STREAM_SEEK_SET, NULL);
                typedef HRESULT (WINAPI *set_data_t)(void *, DWORD, LPCSTR, LPCSTR, REFIID, LPVOID);
                typedef HRESULT (WINAPI *save_file_t)(void *, DWORD, LPCSTR);
                hr = VCALL(body, 37, set_data_t, 4 /* IET_7BIT */, "text", "plain", &IID_IStream, dstm);
                CHECK(SUCCEEDED(hr), "IMimeBody::SetData hr=0x%08lx", (unsigned long)hr);

                char tdir[MAX_PATH], tfile[MAX_PATH];
                DWORD dn = GetTempPathA(sizeof(tdir), tdir);
                if (dn > 0 && dn < sizeof(tdir)) {
                    snprintf(tfile, sizeof(tfile), "%sh36_beside_%lu.txt", tdir, (unsigned long)GetCurrentProcessId());
                    /* Pre-populate non-empty file so tt_save_beside path triggers */
                    HANDLE hf = CreateFileA(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        const char old_data[] = "OLD_NON_EMPTY_CONTENT";
                        DWORD w0 = 0;
                        WriteFile(hf, old_data, (DWORD)strlen(old_data), &w0, NULL);
                        CloseHandle(hf);
                    }
                    hr = VCALL(body, 41, save_file_t, 4, tfile);
                    CHECK(hr == S_OK, "IMimeBody::SaveToFile(beside) hr=0x%08lx", (unsigned long)hr);
                    hf = CreateFileA(tfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        char rbuf[64] = {0};
                        DWORD r0 = 0;
                        ReadFile(hf, rbuf, sizeof(rbuf) - 1, &r0, NULL);
                        CloseHandle(hf);
                        CHECK(r0 == strlen(new_data) && memcmp(rbuf, new_data, r0) == 0,
                              "SaveToFile content mismatch: got '%s'", rbuf);
                    } else {
                        CHECK(0, "SaveToFile output missing");
                    }
                    DeleteFileA(tfile);
                }
                IStream_Release(dstm);
            }
            VCALL(body, 2, ULONG (WINAPI *)(void *));
        }

        /* 4. H34-SC-08: MLANG_ConvertInetString > 1 MiB */
        typedef HRESULT (WINAPI *get_intl_t)(void **);
        get_intl_t pGetIntl = (get_intl_t)(void *)GetProcAddress(hic, "MimeOleGetInternat");
        if (pGetIntl) {
            void *intl = NULL;
            hr = pGetIntl(&intl);
            CHECK(SUCCEEDED(hr) && intl != NULL, "MimeOleGetInternat hr=0x%08lx", (unsigned long)hr);
            if (intl) {
                typedef HRESULT (WINAPI *conv_t)(void *, UINT, UINT, LPCSTR, int *, LPSTR, int *);
                int src_len = 1200000; /* > 1 MiB */
                char *src = (char *)HeapAlloc(GetProcessHeap(), 0, (size_t)src_len);
                char *dst = (char *)HeapAlloc(GetProcessHeap(), 0, (size_t)src_len);
                if (src && dst) {
                    memset(src, 'X', (size_t)src_len);
                    int dst_len = src_len;
                    hr = VCALL(intl, 15, conv_t, 65001, 65001, src, &src_len, dst, &dst_len);
                    CHECK(hr == S_OK && dst_len == 1200000 && dst[0] == 'X' && dst[1199999] == 'X',
                          "MLANG_ConvertInetString >1MiB hr=0x%08lx dst_len=%d", (unsigned long)hr, dst_len);
                }
                if (src) HeapFree(GetProcessHeap(), 0, src);
                if (dst) HeapFree(GetProcessHeap(), 0, dst);
                VCALL(intl, 2, ULONG (WINAPI *)(void *));
            }
        }
    }

    /* 5. H36-SC-07 & H36-SC-08: CDFindCommonCSystem / CDFindCommonCSystemWithKey >4096 + O((C+K)log K) */
    HMODULE hcd = LoadLibraryA("cryptdll.dll");
    CHECK(hcd != NULL, "LoadLibraryA(cryptdll.dll)");
    if (hcd) {
        typedef LONG (WINAPI *find_cs_t)(ULONG, const ULONG *, ULONG *);
        typedef LONG (WINAPI *find_csk_t)(ULONG, const ULONG *, ULONG, const ULONG *, ULONG *);
        find_cs_t  pFind = (find_cs_t)(void *)GetProcAddress(hcd, "CDFindCommonCSystem");
        find_csk_t pFindK = (find_csk_t)(void *)GetProcAddress(hcd, "CDFindCommonCSystemWithKey");
        CHECK(pFind && pFindK, "CDFindCommonCSystem* exports");
        if (pFind && pFindK) {
            const ULONG N = 8192;
            ULONG *c_arr = (ULONG *)HeapAlloc(GetProcessHeap(), 0, N * sizeof(ULONG));
            ULONG *k_arr = (ULONG *)HeapAlloc(GetProcessHeap(), 0, N * sizeof(ULONG));
            if (c_arr && k_arr) {
                for (ULONG i = 0; i < N; i++) {
                    c_arr[i] = 0x50000000u + i;
                    k_arr[i] = 0x60000000u + i;
                }
                c_arr[N - 1] = 18u; /* AES256-CTS-HMAC-SHA1-96 */
                k_arr[N - 1] = 18u;
                ULONG sel = 0;
                LONG st = pFind(N, c_arr, &sel);
                CHECK(st == 0 && sel == 18u, "CDFindCommonCSystem(8192) st=0x%08lx sel=%lu", (unsigned long)st, (unsigned long)sel);

                sel = 0;
                DWORD t0 = GetTickCount();
                st = pFindK(N, c_arr, N, k_arr, &sel);
                DWORD dt = GetTickCount() - t0;
                CHECK(st == 0 && sel == 18u, "CDFindCommonCSystemWithKey(8192,8192) st=0x%08lx sel=%lu dt=%lums",
                      (unsigned long)st, (unsigned long)sel, (unsigned long)dt);

                /* RO out-ptr rejected cleanly */
                st = pFind(1, c_arr + N - 1, (ULONG *)ro_page);
                CHECK(st == (LONG)0xC000000D, "CDFindCommonCSystem RO out expected STATUS_INVALID_PARAMETER got 0x%08lx", (unsigned long)st);
            }
            if (c_arr) HeapFree(GetProcessHeap(), 0, c_arr);
            if (k_arr) HeapFree(GetProcessHeap(), 0, k_arr);
        }
    }
}

static void test_p4_tail_w4(void *ro_page, void *na_page)
{
    /* 1. H35-AV-05: RangeListImpl normalize, wrap-safe Load/read_guest_rangelist */
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    CHECK(hic != NULL, "LoadLibraryA(inetcomm.dll) for w4");
    if (hic) {
        typedef HRESULT (WINAPI *create_rl_t)(void **);
        create_rl_t pCreateRL = (create_rl_t)(void *)GetProcAddress(hic, "CreateRangeList");
        CHECK(pCreateRL != NULL, "CreateRangeList");
        if (pCreateRL) {
            void *rl = NULL;
            HRESULT hr = pCreateRL(&rl);
            CHECK(SUCCEEDED(hr) && rl != NULL, "CreateRangeList hr=0x%08lx", (unsigned long)hr);
            if (rl) {
                typedef HRESULT (WINAPI *add_r_t)(void *, ULONG, ULONG);
                typedef HRESULT (WINAPI *del_r_t)(void *, ULONG, ULONG);
                typedef HRESULT (WINAPI *in_r_t)(void *, ULONG);
                typedef HRESULT (WINAPI *load_t)(void *, const BYTE *, ULONG);
                typedef HRESULT (WINAPI *add_rl_t)(void *, void *);
                typedef HRESULT (WINAPI *to_imap_t)(void *, LPSTR *, DWORD *);

                /* In-place normalize merges overlapping & adjacent segments */
                CHECK(VCALL(rl, 9, add_r_t, 5, 7) == S_OK, "AddRange(5,7)");
                CHECK(VCALL(rl, 9, add_r_t, 1, 3) == S_OK, "AddRange(1,3)");
                CHECK(VCALL(rl, 9, add_r_t, 4, 4) == S_OK, "AddRange(4,4)");
                LPSTR imap = NULL;
                DWORD ilen = 0;
                hr = VCALL(rl, 17, to_imap_t, &imap, &ilen);
                CHECK(hr == S_OK && imap && strcmp(imap, "1:7") == 0,
                      "RangeList in-place normalize got '%s'", imap ? imap : "(null)");
                if (imap) CoTaskMemFree(imap);

                CHECK(VCALL(rl, 12, del_r_t, 3, 5) == S_OK, "DeleteRange(3,5)");
                CHECK(VCALL(rl, 4, in_r_t, 2) == S_OK && VCALL(rl, 4, in_r_t, 4) == S_FALSE &&
                      VCALL(rl, 4, in_r_t, 6) == S_OK, "DeleteRange split check");

                /* Huge 0xFFFFFFF8u size with unmapped buffer must return E_INVALIDARG (no wrap/infinite loop/abort) */
                hr = VCALL(rl, 8, load_t, (const BYTE *)na_page, 0xFFFFFFF8u);
                CHECK(hr == E_INVALIDARG, "RangeList::Load(na, 0xFFFFFFF8) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

                struct { void **vtbl; } mrl = { g_mock_rl_vtbl };
                g_mock_rl_buf = na_page;
                g_mock_rl_sz = 0xFFFFFFF8u;
                hr = VCALL(rl, 11, add_rl_t, &mrl);
                CHECK(hr == E_INVALIDARG, "RangeList::AddRangeList(0xFFFFFFF8) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

                VCALL(rl, 2, ULONG (WINAPI *)(void *));
            }
        }

        /* 2. H36-UNIFY-10: MimeOleInetDateToFileTime */
        typedef HRESULT (WINAPI *inet_date_t)(LPCSTR, FILETIME *);
        inet_date_t pDate = (inet_date_t)(void *)GetProcAddress(hic, "MimeOleInetDateToFileTime");
        CHECK(pDate != NULL, "MimeOleInetDateToFileTime");
        if (pDate) {
            FILETIME ft_utc = {0, 0}, ft_p02 = {0, 0}, ft_m05 = {0, 0}, ft_est = {0, 0}, ft_cmt = {0, 0};
            CHECK(pDate("Tue, 15 Nov 1994 12:45:26 GMT", &ft_utc) == S_OK, "RFC1123 GMT");
            CHECK(pDate("Tue, 15 Nov 1994 14:45:26 +0200", &ft_p02) == S_OK, "RFC2822 +0200");
            CHECK(pDate("Tue, 15 Nov 1994 07:45:26 -0500", &ft_m05) == S_OK, "RFC2822 -0500");
            CHECK(pDate("Tue, 15 Nov 1994 07:45:26 EST", &ft_est) == S_OK, "RFC822 EST");
            CHECK(pDate("Tue, 15 Nov 1994 12:45:26 +0000 (UTC)", &ft_cmt) == S_OK, "RFC2822 comment");
            uint64_t u_utc = ft_to_u64(&ft_utc);
            CHECK(u_utc != 0 && u_utc == ft_to_u64(&ft_p02) && u_utc == ft_to_u64(&ft_m05) &&
                  u_utc == ft_to_u64(&ft_est) && u_utc == ft_to_u64(&ft_cmt),
                  "TZ offsets match UTC (%llu vs %llu/%llu/%llu/%llu)",
                  (unsigned long long)u_utc, (unsigned long long)ft_to_u64(&ft_p02),
                  (unsigned long long)ft_to_u64(&ft_m05), (unsigned long long)ft_to_u64(&ft_est),
                  (unsigned long long)ft_to_u64(&ft_cmt));

            /* RFC 850 & asctime */
            FILETIME ft_ref = {0, 0}, ft_850 = {0, 0}, ft_asc = {0, 0};
            CHECK(pDate("Sun, 06 Nov 1994 08:49:37 GMT", &ft_ref) == S_OK, "ref 1994");
            CHECK(pDate("Sunday, 06-Nov-94 08:49:37 GMT", &ft_850) == S_OK, "RFC850");
            CHECK(pDate("Sun Nov  6 08:49:37 1994", &ft_asc) == S_OK, "asctime");
            CHECK(ft_to_u64(&ft_ref) == ft_to_u64(&ft_850) && ft_to_u64(&ft_ref) == ft_to_u64(&ft_asc),
                  "RFC850 & asctime match RFC1123");

            /* Win11 2-digit year pivot (<80 -> 20xx, >=80 -> 19xx) */
            FILETIME ft_79 = {0, 0}, ft_2079 = {0, 0}, ft_80 = {0, 0}, ft_1980 = {0, 0};
            CHECK(pDate("06 Nov 79 08:49:37 GMT", &ft_79) == S_OK &&
                  pDate("06 Nov 2079 08:49:37 GMT", &ft_2079) == S_OK &&
                  ft_to_u64(&ft_79) == ft_to_u64(&ft_2079), "2-digit year 79 -> 2079");
            CHECK(pDate("06 Nov 80 08:49:37 GMT", &ft_80) == S_OK &&
                  pDate("06 Nov 1980 08:49:37 GMT", &ft_1980) == S_OK &&
                  ft_to_u64(&ft_80) == ft_to_u64(&ft_1980), "2-digit year 80 -> 1980");

            /* Leap-day, invalid day, trailing garbage, pre-1970 (1601) */
            FILETIME ft_tmp = {0, 0};
            CHECK(pDate("Thu, 29 Feb 2024 00:00:00 GMT", &ft_tmp) == S_OK, "29 Feb 2024 valid");
            CHECK(pDate("Wed, 29 Feb 2023 00:00:00 GMT", &ft_tmp) == E_INVALIDARG, "29 Feb 2023 rejected");
            CHECK(pDate("Tue, 31 Feb 2024 00:00:00 GMT", &ft_tmp) == E_INVALIDARG, "31 Feb 2024 rejected");
            CHECK(pDate("Tue, 15 Nov 1994 12:45:26 BOGUS", &ft_tmp) == E_INVALIDARG, "trailing garbage rejected");
            CHECK(pDate("Mon, 01 Jan 1601 00:00:00 GMT", &ft_tmp) == S_OK && ft_to_u64(&ft_tmp) == 0, "1601-01-01 epoch == 0");
            CHECK(pDate("Tue, 15 Nov 1994 12:45:26 GMT", (FILETIME *)ro_page) == E_POINTER, "RO pft -> E_POINTER");
        }

        /* 3. H36-AV-06: MimeOleSMimeCapInit & HrAttachDataFromFile poke+rollback */
        typedef HRESULT (WINAPI *smime_init_t)(const BYTE *, DWORD, void **);
        typedef HRESULT (WINAPI *smime_rel_t)(void *);
        typedef HRESULT (WINAPI *att_file_t)(void *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *att_free_t)(void *);
        smime_init_t pSInit = (smime_init_t)(void *)GetProcAddress(hic, "MimeOleSMimeCapInit");
        smime_rel_t  pSRel  = (smime_rel_t)(void *)GetProcAddress(hic, "MimeOleSMimeCapRelease");
        att_file_t   pAttF  = (att_file_t)(void *)GetProcAddress(hic, "HrAttachDataFromFile");
        att_free_t   pAttFr = (att_free_t)(void *)GetProcAddress(hic, "HrFreeAttachData");
        if (pSInit && pSRel) {
            CHECK(pSInit(NULL, 0, (void **)ro_page) == E_POINTER, "MimeOleSMimeCapInit RO -> E_POINTER");
            void *cap = NULL;
            CHECK(pSInit(NULL, 0, &cap) == S_OK && cap != NULL, "MimeOleSMimeCapInit valid");
            if (cap) CHECK(pSRel(cap) == S_OK, "MimeOleSMimeCapRelease");
        }
        if (pAttF && pAttFr) {
            CHECK(pAttF(NULL, L"C:\\test.txt", (void **)ro_page) == E_POINTER, "HrAttachDataFromFile RO -> E_POINTER");
            void *ad = NULL;
            CHECK(pAttF(NULL, L"C:\\test.txt", &ad) == S_OK && ad != NULL, "HrAttachDataFromFile valid");
            if (ad) CHECK(pAttFr(ad) == S_OK, "HrFreeAttachData");
        }

        /* H34-SC-09: HrGetLastOpenFileDirectoryW / A */
        typedef HRESULT (WINAPI *glodw_t)(int, LPWSTR);
        typedef HRESULT (WINAPI *gloda_t)(int, LPSTR);
        glodw_t pDirW = (glodw_t)(void *)GetProcAddress(hic, "HrGetLastOpenFileDirectoryW");
        gloda_t pDirA = (gloda_t)(void *)GetProcAddress(hic, "HrGetLastOpenFileDirectory");
        if (pDirW && pDirA) {
            WCHAR dw[512] = {0};
            char da[512] = {0};
            CHECK(pDirW(512, dw) == S_OK && dw[0] != 0, "HrGetLastOpenFileDirectoryW");
            CHECK(pDirA(512, da) == S_OK && da[0] != 0, "HrGetLastOpenFileDirectory");
        }
    }

    /* 4. H36-AV-06: wiasCreateChildAppItem & wiasCreateDrvItem poke+rollback (wiaservc is x64-only on Win11) */
#ifdef _WIN64
    HMODULE hwia = LoadLibraryA("wiaservc.dll");
    CHECK(hwia != NULL, "LoadLibraryA(wiaservc.dll)");
    if (hwia) {
        typedef HRESULT (WINAPI *cchild_t)(BYTE *, LONG, BSTR, BSTR, BYTE **);
        typedef HRESULT (WINAPI *cdrv_t)(LONG, BSTR, BSTR, void *, LONG, BYTE **, void **);
        cchild_t pChild = (cchild_t)(void *)GetProcAddress(hwia, "wiasCreateChildAppItem");
        cdrv_t   pDrv   = (cdrv_t)(void *)GetProcAddress(hwia, "wiasCreateDrvItem");
        BSTR bname = SysAllocString(L"TestItem");
        if (pChild && bname) {
            CHECK(pChild(NULL, 0, bname, NULL, (BYTE **)ro_page) == E_POINTER, "wiasCreateChildAppItem RO -> E_POINTER");
        }
        if (pDrv && bname) {
            BYTE *dev_spec = NULL;
            CHECK(pDrv(0, bname, NULL, NULL, 16, &dev_spec, (void **)ro_page) == E_POINTER, "wiasCreateDrvItem RO -> E_POINTER");
            void *drv = NULL;
            CHECK(pDrv(0, bname, NULL, NULL, 16, &dev_spec, &drv) == S_OK && drv && dev_spec, "wiasCreateDrvItem valid");
            if (drv) VCALL(drv, 2, ULONG (WINAPI *)(void *));
        }
        if (bname) SysFreeString(bname);
    }
#endif

    /* 5. H34-SC-05: g_atm_dcs dead-HDC eviction, amortized pruning, no stale-HDC collision */
    HMODULE hatm = LoadLibraryA("atmlib.dll");
    CHECK(hatm != NULL, "LoadLibraryA(atmlib.dll)");
    if (hatm) {
        typedef int     (WINAPI *fsel_t)(HDC);
        typedef HGDIOBJ (WINAPI *selobj_t)(HDC, HGDIOBJ, DWORD);
        typedef int     (WINAPI *selenc_t)(HDC, int);
        fsel_t   pFSel = (fsel_t)(void *)GetProcAddress(hatm, "ATMFontSelected");
        selobj_t pSelO = (selobj_t)(void *)GetProcAddress(hatm, "ATMSelectObject");
        selenc_t pSelE = (selenc_t)(void *)GetProcAddress(hatm, "ATMSelectEncoding");
        CHECK(pFSel && pSelO && pSelE, "atmlib DC exports");
        if (pFSel && pSelO && pSelE) {
            HFONT hf = CreateFontA(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                   ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                   DEFAULT_QUALITY, DEFAULT_PITCH, "Arial");
            HDC dc = CreateCompatibleDC(NULL);
            CHECK(hf != NULL && dc != NULL, "CreateFontA + CreateCompatibleDC");
            if (hf && dc) {
                HGDIOBJ prev = pSelO(dc, hf, 0);
                CHECK(prev != NULL, "ATMSelectObject live DC");
                CHECK(pSelE(dc, 2) == 0, "ATMSelectEncoding live DC");
                CHECK(pFSel(dc) == 1, "ATMFontSelected live DC == 1");
                /* Deleting the DC must invalidate its ATM DC state */
                DeleteDC(dc);
                CHECK(pFSel(dc) == 0, "ATMFontSelected dead DC == 0");
                CHECK(pSelE(dc, 1) == -11, "ATMSelectEncoding dead DC == ATM_BADPARM");
                CHECK(pSelO(dc, hf, 0) == NULL, "ATMSelectObject dead DC == NULL");

                /* Churn 260 DCs (>127 gen wrap & >64 prune threshold) to verify pruning & no stale collision */
                int stale_hits = 0;
                for (int i = 0; i < 260; i++) {
                    HDC d = CreateCompatibleDC(NULL);
                    if (!d) break;
                    if (pFSel(d) != 0) stale_hits++;
                    pSelO(d, hf, 0);
                    pSelE(d, i % 5);
                    DeleteDC(d);
                }
                CHECK(stale_hits == 0, "ATM DC churn had %d stale handle-reuse collisions", stale_hits);
            }
            if (hf) DeleteObject(hf);
        }
    }
}

static void test_p3_nobuiltin_b(void *ro_page)
{
    /* 1. H36-AV-06 & H36-SC-06: netcfgx */
    HMODULE hnc = LoadLibraryA("netcfgx.dll");
    CHECK(hnc != NULL, "LoadLibraryA(netcfgx.dll)");
    if (hnc) {
        static const CLSID clsid_netcfg = { 0x5B035261, 0x40F9, 0x11D1, { 0xAA, 0xEC, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };
        static const IID iid_netcfg     = { 0xC0E8AE93, 0x306E, 0x11D1, { 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };
        typedef HRESULT (WINAPI *add_comp_t)(void *, void **, const GUID *, const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *svchost_t)(const WCHAR *, const WCHAR *);
        add_comp_t pAdd = (add_comp_t)(void *)GetProcAddress(hnc, "HrDiAddComponentToINetCfg");
        svchost_t  pSvc = (svchost_t)(void *)GetProcAddress(hnc, "SvchostChangeSvchostGroup");
        void *nc = NULL;
        HRESULT hr = CoCreateInstance(&clsid_netcfg, NULL, CLSCTX_INPROC_SERVER, &iid_netcfg, &nc);
        CHECK(SUCCEEDED(hr) && nc != NULL, "CoCreateInstance(CNetCfg) hr=0x%08lx", (unsigned long)hr);
        if (nc && pAdd) {
            CHECK(pAdd(nc, (void **)ro_page, NULL, L"ms_h36_ro_comp", NULL) == E_POINTER,
                  "HrDiAddComponentToINetCfg RO -> E_POINTER");
            void *comp = NULL;
            CHECK(pAdd(nc, &comp, NULL, L"ms_h36_ok_comp", NULL) == S_OK && comp != NULL,
                  "HrDiAddComponentToINetCfg valid");
            if (comp) VCALL(comp, 2, ULONG (WINAPI *)(void *));
        }
        if (nc) VCALL(nc, 2, ULONG (WINAPI *)(void *));

        if (pSvc) {
            CHECK(pSvc(NULL, L"netsvcs") == E_INVALIDARG && pSvc(L"svc", L"") == E_INVALIDARG,
                  "SvchostChangeSvchostGroup validation");
            int ok_cnt = 0;
            for (int i = 0; i < 300; i++) {
                WCHAR sn[32], gn[32];
                swprintf(sn, 32, L"svc_%d", i);
                swprintf(gn, 32, L"grp_%d", i);
                if (pSvc(sn, gn) == S_OK) ok_cnt++;
            }
            CHECK(ok_cnt == 300, "SvchostChangeSvchostGroup 300 calls ok=%d", ok_cnt);
        }
    }

    /* 2. H36-AV-06: pwrshplugin!WSManPluginStartup */
    HMODULE hps = LoadLibraryA("pwrshplugin.dll");
    CHECK(hps != NULL, "LoadLibraryA(pwrshplugin.dll)");
    if (hps) {
        typedef DWORD (WINAPI *ps_start_t)(DWORD, const WCHAR *, const WCHAR *, void **);
        typedef DWORD (WINAPI *ps_stop_t)(void *, DWORD, DWORD);
        ps_start_t pStart = (ps_start_t)(void *)GetProcAddress(hps, "WSManPluginStartup");
        ps_stop_t  pStop  = (ps_stop_t)(void *)GetProcAddress(hps, "WSManPluginShutdown");
        if (pStart && pStop) {
            void *ctx = NULL;
            DWORD err = pStart(0, L"h36_app", L"extra", &ctx);
            CHECK(err == 0 && ctx != NULL, "WSManPluginStartup valid err=%lu", (unsigned long)err);
            if (ctx) CHECK(pStop(ctx, 0, 0) == 0, "WSManPluginShutdown");
        }
    }

    /* 3. H36-AV-06: wlanui!WLInvokeProfileUIFromXMLFile */
    HMODULE hwl = LoadLibraryA("wlanui.dll");
    CHECK(hwl != NULL, "LoadLibraryA(wlanui.dll)");
    if (hwl) {
        typedef HRESULT (WINAPI *wl_inv_t)(HWND, const WCHAR *, DWORD, DWORD, const GUID *, void *, void *, void *, WCHAR **, DWORD *);
        typedef void    (WINAPI *wl_free_t)(WCHAR *);
        wl_inv_t  pInv  = (wl_inv_t)(void *)GetProcAddress(hwl, "WLInvokeProfileUIFromXMLFile");
        wl_free_t pFree = (wl_free_t)(void *)GetProcAddress(hwl, "WLFreeProfileXml");
        if (pInv && pFree) {
            DWORD reason = 0;
            CHECK(pInv(NULL, L"TestNet", 0, 0, NULL, NULL, NULL, NULL, (WCHAR **)ro_page, &reason) == E_POINTER,
                  "WLInvokeProfileUIFromXMLFile RO -> E_POINTER");
            WCHAR *xml = NULL;
            HRESULT hr = pInv(NULL, L"TestNet", 0, 0, NULL, NULL, NULL, NULL, &xml, &reason);
            CHECK(hr == S_OK && xml != NULL && wcsstr(xml, L"TestNet") != NULL,
                  "WLInvokeProfileUIFromXMLFile valid hr=0x%08lx", (unsigned long)hr);
            if (xml) pFree(xml);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = alloc_ro_page();
    void *na_page = alloc_noaccess_page();
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (ro_page && na_page) {
        test_p4_satellites(ro_page, na_page);
        test_p4_tail_w4(ro_page, na_page);
        test_p3_nobuiltin_b(ro_page);
    }
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H36_P1_P4_SAT_W4_1440 OK\n");
        return 0;
    }
    printf("TEST_H36_P1_P4_SAT_W4_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
