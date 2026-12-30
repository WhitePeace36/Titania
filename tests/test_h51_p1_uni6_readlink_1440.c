/*
 * Regression test for Hunt 51 H51-UNI-06 / H51-UNI-07 / H51-UNI-08 / H51-UNI-09:
 *  - Dynamic readlink/getcwd helpers (kernel32_more, share, security_objects, dirwatch, version)
 *  - Canonical XML escaping parity (xmllite, taskschd_model, webservices_xml)
 *  - Canonical tt::try_vec_grow in taskschd_model XML parse/serialize
 *  - Replacing fixed depth>=16 cap in webservices_xml with tt_stack_ends() (depth 24 + cycle safety)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <aclapi.h>
#include <xmllite.h>
#include <taskschd.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_CreateXmlWriter)(REFIID, void **, IMalloc *);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputName)(IUnknown *, IMalloc *, LPCWSTR, IXmlWriterOutput **);
typedef DWORD (WINAPI *pfn_GetFileVersionInfoByHandle)(DWORD, HANDLE, void **, DWORD *);

static void test_readlink_getcwd_paths(void)
{
    WCHAR tmp[MAX_PATH], saved_cwd[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW failed");
    DWORD clen = GetCurrentDirectoryW(MAX_PATH, saved_cwd);
    CHECK(clen > 0 && clen < MAX_PATH, "GetCurrentDirectoryW failed");

    WCHAR dir[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%sh51_uni6_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    WCHAR sub[MAX_PATH];
    swprintf(sub, MAX_PATH, L"%s\\sub_readlink_test", dir);
    CHECK(CreateDirectoryW(sub, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectoryW sub");

    /* Relative open after SetCurrentDirectoryW exercises getcwd + readlink /proc/self/fd */
    CHECK(SetCurrentDirectoryW(sub), "SetCurrentDirectoryW failed");
    WCHAR cur[MAX_PATH];
    CHECK(GetCurrentDirectoryW(MAX_PATH, cur) > 0 && wcsstr(cur, L"sub_readlink_test") != NULL,
          "GetCurrentDirectoryW mismatch");

    HANDLE hf = CreateFileW(L"probe.txt", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW relative failed: %lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "ok", 2, &wr, NULL);

        /* kernel32_more.cpp:current_unix_path + share.cpp:tt_fd_path */
        WCHAR final_p[MAX_PATH * 2];
        DWORD fl = GetFinalPathNameByHandleW(hf, final_p, (DWORD)(sizeof(final_p) / sizeof(WCHAR)), 0);
        CHECK(fl > 0 && wcsstr(final_p, L"probe.txt") != NULL, "GetFinalPathNameByHandleW failed: %lu", (unsigned long)fl);

        /* security_objects.cpp:fd_path */
        PSECURITY_DESCRIPTOR sd = NULL;
        DWORD sr = GetSecurityInfo(hf, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                   NULL, NULL, NULL, NULL, &sd);
        CHECK(sr == ERROR_SUCCESS && sd != NULL, "GetSecurityInfo(fd) failed: %lu", (unsigned long)sr);
        if (sd) LocalFree(sd);

        CloseHandle(hf);
    }

    /* dirwatch.cpp:dir_path via ReadDirectoryChangesW */
    HANDLE hd = CreateFileW(sub, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "CreateFileW dir failed");
    if (hd != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BYTE rbuf[1024];
        DWORD got = 0;
        BOOL ok = ReadDirectoryChangesW(hd, rbuf, sizeof(rbuf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &got, &ov, NULL);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadDirectoryChangesW failed: %lu", (unsigned long)GetLastError());
        HANDLE hf2 = CreateFileW(L"notify_hit.txt", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf2 != INVALID_HANDLE_VALUE) CloseHandle(hf2);
        DWORD wrc = WaitForSingleObject(ov.hEvent, 2000);
        CHECK(wrc == WAIT_OBJECT_0, "ReadDirectoryChangesW event wait=%lu", (unsigned long)wrc);
        CancelIo(hd);
        CloseHandle(ov.hEvent);
        CloseHandle(hd);
    }

    /* version.cpp:833 (GetFileVersionInfoByHandle on open DLL handle if exported) */
    HMODULE hver = LoadLibraryA("version.dll");
    if (hver) {
        pfn_GetFileVersionInfoByHandle pByH =
            (pfn_GetFileVersionInfoByHandle)(void *)GetProcAddress(hver, "GetFileVersionInfoByHandle");
        if (pByH) {
            WCHAR sysdir[MAX_PATH], k32[MAX_PATH];
            if (GetSystemDirectoryW(sysdir, MAX_PATH) > 0) {
                swprintf(k32, MAX_PATH, L"%s\\kernel32.dll", sysdir);
                HANDLE hk = CreateFileW(k32, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hk != INVALID_HANDLE_VALUE) {
                    void *vbuf = NULL;
                    DWORD vsz = 0;
                    BOOL vok = pByH(0, hk, &vbuf, &vsz);
                    CHECK(vok || GetLastError() == 1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */,
                          "GetFileVersionInfoByHandle unexpected err=%lu", (unsigned long)GetLastError());
                    if (vok && vbuf) LocalFree(vbuf);
                    CloseHandle(hk);
                }
            }
        }
        FreeLibrary(hver);
    }

    SetCurrentDirectoryW(saved_cwd);
    WCHAR fp1[MAX_PATH], fp2[MAX_PATH];
    swprintf(fp1, MAX_PATH, L"%s\\probe.txt", sub);
    swprintf(fp2, MAX_PATH, L"%s\\notify_hit.txt", sub);
    DeleteFileW(fp1);
    DeleteFileW(fp2);
    RemoveDirectoryW(sub);
    RemoveDirectoryW(dir);
}

static void test_xmllite_escape(void)
{
    HMODULE h = LoadLibraryA("xmllite.dll");
    CHECK(h != NULL, "LoadLibrary xmllite.dll");
    if (!h) return;
    pfn_CreateXmlWriter pCW = (pfn_CreateXmlWriter)(void *)GetProcAddress(h, "CreateXmlWriter");
    pfn_CreateXmlWriterOutputName pOut = (pfn_CreateXmlWriterOutputName)(void *)GetProcAddress(h, "CreateXmlWriterOutputWithEncodingName");
    CHECK(pCW && pOut, "xmllite exports");
    if (!pCW || !pOut) { FreeLibrary(h); return; }

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
    IXmlWriter *w = NULL;
    IXmlWriterOutput *wo = NULL;
    CHECK(pCW(&IID_IXmlWriter, (void **)&w, NULL) == S_OK && w, "CreateXmlWriter");
    CHECK(pOut((IUnknown *)stm, NULL, L"UTF-8", &wo) == S_OK && wo, "CreateXmlWriterOutput");
    CHECK(IXmlWriter_SetOutput(w, wo) == S_OK, "SetOutput");
    CHECK(IXmlWriter_SetProperty(w, XmlWriterProperty_OmitXmlDeclaration, TRUE) == S_OK, "OmitXmlDecl");

    CHECK(IXmlWriter_WriteStartElement(w, L"p", L"root", L"urn:a&b<\"c") == S_OK, "WriteStartElement");
    CHECK(IXmlWriter_WriteAttributeString(w, NULL, L"a", NULL, L"v&<>\t\n\r\"'") == S_OK, "WriteAttributeString");
    CHECK(IXmlWriter_WriteString(w, L"t&<>\r\n\t\"'") == S_OK, "WriteString");
    CHECK(IXmlWriter_WriteChars(w, L"x&<>\r", 5) == S_OK, "WriteChars");
    CHECK(IXmlWriter_WriteEndElement(w) == S_OK, "WriteEndElement");
    CHECK(IXmlWriter_Flush(w) == S_OK, "Flush");

    HGLOBAL hg = NULL;
    CHECK(GetHGlobalFromStream(stm, &hg) == S_OK && hg, "GetHGlobalFromStream");
    SIZE_T sz = GlobalSize(hg);
    const char *raw = (const char *)GlobalLock(hg);
    char buf[512];
    size_t n = sz < sizeof(buf) - 1 ? (size_t)sz : sizeof(buf) - 1;
    memcpy(buf, raw, n);
    buf[n] = '\0';
    GlobalUnlock(hg);

    const char *want =
        "<p:root a=\"v&amp;&lt;&gt;&#x9;&#xA;&#xD;&quot;'\" xmlns:p=\"urn:a&amp;b&lt;&quot;c\">"
        "t&amp;&lt;&gt;&#xD;\n\t\"'x&amp;&lt;&gt;&#xD;</p:root>";
    CHECK(strcmp(buf, want) == 0, "xmllite output mismatch:\n  got:  [%s]\n  want: [%s]", buf, want);

    IUnknown_Release(wo);
    IXmlWriter_Release(w);
    IStream_Release(stm);
    FreeLibrary(h);
}

static void test_taskschd_xml(void)
{
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(hr == S_OK && svc != NULL, "CoCreateInstance(CLSID_TaskScheduler) hr=%#lx", (unsigned long)hr);
    if (!svc) return;

    ITaskDefinition *def = NULL;
    hr = ITaskService_NewTask(svc, 0, &def);
    CHECK(hr == S_OK && def != NULL, "NewTask hr=%#lx", (unsigned long)hr);
    if (def) {
        const WCHAR *src_xml =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
            L"  <RegistrationInfo>\r\n"
            L"    <Description>A &amp; B &lt; C &gt; &quot;D&quot;</Description>\r\n"
            L"  </RegistrationInfo>\r\n"
            L"  <Actions Context=\"Author\">\r\n"
            L"    <Exec><Command>C:\\app.exe</Command><Arguments>-a &quot;x&amp;y&quot; &lt;1&gt;</Arguments></Exec>\r\n"
            L"  </Actions>\r\n"
            L"</Task>\r\n";
        BSTR in_b = SysAllocString(src_xml);
        hr = ITaskDefinition_put_XmlText(def, in_b);
        SysFreeString(in_b);
        CHECK(hr == S_OK, "ITaskDefinition::put_XmlText hr=%#lx", (unsigned long)hr);

        BSTR out_b = NULL;
        hr = ITaskDefinition_get_XmlText(def, &out_b);
        CHECK(hr == S_OK && out_b != NULL, "ITaskDefinition::get_XmlText hr=%#lx", (unsigned long)hr);
        if (out_b) {
            CHECK(wcsstr(out_b, L"A &amp; B &lt; C &gt; \"D\"") != NULL ||
                  wcsstr(out_b, L"A &amp; B &lt; C &gt; &quot;D&quot;") != NULL,
                  "taskschd Description escaping missing");
            CHECK(wcsstr(out_b, L"-a \"x&amp;y\" &lt;1&gt;") != NULL ||
                  wcsstr(out_b, L"-a &quot;x&amp;y&quot; &lt;1&gt;") != NULL,
                  "taskschd Arguments escaping missing");
            SysFreeString(out_b);
        }
        ITaskDefinition_Release(def);
    }
    ITaskService_Release(svc);
}

static void test_webservices_xml_and_depth(void)
{
    WS_XML_WRITER *w = NULL;
    CHECK(WsCreateWriter(NULL, 0, &w, NULL) == S_OK && w != NULL, "WsCreateWriter");
    if (!w) return;

    WS_XML_WRITER_TEXT_ENCODING enc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT out = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    CHECK(WsSetOutput(w, &enc.encoding, &out.output, NULL, 0, NULL) == S_OK, "WsSetOutput");

    WS_XML_STRING elem = WS_XML_STRING_VALUE("doc");
    WS_XML_STRING attr = WS_XML_STRING_VALUE("k");
    WS_XML_STRING ns = { 0, NULL, NULL, 0 };
    CHECK(WsWriteStartElement(w, NULL, &elem, &ns, NULL) == S_OK, "WsWriteStartElement");

    /* Attribute escaping: & < " \r \n \t escaped; > kept literal (C14N/MS-XML) */
    const char *aval = "a&b<c>d\"e\rf\ng\th";
    WS_XML_UTF8_TEXT atxt;
    memset(&atxt, 0, sizeof(atxt));
    atxt.text.textType = WS_XML_TEXT_TYPE_UTF8;
    atxt.value.length = (ULONG)strlen(aval);
    atxt.value.bytes = (BYTE *)aval;
    CHECK(WsWriteStartAttribute(w, NULL, &attr, &ns, FALSE, NULL) == S_OK, "WsWriteStartAttribute");
    CHECK(WsWriteText(w, &atxt.text, NULL) == S_OK, "WsWriteText(attr)");
    CHECK(WsWriteEndAttribute(w, NULL) == S_OK, "WsWriteEndAttribute");

    /* H51-UNI-09: 24-level nested WS_XML_LIST_TEXT (exceeds old fixed depth>=16 cap!) */
    WS_XML_UTF8_TEXT leaf;
    memset(&leaf, 0, sizeof(leaf));
    leaf.text.textType = WS_XML_TEXT_TYPE_UTF8;
    const char *leaf_s = "deep&<>\r_ok";
    leaf.value.length = (ULONG)strlen(leaf_s);
    leaf.value.bytes = (BYTE *)leaf_s;

    typedef struct {
        WS_XML_TEXT text;
        ULONG itemCount;
        WS_XML_TEXT **items;
    } MY_WS_XML_LIST_TEXT;

    enum { DEPTH = 24 };
    MY_WS_XML_LIST_TEXT lists[DEPTH];
    WS_XML_TEXT *ptrs[DEPTH];
    for (int i = 0; i < DEPTH; i++) {
        memset(&lists[i], 0, sizeof(lists[i]));
        lists[i].text.textType = WS_XML_TEXT_TYPE_LIST;
        lists[i].itemCount = 1;
        ptrs[i] = (i == 0) ? &leaf.text : &lists[i - 1].text;
        lists[i].items = &ptrs[i];
    }
    HRESULT hr = WsWriteText(w, &lists[DEPTH - 1].text, NULL);
    CHECK(hr == S_OK, "24-level nested WS_XML_LIST_TEXT must succeed (hr=%#lx)", (unsigned long)hr);
    CHECK(WsWriteEndElement(w, NULL) == S_OK, "WsWriteEndElement");

    WS_BYTES bytes = { 0, NULL };
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK,
          "WsGetWriterProperty(BYTES)");
    char got[512];
    size_t gn = bytes.length < sizeof(got) - 1 ? (size_t)bytes.length : sizeof(got) - 1;
    memcpy(got, bytes.bytes, gn);
    got[gn] = '\0';
    const char *want = "<doc k=\"a&amp;b&lt;c>d&quot;e&#xD;f&#xA;g&#x9;h\">deep&amp;&lt;&gt;&#xD;_ok</doc>";
    CHECK(strcmp(got, want) == 0, "webservices XML mismatch:\n  got:  [%s]\n  want: [%s]", got, want);

    /* H51-UNI-09: Self-referential cyclic WS_XML_LIST_TEXT must fail cleanly via tt_stack_ends (no stack overflow) */
    CHECK(WsSetOutput(w, &enc.encoding, &out.output, NULL, 0, NULL) == S_OK, "WsSetOutput cycle");
    CHECK(WsWriteStartElement(w, NULL, &elem, &ns, NULL) == S_OK, "WsWriteStartElement cycle");
    MY_WS_XML_LIST_TEXT cyc;
    WS_XML_TEXT *cptr = &cyc.text;
    memset(&cyc, 0, sizeof(cyc));
    cyc.text.textType = WS_XML_TEXT_TYPE_LIST;
    cyc.itemCount = 1;
    cyc.items = &cptr;
    hr = WsWriteText(w, &cyc.text, NULL);
    CHECK(hr == E_INVALIDARG, "cyclic WS_XML_LIST_TEXT must return E_INVALIDARG, got %#lx", (unsigned long)hr);

    /* H51-UNI-09: Shared diamond DAG WS_XML_LIST_TEXT (4 levels -> 16 leaves) validates in O(V) and expands cleanly */
    CHECK(WsSetOutput(w, &enc.encoding, &out.output, NULL, 0, NULL) == S_OK, "WsSetOutput dag");
    CHECK(WsWriteStartElement(w, NULL, &elem, &ns, NULL) == S_OK, "WsWriteStartElement dag");
    WS_XML_UTF8_TEXT dleaf;
    memset(&dleaf, 0, sizeof(dleaf));
    dleaf.text.textType = WS_XML_TEXT_TYPE_UTF8;
    const char *dleaf_s = "z";
    dleaf.value.length = 1;
    dleaf.value.bytes = (BYTE *)dleaf_s;
    MY_WS_XML_LIST_TEXT dag[4];
    WS_XML_TEXT *dptrs[4][2];
    for (int i = 0; i < 4; i++) {
        memset(&dag[i], 0, sizeof(dag[i]));
        dag[i].text.textType = WS_XML_TEXT_TYPE_LIST;
        dag[i].itemCount = 2;
        dptrs[i][0] = (i == 0) ? &dleaf.text : &dag[i - 1].text;
        dptrs[i][1] = dptrs[i][0];
        dag[i].items = dptrs[i];
    }
    hr = WsWriteText(w, &dag[3].text, NULL);
    CHECK(hr == S_OK, "diamond DAG WS_XML_LIST_TEXT must succeed (hr=%#lx)", (unsigned long)hr);
    CHECK(WsWriteEndElement(w, NULL) == S_OK, "WsWriteEndElement dag");
    bytes.length = 0; bytes.bytes = NULL;
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK, "BYTES dag");
    gn = bytes.length < sizeof(got) - 1 ? (size_t)bytes.length : sizeof(got) - 1;
    memcpy(got, bytes.bytes, gn);
    got[gn] = '\0';
    CHECK(strcmp(got, "<doc>z z z z z z z z z z z z z z z z</doc>") == 0, "diamond DAG output mismatch: [%s]", got);

    /* H51-UNI-09: Exponential 40-node binary DAG (2^40 bytes) must be rejected in O(V) without hang/OOM */
    CHECK(WsSetOutput(w, &enc.encoding, &out.output, NULL, 0, NULL) == S_OK, "WsSetOutput bomb");
    CHECK(WsWriteStartElement(w, NULL, &elem, &ns, NULL) == S_OK, "WsWriteStartElement bomb");
    MY_WS_XML_LIST_TEXT bomb[40];
    WS_XML_TEXT *bptrs[40][2];
    for (int i = 0; i < 40; i++) {
        memset(&bomb[i], 0, sizeof(bomb[i]));
        bomb[i].text.textType = WS_XML_TEXT_TYPE_LIST;
        bomb[i].itemCount = 2;
        bptrs[i][0] = (i == 0) ? &dleaf.text : &bomb[i - 1].text;
        bptrs[i][1] = bptrs[i][0];
        bomb[i].items = bptrs[i];
    }
    hr = WsWriteText(w, &bomb[39].text, NULL);
    CHECK(hr == E_INVALIDARG, "40-node binary DAG bomb must be rejected in O(V), got %#lx", (unsigned long)hr);

    WsFreeWriter(w);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_readlink_getcwd_paths();
    test_xmllite_escape();
    test_taskschd_xml();
    test_webservices_xml_and_depth();
    CoUninitialize();
    if (g_fails) {
        printf("TEST_H51_P1_UNI6_READLINK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H51_P1_UNI6_READLINK_1440 OK\n");
    return 0;
}
