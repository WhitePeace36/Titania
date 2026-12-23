/* Wave 1440: a description of webservices that changes while WsReadElement uses it (not recorded).
 * Run with GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0, so that freed host memory does not look as it was before */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <webservices.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)
#define IS(call, want) do { HRESULT hr_ = (call), want_ = (want); CHECK(hr_ == want_, "%s: %s gives %08lx, not %08lx", g_row, #call, hr_, want_); } while (0)
static const char *g_row = "";
typedef HRESULT (CALLBACK *read_type)(WS_XML_READER *, WS_TYPE_MAPPING, const void *, WS_HEAP *, void *, ULONG, WS_ERROR *);

/* ==== a read callback changes the description of the union it is read for (not recorded) ==== */
typedef struct { int which, value; } item;
typedef struct { ULONG count; item *items; } list;
static WS_UNION_DESCRIPTION *g_union;
static int g_change;
static HRESULT CALLBACK read_int(WS_XML_READER *r, WS_TYPE_MAPPING mapping, const void *data, WS_HEAP *h, void *value, ULONG size, WS_ERROR *e)
{
    int v = 0;
    (void)mapping; (void)data; (void)h; (void)size;
    HRESULT hr = WsReadValue(r, WS_INT32_VALUE_TYPE, &v, sizeof v, e);
    memcpy(value, &v, sizeof v);
    if (g_change == 1) g_union->size = 0x30000000;
    if (g_change == 2) g_union->enumOffset = 0x30000000;
    return hr;
}
static void descriptions(void)
{
    static const struct { ULONG size, alignment; read_type read; void *write, *data, *is_default; } custom = { 4, 4, read_int };
    static WS_XML_STRING a = WS_XML_STRING_VALUE("a"), none = WS_XML_STRING_VALUE("");
    static char xml[] = "<r><a>11</a><a>12</a><a>13</a></r>";
    static WS_XML_STRING root = WS_XML_STRING_VALUE("r");
    for (g_change = 0; g_change < 3; g_change++) {
        WS_UNION_FIELD_DESCRIPTION uf = { 5, { WS_ELEMENT_FIELD_MAPPING, &a, &none, WS_CUSTOM_TYPE, (void *)&custom, offsetof(item, value) } }, *ufs[] = { &uf };
        WS_UNION_DESCRIPTION u = { sizeof(item), sizeof(int), ufs, 1, offsetof(item, which), 0, NULL };
        WS_FIELD_DESCRIPTION f = { WS_REPEATING_ELEMENT_CHOICE_FIELD_MAPPING, NULL, NULL, WS_UNION_TYPE, &u, offsetof(list, items), 0, NULL, offsetof(list, count) }, *fs[] = { &f };
        WS_STRUCT_DESCRIPTION s = { sizeof(list), sizeof(void *), fs, 1 };
        WS_ELEMENT_DESCRIPTION el = { &root, &none, WS_STRUCT_TYPE, &s };
        WS_XML_READER *r = NULL;
        WS_HEAP *h = NULL;
        WS_XML_READER_TEXT_ENCODING text = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
        WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, xml, sizeof xml - 1 };
        list l = { 0 };
        BOOL found = FALSE;
        g_union = &u;
        g_row = "a read callback that changes the union";
        WsCreateHeap(65536, 0, NULL, 0, &h, NULL);
        IS(WsCreateReader(NULL, 0, &r, NULL), S_OK);
        IS(WsSetInput(r, &text.encoding, &in.input, NULL, 0, NULL), S_OK);
        IS(WsReadToStartElement(r, &root, &none, &found, NULL), S_OK);
        IS(WsReadElement(r, &el, WS_READ_REQUIRED_VALUE, h, &l, sizeof l, NULL), S_OK);
        CHECK(found && l.count == 3, "%s (%d): %lu items", g_row, g_change, l.count);
        for (ULONG i = 0; i < l.count && i < 3; i++)
            CHECK(l.items[i].which == 5 && l.items[i].value == 11 + (int)i, "%s (%d): item %lu is %d, %d", g_row, g_change, i, l.items[i].which, l.items[i].value);
        WsFreeReader(r);
        WsFreeHeap(h);
    }
}

int main(void)
{
    descriptions();
    if (!g_fail) printf("test_ws_rows_1440: all OK\n");
    return g_fail != 0;
}
