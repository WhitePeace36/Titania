#pragma once
/* Registration-free COM (src/actctx.cpp): what the calling thread's activation context, then the program's manifest,
 * says about COM classes, ProgIDs and interface proxies. Every function: false = the contexts do not name it. */
#include "com.h"
#include <string>

struct tt_sxs_class {
    GUID clsid = {};        /* real CLSID (distinct from generated SxS alias GUID) */
    std::string file;       /* the server DLL: a Unix path, or its bare name where the context holds no such file */
    std::string progid;     /* the class's default ProgID */
    DWORD misc_mask = 0;    /* which of misc[] the manifest gives: 1 << index */
    DWORD misc[5] = {};     /* OLEMISC flags: default, icon, content, thumbnail, docprint */
};
bool tt_sxs_com_class(const GUID &clsid, tt_sxs_class *out);
bool tt_sxs_com_progid(const char *progid, GUID *clsid);
bool tt_sxs_com_proxy(const GUID &iid, GUID *proxy_clsid);

struct tt_sxs_activatable {
    std::string file;          /* server DLL: a DOS/Unix path, or bare name where context holds no such file */
    DWORD threading_model = 0; /* 0 = both, 1 = sta, 2 = mta */
};
bool tt_sxs_winrt_class(const char *class_name, tt_sxs_activatable *out);
