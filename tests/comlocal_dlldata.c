/* tests/comlocal.c: the proxy/stub DLL's class factory (what MIDL's dlldata.c holds) */
#include <rpcproxy.h>
EXTERN_PROXY_FILE(comlocal)
PROXYFILE_LIST_START
    REFERENCE_PROXY_FILE(comlocal),
PROXYFILE_LIST_END
DLLDATA_ROUTINES(aProxyFileList, GET_DLL_CLSID)
