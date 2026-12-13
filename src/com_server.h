/* Class objects and instances for the runtime's own code (com_runtime.cpp): as CoGetClassObject/CoCreateInstance, which
 * programs call, but without their demand that the thread has initialised COM */
#pragma once
#include "com.h"
HRESULT tt_dll_get_class_object(const GUID *clsid, const GUID *iid, void **out);   /* a builtin DLL's DllGetClassObject */
HRESULT tt_co_create_inproc(const GUID &clsid, const GUID &iid, void **out);   /* also where Windows loads the server itself (MFT activation) */
/* Reusable FTM tear-off QueryInterface helper (marshal.cpp): handles IID_IMarshal / IID_IMarshal2
 * (and IID_IAgileObject when with_agile is true) while preserving outer's canonical IUnknown identity. */
HRESULT tt_com_qi_ftm(tt::IUnknown *outer, const GUID &iid, void **out, bool with_agile = false);
/* Wraps an STA-only object activated from an MTA thread in InprocProxyManager (marshal.cpp). */
HRESULT tt_marshal_wrap_sta_proxy(tt::IUnknown *obj, const GUID &iid, void **out);
bool tt_com_is_builtin(const GUID &clsid);   /* misc.cpp */
/* Keeps the multithreaded apartment alive: threads that never call CoInitialize are in it meanwhile, as beside the
 * Windows components that hold it (Media Foundation, DirectSound, the installer). The program's own CoInitialize still
 * returns S_OK on them. */
void tt_com_mta_usage(int d);   /* misc.cpp: one user more (1) or less (-1) */
long tt_com_apartment(void);      /* misc.cpp: the calling thread's apartment; -1: none */
struct tt_com_mta_hold {
    tt_com_mta_hold() { tt_com_mta_usage(1); }
    ~tt_com_mta_hold() { tt_com_mta_usage(-1); }
    tt_com_mta_hold(const tt_com_mta_hold &) = delete;
    tt_com_mta_hold &operator=(const tt_com_mta_hold &) = delete;
};
/* OleInitialize around a call into a DLL's DllRegisterServer or DllInstall */
struct tt_ole_scope {
    bool in;
    tt_ole_scope() { auto f = (LONG (WINAPI *)(void *))tt_builtin_lookup("ole32", "OleInitialize"); in = f && f(nullptr) >= 0; }
    ~tt_ole_scope() { if (in) if (auto f = (void (WINAPI *)(void))tt_builtin_lookup("ole32", "OleUninitialize")) f(); }
    tt_ole_scope(const tt_ole_scope &) = delete;
    tt_ole_scope &operator=(const tt_ole_scope &) = delete;
};
