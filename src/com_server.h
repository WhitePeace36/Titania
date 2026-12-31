/* Class objects and instances for the runtime's own code (com_runtime.cpp): as CoGetClassObject/CoCreateInstance, which
 * programs call, but without their demand that the thread has initialised COM */
#pragma once
#include "com.h"

#define TT_COM_SRV_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
WINAPI HRESULT tt_dll_get_class_object(const GUID *clsid, const GUID *iid, void **out);   /* a builtin DLL's DllGetClassObject */
HRESULT tt_co_create_inproc(const GUID &clsid, const GUID &iid, void **out);   /* also where Windows loads the server itself (MFT activation) */
/* Reusable FTM tear-off QueryInterface helper (marshal.cpp): handles IID_IMarshal / IID_IMarshal2
 * (and IID_IAgileObject when with_agile is true) while preserving outer's canonical IUnknown identity. */
HRESULT WINAPI tt_com_qi_ftm(tt::IUnknown *outer, const GUID &iid, void **out, bool with_agile = false);
/* Wraps an STA-only object activated from an MTA thread in InprocProxyManager (marshal.cpp). */
HRESULT tt_marshal_wrap_sta_proxy(tt::IUnknown *obj, const GUID &iid, void **out);
/* Marshals/unmarshals an in-process object from `src_apt` into the calling apartment (marshal.cpp). */
HRESULT tt_marshal_cross_apt(tt::IUnknown *obj, long src_apt, const GUID &iid, void **out);
/* Marshals `obj` into a trusted memory stream while preserving `src_apt` ownership (marshal.cpp). */
HRESULT tt_marshal_interface_with_apt(void *stream, const GUID &iid, tt::IUnknown *obj,
                                      DWORD ctx, DWORD flags, long src_apt);
/* Encodes a remote ORPC ObjRef into a standard OBJREF_STANDARD wire blob (marshal.cpp). */
size_t tt_marshal_encode_orpc_objref(const void *orpc_ref, long apt, void *buf, size_t cap);
/* Unified ROT / InternalIrot* helpers backed by ole32's ROT & com/rot/ (com_runtime.cpp). */
struct tt_irot_filetime { DWORD dwLowDateTime, dwHighDateTime; };
HRESULT tt_rot_irot_register(const BYTE *key, size_t key_len, const BYTE *obj, size_t obj_len,
                             const BYTE *mk, size_t mk_len, const tt_irot_filetime *ft, DWORD flags,
                             DWORD *cookie_out);
HRESULT tt_rot_irot_revoke(DWORD cookie, BYTE **obj_out, size_t *obj_len, BYTE **mk_out, size_t *mk_len);
HRESULT tt_rot_irot_is_running(DWORD win_pid, const BYTE *key, size_t key_len);
HRESULT tt_rot_irot_get_object(DWORD win_pid, const BYTE *key, size_t key_len,
                               BYTE **obj_out, size_t *obj_len, DWORD *cookie_out);
HRESULT tt_rot_irot_note_change_time(DWORD cookie, const tt_irot_filetime *ft);
HRESULT tt_rot_irot_get_time(DWORD win_pid, const BYTE *key, size_t key_len, tt_irot_filetime *ft_out);
HRESULT tt_rot_irot_enum_running(void ***items_out, size_t *count_out);
bool tt_com_is_builtin(const GUID &clsid);   /* misc.cpp */
/* Keeps the multithreaded apartment alive: threads that never call CoInitialize are in it meanwhile, as beside the
 * Windows components that hold it (Media Foundation, DirectSound, the installer). The program's own CoInitialize still
 * returns S_OK on them. */
void tt_com_mta_usage(int d);   /* misc.cpp: one user more (1) or less (-1) */
WINAPI long tt_com_apartment(void);      /* misc.cpp: the calling thread's apartment; -1: none */
struct tt_com_mta_hold {
    tt_com_mta_hold() { tt_com_mta_usage(1); }
    ~tt_com_mta_hold() { tt_com_mta_usage(-1); }
    tt_com_mta_hold(const tt_com_mta_hold &) = delete;
    tt_com_mta_hold &operator=(const tt_com_mta_hold &) = delete;
};
/* OleInitialize around a call into a DLL's DllRegisterServer or DllInstall */
struct tt_ole_scope {
    bool in;
    tt_ole_scope() { auto f = (LONG (WINAPI *)(void *))TT_COM_SRV_CACHED_BUILTIN_("ole32", "OleInitialize"); in = f && f(nullptr) >= 0; }
    ~tt_ole_scope() { if (in) if (auto f = (void (WINAPI *)(void))TT_COM_SRV_CACHED_BUILTIN_("ole32", "OleUninitialize")) f(); }
    tt_ole_scope(const tt_ole_scope &) = delete;
    tt_ole_scope &operator=(const tt_ole_scope &) = delete;
};

#undef TT_COM_SRV_CACHED_BUILTIN_
