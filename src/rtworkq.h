/*
 * Real-Time Work Queue (rtworkq.dll) shared engine, used by both rtworkq.dll exports and
 * mfplat.dll's work-queue / MMCSS / async-result APIs (Windows 8+ delegates mfplat to rtworkq).
 * Interfaces Titania calls on application objects live outside anonymous namespaces (CLAUDE.md).
 */
#pragma once
#include "mf.h"

constexpr HRESULT RTWQ_E_BUFFERTOOSMALL      = (HRESULT)0xC00D36B1;
constexpr HRESULT RTWQ_E_NOT_INITIALIZED     = (HRESULT)0xC00D36B6;
constexpr HRESULT RTWQ_E_UNEXPECTED          = (HRESULT)0xC00D36BB;
constexpr HRESULT RTWQ_E_NOT_FOUND           = (HRESULT)0xC00D36D5;
constexpr HRESULT RTWQ_E_OPERATION_CANCELLED = (HRESULT)0xC00D36ED;
constexpr HRESULT RTWQ_E_INVALID_WORKQUEUE   = (HRESULT)0xC00D36FF;
constexpr HRESULT RTWQ_E_SHUTDOWN            = (HRESULT)0xC00D3E85;

TT_GUID(IID_IRtwqPlatformEvents, 0x63d9255a, 0x7ff1, 0x4b61, 0x8f, 0xaf, 0xed, 0x64, 0x60, 0xda, 0xcf, 0x2b);

struct IRtwqPlatformEvents_ : tt::IUnknown {
    virtual HRESULT WINAPI InitializationComplete() = 0;
    virtual HRESULT WINAPI ShutdownStart() = 0;
    virtual HRESULT WINAPI ShutdownComplete() = 0;
};

/* Windows SDK: RTWQPERIODICCALLBACK is WINAPI (stdcall on i386), whereas MFPERIODICCALLBACK in
 * mfapi.h omits CALLBACK under /Gd (cdecl on i386). The engine invokes periodic callbacks through
 * an ESP-preserving trampoline on i386 so both conventions work via either entry point. */
typedef void (WINAPI *RTWQPERIODICCALLBACK_)(tt::IUnknown *ctx);

bool tt_rtwq_started(void);
WINAPI HRESULT tt_rtwq_startup(void);
WINAPI HRESULT tt_rtwq_shutdown(void);
WINAPI HRESULT tt_rtwq_lock_platform(void);
WINAPI HRESULT tt_rtwq_unlock_platform(void);

WINAPI HRESULT tt_rtwq_create_async_result(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out);
void tt_rtwq_set_async_object_take(IMFAsyncResult_ *r, tt::IUnknown *obj);
void tt_rtwq_invoke_callback_take(IMFAsyncResult_ *r);
WINAPI HRESULT tt_rtwq_invoke_callback(IMFAsyncResult_ *result);

WINAPI HRESULT tt_rtwq_put_work_item(DWORD queue, LONG priority, IMFAsyncResult_ *result);
WINAPI HRESULT tt_rtwq_put_work_item_cb(DWORD queue, LONG priority, IMFAsyncCallback_ *cb, tt::IUnknown *state);
WINAPI HRESULT tt_rtwq_allocate_work_queue(int type, DWORD *queue);
WINAPI HRESULT tt_rtwq_allocate_serial_work_queue(DWORD target_queue, DWORD *queue);
WINAPI HRESULT tt_rtwq_lock_work_queue(DWORD queue);
WINAPI HRESULT tt_rtwq_unlock_work_queue(DWORD queue);
WINAPI HRESULT tt_rtwq_lock_shared_work_queue(const WCHAR *usageclass, LONG priority, DWORD *taskid, DWORD *queue);

WINAPI HRESULT tt_rtwq_schedule_work_item(IMFAsyncResult_ *result, LONGLONG timeout, ULONGLONG *key);
WINAPI HRESULT tt_rtwq_schedule_work_item_cb(IMFAsyncCallback_ *cb, tt::IUnknown *state, LONGLONG timeout, ULONGLONG *key);
WINAPI HRESULT tt_rtwq_put_waiting_work_item(HANDLE event, LONG priority, IMFAsyncResult_ *result, ULONGLONG *key);
WINAPI HRESULT tt_rtwq_cancel_work_item(ULONGLONG key);
WINAPI HRESULT tt_rtwq_add_periodic_callback(RTWQPERIODICCALLBACK_ cb, tt::IUnknown *ctx, DWORD *key);
WINAPI HRESULT tt_rtwq_remove_periodic_callback(DWORD key);

WINAPI HRESULT tt_rtwq_join_work_queue(DWORD queue, HANDLE hFile, HANDLE *cookie);
WINAPI HRESULT tt_rtwq_unjoin_work_queue(DWORD queue, HANDLE cookie);

WINAPI HRESULT tt_rtwq_get_work_queue_mmcss_class(DWORD queue, WCHAR *mmcss_class, DWORD *length);
WINAPI HRESULT tt_rtwq_get_work_queue_mmcss_priority(DWORD queue, LONG *priority);
WINAPI HRESULT tt_rtwq_get_work_queue_mmcss_task_id(DWORD queue, DWORD *taskid);
WINAPI HRESULT tt_rtwq_begin_register_work_queue_with_mmcss(DWORD queue, const WCHAR *mmcss_class, DWORD taskid, LONG priority,
                                                            IMFAsyncCallback_ *cb, tt::IUnknown *state);
WINAPI HRESULT tt_rtwq_end_register_work_queue_with_mmcss(IMFAsyncResult_ *result, DWORD *taskid);
WINAPI HRESULT tt_rtwq_begin_unregister_work_queue_with_mmcss(DWORD queue, IMFAsyncCallback_ *cb, tt::IUnknown *state);
WINAPI HRESULT tt_rtwq_end_unregister_work_queue_with_mmcss(IMFAsyncResult_ *result);
WINAPI HRESULT tt_rtwq_register_platform_with_mmcss(const WCHAR *mmcss_class, DWORD *taskid, LONG priority);
WINAPI HRESULT tt_rtwq_unregister_platform_from_mmcss(void);

WINAPI HRESULT tt_rtwq_set_deadline(DWORD queue_id, LONGLONG deadline, LONGLONG predeadline, HANDLE *request);
WINAPI HRESULT tt_rtwq_cancel_deadline(HANDLE request);
WINAPI HRESULT tt_rtwq_set_long_running(DWORD queue_id, BOOL enable);
WINAPI HRESULT tt_rtwq_register_platform_events(IRtwqPlatformEvents_ *events);
WINAPI HRESULT tt_rtwq_unregister_platform_events(IRtwqPlatformEvents_ *events);
