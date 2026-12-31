/* What happens to the PC's power, told to windows (WM_POWERBROADCAST) and callbacks (power_events.cpp). Where it comes from: the
 * "tt-wts" thread of session.cpp (logind's PrepareForSleep, the kernel's power_supply events), which runs only once a program
 * registered for something it hears. */
#pragma once
#include "titania.h"

enum : ULONG { TT_PBT_SUSPEND = 4, TT_PBT_RESUME_SUSPEND = 7, TT_PBT_STATUS_CHANGE = 0xA, TT_PBT_RESUME_AUTOMATIC = 0x12, TT_PBT_SETTING_CHANGE = 0x8013 };

struct tt_power_setting { uint8_t guid[16]; DWORD len; BYTE data[16]; };   /* POWERBROADCAST_SETTING */
struct tt_power_subscribe { ULONG (WINAPI *cb)(void *ctx, ULONG type, void *setting); void *ctx; };   /* DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS */

/* A recipient of sleep and wake-up (setting NULL) or of the setting's changes: a window (`slot` stays allocated: posted messages point
 * to it) or a callback, which also gets the setting's present value soon after the return. The caller keeps the new id before it
 * gives out its handle and calls tt_power_listen: the registration may be ended before that (it does nothing then) or before that
 * returns. Each new id needs its tt_power_unlisten. The end waits for a callback that is
 * running, 2 s at most: one that waits for the caller would never come back. */
uint32_t tt_power_new_id();
void tt_power_listen(uint32_t id, const void *setting, HWND hwnd, tt_power_setting *slot, const tt_power_subscribe *sub);
void tt_power_unlisten(uint32_t id);

/* session.cpp: starts its thread, or lets it be */
void tt_session_watch(bool supply);

/* for that thread */
uint32_t tt_power_tell(ULONG pbt);                /* queues an event; its number */
void tt_power_wait_told(uint32_t number, int ms);   /* until everybody has handled it */
void tt_power_supply_check();                     /* reads mains and batteries and tells what changed */
bool tt_power_supply_wanted();

/* kernel32_ext.cpp */
struct tt_battery_state { bool ac, present, charging, discharging; uint64_t full_uwh, now_uwh, rate_uw; };
uint32_t tt_power_status_refresh(tt_battery_state *b = nullptr);   /* bytes 0-3 of SYSTEM_POWER_STATUS, read now; GetSystemPowerStatus has them too */
uint32_t tt_power_status_cached(tt_battery_state *b = nullptr);    /* same, reusing the 1 s cached /sys/class/power_supply snapshot */
bool tt_power_setting_now(const void *guid, BYTE *data, DWORD *len);
