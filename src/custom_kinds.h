/*
 * Single-source-of-truth registry of all live TT_OBJ_CUSTOM kind tags.
 * Any numeric collision between two kind tags fails compilation via duplicate case
 * values in tt_custom_kind_unique_check().
 */
#pragma once

enum tt_custom_kind : int {
    /* Cross-process wire-compatible kinds (spawn.cpp / IPC — NEVER renumber) */
    TT_CK_JOB               = 'J',          /* 0x0000004A */
    TT_CK_TOKEN             = 'K',          /* 0x0000004B */
    TT_CK_CONDRV_IN         = 0x43444931,   /* 'CDI1' */
    TT_CK_CONDRV_OUT        = 0x43444F31,   /* 'CDO1' */
    TT_CK_CONDRV_SRV        = 0x43445331,   /* 'CDS1' */
    TT_CK_CIB               = 0x43494231,   /* 'CIB1' */
    TT_CK_CSB               = 0x43534231,   /* 'CSB1' */
    TT_CK_KMT_NT            = 0x4B4D5453,   /* 'KMTS' */
    TT_CK_PSS_SNAP          = 0x50535353,   /* 'PSSS' */

    /* KTM & RegistryTransaction kinds */
    TT_CK_KTM_EN            = 'E',          /* 0x00000045 */
    TT_CK_KTM_TM            = 'M',          /* 0x0000004D */
    TT_CK_KTM_RM            = 'R',          /* 0x00000052 */
    TT_CK_KTM_TX            = 'T',          /* 0x00000054 */
    TT_CK_KTM_REGTX         = 0x52545831,   /* 'RTX1' */

    /* Process-local tags moved off single-char collisions ('T', 'M', 'V') */
    TT_CK_TOOLHELP          = 0x54483332,   /* 'TH32' */
    TT_CK_SCM               = 0x53434D31,   /* 'SCM1' */
    TT_CK_SERVICE           = 0x53564331,   /* 'SVC1' */

    /* Remaining TT_OBJ_CUSTOM kinds across src/ */
    TT_CK_LSA_POLICY        = 'L',          /* 0x0000004C */
    TT_CK_PNS               = 0x00504E53,   /* "PNS" */
    TT_CK_BSD               = 0x42534431,   /* 'BSD1' */
    TT_CK_BTH_RADIO         = 0x42544852,   /* 'BTHR' */
    TT_CK_CPU_PARTITION     = 0x43505550,   /* 'CPUP' */
    TT_CK_DCOMP_BC          = 0x44434243,   /* 'DCBC' */
    TT_CK_DCOMP_SURF        = 0x44435348,   /* 'DCSH' */
    TT_CK_DDRAW_KM          = 0x44444B4D,   /* 'DDKM' */
    TT_CK_DDRAW_SURF_KM     = 0x4444534B,   /* 'DDSK' */
    TT_CK_DRM_BIND          = 0x44524D42,   /* 'DRMB' */
    TT_CK_EVENTPAIR         = 0x45565052,   /* 'EVPR' */
    TT_CK_HTTP_QUEUE        = 0x48545450,   /* 'HTTP' */
    TT_CK_ICM_MATCHER       = 0x49434D4D,   /* 'ICMM' */
    TT_CK_INJ_DEV           = 0x494E4A44,   /* 'INJD' */
    TT_CK_IORING            = 0x494F5247,   /* 'IORG' */
    TT_CK_PORT_CONN         = 0x4C504343,   /* 'LPCC' */
    TT_CK_PORT_COMM         = 0x4C50434D,   /* 'LPCM' */
    TT_CK_PORT_WAITABLE     = 0x4C504357,   /* 'LPCW' */
    TT_CK_LSA_ACCOUNT       = 0x4C534141,   /* 'LSAA' */
    TT_CK_LSA_SECRET        = 0x4C534153,   /* 'LSAS' */
    TT_CK_LSA_TRUSTED_DOM   = 0x4C534154,   /* 'LSAT' */
    TT_CK_PARTITION         = 0x4D505254,   /* 'MPRT' */
    TT_CK_DBG_OBJ           = 0x4E544442,   /* 'NTDB' */
    TT_CK_DIR               = 0x4E544449,   /* 'NTDI' */
    TT_CK_KEYED_EVENT       = 0x4E544B45,   /* 'NTKE' */
    TT_CK_SYMLINK           = 0x4E54534C,   /* 'NTSL' */
    TT_CK_OPM_OUT           = 0x4F504D4F,   /* 'OPMO' */
    TT_CK_PACT              = 0x50414354,   /* 'PACT' */
    TT_CK_PCW_NOTIFIER      = 0x5043574E,   /* 'PCWN' */
    TT_CK_PCW_QUERY         = 0x50435751,   /* 'PCWQ' */
    TT_CK_PCW_REG           = 0x50435752,   /* 'PCWR' */
    TT_CK_PHYS_MON          = 0x504D4F4E,   /* 'PMON' */
    TT_CK_PROFILE           = 0x50524F46,   /* 'PROF' */
    TT_CK_PROC_STATE_CHANGE = 0x50534348,   /* 'PSCH' */
    TT_CK_POWER_REQ         = 0x50575251,   /* 'PWRQ' */
    TT_CK_RESERVE           = 0x52455356,   /* 'RESV' */
    TT_CK_RIM_OBS           = 0x52494D4F,   /* 'RIMO' */
    TT_CK_RIM_REG           = 0x52494D52,   /* 'RIMR' */
    TT_CK_SESSION           = 0x53455353,   /* 'SESS' */
    TT_CK_THR_STATE_CHANGE  = 0x54534348,   /* 'TSCH' */
    TT_CK_VIRTDISK          = 0x5644534B,   /* 'VDSK' */
    TT_CK_VOL_MOUNT_FIND    = 0x564D5046,   /* 'VMPF' */
    TT_CK_WCP               = 0x57435031,   /* 'WCP1' */
    TT_CK_WORKER_FACTORY    = 0x57464143,   /* 'WFAC' */
    TT_CK_WINWATCH          = 0x57574154,   /* 'WWAT' */
};
static_assert(sizeof(tt_custom_kind) == sizeof(int), "tt_custom_kind ABI");

/* Hard compile-time uniqueness guarantee: any duplicate value is a duplicate case error. */
constexpr bool tt_custom_kind_unique_check(int k) noexcept
{
    switch (k) {
    case TT_CK_JOB:
    case TT_CK_TOKEN:
    case TT_CK_CONDRV_IN:
    case TT_CK_CONDRV_OUT:
    case TT_CK_CONDRV_SRV:
    case TT_CK_CIB:
    case TT_CK_CSB:
    case TT_CK_KMT_NT:
    case TT_CK_PSS_SNAP:
    case TT_CK_KTM_EN:
    case TT_CK_KTM_TM:
    case TT_CK_KTM_RM:
    case TT_CK_KTM_TX:
    case TT_CK_KTM_REGTX:
    case TT_CK_TOOLHELP:
    case TT_CK_SCM:
    case TT_CK_SERVICE:
    case TT_CK_LSA_POLICY:
    case TT_CK_PNS:
    case TT_CK_BSD:
    case TT_CK_BTH_RADIO:
    case TT_CK_CPU_PARTITION:
    case TT_CK_DCOMP_BC:
    case TT_CK_DCOMP_SURF:
    case TT_CK_DDRAW_KM:
    case TT_CK_DDRAW_SURF_KM:
    case TT_CK_DRM_BIND:
    case TT_CK_EVENTPAIR:
    case TT_CK_HTTP_QUEUE:
    case TT_CK_ICM_MATCHER:
    case TT_CK_INJ_DEV:
    case TT_CK_IORING:
    case TT_CK_PORT_CONN:
    case TT_CK_PORT_COMM:
    case TT_CK_PORT_WAITABLE:
    case TT_CK_LSA_ACCOUNT:
    case TT_CK_LSA_SECRET:
    case TT_CK_LSA_TRUSTED_DOM:
    case TT_CK_PARTITION:
    case TT_CK_DBG_OBJ:
    case TT_CK_DIR:
    case TT_CK_KEYED_EVENT:
    case TT_CK_SYMLINK:
    case TT_CK_OPM_OUT:
    case TT_CK_PACT:
    case TT_CK_PCW_NOTIFIER:
    case TT_CK_PCW_QUERY:
    case TT_CK_PCW_REG:
    case TT_CK_PHYS_MON:
    case TT_CK_PROFILE:
    case TT_CK_PROC_STATE_CHANGE:
    case TT_CK_POWER_REQ:
    case TT_CK_RESERVE:
    case TT_CK_RIM_OBS:
    case TT_CK_RIM_REG:
    case TT_CK_SESSION:
    case TT_CK_THR_STATE_CHANGE:
    case TT_CK_VIRTDISK:
    case TT_CK_VOL_MOUNT_FIND:
    case TT_CK_WCP:
    case TT_CK_WORKER_FACTORY:
    case TT_CK_WINWATCH:
        return true;
    default:
        return false;
    }
}
