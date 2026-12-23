/* Set by everything that makes this process an RPC server on Windows 11, and never cleared; from then on
 * RpcMgmtSetServerStackSize refuses every value (src/rpcrt4.cpp). Recorded causes: sweep165, sweep169 and sweep229
 * (rpc2.*), sweep206 (rpc755.*). */
#pragma once
extern bool tt_rpc_server_started;   /* src/rpcrt4.cpp */
static inline void tt_rpc_server_start(void)
{
    if (!__atomic_load_n(&tt_rpc_server_started, __ATOMIC_RELAXED)) __atomic_store_n(&tt_rpc_server_started, true, __ATOMIC_RELAXED);
}
