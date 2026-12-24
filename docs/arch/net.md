# Networking (`src/ws2_32.cpp`)

A `SOCKET` is the host file descriptor. Everything Winsock defines differently is translated
at the boundary: address-family numbers inside sockaddrs (`AF_INET6` is 23 on Windows and 10
on Linux), `SOL_SOCKET`/`IPPROTO_IP`/`IPPROTO_IPV6`/`IPPROTO_TCP` option numbers and value
formats (`SO_RCVTIMEO` is a DWORD of milliseconds, `linger` uses `u_short` fields, Linux
reports doubled buffer sizes), `addrinfo` (field order differs), `hostent` (short fields),
`fd_set` (an array of sockets rather than a bitmask; `select` runs on `poll`, so there is
no `FD_SETSIZE` limit), 32-bit `timeval`, `WSAPOLLFD` event bits, `getaddrinfo` flags and
`EAI_*` codes, and `errno` → `WSAE*` (non-blocking `connect` reports `WSAEWOULDBLOCK`, as
on Windows). New IPv6 sockets default to `IPV6_V6ONLY`, matching Windows.
`getaddrinfo` hands the hints' socket type and protocol back as given (one entry per address, the host resolver is
asked with one plain type), `""` is the own machine, `"[v6]"`/`"[v6]:port"` are literals. `WSAAccept` calls its condition
function on a connection the host already accepted: CF_REJECT resets it, CF_DEFER keeps it on the listener (one slot)
for the next `accept`/`WSAAccept`/`AcceptEx`; the listener stays readable and FD_ACCEPT is reported again.
`SO_SNDBUF`/`SO_RCVBUF` read back as set; the host buffers only grow (Windows still takes a larger send or datagram
whole). A failed `connect` can be repeated (the host's one-off answer with the old result is retried). `socket` with
type 0 takes the protocol's type (TCP without one), as `getaddrinfo` results without a socket type need it. `ConnectEx`
always completes through its OVERLAPPED, also when the host refuses at once.
`connect` to an address that does not answer ends after 21 s or `TCP_MAXRT` (the host's `TCP_USER_TIMEOUT`, taken off once connected).
UDP datagrams leave without "don't fragment" unless the program asks for it. `SO_RCVBUF` of a UDP socket counts the bytes of the
datagrams on Windows, Linux adds about 800 per datagram: the host is asked for five times the value, as far as its
`net.core.rmem_max` allows (`TITANIA_DEBUG=1` names it when it cuts; raise it when many small datagrams get lost).
A non-blocking `send` takes everything at once, as on Windows; what the kernel's buffer does not hold waits in `tt_sock::snd_buf`.
After `closesocket` it still arrives, even when the process is terminated right away: the first such rest starts one
`titania --send-rest` for the process (`snd_rest_run`, `ws2_32_sock.cpp`), which gets every further rest over a channel. It holds nothing of the
process but these sockets, gives a rest up (with a reset) after 30 s without progress, and ends when the process and its rests have.
While a rest is kept the host socket has `SO_LINGER {1, 0}`, so a process that ends without `closesocket` resets the connection, as on Windows;
`getsockopt` answers with the program's own value (`sock_linger`).
One native reactor thread watches sockets with epoll for overlapped operations (events, IOCP,
completion routines), `AcceptEx`/`ConnectEx`, `WSAEventSelect` and `WSAAsyncSelect`. Both select
kinds share the network-event state (mask, events reported but not yet re-enabled by
`recv`/`send`/`accept`/`connect`, error codes); `WSAAsyncSelect` posts one message per event from the
reactor through the native-thread post path (`tt_post_native`), under the socket lock, so nothing
arrives after a new selection or `closesocket`.
NT-level I/O (`src/nt_io.h`): `NtReadFile`/`NtWriteFile`/`NtFsControlFile`/`NtDeviceIoControlFile` on an asynchronous handle
run on the same engine as the Win32 calls; a `tt_nt_req` (one slab, known by its address) is the OVERLAPPED the engine
sees, and `tt_overlapped_complete` turns its end into the IO_STATUS_BLOCK, event, APC or packet of the NT call.
`\Device\Afd` (`src/ws2_32_afd.cpp`) opens as a socket object without a family; IOCTL_AFD_POLL (wepoll, libuv, mio)
watches sockets through the reactor (`tt_sock.afd_want` adds to the epoll mask, `process` completes the polls).
Cancelling and closing wait for completions the reactor has under way (`finishing`), so none writes afterwards.
`WSAAsyncGetHostByName`/`ByAddr`, `WSAAsyncGetServByName`/`ByPort` and `WSAAsyncGetProtoByName`/
`ByNumber` look up on a native thread each and copy Windows' `hostent`/`servent`/`protoent` layout
(pointers into the caller's buffer, 32/64-bit) before posting; the copy and `WSACancelAsyncRequest`
share a lock, so a cancelled request never touches the buffer. `getprotobyname` uses Windows'
protocol table, not the host's `/etc/protocols`.
`wsock32` has its own ordinal numbers (`#10`-`#12` are `inet_addr`/`inet_ntoa`/`ioctlsocket`, not
ws2_32's order) and Winsock 1.1 `IPPROTO_IP` option numbers in its `getsockopt`/`setsockopt`; the
rest resolves through the group (ws2_32, mswsock). mswsock carries the NT4 name-service calls
(`EnumProtocols`, `GetTypeByName`/`GetNameByType` on `SVCID_TCP`/`SVCID_UDP` GUIDs from the services
database, `GetAddressByName` as `CSADDR_INFO`) and the BSD extras (`dn_expand`, `rresvport`,
`inet_network`). Blocking hooks answer Winsock 1.1 callers only, as on Windows.
Network state (`src/netlist.h`): an adapter is connected when it is up with a carrier (`IFF_RUNNING`);
iphlpapi (OperStatus), SIO_ADDRESS_LIST_QUERY, NLA (`WSALookupServiceBegin` on the NLA class) and
netprofm (Network List Manager, one network and connection per connected adapter) all use that rule
and the same connectivity (Internet when the kernel routes a public address through the adapter,
RTM_GETROUTE; no NCSI probe). IP Helper's netlink monitor drives NotifyAddrChange, SIO_ADDRESS_LIST_CHANGE,
NotifyIpInterfaceChange (the changed interface) and the NLM events (also on route changes); a link
message counts only when an interface appears, goes or changes up/carrier state, an address message
only when an address appears or goes (not IPv6 lifetime refreshes). NLM sinks of an STA are called on
their thread through its message loop (orpc's apartment queue), other sinks on the monitor thread.
rasapi32 is the RAS client of a machine without dial-up/VPN devices or connections: connection and device
enumerations succeed with 0 (structure sizes of every ras.h version checked, ERROR_INVALID_SIZE), connection handles
are invalid, RasConnectionNotification on all connections registers, RasDial finds no device. The .NET Framework's
proxy detection (`WebRequest.DefaultWebProxy`) calls it; without the DLL every .NET HTTP request failed.
Its phonebook is real (`src/rasapi32_pbk.cpp`): Windows' rasphone.pbk files (`%ProgramData%` for all users and
`%APPDATA%`, `Microsoft\Network\Connections\Pbk`, or a file a program names), one `[entry]` section each, every
RASENTRY field under the key Windows writes. Readers take no lock: writers lock the phonebook itself (flock, also
across processes; re-opened when another writer replaced it meanwhile) and replace it whole (temporary file,
rename); an entry nothing changed is written back byte for byte, a changed one keeps the keys rasapi32 does not
know. Only regular files up to 8 MiB are read. Credentials, dial parameters, pre-shared keys and EAP user data
never go into the file: a CryptProtectData record per entry (its DialParamsUID; the user's also by SID, all users'
machine-protected) below `HKLM\SECURITY\Runtime\Ras`, which the registry API does not open to programs (Windows: LSA
secrets); passwords come back only as the handle `****************`. That is no barrier against a process of the
same Linux user: the hive and the DPAPI key file can be read through Z: like any file of the prefix. A writer
holds the phonebook's lock while it changes a record (no lost update across processes). A phonebook without write
access or with READONLY in `user.DOSATTRIB` is not changed (ERROR_CANNOT_WRITE_PHONEBOOK); a write keeps the file's
mode and `user.*` attributes. RasRegisterEntryChangeNotification registers and never signals.
