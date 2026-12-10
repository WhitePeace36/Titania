/* ws2_32 functions Wine's tests leave out: name lookups of addresses, WSAConnect, the provider list. Loopback only. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2spi.h>
#include "wine/test.h"

static const struct sockaddr_in loopback = { AF_INET, 0, { { { 127, 0, 0, 1 } } } };

static void test_getnameinfo(void)
{
    struct sockaddr_in addr = loopback;
    struct sockaddr_in6 addr6 = { AF_INET6 };
    char host[NI_MAXHOST], serv[NI_MAXSERV];
    int ret;

    addr.sin_port = htons( 80 );
    ret = getnameinfo( (struct sockaddr *)&addr, sizeof(addr), host, sizeof(host), serv, sizeof(serv),
                       NI_NUMERICHOST | NI_NUMERICSERV );
    ok( !ret, "got %d\n", ret );
    ok( !strcmp( host, "127.0.0.1" ) && !strcmp( serv, "80" ), "got %s, %s\n", host, serv );
    addr6.sin6_addr.s6_addr[15] = 1;
    ret = getnameinfo( (struct sockaddr *)&addr6, sizeof(addr6), host, sizeof(host), NULL, 0, NI_NUMERICHOST );
    ok( !ret && !strcmp( host, "::1" ), "got %d, %s\n", ret, host );
    ret = getnameinfo( (struct sockaddr *)&addr, sizeof(addr), NULL, 0, NULL, 0, 0 );
    ok( ret == EAI_NONAME, "got %d\n", ret );
    ret = getnameinfo( NULL, sizeof(addr), host, sizeof(host), NULL, 0, NI_NUMERICHOST );
    ok( ret == WSAEFAULT, "got %d\n", ret );
    ret = getnameinfo( (struct sockaddr *)&addr, 4, host, sizeof(host), NULL, 0, NI_NUMERICHOST );
    ok( ret == WSAEFAULT, "got %d\n", ret );
}

static void test_gethostbyaddr(void)
{
    struct hostent *he = gethostbyaddr( (const char *)&loopback.sin_addr, 4, AF_INET );

    ok( he != NULL, "error %d\n", WSAGetLastError() );
    if (he)
    {
        ok( he->h_name && he->h_name[0], "no name\n" );
        ok( he->h_addrtype == AF_INET && he->h_length == 4, "type %d, length %d\n", he->h_addrtype, he->h_length );
        ok( he->h_addr_list[0] && !memcmp( he->h_addr_list[0], &loopback.sin_addr, 4 ), "wrong address\n" );
    }
    he = gethostbyaddr( NULL, 4, AF_INET );
    ok( !he && WSAGetLastError() == WSAEFAULT, "got %p, error %d\n", he, WSAGetLastError() );
}

static void test_WSAConnect(void)
{
    struct sockaddr_in addr = loopback, peer;
    SOCKET server, client;
    int len = sizeof(addr), ret;

    server = socket( AF_INET, SOCK_STREAM, 0 );
    ret = bind( server, (struct sockaddr *)&addr, sizeof(addr) );
    ok( !ret, "error %d\n", WSAGetLastError() );
    ret = listen( server, 1 );
    ok( !ret, "error %d\n", WSAGetLastError() );
    getsockname( server, (struct sockaddr *)&addr, &len );

    client = socket( AF_INET, SOCK_STREAM, 0 );
    ret = WSAConnect( client, (struct sockaddr *)&addr, 4, NULL, NULL, NULL, NULL );
    ok( ret == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "got %d, error %d\n", ret, WSAGetLastError() );
    ret = WSAConnect( client, (struct sockaddr *)&addr, sizeof(addr), NULL, NULL, NULL, NULL );
    ok( !ret, "error %d\n", WSAGetLastError() );
    len = sizeof(peer);
    ret = getpeername( client, (struct sockaddr *)&peer, &len );
    ok( !ret && peer.sin_port == addr.sin_port, "got %d, port %u\n", ret, ntohs( peer.sin_port ) );
    ret = WSAConnect( client, (struct sockaddr *)&addr, sizeof(addr), NULL, NULL, NULL, NULL );
    ok( ret == SOCKET_ERROR && WSAGetLastError() == WSAEISCONN, "got %d, error %d\n", ret, WSAGetLastError() );
    closesocket( client );
    closesocket( server );
    ret = WSAConnect( client, (struct sockaddr *)&addr, sizeof(addr), NULL, NULL, NULL, NULL );
    ok( ret == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK, "got %d, error %d\n", ret, WSAGetLastError() );
}

static void test_WSASetEvent(void)
{
    WSAEVENT event = WSACreateEvent();
    BOOL ret;

    ok( WSAWaitForMultipleEvents( 1, &event, FALSE, 0, FALSE ) == WSA_WAIT_TIMEOUT, "signaled\n" );
    ret = WSASetEvent( event );
    ok( ret, "error %d\n", WSAGetLastError() );
    ok( WSAWaitForMultipleEvents( 1, &event, FALSE, 0, FALSE ) == WSA_WAIT_EVENT_0, "not signaled\n" );
    WSACloseEvent( event );
    ret = WSASetEvent( event );
    ok( !ret && WSAGetLastError() == WSA_INVALID_HANDLE, "got %d, error %d\n", ret, WSAGetLastError() );
}

static void test_WSCEnumProtocols(void)
{
    WSAPROTOCOL_INFOW *info;
    DWORD len = 0;
    int ret, err = 0, i, tcp = 0;

    ret = WSCEnumProtocols( NULL, NULL, &len, &err );
    ok( ret == SOCKET_ERROR && err == WSAENOBUFS, "got %d, error %d\n", ret, err );
    ok( len >= sizeof(*info), "length %lu\n", len );
    info = malloc( len );
    ret = WSCEnumProtocols( NULL, info, &len, &err );
    ok( ret > 0, "got %d, error %d\n", ret, err );
    for (i = 0; i < ret; i++) if (info[i].iAddressFamily == AF_INET && info[i].iProtocol == IPPROTO_TCP) tcp++;
    ok( tcp, "no TCP provider\n" );
    free( info );
}

START_TEST(names)
{
    WSADATA data;

    WSAStartup( MAKEWORD( 2, 2 ), &data );
    test_getnameinfo();
    test_WSAConnect();
    test_WSASetEvent();
    test_WSCEnumProtocols();
    test_gethostbyaddr();
    WSACleanup();
}
