/* tests/wave_879.c lines 171-239, unchanged; which commit: lines17.h */
#line 171 "wave_879.c"
    /* 4. connect(AF_UNSPEC) resets cached bound_fd; the socket stays bound, also when only connect() had bound it
     *    (Win11 26100 x64 and x86: the recvfrom of c3 in this test waited there, it did not fail). */
    u_long nb = 1;
    SOCKET c3 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(c3 != INVALID_SOCKET, "socket(c3)");
    CHECK(connect(c3, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(c3)");
    struct sockaddr_in unspec;
    memset(&unspec, 0, sizeof unspec);
    unspec.sin_family = AF_UNSPEC;
    CHECK(connect(c3, (struct sockaddr *)&unspec, sizeof unspec) == 0, "connect(c3, AF_UNSPEC)");
    fromlen = sizeof from;
    CHECK(ioctlsocket(c3, FIONBIO, &nb) == 0, "c3 FIONBIO");
    CHECK(recvfrom(c3, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK,
          "c3 still bound after AF_UNSPEC err=%d", WSAGetLastError());
    CHECK((nb = 0, ioctlsocket(c3, FIONBIO, &nb)) == 0, "c3 blocking again");
    /* After AF_UNSPEC (-2 sentinel), sendto() re-autobinds c3 and recvfrom() succeeds via getsockname() fallback */
    CHECK(sendto(c3, "r1", 2, 0, (struct sockaddr *)&sa, sizeof sa) == 2, "c3 sendto after AF_UNSPEC err=%d", WSAGetLastError());
    fromlen = sizeof from;
    CHECK(recvfrom(u, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "r1", 2) == 0,
          "u recv c3 after AF_UNSPEC");
    CHECK(sendto(u, "r2", 2, 0, (struct sockaddr *)&from, fromlen) == 2, "u echo c3");
    fromlen = sizeof from;
    CHECK(recvfrom(c3, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "r2", 2) == 0,
          "c3 recvfrom after AF_UNSPEC+sendto err=%d", WSAGetLastError());
    closesocket(c3);

    /* After AF_UNSPEC (-2 sentinel), explicit bind() + recvfrom() succeeds */
    SOCKET c4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(c4 != INVALID_SOCKET, "socket(c4)");
    DWORD limit = 1000;   /* a call below that fails must not wait for ever */
    CHECK(setsockopt(c4, SOL_SOCKET, SO_RCVTIMEO, (char *)&limit, sizeof limit) == 0, "SO_RCVTIMEO(c4)");
    CHECK(connect(c4, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(c4)");
    CHECK(connect(c4, (struct sockaddr *)&unspec, sizeof unspec) == 0, "connect(c4, AF_UNSPEC)");
    fromlen = sizeof from;
    CHECK(recvfrom(c4, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "c4 unbound after AF_UNSPEC err=%d", WSAGetLastError());
    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof sa4);
    sa4.sin_family = AF_INET;
    sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(c4, (struct sockaddr *)&sa4, sizeof sa4) == 0, "bind(c4) after AF_UNSPEC err=%d", WSAGetLastError());
    int slen4 = sizeof sa4;
    CHECK(getsockname(c4, (struct sockaddr *)&sa4, &slen4) == 0 && sa4.sin_port != 0, "getsockname(c4)");
    CHECK(sendto(c, "b4", 2, 0, (struct sockaddr *)&sa4, sizeof sa4) == 2, "sendto c4");
    fromlen = sizeof from;
    CHECK(recvfrom(c4, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "b4", 2) == 0,
          "c4 recvfrom after AF_UNSPEC+bind err=%d", WSAGetLastError());
    closesocket(c4);

    /* Explicitly bound to a non-zero port: connect then AF_UNSPEC stays bound */
    SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u2 != INVALID_SOCKET, "socket(u2)");
    struct sockaddr_in sa2;
    memset(&sa2, 0, sizeof sa2);
    sa2.sin_family = AF_INET;
    sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int bound_explicit = 0;
    for (int p = 49200; p < 49300; p++) {
        sa2.sin_port = htons((uint16_t)p);
        if (bind(u2, (struct sockaddr *)&sa2, sizeof sa2) == 0) { bound_explicit = 1; break; }
    }
    CHECK(bound_explicit, "explicit port bind(u2)");
    CHECK(connect(u2, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(u2, u)");
    CHECK(connect(u2, (struct sockaddr *)&unspec, sizeof unspec) == 0, "connect(u2, AF_UNSPEC)");
    CHECK(sendto(c, "ok", 2, 0, (struct sockaddr *)&sa2, sizeof sa2) == 2, "sendto after u2 AF_UNSPEC");
    fromlen = sizeof from;
    CHECK(recvfrom(u2, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "ok", 2) == 0,
          "u2 still bound after AF_UNSPEC err=%d", WSAGetLastError());
    closesocket(u2);
