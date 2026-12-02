#!/usr/bin/env python3
"""Fixtures for the trust tests in tests/crypt32.c (regenerate: python3 -I tests/crypt32_trust_fixtures.py > tests/crypt32_trust_fixtures.h).
- Two real roots of the Microsoft Root Program that Linux CA bundles lack, with one intermediate each
  (public certificates copied from Authenticode signatures: Newtonsoft.Json.dll of the .NET 9 SDK and
  python.exe 3.14): DigiCert CS RSA4096 Root G5 -> .NET Foundation Projects Code Signing CA2, and
  Microsoft Identity Verification Root Certificate Authority 2020 -> Microsoft ID Verified Code Signing PCA 2021.
  authroot.stl restricts both roots to code signing and time stamping.
- A throwaway root (SHA-256) with two leaves whose signatures use MD5 and MD4 (openssl signs the
  DigestInfo raw: no current tool signs certificates with these hashes)."""
import base64, hashlib, os, struct, subprocess, sys, tempfile

REAL = {
    'g5_root': '''-----BEGIN CERTIFICATE-----
MIIFZDCCA0ygAwIBAgIQBs7hMb5tVcgH98DH+0TmIDANBgkqhkiG9w0BAQwFADBM
MQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xJDAiBgNVBAMT
G0RpZ2lDZXJ0IENTIFJTQTQwOTYgUm9vdCBHNTAeFw0yMTAxMTUwMDAwMDBaFw00
NjAxMTQyMzU5NTlaMEwxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwg
SW5jLjEkMCIGA1UEAxMbRGlnaUNlcnQgQ1MgUlNBNDA5NiBSb290IEc1MIICIjAN
BgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtjNzgNhiA3AULBEcOV58rnyDhh3+
Ji9MJK2L6oNfqbw9W/wLmEwCRzDs4v7s6DRbZl6/O9cspiX/jFmz3+rafCnZRlBy
CB1u0RsK3R/NmYn6Dw9zxOGcHXUyzW+X2ipqlbJsyQnQ6gt7fRcGSZnv1t7gyFPU
rsZ38Ya7Ixy4wN9Z94590e+C5iaLWji1/3XVstlPCfM3iFDaEaSKFBTRUwQAffNq
RBj+UHAyBxyomg46HcUKH24LJmm3PKJXcCyG+kxulalYQ7msEtb/P+3XQxdrTM6e
xJCr//oQUJqjkFfW54wQrp8WGs81HX/Xdu2KnDWnKLinXSH8MDfd3ggZTxXG56ba
kEeO95RTTI5TAr79meXqhtCvAwLTm6qT8asojiAB/0z7zLcpQPWHpBITBR9DbtdR
UJ84tCDtFwkSj8y5Ga+fzb5pEdOvVRBtF4Z5llLGsgCd5a84sDX0iGuPDgQ9fO6v
zdNqEErGzYbKIj2hSlz7Dv+I31xip8C5HtmsbH44N/53kyXChYpPtTcGWgaBFPHO
lJ2ZkeoyWs5nPW4EZq0MTy2jLvee9Xid9wr9fo/jQopVlrzxnzct/J5flf6MGBv8
jv1LkK/XA2gSY6zik6eiywTlT2TOA/rGFJ/Zi+jM1GKMa+QALBmfGgbGMYFU+1Mk
mq9Vmbqdda64wt0CAwEAAaNCMEAwHQYDVR0OBBYEFGgBk7HSSkBCaZRGLBxaiKkl
tEdPMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEB
DAUAA4ICAQCS/O64AnkXAlF9IcVJZ6ek8agkOOsMaOpaQmuc9HPBaUotszcFUEKY
kp4GeSwuBpn2798roM2zkgGDtaDLJ7U8IxqYSaLsLZmlWUOs0rGT1lfXHLyT1sZA
4bNvGVW3E9flQzOktavL2sExZA101iztw41u67uvGUdhYS3A9AW5b3jcOvdCQGVT
kb2ZDZOSVKapN1krm8uZxrw99wSE8JQzHQ+CWjnLLkXDKBmjspuYyPwxa2CP9umG
KLzgPH10XRaJW2kkxxCLxEu7Nk/UWT/DsKSRmfgu0UoBnfWIEu+/WhFqWU9Za1pn
84+0Ew/A2C89KHKqGX8RfWpbn5XnX7eUT/E+oVr/Lcyd3yd3jzJzHGcKdvP6XLG/
vB29DCibsscXZwszD8O9Ntz7ukILq+2Ew2LWhBapsQdrqW7uxs/msEQpwvCzYYAq
i2/SFFwlh1Rk86RMwaH4p2vq/uo6/HnbDo/cxvPJ1Gze6YOhjh0i7Mk6sgB73Dun
Qhp/3IupET2Op8Agb10JXUNE5o9mzKlbB/Hvm3oOs1ThlP0OLMaT11X9cZg1uAlK
/8YpKCz2Ui3bFBiSJ+IWfozK1GG+goeR65g3P79fXXc/NKwbOEOraHKZMh46Ghml
ozhMI9ej58zVKpIXkAtaS70WvfuGauKJmezkoFUYyaMIHxPgMghy0A==
-----END CERTIFICATE-----''',
    'g5_inter': '''-----BEGIN CERTIFICATE-----
MIIGkDCCBHigAwIBAgIQCt4y6VCbRKo0sdrxvA7IczANBgkqhkiG9w0BAQsFADBM
MQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xJDAiBgNVBAMT
G0RpZ2lDZXJ0IENTIFJTQTQwOTYgUm9vdCBHNTAeFw0yMTA3MTUwMDAwMDBaFw0z
MTA3MTQyMzU5NTlaMFsxCzAJBgNVBAYTAlVTMRgwFgYDVQQKEw8uTkVUIEZvdW5k
YXRpb24xMjAwBgNVBAMTKS5ORVQgRm91bmRhdGlvbiBQcm9qZWN0cyBDb2RlIFNp
Z25pbmcgQ0EyMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAznkpxwyD
+QKdO6sSwPBJD5wtJL9ncyIlhHFM8rWvU5lCCoMp9TcAiXvCIIaJCeOxjXFv0mar
aGhSr8SANVefC74HBfDTAl/JyoWmOfBxRY/30/0qivfUtoxrw91SR3Gu3eucWxxb
4b+hoIpTgbKU+//cnSvi8EmBTk7ntfFkAWw/6Lov+nMXU+qEzm/TuCT8qWX2IffL
kdXIt4UqQS8Jqjxn7cGLhjqDA9w+5zXpSxSu/JhKOecY05XcdGlGnQBPc8RBzUD3
ZzXMPoPBSFiH7UZs23iVmVXCJoU9IFaN3WSLD/jZ3TXE8RxJxoY1DODwr4t6kTSQ
dDPrx3aPrtAcJFblh3JMP0SpZZpV8DHALVZkKKfFu2SOL9Wv57MJ6M/mhfyUot2v
LVxVlWlplgwOhcHP7a40cVBczF/cAb+IBz+tuB1qwGGi4B3qnE2kpYju6xYz75hV
cfFqXGmy3+NMZIF6oMJUSLUZmU7HUDCUyMgHt6SP42r7vzRyPJEMXARiNwe5jI6o
AWxyeX6dN4ZXiBDa1lVaVuK8yUd7ShbETPbTPaZ5BaV/yxcl1rqExPqKzIH+y/a6
F33KXSYVGTSFcg/tSEd4vuXbBUuIf2UpPVkK+J2/0J/o8sBSkF3nFZ/USwrvcMKE
iINKokHvmivypLkhSfMIEismXSO6rke8ElECAwEAAaOCAV0wggFZMBIGA1UdEwEB
/wQIMAYBAf8CAQAwHQYDVR0OBBYEFCgOTIkcmZfxgfCPCN5XEku8uHjPMB8GA1Ud
IwQYMBaAFGgBk7HSSkBCaZRGLBxaiKkltEdPMA4GA1UdDwEB/wQEAwIBhjATBgNV
HSUEDDAKBggrBgEFBQcDAzB5BggrBgEFBQcBAQRtMGswJAYIKwYBBQUHMAGGGGh0
dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBDBggrBgEFBQcwAoY3aHR0cDovL2NhY2Vy
dHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0Q1NSU0E0MDk2Um9vdEc1LmNydDBFBgNV
HR8EPjA8MDqgOKA2hjRodHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRD
U1JTQTQwOTZSb290RzUuY3JsMBwGA1UdIAQVMBMwBwYFZ4EMAQMwCAYGZ4EMAQQB
MA0GCSqGSIb3DQEBCwUAA4ICAQA66iJQhuBqWcn+rukrkzv8/2CGpyWTqoospvt+
Nr2zsgl1xX97v588lngs94uqlTB90YLR4227PZQzHQAFEs0K0/UNUfoKPC9DZSn4
xJxjPsLaK8N+l4d6oZBAb7AXglpxfk4ocrzM0KWYTnaz3+lt0uGi8VgP8Wggh24F
LxzxxiC5SqwZ7wfU7w1g7YugDn6xbcH4+yd6ZpCnMDcxYkGKqOtjM7V3bd3Rbl/P
DySZ+chy/n6Q6ZNj9Oz/WFYlYOId7CMmI5SzbMWpqbdwvPNkrSYwFRtnRV9rwJo/
q9jctfwrG9FQBkHMXiLHRQPw4oEoROk0AYCm26zvdEqc1pPCIEQHtXyOW+GqX2MO
RRdiePFfmG8b1xlIw8iBJOorlbEJA6tvOpDTb1I5+ph6tM4DwrMrS0LbGPJv0ah9
fh26ZPta1xF0KC4/gdyqY7Bmij+X+atdrRZ0jdqcSHspWYc9U6SaXWKVXFwvkc0b
19dkzECS7ebrPQuC0+euLpvDMzHIafzL21XHB1+gncuwbt7/RknJoDbFKsx5x0qD
Q6vfJmrajyNAMd5fGQdgcUHs75G+KWvg7M4RtGRq6NHrXnBg1LHQlRbLDSCXbIoX
kywzzksKuxxm9sn2gdz0/v4o4vPQHrxk8Mj6i23U6h97uJQWVPhLWhQtcjc8MJmU
2i5xlA==
-----END CERTIFICATE-----''',
    'idv_root': '''-----BEGIN CERTIFICATE-----
MIIFzDCCA7SgAwIBAgIQVJjS0dRbGZVIE3nIEcCHmTANBgkqhkiG9w0BAQwFADB3
MQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMUgw
RgYDVQQDEz9NaWNyb3NvZnQgSWRlbnRpdHkgVmVyaWZpY2F0aW9uIFJvb3QgQ2Vy
dGlmaWNhdGUgQXV0aG9yaXR5IDIwMjAwHhcNMjAwNDE2MTgzNjE2WhcNNDUwNDE2
MTg0NDQwWjB3MQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBv
cmF0aW9uMUgwRgYDVQQDEz9NaWNyb3NvZnQgSWRlbnRpdHkgVmVyaWZpY2F0aW9u
IFJvb3QgQ2VydGlmaWNhdGUgQXV0aG9yaXR5IDIwMjAwggIiMA0GCSqGSIb3DQEB
AQUAA4ICDwAwggIKAoICAQCzkSoHgwZn/Z6d4MfAt6TmQgR/D6bbX/vVWtdFoPt3
C/CA86ZtWk15U9ighoRXRSDHolT7x6K/isduNfOiFcQvTuNKhZZJDf++mdgU9rwn
B+5Cmyv1C5IG5P1pE2WokXLymITrgz0O5NdxEkghyw3t9kdJt5v5yccXtoRP/7is
mtdzZ0mF44a9N0DQJYbU3rXCbWJq1al4vC1vSfnlbBQU/RTH02UWN97LbrxeKY39
YpsVLNYF5rmJMjOjYsfX1lJnCMQu9FYrnguHzOyntKaq6wXNGVelOgsEJxyRZ54t
Yi0vHr7awCDLBBnKM/uJvpjicqByNb554ZyDb+RtF2+Q8z0AhnU4jtDgSZq729P4
MMrVV4hoTXLTv21/cdj9vQ2ukmRIt1tveSa1zZuVIYTR7w8yPXtXjPNFB0x84F4Y
DjV2i22eyzZ0qwX44HNdMlaUZ5clCsY1PZSX58FEi4D9wfj0dBnlMPYG+yFXPgYc
i2sVhidJe4KTylnodUfoPzj0x1N5oLa04lxR771fOMET5ngMlVouxUBZKMwPJMDs
ugl3I5k4prYc2se6ILbXN9h/N68I4ztx225zG32ZcrDkhjNZdLUWAHtQbcaGE9r9
xDmCPSQAmmDaupTABVEsNKxQmROHu7MFgLJNMAJcuCaDXbRjc++uI5VPYCi+N9Vb
pQIDAQABo1QwUjAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNV
HQ4EFgQUyH7SaoUqG8oZmAQHJ89QEE9oqKIwEAYJKwYBBAGCNxUBBAMCAQAwDQYJ
KoZIhvcNAQEMBQADggIBAK9q3eYZ5y2UQxlOy+lQlWSlA5ECi+I2gDsVolLCFhm2
alpddEMw9Jv/YHQJsSEekBZtxSSPXGaIY/RPzH3yEkxAEIsBn9qpyK7ylRvPnQXr
ST50oGhb5VYsZRyCflPaVtlGF3mSRcQQNghSKRfLL6byftRpJIoej7BzDcwcSquy
qu2nkWMBZCKoMrh+MiizZ3MtkbTcMQEL90cKpvHXSu1WYMQsCKN7QLC8dCdSh9a+
iN03ioluZ4gd9cldoP62qzqA1xqXPBc2IkEerE3Vg+Y8OL1PMOlUqdO2BMMydmG7
sBjFKxizwIDVt5WwXlFNIvzsWKro2JS0pS7tkt7nGHwhV91VY/e/bc0f0qZ3KHDH
4ls6WwjSW07IAJaz4YM2r4YKZVx09ursemp0oPBL7u+Uo6xQ8oft1zowg8n7fVe+
5eP4QcrlZK6zo+xY7IWazO+56vNWGLlcc5qvxXcXg1nbNxoYclSlQdK2I3WjQ5rl
d3yWebdBjb/s3ICgn9F3dVhfNRPgJRpnC33OJfoHCuRhIdjUHOUHxjaZ9JbQxhX+
Ts3Xroud2xb9BMaSvdSI5qmjqrv3ZDg7X8wM0DW+dBkDpsWqTKJhNoI+HfMrvJdd
20t4Oy31O+9gI+j17AsjNpWvmGa/U9N7uGlKKpZmacSUxvRfbqyYeIiABlyisu2i
-----END CERTIFICATE-----''',
    'idv_inter': '''-----BEGIN CERTIFICATE-----
MIIHnjCCBYagAwIBAgITMwAAAAeHozSje6WOHAAAAAAABzANBgkqhkiG9w0BAQwF
ADB3MQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9u
MUgwRgYDVQQDEz9NaWNyb3NvZnQgSWRlbnRpdHkgVmVyaWZpY2F0aW9uIFJvb3Qg
Q2VydGlmaWNhdGUgQXV0aG9yaXR5IDIwMjAwHhcNMjEwNDAxMjAwNTIwWhcNMzYw
NDAxMjAxNTIwWjBjMQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENv
cnBvcmF0aW9uMTQwMgYDVQQDEytNaWNyb3NvZnQgSUQgVmVyaWZpZWQgQ29kZSBT
aWduaW5nIFBDQSAyMDIxMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA
svDArxmIKOLdVHpMSWxpCFUJtFL/ekr4weslKPdnF3cpTeuV8veqtmKVgok2rO0D
05BpyvUDCg1wdsoEtuxACEGcgHfjPF/nZsOkg7c0mV8hpMT/GvB4uhDvWXMIeQPs
DgCzUGzTvoi76YDpxDOxhgf8JuXWJzBDoLrmtThX01CE1TCCvH2sZD/+Hz3RDwl2
MsvDSdX5rJDYVuR3bjaj2QfzZFmwfccTKqMAHlrz4B7ac8g9zyxlTpkTuJGtFnLB
GasoOnn5NyYlf0xF9/bjVRo4Gzg2Yc7KR7yhTVNiuTGH5h4eB9ajm1OCShIyhrKq
gOkc4smz6obxO+HxKeJ9bYmPf6KLXVNLz8UaeARo0BatvJ82sLr2gqlFBdj1sYfq
Of00Qm/3B4XGFPDK/H04kteZEZsBRc3VT2d/iVd7OTLpSH9yCORV3oIZQB/Qr4nD
4YT/lWkhVtw2v2s0TnRJubL/hFMIQa86rcaGMhNsJrhysLNNMeBhiMezU1s5zpus
f54qlYu2v5sZ5zL0KvBDLHtL8F9gn6jOy3v7Jm0bbBHjrW5yQW7S36ALAt03QDpw
W1JG1Hxu/FUXJbBO2AwwVG4Fre+ZQ5Od8ouwt59FpBxVOBGfN4vN2m3fZx1gqn52
GvaiBz6ozorgIEjn+PhUXILhAV5Q/ZgCJ0u2+ldFGjcCAwEAAaOCAjUwggIxMA4G
A1UdDwEB/wQEAwIBhjAQBgkrBgEEAYI3FQEEAwIBADAdBgNVHQ4EFgQU2UEpsA8P
Y2zvadf1zSmepEhqMOYwVAYDVR0gBE0wSzBJBgRVHSAAMEEwPwYIKwYBBQUHAgEW
M2h0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvRG9jcy9SZXBvc2l0b3J5
Lmh0bTAZBgkrBgEEAYI3FAIEDB4KAFMAdQBiAEMAQTAPBgNVHRMBAf8EBTADAQH/
MB8GA1UdIwQYMBaAFMh+0mqFKhvKGZgEByfPUBBPaKiiMIGEBgNVHR8EfTB7MHmg
d6B1hnNodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NybC9NaWNyb3Nv
ZnQlMjBJZGVudGl0eSUyMFZlcmlmaWNhdGlvbiUyMFJvb3QlMjBDZXJ0aWZpY2F0
ZSUyMEF1dGhvcml0eSUyMDIwMjAuY3JsMIHDBggrBgEFBQcBAQSBtjCBszCBgQYI
KwYBBQUHMAKGdWh0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvY2VydHMv
TWljcm9zb2Z0JTIwSWRlbnRpdHklMjBWZXJpZmljYXRpb24lMjBSb290JTIwQ2Vy
dGlmaWNhdGUlMjBBdXRob3JpdHklMjAyMDIwLmNydDAtBggrBgEFBQcwAYYhaHR0
cDovL29uZW9jc3AubWljcm9zb2Z0LmNvbS9vY3NwMA0GCSqGSIb3DQEBDAUAA4IC
AQB/JSqe/tSr6t1mCttXI0y6XmyQ41uGWzl9xw+WYhvOL47BV09Dgfnm/tU4ieeZ
7NAR5bguorTCNr58HOcA1tcsHQqt0wJsdClsu8bpQD9e/al+lUgTUJEV80Xhco7x
dgRrehbyhUf4pkeAhBEjABvIUpD2LKPho5Z4DPCT5/0TlK02nlPwUbv9URREhVYC
tsDM+31OFU3fDV8BmQXv5hT2RurVsJHZgP4y26dJDVF+3pcbtvh7R6NEDuYHYihf
mE2HdQRq5jRvLE1Eb59PYwISFCX2DaLZ+zpU4bX0I16ntKq4poGOFaaKtjIA1vRE
lItaOKcwtc04CBrXSfyL2Op6mvNIxTk4OaswIkTXbFL81ZKGD+24uMCwo/pLNhn7
VHLfnxlMVzHQVL+bHa9KhTyzwdG/L6uderJQn0cGpLQMStUuNDArxW2wF16QGZ1N
tBWgKA8Kqv48M8HfFqNifN6+zt6J0GwzvU8g0rYGgTZR8zDEIJfeZxwWDHpSxB5F
J1VVU1LIAtB7o9PXbjXzGifaIMYTzU4YKt4vMNwwBmetQDHhdAtTPplOXrnI9SI6
HeTtjDD3iUN/7ygbahmYOHk7VB7fwT4ze+ErCbMh6gHV1UuXPiLciloNxH6K4aMf
ZN1oLVk6YFeIJEokuPgNPa6EnTiOL60cPqfny+Fq8UiuZw==
-----END CERTIFICATE-----''',
}

def md4(m):
    """RFC 1320"""
    f = lambda x, y, z: x & y | ~x & z
    g = lambda x, y, z: x & y | x & z | y & z
    h = lambda x, y, z: x ^ y ^ z
    rl = lambda x, n: (x << n | x >> (32 - n)) & 0xffffffff
    ml = len(m) * 8
    m += b'\x80' + b'\0' * ((55 - len(m)) % 64) + struct.pack('<Q', ml)
    a, b, c, d = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    for i in range(0, len(m), 64):
        x = struct.unpack('<16I', m[i:i + 64]); aa, bb, cc, dd = a, b, c, d
        for k in range(16):
            s = (3, 7, 11, 19)[k % 4]; idx = k
            if k % 4 == 0: a = rl((a + f(b, c, d) + x[idx]) & 0xffffffff, s)
            elif k % 4 == 1: d = rl((d + f(a, b, c) + x[idx]) & 0xffffffff, s)
            elif k % 4 == 2: c = rl((c + f(d, a, b) + x[idx]) & 0xffffffff, s)
            else: b = rl((b + f(c, d, a) + x[idx]) & 0xffffffff, s)
        for k in range(16):
            s = (3, 5, 9, 13)[k % 4]; idx = (k % 4) * 4 + k // 4
            if k % 4 == 0: a = rl((a + g(b, c, d) + x[idx] + 0x5a827999) & 0xffffffff, s)
            elif k % 4 == 1: d = rl((d + g(a, b, c) + x[idx] + 0x5a827999) & 0xffffffff, s)
            elif k % 4 == 2: c = rl((c + g(d, a, b) + x[idx] + 0x5a827999) & 0xffffffff, s)
            else: b = rl((b + g(c, d, a) + x[idx] + 0x5a827999) & 0xffffffff, s)
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for k in range(16):
            s = (3, 9, 11, 15)[k % 4]; idx = order[k]
            if k % 4 == 0: a = rl((a + h(b, c, d) + x[idx] + 0x6ed9eba1) & 0xffffffff, s)
            elif k % 4 == 1: d = rl((d + h(a, b, c) + x[idx] + 0x6ed9eba1) & 0xffffffff, s)
            elif k % 4 == 2: c = rl((c + h(d, a, b) + x[idx] + 0x6ed9eba1) & 0xffffffff, s)
            else: b = rl((b + h(c, d, a) + x[idx] + 0x6ed9eba1) & 0xffffffff, s)
        a, b, c, d = (a + aa) & 0xffffffff, (b + bb) & 0xffffffff, (c + cc) & 0xffffffff, (d + dd) & 0xffffffff
    return struct.pack('<4I', a, b, c, d)

assert md4(b'abc').hex() == 'a448017aaf21d8525fc10ae87aa6729d'   # RFC 1320 A.5

def der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag]) + ln + body

def tlv(b, i):
    t = b[i]; i += 1; l = b[i]; i += 1
    if l & 0x80: n = l & 0x7f; l = int.from_bytes(b[i:i + n], 'big'); i += n
    return t, i, l

def ossl(*a, **k): return subprocess.run(['openssl', *a], check=True, capture_output=True, **k).stdout

def resign(cert_der, key, alg):
    """the certificate with signature algorithm `alg` (md5/md4 with RSA) in both places, signed again"""
    oid = {'md5': bytes.fromhex('2a864886f70d010104'), 'md4': bytes.fromhex('2a864886f70d010103')}[alg]
    algid = der(0x30, der(0x06, oid) + b'\x05\x00')
    t, v, n = tlv(cert_der, 0); t, tv, tn = tlv(cert_der, v)
    tbs = cert_der[tv:tv + tn]
    out = b''; i = 0; idx = 0
    while i < len(tbs):   # TBSCertificate: [0] version, serial, signature AlgorithmIdentifier, ...
        t, ev, en = tlv(tbs, i)
        el = tbs[i:ev + en]
        out += algid if idx == 2 else el
        i = ev + en; idx += 1
    tbs = der(0x30, out)
    hsh = hashlib.md5(tbs).digest() if alg == 'md5' else md4(tbs)
    digest_info = der(0x30, der(0x30, der(0x06, {'md5': bytes.fromhex('2a864886f70d0205'), 'md4': bytes.fromhex('2a864886f70d0204')}[alg]) + b'\x05\x00') + der(0x04, hsh))
    with tempfile.NamedTemporaryFile(dir=os.environ.get('TMPDIR')) as f:
        f.write(digest_info); f.flush()
        sig = ossl('pkeyutl', '-sign', '-inkey', key, '-in', f.name, '-pkeyopt', 'rsa_padding_mode:pkcs1')
    return der(0x30, tbs + algid + der(0x03, b'\0' + sig))

def carray(name, d):
    rows = ',\n'.join('    ' + ','.join('0x%02x' % c for c in d[i:i + 20]) for i in range(0, len(d), 20))
    return f'static const unsigned char {name}[{len(d)}] = {{\n{rows}\n}};'

def main():
    out = ['/* generated by tests/crypt32_trust_fixtures.py */']
    for k, pem in REAL.items():
        out.append(carray('tr_' + k, base64.b64decode(''.join(pem.strip().split('\n')[1:-1]))))
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as w:
        os.chdir(w)
        open('ext.cnf', 'w').write('[req]\ndistinguished_name=dn\n[dn]\n[root]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n'
                                   '[leaf]\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,codeSigning\nauthorityKeyIdentifier=keyid\n')
        ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'root.key', '-out', 'root.pem', '-subj', '/CN=Titania Weak Hash Test Root', '-days', '36500', '-config', 'ext.cnf', '-extensions', 'root', '-sha256')
        ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=Titania Weak Hash Test Leaf', '-config', 'ext.cnf')
        ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-set_serial', '7', '-days', '36500', '-extfile', 'ext.cnf', '-extensions', 'leaf', '-sha256', '-out', 'leaf.pem')
        root = ossl('x509', '-in', 'root.pem', '-outform', 'DER'); leaf = ossl('x509', '-in', 'leaf.pem', '-outform', 'DER')
        out.append(carray('tr_weak_root', root))
        out.append(carray('tr_weak_sha256', leaf))
        out.append(carray('tr_weak_md5', resign(leaf, 'root.key', 'md5')))
        out.append(carray('tr_weak_md4', resign(leaf, 'root.key', 'md4')))
    print('\n'.join(out))

main()
