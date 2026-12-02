#!/usr/bin/env python3
"""Fixtures for the trust tests in tests/crypt32.c (regenerate: python3 -I tests/crypt32_trust_fixtures.py > tests/crypt32_trust_fixtures.h;
`crypt32_trust_fixtures.py NAME OUT.der` writes one of the real certificates, for tests/run_tests.sh).
- Two real roots of the Microsoft Root Program that Linux CA bundles lack, with one intermediate each
  (public certificates copied from Authenticode signatures: Newtonsoft.Json.dll of the .NET 9 SDK and
  python.exe 3.14): DigiCert CS RSA4096 Root G5 -> .NET Foundation Projects Code Signing CA2, and
  Microsoft Identity Verification Root Certificate Authority 2020 -> Microsoft ID Verified Code Signing PCA 2021.
  authroot.stl restricts both roots to code signing and time stamping.
- A throwaway root (SHA-256) with two leaves whose signatures use MD5 and MD4 (openssl signs the
  DigestInfo raw: no current tool signs certificates with these hashes).
- Five roots of the program that are neither compiled in (no code signing or time stamping usage) nor
  in Linux CA bundles (from Microsoft's RootDirUrl), each with a throwaway leaf whose issuer name and
  authority key identifier are the root's (its signature is the throwaway key's): automatic root
  update fetches the root for such a leaf (tests/crypt32.c, the fetch, deadline and cache tests).
- The two "Microsoft Enforced Licensing Intermediate PCA" certificates (MD5-signed under Microsoft Root
  Authority) that Microsoft's disallowed list names (by the MD5 of their public keys), from crt.sh.
- A root of the program that Microsoft disabled on 2023-02-01 (compiled in, code signing)."""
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
    'fetch0_root': '''-----BEGIN CERTIFICATE-----
MIICXjCCAeOgAwIBAgIQUs/kjG2gSvc/gpcMgAmMlTAKBggqhkjOPQQDAzBJMQsw
CQYDVQQGEwJERTEVMBMGA1UEChMMRC1UcnVzdCBHbWJIMSMwIQYDVQQDExpELVRy
dXN0IFNCUiBSb290IENBIDEgMjAyMjAeFw0yMjA3MDYxMTMwMDBaFw0zNzA3MDYx
MTI5NTlaMEkxCzAJBgNVBAYTAkRFMRUwEwYDVQQKEwxELVRydXN0IEdtYkgxIzAh
BgNVBAMTGkQtVHJ1c3QgU0JSIFJvb3QgQ0EgMSAyMDIyMHYwEAYHKoZIzj0CAQYF
K4EEACIDYgAEWZM59oxJZijXYQzIq38Moy3foqR8kito1S5+HkDLtGhJfxKhq39X
nxkuYy5b/mZxDDMPud5rxIjDse/sOUDjlqvb5XuuH9z5r0aaakYGL8c3ZIsXYv6W
w6LuhOCwlzm8o4GPMIGMMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFPEpox4B
Eh09dVZNx1B8xRmqDxi3MA4GA1UdDwEB/wQEAwIBBjBKBgNVHR8EQzBBMD+gPaA7
hjlodHRwOi8vY3JsLmQtdHJ1c3QubmV0L2NybC9kLXRydXN0X3Nicl9yb290X2Nh
XzFfMjAyMi5jcmwwCgYIKoZIzj0EAwMDaQAwZgIxAJf53q5Lj5i1HkB/Mn1NVEPa
ic3CqpI80YIec8/6TJIg+2MnxfVzPQk996dhhozzagIxAOcvfLj1JYw7OR82q431
hqIu4Xpk2mc5Av7+Mz/Zc7ZYWzr8sqTZYHh3zHmnpq5VvQ==
-----END CERTIFICATE-----''',
    'fetch1_root': '''-----BEGIN CERTIFICATE-----
MIIFhDCCA2ygAwIBAgIUe5uObxHJ4T23y5vrOSC0yjVm9kgwDQYJKoZIhvcNAQEM
BQAwWjELMAkGA1UEBhMCTkwxIDAeBgNVBAoMF1F1b1ZhZGlzIFRydXN0bGluayBC
LlYuMSkwJwYDVQQDDCBRdW9WYWRpcyBDbGllbnQgUlNBIDQwOTYgUm9vdCBHNDAe
Fw0yMzAzMTYxNTEyMjFaFw00ODAzMDkxNTEyMjBaMFoxCzAJBgNVBAYTAk5MMSAw
HgYDVQQKDBdRdW9WYWRpcyBUcnVzdGxpbmsgQi5WLjEpMCcGA1UEAwwgUXVvVmFk
aXMgQ2xpZW50IFJTQSA0MDk2IFJvb3QgRzQwggIiMA0GCSqGSIb3DQEBAQUAA4IC
DwAwggIKAoICAQDLwFI4twufLtI/XPMaMtPAjJD17c2dKv+a7dE0ZjQ7EIhHi/6c
GSxZcgpLDZy7rn++ywu37IHVODi11IJRnYyfaYg/IrxDM+YBvC/PvsBRTVMvghJF
Wb3RDT90WbOVlEKLcGOSXAd0QSYOAdaDdAEWs7cGmwoqFbCX/3x0li7C244+hXz/
mhJ9nIk3y4F2QChCGUnFSJk3fwUWm8j5vQovHAr/A8n3GlNQgqQZ1l4r3/diD/ll
/29h4ZOAARfHqqJ066Fpd0JRGSjKHrAIfxc+g2T29PuEhK+CTaNGvmz3n/CqGSAz
LroYLfXlIX6SXtkv8srnO21KDOB5mvata2gD47bppylpibx7JYY6IaOEnHQVntZi
NSWFVQ7sk+u4YwX0I/cIQilEoJ2KPVxXOfiF53t4WhYeXynty4TYmiogrIQzDgCO
YDm3YccL17V3Y4u+kVkxOY6941vnBH1PMp69CmH2YB4KBgSsbE+opOvfjJ1JByJL
Wj/IhFjzpkXTdRKsV0beucjtcdTsnAQSQtT32MDkHFwuiC00KQkn55MMpR/UK3zM
UnCUKlq/58O3odyb3IFniVYOLPgrnA0fya/Y12Wz6q5rKUCdcOXaFd9NOfiPL93Y
tTp+mF4C1xILzE1V65mG9+hMGIUpVcN5fb1x/3UZYv9ETwityLvzjQ86awIDAQAB
o0IwQDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTTrLaawu1Ng7ouMUw6/rSF
4b5AxjAOBgNVHQ8BAf8EBAMCAYYwDQYJKoZIhvcNAQEMBQADggIBABK45BVWrMQA
/uIK4y9vuMk9DKwgq+DbYiAi/2YxiqZ/1CfutbuELsnS1+g7tw4VsEufc6G6jkoz
4RKzp1gwtd1oRtoXmbHD/nanF8/zlCgx6Mvqr+S4G9byeF102zTofoMWmcgX25eG
5sppH2bfrXv87jaXswtb76OiSBl/qXBHn3O/D+spfSCcYpUpsEHsf10j2rr1rh1l
728qDPUlN1kOJTnye3Xt1IoKJtZa8ahvzc2F//MdG4+BdoquKE13zPqmCt2W9miD
KmFcrs3lM53VTRqtwb6yrRv06FOvReEK/a9sAO8wYYaEI9aOrU+Jtcatkmin3GAt
pnVnmpllM2JFn3Wv831DUOmeKLo24kfncDgzl/QLeIbKcxyBphhYkRtK/WYYtiYN
0o1swuU1A+xcjceFoziWFbQt0oqu6cmlrAYZ94AtFMyiMMx7hz46nVab9hg/tGpx
ROIGs1en/SXsHjYlyNgEOTNRAPs3LEQrCQTCOsvwZ0aYR6DCh4rzD53zP6R/He5o
xRgoZ2TavedyCHW4392TTilaE6hsYWqJysoQjStjU/cjwbFsdG7G00A4DjIVfDOc
9mz8FgG08v3cZH7y6tEIr933I0EIbG3AuBusGcfXGYt+TZznl0V4TQnKVqDfRQJH
J74cpNJgdUco+qEop2nRfU/qglZW7Slm
-----END CERTIFICATE-----''',
    'fetch2_root': '''-----BEGIN CERTIFICATE-----
MIIG2DCCBMCgAwIBAgIILdIuUDCmXhMwDQYJKoZIhvcNAQELBQAwggEIMQswCQYD
VQQGEwJFUzEPMA0GA1UECAwGTUFEUklEMQ8wDQYDVQQHDAZNQURSSUQxOjA4BgNV
BAsMMXNlZSBjdXJyZW50IGFkZHJlc3MgYXQgd3d3LmNhbWVyZmlybWEuY29tL2Fk
ZHJlc3MxJzAlBgNVBAsMHkdMT0JBTCBDSEFNQkVSU0lHTiBST09UIC0gMjAxNjES
MBAGA1UEBRMJQTgyNzQzMjg3MRgwFgYDVQRhDA9WQVRFUy1BODI3NDMyODcxGzAZ
BgNVBAoMEkFDIENBTUVSRklSTUEgUy5BLjEnMCUGA1UEAwweR0xPQkFMIENIQU1C
RVJTSUdOIFJPT1QgLSAyMDE2MB4XDTE2MDQxNDA3NTAwNloXDTQwMDQwODA3NTAw
NlowggEIMQswCQYDVQQGEwJFUzEPMA0GA1UECAwGTUFEUklEMQ8wDQYDVQQHDAZN
QURSSUQxOjA4BgNVBAsMMXNlZSBjdXJyZW50IGFkZHJlc3MgYXQgd3d3LmNhbWVy
ZmlybWEuY29tL2FkZHJlc3MxJzAlBgNVBAsMHkdMT0JBTCBDSEFNQkVSU0lHTiBS
T09UIC0gMjAxNjESMBAGA1UEBRMJQTgyNzQzMjg3MRgwFgYDVQRhDA9WQVRFUy1B
ODI3NDMyODcxGzAZBgNVBAoMEkFDIENBTUVSRklSTUEgUy5BLjEnMCUGA1UEAwwe
R0xPQkFMIENIQU1CRVJTSUdOIFJPT1QgLSAyMDE2MIICIjANBgkqhkiG9w0BAQEF
AAOCAg8AMIICCgKCAgEA0GvnniIrU3YVVa9MSsBta/v5hEQFoX1gzgXsnphz+luE
BzH3/z1rx35WBmKlXJaW0/FeWX7rMRy/d1cwVO8exczEsurb5orQ9CiEyLBILSyW
bfsiqDWOvt5wFRD5ZkFGFqBDZD+NSvOAMc+TgH6a26Wvj2ws/Q7vHHncD6JuhFwi
iQ5ELkiolHPsOTKRHOIUvX1l5nL+W+dUdS99DuLGymkuXqIO1eiF3j9rf6WCsEZ9
XZ5xuhS06+3HwhRkDFhuT5U2YTZFYDZmGEuVGj5YrIsmHiXm+pUA+60SnvoSYb4a
3qZ86av/15SJckL8u0UR7D9w/BnEmuqXbqzkOAQ74T8BKHGj4q5DZHgWmQJav9fE
77W31cNYgUGG5LKMAKWImJjrCedYMWgx3u3iSTXz0rNX3MRCn/0879D1KzluYa56
4cd6PW0XMGwCrInWWoScKcCeEI64IDYzyoAraH82dWUV+MPa/3Gi/O2bd9wZ+vHI
tgX05XCSqcjduLAaVVuR3LjlmrUDwK22rvGZe0u1iQ7eZAtkflTup8OKmBnF/DwT
CEU+35/7x32xoII2FD3AYwABZsTk8Jk7HlF4XbkXPFiTFa+o9SUgGY0jPRI8Qusv
XUKO8jCoJVrm+vdPbb4mWPWPf/eK+LNuwxvyMYU2cY79O9bmMDXLJY1liVeoM5UC
AwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQU6JvNfoZim3pNjACX
OYXPHHiQcDowDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBCwUAA4ICAQB7/SrD
yxspAhAJresusytt2Uug2zWY9Y8Cp9NCC0Org7V3R4hGhd3Rth59mBuMcb6qyPDv
xmotVphS6JaJ+9XqAN/+5iLKp7k+ZUR1w4q/i3eJw2pX+rzI4RDe8dqFJ/HtB//V
wkLUomEv34hx4zTmZ2SbxnoZ6znv8+oEqHRpTIC1/K29DQj0yO8oJ4LK3ejzuldn
ouopwZnhdmb59nhdnD7w9s+hGTTT8TwzocyCMrZI44M+D79nlcGimXhCQ/cDTRNX
b91x3Rbz+3k4G2KapM1eUN4RIJCKIpir2kZ6TDTRSN3ZZmViVAXZdJlndFexOi4Y
sK6snz8u6x+ynM2O+Nt4jtQGz6OTMWt/7VJyt4vPKG/J+VRPAdQ6hugu+uHQJYTj
FvyMjSTjZMwqjLJgU59ZkkUJlFuoEIUyy3fyjpWKRHLPbhfeRL0Krv0mtj15Zj1N
vH4yQ13b4GW1KGm6fJ4ySo/qerA9Fl39PvobBPgQNXjM7cHZLb9r0u/pn8Bbj+q+
etEx5wY9rYSr7DvxEsd/8fhGLwl4l8AnPbE/cSOLGqdc5hYlDiZNuQ5Wp1KkOAmv
SQX+f84/wvzm5EqUJ+VTxIg06wJXvM6OK613U3JAu4UWVRkvg3aVo3Y5qLL0faTb
AEJ6oHuOGQbkl81bPTq0XMBpHzJmvwifhJsiZQ==
-----END CERTIFICATE-----''',
    'fetch3_root': '''-----BEGIN CERTIFICATE-----
MIIFlzCCA3+gAwIBAgIURg7UAXGQoBqDLEpCECgV0mEbrTIwDQYJKoZIhvcNAQEL
BQAwUzELMAkGA1UEBhMCQ0gxFTATBgNVBAoTDFN3aXNzU2lnbiBBRzEtMCsGA1UE
AxMkU3dpc3NTaWduIFJTQSBTTUlNRSBSb290IENBIDIwMjIgLSAxMB4XDTIyMDYw
ODEwNTMxM1oXDTQ3MDYwODEwNTMxM1owUzELMAkGA1UEBhMCQ0gxFTATBgNVBAoT
DFN3aXNzU2lnbiBBRzEtMCsGA1UEAxMkU3dpc3NTaWduIFJTQSBTTUlNRSBSb290
IENBIDIwMjIgLSAxMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA1Pv6
P4aimXAJOsnWoU4Bzka1LSRIDUXprMka1zKApObTytbyKTfsmizWgc7mG52xD0Hf
WNNfqqB5WQuMrfnF+Rz7w+k1QHTDwQzLZ/ucXgwj+dAv+kyCRRy19R/4GW7ak7dO
aIN+Yi0djJUfcNnOWowhXai+CKlWbdn3uZCZxzvXvZ4uyWdXLiHO8DKD+wQB+beC
RA2yy3oJoUg+T8ALahsb7M8dnn8GkKwoBQuo5lQ7oqcsOROZqPs06/XwvQHYiBHI
rroZAkkC3IostL1hYOydeFxqiy8Xhl7yT5MAa13FsqmlGOrmbX5XBfsH/Lx8oUOx
ZhyoZ/urN/aqqrh6Qfc51YyfrnI2J+RixkOZ8aFB6f+Jnw9Jr8kUBhcnZDkNpbQq
W+w8+5/FX8Y7XSYZ8oQpuJVECVL9bDDQYo8opYGWK5QvJnXkCYwK3zjzfl04joKa
jNyers4SQjoi8jWNT9IayEkzC/o2P/8sa2ogcUzNrRA/aTKEjlzuU4hE4t3MAzCS
hnmQKkt1+1JixPRvTffbI6EY3UVTF5pjJEiJIs1+mwEcgCgDj1sr+h/jfBm95o+x
QHag8sc3sjKUEDLNpxOX8TssejQie3Q6QOKvgvjBwXj8X+Q1f8D0TPBMsuqHA3Il
WYMqCKRR3s/uqOfoQD+I8DarCU7YoKh/8+EJ27kCAwEAAaNjMGEwDwYDVR0TAQH/
BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHwYDVR0jBBgwFoAUzC6tiYyD40CjJWml
6pJ90jc6x8YwHQYDVR0OBBYEFMwurYmMg+NAoyVppeqSfdI3OsfGMA0GCSqGSIb3
DQEBCwUAA4ICAQAAB2YWpe3Hub+8yJGtWO1eEgWz9kabe+SEEC8HsVpeMm5tAPBe
x5piOYdN5Dzzvva6alNshG0H1GHKZ2a+mz5FMJ1R0tdaQq6dkg4jq9AVlD6omsqb
7cHCXyGjmYD8uaZhDlCAgCfH6H2g1JR6mAPn7kKL81JQXO++sHZaHAmhv4PAHnZl
0CVBW2mRk3f5jEvwLNubBgAXg/palLSGie+8CgsS+AZN0nPikThduWpLT6ev2iYl
kiMafB8nDZGE7xdy9kbrazs3qdTVmmO6XnmMKrWbojS1zJYn+XkIPH9t4P983MUm
r8OhemkW3Yc1c8ZrMWtWAS1PmdnuyuHQg962hecW+NGuM0j7Gs9dX4qEYXQHbxmw
USGyoQSxe1OP76JFrR+Y3flqBGyqNsWvjOopSUrn/1ezxjwRSRgX5maF4egj8osO
PJPEP3ZOfmKiKcsWMN4saa+Rp+JX5TNMv9iOB6J/oTVGaUqoICn/694glVmxrk0w
a9iatAMfwjjkINUO1howTGicjODtoQ+OQl3rgCoSeaYXF7SVKo40kae90ayoGkMh
i97v4KxGJWUKxiuhmz4i6Bg4tSb2LMoIIN4w0a1U/dxIFZ/Np0HXNziFME8SiEM0
g9cqTdQAV1zlyvDd4ZIoKxh1vUekQhPpVlqNSl7ODnU1gHMZDywpi7uVuA==
-----END CERTIFICATE-----''',
    'fetch4_root': '''-----BEGIN CERTIFICATE-----
MIIFdDCCA1ygAwIBAgIQQAGT1poJTXkHaLQwYwD6aDANBgkqhkiG9w0BAQwFADBU
MQswCQYDVQQGEwJVUzESMBAGA1UEChMJSWRlblRydXN0MTEwLwYDVQQDEyhJZGVu
VHJ1c3QgQ29tbWVyY2lhbCBSb290IFNNSU1FIFJTQSBDQSAyMB4XDTI0MTIxNzIx
NTAzOVoXDTQyMTIxMzIxNTAzOFowVDELMAkGA1UEBhMCVVMxEjAQBgNVBAoTCUlk
ZW5UcnVzdDExMC8GA1UEAxMoSWRlblRydXN0IENvbW1lcmNpYWwgUm9vdCBTTUlN
RSBSU0EgQ0EgMjCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAMI9DYqh
5iaKwjSpND7cLKuiVbNOwk7pc5qnEUZGuB6Mm63/kTvnzDrzK5s+UEFitrbAwvss
Oef20XIG4Y+6Q3OH6e1/qC4cXCFtryE52AzaMMPhDMT5x8oSzubZ7EeqmQWG8bvC
7eXfbo0PwPQifCEK+2IWuCS9fJ9VXhySSzaX7bRkdNZlMZOfgSi8rdLb6YF1dLPs
1TUPExp9FV52zP+1ayP6eSXUU8mrHAintxKe+C5hVfO1iPTUPgteRjxCkiKgZZv5
5D6u6+V11EiZ9MgyGAMm+TD8BXcn6Xpn4jSns54VKdIDQo85pwalg/3sbJNabiZh
bSR/ZGPgQE4rKaPLht+0qq5jrdli4xYEAJqsafpeCScuDcpGsRNYJRrhxbBiqM74
cXpkGOoMGvLn6XB+NthR7GmvwskNUQdAuhYTiHp9SZS50vRxgM1ILwc5cE2cP3kX
aqNDobvr36TncPzhJ6PTwBTtm1uJXEpH+ag8xopAv9M8b4oog67p/q3dEvA/6fXk
eOYMKy0LTYwYRQC6r0gQpGY1VGhhdHz2msE2I1ZHVohVHmwDf0mV8hmrew1hsccb
ZEeicYBe4LcJ/lzaE8P6CU6w0jcn68r2mzfCVk+RRCmQeSrQLhps8ZvnU7dbuvbP
dK3jU+hV74T1KXcUZHJH4p8sNoYbWKZOMyoPAgMBAAGjQjBAMA8GA1UdEwEB/wQF
MAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBRRrqpeKY26eYzF4fwWrSNE
+wGIbDANBgkqhkiG9w0BAQwFAAOCAgEALPbwdZRfRUh0axW+hxRpdeNYGhnPJ3p5
k5JYlH3LsQY9bkmmNwYlwt0gEHKVeRhvB4dHWfJY1KXBqc6PM7UMwYnlNB0xLFh4
CRxjh/bT2y9MIpFX9CWSdy7QLveUjFQ/PwUojPRSsVLqhxzRNIgjTy1JNqXYJYwq
06HKlNjxMwQu7BfdyUzrrqr7Q0lwjd96/wftGrKi/5qxhBqw4u6i6EEgP0z0igWp
McFrXXi8Gs5GhnR997WWfMY7sLQoKz0iH2FqQ+jetKfYkCDEem3Yde+GHDe2ruZI
yfgBE/jddsBTbGNXQ31e+9YD+Rpm0LqOU5yRH+sPL+qLovkLDU44gZXAZMPwlMuC
xPDjZOsNipvrDTnudCXeYLib4tMMCPJTWRC3nAIK0PzeJQRWQFKbAc7fpeQup6Ro
NIMhxy2dX2h+3kBrn5EU86hCEbfg2p63FKiUrVEnb/yW+fEYn7eCDGjarAqLBxkm
3kl+WPcYjf2ztXwju4z+u8EH8ejUZDc+p7JzkVOrNb+OcPLy0LJ8UCVmX5TEiP+L
e27/koiCOLXUT9ffZlkiWBuRJBCcZfiNS1EArYdwQ2CRBPQZfciJ5mLBnJmEY2sn
PNkCjgLpcEc+bK+iSm4QAjRZqP753BG1ci+0lHp/kx5WN9e6eamxBffZ5DwqB+zU
byET26wQQ2E=
-----END CERTIFICATE-----''',
    'mel1': '''-----BEGIN CERTIFICATE-----
MIIEwzCCA6ugAwIBAgIKOqsR3uUvGxnQVjANBgkqhkiG9w0BAQQFADBwMSswKQYD
VQQLEyJDb3B5cmlnaHQgKGMpIDE5OTcgTWljcm9zb2Z0IENvcnAuMR4wHAYDVQQL
ExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xITAfBgNVBAMTGE1pY3Jvc29mdCBSb290
IEF1dGhvcml0eTAeFw0wOTEyMTAwMTU1MzVaFw0xNjEwMjMwODAwMDBaMIG5MQsw
CQYDVQQGEwJVUzETMBEGA1UECBMKV2FzaGluZ3RvbjEQMA4GA1UEBxMHUmVkbW9u
ZDEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMSswKQYDVQQLEyJDb3B5
cmlnaHQgKGMpIDE5OTkgTWljcm9zb2Z0IENvcnAuMTYwNAYDVQQDEy1NaWNyb3Nv
ZnQgRW5mb3JjZWQgTGljZW5zaW5nIEludGVybWVkaWF0ZSBQQ0EwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQD6yT81y7RCTBmomOL05srFsv/pKSVjmrfr
uSgrp1gfBd/Y+M9K8ZJHFcC14EIyN4KZ1ks6WtZ6JSqbE491dcueUsZlq2oKtX9/
IGmkWQQst7XrfywNgqg7ENF/o0454CgsOfN41IR3NrpoD+hd5VLhbOJ41tfGudx7
CEStfXLuSvTWWqhZY/Sg7vMoVX0reGguebYd5q9pigm6OYi0kmUNEhcJ6iqkuEqO
QPN03qR05QhaJcyAenYu7v8hTrBlbGRQXK2PxlmbBz4F+OWSy9lWHTAPcvCsqF1D
Qf/J/V76gcw73PD9VkwhfH9e7XMwOj/y6JOL1fPNDicUSWeUzrklAgMBAAGjggET
MIIBDzArBgNVHSUEJDAiBggrBgEFBQcDAwYKKwYBBAGCNwoGAQYKKwYBBAGCNwoG
AjCBogYDVR0BBIGaMIGXgBBb0HDvaXKeI1F+FLJNjv/LoXIwcDErMCkGA1UECxMi
Q29weXJpZ2h0IChjKSAxOTk3IE1pY3Jvc29mdCBDb3JwLjEeMBwGA1UECxMVTWlj
cm9zb2Z0IENvcnBvcmF0aW9uMSEwHwYDVQQDExhNaWNyb3NvZnQgUm9vdCBBdXRo
b3JpdHmCDwDBAIs8PIgR0T72Y+zfQDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQW
BBRql+DIn/RJtIkks+PRqCKGqtSUQzALBgNVHQ8EBAMCAYYwDQYJKoZIhvcNAQEE
BQADggEBAF0raKXi2scrXHfs6g4f445BV2C0jz+iiNIPdxqSnzdZuxWX3KhzVmCH
4z28tOEQZC3IuNaBAAaJH5ZBrAUayngA2dtftvlxh44Ee/p48h4v34uzBP56zO+v
XpjaHa2UlXSw2YeXWBxPpILH+bOuCQYSfsv9ImqUmUrDuTJEh7y/93xgbIjMwP22
XBQZcTFfmdLbpwydwnWduu2xiGxSG0JaLbDjEwR4/1HXWOcYwAGM+EMSqJ2MtYHz
cKCtGcbk5ETlVQVQ04hAZarQAg4ATYS7ajkMbYjxHtaVcjRwm8Wmb2a8lBTfNP/k
YzqTMRPeoCx6c2h8DkSYoKg3Pi46WyI=
-----END CERTIFICATE-----''',
    'mel2': '''-----BEGIN CERTIFICATE-----
MIIE8TCCA9mgAwIBAgILAOuqEdYuJIEIGCAwDQYJKoZIhvcNAQEEBQAwcDErMCkG
A1UECxMiQ29weXJpZ2h0IChjKSAxOTk3IE1pY3Jvc29mdCBDb3JwLjEeMBwGA1UE
CxMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMSEwHwYDVQQDExhNaWNyb3NvZnQgUm9v
dCBBdXRob3JpdHkwHhcNMDIwMjI1MDgwMDAwWhcNMTAwMjI2MDgwMDAwWjCBuTEL
MAkGA1UEBhMCVVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1v
bmQxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjErMCkGA1UECxMiQ29w
eXJpZ2h0IChjKSAxOTk5IE1pY3Jvc29mdCBDb3JwLjE2MDQGA1UEAxMtTWljcm9z
b2Z0IEVuZm9yY2VkIExpY2Vuc2luZyBJbnRlcm1lZGlhdGUgUENBMIIBIjANBgkq
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtABUb5tRJna3JRPdTjMa8n14A9P4psR1
vDdzWuxqIKzO2i+dEr8h5A6ohEGQgR4fcVMS6wmrp4sgL9bgrpHn3VTlzoEP4kKG
7WfIMEDLy7ziOmeCfg7vrycJZIaJnaHkD68MHkOWW8VE6Z9ZVpzUXe4ugyN3qvGZ
7rnWMr/eMaYq4YdVrzCHjxPqiwRIgL6ALmJAQJ47bT6B/+x01SQcUyyDt/giyvgI
9eEw2p3l82pJn5XclkSlcPncFP1llC0vMzqCwZJmfwLwR2deBE3TJt3U36fGE8ut
tgOFxzNUKKS+3hI1slAeeLjPuEVsfP69HIUOwQ8MYtrHPt7W1WKk5wIDAQABo4IB
QDCCATwwKwYDVR0lBCQwIgYIKwYBBQUHAwMGCisGAQQBgjcKBgEGCisGAQQBgjcK
BgIwgaIGA1UdAQSBmjCBl4AQW9Bw72lyniNRfhSyTY7/y6FyMHAxKzApBgNVBAsT
IkNvcHlyaWdodCAoYykgMTk5NyBNaWNyb3NvZnQgQ29ycC4xHjAcBgNVBAsTFU1p
Y3Jvc29mdCBDb3Jwb3JhdGlvbjEhMB8GA1UEAxMYTWljcm9zb2Z0IFJvb3QgQXV0
aG9yaXR5gg8AwQCLPDyIEdE+9mPs30AwEAYJKwYBBAGCNxUBBAMCAQAwHQYDVR0O
BBYEFKf2lGWS5feJHST+SHWojJP7HB1GMBkGCSsGAQQBgjcUAgQMHgoAUwB1AGIA
QwBBMAsGA1UdDwQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBBAUA
A4IBAQBXUNUI01/90o4jHTTevQuycTzanRttO2VCt+Pagdk4hsRSV7rp3VOzbct7
/hREzmwS+IlIukme51FHNpbO4vZSfbdeSR1UUwyeA34FFikb4Bk8DKl5D4efccF0
8nskZW5XEaVxeB9zDiumbMHCLAKAkptKh9raw8GL0giuCNLdvvC7AliAvGiBTmbI
O4uSyGJfpNPgvdegmKurB6OXMRsMyMtPlrWuSAz2NLrK4mbPKr1YVzwblltigV/P
wWy4uQXvdyifX7ZjxwNvBeMLXCdAn0x+yxRq5OQ1xEPUmkM5dyYto2HhEta2vm0R
YvXALRFHI/DNjNCVOzwClEUCtIOV
-----END CERTIFICATE-----''',
    'disabled_root': '''-----BEGIN CERTIFICATE-----
MIIG0TCCBbmgAwIBAgIBezANBgkqhkiG9w0BAQUFADCByTELMAkGA1UEBhMCSFUx
ETAPBgNVBAcTCEJ1ZGFwZXN0MScwJQYDVQQKEx5OZXRMb2NrIEhhbG96YXRiaXp0
b25zYWdpIEtmdC4xGjAYBgNVBAsTEVRhbnVzaXR2YW55a2lhZG9rMUIwQAYDVQQD
EzlOZXRMb2NrIE1pbm9zaXRldHQgS296amVneXpvaSAoQ2xhc3MgUUEpIFRhbnVz
aXR2YW55a2lhZG8xHjAcBgkqhkiG9w0BCQEWD2luZm9AbmV0bG9jay5odTAeFw0w
MzAzMzAwMTQ3MTFaFw0yMjEyMTUwMTQ3MTFaMIHJMQswCQYDVQQGEwJIVTERMA8G
A1UEBxMIQnVkYXBlc3QxJzAlBgNVBAoTHk5ldExvY2sgSGFsb3phdGJpenRvbnNh
Z2kgS2Z0LjEaMBgGA1UECxMRVGFudXNpdHZhbnlraWFkb2sxQjBABgNVBAMTOU5l
dExvY2sgTWlub3NpdGV0dCBLb3pqZWd5em9pIChDbGFzcyBRQSkgVGFudXNpdHZh
bnlraWFkbzEeMBwGCSqGSIb3DQEJARYPaW5mb0BuZXRsb2NrLmh1MIIBIjANBgkq
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx1Ilstg91IRVCacbvWy5FPSKAtt2/Goq
eKvld/Bu4IwjZ9ulZJm53QE+b+8tmjwi8F3JV6BVQX/yQ15YglMxZc4e8ia6AFQe
r7C8HORSjKAyr7c3sVNnaHRnUPYtLmTeriZ539+Zhqurf4XsoPuAzPS4DB6TRWO5
3Lhbm+1bOdRfYrCnjnxmOCyqsQhjF2d9zL2z8cM/z1A57dEZgxXbhxInlrfa6uWd
vLrqOU+L73Sa58XQ0uqGURzk/mQIKAR5BevKxXEOC++r6uwSEaEYBTJp0QwsGj0l
mT+1fMptsK6ZmfoIYOcZwvK9UdPM0wKswREMgM6r3JSda6M5UzrWhQIDAMV9o4IC
wDCCArwwEgYDVR0TAQH/BAgwBgEB/wIBBDAOBgNVHQ8BAf8EBAMCAQYwggJ1Bglg
hkgBhvhCAQ0EggJmFoICYkZJR1lFTEVNISBFemVuIHRhbnVzaXR2YW55IGEgTmV0
TG9jayBLZnQuIE1pbm9zaXRldHQgU3pvbGdhbHRhdGFzaSBTemFiYWx5emF0YWJh
biBsZWlydCBlbGphcmFzb2sgYWxhcGphbiBrZXN6dWx0LiBBIG1pbm9zaXRldHQg
ZWxla3Ryb25pa3VzIGFsYWlyYXMgam9naGF0YXMgZXJ2ZW55ZXN1bGVzZW5laywg
dmFsYW1pbnQgZWxmb2dhZGFzYW5hayBmZWx0ZXRlbGUgYSBNaW5vc2l0ZXR0IFN6
b2xnYWx0YXRhc2kgU3phYmFseXphdGJhbiwgYXogQWx0YWxhbm9zIFN6ZXJ6b2Rl
c2kgRmVsdGV0ZWxla2JlbiBlbG9pcnQgZWxsZW5vcnplc2kgZWxqYXJhcyBtZWd0
ZXRlbGUuIEEgZG9rdW1lbnR1bW9rIG1lZ3RhbGFsaGF0b2sgYSBodHRwczovL3d3
dy5uZXRsb2NrLmh1L2RvY3MvIGNpbWVuIHZhZ3kga2VyaGV0b2sgYXogaW5mb0Bu
ZXRsb2NrLm5ldCBlLW1haWwgY2ltZW4uIFdBUk5JTkchIFRoZSBpc3N1YW5jZSBh
bmQgdGhlIHVzZSBvZiB0aGlzIGNlcnRpZmljYXRlIGFyZSBzdWJqZWN0IHRvIHRo
ZSBOZXRMb2NrIFF1YWxpZmllZCBDUFMgYXZhaWxhYmxlIGF0IGh0dHBzOi8vd3d3
Lm5ldGxvY2suaHUvZG9jcy8gb3IgYnkgZS1tYWlsIGF0IGluZm9AbmV0bG9jay5u
ZXQwHQYDVR0OBBYEFAlqYhaSsFq7VQ7LdTI6MuWyIckoMA0GCSqGSIb3DQEBBQUA
A4IBAQCRalCc23iBmz+LQuM7/KbD7kPgz/PigDVJRXYC4uMvBcXxKufAQTPGtpvQ
MznNwNuhrWw3AkxYQTvyl5LGSKjN5Yo5iWH5Upfpvfb5lHTocQ68d4bDBsxafEp+
NFAwLvt/MpqNPfMgW/hqyobzMUwsWYACff44yTB1HLdV47yfuqhthCgFdbOLDcCR
VCHnpgu0mfVRQdzNo0ci2ccBgcTcR08m6h/t280NmPSjnLRzMkqWmf68f8glWPhY
83ZmiVSkpj7EUFy6iRiCdUgh0k8T6GB+B3bbELVR5qq5aKrN9p2QdRLqOBrKROi3
macqaJVmlaut74nLYKkGEsaUR+ko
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

def elements(seq):
    t, v, n = tlv(seq, 0); out = []; i = v
    while i < v + n:
        t2, ev, en = tlv(seq, i); out.append(seq[i:ev + en]); i = ev + en
    return out

def fake_leaf(root, n):
    """a leaf whose issuer and authority key identifier are the root's, signed with a throwaway key (SHA-256)"""
    rt = elements(elements(root)[0])
    if rt[0][0] != 0xa0: rt.insert(0, b'')
    subject = rt[5]
    kid = None
    for ext in elements(elements(rt[7])[0]):
        e = elements(ext)
        if e[0] == der(0x06, bytes.fromhex('551d0e')):
            t, v, ln = tlv(e[-1], 0); inner = e[-1][v:v + ln]
            t, v, ln = tlv(inner, 0); kid = inner[v:v + ln]
    ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', f'f{n}.key', '-out', f'f{n}.pem', '-subj', f'/CN=Titania Fetch Test Leaf {n}',
         '-days', '36500', '-config', 'ext.cnf', '-extensions', 'fleaf', '-sha256')
    leaf = ossl('x509', '-in', f'f{n}.pem', '-outform', 'DER')
    lt = elements(elements(leaf)[0])
    aki = der(0x30, der(0x06, bytes.fromhex('551d23')) + der(0x04, der(0x30, der(0x80, kid))))
    lt[3] = subject
    lt[7] = der(0xa3, der(0x30, b''.join(elements(elements(lt[7])[0])) + aki))
    tbs = der(0x30, b''.join(lt))
    algid = der(0x30, der(0x06, bytes.fromhex('2a864886f70d01010b')) + b'\x05\x00')
    with tempfile.NamedTemporaryFile(dir=os.environ.get('TMPDIR')) as f:
        f.write(tbs); f.flush()
        sig = ossl('dgst', '-sha256', '-sign', f'f{n}.key', f.name)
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
                                   '[leaf]\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,codeSigning\nauthorityKeyIdentifier=keyid\n'
                                   '[fleaf]\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,codeSigning\n')
        ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'root.key', '-out', 'root.pem', '-subj', '/CN=Titania Weak Hash Test Root', '-days', '36500', '-config', 'ext.cnf', '-extensions', 'root', '-sha256')
        ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=Titania Weak Hash Test Leaf', '-config', 'ext.cnf')
        ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-set_serial', '7', '-days', '36500', '-extfile', 'ext.cnf', '-extensions', 'leaf', '-sha256', '-out', 'leaf.pem')
        root = ossl('x509', '-in', 'root.pem', '-outform', 'DER'); leaf = ossl('x509', '-in', 'leaf.pem', '-outform', 'DER')
        out.append(carray('tr_weak_root', root))
        out.append(carray('tr_weak_sha256', leaf))
        out.append(carray('tr_weak_md5', resign(leaf, 'root.key', 'md5')))
        out.append(carray('tr_weak_md4', resign(leaf, 'root.key', 'md4')))
        for i in range(5):
            r = base64.b64decode(''.join(REAL[f'fetch{i}_root'].strip().split('\n')[1:-1]))
            out.append(carray(f'tr_fetch{i}_leaf', fake_leaf(r, i)))
    print('\n'.join(out))

if len(sys.argv) == 3:
    open(sys.argv[2], 'wb').write(base64.b64decode(''.join(REAL[sys.argv[1]].strip().split('\n')[1:-1])))
else:
    main()
