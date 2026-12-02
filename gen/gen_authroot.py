#!/usr/bin/env python3
"""Generate src/authroot_ctl.h from Microsoft's certificate trust lists.

Usage: gen/gen_authroot.py authroot.stl disallowedcert.stl CERTDIR src/authroot_certs.h > src/authroot_ctl.h

The inputs are the files Windows' automatic root update downloads (extract them with cabextract):
  http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab
  http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab
Each is a PKCS#7 SignedData over a CTL (szOID_CTL). The script checks it the way Windows does
before it uses one: the messageDigest attribute over the CTL, the signature over the signed
attributes, and the signer's chain to one of Microsoft's roots in src/ms_roots.h (openssl CLI).
It refuses to write anything when a check fails.

The certificates of the listed roots that may anchor code signatures or timestamps (no usage
restriction, or code signing / time stamping among their usages, disabled ones included: they anchor
signatures timestamped before the disable date) are compiled in as well (src/authroot_certs.h), so
an offline or sandboxed verification sees what an up-to-date Windows has cached. They come from
Microsoft's RootDirUrl (<SHA-1>.crt), are kept in CERTDIR (downloaded only when missing), and each must
match both thumbprints the list gives (SHA-1 and CERT_SHA256_HASH_PROP_ID).
"""
import base64, hashlib, os, re, subprocess, sys, tempfile, urllib.request

ROOT_DIR_URL = 'http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en'
CS, TS = bytes.fromhex('06082b06010505070303'), bytes.fromhex('06082b06010505070308')

def tlv(b, i):
    t = b[i]; i += 1; l = b[i]; i += 1
    if l & 0x80:
        n = l & 0x7f; l = int.from_bytes(b[i:i + n], 'big'); i += n
    return t, i, l

def kids(b, s, l):
    out = []; i = s
    while i < s + l:
        t, v, n = tlv(b, i); out.append((t, i, v, n)); i = v + n
    return out

def oid(x):
    v = []; n = 0
    for c in x:
        n = n << 7 | c & 0x7f
        if not c & 0x80: v.append(n); n = 0
    return '.'.join(map(str, [v[0] // 40, v[0] % 40] + v[1:]))

def run(*a, **k): return subprocess.run(list(a), capture_output=True, **k)

def verify(path, roots, tmp):
    """the CTL's DER value bytes after the PKCS#7 checks, plus a description of the signer"""
    b = open(path, 'rb').read()
    t, v, n = tlv(b, 0); ci = kids(b, v, n)
    t, v, n = tlv(b, ci[1][2]); sd = kids(b, v, n)
    cinfo = kids(b, sd[2][2], sd[2][3])
    if b[cinfo[0][2]:cinfo[0][2] + cinfo[0][3]] != bytes.fromhex('2b0601040182370a01'): sys.exit(f'{path}: not a CTL')
    t, cv, cn = tlv(b, cinfo[1][2])          # the CTL SEQUENCE inside [0]
    content = b[cv:cv + cn]                  # PKCS#7 v1.5 hashes the content's value octets
    certs = [x for x in sd if x[0] == 0xa0][0]
    pems = [run('openssl', 'x509', '-inform', 'DER', input=b[c[1]:c[2] + c[3]]).stdout.decode() for c in kids(b, certs[2], certs[3])]
    si = kids(b, *kids(b, sd[-1][2], sd[-1][3])[0][2:4])
    attrs = [x for x in si if x[0] == 0xa0][0]
    attrs_der = b'\x31' + b[attrs[1] + 1:attrs[2] + attrs[3]]
    sig = [x for x in si if x[0] == 0x04][-1]
    md = None
    for a in kids(b, attrs[2], attrs[3]):
        ac = kids(b, a[2], a[3])
        if b[ac[0][2]:ac[0][2] + ac[0][3]] == bytes.fromhex('2a864886f70d010904'):
            s = kids(b, ac[1][2], ac[1][3])[0]; md = b[s[2]:s[2] + s[3]]
    algs = {20: 'sha1', 32: 'sha256', 48: 'sha384', 64: 'sha512'}
    if not md or len(md) not in algs or hashlib.new(algs[len(md)], content).digest() != md: sys.exit(f'{path}: messageDigest mismatch')
    open(f'{tmp}/sig', 'wb').write(b[sig[2]:sig[2] + sig[3]]); open(f'{tmp}/attrs', 'wb').write(attrs_der)
    open(f'{tmp}/all.pem', 'w').write(''.join(pems))
    for p in pems:
        open(f'{tmp}/c.pem', 'w').write(p)
        open(f'{tmp}/k.pem', 'wb').write(run('openssl', 'x509', '-in', f'{tmp}/c.pem', '-pubkey', '-noout').stdout)
        if b'Verified OK' not in run('openssl', 'dgst', '-' + algs[len(md)], '-verify', f'{tmp}/k.pem', '-signature', f'{tmp}/sig', f'{tmp}/attrs').stdout: continue
        ch = run('openssl', 'verify', '-no_check_time', '-purpose', 'any', '-CAfile', roots, '-untrusted', f'{tmp}/all.pem', f'{tmp}/c.pem')
        if ch.returncode: sys.exit(f'{path}: signer does not chain to a Microsoft root: {ch.stdout.decode()}{ch.stderr.decode()}')
        subj = run('openssl', 'x509', '-in', f'{tmp}/c.pem', '-noout', '-subject', '-nameopt', 'oneline').stdout.decode().strip()
        return content, subj
    sys.exit(f'{path}: no certificate verifies the signature')

def entries(content, want_alg):
    """(subject identifier, {property id: value}) of the CTL's TrustedSubjects, and thisUpdate; the
    SubjectAlgorithm must be want_alg (the identifiers mean something else otherwise)"""
    ctl = kids(content, 0, len(content))
    this_update = next(content[c[2]:c[2] + c[3]].decode() for c in ctl if c[0] in (0x17, 0x18))
    subj = alg = None
    after_time = False
    for c in ctl:
        if c[0] in (0x17, 0x18): after_time = True; continue
        if c[0] != 0x30: continue
        k = kids(content, c[2], c[3])
        if after_time and alg is None and k and k[0][0] == 0x06:   # subjectAlgorithm: the first SEQUENCE after the times
            alg = oid(content[k[0][2]:k[0][2] + k[0][3]])
        if k and k[0][0] == 0x30 and kids(content, k[0][2], k[0][3])[0][0] == 0x04: subj = c
    if alg != want_alg: sys.exit(f'CTL SubjectAlgorithm {alg}, expected {want_alg}')
    out = []
    for e in kids(content, subj[2], subj[3]):
        k = kids(content, e[2], e[3])
        props = {}
        for a in (kids(content, k[1][2], k[1][3]) if len(k) > 1 else []):
            ac = kids(content, a[2], a[3]); o = oid(content[ac[0][2]:ac[0][2] + ac[0][3]])
            s = kids(content, ac[1][2], ac[1][3])[0]
            if o.startswith('1.3.6.1.4.1.311.10.11.'): props[int(o.rsplit('.', 1)[1])] = content[s[2]:s[2] + s[3]]
        out.append((content[k[0][2]:k[0][2] + k[0][3]], props))
    return out, this_update

def ekus(der):
    t, v, n = tlv(der, 0)
    return [der[c[1]:c[2] + c[3]] for c in kids(der, v, n)]

def der_seq(body):
    n = len(body)
    l = bytes([n]) if n < 128 else bytes([0x80 | len(n.to_bytes((n.bit_length() + 7) // 8, 'big'))]) + n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return b'\x30' + l + body

def root_cert(certdir, h, p):
    """the root's certificate from CERTDIR, downloaded from RootDirUrl when missing; both thumbprints checked"""
    name = h.hex().upper() + '.crt'
    path = os.path.join(certdir, name)
    if not os.path.exists(path):
        with urllib.request.urlopen(f'{ROOT_DIR_URL}/{name}', timeout=60) as r: der = r.read(65536)
        if hashlib.sha1(der).digest() != h: sys.exit(f'{name}: downloaded certificate does not match the thumbprint')
        open(path, 'wb').write(der)
    der = open(path, 'rb').read()
    if hashlib.sha1(der).digest() != h or hashlib.sha256(der).digest() != p[98]: sys.exit(f'{name}: SHA-1 or SHA-256 thumbprint mismatch')
    return der

def carr(b): return '{' + ','.join('0x%02x' % c for c in b) + '}'

def main():
    if len(sys.argv) != 5: sys.exit(__doc__)
    root_h = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'ms_roots.h')
    with tempfile.TemporaryDirectory() as tmp:
        txt = open(root_h).read()
        pems = [re.sub(r'\\n"\s*"', '\n', m) for m in re.findall(r'"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)\\n"', txt, re.S)]
        open(f'{tmp}/roots.pem', 'w').write('\n'.join(pems) + '\n')
        auth, auth_signer = verify(sys.argv[1], f'{tmp}/roots.pem', tmp)
        dis, dis_signer = verify(sys.argv[2], f'{tmp}/roots.pem', tmp)
    # authroot.stl names roots by SHA-1 thumbprint; disallowedcert.stl says CERT_SIGNATURE_HASH_PROP_ID
    # (its 16-byte entries are in fact MD5 hashes of the public key, see the disallowed_entry comment)
    ae, a_upd = entries(auth, '1.3.14.3.2.26'); de, d_upd = entries(dis, '1.3.6.1.4.1.311.10.11.15')
    certdir = sys.argv[3]
    blob = bytearray(); certs = bytearray(); rows = []; downloaded = []
    for h, p in sorted(ae):
        if len(h) != 20 or 29 not in p: continue
        if 98 not in p or len(p[98]) != 32: sys.exit(f'{h.hex()}: no SHA-256 thumbprint')
        eku = p.get(9)
        if 122 in p:   # the effective usages: CERT_ENHKEY_USAGE minus CERT_DISALLOWED_ENHKEY_USAGE
            if eku is None: sys.exit(f'{h.hex()}: disallowed usages (122) without usages (9): no way to express the restriction')
            drop = set(ekus(p[122])); eku = der_seq(b''.join(x for x in ekus(eku) if x not in drop))
        ft = int.from_bytes(p[104], 'little') if 104 in p else 0
        nb = int.from_bytes(p[126], 'little') if 126 in p else 0
        nbeku = p.get(127)
        kid = p.get(20, b'')
        eo = len(blob); blob += eku or b''
        ko = len(blob); blob += kid
        no = len(blob); blob += nbeku or b''
        co, cl = len(certs), 0
        usages = set(ekus(eku)) if eku is not None else None
        if usages is None or CS in usages or TS in usages:
            b64 = base64.b64encode(root_cert(certdir, h, p)); certs += b64; cl = len(b64); downloaded.append(h.hex().upper())
        rows.append(f'    {{ {carr(h)}, {carr(p[98])}, {carr(p[29])}, {eo}, {len(eku) if eku is not None else -1}, {ko}, {len(kid)}, '
                    f'{no}, {len(nbeku) if nbeku is not None else -1}, {co}, {cl}, 0x{ft:016x}ull, 0x{nb:016x}ull }},')
    print('/* Generated by gen/gen_authroot.py from Microsoft\'s automatic root update lists; do not edit.')
    print(f' * authroot.stl: thisUpdate {a_upd}, {len(rows)} roots, SHA-256 {hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest()}')
    print(f' * disallowedcert.stl: thisUpdate {d_upd}, {len(de)} entries, SHA-256 {hashlib.sha256(open(sys.argv[2], "rb").read()).hexdigest()}')
    print(f' * both signed by {auth_signer} (chain to Microsoft Root Certificate Authority 2010 checked)')
    print(f' * {len(downloaded)} root certificates compiled in (src/authroot_certs.h, from {ROOT_DIR_URL}) */')
    print('#pragma once')
    print('/* one root of the Microsoft Root Program: SHA-1 and SHA-256 thumbprints, MD5 of the subject name;')
    print(' * at offsets into authroot_blob its usages (an encoded CERT_ENHKEY_USAGE; length -1: no restriction),')
    print(' * key identifier, and the usages its NotBefore date applies to (CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID;')
    print(' * -1: all); its certificate, base64, at an offset into authroot_cert_b64 (length 0: not compiled in); the time')
    print(' * after which Microsoft disabled it (CERT_DISALLOWED_FILETIME_PROP_ID) and the time after which')
    print(' * certificates under it are not trusted (CERT_NOT_BEFORE_FILETIME_PROP_ID), FILETIMEs, 0: none */')
    print('struct authroot_entry { unsigned char sha1[20], sha256[32], name_md5[16]; int eku_off, eku_len, kid_off, kid_len, nbeku_off, nbeku_len, cert_off, cert_len;')
    print('                        unsigned long long disabled_ft, notbefore_ft; };')
    print('static const authroot_entry authroot_entries[] = {')
    print('\n'.join(rows))
    print('};')
    print('static const unsigned char authroot_blob[] = {')
    for i in range(0, len(blob), 24): print('    ' + ','.join('0x%02x' % c for c in blob[i:i + 24]) + ',')
    print('};')
    print('/* disallowedcert.stl. The CTL says CERT_SIGNATURE_HASH_PROP_ID, but its 16-byte entries are the MD5 of')
    print(' * the certificate\'s public key (the subjectPublicKey BIT STRING contents, CERT_SUBJECT_PUBLIC_KEY_MD5_HASH_PROP_ID):')
    print(' * checked against both "Microsoft Enforced Licensing Intermediate PCA" certificates Microsoft distrusted in')
    print(' * 2012 (SHA-1 2A83E9020591A55FC6DDAD3FB102794C52B24E70 and 3A850044D8A195CD401A680C012CB0A3B5F8DC08). */')
    print('struct disallowed_entry { unsigned char len, hash[48]; };')
    print('static const disallowed_entry disallowed_entries[] = {')
    for h, p in sorted(de): print(f'    {{ {len(h)}, {carr(h)} }},')
    print('};')
    with open(sys.argv[4], 'w') as f:
        f.write('/* Generated by gen/gen_authroot.py: the certificates of the Microsoft Root Program roots that may anchor\n')
        f.write(f' * code signatures or timestamps ({len(downloaded)}), from {ROOT_DIR_URL}/<SHA-1>.crt, each\n')
        f.write(' * checked against the SHA-1 and SHA-256 thumbprints of authroot.stl; do not edit. SHA-1s:\n')
        for i in range(0, len(downloaded), 3): f.write(' *   ' + ' '.join(downloaded[i:i + 3]) + '\n')
        f.write(' * Base64 (a third of the source size of a byte array; decoded when a root is needed).\n')
        f.write(' */\n#pragma once\nstatic const char authroot_cert_b64[] =\n')
        for i in range(0, len(certs), 100): f.write('    "' + certs[i:i + 100].decode() + '"\n')
        f.write(';\n')

main()
