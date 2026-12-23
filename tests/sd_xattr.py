#!/usr/bin/env python3
"""Wine's "user.wine.sd" file security xattr for tests/security.c (security.exe --sdxattr C:\\titania_sdx).

  sd_xattr.py prep DIR    files with descriptors as Wine writes them, and malformed ones
  sd_xattr.py check DIR   what Titania wrote on written.txt parses in Wine's layout
  sd_xattr.py run         both around "security.exe --sdxattr" in $TITANIA_PREFIX/drive_c/titania_sdx (cwd: build*/tests)

Wine's layout (server/file.c set_xattr_sd/get_xattr_sd): the bytes 1, 0, then struct
security_descriptor { DWORD control, owner_len, group_len, sacl_len, dacl_len }, then the parts.
"""
import os
import struct
import subprocess
import sys
if subprocess.call(['sh', '-c', '. "$1"', __file__, os.path.dirname(os.path.abspath(__file__)) + '/in_sandbox.sh']): sys.exit(2)

XATTR = 'user.wine.sd'


def sid(auth, *subs):
    return struct.pack('<BB', 1, len(subs)) + auth.to_bytes(6, 'big') + b''.join(struct.pack('<I', s) for s in subs)


def ace(typ, flags, mask, s):
    return struct.pack('<BBHI', typ, flags, 8 + len(s), mask) + s


def acl(*aces):
    body = b''.join(aces)
    return struct.pack('<BBHHH', 2, 0, 8 + len(body), len(aces), 0) + body


def wine_sd(control, owner=b'', group=b'', sacl=b'', dacl=b'', lens=None):
    lens = lens or (len(owner), len(group), len(sacl), len(dacl))
    return b'\x01\x00' + struct.pack('<5I', control, *lens) + owner + group + sacl + dacl


BA, SY, WD, BU = sid(5, 32, 544), sid(5, 18), sid(1, 0), sid(5, 32, 545)
GOOD_DACL = acl(ace(0, 0, 0x1F01FF, SY), ace(1, 0, 0x120116, WD))   # D:(A;;FA;;;SY)(D;;FW;;;WD)


def prep(d):
    os.makedirs(d, exist_ok=True)
    files = {
        # a descriptor as Wine stores it (SE_DACL_PRESENT): O:BAG:SYD:(A;;FA;;;SY)(D;;FW;;;WD)
        'good.txt': wine_sd(0x4, BA, SY, b'', GOOD_DACL),
        # lengths that wrap a 32-bit offset sum, or point far past the attribute
        'bad_wrap.txt': wine_sd(0x4, BA, SY, b'', GOOD_DACL, lens=(len(BA), 0xFFFFFFF8, 0, len(GOOD_DACL))),
        'bad_len.txt': wine_sd(0x4, BA, SY, b'', GOOD_DACL, lens=(len(BA), len(SY), 0, len(GOOD_DACL) + 100)),
        # shorter than the header
        'short.txt': b'\x01\x00\x04\x00\x00\x00\x0c',
        # wrong version bytes
        'bad_version.txt': b'\x02\x00' + wine_sd(0x4, BA, SY, b'', GOOD_DACL)[2:],
        # an owner whose sub-authority count runs past its length
        'bad_sid.txt': wine_sd(0x4, BA[:1] + b'\x0f' + BA[2:], SY, b'', GOOD_DACL),
        # an ACE whose SID claims 15 sub-authorities inside an ACE of 20 bytes
        'bad_ace.txt': wine_sd(0x4, BA, SY, b'', acl(ace(0, 0, 0x1F01FF, SY[:1] + b'\x0f' + SY[2:]))),
        # an ACL whose AclSize is larger than its length in the header
        'bad_aclsize.txt': wine_sd(0x4, BA, SY, b'', GOOD_DACL[:2] + struct.pack('<H', 0x400) + GOOD_DACL[4:]),
        # an ACE count larger than the ACL holds
        'bad_acecount.txt': wine_sd(0x4, BA, SY, b'', GOOD_DACL[:4] + struct.pack('<H', 9) + GOOD_DACL[6:]),
        # (review of round 2) ACE types the inheritance code reads too: a callback ACE whose SID claims
        # 15 sub-authorities, a 4-byte ACE of an unknown type, an object ACE shorter than 12 bytes
        'bad_cb.txt': wine_sd(0x4, BA, SY, b'', acl(ace(9, 3, 0x1F01FF, SY[:1] + b'\x0f' + SY[2:]))),
        'bad_ace4.txt': wine_sd(0x4, BA, SY, b'', struct.pack('<BBHHH', 2, 0, 12, 1, 0) + struct.pack('<BBH', 0x20, 0, 4)),
        'bad_obj.txt': wine_sd(0x4, BA, SY, b'', struct.pack('<BBHHH', 2, 0, 16, 1, 0) + struct.pack('<BBHI', 5, 0, 8, 0x100)),
    }
    for name, val in files.items():
        p = os.path.join(d, name)
        with open(p, 'wb') as f:
            f.write(b'x')
        os.setxattr(p, XATTR, val)
    # a directory with a damaged inheritable DACL and a file in it: reading the file must not crash
    bd = os.path.join(d, 'bad_cbdir')
    os.makedirs(bd, exist_ok=True)
    os.setxattr(bd, XATTR, files['bad_cb.txt'])
    with open(os.path.join(bd, 'child.txt'), 'wb') as f:
        f.write(b'x')
    p = os.path.join(d, 'written.txt')
    with open(p, 'wb') as f:
        f.write(b'x')
    try:
        os.removexattr(p, XATTR)
    except OSError:
        pass
    print('prepared', d)


def check(d):
    v = os.getxattr(os.path.join(d, 'written.txt'), XATTR)
    ok = len(v) >= 22 and v[0] == 1 and v[1] == 0
    control, ol, gl, sl, dl = struct.unpack_from('<5I', v, 2)
    ok = ok and 22 + ol + gl + sl + dl == len(v)
    at = 22
    owner = v[at:at + ol]; at += ol + gl + sl
    dacl = v[at:at + dl]
    # security.exe set O:BA and D:P(A;;FA;;;BU)
    want = acl(ace(0, 0, 0x1F01FF, BU))
    ok = ok and owner == BA and dacl == want and (control & 0x4) and (control & 0x1000) and not (control & 0x8000)
    print('SDXATTR WINE LAYOUT OK' if ok else 'SDXATTR WINE LAYOUT BAD %r' % v)
    return ok


if __name__ == '__main__':
    if sys.argv[1] == 'prep':
        prep(sys.argv[2])
    elif sys.argv[1] == 'check':
        sys.exit(0 if check(sys.argv[2]) else 1)
    else:
        d = os.path.join(os.environ['TITANIA_PREFIX'], 'drive_c', 'titania_sdx')
        prep(d)
        r = subprocess.run(['../titania', 'security.exe', '--sdxattr', 'C:\\titania_sdx'], env=dict(os.environ, TITANIA_STRICT='1'),
                           capture_output=True, text=True)
        sys.stdout.write(r.stdout + r.stderr)
        sys.exit(0 if 'SDXATTR OK' in r.stdout and check(d) else 1)
