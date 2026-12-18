#!/usr/bin/env python3
"""Upstream OpenSSL 3.x standalone C test suite (MSVC VC-WIN*-HYBRIDCRT, no-asm) as a Windows oracle (Blueprint #21).

Covers BCrypt/CNG entropy (rand_test, drbgtest, rand_status_test, openssl rand), CryptoAPI capi store engine
(capi.dll, enginetest, openssl engine capi), dynamic Win32 provider/DSO DLL LoadLibrary/GetProcAddress/atexit
(shlibloadtest, moduleloadtest, provider_test, provider_status_test), Winsock2 TLS/DTLS/UDP BIO loopback
(bio_addr_test, bio_dgram_test, sslapitest, dtlstest, recordlentest, sslbuffertest, http_test), multi-threaded
Win32 SRWLock/TLS/InitOnce/Fibers (threadstest, threadpool_test, asynctest, exdatatest, errtest), and ucrtbase
stdio/time/errno/FindFirstFile (time_test, time_offset_test, strtoultest, conf_include_test, bioprinttest).

  replay_openssl.py targets
      Print the exact nmake/jom build targets (one per line) for the CI build step.
  replay_openssl.py package SRCDIR BINDIR
      Copy libcrypto/libssl DLLs, dynamic providers (modules/), dynamic engines (engines/), openssl.exe,
      the selected standalone test/*_test.exe binaries, and minimal test fixtures (data/) into BINDIR.
  replay_openssl.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30] [--batch-timeout 180]
      CI on windows-latest: runs CASES with -j workers in fresh per-run working/TEMP directories and
      OPENSSL_TEST_RAND_SEED=1. For libtestutil TAP binaries, enumerates tests via `-list`, runs the
      binary in one batch, and isolates any crashed/hung/missing tests solo via `-test <idx>`.
  replay_openssl.py titania RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--batch-timeout 180]
                                    [--out DIR] [--only REGEX]
      (alias: `replay`) Replays the packaged binaries from a fetched win-probe-results tree under
      build/titania (x64) and build32/titania (x86) inside a bwrap sandbox (host / read-only, homes hidden,
      private PID/IPC/network namespaces: loopback only), each worker with its own prefix, HOME and
      XDG_RUNTIME_DIR. Writes DIR/titania_openssl_<arch>.tsv, DIR/diff_openssl_<arch>.md and
      DIR/logs/<arch>/<case>/*.txt.
  replay_openssl.py selftest
      Cross-platform self-check (Linux & Windows).

TSV rows: case::test<TAB>STATUS<TAB>exit_code<TAB>note. STATUS is PASS, FAIL, SKIP or TIMEOUT;
PASS rows from a batch have an empty note (deterministic TSVs); solo rows prefix note with "solo".
Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD openssl | tar -x -C R
(RESULTS is R: R/openssl/openssl_win26100_<arch>.tsv, R/openssl/bin/<arch>/ and R/openssl/data/).
"""
import argparse, glob, itertools, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATUSES = ['PASS', 'FAIL', 'SKIP', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/os'      # short worker path inside bwrap (Titania sockets must fit sun_path)
MAX_LOG = 64 << 20   # kill runaway output before it fills disk

MODULES = (
    ('providers', 'legacy.dll'),
    ('test', 'p_test.dll'),
    ('test', 'p_minimal.dll'),
)
ENGINES = (
    ('engines', 'capi.dll'),
    ('engines', 'dasync.dll'),
    ('engines', 'ossltest.dll'),
)
# Minimal arch-independent fixture files copied from OpenSSL SRCDIR into data/ (~910 KB total).
DATA_DIRS = (
    'test/certs',
    'test/recipes/80-test_cmsapi_data',
    'test/recipes/90-test_includes_data',
    'test/recipes/90-test_sslapi_data',
    'test/recipes/90-test_sysdefault_data',
    'test/recipes/90-test_threads_data',
)
DATA_FILES = (
    'apps/server.pem',
    'test/default.cnf',
    'test/default-for-evptest.cnf',
    'test/recipes/30-test_evp_data/evpciph_aes_common.txt',
    'test/recipes/30-test_evp_data/evpkdf_hkdf.txt',
    'test/recipes/30-test_evp_data/evpmac_common.txt',
    'test/recipes/30-test_evp_data/evpmd_sha.txt',
)


def _c(cid, exe, mode='tap', args=(), env=None, atexit=None, match=None):
    return {'id': cid, 'exe': exe, 'mode': mode, 'args': tuple(args),
            'env': dict(env or {}), 'atexit': atexit, 'match': match}


# Ordered, zero-Perl, zero-internet OpenSSL 3.5.0 test cases covering all Blueprint #21 Win32 surfaces.
# Placeholders in args/env: {data}, {modules}, {engines}, {libcrypto}, {libssl}, {tmp}.
CASES = (
    # --- BCrypt / CNG entropy ---
    _c('rand_status_test', 'rand_status_test.exe'),
    _c('rand_test', 'rand_test.exe', mode='tap_nolist', args=('{data}/test/default.cnf',)),
    _c('drbgtest', 'drbgtest.exe'),
    _c('openssl_rand', 'openssl.exe', mode='exit', args=('rand', '-hex', '32'),
       match=r'^[0-9a-f]{64}$'),
    _c('openssl_rand_dasync', 'openssl.exe', mode='exit',
       args=('rand', '-engine', 'dasync', '-hex', '16'),
       env={'OPENSSL_ENGINES': '{engines}'}, match=r'^[0-9a-f]{32}$'),
    _c('openssl_rand_ossltest', 'openssl.exe', mode='exit',
       args=('rand', '-engine', 'ossltest', '-hex', '16'),
       env={'OPENSSL_ENGINES': '{engines}'}, match=r'^0102030405060708090a0b0c0d0e0f10$'),

    # --- CryptoAPI capi store engine & dynamic engines ---
    _c('enginetest', 'enginetest.exe', args=('{data}/test/certs/root-cert.pem',)),
    _c('openssl_capi_engine', 'openssl.exe', mode='exit',
       args=('engine', '-t', '-c', '-post', 'list_csps', '-post', 'list_certs', 'capi'),
       env={'OPENSSL_ENGINES': '{engines}'}, match=r'CryptoAPI ENGINE'),
    _c('openssl_capi_root', 'openssl.exe', mode='exit',
       args=('engine', '-t', '-c', '-post', 'store_name:ROOT', '-post', 'list_certs', 'capi'),
       env={'OPENSSL_ENGINES': '{engines}'}, match=r'\(available\)'),
    _c('moduleloadtest_capi', 'moduleloadtest.exe', mode='exit',
       args=('{engines}/capi.dll', 'bind_engine')),
    _c('moduleloadtest_dasync', 'moduleloadtest.exe', mode='exit',
       args=('{engines}/dasync.dll', 'bind_engine')),
    _c('moduleloadtest_ossltest', 'moduleloadtest.exe', mode='exit',
       args=('{engines}/ossltest.dll', 'bind_engine')),

    # --- Dynamic Win32 provider / DSO DLL LoadLibrary / GetProcAddress / atexit ---
    _c('shlibloadtest_crypto_first', 'shlibloadtest.exe', mode='exit',
       args=('-crypto_first', '{libcrypto}', '{libssl}', '{tmp}/atexit.txt'), atexit=True),
    _c('shlibloadtest_ssl_first', 'shlibloadtest.exe', mode='exit',
       args=('-ssl_first', '{libcrypto}', '{libssl}', '{tmp}/atexit.txt'), atexit=True),
    _c('shlibloadtest_just_crypto', 'shlibloadtest.exe', mode='exit',
       args=('-just_crypto', '{libcrypto}', '{libssl}', '{tmp}/atexit.txt'), atexit=True),
    _c('shlibloadtest_dso_ref', 'shlibloadtest.exe', mode='exit',
       args=('-dso_ref', '{libcrypto}', '{libssl}', '{tmp}/atexit.txt'), atexit=True),
    _c('shlibloadtest_no_atexit', 'shlibloadtest.exe', mode='exit',
       args=('-no_atexit', '{libcrypto}', '{libssl}', '{tmp}/atexit.txt'), atexit=False),
    _c('moduleloadtest_legacy', 'moduleloadtest.exe', mode='exit',
       args=('{modules}/legacy.dll', 'OSSL_provider_init')),
    _c('moduleloadtest_p_test', 'moduleloadtest.exe', mode='exit',
       args=('{modules}/p_test.dll', 'OSSL_provider_init')),
    _c('moduleloadtest_p_minimal', 'moduleloadtest.exe', mode='exit',
       args=('{modules}/p_minimal.dll', 'OSSL_provider_init')),
    _c('openssl_providers', 'openssl.exe', mode='exit',
       args=('list', '-providers', '-provider', 'default', '-provider', 'legacy'),
       env={'OPENSSL_MODULES': '{modules}'}, match=r'OpenSSL Legacy Provider'),
    _c('provider_test', 'provider_test.exe', env={'OPENSSL_MODULES': '{modules}'}),
    _c('provider_test_loaded', 'provider_test.exe', args=('-loaded',),
       env={'OPENSSL_MODULES': '{modules}'}),
    _c('provider_fallback_test', 'provider_fallback_test.exe', env={'OPENSSL_CONF': 'NUL'}),
    _c('provider_default_search_path_test', 'provider_default_search_path_test.exe',
       env={'OPENSSL_CONF': 'NUL'}),
    _c('provider_pkey_test', 'provider_pkey_test.exe', env={'OPENSSL_CONF': 'NUL'}),
    _c('provider_status_default', 'provider_status_test.exe',
       args=('-provider_name', 'default')),
    _c('provider_status_legacy', 'provider_status_test.exe',
       args=('-provider_name', 'legacy'), env={'OPENSSL_MODULES': '{modules}'}),
    _c('upcallstest', 'upcallstest.exe'),
    _c('sysdefaulttest', 'sysdefaulttest.exe',
       env={'OPENSSL_CONF': '{data}/test/recipes/90-test_sysdefault_data/sysdefault.cnf'}),
    _c('sysdefaulttest_bad', 'sysdefaulttest.exe', args=('-f',),
       env={'OPENSSL_CONF': '{data}/test/recipes/90-test_sysdefault_data/sysdefault-bad.cnf'}),

    # --- Winsock2 TLS / DTLS / UDP BIO loopback & sockets ---
    _c('bio_addr_test', 'bio_addr_test.exe'),
    _c('bio_dgram_test', 'bio_dgram_test.exe'),
    _c('bio_callback_test', 'bio_callback_test.exe'),
    _c('bio_core_test', 'bio_core_test.exe'),
    _c('bio_enc_test', 'bio_enc_test.exe'),
    _c('bio_base64_test', 'bio_base64_test.exe'),
    _c('bio_memleak_test', 'bio_memleak_test.exe'),
    _c('bio_meth_test', 'bio_meth_test.exe'),
    _c('bio_pw_callback_test', 'bio_pw_callback_test.exe'),
    _c('bio_readbuffer_test', 'bio_readbuffer_test.exe',
       args=('{data}/test/certs/leaf.pem',)),
    _c('bioprinttest', 'bioprinttest.exe'),
    _c('membio_test', 'membio_test.exe'),
    _c('dtlstest', 'dtlstest.exe',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('dtlsv1listentest', 'dtlsv1listentest.exe'),
    _c('dtls_mtu_test', 'dtls_mtu_test.exe'),
    _c('bad_dtls_test', 'bad_dtls_test.exe'),
    _c('recordlentest', 'recordlentest.exe',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('servername_test', 'servername_test.exe',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('sslbuffertest', 'sslbuffertest.exe',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('sslcorrupttest', 'sslcorrupttest.exe',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('fatalerrtest', 'fatalerrtest.exe',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('tls13ccstest', 'tls13ccstest.exe',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('tls13groupselection_test', 'tls13groupselection_test.exe', mode='tap_nolist',
       args=('{data}/apps/server.pem', '{data}/apps/server.pem')),
    _c('tls13secretstest', 'tls13secretstest.exe'),
    _c('ssl_ctx_test', 'ssl_ctx_test.exe'),
    _c('cipherlist_test', 'cipherlist_test.exe'),
    _c('ciphername_test', 'ciphername_test.exe'),
    _c('cipherbytes_test', 'cipherbytes_test.exe'),
    _c('clienthellotest', 'clienthellotest.exe'),
    _c('http_test', 'http_test.exe', args=('{data}/test/certs/ca-cert.pem',)),
    _c('sslapitest', 'sslapitest.exe', args=(
        '{data}/test/certs',
        '{data}/test/recipes/90-test_sslapi_data/passwd.txt',
        '{tmp}/sslapi.tmp', 'default', '{data}/test/default.cnf',
        '{data}/test/recipes/90-test_sslapi_data/dhparams.pem')),

    # --- Multi-threaded Win32 SRWLock / TLS / InitOnce / Fibers / Error queue / Secmem ---
    _c('threadstest', 'threadstest.exe', args=(
        '-config', '{data}/test/default.cnf',
        '{data}/test/recipes/90-test_threads_data')),
    _c('threadpool_test', 'threadpool_test.exe'),
    _c('asynctest', 'asynctest.exe', mode='exit'),
    _c('exdatatest', 'exdatatest.exe'),
    _c('errtest', 'errtest.exe'),
    _c('secmemtest', 'secmemtest.exe'),
    _c('memleaktest', 'memleaktest.exe', mode='exit', args=('freeit',)),

    # --- ucrtbase stdio / time / errno / FindFirstFile / EVP / X.509 / PKCS / ASN.1 ---
    _c('time_test', 'time_test.exe'),
    _c('time_offset_test', 'time_offset_test.exe'),
    _c('asn1_time_test', 'asn1_time_test.exe'),
    _c('x509_time_test', 'x509_time_test.exe'),
    _c('strtoultest', 'strtoultest.exe'),
    _c('conf_include_dir', 'conf_include_test.exe',
       args=('{data}/test/recipes/90-test_includes_data/includes.cnf',)),
    _c('conf_include_file', 'conf_include_test.exe',
       args=('{data}/test/recipes/90-test_includes_data/includes-file.cnf',)),
    _c('conf_include_prov', 'conf_include_test.exe',
       args=('-providers', '{data}/test/recipes/90-test_includes_data/includes-prov-dir.cnf'),
       env={'OPENSSL_MODULES': '{modules}'}),
    _c('evp_test_sha', 'evp_test.exe',
       args=('-config', '{data}/test/default.cnf',
             '{data}/test/recipes/30-test_evp_data/evpmd_sha.txt')),
    _c('evp_test_aes', 'evp_test.exe',
       args=('-config', '{data}/test/default.cnf',
             '{data}/test/recipes/30-test_evp_data/evpciph_aes_common.txt')),
    _c('evp_test_hkdf', 'evp_test.exe',
       args=('-config', '{data}/test/default.cnf',
             '{data}/test/recipes/30-test_evp_data/evpkdf_hkdf.txt')),
    _c('evp_test_mac', 'evp_test.exe',
       args=('-config', '{data}/test/default.cnf',
             '{data}/test/recipes/30-test_evp_data/evpmac_common.txt')),
    _c('evp_extra_test2', 'evp_extra_test2.exe'),
    _c('evp_fetch_prov_test', 'evp_fetch_prov_test.exe', args=('-defaultctx',)),
    _c('evp_kdf_test', 'evp_kdf_test.exe'),
    _c('evp_xof_test', 'evp_xof_test.exe'),
    _c('evp_skey_test', 'evp_skey_test.exe'),
    _c('evp_byname_test', 'evp_byname_test.exe'),
    _c('aesgcmtest', 'aesgcmtest.exe'),
    _c('sha_test', 'sha_test.exe'),
    _c('crltest', 'crltest.exe'),
    _c('v3nametest', 'v3nametest.exe'),
    _c('verify_extra_test', 'verify_extra_test.exe', args=('{data}/test/certs',)),
    _c('x509_dup_cert_test', 'x509_dup_cert_test.exe',
       args=('{data}/test/certs/leaf.pem',)),
    _c('x509_load_cert_file_test', 'x509_load_cert_file_test.exe',
       args=('{data}/test/certs/leaf-chain.pem', '{data}/test/certs/cyrillic_crl.pem')),
    _c('x509aux', 'x509aux.exe', args=(
        '{data}/test/certs/roots.pem', '{data}/test/certs/root+anyEKU.pem',
        '{data}/test/certs/root-anyEKU.pem', '{data}/test/certs/root-cert.pem',
        '{data}/test/certs/invalid-cert.pem')),
    _c('pkcs7_test', 'pkcs7_test.exe'),
    _c('pkcs12_format_test', 'pkcs12_format_test.exe',
       env={'OPENSSL_MODULES': '{modules}'}),
    _c('cmsapitest', 'cmsapitest.exe', args=(
        '{data}/test/certs/servercert.pem', '{data}/test/certs/serverkey.pem',
        '{data}/test/recipes/80-test_cmsapi_data/encryptedData.der')),
    _c('asn1_encode_test', 'asn1_encode_test.exe'),
    _c('asn1_decode_test', 'asn1_decode_test.exe'),
    _c('asn1_string_table_test', 'asn1_string_table_test.exe'),
    _c('packettest', 'packettest.exe'),
    _c('stack_test', 'stack_test.exe'),
    _c('constant_time_test', 'constant_time_test.exe'),
    _c('safe_math_test', 'safe_math_test.exe'),
    _c('params_api_test', 'params_api_test.exe'),
    _c('user_property_test', 'user_property_test.exe'),
)
CASE_BY_ID = {c['id']: c for c in CASES}

CASE_ID_RE = r'[A-Za-z0-9_]+'
TEST_NAME_RE = r'[A-Za-z0-9_.-]+'
KEY_RE = re.compile(r'^(%s)::(%s)$' % (CASE_ID_RE, TEST_NAME_RE))

LIST_LINE = re.compile(r'^(\d+) - ([^\r\n]+?)(?: \(1\.\.(\d+)\))?$')
PLAN_LINE = re.compile(r'^1\.\.(\d+)(?:\s*#.*)?$')
TAP_LINE = re.compile(r'^(ok|not ok) (\d+) - (.+?)(?:\s+#\s*(skipped|SKIP(?:\s+.*)?))?$')
ITER_SUFFIX = re.compile(r'^(.*?) - iteration (\d+)$')
DIAG_ERR = re.compile(r'^\s*#\s*(?:ERROR:\s*|INFO:\s*@\s*)(.+)$')
CAUSE = re.compile(
    r'^.*(unhandled exception|unimplemented|Assertion failed|abort\(\)|Segmentation fault|'
    r'Aborted|ERROR:|Exception Code: 0x|0x[cC]000[0-9a-fA-F]{4}|Global init failed|'
    r'Could not load|Cannot find|fatal error).*$',
    re.M | re.I,
)


def clean(s):
    return re.sub(r'[\x00-\x1f]+', ' ', s).strip()[:200]


def sanitize(name):
    s = re.sub(r'[^A-Za-z0-9_.-]+', '_', name.strip()).strip('._')
    return s or 'test'


def _unique_names(raw_items):
    """Deduplicate sanitized test names -> [(idx, key_name, raw_name, iters)]."""
    seen, out = {}, []
    for idx, raw, iters in raw_items:
        base = sanitize(raw)
        n = seen.get(base, 0) + 1
        seen[base] = n
        k = base if n == 1 else '%s__%d' % (base, n)
        out.append((idx, k, raw, iters))
    return out


def parse_list(text):
    """Parse OpenSSL testutil `-list` output -> [(idx, key_name, raw_name, iters_or_None)]."""
    items = []
    skipped_all = False
    for raw in text.split('\n'):
        line = raw.rstrip('\r')
        if not line.strip() or line.startswith('#'):
            continue
        pm = PLAN_LINE.match(line)
        if pm and pm.group(1) == '0':
            skipped_all = True
            continue
        m = LIST_LINE.match(line)
        if m:
            idx = int(m.group(1))
            name = m.group(2).strip()
            iters = int(m.group(3)) if m.group(3) else None
            if idx < 1 or not name:
                raise ValueError('-list: bad entry %r' % line)
            items.append((idx, name, iters))
            continue
        if items:
            raise ValueError('-list: unexpected trailing line %r' % line)
    if skipped_all and not items:
        return []
    if not items:
        raise ValueError('-list: no tests found')
    return _unique_names(items)


def parse_tap(text, expected=None):
    """Parse top-level (indent-0) OpenSSL TAP output.
    expected: optional [(idx, key_name, raw_name, iters)] from parse_list.
    Returns (results {key_name: (STATUS, note)}, started_raw_set, plan_n_or_None).
    """
    exp_by_raw = {}
    if expected is not None:
        for _, k, raw, iters in expected:
            exp_by_raw.setdefault(raw, []).append((k, iters))
    used_idx = {}
    results, started, iter_states, iter_notes = {}, set(), {}, {}
    plan_n, pending_diag = None, ''

    for raw_line in text.split('\n'):
        line = raw_line.rstrip('\r')
        if not line:
            continue
        dm = DIAG_ERR.match(line)
        if dm and not pending_diag:
            pending_diag = clean(dm.group(1))
            continue
        if line[0] in (' ', '\t'):
            continue  # 4-space indented subtest lines are summarized by their indent-0 parent line
        if line.startswith('#'):
            continue
        pm = PLAN_LINE.match(line)
        if pm:
            plan_n = int(pm.group(1))
            continue
        tm = TAP_LINE.match(line)
        if not tm:
            continue
        ok = tm.group(1) == 'ok'
        desc = tm.group(3).strip()
        skip_tag = tm.group(4)
        st = 'SKIP' if (ok and skip_tag) else ('PASS' if ok else 'FAIL')
        note = '' if st == 'PASS' else (pending_diag or (clean(skip_tag) if skip_tag else ''))
        pending_diag = ''

        im = ITER_SUFFIX.match(desc)
        if im:
            base_raw, it_num = im.group(1).strip(), int(im.group(2))
            started.add(base_raw)
            if expected is not None:
                cands = exp_by_raw.get(base_raw)
                if not cands:
                    continue
                k, want_iters = cands[0]
            else:
                k, want_iters = sanitize(base_raw), None
            iter_states.setdefault(k, {})[it_num] = st
            if st != 'PASS' and k not in iter_notes and note:
                iter_notes[k] = note
            if want_iters and len(iter_states[k]) >= want_iters and k not in results:
                vals = list(iter_states[k].values())
                agg = 'FAIL' if 'FAIL' in vals else ('SKIP' if all(v == 'SKIP' for v in vals) else 'PASS')
                results[k] = (agg, '' if agg == 'PASS' else iter_notes.get(k, ''))
            continue

        started.add(desc)
        if expected is not None:
            cands = exp_by_raw.get(desc)
            if not cands:
                continue
            pos = used_idx.get(desc, 0)
            if pos >= len(cands):
                continue
            k, _ = cands[pos]
            used_idx[desc] = pos + 1
        else:
            base = sanitize(desc)
            pos = used_idx.get(base, 0) + 1
            used_idx[base] = pos
            k = base if pos == 1 else '%s__%d' % (base, pos)
        if k not in results:
            results[k] = (st, note)

    # For tap_nolist (expected is None), fold collected non-subtest iterations now.
    if expected is None:
        for k, itmap in iter_states.items():
            if k not in results and itmap:
                vals = list(itmap.values())
                agg = 'FAIL' if 'FAIL' in vals else ('SKIP' if all(v == 'SKIP' for v in vals) else 'PASS')
                results[k] = (agg, '' if agg == 'PASS' else iter_notes.get(k, ''))
    return results, started, plan_n


def crash_note(text):
    m = CAUSE.search(text)
    if m:
        return clean(m.group(0))
    lines = [clean(l) for l in text.split('\n') if clean(l) and not PLAN_LINE.match(l.rstrip('\r'))]
    return lines[-1] if lines else '(no output)'


def solo_tap_outcome(item, code, killed, text):
    """Determine (STATUS, note) for a single `-test <idx>` run."""
    _, k, _, _ = item
    if killed:
        return 'TIMEOUT', crash_note(text)
    res, _, _ = parse_tap(text, [item])
    if k in res:
        st, note = res[k]
        if st == 'FAIL' or code != 0:
            return 'FAIL', note or crash_note(text)
        return st, '' if st == 'PASS' else note
    return 'FAIL', crash_note(text)


def run_tap_case(case, listed, launch, logs):
    """Run TAP case with batch execution and `-test <idx>` solo fallback on crash/hang/missing tests.
    listed: [(idx, key_name, raw_name, iters)] from `-list`, or None for `tap_nolist` mode.
    launch(extra_args, log_path, solo) -> (code, killed, text).
    Returns rows: (case::test, STATUS, exit_code, note, seconds, rel_log_with_forward_slashes).
    """
    cid = case['id']
    rel_batch = '%s/_batch.txt' % cid
    batch_log = os.path.join(logs, cid, '_batch.txt')
    t0 = time.time()
    code, killed, text = launch([], batch_log, False)
    elapsed = time.time() - t0

    if listed is None:
        # tap_nolist mode (e.g. rand_test / tls13groupselection_test whose setup_tests skips opt_next)
        res, _, plan_n = parse_tap(text, None)
        if not res:
            st = 'TIMEOUT' if killed else ('SKIP' if (not killed and code == 0 and plan_n == 0) else 'FAIL')
            note = '' if st == 'SKIP' else crash_note(text)
            return [('%s::main' % cid, st, code, note, elapsed, rel_batch)]
        rows = []
        for k, (st, note) in res.items():
            if killed and st == 'PASS':
                st, note = 'FAIL', 'batch killed: ' + crash_note(text)
            elif code != 0 and st == 'PASS':
                # Batch exited non-zero (e.g. cleanup crash after test passed); record exit_code cleanly
                pass
            rows.append(('%s::%s' % (cid, k), st, code, '' if st == 'PASS' else note, elapsed, rel_batch))
        if killed or (code != 0 and all(r[1] != 'FAIL' for r in rows)):
            rows.append(('%s::_batch_exit' % cid, 'TIMEOUT' if killed else 'FAIL',
                         code, crash_note(text), elapsed, rel_batch))
        return rows

    if not listed:
        st = 'TIMEOUT' if killed else ('SKIP' if code == 0 else 'FAIL')
        return [('%s::main' % cid, st, code, '' if st == 'SKIP' else crash_note(text), elapsed, rel_batch)]

    res, started, _ = parse_tap(text, listed)
    rows = []
    for _, k, _, _ in listed:
        if k in res:
            st, note = res[k]
            rows.append(('%s::%s' % (cid, k), st, code, '' if st == 'PASS' else note, elapsed, rel_batch))

    missing = [item for item in listed if item[1] not in res]
    if not missing:
        return rows

    # Startup crash before any listed test ran: fail remaining tests in one shot, never loop solo runs.
    if not res and not started:
        why = crash_note(text)
        st = 'TIMEOUT' if killed else 'FAIL'
        return [('%s::%s' % (cid, k), st, code, 'no test started: ' + why, elapsed, rel_batch)
                for _, k, _, _ in listed]

    for item in missing:
        idx, k, _, _ = item
        rel_solo = '%s/%s.txt' % (cid, k)
        solo_log = os.path.join(logs, cid, '%s.txt' % k)
        ts = time.time()
        scode, skilled, stext = launch(['-test', str(idx)], solo_log, True)
        st, why = solo_tap_outcome(item, scode, skilled, stext)
        note = 'solo: ' + why if why else 'solo'
        rows.append(('%s::%s' % (cid, k), st, scode, note, time.time() - ts, rel_solo))
    return rows


def run_exit_case(case, launch, logs, check_atexit=None):
    """Run an exit-code case -> single row [(case::main, STATUS, code, note, secs, rel_log)]."""
    cid = case['id']
    rel_log = '%s/main.txt' % cid
    log_path = os.path.join(logs, cid, 'main.txt')
    t0 = time.time()
    code, killed, text = launch([], log_path, True)
    elapsed = time.time() - t0
    if killed:
        return [('%s::main' % cid, 'TIMEOUT', code, crash_note(text), elapsed, rel_log)]
    if code != 0:
        return [('%s::main' % cid, 'FAIL', code, crash_note(text), elapsed, rel_log)]
    if case['match'] and not re.search(case['match'], text.replace('\r\n', '\n'), re.M):
        return [('%s::main' % cid, 'FAIL', code,
                 'output missing /%s/: %s' % (case['match'], crash_note(text)), elapsed, rel_log)]
    if case['atexit'] is not None and check_atexit is not None:
        ok, why = check_atexit(case['atexit'])
        if not ok:
            return [('%s::main' % cid, 'FAIL', code, why, elapsed, rel_log)]
    return [('%s::main' % cid, 'PASS', code, '', elapsed, rel_log)]


def kill(p):
    if os.name == 'nt':
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(cmd, cwd, log, timeout, env=None, idle=None):
    """Run CMD -> (exit_code, killed, output); kills on TIMEOUT, IDLE silence, or MAX_LOG output."""
    os.makedirs(os.path.dirname(os.path.abspath(log)), exist_ok=True)
    with open(log, 'wb') as f:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=f, stderr=subprocess.STDOUT,
                             start_new_session=os.name != 'nt')
        start = last = time.monotonic()
        size, killed = 0, False
        while True:
            try:
                code = p.wait(1)
                break
            except subprocess.TimeoutExpired:
                pass
            now, s = time.monotonic(), os.fstat(f.fileno()).st_size
            if s != size:
                size, last = s, now
            if now - start > timeout or (idle and now - last > idle) or s > MAX_LOG:
                kill(p)
                code, killed = p.wait(), True
                break
    with open(log, 'rb') as f:
        return code, killed, f.read(MAX_LOG).decode('utf-8', 'replace')


def rmtree(path):
    """Remove tree left by a test (read-only files/dirs, symlinks/junctions removed without following)."""
    def link(p):
        return os.path.islink(p) or (hasattr(os.path, 'isjunction') and os.path.isjunction(p))

    def writable(p):
        if not link(p):
            os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)

    def retry(fn, p, _):
        if not os.path.lexists(p):
            return
        if p != path:
            writable(os.path.dirname(p))
        writable(p)
        if os.path.isdir(p) and not link(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if not link(os.path.join(root, d))]
                for x in dirs + files:
                    writable(os.path.join(root, x))
            shutil.rmtree(p)
        else:
            fn(p)
    try:
        shutil.rmtree(path, **{'onexc' if sys.version_info >= (3, 12) else 'onerror': retry})
    except FileNotFoundError:
        pass


def fresh_dir(parent, name):
    d = os.path.join(parent, name)
    rmtree(d)
    os.makedirs(d, exist_ok=True)
    return d


def write_tsv(path, header, rows):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# %s\n' % header)
        for r in sorted(rows, key=lambda r: r[0]):
            f.write('\t'.join(map(str, r[:4])) + '\n')
    os.replace(tmp, path)


def load(path):
    """-> (header, {case::test: (STATUS, exit_code, note)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                p = line.split('\t')
                if len(p) != 4 or p[1] not in STATUSES or not KEY_RE.fullmatch(p[0]):
                    raise ValueError('%s: bad row %r' % (path, line))
                rows[p[0]] = tuple(p[1:])
    return header, rows


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


def print_rows(label, rows):
    for r in rows:
        if r[1] not in ('PASS', 'SKIP'):
            print('%-7s %s (exit %s, %.1fs): %s' % (r[1], r[0], r[2], r[4], r[3]), flush=True)
    print('%s: %s' % (label, summary(rows)), flush=True)


def unique_exes():
    seen, out = set(), []
    for c in CASES:
        if c['exe'] not in seen:
            seen.add(c['exe'])
            out.append(c['exe'])
    return out


def find_core_dlls(bindir):
    """Locate libcrypto-3*.dll and libssl-3*.dll in BINDIR -> (libcrypto_name, libssl_name)."""
    crypto = sorted(os.path.basename(p) for p in glob.glob(os.path.join(bindir, 'libcrypto-3*.dll')))
    ssl = sorted(os.path.basename(p) for p in glob.glob(os.path.join(bindir, 'libssl-3*.dll')))
    if not crypto or not ssl:
        raise FileNotFoundError('missing libcrypto-3*.dll or libssl-3*.dll in %s' % bindir)
    return crypto[0], ssl[0]


def expand_template(s, vars_map, sep):
    out = s
    for k, v in vars_map.items():
        out = out.replace('{' + k + '}', v)
    return out.replace('/', sep) if sep == '\\' and ('{' in s) else out


def check_atexit_file(path, expect_present):
    present = False
    if os.path.isfile(path):
        with open(path, encoding='utf-8', errors='replace') as f:
            present = 'atexit() run' in f.read()
    if expect_present and not present:
        return False, 'atexit file missing "atexit() run"'
    if not expect_present and present:
        return False, 'unexpected "atexit() run" with -no_atexit'
    return True, ''


# ---- CI targets & packaging ----

def cmd_targets(_):
    for exe in unique_exes():
        prefix = 'apps\\' if exe == 'openssl.exe' else 'test\\'
        print(prefix + exe)


def cmd_package(a):
    src = os.path.abspath(a.srcdir)
    dst = os.path.abspath(a.bindir)
    os.makedirs(dst, exist_ok=True)
    os.makedirs(os.path.join(dst, 'modules'), exist_ok=True)
    os.makedirs(os.path.join(dst, 'engines'), exist_ok=True)

    # Core shared DLLs
    for pat in ('libcrypto-3*.dll', 'libssl-3*.dll'):
        found = sorted(glob.glob(os.path.join(src, pat)))
        if not found:
            sys.exit('missing %s in %s' % (pat, src))
        shutil.copy2(found[0], os.path.join(dst, os.path.basename(found[0])))

    # Dynamic provider modules & Win32 engines
    for sub, dll in MODULES:
        p = os.path.join(src, sub, dll)
        if not os.path.isfile(p):
            sys.exit('missing module %s' % p)
        shutil.copy2(p, os.path.join(dst, 'modules', dll))
    for sub, dll in ENGINES:
        p = os.path.join(src, sub, dll)
        if not os.path.isfile(p):
            sys.exit('missing engine %s' % p)
        shutil.copy2(p, os.path.join(dst, 'engines', dll))

    # Executables
    exes = unique_exes()
    for exe in exes:
        sub = 'apps' if exe == 'openssl.exe' else 'test'
        p = os.path.join(src, sub, exe)
        if not os.path.isfile(p):
            sys.exit('missing executable %s' % p)
        shutil.copy2(p, os.path.join(dst, exe))

    # Minimal arch-independent fixture data/
    data_dst = os.path.join(dst, 'data')
    rmtree(data_dst)
    for rel in DATA_DIRS:
        sdir = os.path.join(src, *rel.split('/'))
        ddir = os.path.join(data_dst, *rel.split('/'))
        if not os.path.isdir(sdir):
            sys.exit('missing fixture dir %s' % sdir)
        shutil.copytree(sdir, ddir)
    for rel in DATA_FILES:
        sf = os.path.join(src, *rel.split('/'))
        df = os.path.join(data_dst, *rel.split('/'))
        if not os.path.isfile(sf):
            sys.exit('missing fixture file %s' % sf)
        os.makedirs(os.path.dirname(df), exist_ok=True)
        shutil.copy2(sf, df)

    mb = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(dst) for f in fs) / (1024 * 1024)
    print('packaged %d executables + DLLs + data/ -> %s (%.1f MB)' % (len(exes), dst, mb))


# ---- Windows (CI) ----

def resolve_datadir(bindir):
    d = os.path.join(bindir, 'data')
    if os.path.isdir(d):
        return d
    alt = os.path.join(os.path.dirname(os.path.dirname(bindir)), 'data')
    if os.path.isdir(alt):
        return alt
    sys.exit('no data/ directory in %s or %s' % (d, alt))


def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    datadir = resolve_datadir(bindir)
    libcrypto_name, libssl_name = find_core_dlls(bindir)
    for exe in unique_exes():
        if not os.path.isfile(os.path.join(bindir, exe)):
            sys.exit('missing %s in %s' % (exe, bindir))
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'osslwork')
    tmpbase = os.path.join(temp, 'ossltmp')
    for d in (work, tmpbase):
        os.makedirs(d, exist_ok=True)

    base_env = {k: v for k, v in os.environ.items()
                if not k.upper().startswith('OPENSSL_')}
    base_env['OPENSSL_TEST_RAND_SEED'] = '1'
    base_env['PATH'] = bindir + os.pathsep + base_env.get('PATH', '')

    def run_case(case):
        cid = case['id']
        os.makedirs(os.path.join(logs, cid), exist_ok=True)
        exe = os.path.join(bindir, case['exe'])
        seq = itertools.count()

        def make_vars(tmp_dir):
            return {
                'data': datadir,
                'modules': os.path.join(bindir, 'modules'),
                'engines': os.path.join(bindir, 'engines'),
                'libcrypto': os.path.join(bindir, libcrypto_name),
                'libssl': os.path.join(bindir, libssl_name),
                'tmp': tmp_dir,
            }

        def make_env(tmp_dir, vmap):
            env = dict(base_env, TEMP=tmp_dir, TMP=tmp_dir)
            for k, v in case['env'].items():
                env[k] = expand_template(v, vmap, os.sep)
            return env

        last_atexit = [None]

        def launch(extra_args, log_path, solo):
            i = next(seq)
            slot = fresh_dir(tmpbase, '%s.%d' % (cid, i))
            wd = fresh_dir(work, '%s.%d' % (cid, i))
            vmap = make_vars(slot)
            cargs = [expand_template(x, vmap, os.sep) for x in case['args']]
            env = make_env(slot, vmap)
            t = a.timeout if solo else a.batch_timeout
            idle = None if solo else a.timeout
            code, killed, text = run([exe] + list(extra_args) + cargs, wd, log_path, t, env, idle)
            if case['atexit'] is not None:
                last_atexit[0] = check_atexit_file(os.path.join(slot, 'atexit.txt'), case['atexit'])
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:
                    print('cleanup: %s' % e, flush=True)
            return code, killed, text

        if case['mode'] == 'exit':
            rows = run_exit_case(case, launch, logs, lambda _: last_atexit[0])
        elif case['mode'] == 'tap_nolist':
            rows = run_tap_case(case, None, launch, logs)
        else:
            lcode, lkilled, ltext = launch(['-list'], os.path.join(logs, cid, '_list.txt'), True)
            if lcode != 0 or lkilled:
                rows = [('%s::main' % cid, 'TIMEOUT' if lkilled else 'FAIL', lcode,
                         '-list failed: ' + crash_note(ltext), 0.0, '%s/_list.txt' % cid)]
            else:
                try:
                    listed = parse_list(ltext)
                except ValueError as e:
                    rows = [('%s::main' % cid, 'FAIL', lcode, str(e), 0.0, '%s/_list.txt' % cid)]
                else:
                    rows = run_tap_case(case, listed, launch, logs)
        print_rows(cid, rows)
        return rows

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = [r for rs in pool.map(run_case, CASES) for r in rs]
    write_tsv(a.out, 'OpenSSL 3.x %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def win_box_path(rel):
    return 'Z:' + (BOX + '/' + rel.lstrip('/')).replace('/', '\\')


def sandbox(bwrap, homes, titania, slot, bindir, datadir, cwd, exe, args, extra_env=None):
    """Build bwrap command running EXE under TITANIA; SLOT at BOX, BINDIR ro at BOX/bin, DATADIR ro at BOX/data."""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent',
           'OPENSSL_TEST_RAND_SEED': '1'}
    if extra_env:
        env.update(extra_env)
    tdir = os.path.dirname(titania)
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc',
           '--tmpfs', '/tmp', '--tmpfs', '/run']
    for h in homes:
        cmd += ['--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir, '--bind', slot, BOX, '--ro-bind', bindir, BOX + '/bin',
            '--ro-bind', datadir, BOX + '/data',
            '--unshare-pid', '--unshare-ipc', '--unshare-net',
            '--die-with-parent', '--new-session',
            '--chdir', BOX + '/' + cwd if cwd else BOX, '--clearenv',
            '--unsetenv', 'WAYLAND_DISPLAY', '--unsetenv', 'XDG_RUNTIME_DIR']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, '%s/bin/%s' % (BOX, exe)] + list(args)


def report(arch, header, oracle, rows, listed, logdir):
    """Emit markdown diff comparing Titania rows against Windows oracle TSV."""
    stats = {}
    for r in rows:
        w = oracle.get(r[0])
        if not w:
            continue
        k = (w[0], r[1])
        stats[k] = stats.get(k, 0) + 1
    matched = [r for r in rows if r[0] in oracle]
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# OpenSSL 3.x %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (
               header, len(matched), same, len(matched) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/<case>/_list.txt).' % logdir)
    elif missing:
        out.append('Not listed under Titania (%d): %s%s.' % (
            len(missing), ', '.join(missing[:20]), ', ...' if len(missing) > 20 else ''))
    out += ['', '| Windows \\ Titania | ' + ' | '.join(STATUSES) + ' |',
            '|---' * (len(STATUSES) + 1) + '|']
    for w in STATUSES:
        out.append('| %s | %s |' % (w, ' | '.join(str(stats.get((w, t), '')) for t in STATUSES)))
    sections = [('Windows PASS, Titania not', lambda w, t: w == 'PASS' and t != 'PASS'),
                ('Titania PASS, Windows not', lambda w, t: w != 'PASS' and t == 'PASS'),
                ('Other status changes', lambda w, t: w != t and 'PASS' not in (w, t))]
    for title, pick in sections:
        sel = [r for r in matched if pick(oracle[r[0]][0], r[1])]
        if not sel:
            continue
        out += ['', '## %s (%d)' % (title, len(sel))]
        groups = {}
        for r in sel:
            groups.setdefault(r[0].split('::', 1)[0], []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, note, secs, log in sorted(groups[g]):
                w = oracle[n]
                line = '- `%s`: %s exit %s (Windows %s exit %s%s), %.1fs: %s ([log](%s/%s))' % (
                    n, st, code, w[0], w[1], ': ' + w[2] if w[2] else '', secs, note, logdir, log)
                out.append(line.replace('|', '\\|'))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'openssl', 'openssl_win26100_%s.tsv' % arch)
    bindir = os.path.realpath(os.path.join(a.results, 'openssl', 'bin', arch))
    datadir = os.path.realpath(os.path.join(a.results, 'openssl', 'data'))
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    if not os.path.isdir(bindir) or not os.path.isdir(datadir):
        print('%s: skipped, missing %s or %s' % (arch, bindir, datadir), flush=True)
        return
    try:
        libcrypto_name, libssl_name = find_core_dlls(bindir)
    except FileNotFoundError as e:
        print('%s: skipped, %s' % (arch, e), flush=True)
        return
    header, oracle = load(tsv)
    if not oracle:
        print('%s: skipped, no rows in %s' % (arch, tsv), flush=True)
        return

    wanted = {k for k in oracle if not a.only or re.search(a.only, k)}
    cases_to_run = [c for c in CASES if any(k.startswith(c['id'] + '::') for k in wanted)]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    os.makedirs(logs, exist_ok=True)
    for c in cases_to_run:
        os.makedirs(os.path.join(logs, c['id']), exist_ok=True)

    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        rmtree(slot)
        for d in ('pfx', 'tmp', 'run', 'bin', 'data'):
            os.makedirs(os.path.join(slot, d), exist_ok=True)
        slots.put(slot)

    def warm(slot):
        run(scope + sandbox(bwrap, homes, titania, slot, bindir, datadir, '', 'rand_status_test.exe', ['-list']),
            slot, os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot)), 300)

    listed_all = []
    listed_lock = queue.Queue()
    listed_lock.put(1)

    def job(case):
        cid = case['id']
        slot = slots.get()
        seq = itertools.count()
        try:
            def make_vars(tmp_rel):
                return {
                    'data': win_box_path('data'),
                    'modules': win_box_path('bin/modules'),
                    'engines': win_box_path('bin/engines'),
                    'libcrypto': win_box_path('bin/' + libcrypto_name),
                    'libssl': win_box_path('bin/' + libssl_name),
                    'tmp': win_box_path(tmp_rel),
                }

            last_atexit = [None]

            def launch(extra_args, log_path, solo):
                i = next(seq)
                wname = '%s.%d' % (cid, i)
                wd = fresh_dir(os.path.join(slot, 'run'), wname)
                trel = 'tmp/%s' % wname
                tdir = fresh_dir(os.path.join(slot, 'tmp'), wname)
                vmap = make_vars(trel)
                cargs = [expand_template(x, vmap, '\\') for x in case['args']]
                extra_env = {k: expand_template(v, vmap, '\\') for k, v in case['env'].items()}
                t = a.timeout if solo else a.batch_timeout
                idle = None if solo else a.timeout
                cmd = scope + sandbox(bwrap, homes, titania, slot, bindir, datadir,
                                      'run/' + wname, case['exe'], list(extra_args) + cargs, extra_env)
                code, killed, text = run(cmd, wd, log_path, t, None, idle)
                if case['atexit'] is not None:
                    last_atexit[0] = check_atexit_file(os.path.join(tdir, 'atexit.txt'), case['atexit'])
                rmtree(wd)
                rmtree(tdir)
                return code, killed, text

            if case['mode'] == 'exit':
                rows = run_exit_case(case, launch, logs, lambda _: last_atexit[0])
                case_listed = ['%s::main' % cid]
            elif case['mode'] == 'tap_nolist':
                rows = run_tap_case(case, None, launch, logs)
                case_listed = [r[0] for r in rows]
            else:
                lcode, lkilled, ltext = launch(['-list'], os.path.join(logs, cid, '_list.txt'), True)
                if lcode != 0 or lkilled:
                    case_listed = []
                    fallback = sorted(k for k in wanted if k.startswith(cid + '::'))
                    rows = [(k, 'TIMEOUT' if lkilled else 'FAIL', lcode,
                             '-list failed: ' + crash_note(ltext), 0.0, '%s/_list.txt' % cid)
                            for k in fallback]
                else:
                    try:
                        listed = parse_list(ltext)
                    except ValueError as e:
                        case_listed = []
                        fallback = sorted(k for k in wanted if k.startswith(cid + '::'))
                        rows = [(k, 'FAIL', lcode, str(e), 0.0, '%s/_list.txt' % cid) for k in fallback]
                    else:
                        case_listed = ['%s::%s' % (cid, k) for _, k, _, _ in listed] or ['%s::main' % cid]
                        rows = run_tap_case(case, listed, launch, logs)
            rows = [r for r in rows if r[0] in wanted]
            listed_lock.get()
            try:
                listed_all.extend(case_listed)
            finally:
                listed_lock.put(1)
            print_rows('%s %s' % (arch, cid), rows)
            return rows
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(warm, list(slots.queue)))
        rows = [r for rs in pool.map(job, cases_to_run) for r in rs]
    write_tsv(os.path.join(out, 'titania_openssl_%s.tsv' % arch),
              'OpenSSL 3.x %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_openssl_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        f.write(report(arch, header, oracle, rows, listed_all, 'logs/' + arch))
    print('%s: %s (%s)' % (arch, md, summary(rows)), flush=True)


def cmd_titania(a):
    sys.path.insert(0, ROOT)
    from gen.wtest.run import require_bwrap, scope_prefix, _real_homes
    bwrap = require_bwrap()
    scope = scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, bwrap, scope, _real_homes())


# ---- selftest ----

def cmd_selftest(_):
    # Catalog invariants
    ids = [c['id'] for c in CASES]
    assert len(ids) == len(set(ids)) and len(CASES) >= 80, len(CASES)
    assert all(re.fullmatch(CASE_ID_RE, cid) for cid in ids)
    assert all(c['mode'] in ('tap', 'tap_nolist', 'exit') for c in CASES)
    exes = unique_exes()
    assert 'openssl.exe' in exes and 'threadstest.exe' in exes and 'sslapitest.exe' in exes
    assert 'shlibloadtest.exe' in exes and 'moduleloadtest.exe' in exes and 'enginetest.exe' in exes

    # parse_list: normal, parameterized, duplicate names, CRLF, 1..0 skipped, malformed
    listing = '# header\n1 - test_lock\n2 - torture_rw (1..4)\n3 - test_lock\n'
    parsed = parse_list(listing)
    assert parsed == [
        (1, 'test_lock', 'test_lock', None),
        (2, 'torture_rw', 'torture_rw', 4),
        (3, 'test_lock__2', 'test_lock', None),
    ], parsed
    assert parse_list(listing.replace('\n', '\r\n')) == parsed
    assert parse_list('1..0 # Skipped: nothing\n') == []
    for bad in ('', '\n', 'not a list\n', '1 - ok\ngarbage\n', '0 - zero\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad
        except ValueError:
            pass

    # parse_tap: indent-0 verdicts, 4-space subtests ignored, non-subtest iterations aggregated, CRLF
    tap_out = '\n'.join([
        '1..4',
        '    # Subtest: test_sub',
        '    1..2',
        '    ok 1 - iteration 1',
        '    not ok 2 - iteration 2',
        '# ERROR: (int) \'a == b\' failed',
        'not ok 1 - test_sub',
        'ok 2 - test_ok',
        'ok 3 - test_skip # skipped',
        'ok 4 - test_iter - iteration 1',
        'ok 5 - test_iter - iteration 2 # skipped',
    ])
    exp = [
        (1, 'test_sub', 'test_sub', 2),
        (2, 'test_ok', 'test_ok', None),
        (3, 'test_skip', 'test_skip', None),
        (4, 'test_iter', 'test_iter', 2),
    ]
    res, started, plan_n = parse_tap(tap_out, exp)
    assert plan_n == 4 and res == {
        'test_sub': ('FAIL', "(int) 'a == b' failed"),
        'test_ok': ('PASS', ''),
        'test_skip': ('SKIP', 'skipped'),
        'test_iter': ('PASS', ''),
    }, res
    assert parse_tap(tap_out.replace('\n', '\r\n'), exp)[0] == res
    # tap_nolist aggregation
    res_nl, _, _ = parse_tap('1..2\nok 1 - t_a - iteration 1\nnot ok 2 - t_a - iteration 2\n', None)
    assert res_nl == {'t_a': ('FAIL', '')}, res_nl

    # run_tap_case: batch crash -> already-completed kept, missing isolated via -test <idx>
    calls = []
    listed = [(1, 'ok_t', 'ok_t', None), (2, 'crash_t', 'crash_t', None), (3, 'hang_t', 'hang_t', None)]
    script = {
        (): (3221225477, False, '1..3\nok 1 - ok_t\nException Code: 0xC0000005\n'),
        ('-test', '2'): (3221225477, False, 'Exception Code: 0xC0000005\n'),
        ('-test', '3'): (0, True, 'stuck in loop\n'),
    }

    def fake_launch(extra, log, solo):
        calls.append((tuple(extra), solo, log))
        return script[tuple(extra)]

    rows = run_tap_case(_c('threadstest', 'threadstest.exe'), listed, fake_launch, '/l')
    got = {r[0]: r[1:4] + (r[5],) for r in rows}
    assert got == {
        'threadstest::ok_t': ('PASS', 3221225477, '', 'threadstest/_batch.txt'),
        'threadstest::crash_t': ('FAIL', 3221225477, 'solo: Exception Code: 0xC0000005', 'threadstest/crash_t.txt'),
        'threadstest::hang_t': ('TIMEOUT', 0, 'solo: stuck in loop', 'threadstest/hang_t.txt'),
    }, got
    assert [c[1] for c in calls] == [False, True, True]
    assert calls[0][2] == os.path.join('/l', 'threadstest', '_batch.txt')
    assert calls[1][2] == os.path.join('/l', 'threadstest', 'crash_t.txt')

    # ntpath regression check: native '\' log paths on Windows while row[5] keeps '/' for markdown links
    import ntpath
    saved_path = os.path
    try:
        os.path = ntpath
        win_calls = []
        win_rows = run_tap_case(
            _c('bio_dgram_test', 'bio_dgram_test.exe'),
            [(1, 't_ok', 't_ok', None), (2, 't_solo', 't_solo', None)],
            lambda extra, log, solo: win_calls.append(log) or (
                (1, False, '1..2\nok 1 - t_ok\n') if not solo else (0, False, 'ok 1 - t_solo\n')),
            r'C:\l')
        assert win_calls == [r'C:\l\bio_dgram_test\_batch.txt', r'C:\l\bio_dgram_test\t_solo.txt'], win_calls
        assert [r[5] for r in win_rows] == ['bio_dgram_test/_batch.txt', 'bio_dgram_test/t_solo.txt'], win_rows
    finally:
        os.path = saved_path

    # Startup crash (no test started): fails all listed tests in 1 call, never loops solo
    calls.clear()
    rows = run_tap_case(_c('drbgtest', 'drbgtest.exe'), listed,
                        lambda *x: calls.append(x) or (1, False, 'Global init failed\n'), '/l')
    assert len(calls) == 1 and all(r[1] == 'FAIL' and 'no test started' in r[3] for r in rows), rows

    # run_exit_case + match (including Windows CRLF output) + atexit
    ec = _c('openssl_capi_engine', 'openssl.exe', mode='exit', match=r'CryptoAPI ENGINE')
    assert run_exit_case(ec, lambda *_: (0, False, '(capi) CryptoAPI ENGINE\r\n'), '/l')[0][1] == 'PASS'
    assert run_exit_case(ec, lambda *_: (0, False, 'nope\r\n'), '/l')[0][1] == 'FAIL'
    assert run_exit_case(ec, lambda *_: (0, True, 'hung\r\n'), '/l')[0][1] == 'TIMEOUT'
    rc = _c('openssl_rand_ossltest', 'openssl.exe', mode='exit', match=r'^0102030405060708090a0b0c0d0e0f10$')
    assert run_exit_case(rc, lambda *_: (0, False, 'Engine "ossltest" set.\r\n0102030405060708090a0b0c0d0e0f10\r\n'), '/l')[0][1] == 'PASS'
    ac = _c('shlibloadtest_crypto_first', 'shlibloadtest.exe', mode='exit', atexit=True)
    assert run_exit_case(ac, lambda *_: (0, False, ''), '/l', lambda _: (True, ''))[0][1] == 'PASS'
    assert run_exit_case(ac, lambda *_: (0, False, ''), '/l', lambda _: (False, 'missing'))[0][1] == 'FAIL'

    # package + check_atexit_file + TSV round-trip + malformed rejection + run + rmtree
    with tempfile.TemporaryDirectory() as d:
        af = os.path.join(d, 'atexit.txt')
        assert check_atexit_file(af, False)[0] and not check_atexit_file(af, True)[0]
        with open(af, 'w', encoding='utf-8') as f:
            f.write('atexit() run\n')
        assert check_atexit_file(af, True)[0] and not check_atexit_file(af, False)[0]

        # Synthetic package test
        fsrc, fdst = os.path.join(d, 'src'), os.path.join(d, 'dst')
        for p in ('libcrypto-3-x64.dll', 'libssl-3-x64.dll'):
            os.makedirs(fsrc, exist_ok=True)
            open(os.path.join(fsrc, p), 'wb').close()
        for sub, dll in MODULES + ENGINES:
            os.makedirs(os.path.join(fsrc, sub), exist_ok=True)
            open(os.path.join(fsrc, sub, dll), 'wb').close()
        for exe in unique_exes():
            sub = 'apps' if exe == 'openssl.exe' else 'test'
            os.makedirs(os.path.join(fsrc, sub), exist_ok=True)
            open(os.path.join(fsrc, sub, exe), 'wb').close()
        for rel in DATA_DIRS:
            dd = os.path.join(fsrc, *rel.split('/'))
            os.makedirs(dd, exist_ok=True)
            open(os.path.join(dd, 'dummy.pem'), 'wb').close()
        for rel in DATA_FILES:
            df = os.path.join(fsrc, *rel.split('/'))
            os.makedirs(os.path.dirname(df), exist_ok=True)
            open(df, 'wb').close()
        cmd_package(argparse.Namespace(srcdir=fsrc, bindir=fdst))
        assert find_core_dlls(fdst) == ('libcrypto-3-x64.dll', 'libssl-3-x64.dll')
        assert os.path.isfile(os.path.join(fdst, 'engines', 'capi.dll'))
        assert os.path.isfile(os.path.join(fdst, 'modules', 'legacy.dll'))
        assert os.path.isfile(os.path.join(fdst, 'data', 'test', 'default.cnf'))

        oracle = {'drbgtest::a': ('PASS', '0', ''), 'drbgtest::b': ('PASS', '0', ''),
                  'enginetest::c': ('SKIP', '0', 'skip'), 'errtest::d': ('TIMEOUT', '2', '')}
        rrows = [('drbgtest::a', 'PASS', 0, '', 0.1, 'drbgtest/_batch.txt'),
                 ('drbgtest::b', 'FAIL', 1, 'why|x', 0.2, 'drbgtest/_batch.txt'),
                 ('enginetest::c', 'PASS', 0, '', 0.1, 'enginetest/_batch.txt'),
                 ('errtest::d', 'FAIL', 2, 'solo: boom', 5.0, 'errtest/d.txt')]
        md = report('x64', 'hdr', oracle, rrows, ['drbgtest::a', 'drbgtest::b', 'enginetest::c'], 'logs/x64')
        assert md.startswith('# OpenSSL 3.x x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
        assert 'Not listed under Titania (1): errtest::d.' in md and 'why\\|x' in md
        assert 'could not list' in report('x64', 'hdr', oracle, rrows, [], 'logs/x64')

        tsv = os.path.join(d, 't.tsv')
        write_tsv(tsv, 'hdr', rrows)
        assert load(tsv) == ('hdr', {r[0]: (r[1], str(r[2]), r[3]) for r in rrows})
        for evil in ('../evil::a\tPASS\t0\t', 'a::b\tOK\t0\t', 'a::b\tPASS\t0', 'a::b\tPASS\t0\tx\ty'):
            with open(tsv, 'w', encoding='utf-8') as f:
                f.write(evil + '\n')
            try:
                load(tsv)
                assert False, 'load accepted %r' % evil
            except ValueError:
                pass

        t0 = time.monotonic()
        code, killed, text = run([sys.executable, '-c', 'import time; print("hi", flush=True); time.sleep(60)'],
                                 d, os.path.join(d, 'r.txt'), 30, idle=1)
        assert killed and text.strip() == 'hi' and time.monotonic() - t0 < 10
        assert run([sys.executable, '-c', 'import sys; sys.exit(3)'], d, os.path.join(d, 'r.txt'), 30, idle=1) == \
            (3, False, '')
        k = os.path.join(d, 'k')
        os.makedirs(os.path.join(k, 'ro', 'sub'))
        os.makedirs(os.path.join(d, 'keep'))
        open(os.path.join(k, 'ro', 'sub', 'f'), 'w').close()
        open(os.path.join(d, 'keep', 'g'), 'w').close()
        os.chmod(os.path.join(k, 'ro', 'sub', 'f'), 0o444)
        os.chmod(os.path.join(k, 'ro', 'sub'), 0o555)
        os.chmod(os.path.join(k, 'ro'), 0o555)
        if os.name != 'nt':
            os.symlink(os.path.join(d, 'keep'), os.path.join(k, 'link'))
        rmtree(k)
        rmtree(k)
        assert not os.path.lexists(k) and os.path.isfile(os.path.join(d, 'keep', 'g'))

    if os.path.isfile(os.path.join(ROOT, 'gen', 'wtest', 'run.py')):
        sys.path.insert(0, ROOT)
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', '/R/bin/x64', '/R/data',
                      'run/s', 'threadstest.exe', ['-list'], {'OPENSSL_MODULES': r'Z:\tmp\os\bin\modules'})
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd[-3:] == ['/r/build/titania', BOX + '/bin/threadstest.exe', '-list']
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/s'
        assert win_box_path('bin/modules') == r'Z:\tmp\os\bin\modules'
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-openssl.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        for s in ('replay_openssl.py selftest', 'replay_openssl.py targets', 'replay_openssl.py package',
                  'replay_openssl.py windows', "'win-probe/openssl'", 'VC-WIN64A-HYBRIDCRT',
                  'VC-WIN32-HYBRIDCRT', '--force-with-lease', 'for attempt in 1 2 3 4 5', 'SHA256SUMS'):
            assert s in y, (wf, s)
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml:
            doc = yaml.safe_load(y)
            assert doc['jobs']['publish']['if'] == '${{ !cancelled() }}' and True in doc
            assert doc['jobs']['run']['strategy']['matrix']['arch'] == ['x64', 'x86']
            assert doc[True]['push']['branches'] == ['win-probe/openssl'] and 'workflow_dispatch' in doc[True]
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('targets').set_defaults(fn=cmd_targets)
    p = sub.add_parser('package')
    p.add_argument('srcdir', help='built OpenSSL source directory')
    p.add_argument('bindir', help='output directory for binaries, DLLs and data/')
    p.set_defaults(fn=cmd_package)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds packaged OpenSSL binaries, DLLs and data/')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=30, help='seconds per lone test / batch idle silence')
    w.add_argument('--batch-timeout', type=float, default=180, help='seconds per test binary batch')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('titania', aliases=['replay'])
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=30, help='seconds per lone test / batch idle silence')
    r.add_argument('--batch-timeout', type=float, default=180, help='seconds per test binary batch')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/openssl-replay'))
    r.add_argument('--only', help='regex over case::test: the tests to run')
    r.set_defaults(fn=cmd_titania)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1 or getattr(a, 'timeout', 1) <= 0 or getattr(a, 'batch_timeout', 1) <= 0:
        ap.error('--jobs, --timeout and --batch-timeout must be positive')
    a.fn(a)


if __name__ == '__main__':
    main()
