#!/usr/bin/env python3
"""Summarise a Chromium NetLog (--log-net-log) around one host: sockets, connect jobs, errors.

usage: netlog_summary.py netlog.json [host] [max-events] [source-id]
"""
import json
import sys

raw = open(sys.argv[1]).read().rstrip()
if not raw.endswith('}'):
    raw = raw.rstrip(',') + ']}'   # a log cut off by a killed browser
d = json.loads(raw)
host = sys.argv[2] if len(sys.argv) > 2 else ''
limit = int(sys.argv[3]) if len(sys.argv) > 3 else 80
only = int(sys.argv[4]) if len(sys.argv) > 4 else None
types = {v: k for k, v in d['constants']['logEventTypes'].items()}
srcs = {v: k for k, v in d['constants']['logSourceType'].items()}
wanted = ('SOCKET', 'SSL_CONNECT_JOB', 'TRANSPORT_CONNECT_JOB', 'URL_REQUEST', 'HOST_RESOLVER_IMPL_JOB', 'CERT_VERIFIER_TASK', 'CERT_VERIFIER_JOB')
n = 0
for e in d['events']:
    s = srcs.get(e['source']['type'], '?')
    blob = json.dumps(e)
    if only is not None:
        if e['source']['id'] != only:
            continue
    elif s not in wanted or (host and host not in blob and s == 'URL_REQUEST'):
        continue
    print(e['time'], s, e['source']['id'], types.get(e['type'], e['type']), e.get('phase'), str(e.get('params', ''))[:120])
    n += 1
    if n >= limit:
        break
