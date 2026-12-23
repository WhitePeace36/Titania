"""test_small_batch1_1440.exe title with WAYLAND_DEBUG=1 on stdin: every title the compositor got fits a Wayland message
(4096 bytes) and ends at a character. Prints TITLE_WIRE OK."""
import sys

out = sys.stdin.buffer.read()
titles = [l.split(b'set_title("', 1)[1].rsplit(b'")', 1)[0] for l in out.split(b'\n') if b'set_title("' in l]
bad = []
for t in titles:
    try:
        t.decode('utf-8')
    except UnicodeDecodeError as e:
        bad.append(f'cut inside a character: {e.reason} at byte {e.start} of {len(t)}')
    if len(t) > 4083:
        bad.append(f'{len(t)} bytes')
if b'TEST_SMALL_BATCH1_1440 OK' not in out:
    bad.append('the program did not pass: ' + out[-600:].decode('utf-8', 'replace'))
if sum(len(t) > 3990 for t in titles) < 10:
    bad.append(f'only {len(titles)} titles seen')
print('\n'.join('FAIL ' + b for b in bad) if bad else f'TITLE_WIRE OK ({len(titles)} titles)')
sys.exit(bool(bad))
