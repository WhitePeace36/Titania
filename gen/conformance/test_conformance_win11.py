#!/usr/bin/env python3
"""Unit tests for Windows 11 26100 ground-truth wiring in gen/conformance/conformance.py."""
import contextlib, io, os, sys, tempfile, types, unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import conformance  # noqa: E402


def _row(status, checks=100, lines=(), more=0, note=''):
    return {'status': status, 'checks': checks, 'lines': set(lines), 'more': more, 'note': note}


class TestConformanceWin11(unittest.TestCase):
    def _run_cmd_run(self, expected_rows, win_rows, actual_by_unit, tests=('foo',)):
        """Run conformance.cmd_run against synthetic TSVs and mocked run_one; return (exit_code, stdout)."""
        units = sorted({k.rpartition(':')[2] for k in actual_by_unit})
        with tempfile.TemporaryDirectory() as td:
            conf_dir = os.path.join(td, 'tests', 'conformance')
            os.makedirs(conf_dir)
            conformance.save_results(os.path.join(conf_dir, 'expected-x86_64.tsv'), expected_rows, '# exp\n')
            if win_rows is not None:
                conformance.save_results(os.path.join(conf_dir, 'windows-26100-x86_64.tsv'), win_rows, '# win\n')
            exe_dir = os.path.join(td, 'build', 'conformance', 't', 'foo')
            os.makedirs(exe_dir)
            exe_path = os.path.join(exe_dir, 'foo_test.exe')
            open(exe_path, 'w').close()
            titania_path = os.path.join(td, 'build', 'titania')
            open(titania_path, 'w').close()

            args = types.SimpleNamespace(
                arch='x86_64', build='build', tests=list(tests),
                jobs=1, timeout=10, titania=titania_path, unit=None, repeat=1,
            )
            buf = io.StringIO()

            def fake_run_one(_sb, test, unit, _exe):
                return dict(actual_by_unit['%s:%s' % (test, unit)])

            with mock.patch.object(conformance, 'CONF', conf_dir), \
                 mock.patch.object(conformance, 'ROOT', td), \
                 mock.patch.object(conformance, 'sandbox_args',
                                   return_value=types.SimpleNamespace(titania=titania_path, arch='x86_64', out=td)), \
                 mock.patch.object(conformance, 'have_dlls', return_value={'foo.dll'}), \
                 mock.patch.object(conformance, 'run_one', side_effect=fake_run_one), \
                 mock.patch.object(conformance.mk, 'not_built', return_value={}), \
                 mock.patch.object(conformance.mk, 'tests', return_value={'foo': 'src/foo'}), \
                 mock.patch.object(conformance.mk, 'wanted', return_value=[('foo', None)]), \
                 mock.patch.object(conformance.mk, 'units_of', return_value=units), \
                 mock.patch.object(conformance.mk, 'test_vars', return_value={'TESTDLL': ['foo']}), \
                 mock.patch.object(conformance.mk, 'exe_of', return_value='foo_test.exe'), \
                 contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit) as cm:
                    conformance.cmd_run(args)
            return cm.exception.code, buf.getvalue()

    def test_case_a_new_failure_also_fails_on_win11_is_windrift_not_regression(self):
        # A1: fail -> fail adding a Win11-failing line -> exit 0, windrift note
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('fail', 100, ['bar.c:10'])},
            win_rows={'foo:bar': _row('fail', 100, ['bar.c:10', 'bar.c:42'])},
            actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:10', 'bar.c:42'])},
        )
        self.assertEqual(code, 0, out)
        self.assertIn('windrift', out)
        self.assertIn('bar.c:42', out)
        self.assertIn('matches Win11', out)
        self.assertNotIn('WORSE', out)

        # A2: ok -> fail right after fixing a Wineism to match Win11 -> exit 0, windrift note
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('ok', 100)},
            win_rows={'foo:bar': _row('fail', 100, ['bar.c:42'])},
            actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:42'])},
        )
        self.assertEqual(code, 0, out)
        self.assertIn('windrift', out)
        self.assertIn('bar.c:42', out)
        self.assertNotIn('WORSE', out)
        self.assertNotIn('[WINEISM]', out)

        # A3: brand-new unit (not in expected) failing only Win11 lines -> exit 0
        code, out = self._run_cmd_run(
            expected_rows={},
            win_rows={'foo:bar': _row('fail', 100, ['bar.c:42'])},
            actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:42'])},
        )
        self.assertEqual(code, 0, out)
        self.assertIn('windrift', out)
        self.assertNotIn('NEW', out)

    def test_case_b_new_failure_passing_on_win11_is_real_regression(self):
        # B1: fail -> fail adding a line where real Win11 PASSES -> exit 1
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('fail', 100, ['bar.c:10'])},
            win_rows={'foo:bar': _row('fail', 100, ['bar.c:10'])},
            actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:10', 'bar.c:99'])},
        )
        self.assertEqual(code, 1, out)
        self.assertIn('WORSE', out)
        self.assertIn('fails at bar.c:99', out)

        # B2: ok -> fail on a line where real Win11 PASSES -> exit 1
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('ok', 100)},
            win_rows={'foo:bar': _row('ok', 100)},
            actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:99'])},
        )
        self.assertEqual(code, 1, out)
        self.assertIn('WORSE', out)
        self.assertIn('ok -> fail', out)

        # B3: crash regression is always exit 1 even when Win11 fails lines
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('ok', 100)},
            win_rows={'foo:bar': _row('fail', 100, ['bar.c:42'])},
            actual_by_unit={'foo:bar': _row('crash', 0, ['bar.c:42'])},
        )
        self.assertEqual(code, 1, out)
        self.assertIn('ok -> crash', out)

        # B4: Win11 crashed/timed out/noload -> not a valid reference -> new failure is exit 1
        for bad_win_status in ('crash', 'timeout', 'noload'):
            code, out = self._run_cmd_run(
                expected_rows={'foo:bar': _row('ok', 100)},
                win_rows={'foo:bar': _row(bad_win_status, 0, ['bar.c:42'])},
                actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:42'])},
            )
            self.assertEqual(code, 1, (bad_win_status, out))

    def test_case_c_wineism_warning_non_fatal(self):
        # C1: Titania passes a line that Win11 26100 fails (non-bail unit) -> exit 0 + [WINEISM]
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('ok', 100)},
            win_rows={'foo:bar': _row('fail', 100, ['bar.c:42', 'bar.c:43'])},
            actual_by_unit={'foo:bar': _row('ok', 100)},
        )
        self.assertEqual(code, 0, out)
        self.assertIn('[WINEISM]', out)
        self.assertIn('2 lines across 1 unit', out)
        self.assertIn('foo:bar (bar.c:42 bar.c:43)', out)

        # C2: Bailed-out unit (< half Win11 checks) must NOT report [WINEISM]
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('ok', 20)},
            win_rows={'foo:bar': _row('fail', 100, ['bar.c:42'])},
            actual_by_unit={'foo:bar': _row('ok', 20)},
        )
        self.assertEqual(code, 0, out)
        self.assertNotIn('[WINEISM]', out)

        # C3: LINES_MAX overflow unit must NOT report [WINEISM]
        overflow = ['bar.c:%d' % i for i in range(conformance.LINES_MAX + 1)]
        self.assertEqual(
            conformance.wineism_lines(_row('fail', 100, overflow), _row('fail', 100, ['bar.c:9999']), set()),
            [],
        )
        self.assertEqual(
            conformance.wineism_lines(_row('fail', 100, ['bar.c:1'], more=1), _row('fail', 100, ['bar.c:9999']), set()),
            [],
        )

    def test_case_d_missing_win11_tsv_falls_back_cleanly(self):
        # D1: Missing windows-26100-x86_64.tsv -> unchanged unit passes without [WINEISM]
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('fail', 100, ['bar.c:10'])},
            win_rows=None,
            actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:10'])},
        )
        self.assertEqual(code, 0, out)
        self.assertNotIn('[WINEISM]', out)
        self.assertNotIn('windrift', out)

        # D2: Missing windows-26100-x86_64.tsv -> new failure is flagged as regression (exit 1)
        code, out = self._run_cmd_run(
            expected_rows={'foo:bar': _row('fail', 100, ['bar.c:10'])},
            win_rows=None,
            actual_by_unit={'foo:bar': _row('fail', 100, ['bar.c:10', 'bar.c:42'])},
        )
        self.assertEqual(code, 1, out)
        self.assertIn('WORSE', out)
        self.assertIn('fails at bar.c:42', out)


if __name__ == '__main__':
    unittest.main()
