"""Console session guard: tests mock Win32 boundaries, no real session switch."""
import unittest
from unittest.mock import Mock, patch
from agent import session_guard as guard


class ConsoleSessionTests(unittest.TestCase):
    def test_same_console_allows_tray(self):
        with patch.object(guard, 'console_session', return_value=3), patch.object(guard, 'process_session', return_value=3):
            self.assertTrue(guard.active_console_pid(123))

    def test_switch_account_rejects_previous_tray(self):
        with patch.object(guard, 'console_session', side_effect=[3, 3, 4]), patch.object(guard, 'process_session', return_value=3):
            self.assertTrue(guard.active_console_pid(123))
            self.assertFalse(guard.active_console_pid(123))

    def test_console_changes_during_query(self):
        with patch.object(guard, 'console_session', side_effect=[3, 4]), patch.object(guard, 'process_session', return_value=3):
            self.assertFalse(guard.active_console_pid(123))

    def test_no_console_during_switch(self):
        with patch.object(guard, 'console_session', return_value=None), patch.object(guard, 'process_session') as query:
            self.assertFalse(guard.active_console_pid(123))
            query.assert_not_called()

    def test_process_gone_or_session_unknown(self):
        with patch.object(guard, 'console_session', return_value=3), patch.object(guard, 'process_session', return_value=None):
            self.assertFalse(guard.active_console_pid(123))

    def test_win32_query_failure_is_not_visible(self):
        with patch.object(guard, 'console_session', side_effect=OSError('query failed')):
            self.assertFalse(guard.active_console_pid(123))

    def test_win32_console_sentinels(self):
        kernel=Mock()
        for value in (0, guard.NO_CONSOLE):
            kernel.WTSGetActiveConsoleSessionId.return_value=value
            self.assertIsNone(guard.console_session(kernel))
        kernel.WTSGetActiveConsoleSessionId.return_value=2
        self.assertEqual(guard.console_session(kernel), 2)

    def test_process_id_validation_and_api_failure(self):
        kernel=Mock()
        for pid in (-1, 0, True, guard.NO_CONSOLE, None, '123'):
            self.assertIsNone(guard.process_session(pid,kernel))
        kernel.ProcessIdToSessionId.assert_not_called()
        kernel.ProcessIdToSessionId.return_value=0
        self.assertIsNone(guard.process_session(123,kernel))

    def test_win32_process_session_success(self):
        kernel=Mock()
        def get_session(pid, result):
            result._obj.value=4
            return 1
        kernel.ProcessIdToSessionId.side_effect=get_session
        self.assertEqual(guard.process_session(123,kernel), 4)
