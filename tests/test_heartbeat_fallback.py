"""Tests of fallback policy; live Windows UI must still be tested on a VM."""
import unittest

from agent.heartbeat_fallback import HeartbeatFallback, needs_backup
from agent.watchdog import tray_lost


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.last_ui = 99.9
        self.icon_present = True
        self.sent = []
        self.logs = []
        self.worker = HeartbeatFallback(
            icon_ok=lambda: self.icon_present,
            collect=lambda: {'active': True, 'idle': 0, 'foreground': 'game.exe', 'blocked': ''},
            send=self.sent.append,
            gui_pulse=lambda: self.last_ui,
            log=self.logs.append,
            clock=lambda: self.now,
        )

    def test_ui_is_healthy_no_duplicate_heartbeat(self):
        self.assertEqual(self.worker.once(), 'ui')
        self.assertEqual(self.sent, [])

    def test_gap_over_two_seconds_sends_backup(self):
        self.now = 103.0
        self.assertEqual(self.worker.once(), 'sent')
        self.assertEqual(self.sent[0]['foreground'], 'game.exe')

    def test_missing_icon_never_keeps_core_alive(self):
        self.now = 103.0
        self.icon_present = False
        self.assertEqual(self.worker.once(), 'no_icon')
        self.assertEqual(self.sent, [])
        self.assertTrue(tray_lost(121.0, 100.0, 90.0))

    def test_wall_clock_not_part_of_liveness(self):
        self.now = 150.0
        self.assertTrue(needs_backup(self.now, self.last_ui))
        self.assertEqual(self.worker.once(), 'sent')
        # A second fallback heartbeat still keeps core alive across 3 h rollback.
        self.assertFalse(tray_lost(151, 150, 90))

    def test_stale_ui_without_icon_does_not_beat(self):
        self.now = 105.0
        self.icon_present = False
        for self.now in (105, 110, 115, 125):
            self.assertEqual(self.worker.once(), 'no_icon')
        self.assertEqual(self.sent, [])

    def test_gui_recovery_relinquishes_backup(self):
        self.now = 105.0
        self.assertEqual(self.worker.once(), 'sent')
        self.last_ui = 105.0
        self.assertEqual(self.worker.once(), 'ui')
        self.assertEqual(len(self.sent), 1)

    def test_backup_threshold_boundary(self):
        self.assertFalse(needs_backup(102.39, 100))
        self.assertTrue(needs_backup(102.5, 100))
        self.assertTrue(needs_backup(100, 0))

    def test_simulated_sixty_second_tk_stall_keeps_core_running(self):
        last_core_pulse = 100.0
        self.last_ui = 100.0
        for second in range(101, 161):
            self.now = float(second)
            result = self.worker.once()
            if result == 'sent':
                last_core_pulse = self.now
            self.assertFalse(tray_lost(self.now, last_core_pulse, 90.0))
        self.assertGreater(len(self.sent), 50)

    def test_simulated_missing_icon_stops_core_within_watchdog(self):
        self.last_ui = 100.0
        self.icon_present = False
        last_core_pulse = 100.0
        for second in range(101, 122):
            self.now = float(second)
            self.worker.once()
        self.assertTrue(tray_lost(self.now, last_core_pulse, 90.0))

    def test_backup_wakes_ui_when_tk_timer_is_stalled(self):
        wakes=[]
        worker=HeartbeatFallback(
            icon_ok=lambda: True,
            collect=lambda: {'active': True},
            send=self.sent.append,
            gui_pulse=lambda: 100.0,  # Tcl's .after callback never returns.
            wake_ui=lambda: wakes.append(self.now),
            log=self.logs.append,
            clock=lambda: self.now,
        )
        for self.now in (103.0, 104.0, 105.0):
            self.assertEqual(worker.once(),'sent')
        self.assertEqual(len(self.sent),3)
        self.assertEqual(wakes,[103.0,104.0,105.0])

    def test_no_icon_does_not_wake_tk_or_keep_core_alive(self):
        wakes=[]
        worker=HeartbeatFallback(
            icon_ok=lambda: False,
            collect=lambda: {'active': True},
            send=self.sent.append,
            gui_pulse=lambda: 100.0,
            wake_ui=lambda: wakes.append('wake'),
            log=self.logs.append,
            clock=lambda: 105.0,
        )
        self.assertEqual(worker.once(),'no_icon')
        self.assertEqual(wakes,[])
        self.assertEqual(self.sent,[])

    def test_wake_failure_must_not_prevent_heartbeat(self):
        def error():
            raise RuntimeError('Tk busy')
        worker=HeartbeatFallback(
            icon_ok=lambda: True,
            collect=lambda: {'active': True},
            send=self.sent.append,
            gui_pulse=lambda: 100.0,
            wake_ui=error,
            log=self.logs.append,
            clock=lambda: 105.0,
        )
        self.assertEqual(worker.once(),'sent')
        self.assertEqual(worker.once(),'sent')
        self.assertEqual(len(self.sent),2)
        self.assertEqual(len(self.logs),1)
        self.assertIn('Không đánh thức được',self.logs[0])

    def test_worker_can_close_without_running(self):
        self.worker.close()
        self.assertTrue(self.worker.stop.is_set())


if __name__ == '__main__':
    unittest.main()
