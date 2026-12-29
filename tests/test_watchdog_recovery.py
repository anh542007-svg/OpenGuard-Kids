"""Regression tests for a temporary Windows time-change / UI stall.

These prove the watchdog decision, not that Windows itself has been tested.
"""
import unittest
from agent.watchdog import (
    TRAY_STALE_SECONDS, TRAY_STOP_SECONDS, TRAY_STARTUP_SECONDS, tray_lost,
)


class TrayWatchdogTests(unittest.TestCase):
    def test_normal_heartbeat(self):
        self.assertFalse(tray_lost(110,109.5,100))

    def test_old_five_second_ui_stall_does_not_kill_core(self):
        self.assertFalse(tray_lost(110,104,100))

    def test_short_windows_clock_change_stall_survives(self):
        self.assertFalse(tray_lost(119.9,100,90))

    def test_real_lost_tray_still_stops_for_transparency(self):
        self.assertTrue(tray_lost(120.1,100,90))

    def test_startup_wait_without_tray(self):
        self.assertFalse(tray_lost(159.9,0,100))
        self.assertTrue(tray_lost(160.1,0,100))

    def test_boundaries_are_explicit(self):
        self.assertEqual((TRAY_STALE_SECONDS,TRAY_STOP_SECONDS,TRAY_STARTUP_SECONDS),(5,20,60))
        self.assertFalse(tray_lost(120,100,90))
        self.assertFalse(tray_lost(160,0,100))

if __name__=='__main__':
    unittest.main()
