import unittest
from agent.app_scan import candidate_pids, positive_pid, window_app_pid
from agent.engine import tick
from agent.groups import group_status
from agent.usage import app_name
from datetime import datetime, timezone

class AppScanTest(unittest.TestCase):
    def test_reject_invalid_pid(self):
        self.assertFalse(positive_pid(-1225524960))
        self.assertFalse(positive_pid(0))
        self.assertFalse(positive_pid(True))
        self.assertTrue(positive_pid(9688))

    def test_invalid_pids_not_in_candidate_set(self):
        found = candidate_pids(
            {9688, -1225524960, 0},
            [("notepad.exe", "a" * 64)],
            [(-500, "notepad.exe"), (1024, "notepad.exe")],
        )
        self.assertEqual(found, {9688, 1024})

    def test_named_process_without_visible_window(self):
        ids=candidate_pids({101},[("notepad.exe","a"*64)],[(101,"ApplicationFrameHost.exe"),(202,"NOTEPAD.EXE")])
        self.assertEqual(ids,{101,202})

    def test_renamed_gui_process_still_candidate(self):
        self.assertEqual(candidate_pids({42},[("notepad.exe","a"*64)],[(42,"game.exe")]),{42})

    def test_allowlist_does_not_enumerate_background(self):
        self.assertEqual(candidate_pids({10},[],[(99,"Notepad.exe")]),{10})

    def test_deny_only_explicit_names(self):
        self.assertEqual(candidate_pids(set(),[("notepad.exe","a"*64)],[(20,"svchost.exe"),(21,"notepad.exe")]),{21})

    def resolve(self, hwnd, children=(), classes=None, visible=None, owners=None):
        owners = owners or {1: 3032, 2: 4000, 3: 7952, 4: 5000}
        names = {3032: "ApplicationFrameHost.exe", 4000: "CalculatorApp.exe", 7952: "Notepad.exe", 5000: "Other.exe"}
        return window_app_pid(hwnd, owner_pid=owners.__getitem__,
            process_name=names.__getitem__, child_windows=lambda _: children,
            class_name=lambda h: (classes or {}).get(h, "Windows.UI.Core.CoreWindow"),
            is_visible=lambda h: visible is None or h in visible)

    def test_classic_window(self):
        self.assertEqual(self.resolve(3), 7952)

    def test_uwp_frame_resolves_actual_app(self):
        self.assertEqual(self.resolve(1, [2]), 4000)

    def test_uwp_ignores_unrelated_child_class(self):
        self.assertEqual(self.resolve(1, [2, 4], classes={4: "WebView"}), 4000)

    def test_uwp_ignores_hidden_corewindow(self):
        self.assertEqual(self.resolve(1, [2, 4], visible={2}), 4000)

    def test_uwp_missing_child_not_attributed_to_host(self):
        self.assertIsNone(self.resolve(1))

    def test_uwp_ambiguous_children_not_attributed(self):
        self.assertIsNone(self.resolve(1, [2, 4]))

    def test_missing_window(self):
        self.assertIsNone(self.resolve(0))

    def test_exhausted_group_scans_named_app_not_host(self):
        self.assertEqual(candidate_pids({3032}, [], [(4000, "CalculatorApp.exe"),
            (7952, "Notepad.exe"), (5000, "svchost.exe")],
            blocked_groups={"calculatorapp.exe": "Trò chơi"}), {3032, 4000})

    def test_group_scan_and_explicit_denial_coexist(self):
        self.assertEqual(candidate_pids(set(), [("game.exe", "a"*64)],
            [(20, "game.exe"), (21, "CalculatorApp.exe"), (22, "Notepad.exe")],
            blocked_groups={"calculatorapp.exe": "Trò chơi"}), {20, 21})

    def test_foreground_group_budget_end_to_end_logic(self):
        rules = {"weekday_minutes": 90, "weekend_minutes": 90,
            "allowed_slots": [[True]*48 for _ in range(7)],
            "activity_groups": {"study": {"apps": ["notepad.exe"], "minutes": 0},
                                "games": {"apps": ["calculatorapp.exe"], "minutes": 1}}}
        state = {}
        stamp = datetime(2026, 1, 1, 10, tzinfo=timezone.utc).timestamp()
        names = {7952: "Notepad.exe", 4000: "CalculatorApp.exe"}
        def sample(hwnd, children, seconds):
            name = app_name(names[self.resolve(hwnd, children)])
            for _ in range(seconds):
                tick(state, rules, stamp, 1, True, 0, name)
        sample(3, [], 30)
        sample(1, [2], 59)
        self.assertEqual(group_status(state, rules)[1], {})
        sample(1, [2], 1)
        self.assertEqual(group_status(state, rules)[1], {"calculatorapp.exe": "Trò chơi"})
        self.assertEqual(state["group_used"], {"study": 30, "games": 60})
        self.assertEqual(state["used"], 90)
        sample(3, [], 5)
        self.assertEqual(state["group_used"], {"study": 35, "games": 60})

if __name__=="__main__":
    unittest.main()
