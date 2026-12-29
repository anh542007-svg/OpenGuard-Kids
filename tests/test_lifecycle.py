from unittest import TestCase, mock
from sqlalchemy import create_engine
from server import common
from server.analytics import report
from agent.help_reader import Reader, allowed


class Lifecycle(TestCase):
    def test_rollback_keeps_report_through_restart_and_restore(self):
        engine = create_engine("sqlite://")
        self.addCleanup(engine.dispose)
        with engine.begin() as db, mock.patch.object(common, "_WALL_AT_START", 0), mock.patch.object(common, "_MONO_AT_START", 0):
            db.exec_driver_sql("CREATE TABLE event_log(child_id,ts,type,subject,duration_sec)")
            # Use a stable local afternoon, including an hour of usage before rollback.
            correct = 1763620200
            db.exec_driver_sql("INSERT INTO event_log VALUES (1,?,'app_stop','test.exe',3600)",(correct-1800,))
            with mock.patch.object(common.time, "time", return_value=correct) as wall, mock.patch.object(common.time, "monotonic",return_value=55) as mono:
                common.restore_server_clock(db, "same-boot")
                wall.return_value -= 10800
                for elapsed in (1, 20, 100):
                    mono.return_value = 55 + elapsed
                    if elapsed == 20:
                        common.restore_server_clock(db, "same-boot")
                    if elapsed == 100:
                        wall.return_value = correct + elapsed
                    self.assertEqual(common.now(), correct+elapsed)
                    self.assertEqual(report(db,1,"today",stamp=common.now())["total"],3600)

    def test_locked_help_keeps_navigation_in_help_site(self):
        domain = "tongdai111.vn"
        self.assertFalse(allowed("https://tongdai111.vn.example.org", domain))
        self.assertFalse(allowed("https://tongdai111.vn@other.test", domain))
        reader = Reader("https://"+domain,domain)
        reader.feed('<script>ignored</script><a href="/help">Trợ giúp</a><a href="https://other.test">Khác</a>')
        self.assertNotIn("ignored","".join(reader.parts))
        self.assertEqual(reader.links, [("https://tongdai111.vn/help","Trợ giúp")])

    def test_rest_button_sends_request_without_opening_desktop(self):
        import os
        import sys
        from contextlib import ExitStack
        with ExitStack() as stack:
            if os.name != "nt":
                stack.enter_context(mock.patch.dict(sys.modules, {m:mock.MagicMock() for m in ("winsound","win32api","win32con","win32event","win32gui")}))
            from agent import tray
            ui = object.__new__(tray.Tray)
            ui.root = mock.Mock()
            ui.screen = None
            ui.directory = "demo"
            ui.request_time = mock.Mock()
            tk = stack.enter_context(mock.patch.object(tray,"tk"))
            tk.Toplevel.return_value.winfo_screenwidth.return_value = 1280
            ttk = stack.enter_context(mock.patch.object(tray,"ttk"))
            stack.enter_context(mock.patch.object(tray.ctypes,"windll",create=True))
            browser = stack.enter_context(mock.patch.object(tray.webbrowser,"open"))
            ui.rest("Phụ huynh yêu cầu tạm khóa.")
            button = next(call.kwargs for call in ttk.Button.call_args_list if call.kwargs.get("text")=="Xin thêm 15 phút")
            button["command"]()
            ui.request_time.assert_called_once_with()
            ui.screen.attributes.assert_any_call("-topmost",True)
            self.assertNotIn(mock.call("-topmost",False),ui.screen.attributes.call_args_list)
            ui.screen.destroy.assert_not_called()
            browser.assert_not_called()
