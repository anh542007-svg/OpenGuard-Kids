"""Frozen entry point. Install the exe only under an administrator-owned folder."""
import multiprocessing
import sys
import threading
import servicemanager
import win32service
import win32serviceutil
from agent.runtime import HOME, Runtime


class Service(win32serviceutil.ServiceFramework):
    _svc_name_="OGKLab3"
    _svc_display_name_="OGK • Dịch vụ đồng hành (phòng lab)"
    def __init__(self,args):
        super().__init__(args)
        self.stop=threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop.set()

    def SvcDoRun(self):
        from agent.erase import finish
        if not finish(HOME):
            if not (HOME/"identity.bin").exists():
                print("OGK SERVICE: Thiết bị chưa ghép hoặc đã xóa dữ liệu cục bộ; dừng dịch vụ an toàn.",flush=True)
                return
            Runtime(HOME,self.stop,53).run()


if __name__=="__main__":
    multiprocessing.freeze_support()
    if len(sys.argv)==1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(Service)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(Service)
