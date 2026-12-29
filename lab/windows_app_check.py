"""Check the Windows interactive app enforcer using two names of a disposable lab GUI."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def run():
    from agent.tray import enforce_apps
    from win32process import GetWindowThreadProcessId
    import win32gui
    framework=Path(os.environ["WINDIR"])/"Microsoft.NET"
    compiler=next((path for arch in ("Framework64","Framework") if (path:=framework/arch/"v4.0.30319/csc.exe").is_file()),None)
    if compiler is None:
        return {"status":"unavailable","reason":"Thiếu trình biên dịch C# của .NET Framework trên máy thử."}
    with tempfile.TemporaryDirectory(prefix="OGK-GUI-") as tmp:
        folder=Path(tmp)
        source=folder/"Check.cs"
        source.write_text('using System.Windows.Forms; class Check { [System.STAThread] static void Main() { Application.Run(new Form { Text = "OGK application test" }); } }',encoding="ascii")
        original=folder/"OGKSample.exe"
        subprocess.run([str(compiler),"/nologo","/target:winexe","/reference:System.Windows.Forms.dll","/out:"+str(original),str(source)],check=True,capture_output=True,timeout=30)
        renamed=folder/"OGKRenamed.exe"
        shutil.copyfile(original,renamed)
        sha=hashlib.sha256(original.read_bytes()).hexdigest()
        results={}
        for target in (original,renamed):
            proc=subprocess.Popen([str(target)])
            try:
                visible=[]
                def collect(hwnd,_):
                    if win32gui.IsWindowVisible(hwnd) and GetWindowThreadProcessId(hwnd)[1]==proc.pid:
                        visible.append(hwnd)
                deadline=time.monotonic()+8
                while time.monotonic()<deadline and not visible:
                    win32gui.EnumWindows(collect,None)
                    time.sleep(.05)
                if not visible:
                    results[target.name]=False
                    continue
                name=enforce_apps([(original.name.lower(),sha)],[],only_pid=proc.pid)
                if name: proc.wait(timeout=5)
                results[target.name]=name==target.name.lower() and proc.poll() is not None
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=5)
        return {"status":"ok" if all(results.values()) else "failed","sha256":sha,"windows_gui":results}
