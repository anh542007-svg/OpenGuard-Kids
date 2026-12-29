"""Read-only Windows evidence collector. Run from the OGK repository root.""" 
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

import psutil
from agent.tray import foreground_app_name
from agent.session_guard import process_session

DB = Path(os.environ['PROGRAMDATA']) / 'OGK-Lab3' / 'cache.db'
TARGETS = {'notepad.exe', 'calculatorapp.exe'}


def read(conn, key):
    row = conn.execute('SELECT v FROM kv WHERE k=?', (key,)).fetchone()
    if not row:
        raise RuntimeError('Missing cache key: ' + key)
    return json.loads(row[0])


def main():
    session = process_session(os.getpid())
    if session is None:
        raise RuntimeError('Cannot determine Windows session')
    with sqlite3.connect(DB.as_uri() + '?mode=ro', uri=True, timeout=3) as conn:
        policy = read(conn, 'policy')['payload']
        rules = policy['rules']
        groups = rules.get('activity_groups', {})
        print('F1_TEST=APPLICATION_GROUP_BUDGET', flush=True)
        print('GROUP_POLICY=' + json.dumps(groups, ensure_ascii=True), flush=True)
        if (set(groups.get('study', {}).get('apps', [])) != {'notepad.exe'}
                or groups.get('study', {}).get('minutes') not in (None, 0)
                or set(groups.get('games', {}).get('apps', [])) != {'calculatorapp.exe'}
                or groups.get('games', {}).get('minutes') != 1):
            raise RuntimeError('Expected Notepad unlimited, Calculator 1 minute')
        if rules.get('allowed_apps') or rules.get('blocked_apps'):
            raise RuntimeError('Use empty explicit allow/deny lists on the test profile')
        initial = read(conn, 'state')
        counters = initial.get('group_used', {})
        print(f"BASELINE study={counters.get('study',0):.3f} games={counters.get('games',0):.3f}", flush=True)
        if counters.get('games', 0) >= 60:
            raise RuntimeError('Game quota already exhausted. Do not reset the database; report baseline.')
        if initial.get('manual') or rules.get('pause_until', 0) > initial.get('stamp', 0):
            raise RuntimeError('Manual lock or temporary suspension is active')
        print('t_sec | study_sec | games_sec | total_sec | foreground | notepad_pid | calculator_pid | state_update', flush=True)
        start = time.monotonic()
        prior = initial.get('stamp')
        try:
            while time.monotonic() - start < 150:
                state = read(conn, 'state')
                current = read(conn, 'policy')['payload']
                if current['version'] != policy['version'] or state.get('day') != initial.get('day'):
                    raise RuntimeError('Policy version or day changed during test')
                g = state.get('group_used', {})
                name = foreground_app_name().lower()
                fg = name if name in TARGETS else ('UNRESOLVED' if not name else 'OTHER')
                pids = {n: [] for n in TARGETS}
                for proc in psutil.process_iter(['name']):
                    try:
                        n = (proc.info.get('name') or '').lower()
                        if n in pids and process_session(proc.pid) == session:
                            pids[n].append(proc.pid)
                    except (psutil.Error, OSError):
                        continue
                ids = lambda n: ','.join(map(str, sorted(pids[n]))) or '-'
                updated = state.get('stamp') != prior
                prior = state.get('stamp')
                print(f"{time.monotonic()-start:06.1f} | {g.get('study',0):.3f} | {g.get('games',0):.3f} | {state.get('used',0):.3f} | {fg} | {ids('notepad.exe')} | {ids('calculatorapp.exe')} | {'NEW' if updated else 'SAME'}", flush=True)
                time.sleep(0.9)
        except KeyboardInterrupt:
            print('MONITOR_STOPPED_BY_USER', flush=True)
        print('F1_MONITOR_END (observations only; no automatic PASS)', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, sqlite3.Error, RuntimeError, KeyError, ValueError) as exc:
        print('F1_INCOMPLETE=' + str(exc), flush=True)
        sys.exit(1)
