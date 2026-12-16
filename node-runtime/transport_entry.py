"""Supervise the TLS frontend and the standard native control service as one unit."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def main():
    os.environ.update(HOME='/tmp',XDG_DATA_HOME='/tmp/data',XDG_CONFIG_HOME='/tmp/config',
                      XRAY_EXECUTABLE_PATH='/opt/rime-transports/xray')
    os.umask(0o077)
    services=[]
    stopping=False

    def stop(*_):
        nonlocal stopping
        stopping=True

    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGINT,stop)
    try:
        if Path('/state/caddy.json').is_file():
            services.append(subprocess.Popen(['/opt/rime-transports/caddy','run','--config','/state/caddy.json']))
        services.append(subprocess.Popen([sys.executable,'/code/main.py'],cwd='/code'))
        while not stopping and all(p.poll() is None for p in services):
            time.sleep(0.25)
        return 0 if stopping else 1
    finally:
        for child in services:
            if child.poll() is None:
                child.terminate()
        for child in services:
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__=='__main__':
    raise SystemExit(main())
