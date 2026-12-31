#!/usr/bin/env python3
"""Long-running case-6 task: prints a marker and sleeps, as a kill-control target."""

import os
import time

print("case6-worker-started on {} as {}".format(os.uname().nodename, os.environ.get("APP_MESH_APPLICATION_NAME", "unknown")), flush=True)
while True:
    time.sleep(60)
