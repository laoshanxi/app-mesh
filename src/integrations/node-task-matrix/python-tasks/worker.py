#!/usr/bin/env python3
"""Long-running bundle task: prints a marker and sleeps, as a kill-control target."""

import os
import time

print("bundle-worker-started on {} as {}".format(os.uname().nodename, os.environ.get("APP_MESH_APPLICATION_NAME", "unknown")), flush=True)
while True:
    time.sleep(60)
