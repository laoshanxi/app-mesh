#!/usr/bin/env python3
"""One-shot case-6 task: prints a marker and exits 0, so `result` can verify the exit code."""

import os

print("case6-job-ok on {} as {}".format(os.uname().nodename, os.environ.get("APP_MESH_APPLICATION_NAME", "unknown")))
