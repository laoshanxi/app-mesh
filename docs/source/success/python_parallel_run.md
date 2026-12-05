# Python parallel run

Python does not support real threads to run something parallel, with App Mesh, Python could do this.

## Solution

Use SDK AppMeshClient.run_app_nowait() to run process or Python code segment by App Mesh.

### 1. Install App Mesh

[Installation Guide](https://app-mesh.readthedocs.io/en/latest/deploy/Install.html#linux-installation)

### 2. Python sample

```python
#!/usr/bin/python3
from datetime import datetime
import os
# python3 -m pip install --upgrade appmesh
import appmesh

# Acquire the OAuth token outside the Engine client, for example with the CLI.
client = appmesh.AppMeshClient(bearer_token=os.environ["APPMESH_BEARER_TOKEN"])

start_time = datetime.now()
# create async run
runs = []
for i in range(100):
    # example: 100 run shell command:
    runs.append(client.run_app_nowait(appmesh.App({"command": "ping cloudflare.com -w {0}".format(i), "shell": True}), max_time=8))
    # example: 100 run python code segment:
    runs.append(client.run_app_nowait(appmesh.App({"name": "py-exec", "metadata": "import time;print({0});time.sleep({0})".format(i)}), max_time=10))

# wait all async runs to be finished
for run in runs:
    # wait each run flexible
    exit_code = run.wait()
    print(exit_code)

print(datetime.now() - start_time)
```
