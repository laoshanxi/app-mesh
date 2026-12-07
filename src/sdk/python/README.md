# App Mesh Python SDK

Python SDK for App Mesh: register and run applications, execute task RPCs,
stream output, and manage files over HTTP, TCP, or WSS.

## Install

```shell
pip install appmesh
```

## Usage

```python
import os
from appmesh import AppMeshClient

client = AppMeshClient(bearer_token=os.environ["APPMESH_BEARER_TOKEN"])
print(client.run_task(app_name="py-task", payload="print('hello from App Mesh')"))
```

The client verifies the Engine's TLS certificate. On a self-signed deployment
pass the CA to the client with `AppMeshClient(ssl_verify="</path>/ca.pem")`
(or set `APPMESH_ENGINE_CA` when running [sample.py](sample.py)).

## More

- Runnable sample: [sample.py](sample.py)
- Cross-SDK behavior contract: [SDKContract.md](../../docs/source/interfaces/SDKContract.md)
- API reference: the [readthedocs page](https://app-mesh.readthedocs.io/) (Sphinx `automodule` under `docs/source/interfaces/api/`)
