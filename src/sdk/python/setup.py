import io
import os
import setuptools

readme_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "../../../README.md")
try:
    with io.open(os.path.abspath(readme_path), mode="r", encoding="utf-8") as fh:
        long_description = fh.read()
except OSError:
    # pip<10 builds run setup.py from a copied tree where the repo-root README is absent.
    long_description = ""


def get_version():
    """PyPI package version"""
    # 3.0 removes Engine-owned login/user APIs in favor of standard OAuth and
    # principal-based authorization. This is intentionally a major release.
    # 3.0.20 adds the streaming surface: follow_output/run_task_stream/
    # run_app_stream generators, send_input, worker send_task_partial.
    # 3.0.21 signs the exact prepared wire path (requests' own URL repair),
    # keeps a base-URL path prefix in the signature and on the wire, swaps the
    # signing key/secret pair atomically, and reads APPMESH_AUTH_ALLOW_HTTP.
    # 3.0.23 points streaming callers at the engine's native listener: the
    # streaming docstrings and a new 404/405 SSE error hint say streaming lives
    # on wss/https 6063, never the agent REST port 6060.
    # 3.0.24 adds the upload_file overwrite flag on every transport: it sends
    # X-File-Overwrite so the engine replaces an existing file instead of
    # answering 409. The default stays no-overwrite.
    # 3.0.25 completes a sync run past the 5 MiB reply page (run_app_sync pages
    # the rest and removes the run) and raises on 4xx/5xx with the daemon's reason.
    # 3.0.26 fixes non-dict JSON error parsing, single-page max_output_bytes,
    # ephemeral TCP transfers with active demuxer + upload ACK, and allow_plain_http.
    return "3.0.28"


# Dependencies
install_requires = [
    "requests",
    "websocket-client",
    "msgpack",
    "aniso8601",
    "dataclasses; python_version < '3.7'",
]

setuptools.setup(
    name="appmesh",
    version=get_version(),
    author="laoshanxi",
    author_email="178029200@qq.com",
    description="Client SDK for App Mesh",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/laoshanxi/app-mesh",
    license="MIT",
    keywords="appmesh AppMesh app-mesh",
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.6",
        "Operating System :: OS Independent",
    ],
    packages=setuptools.find_packages(exclude=["test*"]),
    install_requires=install_requires,
    python_requires=">=3.6",
)
