#!/usr/bin/env python3
"""Monitor a Docker container and clean up the corresponding App Mesh applications when it exits."""

import os
import sys

from appmesh import AppMeshClient
import docker
from client_credentials import ClientCredentialsProvider

DEFAULT_TOKEN_URL = "https://127.0.0.1:6060/auth/token"
DEFAULT_HOST_CLIENT_FILE = "/etc/appmesh/agent-client"


def create_appmesh_client():
    """Create an authenticated App Mesh client for cleanup.

    - APPMESH_BEARER_TOKEN is set: use the token as-is (short jobs).
    - Otherwise: the container may outlive the 30-minute token by far, so
      re-authenticate at cleanup time with client_credentials against the
      node-local authentication service. The client credential is read from
      APPMESH_AGENT_HOST_CLIENT_FILE (default /etc/appmesh/agent-client on
      the host), never from an environment variable.
    """
    bearer_token = os.environ.get("APPMESH_BEARER_TOKEN")
    if bearer_token:
        return AppMeshClient(bearer_token=bearer_token)

    token_url = os.environ.get("APPMESH_AGENT_TOKEN_URL", DEFAULT_TOKEN_URL)
    client_file = os.environ.get("APPMESH_AGENT_HOST_CLIENT_FILE", DEFAULT_HOST_CLIENT_FILE)
    ssl_verify = AppMeshClient().ssl_verify
    provider = ClientCredentialsProvider(
        token_url=token_url,
        credential_file=client_file,
        ssl_verify=ssl_verify,
    )
    return AppMeshClient(ssl_verify=ssl_verify, token_provider=provider)


def main():
    """Main function to monitor container and cleanup applications."""
    if len(sys.argv) < 2:
        print("Usage: container_monitor.py <container_name> [app_names...]")
        sys.exit(1)

    container_name = sys.argv[1]
    app_names = sys.argv[1:]

    docker_client = docker.APIClient(base_url="unix://var/run/docker.sock")

    print(f"Monitoring container: {container_name}")
    try:
        result = docker_client.wait(container_name)
        print(f"Container exited with status: {result}")
    except Exception as error:
        print(f"Error waiting for container: {error}")

    try:
        appmesh_client = create_appmesh_client()

        for app in app_names:
            print(f"Deleting App Mesh application: {app}")
            appmesh_client.delete_app(app_name=app)

    except Exception as error:
        print(f"Error cleaning up App Mesh applications: {error}")
        sys.exit(1)

    print("Cleanup completed successfully")


if __name__ == "__main__":
    main()
