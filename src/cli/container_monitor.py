#!/usr/bin/env python3
# container_monitor.py
"""Monitor a Docker container and clean up the corresponding App Mesh applications when it exits."""

import os
import sys

# python3 -m pip install --upgrade appmesh docker
from appmesh import AppMeshClient
import docker
from client_credentials import ClientCredentialsProvider

DEFAULT_TOKEN_URL = "https://127.0.0.1:6060/auth/token"
# Node-local client credential file on the host (mode 600, root-owned),
# provisioned per node. The container agent never sends the secret itself.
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
    # Use the client's resolved CA (packaged self-signed CA when present) so
    # the grant trusts the same endpoint as the Engine connection.
    ssl_verify = AppMeshClient().ssl_verify
    provider = ClientCredentialsProvider(
        token_url=token_url,
        credential_file=client_file,
        ssl_verify=ssl_verify,
    )
    return AppMeshClient(ssl_verify=ssl_verify, token_provider=provider)


def main():
    """Main function to monitor container and cleanup applications."""
    # Validate command line arguments
    if len(sys.argv) < 2:
        print("Usage: container_monitor.py <container_name> [app_names...]")
        sys.exit(1)

    container_name = sys.argv[1]
    app_names = sys.argv[1:]  # Include container name and any additional app names

    # Initialize Docker client
    docker_client = docker.APIClient(base_url="unix://var/run/docker.sock")

    # Wait for container to finish
    print(f"Monitoring container: {container_name}")
    try:
        # https://docker-py.readthedocs.io/en/stable/containers.html#docker.models.containers.Container.wait
        result = docker_client.wait(container_name)
        print(f"Container exited with status: {result}")
    except Exception as error:
        print(f"Error waiting for container: {error}")

    # Clean up App Mesh applications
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
