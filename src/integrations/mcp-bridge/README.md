# AppMesh MCP Server (STDIO bridge)

An MCP (Model Context Protocol) server for querying and managing AppMesh applications with LLM.

> This bridge runs over STDIO for a local LLM runtime (3 read-only tools). For the
> full-featured remote server (stateless Streamable HTTP, OAuth 2.1, 5 dispatch tools
> covering 31 operations), see [`../mcp-server`](../mcp-server/README.md).

## Features of integrate AppMesh MCP to LLM client with prompt

- 📊 Application monitoring and management
- 📋 Application listing and filtering
- 📈 Application lifecycle and health summary
- 🔍 Application status filtering

## Quick Start

```bash
# Setup virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

The server runs over the official MCP stdio transport and is launched as a
subprocess by the MCP client; there is no separate pipe or proxy process. Add an
entry to the client's `mcpServers` config (see `mcp_config.json`):

```json
"appmesh-local": {
  "type": "stdio",
  "command": "python3",
  "args": ["appmesh_server.py"],
  "env": {
    "APPMESH_URL": "https://127.0.0.1:6060",
    "APPMESH_BEARER_TOKEN": "<appmesh-access-token>"
  }
}
```

The stdio server targets `https://127.0.0.1:6060` by default. Set `APPMESH_URL`
when the Engine listens elsewhere. The server reads the access token from
`APPMESH_BEARER_TOKEN` and refuses to start a client without it. See
[Authentication](../../../docs/source/security/Authentication.md) for token acquisition.

## Remote scenario

Remote clients connect directly to the standalone MCP server's Streamable HTTP
endpoint — no WebSocket tunnel is involved. Point the client at the server URL;
the OAuth 2.1 flow runs against the metadata the server publishes:

```json
"appmesh-remote": {
  "type": "http",
  "url": "https://appmesh.example.com:6070/mcp"
}
```

## LLM Client Prompt Demo

![MCP Client Demo](https://github.com/laoshanxi/picture/raw/master/appmesh/appmesh_mcp.png)
