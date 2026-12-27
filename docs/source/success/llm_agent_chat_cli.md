# Multi-tenant LLM chat from the CLI

Use `appm chat` to talk to an LLM agent in a continuous conversation from the command line.
Each user session runs in its own `llm-agent` worker process, started on demand from a shared
worker template App. The session is private to the caller, streams answers as they arrive, and
cleans up automatically when it ends.

## Overview

The LLM agent is an App Mesh App. The agent loop, the tools, and the conversation history are
owned by the Claude Agent SDK inside that App. App Mesh adds the parts a multi-tenant chat needs:

- **Per-session process** — one worker App serves one session. One slow turn cannot block
  other users, and each session has its own context, working directory, and transcript.
- **On-demand run instance** — the CLI starts the worker with the `run` API from an admin
  worker template. The run instance belongs to the caller and is always owner-private
  (`permission: 11`), even when the template is shared.
- **Credential isolation** — the model key is a secured env var (`secret_env`) on the
  template. The daemon copies it to the run instance encrypted; the caller never sees it.
- **Task streaming** — each turn uses the streaming task RPC (`run_task_stream`). Assistant
  messages arrive as partial results on the same call.
- **Automatic lifecycle** — the worker exits on session close, idle timeout, or maximum
  lifetime. The daemon then removes the run instance.

```text
appm chat -a llm-agent-worker-template
   │
   │  POST /appmesh/apps/run  { name: template, env: { LLMAGENT_SESSION_ID: <sid> } }
   ▼
daemon ── creates OneShot run App <template>_<N> ── owner=caller, permission=11,
   │      merges client env over template env, copies secret_env encrypted
   ▼
worker process (llm_agent --session-worker)   session id from LLMAGENT_SESSION_ID
   ▲
   │  stream  POST /appmesh/apps/<template>_<N>/task/stream
   │          {"action":"session_send","session_id":"<sid>","input":"..."}
   │  SSE     partial chunks  →  final envelope {"status":"ok","data":{...}}
   │
   │  on exit  {"action":"session_close","session_id":"<sid>"}
   ▼
worker removes workdir and transcript, then exits  →  daemon removes the run instance
```

## Prepare the worker template

An administrator registers one template App. The template runs `llm_agent` in session worker
mode and does not set `--session-id`; the session id comes from the environment at run time.

```yaml
name: llm-agent-worker-template
description: llm-agent session worker template
command: python3 -m llm_agent --session-worker --server 127.0.0.1:6062
working_dir: /opt/appmesh/lib/llm-agent
permission: 22                # shared read: users can view/copy it, not edit or run it
                              # (run is an execution and is granted explicitly below)
behavior:
  exit: remove                # worker exit removes the App
enabled: false                # template only; each session is a run instance
env:
  LLMAGENT_WORKSPACE_DIR: ${APPMESH_WORK_DIR}/share/llm-agent-workspace
  LLMAGENT_MODEL: deepseek-flash[1m]
  ANTHROPIC_BASE_URL: https://api.deepseek.com/anthropic
  ANTHROPIC_DEFAULT_OPUS_MODEL: deepseek-flash[1m]
  ANTHROPIC_DEFAULT_SONNET_MODEL: deepseek-flash[1m]
  ANTHROPIC_DEFAULT_HAIKU_MODEL: deepseek-flash
```

Register the template with the key as a secured env var. The key is encrypted at rest and is
never returned by the API:

```shell
appm add -D @llm-agent-worker-template.yaml -z ANTHROPIC_AUTH_TOKEN=<key> --force
```

`run` is an execution, not a read: the shared-read bit no longer lets users run the
template. Grant it explicitly with a role scoped to the template, then bind the chat
users (or their group). Running an existing template by name needs no `app-reg` or
`app-run-async` route permission — the run instance belongs to the caller:

```shell
curl -sk -X PUT https://<host>:6060/appmesh/namespaces/default/roles/llm-chat-runner \
  -H "Authorization: Bearer <admin-token>" -H "X-Nonce: $(openssl rand -hex 16)" -H "Content-Type: application/json" \
  -d '{"rules":[{"resources":["apps"],"actions":["view","output","subscribe","run","task"],"resourceNames":["llm-agent-worker-template"]}]}'
appm auth grant --role llm-chat-runner --group chat-users
```

For provider setup (Anthropic API, Bedrock, Vertex, or an Anthropic-compatible gateway), see
the [llm-agent README](https://github.com/laoshanxi/app-mesh/blob/main/src/apps/llm-agent/README.md).

## Chat

Start an interactive session:

```shell
appm chat -a llm-agent-worker-template
Session 312b7b142e8b4c72be75216a93bf4a28 (worker llm-agent-worker-template_2)
Model deepseek-flash[1m] (https://api.deepseek.com/anthropic)
Commands:
  /help     Show this help
  /clear    Clear the conversation context in this session (alias: /new)
  /compact  Compact the conversation context
  /status   Show session details
  /exit     Close the session and exit (aliases: /quit, exit, q)
  Ctrl+D    Close the session and exit
chat> Remember the number 42. Reply OK.
OK
chat> What number did I ask you to remember? Reply with just the number.
42
chat> q
```

The `Session ...` and `Model ...` lines and the command list go to stderr. The model comes
from the worker's effective env (`LLMAGENT_MODEL`, plus `ANTHROPIC_BASE_URL` when set), so it
shows the template value and any `-e` override. The answer goes to stdout and streams chunk
by chunk. `/help` shows the command list again.

Send one message and exit:

```shell
appm chat -a llm-agent-worker-template "Reply with exactly: OK"
OK
```

### Options

| Option | Default | Meaning |
|---|---|---|
| `-a, --app <APP>` | required | Worker template App to start each session from |
| `-t, --timeout <SECONDS>` | `300` | Wait time for one turn's response (1-259200) |
| `--max-hours <HOURS>` | `8` | Maximum lifetime of the worker and run instance, in hours (1-71); sets both `LLMAGENT_SESSION_MAX_HOURS` and the daemon run timeout (with a short cleanup grace) |
| `-e, --env <K=V>` | — | Extra env for the worker (repeatable); overrides the template key with the same name |

`LLMAGENT_SESSION_ID` and `LLMAGENT_SESSION_MAX_HOURS` are set by the CLI and cannot be
overridden with `-e`. Press Ctrl+C during a turn to close the session and exit with code 130.

### Session commands

In the interactive prompt, these commands control the session:

The command list is shown when the interactive prompt starts.

| Command | Action |
|---|---|
| `/help` | Show the command list |
| `/clear`, `/new` | Clear the conversation context in the same worker: it removes the workdir and transcript, and the next turn starts a new conversation |
| `/compact` | Compact the conversation context (handled by the Claude Code engine) |
| `/status` | Show the session id, worker, template, timeout, and maximum lifetime |
| `/exit`, `/quit`, `exit`, `q` | Close the session and exit |

Other input that starts with `/` is rejected as an unknown command. Use
`appm chat -a <APP> "<message>"` for a single message.

## Multi-tenant lifecycle

| Event | Worker | Run instance | Session data |
|---|---|---|---|
| CLI starts a session | Starts, waits for task RPC | Created: OneShot, owner=caller, `permission: 11` | Created on the first turn |
| Each turn | `session_send`, streams partials | Running | Updated |
| REPL exit or one-shot end | Removes workdir and transcript, exits | Removed after the exit grace | Removed |
| Idle timeout (`LLMAGENT_SESSION_IDLE_MINUTES`, default 30) | Removes session data, exits | Removed after the exit grace | Removed |
| Maximum lifetime (`--max-hours`, default 8) | Removes session data, exits | Removed after the exit grace | Removed |
| CLI crash or disconnect | Continues to idle or maximum lifetime | Removed when the worker exits | Removed by the worker |
| Daemon restart | Run instance is not recovered | Lost | Left for manual cleanup |

Isolation rules:

- Every run instance has `owner_principal_id` = the caller and `permission: 11`. Other users
  cannot view it, run a task on it, or read its output.
- The worker runs as the caller principal's `execution_user` when one is configured.
- The model key stays in the template `secret_env`. The daemon re-encrypts it for the run
  instance; the caller cannot read it.
- A client `env` value merges over the template `env`. A client key replaces the template key
  with the same name; all other template keys stay.
- Use a per-tenant `LLMAGENT_WORKSPACE_DIR` (for example with `-e`) when tenants share a node.
  The session id is a separate directory under that workspace.

## Notes

- Use the shared `llm-agent` App (`session_send` with a caller-chosen `session_id`) for batch
  and workflow traffic. Use a session worker for interactive users: the shared App has a
  serial serve loop and `session_id` has no owner check.
- A run instance is not persisted. A session survives CLI exits only while the worker is
  alive; a daemon restart ends it.
- If the CLI is killed during a stream turn, the worker is not closed immediately. It exits
  at the idle timeout or the maximum lifetime and cleans its session data then.
- Claude Code loads a `CLAUDE.md` file from the session workdir and its parent directories.
  Do not put `LLMAGENT_WORKSPACE_DIR` inside a source repository that has a `CLAUDE.md` file;
  the model then gets that repository's instructions.

## Verified scenario

The path was verified end to end on macOS with a DeepSeek-compatible gateway:

- Single-turn chat streamed `OK` and exited with code 0.
- Two turns in one session returned `OK` and `42`, which shows the conversation continued in
  the same worker.
- The run instance had `permission: 11` and the caller as owner while the template had
  `permission: 22`; the run instance env contained all template keys plus
  `LLMAGENT_SESSION_ID`.
- `q` removed the session workdir and transcript; the run instance disappeared after the
  exit grace.
- The one-minute idle timeout removed the worker, session data, and run instance without a
  close request.
- `appm chat` worked against a daemon with shifted ports (`WebSocketPort=7063`) because the
  streaming side channel uses the same port as the WSS connection.
