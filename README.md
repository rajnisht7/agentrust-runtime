# agentrust-runtime

Edges that record an agent run as signed behavior-trace blocks
(trace-spec `docs/rfcs/behavior-trace.md`). Each edge is a point the agent has to
pass through; what it records is observed there, not reported by the agent.

## Running an agent

```
agentrust run --contract task.json --requester-key requester.pem \
    --model-upstream https://api.anthropic.com --cmcp-config cmcp-config.yaml -- claude
agentrust verify agentrust-runs/<run>/bundle.json
```

`task.json` is a task contract (trace-spec `docs/rfcs/task-contract.md`) without
`edge_keys` or `sig`, and with `"requester": {"id": ...}`. For each run the wrapper:

1. draws a fresh key per edge and a commitment key, pins the edge keys in the
   contract and signs it with the requester's key;
2. writes `run_start` naming the contract (and its manifest), then starts each edge
   as its own process: the model gateway for `--model-upstream`, cMCP for
   `--cmcp-config`. If an edge cannot start, the agent is not started;
3. runs the agent with `ANTHROPIC_BASE_URL`, `AGENTRUST_CMCP_URL` (cMCP's MCP
   endpoint), `AGENTRUST_RUN_ID` and `AGENTRUST_RUN_DIR` set, passing SIGTERM on to
   it (a Ctrl-C at the terminal already reaches it);
4. when the agent exits, stops the edges (each writes a last heartbeat), writes
   `run_end` after their last blocks with the outcome (`completed`, `failed` by exit
   code, `killed` by a signal), and writes `bundle.json`: the contract, every block
   and the run report (verification and deviation signals);
5. deletes the edge keys, so no one can add blocks to the run later.

Edges heartbeat on the contract's settings and name each other's latest blocks,
shared through the run directory. The run directory is 0700; `commitment.key` (0600)
stays in it, to show later what a commitment stands for, and never enters the bundle.

The wrapper exits with the agent's exit code, 128 + signal when a signal ended it,
or 70 when the run could not be set up. `agentrust verify` recomputes the report from
the bundle's blocks and contract and fails if it differs from the recorded one.

## Model gateway

A reverse proxy in front of a model provider. It passes requests and responses
through byte for byte (a keepalive `ping` may go ahead of held events) and signs
one `model_call` block per call: the model the
provider names, keyed commitments to the request and response, the tools the
model asked for, and token usage.

```
agentrust-model-gateway --run-file run.json --upstream https://api.anthropic.com
ANTHROPIC_BASE_URL=http://127.0.0.1:8600 claude
```

A call that cannot be recorded does not reach the agent. Text streams live;
everything from the model's first tool request, and the end of the message, waits
until the block is written. If writing fails, a buffered response becomes a 502
and a stream ends with an error event.

Supported now: Anthropic Messages (`POST /v1/messages`), streamed or not. Other
wire formats are adapters on the same core (`model_gateway/observe.py`).

The run file is written by the wrapper; its format is in
`agentrust_trace.edge.load_run_file`.
