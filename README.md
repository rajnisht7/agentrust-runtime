# agentrust-runtime

Edges that record an agent run as signed behavior-trace blocks
(trace-spec `docs/rfcs/behavior-trace.md`). Each edge is a point the agent has to
pass through; what it records is observed there, not reported by the agent.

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
