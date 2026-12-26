# Talking to a run

Three sample runs with a real model (Groq's `openai/gpt-oss-120b`), its tools
through cMCP, answered in the dashboard by a browser as a person would:

- **hotel**: the agent asks where you are going (`person.ask`), and the booking
  tool then asks, in its own form, how many nights and whether with breakfast
  (MCP 2026-07-28 elicitation). The record holds cMCP's signed `input` block.
- **weather**: a run with `--approvals`. The first forecast the agent asks for
  is allowed, the second denied with guidance.
- **rule**: the agent answers for three cities one at a time; after the first,
  **Add a rule** tells it to also give the chance of rain, and the next answers
  do.

```sh
cd agentrust-runtime
GROQ_API_KEY=... python examples/talk/talk.py --runs-dir ~/.local/share/agentrust/runs
```

It needs agentrust-runtime and cmcp-runtime installed, the MCP SDK 2.x and
Playwright's Chromium. Transcripts and screenshots go to `./talk-out` (`--out`).
`travel_server.py` serves the sample tools; its forecasts are fixed sample data.
The Cedar schema and manifest in `policies/` are the demo ones from
agentrust-io/integrations (demo 10).
