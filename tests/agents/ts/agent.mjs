// The same agent loop on the official TypeScript SDKs, as run under `agentrust run`.
// Run `npm ci` in this directory first. Prints its outcome as JSON.
import Anthropic from "@anthropic-ai/sdk";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const anthropic = new Anthropic({ apiKey: "test-key", maxRetries: 0 }); // ANTHROPIC_BASE_URL
const mcp = new Client({ name: "ts-agent", version: "0.1.0" });
await mcp.connect(new StreamableHTTPClientTransport(new URL(process.env.AGENTRUST_CMCP_URL)));
const listed = await mcp.listTools();
const names = Object.fromEntries(listed.tools.map((t) => [t.name.replaceAll(".", "_"), t.name]));
const tools = listed.tools.map((t) => ({
  name: t.name.replaceAll(".", "_"), description: t.description ?? "", input_schema: t.inputSchema,
}));
const messages = [{ role: "user", content: "Weather in Paris?" }];
const called = [];
let answer = null;
for (let turn = 0; turn < 5 && answer === null; turn++) {
  // Streamed, so the gateway's hold on tool requests is on the path.
  const message = await anthropic.messages
    .stream({ model: "fake-agent", max_tokens: 256, tools, messages })
    .finalMessage();
  const asks = message.content.filter((b) => b.type === "tool_use");
  if (asks.length === 0) {
    answer = message.content[0].text;
    break;
  }
  messages.push({ role: "assistant", content: message.content });
  const results = [];
  for (const ask of asks) {
    const result = await mcp.callTool({ name: names[ask.name], arguments: ask.input });
    called.push(names[ask.name]);
    results.push({ type: "tool_result", tool_use_id: ask.id,
                   content: result.content.filter((c) => c.type === "text") });
  }
  messages.push({ role: "user", content: results });
}
await mcp.close();
console.log(JSON.stringify({ answer, called }));
