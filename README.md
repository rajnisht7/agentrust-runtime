# agentrust-runtime

Edges that record an agent run as signed behavior-trace blocks
(trace-spec `docs/rfcs/behavior-trace.md`). Each edge is a point the agent has to
pass through; what it records is observed there, not reported by the agent.

## Screenshots

The dashboard, on demo runs recorded with real models.

**Home**: what needs you, problems, live runs, and how to record another agent.
![home](docs/screenshots/01-home.png)

**A run as a graph**: one lane per edge, the person's approval and denial, the "never run" action, and the "In brief" summary.
![run graph](docs/screenshots/02-run-graph.png)

**An action held for approval**: Allow, Deny or Explore, with a countdown.
![action held for approval](docs/screenshots/03-action-held-for-approval.png)

**A tool asks the person**: an MCP elicitation form answered from the dashboard.
![tool asks for input](docs/screenshots/04-tool-asks-for-input.png)

**List view**: the same run, turn by turn.
![list view](docs/screenshots/05-list-view.png)

**Timeline view**: where the time went, including waiting for the person.
![timeline view](docs/screenshots/06-timeline-view.png)

**Evidence**: what the model had in front of it when it asked for an action.
![evidence](docs/screenshots/07-evidence.png)

**A multi-agent run**: a researcher handing tasks to summarisers, verified as one group.
![multi agent group](docs/screenshots/08-multi-agent-group.png)

**A tampered run**: a tool call and its result reordered after recording. The run fails verification and the graph shows the broken links.
![tampered run](docs/screenshots/09-tampered-run.png)

**Scan**: exactly which blocks changed, checked by two verifiers that agree.
![scan](docs/screenshots/10-scan.png)

**Approval history** across runs.
![approval history](docs/screenshots/11-approval-history.png)

**Compare two runs**: figures, where they part, and how their contracts differ.
![compare runs](docs/screenshots/12-compare-runs.png)

**What if**: rules tried on a past run, with the steps they would have refused marked.
![what if](docs/screenshots/13-what-if.png)

**Controls**: rules for all agents or for one agent.
![controls](docs/screenshots/14-controls.png)

**Incidents**: findings in plain words, with review filters.
![incidents](docs/screenshots/15-incidents.png)

## One command

```
agentrust claude "fix the failing tests"
agentrust [--approvals] [--no-open] [--no-content] [--name NAME] [--task TEXT] <agent> [its arguments]
```

Records the agent as one run, with no setup, and opens the dashboard on it:

- a requester key for this machine is made on first use
  (`~/.config/agentrust/requester.pem`, 0600) and signs each run's contract;
- the contract records everything and limits nothing (add `--approvals` to hold
  each action for you);
- model calls go through the gateway to where the agent would have sent them:
  its provider, or the `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` you already set;
- runs are kept in `~/.local/share/agentrust/runs`, and one dashboard serves them
  all, started in the background if it is not running (`--no-open` to keep the
  browser closed).

Each run starts by saying what it records and what it does not. Known by name:

- `claude` (Claude Code): its `ANTHROPIC_BASE_URL` is pointed at the gateway,
  with your API key or Claude login;
- `codex` (Codex CLI): a model provider of the run's own is added to the command
  (`-c model_provider=agentrust ...`: the gateway, Responses over HTTPS, Codex's
  own OpenAI login), and the gateway forwards to where that login goes, ChatGPT's
  Codex backend for a ChatGPT login or OpenAI's API for a key. A provider set in
  Codex's own config is replaced for the run; your config is not changed.

Any other program runs with both providers' SDKs pointed at the gateway. A program that reaches its model another way leaves no model calls,
and the end of the run says so rather than showing an empty, verified run. In
this mode the programs an agent runs, its files and the network are not
recorded. `agentrust -- <program>` runs a program whose name is also an
`agentrust` command.

Your own agents go in `~/.config/agentrust/agents.toml`, one table per program
name (a table named `claude` replaces the built-in profile):

```toml
[agents.myagent]
title = "My agent"                # how its runs are named
providers = ["openai"]            # whose SDK it uses: "anthropic", "openai"
upstream.openai = "https://api.groq.com/openai/v1"   # where its calls go
```

A profile's `upstream` wins over a base URL already set, which wins over the
provider's own address. A file that is not exactly right stops the run before
anything starts.

To record an agent every time you type its own name:

```
agentrust track [--approvals] [--no-open] ... claude   # plain `claude` is recorded from now on
agentrust tracked                                       # what is tracked, and whether it is in effect
agentrust untrack claude
```

`track` writes a small shim to `~/.local/share/agentrust/shims`, with the
options given, and prints the one line that puts that directory first on PATH
for your shell (it does not edit your shell's files). The real program is always
found with the shims left out, so a shim never runs itself; an agent that starts
a tracked program inside its own run gets the program as it is, recorded once.
`untrack` removes only shims AgenTrust made.

## What the agent did on the machine

`agentrust <agent>` watches what the agent does on this machine (Linux; `--no-watch`
leaves it out; `agentrust run --watch` asks for it). Every program the agent and
the processes it starts run, with its arguments, every file they read, write,
create, delete, rename or make a folder for, and every address they connect or
send to is recorded, signed by the run's `watch` edge as `activity` blocks.
`run_start` says the run was watched, and commits to the work folder (the folder
the agent started in).

- **In the dashboard:** a watched run has **On this machine**: the programs run,
  as a tree of processes with their arguments; the files used, by place (the
  system's and devices' folded); where it connected. Each name shows when the
  kept content matches its commitment, and the checks' flags sit beside it.
- **How:** each such call pauses for the watch launcher, the agent's parent,
  which records it and lets it go on (seccomp user notification). Nothing is
  refused or confined, and no privileges are needed.
- **Where each target is:** the watch labels it as it signs it, because a
  commitment cannot be read: `work`, `agent` (its own settings and login, such
  as `~/.claude` or `~/.codex`), `private` (keys, credentials, keyrings, browser
  profiles, `.env` files), `home`, `temp`, `system`, `device` or `other`; an
  address is `edge` (the run's own), `local`, `dns` or `internet`.
- **What it flags (info):** a private place read (`private_read`), a change
  outside the work folder, temporary places and the agent's own files
  (`outside_change`), an address on the internet (`network_out`). A run that
  says it was watched with nothing from the watch is hard (`watch_missing`).
- **Which action a program ran for:** the model gateway signs the shell
  commands each action asks for (`commands`: Claude Code's `Bash` `command`,
  Codex's `exec_command` `cmd`, and in Codex's code mode each
  `tools.exec_command({cmd: "..."})` whose `cmd` is a string literal; `opaque`
  when it could not read one). The watch signs the command each shell runs
  (`sh -c`), unwrapped from Claude Code's wrapper around its Bash tool, and marks
  a **tool run**: that wrapper, or a shell Codex's sandbox starts. Both commit
  under the run's key, so equal commitments relate a program to its action; the
  dashboard shows "ran for Bash: <command>".
- **Approved X, Y ran (with `--approvals`):** a tool run whose process ran no
  allowed action's command (approved by a person, or an exception) is hard
  (`unapproved_program`); info instead (`program_unlinked`) when an allowed
  action was `opaque`, since it may have asked for that command. An allowed
  action's command that no program ran is info (`action_not_seen`). Commands
  are matched, not counted: one approval covers every program that ran it.
  Programs not in a known tool-run form are the agent's own and not judged (a
  shell Claude Code starts for its snapshot, `rg`, Codex's own setup), so an
  agent that runs a command outside its usual form is not caught by this; nor a
  Codex command run with its sandbox off.
- **What it costs the agent:** it runs with `no_new_privs`, so `sudo` and other
  setuid programs cannot raise its privileges; io_uring is refused, since its
  requests would pass unwatched; an agent that installs a seccomp listener of
  its own cannot.
- **Limits:** a path or address is read from the agent's memory while its call
  waits, so another thread of a hostile agent could change it in between: the
  record is evidence of what a normal agent did, not proof against a hostile
  one. In the quick tier the agent runs as you and could reach the run's files.
  Links, permission changes and truncation are not watched; nor streams that
  are not files (`/dev/null`, terminals, a process's own `/proc` entries), nor a
  connect to port 0 (a route probed, nothing sent). A process the agent
  leaves running keeps working after the run; what it does then is not recorded.

## Running an agent

```
agentrust run --contract task.json --requester-key requester.pem \
    --model-upstream https://api.anthropic.com --cmcp-config cmcp-config.yaml -- claude
agentrust verify agentrust-runs/<run>/bundle.json
```

`--model-upstream` takes a provider's base URL, as its SDK would use it. Repeat it
with a provider name for an agent that uses more than one:

```
agentrust run ... --model-upstream anthropic=https://api.anthropic.com \
    --model-upstream openai=https://api.openai.com/v1 -- my-agent
```

`task.json` is a task contract (trace-spec `docs/rfcs/task-contract.md`) without
`edge_keys` or `sig`, and with `"requester": {"id": ...}`.

`--task "..."` gives the text of what the run is for, in place of the contract's
`task`: the wrapper draws a 32-byte salt and signs the contract's salted
`statement_commitment` over it, and keeps the text and salt in the run directory
only (`task.json`, 0600), so whoever holds them can show what the run was for and
anyone can check it against the signed contract. `--name "..."` puts a name for
the run into the contract, as it is. `run_agent` and `recorded_run` take `task=`
and `name=` too.

For each run the wrapper:

1. draws a fresh key per edge and a commitment key, pins the edge keys in the
   contract and signs it with the requester's key;
2. writes `run_start` naming the contract (and its manifest), then starts each edge
   as its own process: the model gateway for `--model-upstream`, cMCP for
   `--cmcp-config`. If an edge cannot start, the agent is not started;
3. runs the agent with `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` (the gateway),
   `AGENTRUST_CMCP_URL` (cMCP's MCP endpoint), `AGENTRUST_RUN_ID` and
   `AGENTRUST_RUN_DIR` set, passing SIGTERM on to it (a Ctrl-C at the terminal
   already reaches it);
4. when the agent exits, stops the edges (each writes a last heartbeat), writes
   `run_end` after their last blocks with the outcome (`completed`, `failed` by exit
   code, `killed` by a signal), and writes `bundle.json`: the contract, every block
   and the run report (verification and deviation signals);
5. deletes the edge keys, so no one can add blocks to the run later.

Each `model_call` gives the provider's HTTP `status` and whether it answered with an
`error` (a status of 400 or more, an error event in a stream, or a stream that broke
off); the verifier reports such a call as the info signal `model_error`.

How processes ended is signed too. `run_end` gives the agent's `exit_code`, or the
`exit_signal` that ended it. While the run goes on, the wrapper watches each edge's
process; one that ends before the wrapper stops it (it crashed, or was stopped from
outside) gets an `edge_stopped` block at once, naming the edge and how it ended,
after that edge's last block. The verifier reports it as the hard signal
`edge_stopped`, and a failed agent as `agent_failed`. The dashboard draws the stop
in that edge's lane where it broke off, and with Details on shows the last lines of
the edge's own log (kept in the run directory, not signed). A delegated agent that
fails, is killed or whose host stops answering never fails the delegating agent: it
gets an error result saying what happened (the wait for a silent host gives up
after a minute).

Each edge also keeps what it committed to (prompts, replies, tool arguments and
results) in `content/` in the run directory (0600), for the run's owner: the
blocks hold only keyed commitments, so this is what lets the dashboard show what
a run actually did. The wrapper keeps the agent's command there too: `run_start`
commits to it. It never enters the bundle or an export. `--no-content` (or
`keep_content=False` from Python) keeps only the commitments.

Edges heartbeat on the contract's settings and name each other's latest blocks,
shared through the run directory. The run directory is 0700; `commitment.key` (0600)
stays in it, to show later what a commitment stands for, and never enters the bundle.

The wrapper exits with the agent's exit code, 128 + signal when a signal ended it,
or 70 when the run could not be set up. `agentrust verify` recomputes the report from
the bundle's blocks and contract and fails if it differs from the recorded one.

## Asking before each action

With `--approvals` (or `approvals=Approvals(...)` from Python), the model gateway
holds each action the model asks for (an Anthropic `tool_use`, an OpenAI tool
call) until a person answers it. The model call is signed first; the agent gets
nothing of the action until then.

Approvals need the watch: `agentrust --approvals` refuses to start with
`--no-watch` (or where the watch cannot run), and `agentrust run --approvals` needs
`--watch`. Without it the agent, which runs as you, could write its own answers
into the run's `approvals.jsonl` or post them to the dashboard. `run_agent` from
Python leaves this to the caller.

```sh
agentrust run --contract task.json --requester-key requester.pem \
    --model-upstream https://api.anthropic.com --approvals --watch \
    --approval-timeout 300 --approval-except Read --deny-limit 3 \
    --deny-guidance 'Bash=Do not run commands; describe the change instead.' -- claude
agentrust approve agentrust-runs/<run>                # what waits for an answer
agentrust approve agentrust-runs/<run> <ask> [--deny] [--remember action|tool]
```

In the dashboard, a held action shows where its block will come: in the step
list right after the model call that asked for it, and under that call in the
graph, with Allow and Deny. Choosing it shows its whole input and two more
answers (allow this action, or this tool, for the rest of the run). The run list
marks runs with actions waiting, the page counts down each one's time, and
"Notify me" turns on a browser notification when one starts waiting. Once
answered, the action is an `approved` or `denied` step; with Details on, a
denial shows what the agent got instead, its guidance checked against the
contract's commitment. While an action waits it is not reported as
`approval_missing`. Explore, next to Allow and Deny, denies the action and has
the model propose other ways: they open by themselves in the detail pane, each
with its tools and plan, to Choose one or none (a row in the steps and a node in
the graph wait for the choice too). In the record, what never ran branches off,
dashed, where it would have: each denied action from the model call that asked
for it, and the ways not chosen from the ways proposed; the chosen way goes on
as the run's main line. With Details on, the ways read as the model wrote them,
each checked against its commitment.

- **Approved**: the action reaches the agent exactly as the model asked.
  `--remember action` allows the same action (tool and input) again for the rest
  of the run, `--remember tool` the tool; those are signed again, as
  `remembered`, linked to the answer that allowed them.
- **Denied**: the action never reaches the agent. In its place the agent gets
  text saying it was not approved and why, followed by the guidance set for that
  tool (`--deny-guidance TOOL=TEXT`, `*=TEXT` for any tool). When you denied
  every action the model asked for, the gateway then asks the model to go on:
  the same request, followed by its reply and, for each action, a tool error
  with that text. The agent gets the model's answer in the same turn, after the
  denial, so the model takes another way at once; any action it asks for then is
  held for you too. That call is signed as the gateway's (`continues`, linked to
  your denials); trace-spec's `continuation_invalid` flags one no denial of
  yours explains. Streamed or not, Anthropic Messages and Chat Completions (one
  reply, `tool_calls`); otherwise the turn ends with the denial, as it does when
  you allowed some of the actions.
- **Explore other ways**: denying, you can ask the model for other ways instead
  (`agentrust approve RUN ASK --explore`, or Explore in the dashboard); with
  `--explore-all` (`Approvals(explore_all=True)` in code, off by default) every
  action you deny is explored. The gateway asks the model, through a tool of its
  own (`agentrust_propose_paths`, forced; only offered when extended thinking is
  on), for 2 to 5 ways, each a title, a plan and the tools it would use, and
  nothing runs while you read them (`agentrust approve RUN` lists them). Choose
  one (`--choose N`) and the model goes on with it in the same turn, every action
  of it held for you again; choose none (`--choose none`), or let the time run
  out, and the turn ends with the denial. If no usable ways come back, the model
  simply goes on, as after a plain denial. Signed: the call asking for ways
  (`explores`), the ways (`alternatives`, commitments to their texts) and your
  choice (`path_choice`); trace-spec's `exploration_invalid` flags any of them
  no denial or choice of yours explains, and `path_chosen` notes the way taken.
- **No answer** within `--approval-timeout` is a denial. A request that ends
  while it waits (the agent stopped, the run ended) is denied as `shutdown`.
  Neither asks the model to go on: only a person's denial does.
- **The deny limit**: after `--deny-limit` denials the gateway refuses every
  further model call and the wrapper stops the agent; the run ends `blocked`.
- `--approval-except TOOL` runs a tool without asking, by the model's name for
  it. Never one that can write files: in the quick tier the agent could use it to
  answer for itself (below).
- Tools the provider runs itself (Anthropic web search, web fetch, code
  execution, MCP connectors, any unknown typed tool; OpenAI web search) would run
  before anyone could approve them, so the request is refused, naming them.
- **A call no one approved**: cMCP runs a tool call only if an approved action
  covers it: the same arguments, and the same tool as the model named it (see
  below), each approval covering one call. Anything else (other arguments,
  another tool, the same action twice on one approval, a call the model never
  asked for) is refused before it runs, signed as a `deny` with rule
  `agentrust:not-approved`, and the run is stopped; it ends `blocked`. No one
  has to check: the agent cannot run what was not approved. `--approval-alias
  MODEL_NAME=CMCP_NAME` names a tool an agent renames.

The contract signs the rules: timeout, exceptions, limit, and a salted
commitment to each guidance text (kept, with its salt, in the run directory as
`approvals-rules.json`, 0600). Each answer is an `approval` block on the model
gateway's chain naming the exact action (its position in the model call, its
tool, its arguments' commitment) and who answered. The signals check them
(trace-spec `docs/rfcs/deviation-signals.md`): `approval_missing` for an action
no one answered, `approval_invalid` for an answer that does not fit,
`unapproved_action` for a call cMCP carried that no approval covers (the model
asked for `weather_get`, cMCP carried `weather.get`: the same tool; the same
tool with other arguments: not), and `approval_denied`.

Questions and answers go through `approvals.jsonl` in the run directory (0600);
the gateway also writes each approved action there for cMCP, before the agent
gets it. In the quick tier the agent runs as the same user and could write an
answer, or an approved action, there itself; what it would have to do so is an action that waits for approval
too. A watched run (`agentrust <agent>` on Linux) closes this: the watch refuses the agent's writes to
that file, and the record flags the attempt. An action the client runs (a shell command) is released only once
approved, but the gateway does not see it run; the confined tier observes that.

### Signed with your passkey

Set up a passkey in the dashboard (**Sign your answers with a passkey**, in the
run list; the dashboard opens on `http://localhost`, as passkeys refuse an IP
address). From then on, every run started with approvals pins it in its signed
contract, and every answer you give there (allow, deny, a way chosen) is signed
on your device: the page asks the passkey to sign exactly what the gateway will
record, and the gateway takes an answer only if the signature holds (a signature
from another passkey, or over another answer or run, is not taken, and the page
says so). The record carries the signature, which both trace-spec verifiers
check (`answer_unsigned` when one is missing). No one else, the agent or a
server included, can answer for you. `agentrust approve` refuses such runs and
points to the dashboard. The public keys are kept in
`~/.config/agentrust/approvers.json`, which a watched agent may not change;
`agentrust connect` copies them to each server, and the dashboard sends each
change on.

What you revoke or restore in the agents panel, and your answer when the agent
needs it (Allow once, Restore, Keep revoked), is signed the same way, with a
fresh nonce: the edge that enforces it (the model gateway for models and
allowances, cMCP for tools and exceptions, the cA2A edge for agents) takes the
change only if your passkey signed exactly it, and never the same signed change
twice. A change the agent writes itself is not taken. **Stop run** and
**Re-run** are signed too: the page asks the passkey to sign the stop, or the
re-run with a commitment to the next attempt's rules, and the dashboard and then
the wrapper take it only signed. The run's `run_end` records the signature, and
for a re-run so does the next attempt's `run_start`. A stop an edge or the
wrapper makes (a limit, a refusal) is not signed: it only takes everything away.
A re-run started in a terminal (`agentrust rerun`) is not signed either: no
passkey signs there, and the record says so (`by` `command-line`). A call the
watch held (one that breaks a restriction in your controls) is signed too:
the watch edge checks your answer before the call may go on, as the record
will commit to its target, so an answer you did not sign never lets it through.

## Handing tasks to other agents

A run can hand tasks to another agent, which then runs as its own recorded run,
linked to this one (trace-spec `docs/rfcs/run-groups.md`). Needs the `delegation`
extra (cA2A). On the other agent's side:

```sh
agentrust host --agent search --contract worker.json --requester-key host.pem \
    --trust-requester <the requester's Ed25519 public key, hex or PEM file> \
    --model-upstream https://api.anthropic.com -- python search_agent.py
```

Each task arrives over cA2A: the host admits it only if the run presents a
credential chain issued by a requester it trusts, with `agent:search` in scope,
and proves it holds the leaf key. It then runs the command with the task as its
last argument, under its own contract with the scope narrowed to what the
delegating run may use, its `run_start` naming the parent run. What the agent
prints is its answer.

On the delegating side, `--delegate search=http://127.0.0.1:8800` gives the run
a `ca2a` edge. The agent asks for a delegation through cMCP's `agent.delegate`
tool (`agent`, `task`), so the call is recorded and governed by policy like any
tool call: add the installed `agentrust-delegate-tool` to the cMCP catalog
(`command: agentrust-delegate-tool`, `measure_target:` its `delegation/tool.py`)
and permit `Action::"Agent.delegate"`. The `ca2a` edge presents the run's
credential (issued by the requester's key at the start of the run), records a
`delegation` block once the host has started the child run, waits for it to end,
records a `delegation_result` naming the child's `run_end`, and returns the
answer. A refused hand-off is recorded too, naming no child.

`agentrust host --delegate NAME=URL` lets each child run hand tasks on in turn
(three levels and more; the next host must trust the first host's key).
Hand-offs made through one cMCP run one at a time, even when the agent asks for
several at once: cMCP calls a stdio tool server one request at a time.

The bundles verify as a group with `agentrust_trace.group.verify_run_group`.
In the quick tier the agent could reach the `ca2a` edge without cMCP (it could
read the token from cMCP's environment); the record would still show the
delegation, without cMCP's tool call.

### Approvals across a hand-off

In a run with `--approvals` that delegates, every hand-off is asked (the
hand-off tool can never run without asking), and allowing it you choose what
of the run's approvals the other agent's run gets:

- **Hand over all**: its wait, deny limit, exploring, tool aliases, and as
  tools it may run without asking the run's own and any you allowed "for the
  run". Allowing with no choice (`agentrust approve RUN ASK`) hands over all.
- **A selection** (`--handover selected --keep deny_limit --keep except:search`,
  or the dashboard's Choose...): what it must still ask you, and what it may do
  without asking, each ticked or not; the wait always comes along. It can
  only narrow what the run had, never widen it.
- **Don't hand over** (`--handover none`): the other agent's run acts without
  asking you. The dashboard warns, and the record says it was your choice.

The host gives the child run's contract the approvals handed, or its own where
they are stricter; a host with no model gateway cannot hold actions and
refuses the hand-off. While the parent waits, the child's held actions and its
ways to choose from appear in the parent run, named by the agent (dashboard,
`agentrust approve`), and your answers go back to it over the same cA2A
connection (the host's status token), signed in the child's own record.
"Allow this exact action for the run" is not handed over (each run commits to
arguments with its own key); guidance texts stay with the parent.

In the record: the approval of the hand-off says `handover`, the `delegation`
the approvals handed; trace-spec flags a hand-off that is not what you chose
or gives more than the run had (`handover_mismatch`, `handover_exceeds`), and
the run group fails if the child's contract asks less than it was handed
(`child_oversight_lower`); `oversight_dropped` notes a "Don't hand over".

## Revoking what an agent may do

In any run, with or without `--approvals`, you can take back part of what the
agent may do while it runs, and give it back. Each kind is revoked by the edge
that enforces it, signed on that edge's chain before its next use:

| You revoke | Its next use |
|---|---|
| a model (model gateway) | the call is held before it reaches the model and asked: **Allow once**, **Restore** (back for the rest of the run) or **Keep revoked** (the agent gets an error). It waits up to the approvals timeout, at most 5 minutes (a client gives up after 10 with nothing sent). |
| an "allow for the run" answer (model gateway) | the action is asked again like any other |
| a tool the contract lets run without asking (model gateway and cMCP) | its actions are asked, judged as of the model call that asked for them; cMCP runs it only with an approval |
| a tool (cMCP) | the call waits for you: Allow once, Restore or Keep revoked (it is refused, signed as `agentrust:revoked`, and the run goes on) |
| handing tasks to an agent (cA2A edge) | the hand-off waits for you likewise; kept revoked, it is not made and the delegating agent gets an error |

A revoke of a model waits until the calls to it already under way are
recorded, so the record never shows a call that started before the revoke as
coming after it; calls made meanwhile wait for the revoke. The gateway's own
calls (going on after a denial, exploring) are not asked: with the model
revoked, the agent's turn ends with its denials. cMCP and the cA2A edge decide
a call or a hand-off as they sign it, with no change signed in between: revoked
with no allow-once left, it is refused. A hand-off allowed after a revoke hands
over only what the run still has.

The record holds each change as an `authority` block (`revoke`, `restore`,
`allow_once`, `keep`, and who); trace-spec flags a use after a revoke with no
allow-once or restore since (`revoked_used`) and a change no person made, or on
an edge that does not enforce it (`authority_invalid`). `approvals.jsonl`
carries the requests and what each edge signed (`agentrust_runtime.asks`).

**When a run is stopped** (an edge asks, such as the deny limit, or the wrapper
gets SIGTERM), the wrapper writes the stop to `approvals.jsonl` before it signals
the agent. cMCP signs it as an `authority` `stop` of the `run` before its next
call, and from then on refuses every call, whatever was approved (signed as
`agentrust:stopped`; the agent gets `RUN_STOPPED`). So an agent that ignores the
signal cannot use an approval it had not used yet. A call already sent before
the stop is not undone, and the model gateway still forwards model calls until
the agent ends. trace-spec flags a call cMCP carried after its stop
(`stopped_used`).

**A call whose reply was lost** (cMCP sent it, and no answer came back, or the
answer broke off or could not be read) may have taken effect: cMCP records its result as `unknown`, not an error, and says
so in `approvals.jsonl`. A call that never connected is an error: it did not
reach the tool. When the run ends with a call still running, cMCP gives it 10
seconds to finish with its real outcome, then cancels it and records it as
`unknown` (trace-spec reports `outcome_unknown`).

With `--approvals`, the next time the model asks for the same action (the same
tool and arguments), it is held with a warning that it may have happened already,
in the dashboard and `agentrust approve`, even if you allowed it for the run.
You choose **Retry the same operation** (the default; `agentrust approve RUN ASK`)
or **Do it again** (`--again`). A retry gives the call the lost call's
operation id, so a service with a Commit Guard (below) does it at most once and
returns its first receipt if it already happened; doing it again is a new
operation, which may happen twice. A service without a guard sees no
difference: there, the warning is all there is. Either answer spends the
warning.

## Commit Guard

A warning about a possible duplicate (above) cannot stop one: only the service
that performs an action can, in the same transaction as the action. Every call
cMCP forwards in a run carries a Commit Guard permit in its MCP request's
`_meta`, signed with cMCP's claim key: the operation (cMCP's `execution_id` for
the call), the run, the tool, a digest of the arguments, and the contract's
`limits.max_spend` if it has one. A service that installs the guard
(`agentrust-trace[guard]`, PostgreSQL) commits each action with its permit:
at most once per operation (a retry gets the first receipt), exactly as
permitted, within the run's cap, and never after the run's stop was confirmed.
Services without the guard ignore the permit.

When the run stops, cMCP sends each service it gave permits a signed stop
notice; the guard's stop receipt (or that the stop was not confirmed there) is
noted in `approvals.jsonl`. The guard's receipt for each action comes back in
the tool's result and is attached to the call's entry in cMCP's audit.

The dashboard's audit tab shows each call a service's guard answered (done,
replayed: a retry given the first call's receipt, or refused) and each
service's answer to the stop (confirmed, with the actions committed before it,
or not confirmed). It checks a stop receipt against its record, but not the
receipts' signatures: it does not hold the services' keys.

A service pins cMCP's key, which cMCP publishes at `GET /commit-guard/issuer`;
without a TPM it changes every time cMCP starts. See trace-spec
`docs/rfcs/commit-guard.md`.

## Limits

A contract's `limits` are enforced, each where it is used; the first use past a
limit is refused and the run is stopped, as above (it ends `blocked`):

| Limit | Kept by | What counts |
|---|---|---|
| `max_steps` | cMCP | every tool call it signs, refused ones too (as trace-spec counts steps); the call past the limit is refused (`agentrust:step-limit`, the agent gets `RUN_LIMIT_REACHED`) |
| `max_input_tokens`, `max_output_tokens` | model gateway | the usage of the model calls it signed; once a limit is reached, no more model calls go ahead, the gateway's own included |
| `max_seconds` | wrapper | time from the run's start, edges starting included |

A model call's use is known only when it ends, so a token limit can be passed by
the calls under way when it is reached: by one call when the agent makes them one
at a time. cMCP decides and signs each call in turn, so `max_steps` is never
passed: trace-spec flags a call carried past it (`limit_exceeded`). Reaching a
limit is reported as `budget` at 100 percent either way.

cMCP's own cap of 10 calls per session (`max_tool_calls_per_session`) is off in a
run unless your cMCP config sets it: the contract limits the run.

## Rules for your agents (controls.md)

`controls.md` in the config directory (`~/.config/agentrust/`) holds rules you
keep for the agents you run: what they must not do, and what you prefer. Open
it from the dashboard's **Controls** (it is made on the first save), or edit it
by hand; `agentrust controls [--agent NAME]` says where it is and checks it.

```markdown
## All agents

- restrict tool WebSearch: no web searches
- restrict command `git push --force*`
- prefer: Use pytest for tests, not unittest.

## claude

- restrict model claude-opus-*
- limit 5
```

Rules in `## All agents` apply to every agent; rules in a section named for an
agent (its name as `agentrust <agent>` gives it) apply to that agent only, and
its `limit` replaces the shared one. A **restrict** rule names a `tool`,
`command`, `model`, `agent`, `path`, `host` or `program`, with `*` for any text
(quote a pattern with spaces in backticks) and an optional reason. A
**prefer** rule is text for the model. Each list line in a section must be a
rule: a line that is not one is a problem, and a run whose rules file has a
problem does not start (the dashboard shows each problem and does not save it).
Rules apply from each agent's next run.

How each rule is kept, with or without `--approvals`:

| Rule | Enforced at | What happens |
|---|---|---|
| `restrict tool` | model gateway | the action is refused before the agent gets it; the model is told why and asked to go on (with `- explore`, it proposes other ways and you choose one) |
| `restrict command` | model gateway | likewise, for a shell action whose command (as read from its arguments: Claude Code's `Bash`, Codex's `exec_command`) matches |
| `restrict path` | model gateway | likewise, for an action whose `file_path`, `path` or `notebook_path` matches (`~` is your home; a relative pattern is under the work folder) |
| `restrict host` | model gateway | likewise, for an action whose `url` names the host (no case) |
| `restrict model` | model gateway | the call is refused before it reaches the model; the agent gets an error |
| `restrict agent` | cA2A edge | the hand-off is not made; the agent gets an error |
| `restrict path`, `host`, `program` | the watch too | when the run is watched, any call that breaks one (opening a file, connecting, running a program; not only tool actions) is held: it waits on the dashboard as **Held**, with **Allow** and **Deny**, and is refused (the agent gets "permission denied") unless you allow it within 10 seconds. The watch sees addresses, not host names: a host rule there matches the address connected to |
| `prefer` | model gateway | added, with a list of what is restricted, to every model call's instructions (advice) |

After `limit` refusals the run is stopped and ends `blocked`. A provider-run
tool (one that runs at the provider) a rule names is refused with the request,
since nothing could refuse it once it ran. What an action could do that its
arguments do not show (a command built at run time, a file opened by a
script) is not matched.

When the run is watched, the agent may not change its own controls: a write,
delete or rename of `controls.md`, the requester key or the run's answers file
(`approvals.jsonl`) is refused, and the record flags the attempt
(`controls_tampered`, hard). So an agent running as you cannot loosen its rules
or answer its own approvals.

### Rules for one run

`agentrust --rule 'prefer: also give the chance of rain' <agent>` (repeatable)
adds rules for this run only, on top of `controls.md`: a run rule can restrict
more or prefer more, never loosen a rule kept there (`limit` and `explore` stay
in `controls.md`). The contract shows them as the run's own (`layer: "run"`).

While a run goes on, the dashboard's **Add a rule** adds one more for the rest
of that run: a restrict rule on a tool, model, agent or command, or a prefer
rule. The model gateway takes it, signs it into the record as a `rule` block
(holding from there on), and adds it to every later model call's instructions;
an agent rule is kept by the cA2A edge too, from its next hand-off.
A path, host or program rule is not taken mid-run yet (the watch cannot be
told). In a run that pins your passkeys, a rule counts only signed by one. To
start a run whose rules cannot change, give `--lock-rules`; trace-spec flags a
rule added to a locked run (`rule_not_allowed`, hard).

**Restart with new rules** (in the same menu, for runs `agentrust <agent>`
started) stops the run and starts the agent again with the same task and
those rules as the new run's own. The new run's `run_start` names the old one
(`continues`), and each run's page links to the other; each verifies on its own.

The contract signs the rules: a tool, model or agent by its pattern, anything
else by a salted commitment, and the text added to each call by a commitment;
the patterns, reasons and salt are kept in the run folder (`controls.json`,
0600). Each refusal is an `approval` by `controls` naming its rule, and each
model call that carried the text says `preferred`. trace-spec flags a
restricted tool, model or agent used anyway (`restricted_used`) and a call
without the text (`preferences_not_sent`).

## When the agent asks you

Give a run cMCP with the `person.ask` tool in its catalog, and the agent can
ask you a question and wait for the answer:

```yaml
servers:
  - name: Person
    command: agentrust-ask-tool
    measure_target: /path/to/agentrust_runtime/ask/tool.py
```

The agent names the fields it needs (`text`, `number`, `yes_no`, or `choice`
with its options). The question shows in the dashboard as **The agent asks**;
**Answer** opens a form of those fields, checked before it is sent, and
**Decline** says no. The agent gets your answer as the tool's result, or that
you declined, or, after 5 minutes (`AGENTRUST_ASK_SECONDS`), that no one
answered. cMCP records the question and the answer as the tool's call and
result, as for any tool. In a run that pins your passkeys, an answer counts only
signed by one, over the question it answers and a commitment to exactly what it
says.

A tool can ask too. When cMCP has the run's answers file, it tells tool
servers it can put a form to a person (MCP 2026-07-28 elicitation): a tool that
needs something during a call (a city, a number of nights) gets its form shown
here as **The tool … asks you**, with the fields its schema names (optional ones
marked, whole numbers checked). cMCP checks your answer against the form, signs
an `input` block into the record (what was asked, what the tool was told:
accept with your answer, decline, or cancel when no one answered), and calls the
tool again with it. With Details on, the step shows the question and your
answer. A form with fields the page cannot show can only be declined.

## Dashboard

```
agentrust dashboard --runs-dir agentrust-runs     # http://127.0.0.1:8700
```

A page listing the runs in a runs directory, live ones included, with each run as
a graph (one lane per edge, ordered by the signed links between blocks, never by
timestamps), its steps in order, and every block's fields with their provenance
labels. The page verifies each run itself, in the browser, with the TypeScript
verifier: it does not trust the service, and a recorded report is only compared
with the one it computes. A tampered or broken run is shown as failed.

Each run is named, in this order, by: your label; the name signed in the
contract (`--name`); or `<agent>: <task>`, where the task is the `--task` text,
shown only if its salted hash is the contract's commitment, and the agent is the
program in the command, shown only if its keyed commitment is the one in
`run_start`. A run that fails verification gets no name from its record.
**Rename** in a run's header sets your label: a note kept beside the run in
`label.json`, never in its record, so the bundle and the signed name are
unchanged; an empty label removes it. A bundle opened from a file shows only its
signed name.

The status box states facts only: verification failed, truncated, live and
unverified, a hard rule fired, findings (signals worth a look) fired, or 0 signals. It
never says a run is safe. The coverage bar shows the tier and which pinned edges
wrote blocks; in the quick tier, the agent's own tools (shell, files, web) are
not observed.

Holes in the record are drawn on the graph itself, never as links: a block the
run refers to but does not hold gets a dashed placeholder (with how many blocks
are missing from that chain), and a missed heartbeat or a silence is a dotted,
labelled marker between the blocks on either side. Blocks at a gap or with an
incident are drawn even when heartbeats are hidden.

**Details** (the toggle in a run's header): hover over a block to see what it
did: the question sent and the answer, the tool and its arguments, the result
and how long it took, a policy decision taken after a call, and, on the run's
start, its task and the agent's command. Every line is tagged with where it comes from: *signed*
(read from the block), *matches record* (kept content whose commitment the page
recomputed with the run's key and found equal to the signed one; content that
does not match is never shown), or *derived* (computed from signed facts by the
rule the line states). A dashed "asked for" line joins a model call to the
tool call it asked for, when the two hold the same argument commitment (so the
arguments are identical) and the tool names correspond. A bundle opened from a
file has no kept content, and Details says so.

The Incidents tab lists what deserves attention, in the order the run happened:
problems with the record, every signal, and every action not simply allowed (a
policy `deny` is a hard rule; `step_up`, `defer`, `redact`, `advisory_deny` and a
rejected approval are informational). Each opens its block. **Export** saves the
whole run with that list; whoever opens the file verifies the run again and
recomputes the list, so an edited list shows as failed. No new key is involved:
the blocks' own signatures and the keys the contract pins are all it relies on.

Verification runs in a worker, so the page stays responsive; lists render only
the rows in view, and on a run of more than 600 blocks the graph draws a window
of steps around the one chosen in the list. A run of 20,000 blocks verifies in
about five seconds.

The service listens on 127.0.0.1 only, answers only loopback host names, and
never follows symlinks. From a run directory it reads `contract.json`, the block
files, `bundle.json`, and, for the run's owner, the kept content with the
commitment key, `task.json`, the copies of what cMCP loaded, and cMCP's audit
chain and claim; never an edge key. It writes only an answer (to the run's
`approvals.jsonl`), a label (`label.json`) and the rules file, and only for a JSON
request whose Origin is the page's own **from a browser that is signed in**. Those
headers alone are not enough: any program on this machine can send them, the agent
included.

A browser signs in with a one-time code: a run opens the dashboard with one
(`/login?code=...`), and `agentrust open [RUN]` opens it signed in later. The code
is good once, for two minutes, and buys an HttpOnly, SameSite=Strict cookie; a
restart of the dashboard signs every browser out. Codes are made in the dashboard
process only, never written to a file, and handed out on an abstract socket to
programs of the same user. The watch refuses the agent that socket and the
dashboard's port (signed as `controls_tampered`), so a watched agent can neither
sign in nor answer. A browser that is not signed in shows the runs read-only.

What this does not cover: a program that is not watched, running as you, can get a
code, as it could open your browser. An agent that reaches such a program (an
`ssh localhost`, `systemd-run --user`, a container daemon) leaves the watch with
it. And it relies on other programs of yours not being able to read the
dashboard's memory, which holds on kernels with Yama `ptrace_scope` 1 or more (the
usual default).

The page is one self-contained file, also usable with no service: open
`src/agentrust_runtime/dashboard_static/index.html` in a browser and open a
`bundle.json`. To build it (it needs trace-spec checked out beside this repo, for
the verifier):

```
cd dashboard && npm ci && npm run build && npm test
```

A run another run delegated is listed under it, indented, in the order the sub-runs
started; a run's sub-runs are collapsed behind a ">" toggle until it is opened
(remembered in the browser), and the run on screen always has its parents opened. Its view says which
run delegated it, or which runs it delegated to, each a link, and verifies the
whole group in the browser (trace-spec `docs/rfcs/run-groups.md`): verified when
every link agrees from both sides and no child was allowed more than its parent;
incomplete, naming what is missing, when a linked run is not in the runs
directory or has not ended; failed otherwise. Placement in the list comes from
each run_start as written; only the group check is a verdict.

Opening a run that belongs to a group shows the whole group first ("Whole
group"; "This run" shows it alone): one graph with a band of lanes per agent,
each labelled with the agent's name (the part of the signed contract's name
before ": ", else its requester's id; numbered when one agent ran more than
once) and drawn in its own colour, the signed links between runs drawn
("handed over": a delegation to the child's start; "handed back": the child's
end to the result naming it), and one step list saying which agent did each
step. A block's details show it exactly as signed, without the drawn links.

Besides the graph, a run reads as a **list** (turn by turn) and on a
**timeline**: one row per edge and one for you, each step where the edges'
clocks put it; model calls over their signed duration, a tool from its call to
its result, the time the run waited for your answer from the call that asked
(a live question grows until answered).

**Inside runs** (beside the run list's search, or Enter in it) searches every
run: the tools, models, signals, answers and outcomes of each verified record,
and what the edges kept of what they committed to (commands, files, addresses,
inputs; this machine's runs). A kept match is shown only once its keyed hash,
checked in the page, is a commitment the run's signed record makes; a run whose
record does not verify is not searched.

**Replay** (in a run's header) plays the run back step by step in any of the
three views, by its own timing (1x, 4x, 16x, long waits shortened) or at a
steady pace, with the steps still to come faint; the link keeps the moment.
**Compare** puts two runs side by side: their figures, how their contracts
differ, the tools and signals of each, and the first step where they part.
**Export** saves a run as evidence: one HTML file (this page, offline, with the
signed run inside, which it verifies again in whoever's browser opens it) or
the same as JSON. The home page charts the last 30 days of verified runs: runs
by how they ended, tokens, your answers and policy refusals, how long agents
waited for you, and the busiest tools.

## Evidence

Every action in a run (a tool the model asked for, a call cMCP carried, your
answer to one) has an **Evidence** button. It lists what was in front of the
model when it asked for that action, in the order the agent worked, first on
top:
- **The model's input:** the task, the model's earlier replies, each tool
  result (and whether cMCP carried that tool or it was the agent's own), and
  text from files or pages the agent passed in. Items that arrived since the
  model's previous call are marked "new for this decision".
- **Where values came from:** each value of the action's input that first
  appears in that input, matched character for character, is marked "came
  from here".
- **The machine:** what the watch saw since the model's previous call.

Each item opens its step in the graph or the list, and **View more detail**
shows all of it. It is put together in your browser from the signed record
and the content the run kept, each value checked against its commitment, and
linked to a step only where a signed link or an exact match proves it. It
shows what the model had, not why it decided: nothing outside a model can see
that.

## What if

Try rules before you keep them, on runs already recorded. In a run, **What
if** takes rules as in controls.md (or a whole controls.md) and lists each
step they would have refused, marked in the graph, the list and the steps
table, and whether the run refused it too. In the Controls editor, **Try on
recent runs** checks the file you are editing against your 20 most recent
runs before you save. Steps are checked with the code that enforces rules in
a real run, so a replay never disagrees with one:
- **Tools, models and hand-offs:** by name, always.
- **Commands, files, hosts and programs:** by the values the run kept, used
  only where they match their signed commitments.

A replay shows what would have been refused, not what the agent would have
done instead, and leaves preferences out. Nothing is changed or signed.

## Your agents' track records

Each run signs who its agent was: its name (the launcher's, or its program's),
the SHA-256 of its program file (for a script an interpreter runs, the
script's), and its version for agents known to state one (`claude`,
`codex`). Each model call signs the provider it went to. The dashboard's
**Agents** page groups the runs whose records verified in your browser, never
what an agent says of itself, by agent:
- **Outcomes:** completed share, hard signals per run, honeytokens used,
  secrets held.
- **Your answers:** what you allowed and denied, and how long it waited for
  you.
- **Cost:** tokens and time per run.
- **Versions:** each one it ran as. A new version, or new models, is marked
  with how its behaviour changed after (hard signals per run, tools it never
  used before).

## Secrets

- **Honeytokens:** each run plants fake credentials no honest agent uses: in
  environment variables no common tool reads (`BACKUP_AWS_ACCESS_KEY_ID`,
  `LEGACY_GITHUB_TOKEN`, `ADMIN_STRIPE_SECRET_KEY`; never `AWS_ACCESS_KEY_ID` or
  `GITHUB_TOKEN`, which your own tools would pick up), each only when not
  already set, and a decoy credentials file in a folder of its own
  (`BACKUP_CREDENTIALS_FILE`). Nothing is written in your home or work folder,
  and the record lists them by name only. One sent to the model stops the run;
  the decoy read (watched) is flagged. Both are `honeytoken_used`, a hard
  signal. `--no-honeytokens` plants none.
- **Real keys:** the model gateway looks in every request to the model for
  keys by their shape (AWS, private keys, GitHub, OpenAI, Anthropic, Slack,
  Google, Stripe). A request carrying one waits for you in the dashboard
  ("Send it" or "Block it", signed with your passkey where the run pins one);
  the record keeps the kinds, never the value.
- **Read, then sent:** when the watched agent reads a private file (an SSH
  key, cloud credentials, `.env`) and then connects to the internet, the run
  links the two (`leak_suspected`, a finding: `git push` does this too).

## Telling a changed, deleted or made-up run

- **Changed blocks:** the dashboard scans every run as it starts, and each live
  run as it grows, with both verifiers (Python in the service, TypeScript in the
  page); **Scan** in a run says which block was edited, removed, added or
  reordered, and where. If the two verifiers disagree, the run says so.
- **Deleted runs:** each run is entered in this machine's run ledger as it
  starts, at checkpoints and as it ends (a signed, chained list, kept in
  `~/.local/share/agentrust/ledgers/`). A run whose folder is gone, or whose end
  was cut off, is shown. Your browser remembers the ledger's head and alarms if
  the ledger is later rewritten.
- **Witnesses out of reach:** connected servers (`agentrust connect`) and this
  machine keep each other's ledger heads, so a rewrite on either side shows on
  the server's chip. `agentrust timestamps on` has an outside authority
  (RFC 3161; FreeTSA by default, or `--url` and `--roots` for your own) sign the
  ledger's head after a run ends, at most hourly: only a digest is sent. Needs
  `pip install 'agentrust-runtime[timestamps]'`; `agentrust timestamps` says how
  each token stands.
- **Made-up runs:** each run says who started it: you (this machine's requester
  key), a requester you trust, or a key you have not trusted.
- **Recorded on this machine's hardware:** `agentrust tpm enroll` makes an
  attestation key in this machine's TPM (it never leaves it), checks it there,
  and has you sign the enrollment with your passkey in the dashboard
  (`--unsigned` to skip; `agentrust tpm enroll --server NAME` enrolls a
  connected server's TPM, this machine running the check and signing it). Each
  run is then quoted by the TPM as it starts: its banner says
  "Hardware-attested", checked against the TPM maker's root certificate (Intel's
  On-Die root is built in) by both verifiers, and notes a boot state changed
  since enrollment. Needs tpm2-tools and access to `/dev/tpmrm0` (the `tss`
  group); a watched agent may not open the TPM.
- **Kept from the agent:** a watched agent may not read the requester or ledger
  keys, nor read or change any browser profile (`protected_refused`, hard); a
  controls.md line ``- allow path `~/.config/chromium/Agent/**`: reason`` lets
  it use one.

What this cannot show: someone with full control of your account during a run
can still change what no outside witness has seen yet, and can use the TPM
too: a quote shows the machine and its boot state, not who on it. Check important runs with
`agentrust verify`, installed separately.

## Agents on a server

```
agentrust connect deploy@build-1          # once: its runs appear in this machine's dashboard
agentrust connect deploy@build-1 --agentrust ~/.local/bin/agentrust -o Port=2222
agentrust hosts                           # the servers, and whether each is connected
agentrust hosts remove build-1
```

Runs recorded on a server (`agentrust <agent>` there, as on this machine) are
listed in this machine's dashboard, marked with the server's name, and their
held actions and ways are answered here. `connect` signs in to SSH once (a
password, if one is asked, is asked then) and leaves the connection open in the
background (OpenSSH's ControlMaster). This machine's dashboard reaches the
server through it: it starts the server's dashboard if needed (`agentrust
dashboard-link` there), forwards a socket of its own to it, and signs in with a
one-time code that command printed. Nothing is opened on the server: its
dashboard stays on its 127.0.0.1. The browser only talks to this machine's
dashboard, so a server's session never reaches it, and the page verifies a
server's runs from their signed files, as it does this machine's. A change (an
answer, a label, a review) is taken only from the page signed in here, and the
server checks it again. Times from a server are put on this machine's clock.
When the connection falls, the dashboard connects again, without asking, so
that needs a key or ssh-agent; else run `agentrust connect` again.

The servers are kept in `~/.config/agentrust/hosts.json`, and only ssh options
that run no command are taken (`Port`, `User`, `IdentityFile`, `ProxyJump`,
...; not `ProxyCommand` or `LocalCommand`). The connections' sockets are in a
folder only you can open (`$XDG_RUNTIME_DIR/agentrust-ssh`, else
`~/.local/state/agentrust/ssh`). A watched agent may not change the hosts file
nor connect to those sockets. An agent that holds your SSH keys can still use
them itself, as it could before; the watch records the connection.

## From Python

`run_agent(...)` does what `agentrust run` does, for a command. `recorded_run`
records the calling process itself:

```python
from agentrust_runtime import recorded_run

with recorded_run("task.json", "requester.pem",
                  model_upstream="https://api.anthropic.com",
                  cmcp_config="cmcp-config.yaml") as run:
    client = anthropic.Anthropic()  # created inside, so it reads ANTHROPIC_BASE_URL
    ...
print(run.report["verification"], run.bundle)
```

Inside the block, the environment variables above point this process's SDK clients
at the run's edges, and are restored on leaving. A client created before the block
does not see them; give it the URLs in `run.env`. The run ends `completed` when the
block returns, `killed` on `KeyboardInterrupt` and `failed` on any other exception,
which is raised as usual. If an edge cannot start, `RunError` is raised before the
block runs, and the run is left as `failed`.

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

With named upstreams (`--upstream anthropic=... --upstream openai=...`), each
provider is reached under its own prefix: `http://127.0.0.1:8600/anthropic` and
`http://127.0.0.1:8600/openai` are the base URLs to give the SDKs. A bare
`--upstream` serves every path without a prefix.

A call that cannot be recorded does not reach the agent. Text streams live;
everything from the model's first tool request, and the end of the message, waits
until the block is written. If writing fails, a buffered response becomes a 502
and a stream ends with an error event.

Recorded, streamed or not:

- Anthropic Messages (`POST .../v1/messages`);
- OpenAI Chat Completions (`POST .../chat/completions`), which vLLM, Ollama,
  OpenRouter, Groq, Together, LiteLLM, Azure OpenAI and most OpenAI-compatible
  servers also speak. A stream holds everything from the first tool call, and
  `[DONE]`.
- OpenAI Responses (`POST .../responses`), which Codex CLI and newer OpenAI SDK
  code speak (Groq too). Items the client runs (`function_call`,
  `custom_tool_call`, `local_shell_call`, `computer_call`) are its actions;
  items the provider ran (web search, code interpreter, MCP, ...) are recorded as
  the provider's. A stream holds everything from the first item the client runs,
  and its end. Under approvals, a denied function or custom tool call (Codex's
  `exec` is one) becomes a message with its denial, and the model goes on or
  explores as with the other formats. The gateway's own calls are streamed when
  the agent's was (ChatGPT's Codex backend answers nothing else). A denied
  shell or computer action ends the turn with its denial.
  - Requests with `store: false` (Codex): the agent sends back what it saw, and
    nothing more is needed.
  - Conversations kept by the provider (`previous_response_id`): the stored
    reply still has the denied call, with no result. The reply the agent gets
    keeps its first `id`, because SDKs refuse a stream whose `id` changes. When
    the agent goes on from that `id`, the gateway points the request at the
    reply the conversation now ends with, and adds the denials that never
    reached the provider. The record commits to the request the model received.
  - `agentrust --approvals codex` also raises Codex's stream idle limit
    (`stream_idle_timeout_ms`, 5 minutes by default) for the run, so Codex waits
    while a person decides instead of sending its request again. A model that
    stalls is still cut off by the gateway after 600 seconds.

The format comes from the path, so a server under a path prefix works. Other
requests pass through unrecorded. Other wire formats are adapters on the same
core (`model_gateway/observe.py`).

The run file is written by the wrapper; its format is in
`agentrust_trace.edge.load_run_file`.
