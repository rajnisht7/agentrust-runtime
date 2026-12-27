import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { originOf, originWords, trustRequester, type Origin, type Requesters } from "./origin";
import { ScanReport } from "./ScanReport";
import { WhatIf, type WhatIfResult } from "./WhatIf";
import { EvidencePanel } from "./EvidencePanel";
import { actionOf, actionsOf, evidenceFor } from "./actionEvidence";
import { RerunMenu, StopButton } from "./RunControls";
import { checkKept, lines, mergeKept, NOTHING_KEPT, summary, type Context, type Kept, type Line } from "./content";
import { checkedTask, namesOf, NO_NAMES, runNames, titleOf, type Names } from "./naming";
import { contractSections } from "./contract";
import { clock } from "./time";
import { Graph } from "./Graph";
import { RunList, ViewSwitch, type View } from "./RunList";
import { Timeline } from "./Timeline";
import { linkTo, placeInLink, runInLink } from "./link";
import { plainGroups, type PlainGroup } from "./signals";
import { runBrief, type Figure, type Go } from "./brief";
import { unsignedWords } from "./PasskeysPanel";
import { foldRepeats } from "./repeats";
import { keepsReview, loadReviews, MARK_WORD, reviewCounts, saveReview, type Mark, type Review,
         type ReviewFilter, type Reviews } from "./reviews";
import { FILTER_WORD, shows, sinceStart, stepItem, type Filter } from "./list";
import { claimChecks, claimFacts, claimSignature, guardLines, guardMark, pairEntries, readChain, readStops, type Check,
         type Session, type Stop } from "./audit";
import { catalogView, type CatalogView } from "./catalog";
import { manifestView, type ManifestView } from "./manifest";
import { policiesFor, policyView, type PolicyView } from "./policy";
import { AgentsPanel, type Related } from "./AgentsPanel";
import { RulePicker } from "./RulePicker";
import { agentSection, blockItems, controlsView, runItem, runItems, type ControlsView, type Item } from "./rules";
import { MachinePanel } from "./MachinePanel";
import { machineView } from "./machine";
import { addRule, answerAsk, answerQuestion, checkedGuidance, questionFields, questionInput, ruleResults, chooseWay, handoverItems, inputText, revokedWords, secondsLeft, askKind, askHeading, askActions, ACTION_TONE, type Ask, type AskKind,
         type Handover, type Remember, type Ways } from "./asks";
import VerifyWorker from "./verify.worker?worker&inline";
import {
  describe,
  evidencePage,
  exportIncidents,
  failedBlock,
  fields,
  verify,
  askedBy,
  view,
  type Block,
  type Coverage,
  type Incident,
  type Node,
  type Reason,
  type RunData,
  type Severity,
  type Status,
  type Analysis,
  type Trust,
  type Verified,
  type Quiet,
  quietWords,
} from "./model";
import { ReplayBar } from "./Replay";
import { tpmWords, type TpmWords } from "./hardware";
import { secretWords } from "./asks";
import { listPasskeys, type Approver } from "./passkeys";
import { useReplay } from "./replay";
import { answersOf } from "./answers";
import { figuresOf } from "./compare";
import { useDismiss } from "./dismiss";
import { checkedAdded, ruleLine, type RuleMode } from "./added";

type Tab = "steps" | "incidents" | "contract" | "policies" | "catalog" | "audit" | "manifest";
/** Tabs about cMCP's own record: offered only when the contract pins cMCP. */
const CMCP_TABS: readonly Tab[] = ["policies", "catalog", "audit", "manifest"];
const TABS: readonly Tab[] = ["steps", "incidents", "contract", ...CMCP_TABS];

/** Where a link opens this run: the step, the tab and the view it names, when
 * it names this run (and the page is served, so it has links). */
function placeFor(name: string, served: boolean) {
  const place = served ? placeInLink(location.hash) : null;
  return place && place.run === name ? place : null;
}
const ROW = 26;

/** *served*: the run came from `agentrust dashboard`, which can hand over its
 * kept content; a file opened in the page has none. *label*: the owner's label
 * for the run, if any. *onReady*: called once the run is verified and drawn. */
export function RunView({ run, served, label = null, onReady, knownNames, links, quiet = null, asks = NO_ASKS,
                          ways = NO_WAYS, related = NO_RELATED, onCompare }: {
  run: RunData; served: boolean; label?: string | null; onReady?: () => void;
  /** Compare this run with another (a served run only). */
  onCompare?: () => void;
  /** Actions the run holds for a person now (a served, live run only). */
  asks?: readonly Ask[];
  /** Other ways the model proposed, waiting for a person's choice (likewise). */
  ways?: readonly Ways[];
  /** Runs linked to this one by hand-offs, for the agents panel. */
  related?: readonly Related[];
  /** A run with no end that has written nothing for longer than a missed heartbeat. */
  quiet?: Quiet | null;
  /** Names the run list already checked for this run, shown until rechecked here. */
  knownNames?: Names;
  /** The runs this one delegated to or was delegated by, and their group check. */
  links?: ReactNode;
}) {
  const [details, setDetails] = useState(false);
  const [agentsOpen, setAgentsOpen] = useState(false);
  const [machineOpen, setMachineOpen] = useState(false);
  const [kept, setKept] = useState<Kept>(NOTHING_KEPT);
  // What "Add to controls" makes a rule of, while its picker is open.
  const [rulesOpen, setRulesOpen] = useState<readonly Item[] | null>(null);
  const [hovered, setHovered] = useState<{ digest: string; x: number; y: number } | null>(null);
  const [heartbeats, setHeartbeats] = useState(false);
  const [opening] = useState(() => placeFor(run.name, served));
  const [tab, setTab] = useState<Tab>(() => (TABS as readonly string[]).includes(opening?.tab ?? "")
    ? opening?.tab as Tab : "steps");
  // Tabs past the row's edge (a narrow window): that edge fades, so it shows there are more.
  const [tabRow, setTabRow] = useState<HTMLDivElement | null>(null);
  const more = useMoreSideways(tabRow);
  // The run as a graph (the default) or as a list, top to bottom.
  const [display, setDisplay] = useState<View>(() => opening?.view ?? "graph");
  const [selected, setSelected] = useState<string | null>(() => opening?.step ?? null);
  // Replaying the run (below): the link keeps it, so a moment can be shared.
  const [replaying, setReplaying] = useState(() => opening?.replay === true);
  // Your reviews of the run's steps (a served run only), and which the incidents show.
  const [reviews, setReviews] = useState<Reviews | null>(null);
  const [reviewFilter, setReviewFilter] = useState<ReviewFilter>("all");
  // The link keeps to what is shown, so it can be shared as it is.
  useEffect(() => {
    if (!served || runInLink(location.hash) !== run.name) return;
    const link = linkTo({ run: run.name, step: selected, tab, view: display, replay: replaying });
    if (link !== location.hash) history.replaceState(null, "", link);
  }, [served, run.name, selected, tab, display, replaying]);
  // A short note that an answer went through.
  const [toast, setToast] = useState<string | null>(null);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(timer);
  }, [toast]);
  const [verified, setVerified] = useState<Verified | null>(null);
  // What cMCP loaded, as the wrapper kept it: checked below against the bundle
  // hash cMCP signed, before any policy text is shown.
  const [inputs, setInputs] = useState<{ policies: Record<string, string>; catalog: unknown;
                                          manifest?: string | null; trust_anchor?: unknown;
                                          approvals?: unknown; controls?: unknown;
                                          rules_added?: unknown } | null>(null);
  // Approvals' guidance texts, each checked against the contract's commitment.
  const [guidance, setGuidance] = useState<ReadonlyMap<string, string>>(new Map());
  useEffect(() => {
    let current = true;
    void checkedGuidance(inputs?.approvals ?? null, run.contract).then((g) => current && setGuidance(g));
    return () => {
      current = false;
    };
  }, [inputs, run.contract]);
  // Rules a person added during the run: each block's text, checked against it.
  const [added, setAdded] = useState<ReadonlyMap<string, string>>(new Map());
  useEffect(() => {
    let current = true;
    const blocks = new Map((verified?.blocks ?? []).map((b, i) => [verified?.digests[i] ?? "", b]));
    void checkedAdded(inputs?.rules_added ?? null, blocks).then((m) => current && setAdded(m));
    return () => {
      current = false;
    };
  }, [inputs, verified]);
  // The contract's controls, with the patterns and text kept for them checked.
  const [ruled, setRuled] = useState<ControlsView | null>(null);
  useEffect(() => {
    let current = true;
    void controlsView(run.contract, inputs?.controls ?? null, checkedTask).then((v) => current && setRuled(v));
    return () => {
      current = false;
    };
  }, [inputs, run.contract]);
  // Asks count down here from what the service last said.
  const asksAt = useMemo(() => performance.now(), [asks, ways]);
  const [now, setNow] = useState(() => performance.now());
  useEffect(() => {
    if (!asks.length && !ways.length) return;
    const timer = setInterval(() => setNow(performance.now()), 1000);
    return () => clearInterval(timer);
  }, [asks, ways]);
  const left = (a: Ask | Ways) => secondsLeft(a.seconds_left, asksAt, now);
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());
  const [answerProblem, setAnswerProblem] = useState<string | null>(null);
  const [rerunOpen, setRerunOpen] = useState(false);
  const [scanOpen, setScanOpen] = useState(false);
  // What if: rules tried against this run, and the steps they would have refused.
  const [whatIfOpen, setWhatIfOpen] = useState(false);
  const [whatIfText, setWhatIfText] = useState("");
  const [whatIf, setWhatIf] = useState<WhatIfResult | null>(null);
  const marked = useMemo(() => new Set(whatIf?.hits.map((h) => h.block) ?? []), [whatIf]);
  // Evidence: the action it is for (a block, and the action's position for a model call).
  const [evidenceOf, setEvidenceOf] = useState<{ digest: string; index: number | null } | null>(null);
  // Opened from the run's Evidence button: the list of its actions first.
  const [evidenceList, setEvidenceList] = useState(false);
  // Who started the run: its requester key, against this user's own and trusted ones.
  const [requestersAt, setRequestersAt] = useState(0);
  const [requesters, setRequesters] = useState<Requesters | null>(null);
  useEffect(() => {
    if (!served) return;
    let current = true;
    void fetch("api/requesters", { cache: "no-store" })
      .then((r) => (r.ok ? (r.json() as Promise<Requesters>) : null))
      .then((got) => current && setRequesters(got))
      .catch(() => undefined);
    return () => {
      current = false;
    };
  }, [served, requestersAt]);
  const [origin, setOrigin] = useState<Origin | null>(null);
  const scanned = verified?.scan ?? null;
  const contractSigned = scanned !== null
    && !scanned.codes.some((c) => c === "contract_signature_invalid" || c === "contract_schema_invalid");
  useEffect(() => {
    let current = true;
    void originOf(run.contract, contractSigned, requesters).then((o) => current && setOrigin(o));
    return () => {
      current = false;
    };
  }, [run.contract, contractSigned, requesters]);
  const answering = async (id: string, sent: Promise<string | null>, done?: string) => {
    setBusy((b) => new Set(b).add(id));
    const problem = await sent;
    setAnswerProblem(problem);
    if (!problem && done) setToast(done);
    if (problem) {
      setBusy((b) => {
        const left = new Set(b);
        left.delete(id);
        return left;
      });
    }
  };
  const answer = (ask: Ask, allow: boolean, remember?: Remember, explore = false, handover?: Handover,
                  keep?: string[], restore = false, again = false) =>
    answering(ask.id, answerAsk(run.name, ask.id, allow, remember, explore, handover, keep, restore, again),
              `${!allow ? (explore ? "Denied; asking for other ways" : "Denied")
                : handover ? "Handed off" : again ? "Allowed as a new operation"
                : remember ? "Allowed for the run" : "Allowed"}: ${ask.tool}`);
  const choose = (listed: Ways, path: number | null) => answering(listed.id, chooseWay(run.name, listed.id, path));
  const [manifest, setManifest] = useState<ManifestView | null>(null);
  const [policies, setPolicies] = useState<PolicyView | null>(null);
  const [catalog, setCatalog] = useState<CatalogView | null>(null);
  const [audit, setAudit] = useState<AuditView | null>(null);
  // With Details on, the end of each stopped edge's own log (local, unsigned).
  const [logs, setLogs] = useState<ReadonlyMap<string, string>>(new Map());
  const stoppedEdges = useMemo(() => [...new Set((verified?.blocks ?? [])
    .filter((b) => b.kind === "edge_stopped" && b.edge === "wrapper").map((b) => String(b.body?.edge)))].join(","),
  [verified]);
  useEffect(() => {
    if (!details || !served || !stoppedEdges) return;
    let current = true;
    void Promise.all(stoppedEdges.split(",").map((edge) =>
      fetch(`api/runs/${encodeURIComponent(run.name)}/log/${encodeURIComponent(edge)}`)
        .then((r) => (r.ok ? r.json() : null))
        .then((got: { tail: string | null } | null) => [edge, got?.tail ?? null] as const)
        .catch(() => [edge, null] as const)))
      .then((all) => current && setLogs(new Map(all.flatMap(([e, t]) => (t ? [[e, t] as const] : [])))));
    return () => {
      current = false;
    };
  }, [details, served, stoppedEdges, run.name]);
  // Rule and tool names cMCP's verified audit entries give, by the hash a block
  // holds when a name is not an identifier.
  const [named, setNamed] = useState<ReadonlyMap<string, string>>(new Map());
  useEffect(() => {
    let current = true;
    const texts = new Set<string>();
    for (const s of audit?.sessions ?? []) {
      for (const e of s.entries) {
        if (!e.hashOk) continue;
        for (const v of [e.value.policy_rule_matched, e.value.tool_name]) if (typeof v === "string" && v) texts.add(v);
      }
    }
    void Promise.all([...texts].map(async (text) => [await sha256Name(text), text] as const))
      .then((pairs) => current && setNamed(new Map(pairs)));
    return () => {
      current = false;
    };
  }, [audit]);
  const [names, setNames] = useState<Names>(knownNames ?? NO_NAMES);
  const failed = verified?.status.state === "failed";
  // The names the record gives, once it verifies: what the wrapper kept is
  // checked against the signed contract and run_start first.
  useEffect(() => {
    if (!verified) return;
    if (failed) return setNames(NO_NAMES);
    let current = true;
    void (served ? runNames(run) : namesOf(run, NOTHING_KEPT, null)).then((n) => current && setNames(n));
    return () => {
      current = false;
    };
  }, [served, verified, failed, run]);
  // cMCP's audit chain, refetched as the run grows (entries are on disk as
  // they are recorded), and its claim once the session closed.
  useEffect(() => {
    if (!served || !verified) return;
    let current = true;
    void fetch(`api/runs/${encodeURIComponent(run.name)}/audit`)
      .then((r) => (r.ok ? r.json() : { entries: [], claim: null }))
      .then(async (a: { entries: string[]; claim: unknown; stops?: unknown }) => {
        const sessions = await readChain(a.entries ?? []);
        const stops = await readStops(a.stops);
        const claim = a.claim ?? null;
        const signature = claim ? await claimSignature(claim) : null;
        const checks = claim ? claimChecks(claim, sessions, verified.blocks) : [];
        const pairs = pairEntries(sessions, verified.digests, verified.blocks);
        if (current) setAudit({ sessions, stops, claim, signature, checks, pairs });
      })
      .catch(() => current && setAudit(null));
    return () => {
      current = false;
    };
  }, [served, verified, run.name]);
  useEffect(() => {
    if (!served) return;
    let current = true;
    void fetch(`api/runs/${encodeURIComponent(run.name)}/inputs`)
      .then((r) => (r.ok ? r.json() : null))
      .then((i) => current && setInputs(i))
      .catch(() => current && setInputs(null));
    return () => {
      current = false;
    };
  }, [served, run.name, run.finished]);
  useEffect(() => {
    if (!verified) return;
    let current = true;
    void policyView(inputs?.policies ?? {}, verified.blocks).then((v) => current && setPolicies(v));
    void catalogView(inputs?.catalog ?? null, verified.blocks).then((v) => current && setCatalog(v));
    return () => {
      current = false;
    };
  }, [verified, inputs]);
  // The claim counts only once its signature verified (the audit tab says if not).
  const claim = audit?.signature === "valid" ? audit.claim : null;
  useEffect(() => {
    if (!verified) return;
    let current = true;
    void manifestView(inputs?.manifest ?? null, inputs?.trust_anchor ?? null, verified.blocks, claim)
      .then((v) => current && setManifest(v));
    return () => {
      current = false;
    };
  }, [verified, inputs, claim]);

  // Verifying is the costly part: only when the blocks change, for a live run
  // once a burst of new blocks settles, and in a worker. A newer version of the
  // run cancels the verification of an older one.
  useEffect(() => {
    let worker: Worker | null = null;
    let current = true;
    const timer = setTimeout(() => {
      try {
        worker = new VerifyWorker();
        worker.onmessage = (e: MessageEvent<Verified>) => current && setVerified(e.data);
        worker.onerror = () => void verify(run).then((v) => current && setVerified(v));
        worker.postMessage(run);
      } catch {
        void verify(run).then((v) => current && setVerified(v)); // no workers here
      }
    }, run.finished ? 0 : 150);
    return () => {
      current = false;
      clearTimeout(timer);
      worker?.terminate();
    };
  }, [run]);
  const hide = useMemo(() => new Set(heartbeats ? [] : ["heartbeat"]), [heartbeats]);
  // An action still waiting for a person has no answer yet: that is not an
  // approval_missing while the run goes on. The fact stays for any action that
  // does not wait (and the finished run's report has them all).
  const current = useMemo(() => (verified ? waitingAside(verified, asks) : null), [verified, asks]);
  const analysis = useMemo(() => (current ? view(current, hide) : null), [current, hide]);
  // Your passkeys: whether a run's TPM was enrolled with one of yours.
  const [approvers, setApprovers] = useState<Approver[]>([]);
  useEffect(() => {
    if (analysis?.tpm) void listPasskeys().then((found) => setApprovers(found ?? []));
  }, [analysis?.tpm]);
  const byDigest = useMemo(() => new Map(analysis?.nodes.map((n) => [n.digest, n])), [analysis]);
  const blocks = useMemo(() => analysis?.nodes.map((n) => n.block) ?? [], [analysis]);
  // When the run started, by its first block's clock: the steps' time column.
  const runStart = useMemo(() => {
    let first = Infinity;
    for (const n of analysis?.nodes ?? []) {
      const at = n.block.t?.observed_at;
      if (!n.missing && typeof at === "number" && at < first) first = at;
    }
    return Number.isFinite(first) ? first : null;
  }, [analysis]);
  const available = served;
  // Details: the run's kept content, each value checked against its signed
  // commitment here; loaded when Details is turned on, then, as a live run
  // grows, only what was kept since (the service says how far it has read).
  const contentRead = useRef<Record<string, number>>({});
  // Whether the kept content was read at least once (Evidence waits for it).
  const [contentTried, setContentTried] = useState(false);
  useEffect(() => {
    if (!(details || machineOpen || scanOpen || evidenceOf || evidenceList) || !available) return;
    let current = true;
    const after = Object.entries(contentRead.current).map(([edge, n]) => `${edge}:${n}`).join(",");
    void fetch(`api/runs/${encodeURIComponent(run.name)}/content${after ? `?after=${encodeURIComponent(after)}` : ""}`)
      .then((r) => (r.ok ? r.json() : null))
      .then(async (served: { key: string | null; items: unknown[]; read?: Record<string, number> } | null) => {
        if (!served) return;
        const more = await checkKept(served);
        if (!current) return;
        contentRead.current = served.read ?? {};
        setKept((old) => mergeKept(old, more));
        setContentTried(true);
      })
      .catch(() => setContentTried(true)); // keep what was already checked
    return () => {
      current = false;
    };
  }, [details, machineOpen, scanOpen, evidenceOf, evidenceList, available, run]);
  // What the agent did on the machine, when the run was watched.
  const machine = useMemo(() => (verified
    ? machineView(verified.blocks, (verified.report?.signals ?? []) as never, kept.values)
    : null), [verified, kept]);
  const brief = useMemo(() => (analysis ? runBrief(analysis.nodes, machine) : []), [analysis, machine]);
  useEffect(() => {
    setReviews(null);
    setReviewFilter("all");
    if (!served) return;
    let current = true;
    void loadReviews(run.name).then((found) => current && setReviews(found));
    return () => {
      current = false;
    };
  }, [served, run.name]);
  const keyOfIncident = (i: Incident) => i.block ?? "run";
  const shownIncidents = useMemo(() => (analysis && reviews
    ? analysis.incidents.filter((i) => keepsReview(keyOfIncident(i), reviews, reviewFilter))
    : analysis?.incidents ?? []), [analysis, reviews, reviewFilter]);
  const onReviewed = (on: string, review: Review | null) => setReviews((old) => {
    const next = { ...(old ?? {}) };
    if (review) next[on] = review;
    else delete next[on];
    return next;
  });
  const context = useMemo((): Context | null => {
    if (!verified) return null;
    const blocks = new Map<string, Block>(verified.digests.map((d, i) => [d, verified.blocks[i] as Block]));
    return {
      kept: details ? kept : NOTHING_KEPT,
      available,
      byDigest: blocks,
      askedBy: askedBy(verified.digests, verified.blocks),
      modelEdge: verified.blocks.some((b) => b.edge === "model-gateway"),
      task: details ? names.task : null,
      named,
      logs: details ? logs : undefined,
      guidance,
      rules: ruled?.rules,
      added,
    };
  }, [verified, kept, details, available, names.task, named, logs, guidance, ruled, added]);
  const evidence = useMemo(() => {
    if (!evidenceOf || !analysis) return null;
    const found = actionOf(analysis.nodes, evidenceOf.digest, evidenceOf.index);
    // The task as checked against the contract's commitment (shown with Details or not).
    return found ? evidenceFor(analysis.nodes, kept.values, found.model, found.index, names.task ?? null) : null;
  }, [evidenceOf, analysis, kept, names.task]);
  // The step list with each held action right after the model call that asked
  // for it: where the action's own block comes once it is approved.
  const rows = useMemo((): Row[] => (analysis ? stepRows(analysis.nodes, asks, ways) : []), [analysis, asks, ways]);
  const attention = useMemo(() => rows.filter((r) => !("node" in r)).map(rowKey), [rows]);
  // Steps as shown: each row's text, and a sequence that repeats three times or
  // more in a row folded into one line until opened; not while the run is live,
  // so its latest steps stay in view as they come.
  const stepText = (r: Row) => "node" in r
    ? (details && context ? summary(r.node.block, context) : null) ?? describe(r.node.block, blocks) : "";
  const [openGroups, setOpenGroups] = useState<ReadonlySet<string>>(new Set());
  // Searching the steps, and which kind they show: the list view's rules.
  const [stepQuery, setStepQuery] = useState("");
  const [stepFilter, setStepFilter] = useState<Filter>("all");
  const stepSearching = stepFilter !== "all" || Boolean(stepQuery.trim());
  const stepWords = (r: Row) => ("node" in r
    ? `${r.node.block.edge} ${r.node.block.kind.replaceAll("_", " ")} ${String(r.node.block.body?.tool ?? "")} ${
      stepText(r)} ${r.node.reasons.map((x) => x.name).join(" ")}`
    : "ask" in r ? `approve ${r.ask.tool} ${r.ask.agent ?? ""}` : `choose a way ${r.ways.paths.map((w) => w.title).join(" ")}`);
  const stepCounts = useMemo(() => {
    const c = Object.fromEntries(FILTERS.map((f) => [f, 0])) as Record<Filter, number>;
    for (const r of rows) for (const f of FILTERS) if (shows(stepItem(r), f, "", "", failedNode)) c[f] += 1;
    return c;
  }, [rows]);
  const stepItems = useMemo((): StepItem[] => {
    if (stepSearching) {
      return rows.filter((r) => shows(stepItem(r), stepFilter, stepQuery, stepWords(r), failedNode))
        .map((row) => ({ row, inGroup: false }));
    }
    const segments = analysis?.open ? rows.map((one) => ({ one }))
      : foldRepeats(rows, (r) => ("node" in r && !r.node.missing && !r.node.reasons.length
        ? `${r.node.block.edge}\u0000${stepText(r)}` : null),
        { maxPeriod: 8, min: 3, startsWell: (r) => "node" in r && r.node.block.kind === "model_call" });
    return segments.flatMap((s): StepItem[] => {
      if ("one" in s) return [{ row: s.one, inGroup: false }];
      const key = `group:${rowKey(s.repeat[0]?.[0] as Row)}`;
      const open = openGroups.has(key);
      return [{ group: key, runs: s.repeat, open },
              ...(open ? s.repeat.flat().map((row) => ({ row, inGroup: true })) : [])];
    });
  }, [rows, openGroups, details, context, blocks, analysis, stepSearching, stepFilter, stepQuery]); // eslint-disable-line react-hooks/exhaustive-deps -- stepText reads these
  // A step chosen inside a folded group (from the graph, the brief or a link) opens it.
  useEffect(() => {
    if (!selected) return;
    const closed = stepItems.find((i): i is Extract<StepItem, { group: string }> => "group" in i && !i.open
      && i.runs.some((run) => run.some((r) => rowKey(r) === selected)));
    if (closed) setOpenGroups((old) => new Set([...old, closed.group]));
  }, [selected, stepItems]);
  const selectedAsk = selected?.startsWith("ask:") ? asks.find((a) => `ask:${a.id}` === selected) ?? null : null;
  const selectedWays = selected?.startsWith("ways:") ? ways.find((w) => `ways:${w.id}` === selected) ?? null : null;
  // Ways just proposed open for choosing, unless the person is looking at something else.
  const shownWays = useRef<ReadonlySet<string>>(new Set());
  useEffect(() => {
    const fresh = ways.find((w) => !shownWays.current.has(w.id));
    shownWays.current = new Set(ways.map((w) => w.id));
    if (fresh && (selected === null || (selected.startsWith("ask:") && !selectedAsk))) setSelected(`ways:${fresh.id}`);
  }, [ways, selected, selectedAsk]);
  const [panelHeight, setPanelHeight] = usePanelHeight();
  // Replaying the run: the step it is at is the step chosen.
  const { order, at: replayAt, to: replayTo, playing, setPlaying, speed, setSpeed, faded } =
    useReplay(analysis, selected, setSelected, replaying);
  const withCmcp = analysis?.coverage.pinned.includes("cmcp") ?? false;
  useEffect(() => {
    if (analysis && !withCmcp && CMCP_TABS.includes(tab)) setTab("steps");
  }, [analysis, withCmcp, tab]);

  if (!analysis) {
    return (
      <p className="p-6 text-sm text-neutral-500" role="status">
        Verifying {run.name}: {run.blocks.length.toLocaleString()} blocks, checked here in this browser…
      </p>
    );
  }
  const node = selected ? byDigest.get(selected) ?? null : null;
  const blockMap = new Map((verified?.blocks ?? []).map((b, i) => [verified?.digests[i] ?? "", b]));
  const everything = rulesOpen ? runItems(verified?.blocks ?? [], blockMap, kept.values) : [];
  const nodeItems = served && node && !node.missing ? blockItems(node.block, blockMap, kept.values) : [];
  const agent = verified ? agentSection(commandOf(verified, context)) : null;
  return (
    <div className="flex h-full flex-col">
      <header className="border-b border-neutral-200 px-3 py-2 dark:border-neutral-800">
        <div className="flex items-start gap-3">
          <div className="min-w-0 flex-1">
            <RunTitle run={run} names={names} label={label} served={served}
                      outcome={outcomeOf(analysis.blocks)} />
            <OriginLine origin={origin} served={served} onTrusted={() => setRequestersAt((n) => n + 1)} />
          </div>
          <StatusBox status={analysis.status} coverage={analysis.coverage} onClick={() => setTab("incidents")} quiet={quiet} />
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <CoverageBar coverage={analysis.coverage} />
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            {machine && (
              <HeaderButton onClick={() => setMachineOpen(true)} testId="machine-open" label="What the agent did on this machine"
                title="What the agent did on this machine: the programs it ran, the files it used, where it connected">
                On this machine
              </HeaderButton>)}
            {served && (
              <HeaderButton onClick={() => setRulesOpen([runItem(runItems(verified?.blocks ?? [], blockMap, kept.values),
                                                                 context?.task ?? null)])}
                testId="run-rule-open" title="Make a rule of this whole run for the agent's next runs (controls.md)">
                Add to controls
              </HeaderButton>)}
            {order.length > 1 && (
              <HeaderButton onClick={() => {
                if (replaying) { setReplaying(false); setPlaying(false); return; }
                setReplaying(true); replayTo(0); setPlaying(true);
              }} testId="replay-open" label={replaying ? "Stop replaying" : "Replay the run"}
                title="Replay the run step by step, as the edges' clocks put them: the steps still to come faint">
                {replaying ? "Stop replay" : "▶ Replay"}
              </HeaderButton>)}
            {served && !run.finished && <AddRuleMenu run={run.name} />}
            {served && !run.finished && (
              <StopButton run={run.name} onSaid={(text, good) => (good ? setToast(text) : setAnswerProblem(text))} />)}
            {served && <RerunMenu run={run.name} finished={run.finished} open={rerunOpen} setOpen={setRerunOpen} />}
            {served && (
              <HeaderButton onClick={() => setWhatIfOpen(true)} testId="whatif-open-button"
                label="What if: try rules on this run"
                title="What if: which steps of this run rules you are thinking of would have refused (a simulation)">
                What if{whatIf ? ` (${whatIf.hits.length})` : ""}
              </HeaderButton>)}
            <HeaderButton onClick={() => {
              // The step selected now, if it is an action: straight to it; else the list of the run's actions.
              const action = selected && analysis ? actionOf(analysis.nodes, selected, 0) : null;
              setEvidenceList(true);
              setEvidenceOf(action ? { digest: action.model.digest, index: action.index } : null);
            }} testId="run-evidence-open" label="Evidence: what was in front of the model for each action"
              title="Evidence: for each action, what was in front of the model when it asked for it">
              Evidence
            </HeaderButton>
            <HeaderButton onClick={() => setScanOpen(true)} testId="scan-open" label="Scan the run"
              title="Scan the run: whether anything in it changed since it was recorded, and where, by two separate verifiers">
              Scan
            </HeaderButton>
            {served && <ExportMenu run={run} verified={analysis} />}
            {onCompare && (
              <HeaderButton onClick={onCompare} testId="compare-open"
                title="Compare this run with another: figures, contracts, tools, signals, and where they part">
                Compare
              </HeaderButton>)}
            <HeaderButton onClick={() => setAgentsOpen(true)} testId="agents-open" label="The run's agents"
              title="The run's agents: who each is, what each may do and must ask, and what each did">
              <svg viewBox="0 0 20 20" width="14" height="14" aria-hidden className="mr-1 inline fill-current">
                <circle cx="7" cy="6" r="3" /><circle cx="14" cy="7" r="2.5" />
                <path d="M1 17c0-3.3 2.7-6 6-6s6 2.7 6 6z" /><path d="M12.5 17c0-2.2-.8-4.1-2-5.4a5 5 0 0 1 8.5 5.4z" />
              </svg>
              Agents{related.length ? ` (${related.length + 1})` : ""}
            </HeaderButton>
            {served && <CopyLink />}
            <button onClick={() => setDetails((v) => !v)} aria-pressed={details} data-testid="details" role="switch" aria-checked={details}
              title="Show what each step did, from the signed record and the content kept with it (hover a step, or read the steps)"
              className="flex items-center gap-1.5 rounded-md border border-neutral-300 px-2 py-1 text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900">
              <span aria-hidden className={`relative inline-flex h-3.5 w-6 shrink-0 rounded-full transition-colors ${details ? "bg-violet-600" : "bg-neutral-300 dark:bg-neutral-700"}`}>
                <span className={`absolute top-0.5 h-2.5 w-2.5 rounded-full bg-white shadow transition-transform ${details ? "translate-x-3" : "translate-x-0.5"}`} />
              </span>
              Details
            </button>
          </div>
        </div>
      </header>
      <TrustBanner trust={analysis.trust} failed={analysis.status.state === "failed"}
                   tpm={tpmWords(analysis.tpm, approvers, requesters)} />
      <RunBrief figures={brief} onGo={(go) => {
        if ("step" in go) {
          setSelected(go.step);
          setTab("steps");
        } else if ("tab" in go) setTab(go.tab);
        else setMachineOpen(true);
      }} />
      {links}
      {replaying && order.length > 0 && (
        <ReplayBar order={order} at={replayAt} onAt={replayTo}
                   playing={playing} onPlaying={setPlaying} speed={speed} onSpeed={setSpeed}
                   onClose={() => { setReplaying(false); setPlaying(false); }} />)}
      {details && <DetailsNote kept={kept} available={available} />}
      {/* Clipped: when the panel takes most of the height, nothing of the graph
          (its corner controls) spills over the bar below. */}
      <div className="min-h-0 flex-1 overflow-hidden">
        {display === "graph" ? (
        <Graph analysis={analysis} selected={selected} highlight={tab === "incidents"} onSelect={setSelected}
               asks={asks} busy={busy} onAnswer={(a, allow, explore, restore) => void answer(a, allow, undefined, explore, undefined, undefined, restore)}
               ways={ways}
               fitKey={heartbeats ? "all" : "no-heartbeats"} onReady={onReady} faded={faded} marked={marked}
               onHover={(digest, x, y) => setHovered(details && digest ? { digest, x, y } : null)}
               corner={<ViewSwitch current="graph" onSwitch={setDisplay} />} />
        ) : display === "list" ? (
        <RunList analysis={analysis} selected={selected} highlight={tab === "incidents"} onSelect={setSelected}
                 asks={asks} busy={busy} onAnswer={(a, allow, explore, restore) => void answer(a, allow, undefined, explore, undefined, undefined, restore)}
                 ways={ways} follow={!run.finished && !replaying} faded={faded} marked={marked}
                 runActions={served && !run.finished ? (
                   <>
                     <StopButton run={run.name} compact onSaid={(text, good) => (good ? setToast(text) : setAnswerProblem(text))} />
                     <button type="button" data-testid="list-ask-rerun"
                             onClick={(e) => { e.stopPropagation(); setRerunOpen(true); }}
                             className="rounded-md px-2 py-1 text-sm underline decoration-dotted">Re-run…</button>
                   </>) : undefined}
                 textOf={details && context ? (n) => summary(n.block, context) ?? describe(n.block, blocks) : undefined}
                 onHover={(digest, x, y) => setHovered(details && digest ? { digest, x, y } : null)}
                 corner={<ViewSwitch current="list" onSwitch={setDisplay} />} />
        ) : (
        <Timeline analysis={analysis} selected={selected} onSelect={setSelected} asks={asks} ways={ways}
                  follow={!run.finished && !replaying} faded={faded}
                  corner={<ViewSwitch current="timeline" onSwitch={setDisplay} />} />
        )}
      </div>
      <div className="flex shrink-0 items-stretch border-t border-neutral-200 bg-neutral-100 dark:border-neutral-800 dark:bg-neutral-900">
        <Divider height={panelHeight} setHeight={setPanelHeight} />
      </div>
      <div className="flex shrink-0" style={{ height: panelHeight }} data-testid="panel">
        <section className="flex min-w-0 flex-[3] flex-col border-r border-neutral-200 dark:border-neutral-800">
          {/* One line on every tab; it scrolls sideways rather than wrap. */}
          <div className="flex items-center border-b border-neutral-200 dark:border-neutral-800">
          <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto whitespace-nowrap px-2 text-xs"
               role="tablist" ref={setTabRow} data-more={more || undefined} style={fadeAt(more)}>
            <TabButton id="steps" tab={tab} setTab={setTab}
              title="In signed-link order: signed links fix the order; steps they leave unordered follow the edges' clocks">
              Steps ({analysis.nodes.length}){asks.length + ways.length ? <span className="ml-1 rounded bg-amber-500 px-1 text-white">{asks.length + ways.length} waiting</span> : null}
            </TabButton>
            <TabButton id="incidents" tab={tab} setTab={setTab}>Incidents ({analysis.incidents.length})</TabButton>
            <TabButton id="contract" tab={tab} setTab={setTab}>Contract</TabButton>
            {withCmcp && (
              <>
                <TabButton id="policies" tab={tab} setTab={setTab}>Policies</TabButton>
                <TabButton id="catalog" tab={tab} setTab={setTab}>Catalog</TabButton>
                <TabButton id="audit" tab={tab} setTab={setTab}>cMCP audit</TabButton>
                <TabButton id="manifest" tab={tab} setTab={setTab}>Manifest</TabButton>
              </>
            )}
          </div>
          </div>
          {(tab === "steps" || tab === "incidents") && (
            <div className="flex flex-wrap items-center gap-2 border-b border-neutral-100 px-3 py-0.5 text-xs text-neutral-500 dark:border-neutral-900">
              {tab === "steps" ? (
                <>
                  <span className="hidden shrink-0 xl:inline" title="Steps are listed in the order their signed links fix">in signed-link order</span>
                  <input type="search" value={stepQuery} onChange={(e) => setStepQuery(e.target.value)}
                         placeholder="Search the steps" aria-label="Search the steps" data-testid="steps-search"
                         className="min-w-0 flex-1 rounded border border-neutral-300 bg-transparent px-1.5 py-0.5 text-xs text-neutral-900 dark:border-neutral-700 dark:text-neutral-100" />
                  <select value={stepFilter} onChange={(e) => setStepFilter(e.target.value as Filter)}
                          aria-label="Which steps" data-testid="steps-filter"
                          className="rounded border border-neutral-300 bg-transparent px-1 py-0.5 text-xs dark:border-neutral-700">
                    {FILTERS.map((f) => (
                      <option key={f} value={f} disabled={f !== "all" && stepCounts[f] === 0}>
                        {FILTER_WORD[f]} ({stepCounts[f]})</option>))}
                  </select>
                  {stepSearching && (
                    <span className="shrink-0" data-testid="steps-found">{stepItems.length} shown</span>)}
                  <label className="shrink-0">
                    <input type="checkbox" checked={heartbeats} onChange={(e) => setHeartbeats(e.target.checked)} />{" "}
                    heartbeats
                  </label>
                </>
              ) : (
                <>
                  {reviews && analysis.incidents.length > 0 && (
                    <ReviewFilters counts={reviewCounts(analysis.incidents.map(keyOfIncident), reviews)}
                                   filter={reviewFilter} setFilter={setReviewFilter} />
                  )}
                  <span className="ml-auto"><ExportButton run={run} verified={analysis} /></span>
                </>
              )}
            </div>
          )}
          <div className="min-h-0 flex-1" role="tabpanel">
            {tab === "contract" ? (
              <ContractPanel run={run} verified={analysis} task={names.task} />
            ) : tab === "manifest" ? (
              <ManifestPanel view={manifest} served={served} />
            ) : tab === "audit" ? (
              <AuditPanel view={audit} served={served} finished={run.finished} onSelect={setSelected} />
            ) : tab === "catalog" ? (
              <CatalogPanel view={catalog} verified={analysis} served={served} />
            ) : tab === "policies" ? (
              <PoliciesPanel view={policies} verified={analysis} served={served} onSelect={setSelected} />
            ) : tab === "steps" ? (
              <VirtualList testId="steps" items={stepItems} selected={selected} keyOf={stepKey}
                follow={Boolean(analysis.open)} attention={attention}
                render={(item) => "group" in item ? (
                  <GroupRow runs={item.runs} open={item.open} text={stepText}
                    onToggle={() => setOpenGroups((old) => {
                      const next = new Set(old);
                      if (next.has(item.group)) next.delete(item.group); else next.add(item.group);
                      return next;
                    })} />
                ) : ((r: Row, inGroup: boolean) => "ask" in r ? (
                  <AskRow ask={r.ask} left={left(r.ask)} busy={busy.has(r.ask.id)} selected={selected === rowKey(r)}
                    onSelect={setSelected} onAnswer={(allow, explore, restore) =>
                      void answer(r.ask, allow, undefined, explore, undefined, undefined, restore)} />
                ) : "ways" in r ? (
                  <WaysRow ways={r.ways} left={left(r.ways)} busy={busy.has(r.ways.id)} selected={selected === rowKey(r)}
                    onSelect={setSelected} onDecline={() => void choose(r.ways, null)} />
                ) : (
                  <StepRow node={r.node} selected={selected === r.node.digest} onSelect={setSelected}
                    text={stepText(r)} inGroup={inGroup}
                    onHover={(x, y) => setHovered(details ? { digest: r.node.digest, x, y } : null)}
                    onLeave={() => setHovered(null)} start={runStart} review={reviews?.[r.node.digest]}
                    would={marked.has(r.node.digest)} />
                ))(item.row, item.inGroup)} />
            ) : analysis.incidents.length && !shownIncidents.length ? (
              <p className="p-3 text-xs text-neutral-500" data-testid="incidents">
                None here. <button type="button" className="underline" onClick={() => setReviewFilter("all")}>Show all</button>
              </p>
            ) : analysis.incidents.length ? (
              <VirtualList testId="incidents" items={shownIncidents} selected={selected}
                keyOf={(i) => i.block ?? "run"}
                render={(i) => <IncidentRow incident={i} node={i.block ? byDigest.get(i.block) : undefined}
                                            selected={selected === i.block} onSelect={setSelected}
                                            review={reviews?.[keyOfIncident(i)]} />} />
            ) : (
              <p className="p-3 text-xs text-neutral-500" data-testid="incidents">
                No signals fired, no action was refused, and the record has no problems.
              </p>
            )}
          </div>
          {analysis.open && run.finished && tab === "steps" && (
            <p className="border-t border-neutral-200 px-3 py-1 text-xs text-red-700 dark:border-neutral-800 dark:text-red-400">
              No run_end: the record stops after the last step.
            </p>
          )}
        </section>
        <section className="min-w-0 flex-[2] overflow-y-auto p-3 text-xs" aria-label="Block">
          {answerProblem && (
            <p className="mb-2 text-red-700 dark:text-red-400" data-testid="answer-problem">{answerProblem}</p>
          )}
          {selectedWays ? <WaysDetail ways={selectedWays} left={left(selectedWays)} busy={busy.has(selectedWays.id)}
                                      onChoose={(path) => void choose(selectedWays, path)} />
            : selectedAsk && askKind(selectedAsk) === "question" ? <QuestionDetail key={selectedAsk.id} ask={selectedAsk}
                                    left={left(selectedAsk)} busy={busy.has(selectedAsk.id)}
                                    onAnswer={(input) => void answering(selectedAsk.id,
                                      answerQuestion(run.name, selectedAsk.id, input),
                                      input === null ? "Declined the question"
                                        : selectedAsk.schema ? `Answered ${selectedAsk.tool}` : "Answered the agent")} />
            : selectedAsk && askKind(selectedAsk) === "held" ? <HeldDetail ask={selectedAsk} left={left(selectedAsk)} busy={busy.has(selectedAsk.id)}
                                    onAnswer={(allow) => void answer(selectedAsk, allow)} />
            : selectedAsk && askKind(selectedAsk) === "authority" ? <UseDetail ask={selectedAsk} left={left(selectedAsk)} busy={busy.has(selectedAsk.id)}
                                    onAnswer={(allow, restore) => void answer(selectedAsk, allow, undefined, false, undefined, undefined, restore)} />
            : selectedAsk && askKind(selectedAsk) === "secret" ? <SecretDetail ask={selectedAsk} left={left(selectedAsk)} busy={busy.has(selectedAsk.id)}
                                    onAnswer={(allow) => void answer(selectedAsk, allow)} />
            : selectedAsk && askKind(selectedAsk) === "handover" ? <HandOffDetail key={selectedAsk.id} ask={selectedAsk} left={left(selectedAsk)} busy={busy.has(selectedAsk.id)}
                                    onAnswer={(allow, handover, keep) => void answer(selectedAsk, allow, undefined, false, handover, keep)} />
            : selectedAsk ? <AskDetail ask={selectedAsk} left={left(selectedAsk)} busy={busy.has(selectedAsk.id)}
                                    onAnswer={(allow, remember, explore, again) =>
                                      void answer(selectedAsk, allow, remember, explore, undefined, undefined, false, again)} />
            : node ? <>
                {nodeItems.length > 0 && (
                  <button onClick={() => setRulesOpen(nodeItems)} data-testid="rule-open"
                    title="Make a rule of this for the agent's next runs: restrict it, or prefer it (controls.md)"
                    className="mb-2 rounded border border-neutral-300 px-2 py-0.5 dark:border-neutral-700">
                    Add to controls…</button>)}
                <EvidenceButtons node={node} onOpen={(index) => setEvidenceOf({ digest: node.digest, index })} />
                <Detail node={node} context={details ? context : null} />
                {reviews && <ReviewBox key={node.digest} run={run.name} on={node.digest} review={reviews[node.digest]}
                                       onSaved={onReviewed} />}
              </>
            : <>
                <Findings run={run} verified={analysis} />
                {reviews && analysis.incidents.some((i) => i.block === null) && (
                  <ReviewBox key="run" run={run.name} on="run" review={reviews.run} onSaved={onReviewed} />)}
              </>}
        </section>
      </div>
      {machineOpen && machine && <MachinePanel view={machine} onClose={() => setMachineOpen(false)}
                                               onRule={served ? setRulesOpen : undefined} />}
      {rulesOpen && <RulePicker items={rulesOpen} runItems={everything} agent={agent}
                                onClose={() => setRulesOpen(null)} />}
      {(evidence || (evidenceList && !evidenceOf)) && (
        <EvidencePanel evidence={evidenceOf ? evidence : null} chosen={selected} onGo={setSelected}
                       reading={available && !contentTried}
                       actions={evidenceList && analysis ? actionsOf(analysis.nodes, kept.values) : undefined}
                       onPick={(a) => setEvidenceOf({ digest: a.digest, index: a.index })}
                       onBack={evidenceList ? () => setEvidenceOf(null) : undefined}
                       onClose={() => { setEvidenceOf(null); setEvidenceList(false); }} />)}
      {whatIfOpen && (
        <WhatIf run={run.name} text={whatIfText} setText={setWhatIfText} result={whatIf} setResult={setWhatIf}
                onOpenStep={setSelected} onClose={() => setWhatIfOpen(false)} />)}
      {scanOpen && (
        <ScanReport run={run.name} scan={analysis.scan} served={served} origin={origin}
                    kept={available && kept.any ? { matched: kept.values.size, rejected: kept.rejected } : null}
                    digests={analysis.digests} onOpenStep={setSelected} onClose={() => setScanOpen(false)} />)}
      {agentsOpen && verified && (
        <AgentsPanel onClose={() => setAgentsOpen(false)} related={related} served={served}
          current={{ run: run.name, role: "this run", label, verified, contract: run.contract, catalog, policies,
                     manifest, guidance, command: commandOf(verified, context), controls: ruled }} />
      )}
      {toast && (
        <div role="status" data-testid="toast"
             className="fixed bottom-4 right-4 z-50 rounded-lg bg-neutral-900 px-4 py-2 text-sm text-white shadow-lg dark:bg-neutral-100 dark:text-neutral-900">
          {toast}
        </div>
      )}
      {hovered && context && byDigest.get(hovered.digest) && !byDigest.get(hovered.digest)?.missing && (
        <InfoBox at={hovered} node={byDigest.get(hovered.digest) as Node} context={context} />
      )}
    </div>
  );
}

const SOURCE_TAG: Record<string, [string, string]> = {
  signed: ["signed", "Read from the signed block"],
  kept: ["matches record", "Kept content whose commitment this page recomputed and found equal to the signed one"],
  derived: ["derived", "Computed from signed facts by the rule the text states"],
  claim: ["in signed claim", "Read from cMCP's TRACE claim, whose signature this page checked"],
  local: ["local, not signed", "Kept in the run directory by the wrapper (an edge's own log); nothing in the record covers it"],
};

function LineRow({ line }: { line: Line }) {
  const [tag, why] = line.source ? (SOURCE_TAG[line.source] as [string, string]) : ["", ""];
  return (
    <div className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-2 py-0.5">
      <span className="text-neutral-500">{line.label}</span>
      <span className={`min-w-0 ${line.source ? "" : "italic text-neutral-500"}`}>
        <span className="whitespace-pre-wrap [overflow-wrap:anywhere]"><Hashes text={line.value} /></span>
        {line.source && (
          <span title={why} className={`ml-1 whitespace-nowrap rounded px-1 text-[10px] ${line.source === "kept"
            ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-900 dark:text-emerald-200"
            : line.source === "derived" ? "bg-violet-100 text-violet-800 dark:bg-violet-900 dark:text-violet-200"
            : "bg-neutral-200 text-neutral-700 dark:bg-neutral-800 dark:text-neutral-300"}`}>{tag}</span>
        )}
      </span>
    </div>
  );
}

const HASH = /((?:hmac-)?sha(?:256|384):[0-9a-f]{64,96})/;

/** *text* with each full digest shortened to its start: the whole digest on
 * hover, and copied on a click. */
export function Hashes({ text }: { text: string }) {
  const parts = text.split(HASH);
  if (parts.length === 1) return <>{text}</>;
  return (
    <>
      {parts.map((part, i) => (i % 2 === 0 ? part : <ShortHash key={i} hash={part} />))}
    </>
  );
}

function ShortHash({ hash }: { hash: string }) {
  const [copied, setCopied] = useState(false);
  const cut = hash.indexOf(":") + 1;
  return (
    <button type="button" data-hash={hash} title={copied ? "Copied" : `${hash} (click to copy)`}
            onClick={() => void navigator.clipboard?.writeText(hash).then(() => setCopied(true), () => undefined)}
            className="rounded bg-neutral-100 px-1 font-mono text-[11px] hover:bg-violet-100 dark:bg-neutral-800 dark:hover:bg-violet-900">
      {hash.slice(0, cut + 10)}…
    </button>
  );
}

/** A short summary by the pointer; choosing the block shows everything in the side panel. */
export function InfoBox({ at, node, context, agent }: {
  at: { x: number; y: number }; node: Node; context: Context;
  /** In a group, the agent whose run the block is from. */
  agent?: string;
}) {
  const width = 320;
  const left = Math.min(at.x + 16, window.innerWidth - width - 8);
  const top = Math.min(at.y + 16, window.innerHeight - 90);
  return (
    <div role="tooltip" data-testid="info-box" style={{ left, top, width }}
      className="pointer-events-none fixed z-50 rounded border border-neutral-300 bg-white px-3 py-2 text-xs shadow-lg dark:border-neutral-700 dark:bg-neutral-900">
      <div className="font-semibold">{agent ? `${agent}: ` : ""}{node.block.kind} · {node.block.edge} #{node.block.seq}</div>
      <div className="line-clamp-2 [overflow-wrap:anywhere]">{summary(node.block, context) ?? describe(node.block)}</div>
      <div className="mt-0.5 text-neutral-500">Click for everything it did</div>
    </div>
  );
}

const PANEL_KEY = "agentrust.panelHeight";
const TRUST_KEY = "agentrust.trustWhy";
const PANEL_DEFAULT = 288;
/** The panel can be dragged down to nothing: its divider stays, just above the bottom. */
const PANEL_MIN = 0;

/** The height of the panel below the graph, as this viewer last left it. Kept in
 * this browser only; without storage it starts at the default. */
export function usePanelHeight(): [number, (height: number) => void] {
  const [height, setHeight] = useState(() => {
    try {
      const kept = localStorage.getItem(PANEL_KEY);
      const saved = kept === null || kept === "" ? NaN : Number(kept);
      return Number.isFinite(saved) && saved >= PANEL_MIN ? saved : PANEL_DEFAULT;
    } catch {
      return PANEL_DEFAULT;
    }
  });
  // Saved once the height settles, not on every step of a drag.
  useEffect(() => {
    const timer = setTimeout(() => {
      try {
        localStorage.setItem(PANEL_KEY, String(height));
      } catch {
        // storage unavailable: the height lasts for this page only
      }
    }, 300);
    return () => clearTimeout(timer);
  }, [height]);
  return [height, setHeight];
}

/** Share the height in one click: most to the graph, half each, or most to the panel. */
const FIGURE_TONE: Record<Figure["tone"], string> = {
  plain: "text-neutral-800 dark:text-neutral-200",
  warn: "text-amber-800 dark:text-amber-300",
  bad: "font-semibold text-red-700 dark:text-red-400",
};

/** The run in a line: each figure from the record, each leading to where it comes from. */
function RunBrief({ figures, onGo }: { figures: readonly Figure[]; onGo: (go: Go) => void }) {
  if (!figures.length) return null;
  return (
    <section aria-label="The run in brief" data-testid="brief"
             className="flex flex-wrap items-baseline gap-x-1 gap-y-0.5 border-b border-neutral-200 px-3 py-1 text-xs dark:border-neutral-800">
      <span className="mr-1 font-semibold text-neutral-600 dark:text-neutral-400">In brief</span>
      {figures.map((f, i) => (
        <span key={f.key} className="flex items-baseline">
          {i > 0 && <span aria-hidden className="mr-1 text-neutral-400">·</span>}
          {f.go ? (
            <button type="button" onClick={() => f.go && onGo(f.go)} title={f.title} data-testid={`brief-${f.key}`}
                    className={`rounded hover:underline ${FIGURE_TONE[f.tone]}`}>{f.text}</button>
          ) : (
            <span title={f.title} data-testid={`brief-${f.key}`} className={FIGURE_TONE[f.tone]}>{f.text}</span>
          )}
        </span>
      ))}
    </section>
  );
}

/** Drag to share the height between the graph and the panel. */
export function Divider({ height, setHeight }: { height: number; setHeight: (height: number) => void }) {
  const clamp = (value: number) => Math.round(Math.min(Math.max(value, PANEL_MIN), window.innerHeight - 200));
  return (
    <div role="separator" aria-orientation="horizontal" aria-label="Resize the panel" tabIndex={0}
      aria-valuenow={height} data-testid="divider" title="Drag to resize (or the arrow keys)"
      className="group flex h-5 min-w-0 flex-1 cursor-row-resize touch-none items-center justify-center"
      onPointerDown={(e) => {
        const start = e.clientY;
        const from = height;
        const target = e.currentTarget;
        target.setPointerCapture(e.pointerId);
        const move = (m: PointerEvent) => setHeight(clamp(from + (start - m.clientY)));
        const up = () => {
          target.removeEventListener("pointermove", move);
          target.removeEventListener("pointerup", up);
          target.removeEventListener("pointercancel", up);
        };
        target.addEventListener("pointermove", move);
        target.addEventListener("pointerup", up);
        target.addEventListener("pointercancel", up);
      }}
      onKeyDown={(e) => {
        if (e.key === "ArrowUp") setHeight(clamp(height + 24));
        if (e.key === "ArrowDown") setHeight(clamp(height - 24));
      }}>
      <span aria-hidden data-testid="divider-grip"
            className="block h-1 w-12 rounded-full bg-neutral-400 group-hover:bg-neutral-600 group-active:bg-neutral-700 dark:bg-neutral-600 dark:group-hover:bg-neutral-400 dark:group-active:bg-neutral-300" />
    </div>
  );
}

/** The run's outcome, as its signed run_end states it. */
export function outcomeOf(blocks: readonly Block[]): string | null {
  const end = blocks.find((b) => b.kind === "run_end");
  const outcome = (end?.body as { outcome?: unknown } | undefined)?.outcome;
  return end ? (typeof outcome === "string" ? outcome : "unknown") : null;
}

/** The run's title and where it comes from, with the directory name; when
 * served, a rename that sets the owner's label (never the signed record). */
/** Who started the run, under its title: and, for a requester not yet trusted, a
 * way to trust it (a run made up elsewhere would be signed by such a key too). */
function OriginLine({ origin, served, onTrusted }: { origin: Origin | null; served: boolean; onTrusted: () => void }) {
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  if (!origin) return null;
  const tone = origin.kind === "you" || origin.kind === "trusted" ? "text-emerald-700 dark:text-emerald-400"
    : "text-amber-800 dark:text-amber-300";
  return (
    <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px]" data-testid="run-origin" data-kind={origin.kind}>
      <span className={tone}>{originWords(origin)}</span>
      {origin.kind === "untrusted" && served && origin.key && !naming && (
        <button type="button" onClick={() => setNaming(true)} data-testid="origin-trust"
                className="text-violet-700 underline decoration-dotted dark:text-violet-300">Trust this requester…</button>)}
      {naming && origin.key && (
        <span className="flex items-center gap-1">
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} placeholder="who it is"
                 aria-label="The requester's name" data-testid="origin-name"
                 className="rounded border border-neutral-300 bg-transparent px-1 dark:border-neutral-700" />
          <button type="button" disabled={!name.trim()} data-testid="origin-trust-send"
                  onClick={() => void trustRequester(origin.key as Record<string, unknown>, name).then((no) => {
                    setProblem(no);
                    if (!no) { setNaming(false); onTrusted(); }
                  })}
                  className="rounded bg-violet-700 px-2 text-white disabled:opacity-40">Trust</button>
          <button type="button" onClick={() => setNaming(false)} className="text-neutral-500">Cancel</button>
        </span>)}
      {problem && <span className="text-red-700 dark:text-red-400">{problem}</span>}
    </div>
  );
}

function RunTitle({ run, names, label, served, outcome }: {
  run: RunData; names: Names; label: string | null; served: boolean; outcome: string | null;
}) {
  const [draft, setDraft] = useState<string | null>(null); // null: not editing
  const [problem, setProblem] = useState<string | null>(null);
  const title = titleOf(names, label);
  const recorded = titleOf(names, null);
  const source = label ? "your label, not part of the record"
    : names.signed ? "signed in the contract"
    : title ? "task and command, matching the record" : null;
  async function save(text: string) {
    try {
      const r = await fetch(`api/runs/${encodeURIComponent(run.name)}/label`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ label: text.trim() || null }),
      });
      if (!r.ok) throw new Error(((await r.json().catch(() => ({}))) as { error?: string }).error ?? `HTTP ${r.status}`);
      setDraft(null);
      setProblem(null);
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e));
    }
  }
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-2">
        {draft === null ? (
          <h2 className="truncate text-base font-semibold" data-testid="title" title={title ?? run.name}>
            {title ?? <span className="font-mono font-normal">{run.name}</span>}
          </h2>
        ) : (
          <form className="flex min-w-0 flex-1 items-center gap-1" onSubmit={(e) => {
            e.preventDefault();
            void save(draft);
          }}>
            <input autoFocus value={draft} maxLength={200} onChange={(e) => setDraft(e.target.value)}
                   onKeyDown={(e) => e.key === "Escape" && (setDraft(null), setProblem(null))}
                   aria-label="Label for this run (empty to remove)" data-testid="rename-input"
                   className="min-w-0 flex-1 rounded border border-neutral-300 bg-transparent px-1 text-sm dark:border-neutral-700" />
            <button type="submit" className="rounded border border-neutral-300 px-1.5 text-xs dark:border-neutral-700">Save</button>
            <button type="button" onClick={() => (setDraft(null), setProblem(null))}
                    className="px-1 text-xs text-neutral-500">Cancel</button>
          </form>
        )}
        <OutcomeChip outcome={outcome} />
        {served && draft === null && (
          <button onClick={() => setDraft(label ?? title ?? "")} data-testid="rename" aria-label="Rename"
                  title="Give this run a label of your own. It is kept beside the run, never in its record."
                  className="shrink-0 rounded p-0.5 text-neutral-400 hover:bg-neutral-100 hover:text-neutral-800 dark:hover:bg-neutral-800 dark:hover:text-neutral-200">
            <svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8"
                 strokeLinecap="round" strokeLinejoin="round" aria-hidden>
              <path d="M13.5 3.5l3 3L7 16H4v-3z" /><path d="M11.5 5.5l3 3" />
            </svg>
          </button>
        )}
      </div>
      <div className="truncate text-[10px] text-neutral-500" data-testid="title-source">
        {source && <>{source}{label && recorded ? ` · record: ${recorded}` : ""} · </>}
        <span className="font-mono">{run.name}</span>
      </div>
      {problem && <p className="text-xs text-red-700 dark:text-red-400">{problem}</p>}
    </div>
  );
}

function OutcomeChip({ outcome }: { outcome: string | null }) {
  const ok = outcome === "completed";
  return (
    <span data-testid="outcome" title="As the run's signed run_end states it"
      className={`shrink-0 rounded px-1.5 text-xs font-semibold ${outcome === null
        ? "bg-neutral-200 text-neutral-700 dark:bg-neutral-800 dark:text-neutral-300"
        : ok ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
        : "bg-red-700 text-white"}`}>
      {outcome === null ? "running, no run_end yet" : `run ${outcome}`}
    </span>
  );
}

/** What the edges said protected the run: signed statements, labelled as the
 * edges' own claims, never upgraded into a verdict. */
export function trustText(trust: Trust): { headline: string; explain: string } {
  const quick = trust.tier === "quick";
  const headline = trust.notAttested
    ? "Not hardware-attested"
    : "Hardware attestation asserted by every edge (not checked here)";
  const explain = quick
    ? "Quick tier: each edge's signing key was made on this machine for this run, so the record " +
      "shows what the edges signed, not that the machine was what it claimed."
    : `${trust.tier} tier: what each edge states below is its own claim, in a block it signed.`;
  return { headline, explain };
}

function edgeClaim(e: Trust["edges"][number]): string {
  if (!e.attestation.length) return "did not state";
  return e.attestation.join(", then ") + (e.devMode ? " (development mode)" : "");
}

function TrustBanner({ trust, failed, tpm }: { trust: Trust; failed: boolean; tpm: TpmWords | null }) {
  const { headline, explain } = trustText(trust);
  const [why, setWhy] = useState(() => {
    try {
      return localStorage.getItem(TRUST_KEY) === "open";
    } catch {
      return false;
    }
  });
  const toggle = () => {
    setWhy((open) => {
      try {
        localStorage.setItem(TRUST_KEY, open ? "closed" : "open");
      } catch {
        // for this page only
      }
      return !open;
    });
  };
  return (
    <div data-testid="trust" data-attested={trust.notAttested ? "no" : "asserted"}
      className={`flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-neutral-200 px-3 py-1 text-xs dark:border-neutral-800 ${
        trust.notAttested ? "bg-amber-50 text-amber-950 dark:bg-amber-950 dark:text-amber-100"
                          : "bg-neutral-50 text-neutral-800 dark:bg-neutral-900 dark:text-neutral-200"}`}>
      {tpm ? (
        <span data-testid="trust-tpm" data-state={tpm.state} title={tpm.detail}
              className={`font-semibold ${tpm.state === "attested" ? "text-emerald-800 dark:text-emerald-300"
                : "text-red-700 dark:text-red-400"}`}>
          {tpm.headline} <span className="font-normal">({tpm.detail})</span>
        </span>
      ) : <span className="font-semibold">{headline}</span>}
      {trust.edges.map((e) => (
        <span key={e.edge} title="What this edge stated in its signed blocks (labelled asserted)">
          {e.edge}: <span className={e.attestation.length ? "" : "italic"}>{edgeClaim(e)}</span>
        </span>
      ))}
      <button type="button" onClick={toggle} aria-expanded={why} data-testid="trust-why"
              className="ml-auto underline decoration-dotted opacity-80 hover:opacity-100">{why ? "Hide why" : "Why?"}</button>
      {why && (
        <span className="w-full text-[11px] opacity-80" data-testid="trust-explain">
          {explain}{failed ? " These statements come from a record that failed verification." : ""}
        </span>
      )}
    </div>
  );
}

export function DetailsNote({ kept, available }: { kept: Kept; available: boolean }) {
  const text = !available
    ? "Details: opened from a file, so only the signed record is shown; content is kept in the run directory, for its owner."
    : !kept.any
    ? "Details: this run kept no content (it ran with --no-content, or before content was kept); only the signed record is shown."
    : `Details: ${kept.values.size} kept values match their signed commitments` +
      (kept.rejected ? `; ${kept.rejected} did not match and are not shown.` : ".");
  return (
    <p className="border-b border-neutral-200 bg-violet-50 px-3 py-1 text-xs text-violet-900 dark:border-neutral-800 dark:bg-violet-950 dark:text-violet-200"
       data-testid="details-note">
      {text} Hover over a block to see what it did.
    </p>
  );
}

function ManifestPanel({ view, served }: { view: ManifestView | null; served: boolean }) {
  if (!view) return <p className="p-3 text-xs text-neutral-500">Checking the manifest…</p>;
  const lines: Line[] = [
    view.stated.length
      ? { label: "cMCP bound", value: `${view.stated.join(", then ")} (it verified this manifest at startup)`, source: "signed" }
      : { label: "cMCP bound", value: "no Agent Manifest stated in this run's record", source: null },
    !served ? { label: "copy kept", value: "not available: opened from a file", source: null }
    : view.kept === null ? { label: "copy kept", value: "none for this run", source: null }
    : view.matches ? { label: "copy kept", value: `${view.kept}: the exact bytes cMCP bound`, source: "derived" }
    : { label: "copy kept", value: `${view.kept}: matches no manifest cMCP stated, so it is not shown`, source: "derived" },
  ];
  const m = view.read?.manifest;
  if (view.matches && !view.read) lines.push({ label: "manifest", value: view.why, source: null });
  if (view.read && m) {
    lines.push({ label: "format", value: view.read.format, source: "derived" });
    lines.push({ label: "signature", source: view.signature === "not checked here" ? null : "derived",
                 value: `${view.signature === "valid" ? "verifies here" : view.signature === "invalid" ? "DOES NOT VERIFY" : "not checked here"}: ${view.why}` +
                        (view.key ? ` (key ${view.key.keyId.slice(0, 16)}…)` : "") });
    for (const c of view.checks) lines.push({ label: c.label, source: "derived", value: `${c.ok ? "agrees" : "DOES NOT AGREE"}: ${c.detail}` });
  }
  const a = m?.artifacts ?? {};
  const rows: [string, unknown][] = m ? [
    ["manifest id", m.manifest_id], ["agent", m.agent_id], ["issuer", m.issuer], ["version", m.version],
    ["crypto profile", m.crypto_profile], ["issued", clock(m.issued_at)], ["expires", clock(m.expires_at)],
    ["system prompt", a.system_prompt?.hash], ["model", a.model_identity ? `${a.model_identity.version ?? ""} (${a.model_identity.deployment_type ?? ""})` : undefined],
    ["policy bundle", a.policy_bundle ? `${a.policy_bundle.hash} (${a.policy_bundle.policy_language}, ${a.policy_bundle.enforcement_mode})` : undefined],
    ["tool catalog", a.tool_manifest ? `${a.tool_manifest.catalog_hash}; dynamic registration ${a.tool_manifest.allow_dynamic_registration ? "allowed" : "not allowed"}; rug pull: ${a.tool_manifest.rug_pull_policy}` : undefined],
    ["delegation", Array.isArray(m.delegation_chain) ? (m.delegation_chain.length ? `${m.delegation_chain.length} links` : "none") : undefined],
    ["intent", m.intent ? JSON.stringify(m.intent) : undefined],
  ] : [];
  return (
    <div className="h-full overflow-y-auto p-3 text-xs" data-testid="manifest">
      <section className="mb-3">
        <h4 className="mb-1 font-semibold">Agent Manifest</h4>
        {lines.map((l, i) => <LineRow key={i} line={l} />)}
      </section>
      {m && (
        <section className="rounded border border-neutral-200 p-2 dark:border-neutral-800">
          <h4 className="mb-1 font-semibold">What it declares{view.signature === "valid" ? " (signed)" : " (signature not established)"}</h4>
          {rows.filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => (
            <LineRow key={k} line={{ label: k, value: String(v), source: view.signature === "valid" ? "derived" : null }} />
          ))}
        </section>
      )}
    </div>
  );
}

interface AuditView {
  sessions: Session[];
  stops: Stop[];
  claim: any;
  signature: "valid" | "invalid" | "unsupported" | null;
  checks: Check[];
  pairs: Map<string, string>;
}

function AuditPanel({ view, served, finished, onSelect }: {
  view: AuditView | null; served: boolean; finished: boolean; onSelect: (d: string) => void;
}) {
  if (!served) {
    return <p className="p-3 text-xs text-neutral-500" data-testid="audit">Not available: opened from a file. cMCP's audit chain is kept in the run directory.</p>;
  }
  if (!view) return <p className="p-3 text-xs text-neutral-500">Reading cMCP's audit chain…</p>;
  const last = view.sessions.at(-1);
  const claimed = view.claim ? view.sessions.find((s) => s.id === view.claim?.gateway?.session_id) : undefined;
  const guarded = guardLines(view.sessions, view.stops);
  const lines: Line[] = [];
  if (!view.sessions.length) {
    lines.push({ label: "audit chain", value: "none kept for this run", source: null });
  }
  if (view.claim) {
    lines.push({ label: "TRACE claim", source: "derived",
      value: view.signature === "valid" ? "signed by the key it names (cMCP's per-start key); checked here"
           : view.signature === "invalid" ? "its signature does not verify: nothing in it is established"
           : `cMCP version ${String(view.claim?.cmcp_version)}: its signature is not checked here` });
    for (const c of view.checks) {
      lines.push({ label: c.label, source: "derived", value: `${c.ok ? "agrees" : "DOES NOT AGREE"}: ${c.detail}` });
    }
  } else if (view.sessions.length) {
    lines.push(finished
      ? { label: "TRACE claim", source: null, value: `none: cMCP did not close its session. The chain is shown up to entry ${
          (last?.entries.length ?? 0) - 1}; its hash links are checked here, but nothing signs it as complete.` }
      : { label: "TRACE claim", source: null, value: "the run is live: cMCP signs its claim when the session closes, at the run's end" });
  }
  return (
    <div className="h-full overflow-y-auto p-3 text-xs" data-testid="audit">
      <section className="mb-3">
        <h4 className="mb-1 font-semibold">cMCP's own record</h4>
        {lines.map((l, i) => <LineRow key={i} line={l} />)}
      </section>
      {guarded.length > 0 && (
        <section className="mb-3" data-testid="audit-guard">
          <h4 className="mb-1 font-semibold">Commit Guard</h4>
          {guarded.map((l, i) => <LineRow key={i} line={l} />)}
        </section>)}
      {view.claim && claimFacts(view.claim).map((section) => (
        <section key={section.title} className="mb-3" data-testid={`claim-${section.title}`}>
          <h4 className="mb-1 font-semibold">
            {section.title}{view.signature === "valid" ? "" : " (the claim's signature did not verify: not established)"}
          </h4>
          {section.lines.map((l, i) => (
            <LineRow key={i} line={{ ...l, source: view.signature === "valid" ? "claim" : null }} />
          ))}
        </section>
      ))}
      {view.sessions.map((s) => (
        <section key={s.id} className="mb-3 rounded border border-neutral-200 p-2 dark:border-neutral-800">
          <h4 className="font-semibold">Session {s.id.slice(0, 8)}…{s === claimed ? " (closed, claimed)" : s.closed ? " (closed)"
            : s.entries.length === 1 && view.sessions.indexOf(s) > 0 && view.sessions[view.sessions.indexOf(s) - 1]?.closed
            ? " (opened by cMCP as the previous session closed; no calls)" : " (not closed)"}</h4>
          <LineRow line={{ label: "hash links", source: "derived",
            value: s.linked ? `all ${s.entries.length} entries recompute and link, from genesis` : "BROKEN: an entry does not recompute or link" }} />
          <ol className="mt-1">
            {s.entries.map((e) => {
              const v = e.value;
              const block = view.pairs.get(String(v.entry_hash));
              const mark = guardMark(v);
              return (
                <li key={String(v.entry_hash)} className="flex gap-2 py-0.5">
                  <span className="w-6 text-right text-neutral-500">{String(v.sequence_number)}</span>
                  <span className={e.hashOk ? "" : "text-red-700"}>{String(v.entry_type)}</span>
                  {v.tool_name && <span>{String(v.tool_name)}: {String(v.policy_decision)}</span>}
                  {v.entry_type === "tool_call" && <span className="text-neutral-500">policy {String(v.policy_rule_matched ?? "none")}</span>}
                  {mark && (
                    <span className={mark.kind === "refused" ? "text-red-700 dark:text-red-400" : "text-emerald-700 dark:text-emerald-400"}
                          title={`Commit Guard receipt from ${mark.issuer}`} data-testid="audit-guard-mark">guard: {mark.kind}</span>)}
                  <span className="text-neutral-500">{v.timestamp_utc ? clock(v.timestamp_utc) : ""}</span>
                  {block && (
                    <button className="text-violet-700 underline dark:text-violet-300" onClick={() => onSelect(block)}
                            title="Paired by order, tool, decision and policy (derived)">its block</button>
                  )}
                </li>
              );
            })}
          </ol>
        </section>
      ))}
    </div>
  );
}

function CatalogPanel({ view, verified, served }: { view: CatalogView | null; verified: Analysis; served: boolean }) {
  if (!view) return <p className="p-3 text-xs text-neutral-500">Checking the catalog…</p>;
  const calls = verified.blocks.filter((b) => b.edge === "cmcp" && b.kind === "tool_call");
  const usage = (tool: string) => {
    const mine = calls.filter((b) => b.body.tool === tool);
    if (!mine.length) return "not called";
    const by = new Map<string, number>();
    for (const b of mine) by.set(String(b.body.decision), (by.get(String(b.body.decision)) ?? 0) + 1);
    return [...by].map(([d, n]) => `${n} ${d}`).join(", ");
  };
  const listed = new Set(view.entries.map((e) => e.tool_name));
  const outside = [...new Set(calls.map((b) => String(b.body.tool)))].filter((t) => !listed.has(t));
  const keptLine: Line = !served
    ? { label: "copy kept", value: "not available: opened from a file", source: null }
    : view.kept === null
    ? { label: "copy kept", value: "none for this run", source: null }
    : view.matches
    ? { label: "copy kept", value: `${view.kept}: matches the catalog cMCP signed it loaded`, source: "derived" }
    : { label: "copy kept", value: `${view.kept}: matches no catalog cMCP stated, so it is not shown`, source: "derived" };
  return (
    <div className="h-full overflow-y-auto p-3 text-xs" data-testid="catalog">
      <section className="mb-3">
        <h4 className="mb-1 font-semibold">Tool catalog</h4>
        <LineRow line={view.stated.length
          ? { label: "cMCP loaded", value: view.stated.join(", then "), source: "signed" }
          : { label: "cMCP loaded", value: "not stated in this run's record", source: null }} />
        <LineRow line={keptLine} />
      </section>
      {view.entries.map((e) => {
        const server = (e.server ?? {}) as Record<string, any>;
        const plainHttp = typeof server.url === "string" && server.url.startsWith("http://");
        const pin = server.transport === "stdio"
          ? `binary ${String(server.binary_digest ?? "not pinned")}`
          : plainHttp
          ? "plain HTTP: no TLS, so nothing is pinned (the fingerprint field holds a placeholder)"
          : `${String(server.tls_fingerprint)}` +
            (server.rotation_mode ? ` (${String(server.rotation_mode)})` : "") +
            (Array.isArray(server.next_tls_fingerprints) && server.next_tls_fingerprints.length
              ? `; backup pins: ${server.next_tls_fingerprints.join(", ")}` : "");
        const rows: [string, string][] = [
          ["description", String(e.approved_definition?.description ?? "")],
          ["server", `${String(server.display_name)}: ${String(server.url ?? server.command ?? "")} (${String(server.transport)})`],
          ["identity", pin],
          ["data", `${String(e.compliance_domain)}, sensitivity ${String(e.sensitivity_level)}${e.requires_baa ? ", requires a BAA" : ""}`],
          ["definition", String(e.definition_hash)],
          ["approved", `by ${String(e.approved_by)} at ${String(e.added_at)}`],
        ];
        return (
          <div key={e.tool_name} className="mb-2 rounded border border-neutral-200 p-2 dark:border-neutral-800">
            <div className="font-semibold">{e.tool_name}</div>
            {rows.map(([label, value]) => (
              <LineRow key={label} line={{ label, value, source: "kept" }} />
            ))}
            <LineRow line={{ label: "in this run", value: usage(e.tool_name), source: "derived" }} />
          </div>
        );
      })}
      {view.matches && outside.length > 0 && (
        <LineRow line={{ label: "called, not listed", value: outside.join(", "), source: "derived" }} />
      )}
    </div>
  );
}

function PoliciesPanel({ view, verified, served, onSelect }: {
  view: PolicyView | null; verified: Analysis; served: boolean; onSelect: (d: string) => void;
}) {
  if (!view) return <p className="p-3 text-xs text-neutral-500">Checking the policies…</p>;
  const decisions = verified.nodes.filter((n) => n.block.kind === "tool_call" || n.block.kind === "policy_decision");
  const keptLine: Line = !served
    ? { label: "copy kept", value: "not available: opened from a file", source: null }
    : view.kept === null
    ? { label: "copy kept", value: "none for this run", source: null }
    : view.matches
    ? { label: "copy kept", value: `${view.kept}: matches the bundle cMCP signed it enforced`, source: "derived" }
    : { label: "copy kept", value: `${view.kept}: matches no bundle cMCP stated, so its text is not shown`, source: "derived" };
  return (
    <div className="h-full overflow-y-auto p-3 text-xs" data-testid="policies">
      <section className="mb-3">
        <h4 className="mb-1 font-semibold">Policy bundle</h4>
        <LineRow line={view.stated.length
          ? { label: "cMCP enforced", value: view.stated.join(", then "), source: "signed" }
          : { label: "cMCP enforced", value: "not stated in this run's record", source: null }} />
        <LineRow line={keptLine} />
      </section>
      <section className="mb-3">
        <h4 className="mb-1 font-semibold">Decisions in this run</h4>
        {decisions.length === 0 && <p className="text-neutral-500">No tool calls.</p>}
        {decisions.map((n) => {
          const rule = typeof n.block.body.rule === "string" ? n.block.body.rule : null;
          const matched = rule && view.matches ? policiesFor(rule, view.policies) : [];
          return (
            <div key={n.digest} className="mb-2 rounded border border-neutral-200 p-2 dark:border-neutral-800">
              <button className="font-semibold underline-offset-2 hover:underline" onClick={() => onSelect(n.digest)}>
                {String(n.block.body.tool)}: {String(n.block.body.decision)}
              </button>
              <LineRow line={{ label: "decided by", value: rule ?? noRule(n.block.body.decision), source: "signed" }} />
              {matched.map((p, i) => p ? (
                <div key={i} className="mt-1">
                  <span className="rounded bg-emerald-100 px-1 text-[10px] text-emerald-800 dark:bg-emerald-900 dark:text-emerald-200">
                    matches the bundle cMCP signed</span>
                  <pre className="mt-0.5 whitespace-pre-wrap rounded bg-neutral-50 p-2 font-mono text-[11px] [overflow-wrap:anywhere] dark:bg-neutral-900"
                       data-testid="policy-text">{p.source}</pre>
                </div>
              ) : (
                <p key={i} className="italic text-neutral-500">no policy of that name in the kept bundle</p>
              ))}
              {rule && !view.matches && <p className="italic text-neutral-500">policy text not shown: no matching copy</p>}
            </div>
          );
        })}
      </section>
      {view.matches && (
        <section>
          <h4 className="mb-1 font-semibold">Every policy in the bundle ({view.policies.length})</h4>
          {view.policies.map((p) => (
            <pre key={p.position} className="mb-1 whitespace-pre-wrap rounded bg-neutral-50 p-2 font-mono text-[11px] dark:bg-neutral-900">
              <span className="font-sans text-neutral-500">{p.id ?? `${p.position} (no @id)`} · {p.effect}{"\n"}</span>{p.source}
            </pre>
          ))}
        </section>
      )}
    </div>
  );
}

/** What a decision without a recorded rule means: for a deny, Cedar's default
 * (no permit matched); otherwise nothing more is known. */
export function noRule(decision: unknown): string {
  return decision === "deny" ? "none recorded: no policy matched (Cedar's default deny)" : "none recorded";
}

function ContractPanel({ run, verified, task }: { run: RunData; verified: Verified; task: string | null }) {
  return (
    <div className="h-full overflow-y-auto p-3 text-xs" data-testid="contract">
      {contractSections(run.contract, verified, verified.contractFacts, task).map((s) => (
        <section key={s.title} className="mb-3">
          <h4 className="mb-1 font-semibold">{s.title}</h4>
          {s.lines.map((l, i) => <LineRow key={i} line={l} />)}
        </section>
      ))}
    </div>
  );
}

function TabButton({ id, tab, setTab, title, children }: {
  id: Tab; tab: Tab; setTab: (t: Tab) => void; title?: string; children: ReactNode;
}) {
  return (
    <button role="tab" aria-selected={tab === id} onClick={() => setTab(id)} data-testid={`tab-${id}`} title={title}
      className={`shrink-0 border-b-2 px-2 py-1 ${tab === id ? "border-neutral-800 font-semibold dark:border-neutral-200"
                                                    : "border-transparent text-neutral-500"}`}>
      {children}
    </button>
  );
}

/** Renders only the rows in view, so a run of 100,000 blocks scrolls as fast as one of ten. */
function VirtualList<T>({ items, render, keyOf, selected, testId, follow = false, attention = NO_KEYS }: {
  items: T[];
  render: (item: T) => ReactNode;
  keyOf: (item: T) => string;
  selected: string | null;
  testId: string;
  /** A live run: open at its latest steps, and keep to them while the reader is there. */
  follow?: boolean;
  /** Items that need the reader (actions to answer, ways to choose): each new one is brought into view. */
  attention?: readonly string[];
}) {
  const box = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(300);
  // Whether the reader is at the latest steps (so new ones keep them there).
  const atEnd = useRef(follow);
  const [behind, setBehind] = useState(0);
  const shown = useRef(items.length);
  const asked = useRef<ReadonlySet<string>>(new Set());
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setHeight(el.clientHeight));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const toEnd = () => {
    const el = box.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    atEnd.current = true;
    setBehind(0);
  };
  // A live run opens at its latest steps.
  useLayoutEffect(() => {
    if (follow) toEnd();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps -- on opening only
  // New steps: keep to the latest when the reader is there; else count them.
  useLayoutEffect(() => {
    const added = items.length - shown.current;
    shown.current = items.length;
    if (added <= 0 || !follow) return;
    if (atEnd.current) toEnd();
    else setBehind((n) => n + added);
  }, [items.length, follow]);
  // Something new that needs the reader comes into view, wherever they are.
  useLayoutEffect(() => {
    const el = box.current;
    const fresh = attention.filter((key) => !asked.current.has(key));
    asked.current = new Set(attention);
    if (!el || !fresh.length) return;
    const index = items.findIndex((i) => keyOf(i) === fresh[0]);
    if (index < 0) return;
    const y = index * ROW;
    if (y < el.scrollTop || y + ROW > el.scrollTop + el.clientHeight) el.scrollTop = y - el.clientHeight / 2;
  }, [attention, items, keyOf]);
  // A block chosen in the graph scrolls into view here.
  useEffect(() => {
    const el = box.current;
    const index = selected ? items.findIndex((i) => keyOf(i) === selected) : -1;
    if (!el || index < 0) return;
    const y = index * ROW;
    if (y < el.scrollTop || y + ROW > el.scrollTop + el.clientHeight) el.scrollTop = y - el.clientHeight / 2;
  }, [selected, items, keyOf]);
  const first = Math.max(0, Math.floor(top / ROW) - 10);
  const last = Math.min(items.length, Math.ceil((top + height) / ROW) + 10);
  return (
    <div className="relative h-full">
      <div ref={box} className="h-full overflow-y-auto" data-testid={`${testId}-scroll`} onScroll={(e) => {
        const el = e.currentTarget;
        setTop(el.scrollTop);
        atEnd.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 2 * ROW;
        if (atEnd.current) setBehind(0);
      }}>
        <ol data-testid={testId} className="relative" style={{ height: items.length * ROW }}>
          {items.slice(first, last).map((item, i) => (
            <li key={keyOf(item)} className="absolute inset-x-0" style={{ top: (first + i) * ROW, height: ROW }}>
              {render(item)}
            </li>
          ))}
        </ol>
      </div>
      {behind > 0 && (
        <button onClick={toEnd} data-testid={`${testId}-latest`}
                className="absolute bottom-2 right-4 rounded-full bg-neutral-800 px-3 py-1 text-xs text-white shadow hover:bg-neutral-700 dark:bg-neutral-200 dark:text-neutral-900">
          {behind} new step{behind === 1 ? "" : "s"} ↓
        </button>
      )}
    </div>
  );
}

const NO_KEYS: readonly string[] = [];
const NO_ASKS: readonly Ask[] = [];
const NO_RELATED: readonly Related[] = [];

/** The command the run started, when its kept content matches run_start's commitment. */
function commandOf(verified: Verified, context: Context | null): string | null {
  const at = verified.blocks.findIndex((b) => b.kind === "run_start" && b.edge === "wrapper");
  const start = verified.blocks[at];
  if (!start || !context) return null;
  const line = lines(verified.digests[at] ?? "", start, context).find((l) => l.label === "command");
  return line?.source === "kept" ? line.value : null;
}
const NO_WAYS: readonly Ways[] = [];

/** *verified* with each approval_missing set aside whose actions all wait for an answer now. */
export function waitingAside(verified: Verified, asks: readonly Ask[]): Verified {
  if (!asks.length) return verified;
  const waiting = new Set(asks.map((a) => `${a.call}#${a.index}`));
  const facts = (verified.report?.signals ?? []) as { signal?: string; block?: string; index?: number }[];
  const missing = facts.filter((f) => f.signal === "approval_missing");
  const unanswered = new Set(missing.filter((f) => !waiting.has(`${f.block}#${f.index}`)).map((f) => f.block));
  const waitingOnly = new Set(missing.map((f) => f.block).filter((b) => !unanswered.has(b)));
  if (!waitingOnly.size) return verified;
  const incidents = verified.incidents
    .map((i) => (i.block && waitingOnly.has(i.block)
      ? { ...i, reasons: i.reasons.filter((r) => r.name !== "approval_missing") } : i))
    .filter((i) => i.reasons.length > 0);
  return { ...verified, incidents };
}
export type Row = { node: Node } | { ask: Ask } | { ways: Ways };
const FILTERS: readonly Filter[] = ["all", "problems", "signals", "waiting", "model", "tool", "approval", "handoff", "machine"];
const failedNode = (n: Node) => failedBlock(n.block);
const rowKey = (r: Row) => ("ask" in r ? `ask:${r.ask.id}` : "ways" in r ? `ways:${r.ways.id}` : r.node.digest);
/** A step as listed: a row (inside an opened group, or not), or a folded group of repeats. */
type StepItem = { row: Row; inGroup: boolean } | { group: string; runs: Row[][]; open: boolean };
const stepKey = (i: StepItem) => ("group" in i ? i.group : rowKey(i.row));

/** A sequence of steps that came again and again, as one line: how many times, and what. */
function GroupRow({ runs, open, text, onToggle }: {
  runs: Row[][]; open: boolean; text: (r: Row) => string; onToggle: () => void;
}) {
  const once = runs[0] ?? [];
  const what = once.map(text).join(" → ");
  const edges = [...new Set(once.map((r) => ("node" in r ? r.node.block.edge : "")))].join(", ");
  return (
    <button type="button" onClick={onToggle} aria-expanded={open} data-testid="step-group"
      title={`${runs.length} times in a row: ${what}`}
      className="flex h-full w-full items-center gap-2 bg-neutral-50 px-3 text-left text-xs hover:bg-neutral-100 dark:bg-neutral-900/60 dark:hover:bg-neutral-900">
      <span className="flex w-24 shrink-0 items-center gap-1 truncate text-neutral-500">
        <span aria-hidden className={`inline-block text-[9px] transition-transform ${open ? "rotate-90" : ""}`}>▶</span>
        <span className="truncate">{edges}</span>
      </span>
      <span className="shrink-0 rounded bg-violet-100 px-1.5 font-semibold text-violet-800 dark:bg-violet-950 dark:text-violet-300"
            data-testid="step-group-count">×{runs.length}</span>
      <span className="min-w-0 flex-1 truncate">{what}</span>
      <span className="shrink-0 text-neutral-500">{once.length * runs.length} steps</span>
    </button>
  );
}

/** The steps, each held action right after the model call that asked for it
 * (one whose call is not shown yet, at the end), and ways waiting for a choice
 * right after the ways the model proposed (the last such step), else at the end. */
export function stepRows(nodes: readonly Node[], asks: readonly Ask[], ways: readonly Ways[] = []): Row[] {
  const byCall = new Map<string, Ask[]>();
  const loose: Ask[] = [];
  const known = new Set(nodes.map((n) => n.digest));
  for (const a of asks) {
    if (a.call && known.has(a.call)) byCall.set(a.call, [...(byCall.get(a.call) ?? []), a]);
    else loose.push(a);
  }
  const out: Row[] = [];
  for (const n of nodes) {
    out.push({ node: n });
    for (const a of byCall.get(n.digest) ?? []) out.push({ ask: a });
  }
  const rows = [...out, ...loose.map((a) => ({ ask: a }))];
  if (!ways.length) return rows;
  const at = rows.findLastIndex((r) => "node" in r && r.node.block.kind === "alternatives");
  const waiting = ways.map((w) => ({ ways: w }));
  return at < 0 ? [...rows, ...waiting] : [...rows.slice(0, at + 1), ...waiting, ...rows.slice(at + 1)];
}

/** A held action, in the step list where its block will come: answer it here,
 * or choose it to see all of its input and the other answers. */
function AskRow({ ask, left, busy, selected, onSelect, onAnswer }: {
  ask: Ask; left: number; busy: boolean; selected: boolean; onSelect: (id: string) => void;
  onAnswer: (allow: boolean, explore?: boolean, restore?: boolean) => void;
}) {
  const kind = askKind(ask);
  const head = askHeading(ask);
  const look = ASK_ROW[kind];
  return (
    <div data-testid="ask" data-ask={ask.id} data-kind={kind} aria-current={selected || undefined}
         className={`flex h-full w-full items-center gap-2 border-l-4 px-2 text-xs ${look.row} ${selected ? `ring-1 ring-inset ${look.ring}` : ""}`}>
      <button onClick={() => onSelect(`ask:${ask.id}`)} className="flex min-w-0 flex-1 items-center gap-2 text-left" title={look.title}>
        <span className={`shrink-0 font-semibold ${look.word}`}>{head.word}</span>
        {kind === "question" ? <span className="min-w-0 truncate" data-testid="ask-question">{head.text}</span>
          : kind === "held" ? <span className="min-w-0 truncate" data-testid="ask-held">{head.text}</span>
          : kind === "authority" ? <span className="min-w-0 truncate" data-testid="ask-revoked">{head.text}</span>
          : kind === "secret" ? <>
              <span className="min-w-0 truncate" data-testid="ask-secret">{head.text}</span>
              {ask.unsigned && <span className="shrink-0 rounded bg-red-600 px-1 text-[10px] font-semibold text-white"
                                     data-testid="ask-unsigned-mark" title={unsignedWords(ask.unsigned)}>not signed</span>}
            </>
          : <>
              {ask.agent && <span className="shrink-0 rounded bg-neutral-200 px-1 dark:bg-neutral-700" data-testid="ask-agent"
                                  title={`Asked in the run of ${ask.agent}, which this run handed a task to`}>{ask.agent}</span>}
              <span className="shrink-0 font-semibold">{ask.tool}</span>
              <span className="min-w-0 flex-1 truncate font-mono text-neutral-600 dark:text-neutral-400">{inputText(ask.input)}</span>
              {ask.unsigned && <span className="shrink-0 rounded bg-red-600 px-1 text-[10px] font-semibold text-white"
                                     data-testid="ask-unsigned-mark" title={unsignedWords(ask.unsigned)}>not signed</span>}
            </>}
      </button>
      <span className="shrink-0 tabular-nums text-neutral-500" data-testid="ask-left">{left}{"\u00a0"}s</span>
      {askActions(ask).map((action) => (
        <button key={action.id} disabled={busy} title={action.title} data-testid={`ask-${action.id}`}
                className={`shrink-0 rounded px-2 text-white disabled:opacity-50 ${ACTION_TONE[action.tone]}`}
                onClick={() => action.send === "open" ? onSelect(`ask:${ask.id}`)
                  : onAnswer(action.send.allow, action.send.explore, action.send.restore)}>{action.label}</button>
      ))}
    </div>
  );
}

/** How each kind of ask looks as a step row. */
const ASK_ROW: Record<AskKind, { row: string; ring: string; word: string; title: string }> = {
  question: { row: "border-sky-500 bg-sky-50 dark:bg-sky-950", ring: "ring-sky-500", word: "text-sky-800 dark:text-sky-300",
              title: "The agent asks you: choose to answer" },
  held: { row: "border-rose-500 bg-rose-50 dark:bg-rose-950", ring: "ring-rose-500", word: "text-rose-800 dark:text-rose-300",
          title: "A call that breaks one of your rules, held: choose for more" },
  authority: { row: "border-rose-500 bg-rose-50 dark:bg-rose-950", ring: "ring-rose-500", word: "text-rose-800 dark:text-rose-300",
               title: "The agent needs what you revoked: choose for more" },
  secret: { row: "border-rose-500 bg-rose-50 dark:bg-rose-950", ring: "ring-rose-500", word: "text-rose-800 dark:text-rose-300",
            title: "A request to the model carries a secret, held: send it or block it" },
  handover: { row: "border-amber-500 bg-amber-50 dark:bg-amber-950", ring: "ring-amber-500", word: "text-amber-800 dark:text-amber-300",
              title: "Waiting for your approval: choose to see all of its input" },
  approval: { row: "border-amber-500 bg-amber-50 dark:bg-amber-950", ring: "ring-amber-500", word: "text-amber-800 dark:text-amber-300",
              title: "Waiting for your approval: choose to see all of its input" },
};

/** A hand-off to another agent, held: what of this run's approvals the other
 * agent's run gets, all ticked to start with. */
function HandOffDetail({ ask, left, busy, onAnswer }: {
  ask: Ask; left: number; busy: boolean; onAnswer: (allow: boolean, handover?: Handover, keep?: string[]) => void;
}) {
  const all = ask.handover?.all ?? { timeout_seconds: 0 };
  const { oversight, authority } = handoverItems(all);
  const [kept, setKept] = useState<ReadonlySet<string>>(() => new Set([...oversight, ...authority].map(([k]) => k)));
  const toggle = (key: string) => setKept((k) => {
    const next = new Set(k);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    return next;
  });
  const box = ([key, words]: [string, string]) => (
    <label key={key} className="flex items-center gap-2">
      <input type="checkbox" checked={kept.has(key)} onChange={() => toggle(key)} data-testid={`handover-${key}`} />
      {words}
    </label>
  );
  const button = "rounded px-2 py-1 text-white disabled:opacity-50";
  return (
    <div data-testid="handoff-detail">
      <h3 className="mb-1 text-sm font-semibold">The model asks to hand a task to another agent</h3>
      <pre className="mb-2 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-neutral-100 p-2 font-mono dark:bg-neutral-900">{
        typeof ask.input === "string" ? ask.input : JSON.stringify(ask.input, null, 2)}</pre>
      <p className="mb-2 text-neutral-600 dark:text-neutral-400">
        Choose what of this run's approvals the other agent's run gets. Its actions then wait for you here, as this
        run's do. Not answered in {left} s, the hand-off is denied.
      </p>
      <div className="mb-2 rounded border border-neutral-200 p-2 dark:border-neutral-800" data-testid="handover-oversight">
        <div className="font-semibold">What it must still ask you</div>
        <div className="text-neutral-500">each action, waiting up to {all.timeout_seconds} s for your answer</div>
        {oversight.map(box)}
      </div>
      <div className="mb-3 rounded border border-neutral-200 p-2 dark:border-neutral-800" data-testid="handover-authority">
        <div className="font-semibold">What it may do without asking</div>
        {authority.length ? authority.map(box) : <div className="text-neutral-500">nothing: this run runs every tool by asking</div>}
      </div>
      <div className="flex flex-wrap gap-2">
        <button disabled={busy} onClick={() => onAnswer(true, "all")} data-testid="handover-all"
                className={`${button} bg-emerald-600 hover:bg-emerald-700`}>Hand over all</button>
        <button disabled={busy} onClick={() => onAnswer(true, "selected", [...kept])} data-testid="handover-selected"
                className={`${button} bg-indigo-600 hover:bg-indigo-700`}>Hand over the selection</button>
        <button disabled={busy} onClick={() => onAnswer(true, "none")} data-testid="handover-none"
                className={`${button} bg-amber-600 hover:bg-amber-700`}>Don't hand over</button>
        <button disabled={busy} onClick={() => onAnswer(false)} data-testid="handover-deny"
                className={`${button} bg-red-600 hover:bg-red-700`}>Deny</button>
      </div>
      <p className="mt-2 text-amber-800 dark:text-amber-300" data-testid="handover-warning">
        Don't hand over: the other agent's run acts without asking you. Its record shows you chose this.
      </p>
      <p className="mt-2 text-neutral-500">
        Your choice is signed into this run's record, and the other run's contract must hold what you handed over:
        a group check fails if it asks less. Guidance texts stay with this run.
      </p>
    </div>
  );
}

/** Other ways the model proposed, waiting for a choice: choose to see them all. */
function WaysRow({ ways, left, busy, selected, onSelect, onDecline }: {
  ways: Ways; left: number; busy: boolean; selected: boolean; onSelect: (id: string) => void; onDecline: () => void;
}) {
  return (
    <div data-testid="ways" data-ways={ways.id} aria-current={selected || undefined}
         className={`flex h-full w-full items-center gap-2 border-l-4 border-indigo-500 bg-indigo-50 px-2 text-xs dark:bg-indigo-950 ${
           selected ? "ring-1 ring-inset ring-indigo-500" : ""}`}>
      <button onClick={() => onSelect(`ways:${ways.id}`)} className="flex min-w-0 flex-1 items-center gap-2 text-left"
              title="Other ways the model proposed: choose to read them and pick one">
        <span className="shrink-0 font-semibold text-indigo-800 dark:text-indigo-300">Choose a way:</span>
        {ways.agent && <span className="shrink-0 rounded bg-neutral-200 px-1 dark:bg-neutral-700" data-testid="ways-agent">{ways.agent}</span>}
        <span className="min-w-0 flex-1 truncate">{ways.paths.map((w) => w.title).join(" · ")}</span>
      </button>
      <span className="shrink-0 tabular-nums text-neutral-500" data-testid="ways-left">{left}{"\u00a0"}s</span>
      <button disabled={busy} onClick={() => onSelect(`ways:${ways.id}`)} data-testid="ways-open"
              className="shrink-0 rounded bg-indigo-600 px-2 text-white hover:bg-indigo-700 disabled:opacity-50">Choose…</button>
      <button disabled={busy} onClick={onDecline} data-testid="ways-decline"
              className="shrink-0 rounded bg-neutral-500 px-2 text-white hover:bg-neutral-600 disabled:opacity-50">None</button>
    </div>
  );
}

/** Each way the model proposed in full, with its plan and tools, to choose from. */
function WaysDetail({ ways, left, busy, onChoose }: {
  ways: Ways; left: number; busy: boolean; onChoose: (path: number | null) => void;
}) {
  return (
    <div data-testid="ways-detail">
      <h3 className="mb-1 text-sm font-semibold">
        {ways.agent ? `${ways.agent}'s model proposes other ways` : "The model proposes other ways"}</h3>
      <p className="mb-2 text-neutral-600 dark:text-neutral-400">
        You denied what it asked for. Nothing runs until you choose; the model then goes on with that way, and each
        action it asks for is held for you again. Not chosen in {left} s, the turn ends with the denial.
      </p>
      {ways.unsigned && (
        <p className="mb-2 rounded bg-red-50 p-2 text-red-800 dark:bg-red-950 dark:text-red-200" data-testid="ways-unsigned">
          {unsignedWords(ways.unsigned)}</p>)}
      <ol className="mb-3 space-y-2">
        {ways.paths.map((way, i) => (
          <li key={i} className="rounded border border-neutral-200 p-2 dark:border-neutral-800" data-testid="way">
            <div className="flex items-start gap-2">
              <div className="min-w-0 flex-1">
                <div className="font-semibold">{i}. {way.title}</div>
                <div className="text-neutral-500">tools: {way.tools.length ? way.tools.join(", ") : "none"}</div>
              </div>
              <button disabled={busy} onClick={() => onChoose(i)} data-testid="way-choose"
                      className="shrink-0 rounded bg-indigo-600 px-2 py-1 text-white hover:bg-indigo-700 disabled:opacity-50">
                Choose</button>
            </div>
            <p className="mt-1 whitespace-pre-wrap [overflow-wrap:anywhere]" data-testid="way-plan">{way.plan}</p>
          </li>
        ))}
      </ol>
      <button disabled={busy} onClick={() => onChoose(null)} data-testid="ways-none"
              className="rounded bg-neutral-500 px-2 py-1 text-white hover:bg-neutral-600 disabled:opacity-50">
        None of these: end the turn</button>
      <p className="mt-3 text-neutral-500">
        The ways are as the model wrote them. The run's record signs a commitment to each title and plan, and your
        choice, linked to them.
      </p>
    </div>
  );
}

/** A question the agent asked you: a form of the fields it needs. */
function QuestionDetail({ ask, left, busy, onAnswer }: {
  ask: Ask; left: number; busy: boolean; onAnswer: (input: Record<string, unknown> | null) => void;
}) {
  const fields = questionFields(ask);
  const [values, setValues] = useState<Record<string, string | boolean>>({});
  const [problem, setProblem] = useState<string | null>(null);
  const set = (name: string, value: string | boolean) => setValues((v) => ({ ...v, [name]: value }));
  const box = "w-full rounded border border-neutral-300 bg-transparent px-1.5 py-1 dark:border-neutral-700";
  return (
    <form data-testid="question-detail" onSubmit={(e) => {
      e.preventDefault();
      if (!fields) return;
      const input = questionInput(fields, values);
      if (typeof input === "string") return setProblem(input);
      setProblem(null);
      onAnswer(input);
    }}>
      <h3 className="mb-1 text-sm font-semibold">{ask.schema ? `The tool ${ask.tool} asks you` : "The agent asks you"}</h3>
      <p className="mb-3 whitespace-pre-wrap" data-testid="question-text">{ask.question}</p>
      {!fields && (
        <p className="mb-2 text-amber-800 dark:text-amber-300" data-testid="question-unshown">
          This form has fields this page cannot show; you can only decline it.</p>)}
      {(fields ?? []).map((field) => {
        const label = field.label ?? field.name.replaceAll("_", " ");
        const id = `q-${ask.id}-${field.name}`;
        return (
          <div key={field.name} className="mb-2">
            {field.type === "yes_no" ? (
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={values[field.name] === true} data-testid={`question-${field.name}`}
                       onChange={(e) => set(field.name, e.target.checked)} />
                {label}
              </label>
            ) : (
              <>
                <label htmlFor={id} className="mb-0.5 block font-medium">
                  {label}{field.optional && <span className="font-normal text-neutral-500"> (optional)</span>}</label>
                {field.hint && <p className="mb-0.5 text-neutral-500">{field.hint}</p>}
                {field.type === "choice" ? (
                  <select id={id} value={String(values[field.name] ?? "")} className={box}
                          data-testid={`question-${field.name}`} onChange={(e) => set(field.name, e.target.value)}>
                    <option value="" disabled>Choose…</option>
                    {(field.options ?? []).map((o) => <option key={o} value={o}>{o}</option>)}
                  </select>
                ) : (
                  <input id={id} type={field.type === "number" ? "number" : "text"}
                         step={field.integer ? 1 : "any"} className={box}
                         value={String(values[field.name] ?? "")} data-testid={`question-${field.name}`}
                         onChange={(e) => set(field.name, e.target.value)} />
                )}
              </>
            )}
          </div>
        );
      })}
      {problem && <p className="mb-2 text-red-700 dark:text-red-400" data-testid="question-problem">{problem}</p>}
      <div className="flex flex-wrap gap-2">
        <button type="submit" disabled={busy || !fields} data-testid="question-send"
                className="rounded bg-sky-700 px-2 py-1 text-white hover:bg-sky-800 disabled:opacity-50">Send answer</button>
        <button type="button" disabled={busy} onClick={() => onAnswer(null)} data-testid="question-decline"
                className="rounded bg-neutral-500 px-2 py-1 text-white hover:bg-neutral-600 disabled:opacity-50">Decline</button>
      </div>
      <p className="mt-3 text-neutral-500">
        {ask.schema
          ? <>Not answered in {left} s, the tool is told you did not answer. Your answer goes to the tool, which then
              finishes the call.</>
          : <>Not answered in {left} s, the agent is told no one answered. cMCP records the question and your answer
              as the tool's call and result.</>}
      </p>
    </form>
  );
}

/** A use of what a person revoked, held: what it is, and the three answers. */
function HeldDetail({ ask, left, busy, onAnswer }: {
  ask: Ask; left: number; busy: boolean; onAnswer: (allow: boolean) => void;
}) {
  const held = ask.held;
  if (!held) return null;
  const button = "rounded px-2 py-1 text-white disabled:opacity-50";
  return (
    <div data-testid="held-detail">
      <h3 className="mb-1 text-sm font-semibold">The agent's call breaks one of your rules</h3>
      <p className="mb-1 break-all"><b>{held.op}</b> {held.target}</p>
      <p className="mb-3 text-neutral-600 dark:text-neutral-400">
        Rule {held.rule}: {held.words}. The watch holds the call until you answer. Not answered in {left} s, it is
        refused, and the agent gets "permission denied".
      </p>
      <div className="flex flex-wrap gap-2">
        <button disabled={busy} onClick={() => onAnswer(true)} data-testid="detail-allow"
                className={`${button} bg-emerald-600 hover:bg-emerald-700`}>Allow this once</button>
        <button disabled={busy} onClick={() => onAnswer(false)} data-testid="detail-deny"
                className={`${button} bg-red-600 hover:bg-red-700`}>Deny</button>
      </div>
      <p className="mt-3 text-neutral-500">The answer is signed into the run's record by the watch.</p>
    </div>
  );
}

function UseDetail({ ask, left, busy, onAnswer }: {
  ask: Ask; left: number; busy: boolean; onAnswer: (allow: boolean, restore?: boolean) => void;
}) {
  const what = ask.authority ? revokedWords(ask.authority) : "";
  const button = "rounded px-2 py-1 text-white disabled:opacity-50";
  return (
    <div data-testid="use-detail">
      <h3 className="mb-1 text-sm font-semibold">The agent needs {what}, which you revoked</h3>
      <p className="mb-3 text-neutral-600 dark:text-neutral-400">
        Held by {ask.edge ?? "the edge that enforces it"} until you answer. Not answered in {left} s, it stays revoked
        and this use is refused.
      </p>
      <div className="flex flex-wrap gap-2">
        <button disabled={busy} onClick={() => onAnswer(true)} data-testid="detail-allow-once"
                className={`${button} bg-emerald-600 hover:bg-emerald-700`}>Allow once</button>
        <button disabled={busy} onClick={() => onAnswer(true, true)} data-testid="detail-restore"
                className={`${button} bg-emerald-800 hover:bg-emerald-900`}>Restore for the run</button>
        <button disabled={busy} onClick={() => onAnswer(false)} data-testid="detail-keep"
                className={`${button} bg-red-600 hover:bg-red-700`}>Keep revoked</button>
      </div>
      <p className="mt-3 text-neutral-500">
        Each answer is signed into the run's record by that edge: allowed once, restored, or kept revoked.
      </p>
    </div>
  );
}

/** A request the model gateway holds because it carries a real secret: what
 * kind (never the value), and the two answers. */
function SecretDetail({ ask, left, busy, onAnswer }: {
  ask: Ask; left: number; busy: boolean; onAnswer: (allow: boolean) => void;
}) {
  const button = "rounded px-2 py-1 text-white disabled:opacity-50";
  return (
    <div data-testid="secret-detail">
      <h3 className="mb-1 text-sm font-semibold">A request to the model carries {secretWords(ask.secret?.kinds ?? [])}</h3>
      <p className="mb-2 text-neutral-600 dark:text-neutral-400">
        The model gateway found it in what the agent is about to send the model, and holds the request: it has not left
        this machine. The value is not shown, and is never written into the record. Not answered in {left} s, it is blocked.
      </p>
      {ask.unsigned && (
        <p className="mb-2 rounded bg-red-50 p-2 text-red-800 dark:bg-red-950 dark:text-red-200" data-testid="ask-unsigned">
          {unsignedWords(ask.unsigned)}</p>)}
      <div className="flex flex-wrap gap-2">
        <button disabled={busy} onClick={() => onAnswer(true)} className={`${button} bg-emerald-600 hover:bg-emerald-700`}
                data-testid="secret-send">Send it</button>
        <button disabled={busy} onClick={() => onAnswer(false)} className={`${button} bg-red-600 hover:bg-red-700`}
                data-testid="secret-block">Block it</button>
      </div>
      <p className="mt-3 text-neutral-500">
        Send it only if the agent needs the model to see this key. Your answer is signed into the run's record (kinds only).
      </p>
    </div>
  );
}

function AskDetail({ ask, left, busy, onAnswer }: {
  ask: Ask; left: number; busy: boolean;
  onAnswer: (allow: boolean, remember?: Remember, explore?: boolean, again?: boolean) => void;
}) {
  const shown = typeof ask.input === "string" ? ask.input : JSON.stringify(ask.input, null, 2);
  const button = "rounded px-2 py-1 text-white disabled:opacity-50";
  return (
    <div data-testid="ask-detail">
      <h3 className="mb-1 text-sm font-semibold">
        {ask.agent ? `${ask.agent}'s run asks to run ${ask.tool}` : `The model asks to run ${ask.tool}`}</h3>
      <p className="mb-2 text-neutral-600 dark:text-neutral-400">
        Held until you answer: the agent has not received it. Not answered in {left} s, it is denied.
      </p>
      {ask.unsigned && (
        <p className="mb-2 rounded bg-red-50 p-2 text-red-800 dark:bg-red-950 dark:text-red-200" data-testid="ask-unsigned">
          {unsignedWords(ask.unsigned)}</p>)}
      {ask.maybe_done && (
        <p className="mb-2 rounded bg-amber-50 p-2 text-amber-900 dark:bg-amber-950 dark:text-amber-200" data-testid="ask-maybe-done">
          This may have happened already: the same action ran before and its reply was lost, so it
          may have taken effect. <b>Retry the same operation</b> sends it as that same operation: a service with a
          Commit Guard then does it at most once, and returns its receipt if it already happened. <b>Do it again</b> sends
          it as a new operation, which may do it twice.
        </p>)}
      <pre className="mb-3 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded bg-neutral-100 p-2 font-mono dark:bg-neutral-900"
           data-testid="ask-input">{shown}</pre>
      <div className="flex flex-wrap gap-2">
        <button disabled={busy} onClick={() => onAnswer(true)} className={`${button} bg-emerald-600 hover:bg-emerald-700`}
                data-testid="detail-allow">{ask.maybe_done ? "Retry the same operation" : "Allow"}</button>
        {ask.maybe_done && (
          <button disabled={busy} onClick={() => onAnswer(true, undefined, false, true)} data-testid="detail-again"
                  className={`${button} bg-amber-600 hover:bg-amber-700`}
                  title="Do it again as a new operation: it may happen twice">
            Do it again</button>)}
        <button disabled={busy} onClick={() => onAnswer(true, "action")} data-testid="detail-allow-action"
                className={`${button} bg-emerald-700 hover:bg-emerald-800`}
                title="Allow this same action (tool and input) again for the rest of the run, without asking">
          Allow this action for the run</button>
        <button disabled={busy} onClick={() => onAnswer(true, "tool")} data-testid="detail-allow-tool"
                className={`${button} bg-emerald-800 hover:bg-emerald-900`}
                title={`Allow ${ask.tool} with any input for the rest of the run, without asking`}>
          Allow {ask.tool} for the run</button>
        <button disabled={busy} onClick={() => onAnswer(false)} className={`${button} bg-red-600 hover:bg-red-700`}
                data-testid="detail-deny">Deny</button>
        <button disabled={busy} onClick={() => onAnswer(false, undefined, true)} data-testid="detail-explore"
                className={`${button} bg-indigo-600 hover:bg-indigo-700`}
                title="Deny it, and have the model propose other ways for you to choose from">
          Deny and explore other ways</button>
      </div>
      <p className="mt-3 text-neutral-500">
        Each answer is signed into the run's record as an approval naming exactly this action. A denied action never
        reaches the agent; it gets the run's guidance for {ask.tool} instead, if any, so it can take another way.
      </p>
    </div>
  );
}

function StepRow({ node, selected, onSelect, text, onHover, onLeave, start, review, inGroup = false, would = false }: {
  node: Node; selected: boolean; onSelect: (d: string) => void; text: string | null;
  /** What if: the rules being tried would have refused it. */
  would?: boolean;
  onHover: (x: number, y: number) => void; onLeave: () => void; review?: Review;
  /** Shown inside an opened group of repeats: set in a little. */
  inGroup?: boolean;
  /** When the run started (ms), for the time column; null if not known. */
  start: number | null;
}) {
  const at = node.block.t?.observed_at;
  return (
    <button onClick={() => onSelect(node.digest)} aria-current={selected || undefined}
      onMouseMove={(e) => onHover(e.clientX, e.clientY)} onMouseLeave={onLeave}
      className={`flex h-full w-full items-center gap-2 px-3 text-left text-xs hover:bg-neutral-50 dark:hover:bg-neutral-900 ${
        selected ? "bg-neutral-100 dark:bg-neutral-900" : ""} ${inGroup ? "border-l-2 border-violet-200 dark:border-violet-900" : ""}`}>
      <span className={`w-24 shrink-0 truncate text-neutral-500 ${inGroup ? "pl-3" : ""}`}>{node.block.edge}</span>
      <span className="min-w-0 flex-1 truncate">{text ?? describe(node.block)}</span>
      <ReasonBadges reasons={node.reasons} />
      {would && <span className="shrink-0 rounded border border-dashed border-violet-500 px-1 text-[10px] text-violet-800 dark:text-violet-300"
                      data-testid="step-whatif" title="What if: the rules you are trying would have refused this step">
        would be refused</span>}
      {review && <ReviewMark review={review} />}
      <span className="min-w-16 shrink-0 text-right tabular-nums text-neutral-500" data-testid="step-time"
            title={typeof at === "number" ? new Date(at).toLocaleString() : undefined}>
        {typeof at === "number" && start !== null && !node.missing ? sinceStart(at - start) : ""}</span>
    </button>
  );
}

function IncidentRow({ incident, node, selected, onSelect, review }: {
  incident: Incident; node: Node | undefined; selected: boolean; onSelect: (d: string) => void; review?: Review;
}) {
  const worst = worstOf(incident.reasons);
  const where = incident.block === null ? "The record as a whole"
    : node ? `${node.block.edge}: ${describe(node.block)}` : "A hidden step";
  return (
    <button onClick={() => incident.block && onSelect(incident.block)} disabled={incident.block === null}
      aria-current={selected || undefined}
      className={`flex h-full w-full items-center gap-2 px-3 text-left text-xs hover:bg-neutral-50 dark:hover:bg-neutral-900 ${
        selected ? "bg-neutral-100 dark:bg-neutral-900" : ""}`}>
      <span className={`h-4 w-1 shrink-0 rounded ${SEVERITY_BAR[worst]}`} aria-hidden />
      <span className="w-24 shrink-0 text-neutral-500">{SEVERITY_WORD[worst]}</span>
      <span className="min-w-0 flex-1 truncate">{where}</span>
      <ReasonBadges reasons={incident.reasons} code />
      {review && <ReviewMark review={review} />}
    </button>
  );
}

/** A step's review, as a small mark: its note on hover. */
function ReviewMark({ review }: { review: Review }) {
  const fine = review.mark === "fine";
  return (
    <span data-testid="review-mark" data-mark={review.mark}
          title={`${MARK_WORD[review.mark]}${review.note ? `: ${review.note}` : ""} (your review, not part of the record)`}
          className={`shrink-0 rounded px-1 text-[11px] font-medium ${fine
            ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300"
            : "bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-300"}`}>
      {fine ? "✓ fine" : "⚑ follow up"}
    </span>
  );
}

function ReviewFilters({ counts, filter, setFilter }: {
  counts: Record<ReviewFilter, number>; filter: ReviewFilter; setFilter: (f: ReviewFilter) => void;
}) {
  const options: [ReviewFilter, string][] = [["all", "All"], ["new", "New"], ["follow_up", "Follow up"], ["fine", "Reviewed: fine"]];
  return (
    <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Show incidents by your review" data-testid="review-filters">
      {options.map(([id, word]) => (
        <button key={id} type="button" aria-pressed={filter === id} onClick={() => setFilter(id)}
                data-testid={`review-filter-${id}`}
                className={`whitespace-nowrap rounded-full border px-2 py-0.5 ${filter === id
                  ? "border-violet-600 bg-violet-600 text-white"
                  : "border-neutral-300 text-neutral-700 hover:bg-neutral-100 dark:border-neutral-700 dark:text-neutral-300 dark:hover:bg-neutral-900"}`}>
          {word} {counts[id]}
        </button>
      ))}
    </div>
  );
}

/** Your review of a step: a mark and a note, kept beside the run, not signed. */
function ReviewBox({ run, on, review, onSaved }: {
  run: string; on: string; review: Review | undefined; onSaved: (on: string, review: Review | null) => void;
}) {
  const [note, setNote] = useState(review?.note ?? "");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const save = async (mark: Mark | null) => {
    setBusy(true);
    const got = await saveReview(run, on, mark, mark ? note.trim() : "");
    setBusy(false);
    if ("error" in got) {
      setProblem(got.error);
      return;
    }
    setProblem(null);
    if (!mark) setNote("");
    onSaved(on, got.review);
  };
  return (
    <section className="mt-3 rounded border border-neutral-200 p-2 dark:border-neutral-800" data-testid="review-box"
             aria-label="Your review">
      <h4 className="font-semibold">Your review</h4>
      <p className="mb-1.5 text-neutral-500">Kept beside the run by this dashboard; not part of the signed record.</p>
      <textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} rows={2}
                placeholder="A note (optional)" aria-label="Your note" data-testid="review-note"
                className="w-full resize-y rounded border border-neutral-300 p-1.5 dark:border-neutral-700 dark:bg-neutral-950" />
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
        {(["fine", "follow_up"] as const).map((mark) => (
          <button key={mark} type="button" disabled={busy} onClick={() => void save(mark)} data-testid={`review-${mark}`}
                  aria-pressed={review?.mark === mark}
                  className={`rounded border px-2 py-0.5 ${review?.mark === mark
                    ? "border-violet-600 bg-violet-600 text-white"
                    : "border-neutral-300 hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900"}`}>
            {MARK_WORD[mark]}
          </button>
        ))}
        {review && (
          <button type="button" disabled={busy} onClick={() => void save(null)} data-testid="review-clear"
                  className="text-neutral-500 underline">Clear</button>
        )}
        {review && <span className="text-neutral-500" data-testid="review-when">saved {new Date(review.at).toLocaleString()}</span>}
      </div>
      {problem && <p className="mt-1 text-red-700 dark:text-red-400" data-testid="review-problem">{problem}</p>}
    </section>
  );
}

const ORDER: Severity[] = ["failure", "hard", "info"];
const worstOf = (reasons: Reason[]): Severity =>
  ORDER.find((s) => reasons.some((r) => r.severity === s)) ?? "info";
const SEVERITY_WORD: Record<Severity, string> = { failure: "verification failed", hard: "hard rule", info: "worth knowing" };
const SEVERITY_BAR: Record<Severity, string> = { failure: "bg-red-800", hard: "bg-red-600", info: "bg-amber-400" };
const BADGE: Record<Severity, string> = {
  failure: "bg-red-800 text-white",
  hard: "bg-red-600 text-white",
  info: "bg-amber-200 text-amber-900 dark:bg-amber-800 dark:text-amber-100",
};

function ReasonBadge({ group, code = false }: { group: PlainGroup; code?: boolean }) {
  const label = group.codes.join(", ");
  return (
    <span className={`shrink-0 truncate rounded px-1 ${BADGE[group.severity]}`} data-reason={label}
          title={`${group.title}: ${group.means} (${group.weight}) · ${label}`}>
      {group.title}{code && <span className="ml-1 font-mono opacity-75">{label}</span>}
    </span>
  );
}

/** Each of *reasons* once, as a badge. */
function ReasonBadges({ reasons, code = false }: { reasons: readonly Reason[]; code?: boolean }) {
  return <>{plainGroups(reasons).map((g) => <ReasonBadge key={g.title} group={g} code={code} />)}</>;
}

const RULE_MODES: [RuleMode, string, string][] = [
  ["prefer", "Tell the agent", "e.g. also give the chance of rain"],
  ["tool", "Restrict a tool", "e.g. admin.delete or search.*"],
  ["model", "Restrict a model", "e.g. claude-opus-*"],
  ["agent", "Restrict an agent", "e.g. worker"],
  ["command", "Restrict a command", "e.g. git push --force*"],
];

/** Add a rule to a run while it goes on: told to the model from its next call,
 * or a restriction enforced from then on; signed and drawn in the record. */
function AddRuleMenu({ run }: { run: string }) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<RuleMode>("prefer");
  const [text, setText] = useState("");
  const [reason, setReason] = useState("");
  const [state, setState] = useState<{ busy: boolean; said: string | null; good: boolean }>(
    { busy: false, said: null, good: false });
  const box = useRef<HTMLSpanElement>(null);
  useDismiss(open, useCallback(() => setOpen(false), []), box);
  const line = ruleLine(mode, text, reason);
  const send = async () => {
    if (!line) return;
    setState({ busy: true, said: null, good: false });
    const before = (await ruleResults(run)).length;
    const problem = await addRule(run, line);
    if (problem) {
      setState({ busy: false, said: problem, good: false });
      return;
    }
    // The gateway takes it within a moment: say what became of it.
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 300));
      const now = (await ruleResults(run)).slice(before).find((x) => x.line === line);
      if (now) {
        setState({ busy: false, good: now.added !== null,
                   said: now.added !== null ? "Added: it holds from the agent's next model call." : `Not taken: ${now.why}` });
        if (now.added !== null) { setText(""); setReason(""); }
        return;
      }
    }
    setState({ busy: false, good: false, said: "Sent; the run has not taken it yet (is its model gateway running?)" });
  };
  const [, word, hint] = RULE_MODES.find(([m]) => m === mode) ?? RULE_MODES[0]!;
  return (
    <span className="relative" ref={box}>
      <HeaderButton onClick={() => setOpen((v) => !v)} testId="rule-open" label="Add a rule to this run"
        title="Tell the agent something, or restrict what it may do, from its next model call on (signed into the record)">
        Add a rule
      </HeaderButton>
      {open && (
        <div role="dialog" aria-label="Add a rule to this run" data-testid="rule-menu"
             className="absolute right-0 z-30 mt-1 w-96 rounded-md border border-neutral-200 bg-white p-3 text-xs shadow-lg dark:border-neutral-700 dark:bg-neutral-900">
          <p className="mb-2 text-neutral-600 dark:text-neutral-400">
            For this run only, from the agent's next model call on. It adds to your controls and cannot lift one.
          </p>
          <select value={mode} onChange={(e) => setMode(e.target.value as RuleMode)} data-testid="rule-mode"
                  aria-label="What kind of rule"
                  className="mb-2 w-full rounded border border-neutral-300 bg-transparent px-1.5 py-1 dark:border-neutral-700">
            {RULE_MODES.map(([m, w]) => <option key={m} value={m}>{w}</option>)}
          </select>
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder={hint} aria-label={word}
                 data-testid="rule-text" onKeyDown={(e) => e.key === "Enter" && !state.busy && void send()}
                 className="mb-2 w-full rounded border border-neutral-300 bg-transparent px-1.5 py-1 dark:border-neutral-700" />
          {mode !== "prefer" && (
            <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="why (optional, told to the agent)"
                   aria-label="Why" data-testid="rule-reason"
                   className="mb-2 w-full rounded border border-neutral-300 bg-transparent px-1.5 py-1 dark:border-neutral-700" />)}
          <div className="flex items-center gap-2">
            <button type="button" disabled={!line || state.busy} onClick={() => void send()} data-testid="rule-add"
                    className="rounded bg-violet-600 px-3 py-1 font-semibold text-white hover:bg-violet-700 disabled:opacity-40">
              {state.busy ? "Adding…" : "Add"}</button>
            {line && <code className="min-w-0 truncate text-neutral-500" title={line}>{line}</code>}
          </div>
          {state.said && (
            <p className={`mt-2 ${state.good ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}`}
               data-testid="rule-result">{state.said}</p>)}
        </div>)}
    </span>
  );
}

/** Save the run as evidence: a page anyone can open offline, which verifies it
 * again in their browser, or the same data as JSON. Both carry the whole signed
 * run; the figures, answers and incidents in them are this browser's reading,
 * which whoever opens it recomputes. */
function ExportMenu({ run, verified }: { run: RunData; verified: Verified }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLSpanElement>(null);
  useDismiss(open, useCallback(() => setOpen(false), []), box);
  const [problem, setProblem] = useState<string | null>(null);
  const evidence = () => exportIncidents(run, verified, {
    exported_by: "the AgenTrust dashboard: figures, answers and incidents as this browser read them; "
      + "whoever opens this verifies the blocks again and recomputes them",
    figures: figuresOf(run.name, verified),
    answers: answersOf(run.name, verified.blocks, verified.digests),
  });
  const save = (data: string, type: string, file: string) => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([data], { type }));
    link.download = file;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10_000); // some browsers read it after click()
  };
  const base = run.name.replace(/\.json$/, "");
  return (
    <span className="relative" ref={box}>
      <HeaderButton onClick={() => setOpen((v) => !v)} testId="export-open" label="Export the run"
        title={run.finished ? "Save the run as evidence: a page that verifies it offline, or JSON"
                            : "Available once the run has ended"}>
        Export
      </HeaderButton>
      {open && (
        <div role="menu" data-testid="export-menu"
             className="absolute right-0 z-30 mt-1 w-72 rounded-md border border-neutral-200 bg-white p-1 text-xs shadow-lg dark:border-neutral-700 dark:bg-neutral-900">
          <button type="button" role="menuitem" disabled={!run.finished} data-testid="export-html"
                  className="block w-full rounded px-2 py-1.5 text-left hover:bg-neutral-100 disabled:opacity-40 dark:hover:bg-neutral-800"
                  onClick={() => {
                    void fetch(location.pathname).then((r) => r.text()).then((html) => {
                      save(evidencePage(html, evidence(), run.name), "text/html", `${base}-evidence.html`);
                      setOpen(false);
                    }).catch((e) => setProblem(`the page could not be made: ${e instanceof Error ? e.message : String(e)}`));
                  }}>
            <span className="font-semibold">Evidence page (HTML)</span>
            <span className="block text-neutral-500">One file anyone can open offline: the run, verified again in their browser.</span>
          </button>
          <button type="button" role="menuitem" disabled={!run.finished} data-testid="export-json"
                  className="block w-full rounded px-2 py-1.5 text-left hover:bg-neutral-100 disabled:opacity-40 dark:hover:bg-neutral-800"
                  onClick={() => { save(JSON.stringify(evidence(), null, 1), "application/json", `${base}-evidence.json`); setOpen(false); }}>
            <span className="font-semibold">Data (JSON)</span>
            <span className="block text-neutral-500">The signed run, its incidents, figures and your answers, for tools.</span>
          </button>
          {problem && <p className="px-2 py-1 text-red-700 dark:text-red-400">{problem}</p>}
        </div>)}
    </span>
  );
}

function ExportButton({ run, verified }: { run: RunData; verified: Verified }) {
  const ready = run.finished;
  return (
    <button disabled={!ready} data-testid="export"
      title={ready ? "Save the whole run with this incident list; whoever opens it verifies both again"
                   : "Available once the run has ended"}
      onClick={() => {
        const data = JSON.stringify(exportIncidents(run, verified), null, 1);
        const link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([data], { type: "application/json" }));
        link.download = `${run.name.replace(/\.json$/, "")}-incidents.json`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 10_000); // some browsers read it after click()
      }}
      className="ml-auto my-0.5 whitespace-nowrap rounded border border-neutral-300 px-2 py-0.5 disabled:opacity-40 dark:border-neutral-700">
      Export incidents
    </button>
  );
}

const STATUS_STYLE: Record<Status["state"], string> = {
  failed: "border-red-700 bg-red-700 text-white",
  truncated: "border-red-700 text-red-800 dark:text-red-300",
  live: "border-neutral-400 text-neutral-700 dark:text-neutral-300",
  hard: "border-red-600 bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-200",
  info: "border-amber-500 bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-200",
  none: "border-neutral-300 bg-neutral-100 text-neutral-700 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300",
};

export function statusText(status: Status, coverage: Coverage): string {
  switch (status.state) {
    case "failed":
      return "Verification failed";
    case "truncated":
      return "Truncated: no run_end, never complete";
    case "live":
      return "Live, unverified";
    case "hard":
      return `Hard rule fired (${status.count})`;
    case "info":
      return `Worth knowing (${status.count})`;
    case "none":
      // A fact, not a judgement: the record verifies and no rule fired.
      return `Verified · 0 signals · ${coverageLabel(coverage)}`;
  }
}

function coverageLabel(c: Coverage): string {
  return `${c.tier} tier, ${c.present.length} of ${c.pinned.length} edges`;
}

function StatusBox({ status, coverage, onClick, quiet }: {
  status: Status; coverage: Coverage; onClick: () => void; quiet: Quiet | null;
}) {
  const words = status.state === "live" && quiet ? quietWords(quiet) : null;
  const style = STATUS_STYLE[words && quiet?.process === "gone" ? "truncated" : status.state];
  return (
    <button onClick={onClick} data-testid="status" data-state={status.state} title="Show the incidents"
      className={`max-w-xs shrink-0 rounded-md border px-3 py-1.5 text-left text-sm ${style}`}>
      <div className="font-semibold">{words ? words.title : statusText(status, coverage)}</div>
      {words && <div className="mt-1 text-xs" data-testid="quiet">{words.detail}</div>}
      {status.state === "failed" && (
        <ul className="mt-1 text-xs">{status.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
      )}
    </button>
  );
}

function CoverageBar({ coverage }: { coverage: Coverage }) {
  const quick = coverage.tier === "quick"
    ? "In the quick tier, the agent's own tools (shell, files, web) are not observed." : "";
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1 text-xs" data-testid="coverage"
         title={`What recorded this run: the ${coverage.tier} tier, with these edges. ${
           coverage.egressObserved ? "Network egress was observed." : "Network egress was not observed."} ${quick}`}>
      <span className="rounded bg-neutral-100 px-1.5 font-medium dark:bg-neutral-800">{coverage.tier} tier</span>
      {coverage.pinned.map((e) => (
        <span key={e} className={`rounded px-1.5 ${coverage.present.includes(e)
          ? "bg-neutral-100 text-neutral-700 dark:bg-neutral-800 dark:text-neutral-300" : "border border-dashed border-red-600 text-red-700"}`}>
          {e}{coverage.present.includes(e) ? "" : ": no blocks"}
        </span>
      ))}
      <span className="text-neutral-500">· {coverage.egressObserved ? "egress observed" : "egress not observed"}</span>
    </div>
  );
}

/** One of the run's actions in the header. */
function HeaderButton({ onClick, testId, title, label, children }: {
  onClick: () => void; testId: string; title: string; label?: string; children: ReactNode;
}) {
  return (
    <button onClick={onClick} data-testid={testId} title={title} aria-label={label}
      className="flex items-center rounded-md border border-neutral-300 px-2 py-1 text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900">
      {children}
    </button>
  );
}

/** Copies the link to what is shown: this run, the chosen step, the tab, the view. */
function CopyLink() {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <HeaderButton testId="copy-link" title="Copy a link to this run as shown: the step chosen, the tab and the view"
      onClick={() => void navigator.clipboard?.writeText(location.href).then(() => setCopied(true), () => undefined)}>
      {copied ? "Link copied" : "Copy link"}
    </HeaderButton>
  );
}

/** Evidence for an action: one button per action a model call asked for; one
 * for a call cMCP carried, or an answer to an action. */
function EvidenceButtons({ node, onOpen }: { node: Node; onOpen: (index: number | null) => void }) {
  const b = node.block;
  const asked = b.kind === "model_call" && Array.isArray(b.body.requested_tools)
    ? (b.body.requested_tools as { tool?: unknown }[]) : [];
  const one = b.kind === "tool_call" || (b.kind === "approval" && typeof b.body.index === "number");
  if (!asked.length && !one) return null;
  const button = "mb-2 mr-2 rounded border border-violet-400 px-2 py-0.5 text-violet-800 hover:bg-violet-50 dark:text-violet-300 dark:hover:bg-violet-950";
  return (
    <div data-testid="evidence-buttons">
      {one ? (
        <button type="button" onClick={() => onOpen(null)} data-testid="evidence-open" className={button}
                title="What was in front of the model when it asked for this action">Evidence</button>
      ) : asked.map((a, i) => (
        <button type="button" key={i} onClick={() => onOpen(i)} data-testid="evidence-open" className={button}
                title="What was in front of the model when it asked for this action">
          Evidence{asked.length > 1 ? ` for ${String(a.tool)}` : ""}</button>))}
    </div>
  );
}

export function Detail({ node, context }: { node: Node; context: Context | null }) {
  const b = node.block;
  if (node.missing) {
    return (
      <div data-testid="detail">
        <h3 className="mb-1 font-semibold text-red-700 dark:text-red-400">A block that is not in the run</h3>
        <p>
          {node.missing === "prev" ? `The next block on ${b.edge} names it as its previous block`
                                   : "A block names it as a parent"}, but the run does not hold it: it was
          lost, removed, or never written. Only its digest is known.
        </p>
        <p className="mt-1 break-all font-mono text-[11px]">{node.digest}</p>
      </div>
    );
  }
  return (
    <div data-testid="detail">
      <h3 className="font-semibold">{b.kind.replaceAll("_", " ")} <span className="font-normal text-neutral-500">· {b.edge} #{b.seq}</span></h3>
      <p className="mb-2 text-sm text-neutral-800 dark:text-neutral-200" data-testid="detail-summary">{describe(b)}</p>
      {node.reasons.length > 0 && (
        <section className="mb-3 rounded border border-amber-200 p-2 dark:border-amber-900" data-testid="detail-reasons">
          <h4 className="mb-1 font-semibold">Why it is flagged</h4>
          <ul className="space-y-1">
            {plainGroups(node.reasons).map((g) => (
              <li key={g.title} className="flex flex-wrap items-baseline gap-x-2">
                <ReasonBadge group={g} />
                <span>{g.means}</span>
                <span className="font-mono text-[10px] text-neutral-500">{g.codes.join(", ")}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {context && (
        <section className="mb-3 rounded border border-violet-200 p-2 dark:border-violet-900" data-testid="what-it-did">
          <h4 className="mb-1 font-semibold">What it did</h4>
          {lines(node.digest, b, context, true).map((l, i) => <LineRow key={i} line={l} />)}
        </section>
      )}
      <details className="rounded border border-neutral-200 p-2 dark:border-neutral-800" data-testid="proof">
      <summary className="cursor-pointer select-none font-semibold">Proof: digests, signature and every signed field</summary>
      <dl className="my-2 grid grid-cols-[auto_1fr] gap-x-3 font-mono text-[11px]">
        <dt className="text-neutral-500">digest</dt><dd className="break-all">{node.digest} <CopyButton text={node.digest} /></dd>
        <dt className="text-neutral-500">prev</dt><dd className="break-all">{b.prev ?? "none"}</dd>
        <dt className="text-neutral-500">parents</dt><dd className="break-all">{b.parents?.join(" ") || "none"}</dd>
        <dt className="text-neutral-500">observed at</dt>
        <dd>{clock(b.t?.observed_at)} (the edge's clock; only links fix order)</dd>
        <dt className="text-neutral-500">signed by</dt><dd className="break-all">{b.sig?.kid ?? "none"}</dd>
      </dl>
      <table className="w-full font-mono text-[11px]">
        <thead><tr className="text-left text-neutral-500"><th>field</th><th>value</th><th>provenance</th></tr></thead>
        <tbody>
          {fields(b).map(([pointer, value, label]) => (
            <tr key={pointer} className="align-top">
              <td className="pr-2">{pointer}</td>
              <td className="break-all pr-2">{JSON.stringify(value)}</td>
              <td className={label ? "" : "text-neutral-500"}>{label ?? "no label"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </details>
    </div>
  );
}

/** A small button that copies *text*. */
function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="ml-1 font-sans text-violet-700 underline decoration-dotted dark:text-violet-300"
            onClick={() => void navigator.clipboard?.writeText(text).then(() => setDone(true), () => undefined)}>
      {done ? "copied" : "copy"}
    </button>
  );
}

function Findings({ run, verified }: { run: RunData; verified: Verified }) {
  const recorded = run.report != null;
  const reportOk = recorded && !verified.mismatches.some((m) => m.startsWith("the recorded report"));
  return (
    <div data-testid="findings">
      <h3 className="mb-1 font-semibold">Verification</h3>
      <p>
        Classification: {verified.report?.verification.classification ?? "none"}
        {reportOk && "; the recorded report matches the one computed here"}
        {run.incidents !== undefined && !verified.mismatches.some((m) => m.startsWith("the incident list"))
          && "; the exported incident list matches the one computed here"}
      </p>
      {verified.status.state === "failed" && (
        <ul className="mt-1 list-disc pl-4 text-red-700 dark:text-red-400">
          {verified.status.reasons.map((r) => <li key={r}>{r}</li>)}
        </ul>
      )}
      <p className="mt-3 text-neutral-500">
        Verified means: every block is signed by a key pinned in the contract, each edge's chain is
        complete from its first block to its last, and the run has one end. It does not show that the
        record is complete, that an edge is honest, or why the agent acted.
      </p>
      <p className="mt-1 text-neutral-500">Choose a step or an incident to see its block.</p>
    </div>
  );
}

/** "sha256:" of a name's UTF-8 bytes, as the edges hash a name that is not an identifier. */
async function sha256Name(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return `sha256:${[...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** Whether *el* (a scrolling row, once in the page) has more to scroll to on
 * the left or the right, kept up to date as it scrolls and changes size. */
function useMoreSideways(el: HTMLElement | null): "" | "left" | "right" | "both" {
  const [more, setMore] = useState<"" | "left" | "right" | "both">("");
  useEffect(() => {
    if (!el) return;
    const check = () => {
      const left = el.scrollLeft > 1;
      const right = el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
      setMore(left && right ? "both" : left ? "left" : right ? "right" : "");
    };
    check();
    el.addEventListener("scroll", check, { passive: true });
    const sizes = new ResizeObserver(check);
    sizes.observe(el);
    for (const child of el.children) sizes.observe(child);
    return () => {
      el.removeEventListener("scroll", check);
      sizes.disconnect();
    };
  }, [el]);
  return more;
}

/** The mask that fades a row's edges where it has more to scroll to. */
function fadeAt(more: "" | "left" | "right" | "both"): CSSProperties | undefined {
  if (!more) return undefined;
  const start = more === "left" || more === "both" ? "transparent, black 24px" : "black";
  const end = more === "right" || more === "both" ? "black calc(100% - 24px), transparent" : "black";
  const mask = `linear-gradient(to right, ${start}, ${end})`;
  return { maskImage: mask, WebkitMaskImage: mask };
}
