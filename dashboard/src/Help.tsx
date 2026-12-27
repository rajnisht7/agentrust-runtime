import { useEffect, type ReactNode } from "react";

/** Keyboard shortcuts and the words the dashboard uses, in one place. */
export function Help({ onClose }: { onClose: () => void }) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Help" data-testid="help"
           className="max-h-full w-full max-w-2xl overflow-y-auto rounded-xl bg-white p-5 text-sm shadow-xl dark:bg-neutral-900"
           onClick={(e) => e.stopPropagation()}>
        <div className="mb-3 flex items-center">
          <h2 className="text-base font-semibold">Help</h2>
          <button type="button" onClick={onClose} data-testid="help-close" aria-label="Close"
                  className="ml-auto rounded px-2 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-800">✕</button>
        </div>

        <h3 className="mb-1 mt-2 font-semibold">Keys</h3>
        <dl className="grid grid-cols-[10rem_minmax(0,1fr)] gap-x-3 gap-y-1" data-testid="help-keys">
          <Key k="?">this help</Key>
          <Key k="Esc">close a window or this help</Key>
          <Key k="↑ ↓  or  j k">in the list view: the step before or after</Key>
          <Key k="← →">in the list view: fold or unfold the step's turn</Key>
          <Key k="n">in the list view: the next problem</Key>
          <Key k="/">in the list view: search the steps</Key>
          <Key k="↑ ↓">on the bar above the panel: make the panel taller or shorter (or drag it)</Key>
          <Key k="Ctrl + wheel">in the timeline: zoom where the pointer is; drag the chart to move along the run</Key>
          <Key k="Alt + ← →">the browser's Back and Forward: every page here has its own link</Key>
        </dl>

        <h3 className="mb-1 mt-4 font-semibold">What you can do</h3>
        <dl className="grid grid-cols-[10rem_minmax(0,1fr)] gap-x-3 gap-y-1.5" data-testid="help-actions">
          <Word w="Graph · List · Timeline">Three ways to read a run: the steps and their signed links, turn by turn
            top to bottom, or on a time axis with where the time went.</Word>
          <Word w="Replay">Play a run back step by step, by its own timing or at a steady pace.</Word>
          <Word w="Compare">Two runs side by side: figures, contracts, tools, signals, and where they part.</Word>
          <Word w="Export">A run as evidence: one HTML page that verifies it again offline, or JSON.</Word>
          <Word w="Inside runs">Search inside runs: tools, signals, approvals, commands, files, addresses.</Word>
          <Word w="Approvals">Every action you allowed or denied, across runs, and how long agents waited.</Word>
          <Word w="Agents">Who each agent in the run is, what it may do and must ask; revoke and restore here.</Word>
          <Word w="Add to controls">Make a rule (restrict or prefer) of a step or the run, for the agent's next runs.</Word>
          <Word w="Add a rule">While a run goes on: a rule for the rest of this run only, signed into its record. Or
            restart the agent with new rules (runs <code>agentrust &lt;agent&gt;</code> started).</Word>
          <Word w="The agent asks">A question the agent asks you (cMCP's person.ask tool): answer it in its form, or
            decline. The agent waits for you, 5 minutes at most.</Word>
          <Word w="Details">What each step did, from its signed record and the content kept with it.</Word>
        </dl>

        <h3 className="mb-1 mt-4 font-semibold">Words</h3>
        <dl className="grid grid-cols-[10rem_minmax(0,1fr)] gap-x-3 gap-y-1.5" data-testid="help-words">
          <Word w="Run">One recorded session of an agent, from its start to its end.</Word>
          <Word w="Edge">A recorder that signs what it sees: the wrapper (starts and ends the agent), the model gateway
            (model calls and your approvals), cMCP (tool calls and their policy), the watch (what the agent did on this
            machine) and cA2A (tasks handed to other agents).</Word>
          <Word w="Step">One signed block an edge wrote. Signed links between steps fix their order; steps no link
            orders are listed by the edges' clocks.</Word>
          <Word w="Contract">What the person who started the run signed: who asks, what the agent may use, its limits,
            what needs your approval, and your rules.</Word>
          <Word w="Verified">Every step is signed by a key the contract pins, each edge's chain is complete, and the run
            has one end. It does not show that an edge is honest, or why the agent acted.</Word>
          <Word w="Signal">A rule that fired on the record. "Findings" (like a first use of a tool) are normal, worth a look;
            "hard rule" ones are the ones to check.</Word>
          <Word w="Tier">How much was observed. In the quick tier each edge's key is made on this machine for the run,
            and the agent's own tools (shell, files, web) are only seen if the watch is on.</Word>
          <Word w="signed">Read from a signed step.</Word>
          <Word w="derived">Worked out here from signed facts, by the rule the text states.</Word>
          <Word w="matches record">Content kept beside the run, checked here against the commitment a step signed.</Word>
          <Word w="Commitment">A keyed hash that stands for content in a step without revealing it; whoever holds the
            run's key can check content against it.</Word>
        </dl>
      </div>
    </div>
  );
}

function Key({ k, children }: { k: string; children: ReactNode }) {
  return (
    <>
      <dt><kbd className="rounded border border-neutral-300 bg-neutral-50 px-1.5 font-mono text-xs dark:border-neutral-700 dark:bg-neutral-800">{k}</kbd></dt>
      <dd className="text-neutral-700 dark:text-neutral-300">{children}</dd>
    </>
  );
}

function Word({ w, children }: { w: string; children: ReactNode }) {
  return (
    <>
      <dt className="font-medium">{w}</dt>
      <dd className="text-neutral-700 dark:text-neutral-300">{children}</dd>
    </>
  );
}
