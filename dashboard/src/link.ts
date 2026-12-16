// Links into the page.

/** The run a link names (`#run=NAME`, as `agentrust <agent>` opens the page), or null. */
export function runInLink(hash: string): string | null {
  const match = /^#run=([^&]+)$/.exec(hash);
  if (!match) return null;
  try {
    const name = decodeURIComponent(match[1] ?? "");
    return name && !name.includes("/") ? name : null;
  } catch {
    return null;
  }
}
