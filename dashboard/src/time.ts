// Every time on the page in one form: this computer's local time, with its
// zone as the browser names it ("IST", "PST"; where it has no name for the
// zone, the offset, such as "GMT+5:30").

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

function zoneOf(d: Date): string {
  try {
    const part = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" })
      .formatToParts(d).find((p) => p.type === "timeZoneName");
    if (part) return part.value;
  } catch {
    // no Intl time zone names here: fall back to the offset
  }
  const offset = -d.getTimezoneOffset();
  return `UTC${offset < 0 ? "-" : "+"}${pad(Math.floor(Math.abs(offset) / 60))}:${pad(Math.abs(offset) % 60)}`;
}

/** *value* (milliseconds since the epoch, or an ISO 8601 string) in local time:
 * "2026-11-28 04:31:35.250 IST", or with *short* "28 Nov, 04:31 IST". A value
 * that is not a time is "unknown"; a string that is not one is shown as it is. */
export function clock(value: unknown, short = false): string {
  const ms = typeof value === "number" ? value : typeof value === "string" ? Date.parse(value) : NaN;
  if (!Number.isFinite(ms)) return typeof value === "string" && value ? value : "unknown";
  const d = new Date(ms);
  if (short) {
    const month = d.toLocaleString(undefined, { month: "short" });
    return `${d.getDate()} ${month}, ${pad(d.getHours())}:${pad(d.getMinutes())} ${zoneOf(d)}`;
  }
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)} ${zoneOf(d)}`;
}
