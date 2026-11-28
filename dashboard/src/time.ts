// Every time on the page in one form: this computer's local time, with its
// zone's abbreviation ("IST", "PST"; where no English locale names the zone,
// the offset, such as "GMT+5:30").

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

// A locale names only the zones common where it is used (en-US: PST, but
// GMT+5:30 for India; en-IN: IST). So when the browser's own locale gives just
// an offset, English locales that may know the zone are asked in turn.
const NAMING = [undefined, "en-US", "en-IN", "en-GB", "en-AU", "en-CA", "en-NZ", "en-ZA", "en-SG", "en-IE"];
const named = new Map<string, string>();

function zoneOf(d: Date): string {
  const offset = -d.getTimezoneOffset();
  const fallback = `UTC${offset < 0 ? "-" : "+"}${pad(Math.floor(Math.abs(offset) / 60))}:${pad(Math.abs(offset) % 60)}`;
  // Cached by offset: a zone's name changes only with the offset (summer time).
  const key = `${offset}`;
  const found = named.get(key);
  if (found) return found;
  let name = fallback;
  try {
    for (const locale of NAMING) {
      const part = new Intl.DateTimeFormat(locale, { timeZoneName: "short" })
        .formatToParts(d).find((p) => p.type === "timeZoneName")?.value;
      if (part && !/^(GMT|UTC)/.test(part)) {
        name = part;
        break;
      }
      if (part && name === fallback) name = part; // the browser's own offset form
    }
  } catch {
    // no Intl time zone names here: the offset
  }
  named.set(key, name);
  return name;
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
