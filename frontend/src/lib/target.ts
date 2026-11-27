export type ParseResult = { ok: true; type: string; value: string; id: string } | { ok: false; error: string };

const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const good = (type: string, value: string): ParseResult => ({ ok: true, type, value, id: `${type}:${value}` });
const bad = (error: string): ParseResult => ({ ok: false, error });

/** Turn what a user typed (URL, domain, IP, CVE, file hash) into an indicator. The API re-validates. */
export function parseTarget(raw: string): ParseResult {
  const s = raw.trim();
  if (!s) return bad("Enter a domain, URL, IP address, CVE ID or file hash.");
  if (/^CVE-\d{4}-\d{4,}$/i.test(s)) return good("cve", s.toUpperCase());
  if (/^[0-9a-f]+$/i.test(s) && [32, 40, 64].includes(s.length)) return good("hash", s.toLowerCase());

  let host = s;
  if (SCHEME.test(s) || /[/?#]/.test(s)) {
    try {
      host = new URL(SCHEME.test(s) ? s : `http://${s}`).hostname;
    } catch {
      return bad("That doesn't look like a valid URL.");
    }
  } else if (/^[^:[\]]+:\d+$/.test(s)) {
    host = s.split(":")[0]!; // host:port
  }
  host = host.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();

  if (IPV4.test(host) || host.includes(":")) return good("ip", host);
  if (DOMAIN.test(host)) return good("domain", host);
  return bad(`"${s}" is not a valid domain, URL, IP address, CVE ID or file hash.`);
}