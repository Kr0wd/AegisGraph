/** Client-side check of an Analyze submission. It mirrors the backend rules (app/ingest/submission.py) so a typo is
 *  caught before a request; the API validates again and is the authority. */
export type SubmissionKind = "url" | "domain" | "ip" | "email" | "hash" | "cve" | "actor";
export type SubmissionCheck = { ok: true; kind: SubmissionKind } | { ok: false; error: string };

const HASH_LENGTHS = [32, 40, 64]; // md5, sha1, sha256
const CVE = /^CVE-(\d{4})-\d{4,7}$/i;
const ACTOR = /^actor\s*:(.*)$/is;
const ACTOR_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9 ._'-]{0,62}[A-Za-z0-9._'])?$/;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export const SUBMISSION_HINT = "URL, domain, IP address, email, file hash (MD5, SHA-1, SHA-256), CVE ID, or actor:NAME";

export function checkSubmission(raw: string): SubmissionCheck {
  const s = raw.trim();
  if (!s) return { ok: false, error: "Enter something to analyze." };
  if (s.length > 2048) return { ok: false, error: "That is too long (2048 characters at most)." };

  const actor = ACTOR.exec(s);
  if (actor) {
    const name = actor[1]!.trim().replace(/ +/g, " ");
    return ACTOR_NAME.test(name)
      ? { ok: true, kind: "actor" }
      : { ok: false, error: "Actor names use letters, digits, spaces and . _ ' - (up to 64 characters), e.g. actor:APT29." };
  }
  if (/[\p{C}\p{Z}]/u.test(s) || s.includes(String.fromCharCode(92))) return { ok: false, error: "That contains characters that are not allowed." };
  if (/^[0-9a-f]+$/i.test(s) && HASH_LENGTHS.includes(s.length)) return { ok: true, kind: "hash" };
  const cve = CVE.exec(s);
  if (cve) {
    const year = Number(cve[1]);
    return year >= 1999 && year <= 2999 ? { ok: true, kind: "cve" } : { ok: false, error: "That CVE year is not valid." };
  }
  if (/^[0-9a-f]+$/i.test(s) && s.length > 16) return { ok: false, error: "A file hash must be 32, 40 or 64 hex characters." };
  if (/^cve-/i.test(s)) return { ok: false, error: "A CVE ID looks like CVE-2021-44228." };

  if (s.includes("://")) return /^https?:\/\//i.test(s) ? { ok: true, kind: "url" } : { ok: false, error: "Only http and https URLs are accepted." };
  if (s.includes("@")) return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s) ? { ok: true, kind: "email" } : { ok: false, error: "That is not a valid email address." };
  if (/[/?#]/.test(s)) return { ok: true, kind: "url" };
  if (IPV4.test(s) || s.includes(":")) return { ok: true, kind: "ip" };
  if (/^[^\s.]+(\.[^\s.]+)+$/.test(s)) return { ok: true, kind: "domain" };
  return { ok: false, error: `That is not a URL, domain, IP address, email, file hash or CVE ID. For a threat actor, type actor:NAME.` };
}
