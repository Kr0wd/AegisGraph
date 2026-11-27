// DEMO DATA: synthetic sample indicators (documentation-reserved IPs, .test domains).
// This is NOT real threat intelligence. It is loaded only when the user clicks "Load demo data".
export const DEMO_INDICATORS = [
  { type: "actor", value: "Demo Actor", aliases: ["DA-1"] },
  { type: "domain", value: "login-update.demo.test" },
  { type: "domain", value: "cdn-static.demo.test" },
  { type: "ip", value: "203.0.113.7" },
  { type: "ip", value: "198.51.100.23" },
  { type: "hash", value: "d41d8cd98f00b204e9800998ecf8427e" },
  { type: "cve", value: "CVE-2021-44228" },
];

export const DEMO_RELATIONSHIPS = [
  { source: "actor:Demo Actor", relation: "uses", target: "domain:login-update.demo.test" },
  { source: "actor:Demo Actor", relation: "uses", target: "hash:d41d8cd98f00b204e9800998ecf8427e" },
  { source: "domain:login-update.demo.test", relation: "resolves_to", target: "ip:203.0.113.7" },
  { source: "domain:cdn-static.demo.test", relation: "resolves_to", target: "ip:203.0.113.7" },
  { source: "hash:d41d8cd98f00b204e9800998ecf8427e", relation: "communicates_with", target: "ip:198.51.100.23" },
  { source: "hash:d41d8cd98f00b204e9800998ecf8427e", relation: "exploits", target: "cve:CVE-2021-44228" },
];