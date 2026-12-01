"""abuse.ch URLhaus (https://urlhaus-api.abuse.ch/). Free; needs an Auth-Key from https://auth.abuse.ch/.

URLs go to POST /v1/url/ ("url=<normalized url>"), domains and IPv4 addresses to POST /v1/host/ ("host=<host>").
It lists malware-distribution URLs and hosts only: not listed here says nothing about phishing or other abuse.
Documented `query_status`: ok (listed), no_results (not listed); anything else is not an answer.
"""

from urllib.parse import urlencode

from app.ingest.submission import Submission
from app.intel.base import BadResponse, Fact, Provider, Request, Status, clean_text

HOST = "urlhaus-api.abuse.ch"


class URLhaus(Provider):
    name = "urlhaus"
    version = "v1"
    kinds = frozenset({"url", "domain", "ip"})
    breaker_threshold, backoff_base_s, backoff_max_s = 3, 30.0, 900.0  # no published limit: open after 3 failures, 30 s to 15 min

    def request(self, sub: Submission, key: str) -> Request | None:
        if sub.kind == "url":
            path, field = "/v1/url/", ("url", sub.value)
        elif ":" in sub.host:
            return None  # the host endpoint documents IPv4 addresses, host names and domains only
        else:
            path, field = "/v1/host/", ("host", sub.host)
        return Request(
            HOST, "POST", path,
            {"Auth-Key": key, "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded",
             "User-Agent": "AegisGraph"},
            urlencode([field]).encode(), f"{path}{field[1]}",
        )

    def parse(self, sub: Submission, data: dict) -> tuple[Status, dict[str, Fact]]:
        match data.get("query_status"):
            case "no_results":
                return "not_listed", {}
            case "ok":
                pass
            case _:
                raise BadResponse
        facts: dict[str, Fact] = {}
        if sub.kind == "url":
            for name, field in (("url_status", "url_status"), ("threat", "threat")):
                if field in data:
                    facts[name] = clean_text(data[field])
        else:
            facts["url_count"] = int(data["url_count"])
        for name, value in (data.get("blacklists") or {}).items():
            if name in ("spamhaus_dbl", "surbl"):
                facts[name] = clean_text(value)
        return "listed", facts
