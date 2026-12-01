"""AbuseIPDB (https://docs.abuseipdb.com/#check-endpoint). Free key, 1,000 CHECK requests per day.

GET /api/v2/check?ipAddress=<ip>&maxAgeInDays=90, key in the `Key` header, IP addresses only. The service gives a
0-100 abuse confidence score and a report count rather than a yes/no, so "listed" here means a score above 0
(LISTED_ABOVE); the numbers are always passed through so a consumer can apply its own threshold.
"""

from urllib.parse import urlencode

from app.ingest.submission import Submission
from app.intel.base import BadResponse, Fact, Provider, Request, Status

HOST = "api.abuseipdb.com"
MAX_AGE_DAYS = 90
LISTED_ABOVE = 0


class AbuseIPDB(Provider):
    name = "abuseipdb"
    version = "v2"
    kinds = frozenset({"ip"})
    breaker_threshold, backoff_base_s, backoff_max_s = 2, 60.0, 3600.0  # a 1,000/day quota: back off sooner and longer (a 429 opens at once)

    def request(self, sub: Submission, key: str) -> Request | None:
        query = urlencode({"ipAddress": sub.host, "maxAgeInDays": MAX_AGE_DAYS})
        return Request(
            HOST, "GET", f"/api/v2/check?{query}", {"Key": key, "Accept": "application/json", "User-Agent": "AegisGraph"},
            None, f"check:{sub.host}",
        )

    def parse(self, sub: Submission, data: dict) -> tuple[Status, dict[str, Fact]]:
        d = data["data"]
        score, reports = d["abuseConfidenceScore"], d["totalReports"]
        if not (isinstance(score, int) and isinstance(reports, int)) or isinstance(score, bool) or not 0 <= score <= 100:
            raise BadResponse
        facts: dict[str, Fact] = {"abuse_confidence_score": score, "total_reports": reports,
                                  "max_age_days": MAX_AGE_DAYS}
        return ("listed" if score > LISTED_ABOVE else "not_listed"), facts
