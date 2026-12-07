"""Inspect one complete direct-Fable cost report without assigning a charge to an attempt.

The caller owns read-only collection, verification of its origin, and custody of the
originals. This module has no transport, credentials, ledger or settlement operation.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import hashlib
import json
import re
from urllib.parse import urlencode

from .contracts import ContractError, require
from .providers import FABLE

ENDPOINT = "https://api.anthropic.com/v1/organizations/analytics/cost"
API_VERSION = "2026-10-21"
BETA_HEADER = "analytics-usage-cost-2026-08-24"
GROUPS = ("workspace_id", "api_key_id", "model", "service_tier", "product")
MAX_REPORT_BYTES = 64 * 1024


def _utc(value: str) -> datetime:
    # Accept exact UTC instants without rounding a provider timestamp.
    require(
        type(value) is str
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)",
            value,
        ),
        "Expected an RFC 3339 UTC timestamp",
    )
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise ContractError("Invalid UTC timestamp") from None


@dataclass(frozen=True)
class FableCostWindow:
    workspace_id: str
    api_key_id: str  # The provider's tagged identifier, never an API credential.
    starting_at: str
    ending_at: str

    def request_url(self) -> str:
        require(
            type(self.workspace_id) is str
            and re.fullmatch(r"wrkspc_[A-Za-z0-9]{1,100}", self.workspace_id),
            "Expected a tagged workspace ID",
        )
        require(
            type(self.api_key_id) is str
            and re.fullmatch(r"apikey_[A-Za-z0-9]{1,100}", self.api_key_id),
            "Expected a tagged API key ID",
        )
        start, end = _utc(self.starting_at), _utc(self.ending_at)
        width = end - start
        require(
            start.second == start.microsecond == 0
            and (
                width == timedelta(minutes=1) or (start.minute == 0 and width == timedelta(hours=1))
            ),
            "Expected exactly one aligned UTC minute or hour",
        )
        # Filter only the workspace. Other keys, models, products and tiers must
        # remain visible as competing rows. No input cursor or cost-type split.
        params = [
            ("starting_at", self.starting_at),
            ("ending_at", self.ending_at),
            ("time_bucket_width", "1m" if width == timedelta(minutes=1) else "1h"),
            ("workspace_ids[]", self.workspace_id),
            ("limit", "2"),
        ]
        params.extend(("group_by[]", field) for field in GROUPS)
        return ENDPOINT + "?" + urlencode(params)


@dataclass(frozen=True)
class FableCostObservation:
    scope: FableCostWindow
    source_sha256: str
    observed_at: datetime
    data_refreshed_at: str
    # Anthropic amounts are decimal strings in cents. Neither value is an invoice.
    post_discount_pre_credit_nano_usd: int
    list_nano_usd: int


def _fields(value, expected):
    require(type(value) is dict and set(value) == set(expected), "Unexpected cost report fields")


def _unique(pairs):
    record = {}
    for key, value in pairs:
        require(key not in record, "Duplicate cost report field")
        record[key] = value
    return record


def _nano_usd(cents):
    require(
        type(cents) is str and re.fullmatch(r"(?:0|[1-9][0-9]{0,11})\.[0-9]{6}", cents),
        "Expected nonnegative USD cents at the reported six-decimal precision",
    )
    # One millionth of a cent is 10 nano-USD. No binary float or rounding.
    value = int(cents.replace(".", "")) * 10
    require(value <= 2**63 - 1, "Cost report amount exceeds the ledger representation")
    return value


def parse_singleton_cost(
    window: FableCostWindow,
    *,
    request_url: str,
    request_method: str,
    api_version: str,
    beta_header: str,
    http_status: int,
    response_bytes: bytes,
    observed_at: datetime
) -> FableCostObservation:
    """Parse a retained response to the *first page* of the expected GET.

    Even a complete singleton lacks Anthropic's message/request ID. Do not treat
    a returned observation as proof of source authentication or exclusive ownership.
    """
    require(
        request_method == "GET"
        and api_version == API_VERSION
        and beta_header == BETA_HEADER
        and request_url == window.request_url()
        and type(http_status) is int
        and http_status == 200,
        "Expected a successful response to the exact workspace cost query",
    )
    require(
        isinstance(observed_at, datetime) and observed_at.utcoffset() == timedelta(0),
        "UTC observation time required",
    )
    require(
        type(response_bytes) is bytes and 0 < len(response_bytes) <= MAX_REPORT_BYTES,
        "Cost report byte bound exceeded",
    )
    try:
        page = json.loads(response_bytes.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError):
        raise ContractError("Invalid cost report JSON") from None
    _fields(page, ("data", "has_more", "next_page", "data_refreshed_at"))
    require(
        page["has_more"] is False and page["next_page"] is None,
        "A complete single page is required",
    )
    start, end = _utc(window.starting_at), _utc(window.ending_at)
    refreshed = _utc(page["data_refreshed_at"])
    require(
        end <= refreshed <= observed_at.astimezone(UTC),
        "Cost data does not cover the observation window",
    )
    rows = page["data"]
    require(type(rows) is list and len(rows) == 1, "Expected exactly one workspace cost row")
    row = rows[0]
    _fields(row, ("starting_at", "ending_at", "group", "cost"))
    require(
        _utc(row["starting_at"]) == start and _utc(row["ending_at"]) == end,
        "Response belongs to a different time bucket",
    )
    group = row["group"]
    require(type(group) is dict, "Missing cost grouping")
    expected = {
        "workspace_id": window.workspace_id,
        "api_key_id": window.api_key_id,
        "model": FABLE.model,
        "service_tier": "standard",
        "product": "messages_api",
    }
    require(
        {k: v for k, v in group.items() if v is not None} == expected,
        "Cost group does not match the exact direct Fable scope",
    )
    cost = row["cost"]
    _fields(cost, ("amount", "list_amount", "currency", "requests"))
    require(
        cost["currency"] == "USD" and type(cost["requests"]) is int and cost["requests"] == 1,
        "One aggregate USD Messages API request is required",
    )
    discounted = _nano_usd(cost["amount"])
    listed = _nano_usd(cost["list_amount"])
    require(discounted <= listed, "Discounted cost exceeds list price in this profile")
    return FableCostObservation(
        window,
        hashlib.sha256(response_bytes).hexdigest(),
        observed_at,
        page["data_refreshed_at"],
        discounted,
        listed,
    )
