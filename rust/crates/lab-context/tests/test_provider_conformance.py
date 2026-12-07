"""Pure fixture comparison with existing adapters; never uses a transport.

Run with research-lab/src on PYTHONPATH. Cargo tests compare compiler output to
these exact fixtures; this test independently checks the existing adapter side.
"""
import json
from pathlib import Path

from research_lab.contracts import canonical_json
from research_lab.providers import FABLE, KIMI, PreparedRequest, ProviderAdapter, TransportResponse, provider_report_material


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def forbidden_transport(*args, **kwargs):
    raise AssertionError("Context conformance must never send or probe a provider")


def test_kimi_matched_report_source_is_a_complete_normalized_transport_observation():
    source = json.loads((FIXTURES / "kimi-matched-source.json").read_bytes())
    request = PreparedRequest(KIMI, canonical_json(source["request"]))
    ProviderAdapter(KIMI, transport=forbidden_transport).validate_prepared(request)
    transport = source["transport"]
    report, continuation = provider_report_material(request, TransportResponse(
        transport["status"], transport["headers"], canonical_json(transport["body"])))
    assert report == canonical_json(source["normalized_report"])
    assert continuation == canonical_json(source["private_continuation"])


def test_request_fixtures_match_existing_pure_adapter_prepare():
    source = json.loads((FIXTURES / "input.json").read_bytes())
    system = (FIXTURES / "system.txt").read_text()
    inventory = {item["id"]: item for item in source["inventory"]}
    materials = [
        {key: inventory[identity][key] for key in ("id", "group", "sha256", "content")}
        for identity in source["ordered_ids"]
    ]
    content = canonical_json({"owner_messages": source["messages"], "materials": materials}).decode()
    for route, name in ((FABLE, "fable-request.json"), (KIMI, "kimi-request.json")):
        prepared = ProviderAdapter(route, transport=forbidden_transport).prepare(
            [{"role": "user", "content": content}],
            max_output_tokens=source["max_output_tokens"], system=system,
        )
        assert prepared.body == (FIXTURES / name).read_bytes()
