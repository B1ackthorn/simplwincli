from __future__ import annotations

import asyncio
import re

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client

from mcp_server import simpl_mcp as server
from mcp_server.access.catalog import TOOL_CLASSES


@pytest.fixture(scope="module")
def served():
    async def read():
        async with Client(server.mcp) as client:
            prompt = await client.get_prompt("diagnose-misbehaving-program")
            resource = await client.read_resource("simpl://diagnose")
            prompts = await client.list_prompts()
            tools = await client.list_tools()
        assert len(prompt.messages) == 1
        assert len(resource) == 1
        return {
            "prompt": prompt.messages[0].content.text,
            "resource": resource[0].text,
            "description": next(
                item.description
                for item in prompts
                if item.name == "diagnose-misbehaving-program"
            ),
            "tools": {item.name for item in tools},
        }

    return asyncio.run(read())


@pytest.fixture(params=("prompt", "resource"))
def guide(request, served):
    return " ".join(served[request.param].split())


def test_prompt_and_resource_serve_the_same_shared_guidance(served):
    assert served["prompt"] == served["resource"]
    assert served["prompt"].endswith(server._DIAGNOSE_PROMPT)
    assert served["prompt"].startswith("## On this connection")


def test_field_session_is_the_live_observation_route_without_deployment(guide):
    for requirement in (
        "field_open()",
        "field_probe()",
        "field_close()",
        "needs no build, deployment record or project lock",
        "not a prerequisite for field observation",
    ):
        assert requirement in guide


def test_prompt_listing_describes_current_authority_boundaries(served):
    description = served["description"].lower()
    assert "read-only" in description
    assert "authorization" in description
    assert "ide re-link" not in description
    assert "oracle and diff first" not in description


def test_guidance_tool_references_are_registered_and_classified(guide, served):
    referenced = set(re.findall(r"`([a-z][a-z0-9_]*)\(", guide))
    assert {
        "controller_capabilities",
        "controller_route",
        "program_inspection_page",
        "classify_module_change",
        "plan_module_upgrade",
        "plan_program_edit_intent",
        "compare_lpz_artifacts",
        "scenario_probe",
    } <= referenced
    assert referenced <= served["tools"]
    assert referenced <= TOOL_CLASSES.keys()


def test_bounded_module_routes_replace_blanket_ide_requirements(guide):
    for requirement in (
        "fixed-shape UMC",
        "unchanged source",
        "immutable before/after",
        "migration-required",
        "unverifiable",
        "typed refusal",
        "insert-module",
        "module_upgrade_request_schema()",
        "bundle_module_upgrade()",
    ):
        assert requirement in guide
    assert "IDE only" not in guide
    assert "upgrading the module version headless" not in guide


def test_content_comparison_preserves_identity_without_runtime_proof(guide):
    for requirement in (
        "Package/member hashes and byte comparisons",
        "content identity",
        "identical",
        "classified-rebuild-variance-only",
        "different",
        "unclassified",
        "neither semantic nor runtime equivalence",
    ):
        assert requirement in guide
    assert "never on `.lpz` byte-diff" not in guide
    assert "fully nondeterministic" not in guide


def test_read_only_diagnosis_does_not_require_stimulus_or_repair(guide):
    for requirement in (
        "No live access is required",
        "Read permission does not authorize stimulus or repair",
        "Do not deploy merely to obtain missing diagnostic evidence",
        "without stimulus",
        "Missing observations remain unknown",
    ):
        assert requirement in guide
    assert "Do not proceed to source-reading until" not in guide
    assert "always drive a deliberate stim/action" not in guide


def test_semantic_findings_remain_hypotheses_until_supported(guide):
    for requirement in (
        "local controller transport",
        "remote device selection",
        "hostnames or player names",
        "hypothesis",
        "not a demonstrated user-facing outage",
        "connected, commanding, returned feedback, and visible behavior",
        "may-affect",
        "change-only",
    ):
        assert requirement in guide
    assert "that is your root cause" not in guide


def test_provider_and_live_acceptance_limits_remain_explicit(guide):
    for requirement in (
        "vendor-built live probe route is read-only",
        "same-target",
        "cross-device recovery",
        "fresh-client operation status",
        "Unproven / out of scope",
    ):
        assert requirement in guide


def test_shared_guidance_uses_locked_assets_without_site_history(guide):
    assert "locked central AssetStore/catalog" in guide
    assert "Do not search donor projects" in guide
    assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", guide)
    for historical_detail in (
        "SESSION_FRICTION_NOTES",
        "Biamp",
        "Trinnov",
        "Sonos",
        "working sibling program",
    ):
        assert historical_detail not in guide
