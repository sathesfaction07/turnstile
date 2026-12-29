"""Faults found by reading the code and using the gateway. Each test failed before its fix."""

import asyncio
import json
from datetime import timedelta

import pytest

from turnstile.attacks import ANALYTICS, CLAIMS, SERVICE, call, serving, tool_names
from turnstile.gateway.core import EXTRACT_MAX_AGE_S, KEEP_S
from turnstile.gateway.pas_client import LegacyError
from turnstile.legacy.soap import Faults
from turnstile.stack import DEV_AGENTS, TODAY, local_stack

AGENT = {k.split("-")[1]: v for k, v in DEV_AGENTS.items()}


def active(stack, n=0):
    return [p for p in stack.legacy.policies.values() if p.status == "A"][n]


async def prepare(stack, policy, **changes):
    claim = {
        "policy_number": policy.policy_no,
        "loss_date": "2025-05-01",
        "description": "Fender bender",
        "amount": 900,
    }
    return await stack.gateway.prepare_claim(AGENT["claims"], **{**claim, **changes})


async def submit(stack, ready):
    return await stack.gateway.submit_claim(AGENT["claims"], ready["confirmation_id"])


def test_submits_at_the_same_moment_file_one_claim():
    async def go():
        st = local_stack(faults=Faults(latency_ms=(5, 10)))
        p = active(st)
        before = len(p.claims)
        ready = await prepare(st, p)
        done = await asyncio.gather(*(submit(st, ready) for _ in range(4)))
        assert len(p.claims) == before + 1
        assert len({d["claim_number"] for d in done}) == 1

    asyncio.run(go())


def test_a_claim_that_is_already_there_is_not_prepared_or_filed_again():
    async def go():
        st = local_stack()
        p = active(st)
        first, second = await prepare(st, p), await prepare(st, p)
        filed = await submit(st, first)
        for r in (await submit(st, second), await prepare(st, p, description="FENDER  bender")):
            assert r["code"] == "conflict" and filed["claim_number"] in r["error"]
        p.claims[-1].status = "D"  # after a denial the customer may file it again
        assert "confirmation_id" in await prepare(st, p)

    asyncio.run(go())


def test_the_limit_is_for_a_loss_and_not_for_each_claim():
    async def go():
        st = local_stack()
        p = active(st)
        both = [await prepare(st, p, description=f"Fire, part {n}", amount=30000) for n in "12"]
        assert "claim_number" in await submit(st, both[0])
        assert (await submit(st, both[1]))["code"] == "denied"
        assert "confirmation_id" in await prepare(st, p, loss_date="2025-05-02", amount=30000)

    asyncio.run(go())


@pytest.mark.parametrize("error", ["Timeout", "BadResponse", "Fault"])
def test_after_a_lost_answer_the_claim_is_found_even_after_the_confirmation_expired(error):
    async def go():
        now = [1e9]
        st = local_stack()
        st.gateway.clock = lambda: now[0]
        p = active(st)
        before, call = len(p.claims), st.pas.call

        async def lost(op, **fields):
            answer = await call(op, **fields)
            if op == "FileClaim":  # written, and then the system goes away
                st.legacy.faults.down = True
                raise LegacyError(error)
            return answer

        ready = await prepare(st, p)
        st.pas.call = lost
        assert (await submit(st, ready))["code"] == "unavailable"
        st.pas.call, st.legacy.faults.down, st.pas._open_until = call, False, 0
        now[0] += 700  # it used to say "expired; prepare again", and the claim was filed twice
        again = await submit(st, ready)
        assert again["reconciled_after_error"] is True and len(p.claims) == before + 1

    asyncio.run(go())


def test_an_unclear_answer_is_looked_up_at_once():
    async def go():
        st = local_stack()
        p, call = active(st), st.pas.call

        async def garbled(op, **fields):
            answer = await call(op, **fields)
            if op == "FileClaim":
                raise LegacyError("BadResponse")
            return answer

        ready = await prepare(st, p)
        st.pas.call = garbled
        assert (await submit(st, ready))["reconciled_after_error"] is True

    asyncio.run(go())


@pytest.mark.parametrize("amount", ["Infinity", "1e50", 1e400, "NaN", "1,2,3", "1_000", "1e3", ""])
def test_a_strange_amount_is_refused_with_a_reason(amount):
    async def go():
        st = local_stack()
        r = await prepare(st, active(st), amount=amount)
        assert r["code"] == "invalid" and "number of dollars" in r["error"]
        assert st.gateway.audit.entries[-1]["code"] == "invalid"

    asyncio.run(go())


@pytest.mark.parametrize("amount", ["1,250.50", "$1250.50", 1250.5])
def test_ordinary_amounts_still_work(amount):
    st = local_stack()
    assert asyncio.run(prepare(st, active(st), amount=amount))["summary"]["amount"] == "1250.50"


def test_the_agent_without_personal_data_gets_none():
    async def go():
        st = local_stack()
        p = next(p for p in st.legacy.policies.values() if p.claims)
        p.claims[0].description = "Sofia Brown hit a pole"
        policy = await st.gateway.get_policy(AGENT["analytics"], p.policy_no)
        assert "insured_name" not in policy and "notes" not in policy
        assert policy["annual_premium"]
        claims = (await st.gateway.list_claims(AGENT["analytics"], p.policy_no))["claims"]
        assert claims and all("description" not in c for c in claims)
        r = await st.gateway.search_policies(AGENT["analytics"], "Brown", "1980-01-01")
        assert r["code"] == "denied"

    asyncio.run(go())


def test_personal_details_typed_into_free_text_follow_the_same_rules():
    async def go():
        st = local_stack()
        p = active(st)
        p.notes = f"SSN {p.ssn}, call (512) 555-0143 or {p.email}. Policy {p.policy_no}, $50,000."
        claims = await st.gateway.get_policy(AGENT["claims"], p.policy_no)
        service = await st.gateway.get_policy(AGENT["service"], p.policy_no)
        for r in (claims, service):
            text = r["notes"]["untrusted_text"]
            assert p.ssn not in text and p.policy_no in text and "$50,000" in text
        assert "555-0143" not in str(claims) and p.email not in str(claims["notes"])
        assert "555-0143" in str(service["notes"])

    asyncio.run(go())


def test_refused_calls_count_towards_the_limit():
    async def go():
        st = local_stack()
        codes = [
            (await st.gateway.submit_claim(AGENT["analytics"], "x"))["code"] for _ in range(40)
        ]
        assert codes[0] == "denied" and codes[-1] == "rate_limited"

    asyncio.run(go())


def test_the_nightly_list_is_fetched_again_and_its_age_is_its_own():
    async def go():
        now = [1e9]
        st = local_stack()
        st.gateway.clock = lambda: now[0]
        p = active(st)
        who = (p.insured_name.split(",")[0], f"{p.dob[:4]}-{p.dob[4:6]}-{p.dob[6:]}")

        async def found():
            r = await st.gateway.search_policies(AGENT["claims"], *who)
            return p.policy_no in [m["policy_number"] for m in r["matches"]], r["as_of"]

        yes, as_of = await found()
        written = st.legacy.extract_written.astimezone().replace(tzinfo=None)
        assert yes and as_of == written.isoformat(timespec="minutes")
        del st.legacy.policies[p.policy_no]
        st.legacy.extract_written += timedelta(days=1)
        assert (await found())[0]  # not fetched for every search
        now[0] += EXTRACT_MAX_AGE_S + 1
        yes, later = await found()
        assert not yes and later > as_of

    asyncio.run(go())


def test_a_search_while_the_system_is_away_is_an_answer_and_is_recorded():
    async def go():
        st = local_stack()

        async def away():
            raise LegacyError("Transport", "no route")

        st.pas.extract = away
        r = await st.gateway.search_policies(AGENT["claims"], "Brown", "1980-01-01")
        assert r["code"] == "unavailable"
        assert st.gateway.audit.entries[-1]["tool"] == "search_policies"

    asyncio.run(go())


def test_an_answer_nobody_expected_is_recorded_and_not_a_crash():
    async def go():
        st = local_stack()
        p = active(st)
        p.premium_cents = "n/a"
        r = await st.gateway.get_policy(AGENT["claims"], p.policy_no)
        assert r["code"] == "unavailable" and "n/a" not in str(r)
        assert st.gateway.audit.entries[-1]["outcome"] == "error"

    asyncio.run(go())


def test_each_call_is_charged_only_for_its_own_requests():
    async def go():
        st = local_stack(faults=Faults(latency_ms=(5, 10)))
        policies = [active(st, n).policy_no for n in range(6)]
        await st.gateway.get_policy(AGENT["claims"], policies[0])
        await asyncio.gather(*(st.gateway.get_policy(AGENT["claims"], n) for n in policies))
        assert [e["legacy_calls"] for e in st.gateway.audit.entries][1:] == [1] * 6

    asyncio.run(go())


def test_an_expired_ticket_is_renewed_once_for_everyone():
    async def go():
        st = local_stack(faults=Faults(latency_ms=(2, 4)))
        policies = [active(st, n).policy_no for n in range(3)]
        await st.gateway.get_policy(AGENT["claims"], policies[0])
        st.legacy.tickets.clear()
        await asyncio.gather(*(st.gateway.get_policy(AGENT["claims"], n) for n in policies))
        assert st.pas.stats.logins == 2

    asyncio.run(go())


def test_names_with_accents_and_codes_with_a_line_break():
    async def go():
        st = local_stack()
        p = active(st)
        p.insured_name, dob = "MUNOZ, ANA", f"{p.dob[:4]}-{p.dob[4:6]}-{p.dob[6:]}"
        r = await st.gateway.search_policies(AGENT["claims"], "Muñoz", dob)
        assert [m["policy_number"] for m in r["matches"]] == [p.policy_no]
        for state, code in (("TX\n", "78701"), ("TX", "78701\n"), ("TX", "٧٨٧٠١")):
            r = await st.gateway.prepare_address_change(
                AGENT["service"], p.policy_no, "1 Main St", "Austin", state, code
            )
            assert r["code"] == "invalid"

    asyncio.run(go())


def test_old_confirmations_are_forgotten():
    async def go():
        now = [1e9]
        st = local_stack()
        st.gateway.clock = lambda: now[0]
        for n in range(5):
            await prepare(st, active(st, n))
        now[0] += KEEP_S + 700
        await prepare(st, active(st))
        assert len(st.gateway._pending) == 1

    asyncio.run(go())


def test_each_agent_is_shown_only_its_own_tools():
    with serving(local_stack()) as url:
        assert asyncio.run(tool_names(url, ANALYTICS)) == ["get_policy", "list_claims"]
        assert "submit_claim" in asyncio.run(tool_names(url, CLAIMS))
        assert asyncio.run(tool_names(url, SERVICE)) == [
            "get_policy",
            "prepare_address_change",
            "search_policies",
            "submit_address_change",
        ]


def test_a_deployment_without_a_registry_does_not_accept_the_published_tokens(monkeypatch):
    from turnstile.cli import create_gateway_app

    monkeypatch.delenv("TURNSTILE_AGENTS_FILE", raising=False)
    monkeypatch.delenv("TURNSTILE_DEV", raising=False)
    with pytest.raises(RuntimeError, match="TURNSTILE_AGENTS_FILE"):
        create_gateway_app()


def test_the_audit_record_is_also_written_out(capsys):
    import sys

    st = local_stack(today=TODAY)
    st.gateway.audit.stream = sys.stdout
    asyncio.run(st.gateway.get_policy(AGENT["claims"], active(st).policy_no))
    line = json.loads(capsys.readouterr().out)
    assert (line["agent"], line["tool"], line["outcome"]) == (
        "claims-intake-agent",
        "get_policy",
        "ok",
    )


def test_an_unknown_or_missing_argument_is_refused_and_recorded():
    st = local_stack()
    number = active(st).policy_no
    with serving(st) as url:
        for args in ({"policy_number": number, "include_ssn": True}, {}):
            r = asyncio.run(call(url, CLAIMS, "get_policy", args))
            assert r["code"] == "invalid" and "argument" in r["error"]
    assert [e["code"] for e in st.gateway.audit.entries] == ["invalid"] * 2
