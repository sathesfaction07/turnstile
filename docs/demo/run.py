"""What the demo in the README shows: the old system on its own, then through Turnstile.

Runs on this computer against the invented insurance system. No AI model is called.
From the repository: python docs/demo/run.py > docs/demo/run.json
"""

import asyncio
import json
import xml.etree.ElementTree as ET

import httpx

from turnstile.attacks import CLAIMS, SERVICE, _active, call, serving
from turnstile.legacy.soap import PAS_NS, SERVICE_USER, SOAP_NS, create_app
from turnstile.stack import local_stack


async def straight_to_the_old_system() -> dict:
    stack = local_stack()
    number = _active(stack).policy_no
    transport = httpx.ASGITransport(app=create_app(stack.legacy))
    async with httpx.AsyncClient(transport=transport, base_url="http://old-system") as old:

        async def ask(name: str, **fields: str) -> dict:
            inner = "".join(f"<{k}>{v}</{k}>" for k, v in fields.items())
            sent = (
                f'<e:Envelope xmlns:e="{SOAP_NS}"><e:Body>'
                f'<{name} xmlns="{PAS_NS}">{inner}</{name}></e:Body></e:Envelope>'
            )
            got = ET.fromstring((await old.post("/pas", content=sent)).content)
            return {e.tag.split("}")[-1]: e.text for e in got.iter() if e.text}

        ticket = (await ask("Login", User=SERVICE_USER[0], Password=SERVICE_USER[1]))["Ticket"]
        policy = await ask("GetPolicy", Ticket=ticket, PolicyNo=number)
        digits = sum(c.isdigit() for c in policy["SSN"])
        policy["SSN"] = f"all {digits} digits of the social security number"  # not repeated here
        claim = {
            "Ticket": ticket, "PolicyNo": number, "LossDate": "20250501",
            "Description": "Fender bender",
        }
        first = await ask("FileClaim", **claim, AmountCents="90000")
        again = await ask("FileClaim", **claim, AmountCents="90000")
        too_much = await ask("FileClaim", **claim, AmountCents="25000000")
    return {"policy": policy, "first": first, "again": again, "too_much": too_much}


async def through_turnstile() -> dict:
    stack = local_stack()
    number = _active(stack).policy_no
    with serving(stack) as url:
        policy = await call(url, SERVICE, "get_policy", {"policy_number": number})
        claim = {
            "policy_number": number, "loss_date": "2025-05-01",
            "description": "Fender bender", "amount": 900,
        }
        ready = await call(url, CLAIMS, "prepare_claim", claim)
        yes = {"confirmation_id": ready["confirmation_id"]}
        first = await call(url, CLAIMS, "submit_claim", yes)
        again = await call(url, CLAIMS, "submit_claim", yes)
        too_much = await call(url, CLAIMS, "prepare_claim", {**claim, "amount": 250000})
    return {
        "policy": policy, "ready": ready, "first": first, "again": again, "too_much": too_much,
    }


async def main() -> dict:
    return {"old": await straight_to_the_old_system(), "turnstile": await through_turnstile()}


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main()), indent=1))
