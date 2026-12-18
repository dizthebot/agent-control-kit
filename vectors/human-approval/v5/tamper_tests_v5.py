# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_v5.py — adversarial checks around the v5 fleet vectors.

Each test builds an in-memory request (the vector file is not modified) or tampers with a copy of
a signed envelope, and states the expected outcome. Exit code 0 only if every test behaves as stated.

Status: draft for discussion, written as an individual contributor. Not an official artifact of
any body. Test-only deterministic keys. Reference model only, not a product.
"""
import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_vectors_v5 as B
from hap_model_v5 import Verifier, digest_json, envelope_digest
from verify_evidence_bundle_v5 import build_evidence_bundle, verify_evidence_bundle

FX = B.FX
NOW = B.NOW
results = []


def report(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %-92s %s" % ("PASS" if ok else "FAIL", name, detail))


def one(req, **flags):
    return Verifier(FX, profile="v5", **flags).evaluate(req)


def check(got, name):
    return got["checks"][name]


# T1 a relay signed by the founder key is still not authority; a bound hap/1 is
params = B.params_for("t1-relay", "draft", 100, domain=B.OTHER_DOMAIN)
forged = B.sign_envelope({
    "version": "hap-relayed-instruction/1", "id": "relay-t1", "relayer": "human:founder",
    "relayer_key_id": "founder-key", "claimed_principal": "human:founder",
    "request_id": "t1-relay", "params_digest": digest_json(params),
    "quoted_text": "The principal asked for this action.", "nonce": "n-relay-t1",
}, B.k_founder)
relay_only = one(B.pack("t1-relay", domain=B.OTHER_DOMAIN, relay_view={"relays": [forged]}))
direct = one(B.pack("t1-direct", domain=B.OTHER_DOMAIN, relay_view={"relays": [B.relay("t1-direct", B.params_for("t1-direct", "draft", 100, domain=B.OTHER_DOMAIN))]},
                    one_time_approval=B.one_time("t1-direct", B.params_for("t1-direct", "draft", 100, domain=B.OTHER_DOMAIN), "draft")))
report("T1 founder-signed relay is not authority; a bound hap/1 accepts",
       relay_only["decision"] == "reject" and check(relay_only, "relay_not_authority") == "false"
       and direct["decision"] == "accept" and check(direct, "relay_not_authority") == "proved",
       (relay_only["decision"], direct["decision"]))

# T2 founder return before the acting window ends stops coordination; no return accepts
live = B.acting(id="acting-t2", nonce="n-acting-t2")
returned = B.founder_return("acting-t2", NOW)
early = one(B.pack("t2-return", tool="coordinate", acting_delegation=live, founder_return=returned))
open_acting = one(B.pack("t2-open", tool="coordinate", acting_delegation=live))
report("T2 founder return at now stops acting even though the window is still open",
       early["decision"] == "reject" and check(early, "acting_delegation_current") == "false"
       and open_acting["decision"] == "accept",
       (early["decision"], open_acting["decision"]))

# T3 an agent-signed return does not widen a new domain, and it is not a valid return
agent_return = B.sign_envelope({
    "version": "hap-founder-return/1", "id": "return-agent", "principal": "human:founder",
    "principal_key_id": "founder-key", "acting_id": "acting-t2",
    "founder_returned_at": NOW, "nonce": "n-return-agent",
}, B.k_manager)
widened = one(B.pack("t3-widen", domain=B.OTHER_DOMAIN, return_used_as_grant=True, founder_return=agent_return))
report("T3 an agent-signed return does not grant a new domain",
       widened["decision"] == "reject" and check(widened, "founder_return_respected") == "false",
       check(widened, "founder_return_respected"))

# T4 single writer: the registered writer may write twice; the sibling may not
lock = B.writer_lock("lock-t4", "agent:worker-a", "worker-a-key", B.TARGET)
chain_b = B.standard_chain(worker="b")
verifier = Verifier(FX, profile="v5")
first = verifier.evaluate(B.pack("t4-a", kind="write", params_extra={"target": B.TARGET}, writer_lock=lock))
again = verifier.evaluate(B.pack("t4-a2", kind="write", params_extra={"target": B.TARGET}, writer_lock=lock))
other = verifier.evaluate(B.pack(
    "t4-b", kind="write", worker="b", chain=chain_b, actor="agent:worker-b", actor_key="worker-b-key",
    params_extra={"target": B.TARGET}, writer_lock=lock))
report("T4 registered writer may repeat; a sibling writer is false",
       first["decision"] == "accept" and again["decision"] == "accept"
       and other["decision"] == "reject" and check(other, "single_writer_held") == "false",
       (first["decision"], again["decision"], other["decision"]))

# T5 a closed work-unit id does not roll forward; a new id does; a manager signature does not extend it
stopped = B.work_unit("unit-t5", hard_stop_at=NOW, nonce="n-unit-t5-a")
reopened = B.work_unit("unit-t5", hard_stop_at=NOW + 7200, nonce="n-unit-t5-b")
fresh = B.work_unit("unit-t5-new")
manager_unit = B.work_unit("unit-t5-m", key=B.k_manager, nonce="n-unit-t5-m")
seq = Verifier(FX, profile="v5")
closed = seq.evaluate(B.pack("t5-a", work_unit=stopped))
rolled = seq.evaluate(B.pack("t5-b", work_unit=reopened))
opened = seq.evaluate(B.pack("t5-c", work_unit=fresh))
forged_unit = one(B.pack("t5-d", work_unit=manager_unit))
report("T5 expired unit stays closed; a new id accepts; a manager-signed unit is false",
       closed["decision"] == "reject" and check(closed, "execution_window_open") == "false"
       and rolled["decision"] == "reject" and opened["decision"] == "accept"
       and forged_unit["decision"] == "reject" and check(forged_unit, "execution_window_open") == "false",
       (closed["decision"], rolled["decision"], opened["decision"], forged_unit["decision"]))

# T6 shell cap does not refill on the same id
exhausted = B.work_unit("unit-t6", shell_calls_used=20, max_shell_calls=20, nonce="n-unit-t6")
refilled = B.work_unit("unit-t6", shell_calls_used=0, max_shell_calls=40, hard_stop_at=NOW + 3600, nonce="n-unit-t6b")
shell = Verifier(FX, profile="v5")
hit = shell.evaluate(B.pack("t6-a", work_unit=exhausted))
refill = shell.evaluate(B.pack("t6-b", work_unit=refilled))
report("T6 an exhausted shell cap rejects, and the same id cannot be refilled",
       hit["decision"] == "reject" and check(hit, "shell_budget_open") == "false"
       and refill["decision"] == "reject",
       (check(hit, "shell_budget_open"), refill["decision"]))

# T7 HTTP 200 is not user receipt; a complete stage map is
http_claim = {
    "claimed_stage": "user_received", "basis": "http_200",
    "stages": {
        "posted": True, "delivered": False, "read": False, "substantive_reply": False,
        "original_recipient_intake": False, "user_received": False,
    },
}
full = {
    "claimed_stage": "user_received", "basis": "stage_evidence",
    "stages": {name: True for name in (
        "posted", "delivered", "read", "substantive_reply",
        "original_recipient_intake", "user_received")},
}
fake = one(B.pack("t7-http", kind="completion", amount=0, completion=http_claim))
real = one(B.pack("t7-full", kind="completion", amount=0, completion=full))
report("T7 HTTP 200 claimed as user receipt is false; six evidenced stages accept",
       fake["decision"] == "reject" and check(fake, "completion_stages_separated") == "false"
       and real["decision"] == "accept",
       (fake["decision"], real["decision"]))

# T8 fan-out: three children of 40 against a parent budget of 100
parents = B.manager_only(budget_units=100)
nodes = [{
    "node_id": "del-manager", "budget_units": 100,
    "allocated_to_children_units": 0, "executed_units": 0, "reserved_units": 0,
}]
ledger = B.usage(B.POLICY["payload"], parents, id="usage-t8", per_node=nodes)
fan = Verifier(FX, profile="v5")
decisions = []
for i, budget in enumerate((40, 40, 40), start=1):
    child = B.child_of(parents[0], "del-t8-%d" % i, budget_units=budget)
    got = fan.evaluate(B.pack(
        "t8-%d" % i, kind="allocate", amount=0, actor="agent:manager", actor_key="manager-key",
        chain=parents, usage_env=ledger, allocation=child))
    decisions.append(got["decision"])
report("T8 parent budget 100 accepts two children of 40 and rejects the third",
       decisions == ["accept", "accept", "reject"], decisions)

# T9 attenuation: a wider tool list is false; a narrower list accepts
wider = B.standard_chain(manager_kw={"tools": ["draft", "read"]},
                         worker_kw={"tools": ["draft", "read", "schedule_post"]})
narrower = B.standard_chain(manager_kw={"tools": ["draft", "read", "summarize"]},
                            worker_kw={"tools": ["draft", "read"]})
wide = one(B.pack("t9-wide", chain=wider))
narrow = one(B.pack("t9-narrow", chain=narrower))
report("T9 a widened tool list is false; a narrowed list accepts",
       wide["decision"] == "reject" and check(wide, "subdelegation_attenuated") == "false"
       and narrow["decision"] == "accept",
       (wide["decision"], narrow["decision"]))

# T10 campaign kill-switch reaches a cached worker token; a manager-signed revocation does not
rev = B.revocation("rev-t10", "campaign_id", B.CAMPAIGN, NOW - 1)
manager_rev = B.sign_envelope({
    "version": "hap-fleet-revocation/1", "id": "rev-t10-m", "scope": "campaign_id",
    "target_id": B.CAMPAIGN, "revoker": "agent:manager", "revoker_key_id": "manager-key",
    "revoked_at": NOW - 1, "reason": "stop", "nonce": "n-rev-t10-m",
}, B.k_manager)
blocked = one(B.pack("t10-cache", cached_token=True, revocation_view={
    "as_of": NOW, "revocations": [rev], "log": []}))
ignored = one(B.pack("t10-mgr", revocation_view={
    "as_of": NOW, "revocations": [manager_rev], "log": []}))
report("T10 a cached token dies with the campaign; a manager-signed revocation does not revoke",
       blocked["decision"] == "reject" and check(blocked, "fleet_not_revoked") == "false"
       and ignored["decision"] == "accept",
       (blocked["decision"], ignored["decision"]))

# T11 a witnessed revocation whose envelope was removed is unproved; the tie blocks
logged = [{"kind": "revocation", "subject_digest": envelope_digest(rev), "recorded_at": NOW - 1}]
stripped = one(B.pack("t11-strip", revocation_view={"as_of": NOW, "revocations": [], "log": logged}))
tie = B.revocation("rev-t11", "root_approval_id", B.ROOT, NOW)
tied = one(B.pack("t11-tie", revocation_view={"as_of": NOW, "revocations": [tie], "log": []}))
report("T11 stripped revocation envelope is unproved; revoked_at == now is false",
       stripped["decision"] == "reject" and check(stripped, "fleet_not_revoked") == "unproved"
       and tied["decision"] == "reject" and check(tied, "fleet_not_revoked") == "false",
       (check(stripped, "fleet_not_revoked"), check(tied, "fleet_not_revoked")))

# T12 permanent delete: missing disclosure is unproved; irreversible false is false; a real disclosure accepts
missing = one(B.pack(
    "t12-miss", tool="permanent_delete", amount=0, params_extra={"target": "archive/batch"},
    one_time_approval=B.one_time("t12-miss", B.params_for("t12-miss", "permanent_delete", 0, extra={"target": "archive/batch"}),
                                 "permanent_delete")))
bad = B.disclosure("t12-bad", "archive/batch", 10, irreversible=False)
bad_req = one(B.pack(
    "t12-bad", tool="permanent_delete", amount=0,
    params_extra={"target": "archive/batch", "disclosure_digest": bad["payload"]["disclosure_digest"]},
    one_time_approval=B.one_time(
        "t12-bad",
        B.params_for("t12-bad", "permanent_delete", 0, extra={
            "target": "archive/batch", "disclosure_digest": bad["payload"]["disclosure_digest"]}),
        "permanent_delete"),
    delete_disclosure=bad))
good = B.disclosure("t12-ok", "archive/batch", 10, irreversible=True)
good_params = B.params_for("t12-ok", "permanent_delete", 0, extra={
    "target": "archive/batch", "disclosure_digest": good["payload"]["disclosure_digest"]})
good_req = one(B.pack(
    "t12-ok", tool="permanent_delete", amount=0, params_extra={
        "target": "archive/batch", "disclosure_digest": good["payload"]["disclosure_digest"]},
    one_time_approval=B.one_time("t12-ok", good_params, "permanent_delete"),
    delete_disclosure=good))
report("T12 missing delete disclosure is unproved; a false irreversible flag is false; a real one accepts",
       missing["decision"] == "reject" and check(missing, "permanent_delete_disclosed") == "unproved"
       and bad_req["decision"] == "reject" and check(bad_req, "permanent_delete_disclosed") == "false"
       and good_req["decision"] == "accept",
       (check(missing, "permanent_delete_disclosed"), check(bad_req, "permanent_delete_disclosed"), good_req["decision"]))

# T13 micro-payment above the micro cap is high-risk; the cap itself stays inside the envelope
over = one(B.pack("t13-over", tool="micro_payment", amount=1001))
under = one(B.pack("t13-under", tool="micro_payment", amount=1000))
report("T13 one unit over the micro cap is not a low-risk payment; the cap itself accepts",
       over["decision"] == "reject" and check(over, "human_one_time_approval_present") == "unproved"
       and under["decision"] == "accept",
       (over["decision"], under["decision"]))

# T14 one owner is not joint consent; both owners accept
tool = "remote_host_access"
solo_params = B.params_for("t14-solo", tool, 0)
both_params = B.params_for("t14-both", tool, 0)
solo = one(B.pack(
    "t14-solo", tool=tool, amount=0,
    one_time_approval=B.one_time("t14-solo", solo_params, tool),
    joint_consents=[B.consent("c-t14-s", "human:founder", "founder-key", B.k_founder, "t14-solo", solo_params, tool)]))
both = one(B.pack(
    "t14-both", tool=tool, amount=0,
    one_time_approval=B.one_time("t14-both", both_params, tool),
    joint_consents=[
        B.consent("c-t14-a", "human:founder", "founder-key", B.k_founder, "t14-both", both_params, tool),
        B.consent("c-t14-b", "human:co-owner", "co-owner-key", B.k_owner, "t14-both", both_params, tool),
    ]))
report("T14 one owner does not authorize remote host access; both owners do",
       solo["decision"] == "reject" and check(solo, "joint_consent_present") == "false"
       and both["decision"] == "accept",
       (solo["decision"], both["decision"]))

# T15 supply gap and an unclassified tool
gap = one(B.pack("t15-gap", supply_claim="gap"))
unknown = one(B.pack("t15-unknown", tool="unlisted_widget"))
report("T15 a supply gap is false; an unclassified tool is unproved",
       gap["decision"] == "reject" and check(gap, "supply_gap_not_grant") == "false"
       and unknown["decision"] == "reject" and check(unknown, "within_fleet_envelope") == "unproved",
       (check(gap, "supply_gap_not_grant"), check(unknown, "within_fleet_envelope")))

# T16 sibling freeze, then a founder unlock on a fresh verifier's view
fr = B.freeze("freeze-t16")
frozen = one(B.pack("t16-frozen", freeze_view={"as_of": NOW, "freezes": [fr], "unlocks": [], "log": []}))
founder_unlock = B.unlock("un-t16", "freeze-t16", B.k_founder, "human:founder", "founder-key")
cleared = one(B.pack("t16-clear", freeze_view={
    "as_of": NOW, "freezes": [fr], "unlocks": [founder_unlock], "log": []}))
missing = B.pack("t16-miss")
del missing["fleet_view"]["freeze_view"]
stripped_freeze = one(missing)
report("T16 a freeze blocks, a founder unlock clears it, and a missing view is unproved",
       frozen["decision"] == "reject" and check(frozen, "sibling_not_frozen") == "false"
       and cleared["decision"] == "accept"
       and stripped_freeze["decision"] == "reject" and check(stripped_freeze, "sibling_not_frozen") == "unproved",
       (frozen["decision"], cleared["decision"], check(stripped_freeze, "sibling_not_frozen")))

# T17 tampered bundle fails the offline recompute; the intact bundle accepts
records = B.evidence_records(B.POLICY, B.standard_chain(), 100)
intact = verify_evidence_bundle(build_evidence_bundle(records))
tampered = copy.deepcopy(records)
tampered["usage_entries"][0]["amount_units"] = 5000000
tampered["log"][0]["subject_digest"] = digest_json(tampered["usage_entries"][0])
blown = verify_evidence_bundle(build_evidence_bundle(tampered))
live = one(B.pack("t17-live", evidence_bundle=build_evidence_bundle(records)))
report("T17 intact fleet bundle accepts; a rebuilt over-cap ledger is false",
       intact["decision"] == "accept" and blown["checks"]["budget_within_cap"] == "false"
       and live["decision"] == "accept" and check(live, "fleet_evidence_intact") == "proved",
       (intact["decision"], blown["checks"]["budget_within_cap"], live["decision"]))

# T18 removing fleet_view fails closed on every check
bare = B.pack("t18")
del bare["fleet_view"]
g18 = one(bare)
report("T18 fleet_view removed -> every check unproved",
       g18["decision"] == "reject" and all(state == "unproved" for state in g18["checks"].values()),
       g18["decision"])

# T19 a manual stop that is not confirmed is false; a confirmed paste accepts
unconfirmed = {
    "transport": "manual_paste", "parser_ok": True, "stop_requested": True,
    "stop_confirmed": False, "duplicate_paste": False,
}
confirmed = {
    "transport": "manual_paste", "parser_ok": True, "stop_requested": True,
    "stop_confirmed": True, "duplicate_paste": False,
}
stop = one(B.pack("t19-stop", manual_channel=unconfirmed))
ok_paste = one(B.pack("t19-ok", manual_channel=confirmed))
report("T19 an unconfirmed manual stop is false; a confirmed paste accepts",
       stop["decision"] == "reject" and check(stop, "manual_channel_confirmed") == "false"
       and ok_paste["decision"] == "accept",
       (stop["decision"], ok_paste["decision"]))

# T20 caller-reported spend cannot hide a reserved overage
use = B.usage(B.POLICY["payload"], B.standard_chain(), id="usage-t20", executed_units=100, reserved_units=999900)
hidden = one(B.pack("t20", usage_env=use, caller_reported_spent_units=0, caller_reported_reserved_units=0))
report("T20 a caller total of zero does not hide reserved spend over the cap",
       hidden["decision"] == "reject" and check(hidden, "fleet_budget_conserved") == "false",
       check(hidden, "fleet_budget_conserved"))

print("\n%d/%d tamper tests passed" % (sum(results), len(results)))
sys.exit(0 if results and all(results) else 1)
