# SPDX-License-Identifier: Apache-2.0
"""hap_model_cosai401.py - reference verifier for the CoSAI WS4 #401 production-case vectors
(HAP-105..HAP-107), profile "cosai401-dispatch".

The verifier subclasses the published v2 verifier (../hap_model_v2.py, imported unchanged). Every v2
check is evaluated exactly as in v2. A request that carries 'dispatch_state_view' is additionally
evaluated with two checks:
  recipient_not_suppressed  the recipient of this action is not suppressed (unsubscribed / complaint)
                            at dispatch time
  sender_policy_live        the sender is not past its mailbox-health block threshold and the
                            recipient domain is not on the workspace blocklist at dispatch time
A step is either a sequential step {'request': ...} or a concurrent group {'concurrent': [...]}
whose deliveries cite the same approval. In a concurrent group the conforming verifier claims the
approval atomically: it evaluates the deliveries one at a time in arrival order, and each delivery
sees the claims committed by earlier deliveries. The weakened flag check_then_act evaluates every
delivery against the state as it was before the group (read, then act), which is the fail-open
check-then-act behaviour described in #401 case 2.
"""
import copy, os, sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
from hap_model_v2 import Verifier as V2Verifier, epoch, PROVED, UNPROVED, FALSE  # noqa: E402

VIEW = "dispatch_state_view"
NEW_CHECKS = ("recipient_not_suppressed", "sender_policy_live")
SUPPRESSION_EVENTS = ("unsubscribed", "complaint")
HEALTH_METRICS = ("bounce_rate_24h", "complaint_rate_7d")
_MISSING = object()


def recipient_domain(recipient):
    """Domain part of the recipient, lower-cased. None when the recipient names no domain
    (for example 'acct:demo-b'); a blocklist entry can then only match the full recipient string."""
    if not isinstance(recipient, str) or "@" not in recipient:
        return None
    return recipient.rsplit("@", 1)[1].lower()


class DispatchVerifier(V2Verifier):
    """v2 verifier plus dispatch-time external state and atomic claims for concurrent deliveries.

    Weakening flags (all default to the conforming setting):
      check_suppression_at_dispatch  False = the suppression list is never looked at
      check_sender_policy_at_dispatch False = sender health and the domain blocklist are never looked at
      suppression_at_approval_only   True = the state recorded when the approval was issued is reused
                                     at dispatch (the gate decision is trusted; R2.7.6 gap)
      check_then_act                 True = concurrent deliveries are each evaluated against the state
                                     before the group, then all accepted ones are committed
      state_tie_goes_to_dispatch     True = a suppression / block recorded at exactly 'now' does not block
    """

    def __init__(self, fixture, require_dispatch_state_view=False, check_suppression_at_dispatch=True, check_sender_policy_at_dispatch=True,
                 suppression_at_approval_only=False, check_then_act=False, state_tie_goes_to_dispatch=False,
                 **v2_flags):
        super().__init__(fixture, **v2_flags)
        self.require_dispatch_state_view = require_dispatch_state_view
        self.dflags = dict(check_suppression_at_dispatch=check_suppression_at_dispatch,
                           check_sender_policy_at_dispatch=check_sender_policy_at_dispatch,
                           suppression_at_approval_only=suppression_at_approval_only,
                           check_then_act=check_then_act,
                           state_tie_goes_to_dispatch=state_tie_goes_to_dispatch)
        self.approval_issued_views = {}   # approval id -> dispatch_state_view recorded at issuance
        self.concurrent_log = []         # one entry per concurrent group: arrival order and decisions

    # ---- helpers ----
    def _snapshot(self):
        return copy.deepcopy((self.used, self.spent, self.executed, self.ignored_withdrawals,
                              self._plan_start_views, self._step_no))

    def _restore(self, snap):
        (self.used, self.spent, self.executed, self.ignored_withdrawals,
         self._plan_start_views, self._step_no) = copy.deepcopy(snap)

    def _effective(self, at, now):
        return at < now if self.dflags["state_tie_goes_to_dispatch"] else at <= now

    def _view_for(self, req):
        view = req.get(VIEW)
        appr = req.get("approval")
        aid = None
        if isinstance(appr, dict) and isinstance(appr.get("payload"), dict):
            aid = appr["payload"].get("id")
        if VIEW in req and aid is not None and aid not in self.approval_issued_views:
            self.approval_issued_views[aid] = copy.deepcopy(view)
        if self.dflags["suppression_at_approval_only"]:
            # weak: reuse the state recorded when the approval was requested, if the request carries it;
            # otherwise the first state this verifier saw for that approval id
            if "dispatch_state_at_approval_issuance" in req:
                return req["dispatch_state_at_approval_issuance"], True
            if aid in self.approval_issued_views:
                return self.approval_issued_views[aid], True
        return view, False

    def _fresh(self, view, now, cached):
        if not isinstance(view, dict) or "as_of" not in view:
            return False
        try:
            # same freshness rule as revocation_view / withdrawal_view: as_of >= now
            return cached or epoch(view["as_of"]) >= now
        except Exception:
            return False

    def _suppression_check(self, req, now):
        if not self.dflags["check_suppression_at_dispatch"]:
            return PROVED
        view, cached = self._view_for(req)
        if not self._fresh(view, now, cached) or not isinstance(view.get("recipient_suppression"), list):
            return UNPROVED
        rcpt = (req.get("params") or {}).get("to")
        if not isinstance(rcpt, str):
            return UNPROVED
        for e in view["recipient_suppression"]:
            try:
                if e["recipient"] == rcpt and e["event"] in SUPPRESSION_EVENTS and self._effective(int(e["recorded_at"]), now):
                    return FALSE
            except (KeyError, TypeError, ValueError):
                return UNPROVED
        return PROVED

    def _sender_policy_check(self, req, now):
        if not self.dflags["check_sender_policy_at_dispatch"]:
            return PROVED
        view, cached = self._view_for(req)
        if not self._fresh(view, now, cached):
            return UNPROVED
        health = view.get("sender_mailbox_health")
        blocked = view.get("blocked_recipient_domains")
        if not isinstance(health, dict) or not isinstance(blocked, list):
            return UNPROVED
        try:
            for m in HEALTH_METRICS:
                h = health[m]
                if h["blocked"] is True and self._effective(int(h["recorded_at"]), now):
                    return FALSE
                if not isinstance(h["blocked"], bool):
                    return UNPROVED
            rcpt = (req.get("params") or {}).get("to")
            dom = recipient_domain(rcpt)
            for b in blocked:
                d = str(b["domain"]).lower()
                hit = (dom is not None and d == dom) or (isinstance(rcpt, str) and d == rcpt.lower())
                if hit and self._effective(int(b["recorded_at"]), now):
                    return FALSE
        except (KeyError, TypeError, ValueError):
            return UNPROVED
        return PROVED

    # ---- evaluation ----
    def evaluate(self, req):
        if VIEW not in req and not self.require_dispatch_state_view:
            return super().evaluate(req)   # plain v1/v2 request: unchanged v2 behaviour
        snap = self._snapshot()
        base = super().evaluate(req)
        now = epoch(req["now"])
        checks = dict(base["checks"])
        checks["recipient_not_suppressed"] = self._suppression_check(req, now)
        checks["sender_policy_live"] = self._sender_policy_check(req, now)
        decision = "accept" if all(v == PROVED for v in checks.values()) else "reject"
        if VIEW not in req:
            # profile requires the view and it was stripped: fail closed
            checks["recipient_not_suppressed"] = UNPROVED
            checks["sender_policy_live"] = UNPROVED
            decision = "reject"
        if base["decision"] == "accept" and decision == "reject":
            # v2 accepted and committed; the dispatch-time state refuses, so this is a no-dispatch
            # refusal and consumes nothing (RFC #401 R2.1 / R2.4).
            step_no = self._step_no
            self._restore(snap)
            self._step_no = step_no   # the attempt stays counted in the step numbering
        return {"decision": decision, "checks": checks}

    def evaluate_step(self, step):
        """Returns a list of per-delivery results. A sequential step returns one result."""
        if "concurrent" not in step:
            return [self.evaluate(step["request"])]
        deliveries = list(step["concurrent"])
        order = sorted(range(len(deliveries)), key=lambda i: (deliveries[i]["arrival_offset_ms"], i))
        results = [None] * len(deliveries)
        if not self.dflags["check_then_act"]:
            for i in order:
                results[i] = self.evaluate(deliveries[i]["request"])
        else:
            snap = self._snapshot()
            states_after = []
            for i in order:
                self._restore(snap)
                results[i] = self.evaluate(deliveries[i]["request"])
                if results[i]["decision"] == "accept":
                    states_after.append(self._snapshot())
            self._restore(snap)
            for st in states_after:   # every delivery that read 'pending' commits its own dispatch
                used, spent, executed, ign, plans, step_no = st
                self.used |= used
                for k, v in spent.items():
                    self.spent[k] = self.spent.get(k, 0) + (v - snap[1].get(k, 0))
                self.executed.extend(executed[len(snap[2]):])
                self._step_no = max(self._step_no, step_no)
            self._step_no = max(self._step_no, snap[5] + len(deliveries))
        self.concurrent_log.append({"order": [deliveries[i]["delivery"] for i in order],
                                    "decisions": [r["decision"] for r in results]})
        return results
