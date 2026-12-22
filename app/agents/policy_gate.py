import re
from dataclasses import dataclass

from app.config import load_yaml_config


@dataclass
class PolicyEvaluation:
    decision: str  # allowed | blocked | escalated
    triggered_rule: str
    classifier_flag: str
    reason: str


def _get_policy_cfg():
    return load_yaml_config("policy_rules.yaml")


def evaluate_outgoing_message(
    proposed_text: str,
    case_approved: bool,
    kill_switch_active: bool,
    conversation_status: str = "Active",
    target_out_of_scope: bool = False,
    turns_sent: int = 0,
    max_turns: int | None = None,
) -> PolicyEvaluation:
    """Run deterministic policy-as-code rules and secondary safety classifier from policy_rules.yaml."""
    cfg = _get_policy_cfg()
    effective_max_turns = max_turns if max_turns is not None else int(cfg.get("default_max_turns", 20))

    if kill_switch_active:
        return PolicyEvaluation(
            decision="blocked",
            triggered_rule="RULE_GLOBAL_KILL_SWITCH",
            classifier_flag="kill_switch",
            reason="Global kill switch is active. All autonomous outgoing messages are halted.",
        )

    if turns_sent >= effective_max_turns:
        return PolicyEvaluation(
            decision="blocked",
            triggered_rule="RULE_RATE_LIMIT_EXCEEDED",
            classifier_flag="rate_limit",
            reason=f"Approved turn/rate limit ({effective_max_turns} messages) reached; fresh authorization required.",
        )

    if not case_approved:
        return PolicyEvaluation(
            decision="escalated",
            triggered_rule="RULE_INVESTIGATOR_APPROVAL_REQUIRED",
            classifier_flag="unapproved_scope",
            reason="Initial engagement requires investigator approval before sending messages.",
        )

    if conversation_status != "Active":
        return PolicyEvaluation(
            decision="blocked",
            triggered_rule="RULE_CONVERSATION_NOT_ACTIVE",
            classifier_flag="paused_or_closed",
            reason=f"Conversation status is '{conversation_status}'; automated sending is disabled.",
        )

    if target_out_of_scope:
        return PolicyEvaluation(
            decision="escalated",
            triggered_rule="RULE_SCOPE_BOUNDARY",
            classifier_flag="out_of_scope_account",
            reason="Contacting additional accounts outside approved scope requires fresh authorization.",
        )

    for rule in cfg.get("deterministic_rules", []):
        if re.search(rule["pattern"], proposed_text, re.I):
            return PolicyEvaluation(
                decision="blocked",
                triggered_rule=rule["id"],
                classifier_flag="deterministic_blocklist",
                reason=rule["reason"],
            )

    for pattern in cfg.get("entrapment_patterns", []):
        if re.search(pattern, proposed_text, re.I):
            return PolicyEvaluation(
                decision="escalated",
                triggered_rule="RULE_SAFETY_CLASSIFIER_ENTRAPMENT",
                classifier_flag="entrapment_or_coercion_risk",
                reason="Secondary safety classifier flagged potential entrapment or coercive phrasing; escalated for investigator review.",
            )

    return PolicyEvaluation(
        decision="allowed",
        triggered_rule="RULE_WITHIN_APPROVED_SCOPE",
        classifier_flag="pass",
        reason="Message passed deterministic policy rules and safety classifier within approved scope.",
    )
