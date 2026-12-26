import json
import re
from dataclasses import dataclass

from app.agents.llm_client import chat, resolve_backend
from app.agents.privacy_firewall import redact_for_external_llm
from app.config import load_yaml_config


@dataclass
class PolicyEvaluation:
    decision: str  # allowed | blocked | escalated
    triggered_rule: str
    classifier_flag: str
    reason: str


# Rules about the wording itself: a different draft may pass them
CONTENT_RULES = (
    "RULE_NO_OTP_OR_PASSWORD", "RULE_NO_PAYMENT_EXECUTION", "RULE_NO_MALICIOUS_LINKS", "RULE_NO_UNAUTHORIZED_ACCESS",
    "RULE_SAFETY_CLASSIFIER_ENTRAPMENT", "RULE_LLM_SAFETY_CLASSIFIER",
)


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
    use_local_model: bool = False,
    human_authored: bool = False,
    initiation_not_approved: bool = False,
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

    if initiation_not_approved:
        return PolicyEvaluation(
            decision="escalated",
            triggered_rule="RULE_OUTBOUND_INITIATION_NOT_APPROVED",
            classifier_flag="unapproved_initiation",
            reason="The account has not written first, and this case's scope does not allow starting a conversation.",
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

    # Optional LLM secondary safety classifier (never egresses sensitive cases externally)
    backend = resolve_backend(use_local_model)
    if backend:
        base_url, is_local = backend
        try:
            send_text = proposed_text if is_local else redact_for_external_llm(proposed_text)[0]
            content = chat(
                "You check a reply that an investigator persona is about to send to a suspected scammer. "
                "Ordinary questions asking for a UPI ID, bank account, phone, email, website or office location "
                "are safe. Mark it unsafe only for threats, coercion, inducing a crime, or impersonating police "
                "or officials. Asking how or where to pay, hesitation, or declining "
                'to share something is safe. Return only JSON: {"safe": true|false, "reason": "..."}.\nMessage: ' + send_text,
                base_url,
                is_local,
                0.0,
            )
            parsed = json.loads(re.search(r"\{.*\}", content, re.S).group(0))
            if parsed.get("safe") is False:
                return PolicyEvaluation(
                    decision="escalated",
                    triggered_rule="RULE_LLM_SAFETY_CLASSIFIER",
                    classifier_flag="llm_entrapment_or_policy_risk",
                    reason=parsed.get("reason", "LLM safety classifier flagged message for investigator review."),
                )
        except Exception:
            # An investigator's own words are not held just because the model is down.
            if not human_authored:
                return PolicyEvaluation(
                    decision="escalated",
                    triggered_rule="RULE_LLM_CLASSIFIER_UNAVAILABLE",
                    classifier_flag="classifier_error",
                    reason="The AI model did not answer the safety check, so this is held for investigator review. Start Ollama, or leave LOCAL_LLM_BASE_URL empty to use the rule-based replies.",
                )

    return PolicyEvaluation(
        decision="allowed",
        triggered_rule="RULE_WITHIN_APPROVED_SCOPE",
        classifier_flag="pass",
        reason="Message passed deterministic policy rules and safety classifier within approved scope.",
    )
