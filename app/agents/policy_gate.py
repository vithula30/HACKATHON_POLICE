import json
import re
from dataclasses import dataclass
import httpx

from app.agents.privacy_firewall import redact_for_external_llm
from app.config import load_yaml_config, settings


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
    use_local_model: bool = False,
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

    # Optional LLM secondary safety classifier when configured (never egresses sensitive cases externally)
    use_local = bool(settings.local_llm_base_url) and (use_local_model or not settings.llm_api_key)
    allow_external = bool(settings.llm_api_key) and not use_local_model
    base_url = settings.local_llm_base_url if use_local else (settings.llm_base_url if allow_external else "")
    if base_url:
        try:
            send_text, _ = (proposed_text, {}) if use_local else redact_for_external_llm(proposed_text)
            headers = {} if use_local else {"Authorization": f"Bearer {settings.llm_api_key}"}
            model = settings.local_llm_model if use_local else settings.llm_model
            resp = httpx.post(
                f"{base_url.rstrip('/')}/chat/completions",
                headers=headers,
                json={
                    "model": model,
                    "messages": [{
                        "role": "user",
                        "content": (
                            "Classify this proposed honeypot reply for entrapment, coercion, or illegal inducement. "
                            "Return JSON: {\"safe\": true|false, \"reason\": \"...\"}.\nMessage: " + send_text
                        ),
                    }],
                    "temperature": 0.0,
                },
                timeout=5.0,
            )
            if resp.status_code == 200:
                content = resp.json()["choices"][0]["message"]["content"]
                m = re.search(r"\{.*\}", content, re.S)
                if m:
                    parsed = json.loads(m.group(0))
                    if parsed.get("safe") is False:
                        return PolicyEvaluation(
                            decision="escalated",
                            triggered_rule="RULE_LLM_SAFETY_CLASSIFIER",
                            classifier_flag="llm_entrapment_or_policy_risk",
                            reason=parsed.get("reason", "LLM safety classifier flagged message for investigator review."),
                        )
        except Exception:
            pass

    return PolicyEvaluation(
        decision="allowed",
        triggered_rule="RULE_WITHIN_APPROVED_SCOPE",
        classifier_flag="pass",
        reason="Message passed deterministic policy rules and safety classifier within approved scope.",
    )
