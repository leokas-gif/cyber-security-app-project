"""
AuthGuard Triage — Streamlit Analyst Workbench
Upload an exported CSV/JSON authentication log or select a built-in synthetic scenario
to run deterministic pre-processing and playbook-grounded AI threat assessment.
"""

from __future__ import annotations

import json
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

from analyzer import analyze_logs, load_known_networks, parse_raw_logs
from llm_client import assess_with_llm, load_playbook

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR / "samples"

SCENARIO_LABELS = {
    "impossible_travel_vpn.json": "1. Impossible Travel via Privacy Relay / Corporate VPN",
    "mfa_fatigue_compromise.json": "2. MFA Fatigue Push-Bombing Compromise",
    "legacy_auth_blindspot.json": "3. Legacy Auth (IMAP/SMTP) & Null MFA Blind Spots",
    "noisy_token_flood.json": "4. Noisy OAuth Token Flood + Prompt Injection + Mixed TZ",
    "benign_activity.json": "5. Benign Workday Corporate SSO Activity",
}


def build_ticket_markdown(assessment: dict, digest_dict: dict) -> str:
    rules_md = "\n".join(
        f"- **{r.get('rule_id', 'Rule')} ({r.get('rule_name', '')})**: {r.get('reason', '')}"
        for r in assessment.get("playbook_rules_triggered", [])
    ) or "- None triggered"

    evidence_md = "\n".join(
        f"- `{e.get('timestamp_utc')}` | `{e.get('source_ip')}` — {e.get('observation')}"
        for e in assessment.get("grounded_evidence", [])
    ) or "- None cited"

    blind_spots_md = "\n".join(
        f"- {b}" for b in assessment.get("investigation_blind_spots", [])
    ) or "- None detected"

    next_steps_md = "\n".join(
        f"- [ ] {s}" for s in assessment.get("next_steps", [])
    ) or "- [ ] No follow-up required"

    return f"""## SOC Identity Triage Brief
- **Recommended Action:** {assessment.get('recommended_action')}
- **Severity:** {assessment.get('severity')}
- **Confidence:** {assessment.get('confidence')}
- **Events Processed:** {digest_dict['total_raw_rows']} raw ({digest_dict['interactive_count']} preserved interactive/anomaly, {digest_dict['token_refresh_collapsed_count']} collapsed token refreshes)

### Summary
{assessment.get('summary', '')}

### Investigation Blind Spots
{blind_spots_md}

### Playbook Rules Triggered
{rules_md}

### Grounded Evidence
{evidence_md}

### Next Steps
{next_steps_md}

### User Verification Draft
> {assessment.get('user_verification_message', 'N/A')}
"""


def main() -> None:
    st.set_page_config(
        page_title="AuthGuard Triage — Identity Threat Assessment",
        layout="wide",
    )
    st.title("AuthGuard Triage — Sign-In & Access Log Workbench")
    st.caption(
        "Deterministic log pre-processing + playbook-grounded AI threat assessment "
        "(Rules 1–4 enforced in code)."
    )

    with st.sidebar:
        st.header("Log Input")
        input_mode = st.radio("Source", ["Built-in Demo Scenario", "Upload CSV / JSON"])
        raw_text = ""
        source_name = ""

        if input_mode == "Built-in Demo Scenario":
            selected_file = st.selectbox(
                "Choose scenario",
                options=list(SCENARIO_LABELS.keys()),
                format_func=lambda k: SCENARIO_LABELS[k],
            )
            sample_path = SAMPLES_DIR / selected_file
            raw_text = sample_path.read_text(encoding="utf-8")
            source_name = selected_file
        else:
            uploaded = st.file_uploader("Upload exported sign-in logs", type=["json", "csv"])
            if uploaded is not None:
                raw_text = uploaded.read().decode("utf-8")
                source_name = uploaded.name

        run_clicked = st.button("Run Triage Assessment", type="primary", use_container_width=True)

    if not raw_text:
        st.info("Select a built-in demo scenario or upload a CSV/JSON log file to begin.")
        return

    try:
        raw_rows = parse_raw_logs(raw_text, source_name)
        networks = load_known_networks()
        digest = analyze_logs(raw_rows, networks)
    except Exception as exc:
        st.error(f"Failed to parse or validate logs: {exc}")
        return

    st.subheader("1. Deterministic Pre-Processing Summary")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Raw Log Rows", digest.total_raw_rows)
    c2.metric("Preserved Interactive / Anomaly", digest.interactive_count)
    c3.metric("Collapsed Token Refreshes", digest.token_refresh_collapsed_count)
    c4.metric("Rejected Timestamps", digest.rejected_timestamp_rows)

    if digest.blind_spots:
        st.warning(
            "**Investigation Blind Spots Detected (Deterministic):**\n\n"
            + "\n".join(f"- {b['detail']}" for b in digest.blind_spots)
        )

    if run_clicked or "last_assessment" in st.session_state:
        if run_clicked:
            with st.spinner("Evaluating against escalation playbook..."):
                try:
                    playbook_text = load_playbook()
                    assessment = assess_with_llm(digest, playbook_text)
                    st.session_state["last_assessment"] = assessment
                    st.session_state["last_source"] = source_name
                except Exception as exc:
                    st.error(f"LLM assessment failed: {exc}")
                    assessment = None
        else:
            assessment = st.session_state.get("last_assessment")

        if assessment and st.session_state.get("last_source") == source_name:
            st.subheader("2. Threat Assessment Decision Brief")
            b1, b2, b3 = st.columns(3)
            b1.metric("Recommended Action", assessment.get("recommended_action", "Unknown"))
            b2.metric("Severity", assessment.get("severity", "Unknown"))
            b3.metric("Confidence", assessment.get("confidence", "Unknown"))

            st.markdown(assessment.get("summary", ""))

            if assessment.get("guardrail_overrides"):
                st.info(
                    "**Post-LLM Guardrail Enforcement Applied:**\n"
                    + "\n".join(f"- {g}" for g in assessment["guardrail_overrides"])
                )

            if assessment.get("investigation_blind_spots"):
                st.error(
                    "**Investigation Blind Spots (Confidence Capped):**\n\n"
                    + "\n".join(f"- {b}" for b in assessment["investigation_blind_spots"])
                )

            col_left, col_right = st.columns(2)
            with col_left:
                st.markdown("#### Playbook Rules Triggered")
                for rule in assessment.get("playbook_rules_triggered", []):
                    st.markdown(f"- **{rule.get('rule_id')} — {rule.get('rule_name')}**: {rule.get('reason')}")

                st.markdown("#### Next Steps")
                for step in assessment.get("next_steps", []):
                    st.markdown(f"- {step}")

            with col_right:
                st.markdown("#### Grounded Evidence")
                for ev in assessment.get("grounded_evidence", []):
                    verified_tag = "Verified in input" if ev.get("verified_in_input") else "Unverified citation"
                    st.markdown(
                        f"- `{ev.get('timestamp_utc')}` | `{ev.get('source_ip')}` ({verified_tag}): "
                        f"{ev.get('observation')}"
                    )

                st.markdown("#### User Verification Draft")
                st.code(assessment.get("user_verification_message", "N/A"), language="text")

            st.markdown("#### Copy Markdown for Ticket")
            ticket_md = build_ticket_markdown(assessment, digest.to_dict())
            st.code(ticket_md, language="markdown")

    with st.expander("Inspect Grounded Preserved Events & Collapsed Token Refreshes"):
        st.markdown("**Preserved Interactive & Anomaly Events (UTC Normalized)**")
        st.dataframe(digest.preserved_events, use_container_width=True)
        if digest.collapsed_token_refreshes:
            st.markdown("**Collapsed Non-Interactive Token Refreshes**")
            st.dataframe(digest.collapsed_token_refreshes, use_container_width=True)
        if digest.rejected_rows:
            st.markdown("**Rejected Rows (Ambiguous / Unparseable Timezones)**")
            st.json(digest.rejected_rows)


if __name__ == "__main__":
    main()
