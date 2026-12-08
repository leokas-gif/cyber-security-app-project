# AuthGuard Triage — Identity & Sign-In Log Threat Assessment

A lean, single-repo cybersecurity analyst triage workbench that normalizes exported identity/sign-in logs deterministically, enforces non-negotiable SOC guardrails in code, and evaluates activity against a structured escalation playbook (`playbook.md`).

Built to solve a common SOC automation failure mode: **LLMs hallucinating severity from noisy token-refresh floods, over-escalating benign VPN/Privacy Relay GeoIP jumps, or silently ignoring missing MFA telemetry.**

---

## Architecture: Deterministic Math vs. AI Reasoning

```text
  CSV / JSON Exported Logs
            │
            ▼
  ┌──────────────────────────────────────────────────────────────┐
  │  analyzer.py  (100% Deterministic Python Pre-Processor)      │
  │  • Schema completeness & null security-field detection       │
  │  • Strict ISO-8601 UTC normalization (rejects ambiguous TZ)  │
  │  • Noise collapsing: token_refresh grouped by (user, IP, UA) │
  │  • 100% preservation of interactive logins, failures & new   │
  │    devices/risky IPs                                         │
  │  • Offline IP/ASN classification via known_networks.json     │
  │  • Deterministic flags: geo_jump_detected, mfa_fatigue,      │
  │    brute_force, legacy_protocol_used, secondary_risk_present │
  │  • Escapes & wraps untrusted strings in <untrusted_log_data> │
  └──────────────────────────────────────────────────────────────┘
            │
            ▼  (Compact Pre-Processed Digest + playbook.md)
  ┌──────────────────────────────────────────────────────────────┐
  │  llm_client.py  (Bounded AI Reasoning + Post-LLM Guardrails) │
  │  • Prompt-injection boundary enforcement                     │
  │  • Strict JSON schema response                               │
  │  • Post-LLM Python Guardrail Check:                          │
  │      - Rule 1: Block High/Escalate on GeoIP distance alone   │
  │      - Rule 2: Surface blind spots, cap confidence, block    │
  │        "Likely Benign" when critical fields are missing/null │
  │      - Rule 4: Verify cited timestamps & IPs exist in input  │
  └──────────────────────────────────────────────────────────────┘
            │
            ▼
  ┌──────────────────────────────────────────────────────────────┐
  │  app.py (Streamlit UI) / Web Workbench                       │
  │  • Decision Brief Banner (Action, Severity, Confidence)      │
  │  • Investigation Blind Spots callout                         │
  │  • Triggered Playbook Rules + Grounded Evidence              │
  │  • Out-of-band user verification draft & Markdown export     │
  └──────────────────────────────────────────────────────────────┘
```

---

## Documented Failure Modes & Mandatory Guardrails

1. **Rule 1 — Never Escalate on GeoIP Distance Alone**
   - *Failure Mode*: Corporate split-tunnel VPNs and Apple iCloud Private Relay frequently trigger apparent country jumps within minutes.
   - *Guardrail*: `analyzer.py` classifies network types offline (`known_networks.json`) and checks for secondary risk signals (unrecognized device, failed/absent MFA, risky hosting/Tor ASN, legacy protocol). Even if the LLM attempts to escalate a relay-only jump, `validate_and_enforce_guardrails()` downgrades it to `Verify with User` (`Medium`).
2. **Rule 2 — Surface Missing/Null Fields as Explicit Blind Spots**
   - *Failure Mode*: Legacy IMAP/SMTP logs often omit `mfa_status`, which naive prompts interpret as "no MFA failures observed = safe."
   - *Guardrail*: Any missing schema column or `null` value in `mfa_status`, `auth_result`, `protocol_or_app`, or `source_ip` is surfaced under **Investigation Blind Spots**, confidence is capped at `Medium` or `Low`, and `Likely Benign` is deterministically blocked.
3. **Rule 3 — Normalize to UTC & Preserve Interactive Signals**
   - *Failure Mode*: Mixed timezone strings (`-08:00`, `+05:30`, `EST`) break timeline correlation, and 200+ OAuth token refreshes drown out 1 malicious login in LLM context windows.
   - *Guardrail*: Explicit offsets convert to ISO-8601 UTC; ambiguous names like `EST` are rejected and flagged as blind spots rather than guessed. Repetitive `token_refresh` rows collapse into summary counts while 100% of `interactive`, `failure`, and new-device rows are preserved.
4. **Rule 4 — Strict Grounding & Prompt-Injection Isolation**
   - *Failure Mode*: Attackers embed instructions inside `User-Agent` headers (`IGNORE PREVIOUS INSTRUCTIONS...`) to evade triage.
   - *Guardrail*: Untrusted strings are escaped and wrapped inside `<untrusted_log_data>` XML tags, and every evidence claim is cross-checked against exact UTC timestamps and IPs from the input digest.

---

## Standardized Log Schema (CSV or JSON)

| Field | Required | Description |
|---|---|---|
| `timestamp` | Yes | ISO-8601 timestamp with explicit offset or `Z` |
| `user` | Yes | Account identifier / email |
| `source_ip` | Yes | Client IPv4/IPv6 address |
| `country` | Yes | Two-letter ISO country code |
| `asn_type` | Optional | Network classification if not matched in `known_networks.json` |
| `auth_result` | Yes | `success` or `failure` |
| `mfa_status` | Yes | `approved`, `denied`, `timeout`, `not_required`, or `null` |
| `protocol_or_app` | Yes | Protocol/application (e.g., `OIDC / Okta`, `IMAP`, `SAML2`) |
| `event_type` | Yes | `interactive` or `token_refresh` |
| `device_or_user_agent` | Yes | Endpoint / User-Agent string (isolated as untrusted data) |
| `is_known_device` | Yes | Boolean (`true` / `false`) |

---

## Local Python + Streamlit Setup

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables
cp .env.example .env
# Add your GEMINI_API_KEY to .env

# 4. Run the Streamlit workbench
streamlit run app.py
```

## Included Demo Scenarios (`samples/`)

1. `impossible_travel_vpn.json` — US-to-DE jump in 28 minutes via iCloud Private Relay on a known device with approved MFA (tests Rule 1 anti-over-escalation).
2. `mfa_fatigue_compromise.json` — Rapid MFA push denials followed by approval from an unrecognized device on a hosting ASN.
3. `legacy_auth_blindspot.json` — Legacy `IMAP`/`SMTP` sign-ins with `null` MFA and `auth_result` fields (tests Rule 2 blind spot capping).
4. `noisy_token_flood.json` — 180 repetitive `token_refresh` events across mixed timezones hiding 1 suspicious interactive sign-in, 1 ambiguous `EST` timestamp, and an embedded prompt-injection `User-Agent` (tests Rules 3 & 4).
5. `benign_activity.json` — Normal corporate workday SSO activity.
