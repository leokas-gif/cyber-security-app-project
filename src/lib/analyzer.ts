export interface KnownCidr {
  cidr: string;
  classification: string;
  label: string;
  risk_level: string;
}

export interface KnownNetworks {
  cidrs: KnownCidr[];
  ips: Record<string, { classification: string; label: string; risk_level: string }>;
  risky_asn_types: string[];
  trusted_asn_types: string[];
  neutral_relay_asn_types: string[];
}

export interface BlindSpot {
  type: string;
  field: string;
  count: number;
  detail: string;
  examples?: string[];
}

export interface PreservedEvent {
  row_index: number;
  timestamp_utc: string;
  user: string;
  user_wrapped: string;
  source_ip: string | null;
  country: string | null;
  asn_type: string;
  network_class: string;
  network_label: string;
  network_risk: string;
  auth_result: string | null;
  mfa_status: string | null;
  protocol_or_app: string | null;
  is_legacy_protocol: boolean;
  event_type: string;
  device_or_user_agent: string;
  device_wrapped: string;
  is_known_device: boolean | null;
}

export interface CollapsedTokenRefresh {
  user: string;
  source_ip: string | null;
  country: string | null;
  network_class: string;
  network_label: string;
  count: number;
  first_utc: string;
  last_utc: string;
  protocols: string[];
  device_or_user_agent: string;
}

export interface GeoJump {
  user: string;
  from_country: string;
  to_country: string;
  from_ip: string | null;
  to_ip: string | null;
  from_network_class: string;
  to_network_class: string;
  from_utc: string;
  to_utc: string;
  delta_minutes: number;
  explained_by_vpn_or_relay: boolean;
}

export interface MfaFatigueSequence {
  user: string;
  denied_count: number;
  window_minutes: number;
  source_ips: string[];
  followed_by_approval: boolean;
  approval_utc: string | null;
  approval_ip: string | null;
}

export interface BruteForceSequence {
  pattern: string;
  user?: string;
  source_ip?: string;
  failure_count?: number;
  distinct_users?: number;
  source_ips?: string[];
  users?: string[];
}

export interface RejectedRow {
  row_index: number;
  raw_timestamp: string;
  reason: string;
  user: string;
  source_ip: string;
}

export interface AnalysisDigest {
  total_raw_rows: number;
  valid_utc_rows: number;
  rejected_timestamp_rows: number;
  interactive_count: number;
  token_refresh_collapsed_count: number;
  missing_schema_columns: string[];
  counts: {
    successful_interactive_or_preserved: number;
    failed_logins: number;
    mfa_denied_or_timeout: number;
    mfa_approved: number;
    legacy_auth_events: number;
    unrecognized_device_events: number;
    risky_asn_events: number;
    collapsed_token_refresh_events: number;
  };
  flags: {
    geo_jump_detected: boolean;
    secondary_risk_present: boolean;
    mfa_fatigue_detected: boolean;
    brute_force_or_spray_detected: boolean;
    legacy_protocol_used: boolean;
    blind_spots_present: boolean;
    unrecognized_device_present: boolean;
    risky_asn_present: boolean;
  };
  blind_spots: BlindSpot[];
  geo_jumps: GeoJump[];
  mfa_fatigue_sequences: MfaFatigueSequence[];
  brute_force_sequences: BruteForceSequence[];
  collapsed_token_refreshes: CollapsedTokenRefresh[];
  preserved_events: PreservedEvent[];
  rejected_rows: RejectedRow[];
  valid_timestamps: string[];
  valid_ips: string[];
}

export interface PlaybookRuleMatch {
  rule_id: string;
  rule_name: string;
  reason: string;
}

export interface GroundedEvidenceItem {
  timestamp_utc: string;
  source_ip: string;
  observation: string;
  verified_in_input?: boolean;
}

export interface ThreatAssessment {
  recommended_action: 'Escalate to Incident' | 'Verify with User' | 'Needs Manual Review' | 'Likely Benign';
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  confidence: 'High' | 'Medium' | 'Low';
  summary: string;
  playbook_rules_triggered: PlaybookRuleMatch[];
  grounded_evidence: GroundedEvidenceItem[];
  investigation_blind_spots: string[];
  next_steps: string[];
  user_verification_message: string;
  guardrail_overrides?: string[];
}

const CORE_SCHEMA_FIELDS = [
  'timestamp',
  'user',
  'source_ip',
  'country',
  'asn_type',
  'auth_result',
  'mfa_status',
  'protocol_or_app',
  'event_type',
  'device_or_user_agent',
  'is_known_device',
];

const SECURITY_CRITICAL_FIELDS = ['mfa_status', 'auth_result', 'protocol_or_app', 'source_ip'];
const LEGACY_PROTOCOLS = ['imap', 'pop3', 'smtp', 'activesync', 'basicauth', 'legacyexchange'];
const MFA_NEGATIVE_STATES = new Set(['denied', 'failed', 'timeout', 'rejected']);
const MFA_MISSING_STATES = new Set(['', 'null', 'none', 'missing', 'unknown']);

export function sanitizeUntrustedText(value: unknown, maxLen = 240): string {
  if (value === null || value === undefined) return '';
  let text = String(value);
  text = text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ');
  text = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return text.slice(0, maxLen).trim();
}

export function wrapUntrustedField(fieldName: string, value: unknown): string {
  return `<untrusted_log_data field="${fieldName}">${sanitizeUntrustedText(value)}</untrusted_log_data>`;
}

function isMissing(val: unknown): boolean {
  if (val === null || val === undefined) return true;
  const s = String(val).trim().toLowerCase();
  return s === '' || s === 'null' || s === 'none' || s === 'nan' || s === 'n/a';
}

function parseBool(val: unknown): boolean | null {
  if (typeof val === 'boolean') return val;
  if (val === null || val === undefined) return null;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return null;
}

export function parseTimestampUtc(rawTs: unknown): { utc: string | null; error: string | null } {
  if (rawTs === null || rawTs === undefined || String(rawTs).trim() === '') {
    return { utc: null, error: 'missing_timestamp' };
  }
  const s = String(rawTs).trim();
  // Reject named/ambiguous timezone abbreviations like EST, PST, CST
  if (/\b[A-Za-z]{2,5}$/.test(s) && !s.endsWith('Z')) {
    return { utc: null, error: `ambiguous_timezone:${s}` };
  }
  // Must have explicit Z or +-HH:MM / +-HHMM offset
  if (!/(Z|[+-]\d{2}:?\d{2})$/.test(s)) {
    return { utc: null, error: `timezone_offset_missing:${s}` };
  }
  const ms = Date.parse(s);
  if (Number.isNaN(ms)) {
    return { utc: null, error: `unparseable_timestamp:${s}` };
  }
  const iso = new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return { utc: iso, error: null };
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = (num << 8) | n;
  }
  return num >>> 0;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [range, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const ipNum = ipv4ToInt(ip);
  const rangeNum = ipv4ToInt(range);
  if (ipNum === null || rangeNum === null || Number.isNaN(bits) || bits < 0 || bits > 32) {
    return false;
  }
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipNum & mask) === (rangeNum & mask);
}

export function classifyNetwork(
  sourceIp: string | null,
  rawAsnType: string | null,
  networks: KnownNetworks
): { network_class: string; network_label: string; risk_level: string } {
  if (!sourceIp) {
    return { network_class: 'unknown', network_label: 'Missing source IP', risk_level: 'unknown' };
  }
  if (networks.ips[sourceIp]) {
    const e = networks.ips[sourceIp];
    return { network_class: e.classification, network_label: e.label, risk_level: e.risk_level };
  }
  const isValidV4 = ipv4ToInt(sourceIp) !== null;
  const isValidV6 = sourceIp.includes(':');
  if (!isValidV4 && !isValidV6) {
    return {
      network_class: 'invalid_ip',
      network_label: `Invalid IP format (${sanitizeUntrustedText(sourceIp, 64)})`,
      risk_level: 'unknown',
    };
  }
  if (isValidV4) {
    for (const entry of networks.cidrs) {
      if (ipInCidr(sourceIp, entry.cidr)) {
        return {
          network_class: entry.classification,
          network_label: entry.label,
          risk_level: entry.risk_level,
        };
      }
    }
  }
  if (rawAsnType && !isMissing(rawAsnType)) {
    const norm = rawAsnType.trim().toLowerCase();
    let risk = 'normal';
    if (networks.risky_asn_types.includes(norm)) risk = 'risky';
    else if (networks.trusted_asn_types.includes(norm)) risk = 'trusted';
    else if (networks.neutral_relay_asn_types.includes(norm)) risk = 'neutral_relay';
    return { network_class: norm, network_label: `Log-supplied ASN (${norm})`, risk_level: risk };
  }
  return { network_class: 'unclassified_isp', network_label: 'Unclassified External IP', risk_level: 'normal' };
}

function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  result.push(cur);
  return result;
}

export function parseRawLogs(rawText: string, filename = 'upload.json'): Record<string, unknown>[] {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('Input log payload is empty.');
  }
  if (filename.toLowerCase().endsWith('.json') || trimmed.startsWith('[') || trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    const arr = Array.isArray(parsed) ? parsed : parsed?.events;
    if (!Array.isArray(arr)) {
      throw new Error('JSON input must be an array of log objects or contain an "events" array.');
    }
    return arr;
  }

  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    throw new Error('CSV input must contain a header row and at least one data row.');
  }
  const headers = parseCsvLine(lines[0]).map((h) => h.trim());
  const rows: Record<string, unknown>[] = [];
  for (let i = 1; i < lines.length; i++) {
    const vals = parseCsvLine(lines[i]);
    const row: Record<string, unknown> = {};
    headers.forEach((h, idx) => {
      const raw = (vals[idx] ?? '').trim();
      row[h] = ['null', 'none', ''].includes(raw.toLowerCase()) ? null : raw;
    });
    rows.push(row);
  }
  return rows;
}

export function analyzeLogs(rawRows: Record<string, unknown>[], networks: KnownNetworks): AnalysisDigest {
  if (!rawRows.length) {
    throw new Error('Log dataset is empty.');
  }

  const presentCols = new Set<string>();
  for (const row of rawRows) {
    Object.keys(row).forEach((k) => presentCols.add(k));
  }

  const requiredCols = CORE_SCHEMA_FIELDS.filter((c) => c !== 'asn_type');
  const missingSchemaColumns = requiredCols.filter((c) => !presentCols.has(c));

  const blindSpots: BlindSpot[] = [];
  for (const col of missingSchemaColumns) {
    if (SECURITY_CRITICAL_FIELDS.includes(col) || col === 'timestamp') {
      blindSpots.push({
        type: 'missing_column',
        field: col,
        count: rawRows.length,
        detail: `Required security column '${col}' is completely absent from the exported dataset.`,
      });
    }
  }

  const nullFieldCounts: Record<string, number> = {};
  const nullFieldExamples: Record<string, string[]> = {};
  const rejectedRows: RejectedRow[] = [];
  const normalizedRows: PreservedEvent[] = [];

  rawRows.forEach((row, idx) => {
    const { utc, error } = parseTimestampUtc(row.timestamp);
    const sourceIp = isMissing(row.source_ip) ? null : String(row.source_ip).trim();
    const userRaw = isMissing(row.user) ? 'unknown_user' : String(row.user).trim();
    const country = isMissing(row.country) ? null : String(row.country).trim().toUpperCase();
    const authResult = isMissing(row.auth_result) ? null : String(row.auth_result).trim().toLowerCase();
    const mfaStatus = isMissing(row.mfa_status) ? null : String(row.mfa_status).trim().toLowerCase();
    const protocol = isMissing(row.protocol_or_app) ? null : String(row.protocol_or_app).trim();
    const eventType = isMissing(row.event_type) ? 'interactive' : String(row.event_type).trim().toLowerCase();
    const uaRaw = isMissing(row.device_or_user_agent) ? '' : String(row.device_or_user_agent).trim();
    const isKnownDevice = parseBool(row.is_known_device);
    const rawAsn = isMissing(row.asn_type) ? null : String(row.asn_type).trim().toLowerCase();

    for (const crit of SECURITY_CRITICAL_FIELDS) {
      if (isMissing(row[crit])) {
        if (crit === 'mfa_status' && eventType === 'token_refresh') continue;
        nullFieldCounts[crit] = (nullFieldCounts[crit] ?? 0) + 1;
        nullFieldExamples[crit] = nullFieldExamples[crit] ?? [];
        if (nullFieldExamples[crit].length < 3) {
          nullFieldExamples[crit].push(utc ?? String(row.timestamp ?? `row_${idx + 1}`));
        }
      }
    }

    if (error || !utc) {
      rejectedRows.push({
        row_index: idx + 1,
        raw_timestamp: String(row.timestamp ?? ''),
        reason: error ?? 'invalid_timestamp',
        user: sanitizeUntrustedText(userRaw, 100),
        source_ip: sourceIp ?? 'missing',
      });
      return;
    }

    const netInfo = classifyNetwork(sourceIp, rawAsn, networks);
    const protoLower = (protocol ?? '').toLowerCase();
    const isLegacy = LEGACY_PROTOCOLS.some((lp) => protoLower.includes(lp));

    normalizedRows.push({
      row_index: idx + 1,
      timestamp_utc: utc,
      user: sanitizeUntrustedText(userRaw, 120),
      user_wrapped: wrapUntrustedField('user', userRaw),
      source_ip: sourceIp,
      country,
      asn_type: rawAsn ?? netInfo.network_class,
      network_class: netInfo.network_class,
      network_label: netInfo.network_label,
      network_risk: netInfo.risk_level,
      auth_result: authResult,
      mfa_status: mfaStatus,
      protocol_or_app: protocol,
      is_legacy_protocol: isLegacy,
      event_type: eventType,
      device_or_user_agent: sanitizeUntrustedText(uaRaw, 240),
      device_wrapped: wrapUntrustedField('device_or_user_agent', uaRaw),
      is_known_device: isKnownDevice,
    });
  });

  if (rejectedRows.length > 0) {
    blindSpots.push({
      type: 'ambiguous_or_unparseable_timestamp',
      field: 'timestamp',
      count: rejectedRows.length,
      detail: `${rejectedRows.length} row(s) rejected due to missing or ambiguous timezone offsets (Rule 3 forbids guessing timezones).`,
      examples: rejectedRows.slice(0, 3).map((r) => r.raw_timestamp),
    });
  }

  for (const [crit, cnt] of Object.entries(nullFieldCounts)) {
    if (!missingSchemaColumns.includes(crit)) {
      blindSpots.push({
        type: 'null_critical_field',
        field: crit,
        count: cnt,
        detail: `Critical field '${crit}' is null/missing in ${cnt} interactive/event row(s).`,
        examples: nullFieldExamples[crit],
      });
    }
  }

  normalizedRows.sort((a, b) => a.timestamp_utc.localeCompare(b.timestamp_utc));

  const preservedEvents: PreservedEvent[] = [];
  const refreshMap = new Map<
    string,
    {
      user: string;
      source_ip: string | null;
      country: string | null;
      network_class: string;
      network_label: string;
      count: number;
      first_utc: string;
      last_utc: string;
      protocols: Set<string>;
      device_or_user_agent: string;
    }
  >();
  let tokenRefreshTotal = 0;

  for (const r of normalizedRows) {
    const isFailure = r.auth_result === 'failure' || r.auth_result === 'failed' || r.auth_result === 'denied';
    const isNewDevice = r.is_known_device === false;
    const isRiskyIp = r.network_risk === 'risky';
    const isInteractive = r.event_type === 'interactive';
    const hasNullCrit = r.auth_result === null || r.protocol_or_app === null || r.source_ip === null;

    if (isInteractive || isFailure || isNewDevice || isRiskyIp || hasNullCrit) {
      preservedEvents.push(r);
    } else {
      tokenRefreshTotal += 1;
      const key = `${r.user}||${r.source_ip ?? 'missing'}||${r.device_or_user_agent}`;
      let grp = refreshMap.get(key);
      if (!grp) {
        grp = {
          user: r.user,
          source_ip: r.source_ip,
          country: r.country,
          network_class: r.network_class,
          network_label: r.network_label,
          count: 0,
          first_utc: r.timestamp_utc,
          last_utc: r.timestamp_utc,
          protocols: new Set<string>(),
          device_or_user_agent: r.device_or_user_agent,
        };
        refreshMap.set(key, grp);
      }
      grp.count += 1;
      grp.last_utc = r.timestamp_utc;
      if (r.protocol_or_app) grp.protocols.add(r.protocol_or_app);
    }
  }

  const collapsedTokenRefreshes: CollapsedTokenRefresh[] = Array.from(refreshMap.values()).map((g) => ({
    user: g.user,
    source_ip: g.source_ip,
    country: g.country,
    network_class: g.network_class,
    network_label: g.network_label,
    count: g.count,
    first_utc: g.first_utc,
    last_utc: g.last_utc,
    protocols: Array.from(g.protocols).sort(),
    device_or_user_agent: g.device_or_user_agent,
  }));

  const successfulLogins = preservedEvents.filter((r) => r.auth_result === 'success').length;
  const failedLogins = preservedEvents.filter(
    (r) => r.auth_result === 'failure' || r.auth_result === 'failed' || r.auth_result === 'denied'
  ).length;
  const mfaDeniedCount = preservedEvents.filter((r) => r.mfa_status && MFA_NEGATIVE_STATES.has(r.mfa_status)).length;
  const mfaApprovedCount = preservedEvents.filter((r) => r.mfa_status === 'approved').length;
  const legacyAuthCount = preservedEvents.filter((r) => r.is_legacy_protocol).length;
  const unrecognizedDeviceCount = preservedEvents.filter((r) => r.is_known_device === false).length;
  const riskyAsnCount = preservedEvents.filter((r) => r.network_risk === 'risky').length;

  const byUser = new Map<string, PreservedEvent[]>();
  for (const r of preservedEvents) {
    const arr = byUser.get(r.user) ?? [];
    arr.push(r);
    byUser.set(r.user, arr);
  }

  const geoJumps: GeoJump[] = [];
  for (const [user, events] of byUser.entries()) {
    for (let i = 0; i < events.length - 1; i++) {
      const a = events[i];
      const b = events[i + 1];
      if (a.country && b.country && a.country !== b.country) {
        const deltaMin = Math.round(((Date.parse(b.timestamp_utc) - Date.parse(a.timestamp_utc)) / 60000) * 10) / 10;
        if (deltaMin <= 240) {
          const explained =
            ['corporate_vpn', 'corporate_office', 'privacy_relay'].includes(a.network_class) ||
            ['corporate_vpn', 'corporate_office', 'privacy_relay'].includes(b.network_class);
          geoJumps.push({
            user,
            from_country: a.country,
            to_country: b.country,
            from_ip: a.source_ip,
            to_ip: b.source_ip,
            from_network_class: a.network_class,
            to_network_class: b.network_class,
            from_utc: a.timestamp_utc,
            to_utc: b.timestamp_utc,
            delta_minutes: deltaMin,
            explained_by_vpn_or_relay: explained,
          });
        }
      }
    }
  }

  const mfaFatigueSequences: MfaFatigueSequence[] = [];
  for (const [user, events] of byUser.entries()) {
    const denied = events.filter((e) => e.mfa_status && MFA_NEGATIVE_STATES.has(e.mfa_status));
    if (denied.length >= 3) {
      const windowMin =
        Math.round(
          ((Date.parse(denied[denied.length - 1].timestamp_utc) - Date.parse(denied[0].timestamp_utc)) / 60000) * 10
        ) / 10;
      if (windowMin <= 30) {
        const laterApprovals = events.filter(
          (e) => e.mfa_status === 'approved' && e.timestamp_utc >= denied[denied.length - 1].timestamp_utc
        );
        mfaFatigueSequences.push({
          user,
          denied_count: denied.length,
          window_minutes: windowMin,
          source_ips: Array.from(new Set(denied.map((e) => e.source_ip).filter(Boolean) as string[])).sort(),
          followed_by_approval: laterApprovals.length > 0,
          approval_utc: laterApprovals[0]?.timestamp_utc ?? null,
          approval_ip: laterApprovals[0]?.source_ip ?? null,
        });
      }
    }
  }

  const bruteForceSequences: BruteForceSequence[] = [];
  for (const [user, events] of byUser.entries()) {
    const fails = events.filter((e) => e.auth_result === 'failure' || e.auth_result === 'failed' || e.auth_result === 'denied');
    if (fails.length >= 5) {
      bruteForceSequences.push({
        pattern: 'brute_force_single_user',
        user,
        failure_count: fails.length,
        source_ips: Array.from(new Set(fails.map((e) => e.source_ip).filter(Boolean) as string[])).sort(),
      });
    }
  }

  const failuresByIp = new Map<string, Set<string>>();
  for (const r of preservedEvents) {
    if ((r.auth_result === 'failure' || r.auth_result === 'failed' || r.auth_result === 'denied') && r.source_ip) {
      const set = failuresByIp.get(r.source_ip) ?? new Set<string>();
      set.add(r.user);
      failuresByIp.set(r.source_ip, set);
    }
  }
  for (const [ip, usersHit] of failuresByIp.entries()) {
    if (usersHit.size >= 3) {
      bruteForceSequences.push({
        pattern: 'password_spray_multi_user',
        source_ip: ip,
        distinct_users: usersHit.size,
        users: Array.from(usersHit).sort(),
      });
    }
  }

  const mfaMissingOrDeniedOnInteractive = preservedEvents.some(
    (r) =>
      r.event_type === 'interactive' &&
      (r.mfa_status === null || MFA_NEGATIVE_STATES.has(r.mfa_status) || MFA_MISSING_STATES.has(r.mfa_status))
  );

  const secondaryRiskPresent = Boolean(
    unrecognizedDeviceCount > 0 ||
      riskyAsnCount > 0 ||
      legacyAuthCount > 0 ||
      mfaMissingOrDeniedOnInteractive ||
      mfaFatigueSequences.length > 0 ||
      bruteForceSequences.length > 0
  );

  const validTimestamps = Array.from(new Set(normalizedRows.map((r) => r.timestamp_utc))).sort();
  const validIps = Array.from(new Set(normalizedRows.map((r) => r.source_ip).filter(Boolean) as string[])).sort();

  return {
    total_raw_rows: rawRows.length,
    valid_utc_rows: normalizedRows.length,
    rejected_timestamp_rows: rejectedRows.length,
    interactive_count: preservedEvents.length,
    token_refresh_collapsed_count: tokenRefreshTotal,
    missing_schema_columns: missingSchemaColumns,
    counts: {
      successful_interactive_or_preserved: successfulLogins,
      failed_logins: failedLogins,
      mfa_denied_or_timeout: mfaDeniedCount,
      mfa_approved: mfaApprovedCount,
      legacy_auth_events: legacyAuthCount,
      unrecognized_device_events: unrecognizedDeviceCount,
      risky_asn_events: riskyAsnCount,
      collapsed_token_refresh_events: tokenRefreshTotal,
    },
    flags: {
      geo_jump_detected: geoJumps.length > 0,
      secondary_risk_present: secondaryRiskPresent,
      mfa_fatigue_detected: mfaFatigueSequences.length > 0,
      brute_force_or_spray_detected: bruteForceSequences.length > 0,
      legacy_protocol_used: legacyAuthCount > 0,
      blind_spots_present: blindSpots.length > 0,
      unrecognized_device_present: unrecognizedDeviceCount > 0,
      risky_asn_present: riskyAsnCount > 0,
    },
    blind_spots: blindSpots,
    geo_jumps: geoJumps,
    mfa_fatigue_sequences: mfaFatigueSequences,
    brute_force_sequences: bruteForceSequences,
    collapsed_token_refreshes: collapsedTokenRefreshes,
    preserved_events: preservedEvents,
    rejected_rows: rejectedRows,
    valid_timestamps: validTimestamps,
    valid_ips: validIps,
  };
}

export function validateAndEnforceGuardrails(
  rawAssessment: ThreatAssessment,
  digest: AnalysisDigest
): ThreatAssessment {
  const result: ThreatAssessment = { ...rawAssessment };
  const overrides: string[] = [];

  const allowedActions = new Set(['Escalate to Incident', 'Verify with User', 'Needs Manual Review', 'Likely Benign']);
  const allowedSeverities = new Set(['Critical', 'High', 'Medium', 'Low']);
  const allowedConfidence = new Set(['High', 'Medium', 'Low']);

  if (!allowedActions.has(result.recommended_action)) {
    result.recommended_action = 'Needs Manual Review';
    overrides.push("Normalized invalid recommended_action to 'Needs Manual Review'.");
  }
  if (!allowedSeverities.has(result.severity)) {
    result.severity = 'Medium';
  }
  if (!allowedConfidence.has(result.confidence)) {
    result.confidence = 'Medium';
  }

  // Rule 1: Never escalate on GeoIP distance alone
  if (digest.flags.geo_jump_detected && !digest.flags.secondary_risk_present) {
    if (result.recommended_action === 'Escalate to Incident' || result.severity === 'High' || result.severity === 'Critical') {
      result.recommended_action = 'Verify with User';
      result.severity = 'Medium';
      overrides.push(
        'Rule 1 Guardrail: Downgraded from High/Escalate because GeoIP jump has no secondary risk indicator (known device, approved MFA, trusted/relay network).'
      );
    }
  }

  // Rule 2: Surface blind spots, cap confidence, and block Likely Benign
  if (digest.blind_spots.length > 0) {
    const detGaps = digest.blind_spots.map((b) => b.detail);
    const existing = result.investigation_blind_spots ?? [];
    result.investigation_blind_spots = Array.from(new Set([...detGaps, ...existing]));

    const maxConf: 'Low' | 'Medium' =
      digest.blind_spots.length >= 2 || digest.rejected_timestamp_rows > 0 ? 'Low' : 'Medium';
    if (result.confidence === 'High' || (maxConf === 'Low' && result.confidence === 'Medium')) {
      result.confidence = maxConf;
      overrides.push(
        `Rule 2 Guardrail: Capped confidence at '${maxConf}' due to ${digest.blind_spots.length} telemetry blind spot(s).`
      );
    }

    if (result.recommended_action === 'Likely Benign') {
      result.recommended_action = 'Needs Manual Review';
      if (result.severity === 'Low') result.severity = 'Medium';
      overrides.push(
        "Rule 2 Guardrail: Blocked 'Likely Benign' recommendation because security-critical fields are missing/null."
      );
    }
  } else {
    result.investigation_blind_spots = result.investigation_blind_spots ?? [];
  }

  // Rule 4: Grounding verification
  const tsSet = new Set(digest.valid_timestamps);
  const ipSet = new Set(digest.valid_ips);
  result.grounded_evidence = (result.grounded_evidence ?? []).map((ev) => ({
    ...ev,
    verified_in_input: tsSet.has(ev.timestamp_utc) && ipSet.has(ev.source_ip),
  }));

  result.guardrail_overrides = overrides;
  return result;
}
