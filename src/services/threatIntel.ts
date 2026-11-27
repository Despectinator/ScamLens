import {
  BrandLookalikeMatch,
  DnsThreatCheckResult,
  ExtractedUrlAnalysis,
  RdapDomainInfo,
  RiskLevel,
  ScanAnalysisResult,
  WarningIndicator,
  WatchlistEntry,
} from '../types/scam';
import { inspectUrlLocally, isIpAddress } from './urlInspector';

const WATCHLIST_STORAGE_KEY = 'scamlens_local_watchlist_v1';

interface ProtectedBrand {
  brand: string;
  tokens: string[];
  domains: string[];
}

const PROTECTED_BRANDS: ProtectedBrand[] = [
  { brand: 'PayPal', tokens: ['paypal'], domains: ['paypal.com'] },
  { brand: 'Google', tokens: ['google', 'gmail'], domains: ['google.com', 'gmail.com'] },
  {
    brand: 'Microsoft',
    tokens: ['microsoft', 'outlook', 'office365'],
    domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'],
  },
  { brand: 'Apple', tokens: ['apple', 'icloud'], domains: ['apple.com', 'icloud.com'] },
  { brand: 'Amazon', tokens: ['amazon'], domains: ['amazon.com', 'amazon.co.uk'] },
  { brand: 'WhatsApp', tokens: ['whatsapp'], domains: ['whatsapp.com', 'wa.me'] },
  {
    brand: 'Meta / Facebook',
    tokens: ['facebook', 'instagram'],
    domains: ['facebook.com', 'fb.com', 'instagram.com'],
  },
  { brand: 'Netflix', tokens: ['netflix'], domains: ['netflix.com'] },
  { brand: 'Binance', tokens: ['binance'], domains: ['binance.com'] },
  { brand: 'DHL', tokens: ['dhl'], domains: ['dhl.com'] },
  { brand: 'FedEx', tokens: ['fedex'], domains: ['fedex.com'] },
  { brand: 'TCS Express', tokens: ['tcsexpress', 'tcs'], domains: ['tcsexpress.com'] },
  { brand: 'HBL', tokens: ['hbl', 'hblibank'], domains: ['hbl.com', 'hblibank.com'] },
  { brand: 'Meezan Bank', tokens: ['meezan', 'meezanbank'], domains: ['meezanbank.com'] },
  { brand: 'UBL', tokens: ['ubl', 'ubldigital'], domains: ['ubldigital.com'] },
  { brand: 'MCB Bank', tokens: ['mcb'], domains: ['mcb.com.pk'] },
  { brand: 'Bank Alfalah', tokens: ['alfalah', 'bankalfalah'], domains: ['bankalfalah.com'] },
  { brand: 'Allied Bank', tokens: ['alliedbank'], domains: ['abl.com'] },
  { brand: 'Easypaisa', tokens: ['easypaisa'], domains: ['easypaisa.com.pk'] },
  { brand: 'JazzCash', tokens: ['jazzcash'], domains: ['jazzcash.com.pk'] },
  { brand: 'SadaPay', tokens: ['sadapay'], domains: ['sadapay.pk'] },
  { brand: 'NayaPay', tokens: ['nayapay'], domains: ['nayapay.com'] },
  { brand: 'NADRA', tokens: ['nadra'], domains: ['nadra.gov.pk'] },
  { brand: 'FBR', tokens: ['fbr'], domains: ['fbr.gov.pk'] },
  { brand: 'PTA', tokens: ['pta'], domains: ['pta.gov.pk'] },
];

const MULTI_PART_SUFFIXES = new Set([
  'com.pk',
  'org.pk',
  'net.pk',
  'gov.pk',
  'edu.pk',
  'co.uk',
  'org.uk',
  'gov.uk',
  'com.au',
  'co.in',
  'com.br',
  'co.za',
]);

const NON_URL_ABBREVIATIONS = new Set([
  'rs',
  'eg',
  'ie',
  'mr',
  'ms',
  'dr',
  'vs',
  'no',
  'st',
  'pk',
  'am',
  'pm',
]);

export function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (isIpAddress(clean)) return clean;
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function normalizeHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

export function detectBrandLookalike(hostname: string): BrandLookalikeMatch {
  const cleanHost = hostname.toLowerCase();
  if (isIpAddress(cleanHost)) {
    return { isOfficialDomain: false };
  }

  for (const entry of PROTECTED_BRANDS) {
    const isExactOrSub = entry.domains.some(
      (official) => cleanHost === official || cleanHost.endsWith(`.${official}`)
    );
    if (isExactOrSub) {
      return {
        isOfficialDomain: true,
        matchedBrand: entry.brand,
        officialDomains: entry.domains,
        matchType: 'exact_official',
        detail: `Hostname matches official ${entry.brand} domain (${entry.domains[0]}).`,
      };
    }
  }

  const registrable = getRegistrableDomain(cleanHost);
  const registrableLabel = registrable.split('.')[0] ?? '';
  const normalizedHost = normalizeHomoglyphs(cleanHost);
  const normalizedLabel = normalizeHomoglyphs(registrableLabel);
  const hostTokens = cleanHost.split(/[.-]/).filter(Boolean);
  const normalizedTokens = normalizedHost.split(/[.-]/).filter(Boolean);

  for (const entry of PROTECTED_BRANDS) {
    // 1. Token / brand impersonation inside a non-official domain
    for (const token of entry.tokens) {
      const hasToken =
        token.length <= 3
          ? hostTokens.includes(token) || normalizedTokens.includes(token)
          : cleanHost.includes(token) || normalizedHost.includes(token);

      if (hasToken) {
        return {
          isOfficialDomain: false,
          matchedBrand: entry.brand,
          officialDomains: entry.domains,
          matchType: 'brand_impersonation',
          detail: `Contains "${entry.brand}" branding inside an unofficial domain (${cleanHost}), rather than ${entry.domains[0]}.`,
        };
      }
    }

    // 2. Edit-distance typosquatting against core domain labels (>= 5 chars)
    for (const officialDomain of entry.domains) {
      const officialLabel = officialDomain.split('.')[0] ?? '';
      if (officialLabel.length < 5) continue;

      const rawDist = levenshteinDistance(registrableLabel, officialLabel);
      const normDist = levenshteinDistance(normalizedLabel, officialLabel);
      const bestDist = Math.min(rawDist, normDist);

      if (bestDist > 0 && bestDist <= (officialLabel.length >= 8 ? 2 : 1)) {
        return {
          isOfficialDomain: false,
          matchedBrand: entry.brand,
          officialDomains: entry.domains,
          matchType: 'typosquatting',
          detail: `"${registrable}" closely mimics official ${entry.brand} domain "${officialDomain}" (possible typosquatting or character substitution).`,
        };
      }
    }
  }

  return { isOfficialDomain: false };
}

export function extractUrlsFromText(rawText: string): string[] {
  if (!rawText || !rawText.trim()) return [];

  // Normalize common defanged obfuscation patterns in a working copy for extraction
  const working = rawText
    .replace(/\bhxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]/g, '.');

  const found = new Set<string>();

  const cleanCandidate = (candidate: string): string => {
    return candidate.replace(/[.,;!?)"'\]}]+$/, '').trim();
  };

  // Pass 1: Explicit protocol URLs or www.*
  const explicitRegex = /(?:https?:\/\/[^\s<>"')\]}]+|www\.[^\s<>"')\]}]+)/gi;
  let match: RegExpExecArray | null;
  while ((match = explicitRegex.exec(working)) !== null) {
    const cleaned = cleanCandidate(match[0]);
    if (cleaned.length >= 6) {
      found.add(cleaned);
    }
  }

  // Pass 2: Bare domain/path patterns (e.g. bit.ly/xyz, hbl-verify.xyz/login)
  const bareDomainRegex =
    /(?:^|[\s(>])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?:\/[^\s<>"')\]}]+)?)/gi;

  while ((match = bareDomainRegex.exec(working)) !== null) {
    const candidate = cleanCandidate(match[1]);
    const firstPart = candidate.split('.')[0]?.toLowerCase() ?? '';
    if (NON_URL_ABBREVIATIONS.has(firstPart)) continue;

    // Avoid duplicating if already captured with protocol or www.
    const alreadyCaptured = Array.from(found).some((existing) =>
      existing.toLowerCase().includes(candidate.toLowerCase())
    );
    if (!alreadyCaptured) {
      found.add(candidate);
    }
  }

  return Array.from(found).slice(0, 5);
}

// Local Threat Watchlist Persistence
export function getLocalWatchlist(): WatchlistEntry[] {
  try {
    const raw = window.localStorage.getItem(WATCHLIST_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is WatchlistEntry =>
        Boolean(item && typeof item === 'object' && typeof item.domain === 'string')
    );
  } catch {
    return [];
  }
}

export function addToLocalWatchlist(hostname: string, note?: string): WatchlistEntry[] {
  const clean = hostname.toLowerCase().trim();
  const existing = getLocalWatchlist().filter((item) => item.domain !== clean);
  const updated: WatchlistEntry[] = [
    { domain: clean, addedAt: new Date().toISOString(), note: note?.trim() || undefined },
    ...existing,
  ];
  try {
    window.localStorage.setItem(WATCHLIST_STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage quota issues
  }
  return updated;
}

export function removeFromLocalWatchlist(hostname: string): WatchlistEntry[] {
  const clean = hostname.toLowerCase().trim();
  const updated = getLocalWatchlist().filter((item) => item.domain !== clean);
  try {
    window.localStorage.setItem(WATCHLIST_STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage issues
  }
  return updated;
}

export function isDomainInWatchlist(hostname: string): boolean {
  const clean = hostname.toLowerCase().trim();
  const registrable = getRegistrableDomain(clean);
  const list = getLocalWatchlist();
  return list.some((entry) => entry.domain === clean || entry.domain === registrable);
}

// Live Cloudflare 1.1.1.2 Security DNS (Malware & Phishing Blocking DoH)
export async function queryCloudflareSecurityDns(hostname: string): Promise<DnsThreatCheckResult> {
  if (isIpAddress(hostname)) {
    return {
      status: 'skipped',
      resolvedIps: [],
      detail: 'DNS blocklist check skipped because the link uses a raw IP address directly.',
      provider: 'Cloudflare Security DNS (1.1.1.2)',
    };
  }

  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 4500);

  try {
    const endpoint = `https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(
      hostname
    )}&type=A`;
    const res = await fetch(endpoint, {
      method: 'GET',
      headers: { Accept: 'application/dns-json' },
      signal: controller.signal,
    });

    if (!res.ok) {
      return {
        status: 'unavailable',
        resolvedIps: [],
        detail: `DNS resolver returned HTTP ${res.status}.`,
        provider: 'Cloudflare Security DNS (1.1.1.2)',
      };
    }

    const data = (await res.json()) as {
      Status?: number;
      Answer?: Array<{ data?: string; type?: number }>;
      Comment?: string | string[];
    };

    const answers = Array.isArray(data.Answer)
      ? data.Answer.map((a) => a.data).filter((d): d is string => Boolean(d))
      : [];

    const commentText = Array.isArray(data.Comment)
      ? data.Comment.join(' ')
      : typeof data.Comment === 'string'
        ? data.Comment
        : '';

    const isCensored =
      answers.includes('0.0.0.0') ||
      answers.includes('::') ||
      /censored|blocked|ede\(16\)|malware|phishing/i.test(commentText);

    if (isCensored) {
      return {
        status: 'blocked',
        resolvedIps: answers,
        detail:
          'Flagged and blocked by Cloudflare Security DNS (1.1.1.2) as a known malware or phishing domain.',
        provider: 'Cloudflare Security DNS (1.1.1.2)',
      };
    }

    if (data.Status === 3) {
      return {
        status: 'nxdomain',
        resolvedIps: [],
        detail:
          'Domain does not exist in DNS (NXDOMAIN)—it may be unregistered, expired, mistyped, or taken down.',
        provider: 'Cloudflare Security DNS (1.1.1.2)',
      };
    }

    if (data.Status === 0 && answers.length > 0) {
      return {
        status: 'not_listed',
        resolvedIps: answers.slice(0, 3),
        detail:
          'Resolves in DNS and is not currently blocked on Cloudflare 1.1.1.2. Newly launched phishing sites may not yet appear on public blocklists.',
        provider: 'Cloudflare Security DNS (1.1.1.2)',
      };
    }

    return {
      status: 'no_records',
      resolvedIps: [],
      detail: 'Domain responded without an IPv4 address record.',
      provider: 'Cloudflare Security DNS (1.1.1.2)',
    };
  } catch {
    return {
      status: 'unavailable',
      resolvedIps: [],
      detail: 'Live DNS threat lookup could not be reached (offline or blocked by browser/CORS).',
      provider: 'Cloudflare Security DNS (1.1.1.2)',
    };
  } finally {
    window.clearTimeout(timeout);
  }
}

// Live RDAP Domain Registration Age Lookup (never visits the target website)
export async function queryRdapDomainAge(hostname: string): Promise<RdapDomainInfo> {
  const registrable = getRegistrableDomain(hostname);

  if (isIpAddress(hostname)) {
    return {
      status: 'skipped',
      registrableDomain: registrable,
      detail: 'RDAP domain age check is not applicable to raw IP addresses.',
    };
  }

  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(registrable)}`, {
      method: 'GET',
      headers: { Accept: 'application/rdap+json, application/json' },
      signal: controller.signal,
    });

    if (res.status === 404) {
      return {
        status: 'not_found',
        registrableDomain: registrable,
        detail: `No active RDAP registration record found for "${registrable}".`,
      };
    }

    if (!res.ok) {
      return {
        status: 'unavailable',
        registrableDomain: registrable,
        detail: `RDAP registry metadata unavailable for this extension (HTTP ${res.status}).`,
      };
    }

    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{
        roles?: string[];
        vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
      }>;
    };

    const regEvent = data.events?.find(
      (ev) => ev.eventAction?.toLowerCase() === 'registration' && ev.eventDate
    );

    let registrar: string | undefined;
    const registrarEntity = data.entities?.find((ent) => ent.roles?.includes('registrar'));
    if (registrarEntity?.vcardArray && Array.isArray(registrarEntity.vcardArray[1])) {
      const fnEntry = registrarEntity.vcardArray[1].find((item) => item[0] === 'fn');
      if (fnEntry && typeof fnEntry[3] === 'string') {
        registrar = fnEntry[3];
      }
    }

    if (!regEvent?.eventDate) {
      return {
        status: 'found',
        registrableDomain: registrable,
        registrar,
        detail: `Registry record found for "${registrable}", but creation date was not disclosed by the registrar.`,
      };
    }

    const createdMs = Date.parse(regEvent.eventDate);
    if (!Number.isFinite(createdMs)) {
      return {
        status: 'found',
        registrableDomain: registrable,
        registrar,
        detail: `Registry record found for "${registrable}".`,
      };
    }

    const ageDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86400000));
    const formattedDate = new Date(createdMs).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });

    return {
      status: 'found',
      registrableDomain: registrable,
      registrationDate: formattedDate,
      ageDays,
      registrar,
      detail: `Registered ${formattedDate} (${ageDays} day${ageDays === 1 ? '' : 's'} old)${
        registrar ? ` via ${registrar}` : ''
      }.`,
    };
  } catch {
    return {
      status: 'unavailable',
      registrableDomain: registrable,
      detail: 'Live RDAP registration lookup unavailable (offline or registry CORS restriction).',
    };
  } finally {
    window.clearTimeout(timeout);
  }
}

export interface ComprehensiveUrlOutcome {
  extracted: ExtractedUrlAnalysis;
  analysis: ScanAnalysisResult;
}

export async function analyzeUrlComprehensive(
  rawUrl: string,
  runLiveChecks: boolean
): Promise<ComprehensiveUrlOutcome> {
  const { details, analysis: baseAnalysis } = inspectUrlLocally(rawUrl);
  const indicators: WarningIndicator[] = [...baseAnalysis.indicators];
  const positiveSignals: string[] = [...baseAnalysis.positiveSignals];
  const limitations: string[] = [...baseAnalysis.limitations];
  let score = baseAnalysis.riskScore;

  // 1. Brand lookalike / typosquatting check
  const lookalike = detectBrandLookalike(details.hostname);
  if (lookalike.matchType === 'typosquatting' && lookalike.detail) {
    score += 36;
    indicators.unshift({
      title: `Possible typosquatting mimicking ${lookalike.matchedBrand}`,
      severity: 'high',
      evidence: details.hostname,
      explanation: lookalike.detail,
    });
  } else if (lookalike.matchType === 'brand_impersonation' && lookalike.detail) {
    score += 32;
    indicators.unshift({
      title: `Brand impersonation (${lookalike.matchedBrand}) in unofficial domain`,
      severity: 'high',
      evidence: details.hostname,
      explanation: lookalike.detail,
    });
  } else if (lookalike.isOfficialDomain && lookalike.detail) {
    positiveSignals.unshift(
      `${lookalike.detail} Always verify the full link path and ensure it was not accessed via an unexpected redirect.`
    );
  }

  // 2. Local Threat Watchlist check
  const inLocalWatchlist = isDomainInWatchlist(details.hostname);
  if (inLocalWatchlist) {
    score += 45;
    indicators.unshift({
      title: 'Listed in your local ScamLens Threat Watchlist',
      severity: 'high',
      evidence: details.hostname,
      explanation:
        'You previously flagged this domain (or its root domain) as suspicious or fraudulent in your local Watchlist.',
    });
  }

  // 3. Live Threat Intelligence (Cloudflare 1.1.1.2 Security DNS + RDAP Age)
  let dnsCheck: DnsThreatCheckResult = {
    status: 'skipped',
    resolvedIps: [],
    detail: 'Live DNS threat lookup was disabled for this scan.',
    provider: 'Cloudflare Security DNS (1.1.1.2)',
  };

  let rdapInfo: RdapDomainInfo = {
    status: 'skipped',
    registrableDomain: getRegistrableDomain(details.hostname),
    detail: 'Live RDAP domain-age lookup was disabled for this scan.',
  };

  if (runLiveChecks) {
    const [dnsRes, rdapRes] = await Promise.all([
      queryCloudflareSecurityDns(details.hostname),
      queryRdapDomainAge(details.hostname),
    ]);
    dnsCheck = dnsRes;
    rdapInfo = rdapRes;

    if (dnsCheck.status === 'blocked') {
      score += 50;
      indicators.unshift({
        title: 'Blocked on Cloudflare Security DNS (Phishing / Malware)',
        severity: 'high',
        evidence: `${details.hostname} → 0.0.0.0`,
        explanation: dnsCheck.detail,
      });
    } else if (dnsCheck.status === 'nxdomain') {
      score += 18;
      indicators.push({
        title: 'Unregistered or non-resolving domain (NXDOMAIN)',
        severity: 'medium',
        evidence: details.hostname,
        explanation:
          'This domain does not currently resolve in DNS. Scam links often use broken domains or domains already taken down by registrars.',
      });
    }

    if (rdapInfo.status === 'found' && typeof rdapInfo.ageDays === 'number') {
      if (rdapInfo.ageDays < 30) {
        score += 30;
        indicators.push({
          title: `Newly registered domain (${rdapInfo.ageDays} days old)`,
          severity: 'high',
          evidence: `${rdapInfo.registrableDomain} · Created ${rdapInfo.registrationDate}`,
          explanation:
            'Domains created within the last 30 days are heavily favoured in phishing and scam campaigns before blocklists catch up.',
        });
      } else if (rdapInfo.ageDays < 90) {
        score += 16;
        indicators.push({
          title: `Recently registered domain (${rdapInfo.ageDays} days old)`,
          severity: 'medium',
          evidence: `${rdapInfo.registrableDomain} · Created ${rdapInfo.registrationDate}`,
          explanation:
            'This domain is under 90 days old. Treat requests for logins, payments, or personal details on recent domains with extra caution.',
        });
      } else if (rdapInfo.ageDays >= 365) {
        positiveSignals.push(
          `Domain registration age: ${Math.floor(rdapInfo.ageDays / 365)}+ year(s) (${rdapInfo.registrationDate}). Note: compromised older sites can still host phishing pages.`
        );
      }
    }

    // Update limitations honestly to reflect exactly what ran
    const filteredLimits = limitations.filter(
      (l) => !l.includes('No live malware, domain-age')
    );
    filteredLimits.unshift(
      'Live checks queried Cloudflare Security DNS (1.1.1.2) and RDAP registry metadata for the domain name only—ScamLens still never opens or inspects the webpage itself.'
    );
    limitations.length = 0;
    limitations.push(...filteredLimits);
  }

  const clampedScore = Math.min(98, Math.max(8, score));
  let riskLevel: RiskLevel = 'low';
  if (dnsCheck.status === 'blocked' || inLocalWatchlist || clampedScore >= 70) {
    riskLevel = 'critical';
  } else if (clampedScore >= 46) {
    riskLevel = 'high';
  } else if (clampedScore >= 22) {
    riskLevel = 'moderate';
  } else {
    riskLevel = 'low';
  }

  const summary =
    dnsCheck.status === 'blocked'
      ? `Critical alert: "${details.hostname}" is actively blocked by Cloudflare Security DNS as a malware or phishing threat. Do not open this link.`
      : inLocalWatchlist
        ? `Critical alert: "${details.hostname}" matches your local Threat Watchlist. Do not open this link or share any details.`
        : riskLevel === 'critical' || riskLevel === 'high'
          ? `URL inspection identified ${indicators.length} significant warning sign${
              indicators.length === 1 ? '' : 's'
            } for "${details.hostname}". Do not click this link or enter passwords, OTPs, or payment details.`
          : riskLevel === 'moderate'
            ? `URL inspection detected suspicious characteristics (${indicators.length} indicator${
                indicators.length === 1 ? '' : 's'
              }) on "${details.hostname}". Verify the official domain independently before visiting.`
            : `Fewer structural or blocklist red flags were detected for "${details.hostname}". However, automated checks cannot inspect webpage content or guarantee a site is safe.`;

  const extracted: ExtractedUrlAnalysis = {
    rawUrl,
    details,
    riskLevel,
    riskScore: clampedScore,
    indicators,
    lookalike,
    inLocalWatchlist,
    dnsCheck,
    rdapInfo,
  };

  return {
    extracted,
    analysis: {
      riskLevel,
      riskScore: clampedScore,
      summary,
      indicators,
      positiveSignals,
      recommendedActions: baseAnalysis.recommendedActions,
      whatToVerify: baseAnalysis.whatToVerify,
      limitations,
    },
  };
}

export function mergeMessageWithUrlAnalyses(
  baseMessageAnalysis: ScanAnalysisResult,
  urlOutcomes: ExtractedUrlAnalysis[]
): ScanAnalysisResult {
  if (urlOutcomes.length === 0) return baseMessageAnalysis;

  const mergedIndicators: WarningIndicator[] = [...baseMessageAnalysis.indicators];
  const seenKeys = new Set(
    mergedIndicators.map((i) => `${i.title.toLowerCase()}::${i.evidence.toLowerCase()}`)
  );

  let highestUrlScore = 0;
  let hasBlockedOrWatchlistUrl = false;

  for (const urlResult of urlOutcomes) {
    highestUrlScore = Math.max(highestUrlScore, urlResult.riskScore);
    if (urlResult.dnsCheck.status === 'blocked' || urlResult.inLocalWatchlist) {
      hasBlockedOrWatchlistUrl = true;
    }

    for (const ind of urlResult.indicators) {
      if (ind.severity === 'low' && mergedIndicators.length >= 6) continue;
      const key = `${ind.title.toLowerCase()}::${ind.evidence.toLowerCase()}`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        mergedIndicators.push(ind);
      }
    }
  }

  const combinedScore = Math.min(
    98,
    Math.max(baseMessageAnalysis.riskScore, highestUrlScore)
  );

  let riskLevel: RiskLevel = baseMessageAnalysis.riskLevel;
  if (hasBlockedOrWatchlistUrl || combinedScore >= 75) {
    riskLevel = 'critical';
  } else if (combinedScore >= 50 && (riskLevel === 'low' || riskLevel === 'moderate' || riskLevel === 'inconclusive')) {
    riskLevel = 'high';
  } else if (combinedScore >= 25 && (riskLevel === 'low' || riskLevel === 'inconclusive')) {
    riskLevel = 'moderate';
  }

  const extraActions = [...baseMessageAnalysis.recommendedActions];
  const linkAdvice =
    'Do not open the embedded link(s) from this message; type the organisation’s official address manually in your browser.';
  if (!extraActions.some((a) => a.toLowerCase().includes('embedded link'))) {
    extraActions.unshift(linkAdvice);
  }

  let summary = baseMessageAnalysis.summary;
  if (hasBlockedOrWatchlistUrl) {
    summary = `This message contains a link flagged by threat intelligence or your watchlist, alongside ${mergedIndicators.length} total warning indicator${
      mergedIndicators.length === 1 ? '' : 's'
    }. Do not click any links, reply, or send money.`;
  } else if (highestUrlScore >= 46 && baseMessageAnalysis.riskScore < 46) {
    summary = `Although the message wording alone was brief, ScamLens extracted ${urlOutcomes.length} embedded link${
      urlOutcomes.length === 1 ? '' : 's'
    } showing high-risk phishing or lookalike indicators. Do not click the link.`;
  }

  return {
    ...baseMessageAnalysis,
    riskLevel,
    riskScore: combinedScore,
    summary,
    indicators: mergedIndicators,
    recommendedActions: extraActions,
    limitations: Array.from(
      new Set([
        ...baseMessageAnalysis.limitations,
        'Embedded URLs were inspected locally and (when enabled) checked via domain-only DNS/RDAP lookups without ever opening the destination webpage.',
      ])
    ),
  };
}
