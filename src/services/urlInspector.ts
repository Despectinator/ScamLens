import {
  ScanAnalysisResult,
  UrlCharacteristic,
  UrlInspectionDetails,
  WarningIndicator,
} from '../types/scam';

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rb.gy',
  'tiny.cc',
  'shorturl.at',
  'rebrand.ly',
]);

const BRAND_KEYWORDS = [
  'paypal',
  'google',
  'apple',
  'microsoft',
  'amazon',
  'whatsapp',
  'netflix',
  'facebook',
  'instagram',
  'dhl',
  'fedex',
  'hbl',
  'meezan',
  'ubl',
  'mcb',
  'alfalah',
  'easypaisa',
  'jazzcash',
  'sadapay',
  'nayapay',
  'nadra',
  'fbr',
  'bank',
  'secure',
  'verify',
  'login',
  'account',
  'support',
  'portal',
  'update',
  'clearance',
  'parcel',
];

const RISKY_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'link',
  'online',
  'site',
  'vip',
  'club',
  'icu',
  'work',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'buzz',
]);

const SUSPICIOUS_EXTENSIONS = [
  '.apk',
  '.exe',
  '.bat',
  '.cmd',
  '.scr',
  '.msi',
  '.zip',
  '.rar',
  '.iso',
  '.vbs',
  '.ps1',
  '.dmg',
];

export function isIpAddress(hostname: string): boolean {
  const ipv4Regex = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  if (ipv4Regex.test(cleanHost)) {
    return cleanHost.split('.').every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  }
  return cleanHost.includes(':');
}

export interface UrlInspectionOutcome {
  details: UrlInspectionDetails;
  analysis: ScanAnalysisResult;
}

export function inspectUrlLocally(rawInput: string): UrlInspectionOutcome {
  const trimmed = rawInput.trim();
  const hasExplicitProtocol = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed);
  const candidate = hasExplicitProtocol ? trimmed : `http://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Please enter a valid web address (for example: https://example.com/path).');
  }

  if (!parsed.hostname || (!parsed.hostname.includes('.') && !isIpAddress(parsed.hostname))) {
    throw new Error('The submitted text does not appear to contain a valid domain name or IP host.');
  }

  const hostname = parsed.hostname.toLowerCase();
  const protocol = hasExplicitProtocol
    ? parsed.protocol.replace(':', '').toLowerCase()
    : 'unspecified (assumed http)';
  const pathname = parsed.pathname || '/';
  const lowerFull = trimmed.toLowerCase();

  const indicators: WarningIndicator[] = [];
  const characteristics: UrlCharacteristic[] = [];
  const positiveSignals: string[] = [];
  let score = 0;

  const isHttpOnly = protocol === 'http' || protocol.startsWith('unspecified');
  characteristics.push({
    label: 'Protocol',
    value: protocol.toUpperCase(),
    status: isHttpOnly ? 'warning' : 'neutral',
  });

  if (protocol === 'http') {
    score += 18;
    indicators.push({
      title: 'Unencrypted HTTP connection',
      severity: 'medium',
      evidence: `http://${hostname}`,
      explanation:
        'The link uses unencrypted HTTP rather than HTTPS. Any information entered on an HTTP page can be intercepted, and legitimate modern banks rarely use plain HTTP.',
    });
  } else if (protocol.startsWith('unspecified')) {
    score += 10;
    indicators.push({
      title: 'Missing URL scheme',
      severity: 'low',
      evidence: trimmed,
      explanation:
        'No protocol (https:// or http://) was included, so it is unclear whether the sender links to an encrypted endpoint.',
    });
  } else {
    positiveSignals.push(
      'Uses HTTPS encryption in transit—however, HTTPS alone never proves a website is legitimate or safe, as scammers also use HTTPS.'
    );
  }

  characteristics.push({
    label: 'Parsed Hostname',
    value: hostname,
    status: isIpAddress(hostname) ? 'warning' : 'neutral',
  });

  if (isIpAddress(hostname)) {
    score += 36;
    indicators.push({
      title: 'IP address used instead of domain name',
      severity: 'high',
      evidence: hostname,
      explanation:
        'Legitimate consumer services and banks use registered domain names rather than raw numerical IP addresses. Raw IP links are frequently used to host temporary phishing pages.',
    });
  }

  if (trimmed.includes('@')) {
    score += 35;
    indicators.push({
      title: 'Deceptive "@" credential syntax in URL',
      severity: 'high',
      evidence: trimmed.slice(0, 80),
      explanation:
        'Browsers ignore text before the "@" symbol and actually connect to the host after "@". Attackers use this trick to make a fake destination look like a trusted domain.',
    });
  }

  const isShortener = URL_SHORTENERS.has(hostname);
  characteristics.push({
    label: 'URL Shortener',
    value: isShortener ? 'Yes (hides real destination)' : 'No',
    status: isShortener ? 'warning' : 'neutral',
  });
  if (isShortener) {
    score += 26;
    indicators.push({
      title: 'URL shortener hides final destination',
      severity: 'medium',
      evidence: hostname,
      explanation:
        'Shortened links conceal where you will actually land until after you click. Fraudsters frequently disguise phishing links behind shorteners.',
    });
  }

  const hostParts = hostname.split('.');
  const subdomainCount = Math.max(0, hostParts.length - 2);
  const hyphenCount = (hostname.match(/-/g) || []).length;
  characteristics.push({
    label: 'Subdomain Depth',
    value: `${subdomainCount} subdomain level${subdomainCount === 1 ? '' : 's'}`,
    status: subdomainCount >= 2 ? 'caution' : 'neutral',
  });

  if (!isIpAddress(hostname) && (subdomainCount >= 2 || hyphenCount >= 2)) {
    score += 18;
    indicators.push({
      title: 'Unusual subdomain structure or excessive hyphens',
      severity: 'medium',
      evidence: hostname,
      explanation:
        'Long hyphenated hostnames or multiple nested subdomains (e.g. brand-verify.otherdomain.com) are often used to make fraudulent domains appear official at a quick glance.',
    });
  }

  const matchedBrandWords = BRAND_KEYWORDS.filter((word) => hostname.includes(word));
  if (
    matchedBrandWords.length >= 2 ||
    (matchedBrandWords.length >= 1 && (hyphenCount >= 1 || subdomainCount >= 1))
  ) {
    score += 24;
    indicators.push({
      title: 'Security or action keywords combined in hostname',
      severity: 'high',
      evidence: `${hostname} (contains: ${matchedBrandWords.slice(0, 4).join(', ')})`,
      explanation:
        'Combining trusted words like "verify", "secure", "account", or bank/brand names inside a hyphenated or secondary domain is a classic phishing pattern.',
    });
  }

  const hasPunycode = hostname.includes('xn--');
  const hasPercentEncoding = /%[0-9a-fA-F]{2}/.test(trimmed);
  const hasNonAscii = /[^\x20-\x7E]/.test(trimmed);
  if (hasPunycode || hasNonAscii) {
    score += 28;
    indicators.push({
      title: 'Punycode or non-ASCII characters in URL',
      severity: 'high',
      evidence: hostname,
      explanation:
        'Internationalized or "xn--" punycode domains can be used in lookalike (homograph) attacks where foreign characters resemble standard letters.',
    });
  } else if (hasPercentEncoding) {
    score += 12;
    indicators.push({
      title: 'Percent-encoded characters in URL',
      severity: 'low',
      evidence: trimmed.slice(0, 80),
      explanation:
        'Encoded characters (%xx) can sometimes obscure the true path or parameters of a link.',
    });
  }

  const tld = hostParts[hostParts.length - 1] ?? '';
  if (!isIpAddress(hostname) && RISKY_TLDS.has(tld)) {
    score += 14;
    indicators.push({
      title: `Uncommon top-level domain (.${tld})`,
      severity: 'low',
      evidence: `.${tld}`,
      explanation: `Low-cost or frequently abused top-level domains such as .${tld} are commonly used for disposable phishing sites, especially when paired with login or banking terms.`,
    });
  }

  const matchedExt = SUSPICIOUS_EXTENSIONS.find((ext) => pathname.toLowerCase().endsWith(ext));
  characteristics.push({
    label: 'Path / Endpoint',
    value: pathname.length > 40 ? `${pathname.slice(0, 37)}...` : pathname,
    status: matchedExt ? 'warning' : 'neutral',
  });
  if (matchedExt) {
    score += 34;
    indicators.push({
      title: `Direct executable or archive download (${matchedExt})`,
      severity: 'high',
      evidence: pathname,
      explanation: `Links pointing directly to ${matchedExt} files (especially Android APKs or Windows executables) outside official app stores carry serious malware risks.`,
    });
  }

  const hasQueryParams = Boolean(parsed.search && parsed.search.length > 1);
  characteristics.push({
    label: 'Query Parameters',
    value: hasQueryParams ? 'Present' : 'None',
    status: 'neutral',
  });

  const port = parsed.port || (protocol === 'https' ? '443 (default)' : '80 (default)');
  if (parsed.port && parsed.port !== '443' && parsed.port !== '80') {
    score += 16;
    indicators.push({
      title: 'Non-standard network port specified',
      severity: 'medium',
      evidence: `:${parsed.port}`,
      explanation:
        'Consumer websites rarely require a custom port number in the URL. Unusual ports can indicate an unofficial or temporary server.',
    });
  }

  const clampedScore = Math.min(95, Math.max(10, score));
  let riskLevel: ScanAnalysisResult['riskLevel'] = 'low';

  if (clampedScore >= 70) {
    riskLevel = 'critical';
  } else if (clampedScore >= 46) {
    riskLevel = 'high';
  } else if (clampedScore >= 20) {
    riskLevel = 'moderate';
  } else {
    riskLevel = 'low';
  }

  const summary =
    riskLevel === 'critical' || riskLevel === 'high'
      ? `Local inspection found ${indicators.length} structural warning sign${indicators.length === 1 ? '' : 's'} in this URL. Do not open this link or enter passwords, OTPs, or financial details.`
      : riskLevel === 'moderate'
        ? `This URL shows structural characteristics that warrant caution (${indicators.length} indicator${indicators.length === 1 ? '' : 's'}). Verify the domain independently before visiting.`
        : `Fewer structural anomalies were found in the URL syntax itself. However, structural inspection cannot inspect the destination website—always confirm the domain matches the official organisation.`;

  const details: UrlInspectionDetails = {
    rawInput: trimmed,
    normalizedUrl: lowerFull,
    protocol: protocol.toUpperCase(),
    hostname,
    pathname,
    port,
    hasQueryParams,
    characteristics,
  };

  return {
    details,
    analysis: {
      riskLevel,
      riskScore: clampedScore,
      summary,
      indicators,
      positiveSignals,
      recommendedActions: [
        'Do not enter passwords, PINs, OTPs, or payment card details on any suspicious link.',
        'Instead of clicking the link, manually type the organisation’s official website address or open its verified mobile app.',
        ...(matchedExt
          ? [`Do not download or install ${matchedExt} files received via messages or unknown links.`]
          : []),
      ],
      whatToVerify: [
        `Check whether "${hostname}" is the exact, official domain published by the organisation.`,
        'Compare the root domain (the part immediately before the first "/") against a known bookmark or search result.',
      ],
      limitations: [
        'ScamLens inspects URL structure locally and does NOT open, fetch, or visit the submitted website.',
        'No live malware, domain-age, or third-party threat-reputation API lookup was performed.',
        'HTTPS (padlock icon) only encrypts traffic—it never proves a website is trustworthy or legitimate.',
      ],
    },
  };
}