import { ScanAnalysisResult, WarningIndicator } from '../types/scam';

function extractMatch(text: string, regex: RegExp): string | null {
  const match = text.match(regex);
  if (!match || !match[0]) return null;
  const start = Math.max(0, (match.index ?? 0) - 18);
  const end = Math.min(text.length, (match.index ?? 0) + match[0].length + 24);
  let excerpt = text.slice(start, end).replace(/\s+/g, ' ').trim();
  if (start > 0) excerpt = `...${excerpt}`;
  if (end < text.length) excerpt = `${excerpt}...`;
  return excerpt;
}

export function analyzeMessageLocally(rawText: string): ScanAnalysisResult {
  const text = rawText.trim();
  const lower = text.toLowerCase();

  if (text.length < 15 || text.split(/\s+/).length < 3) {
    return {
      riskLevel: 'inconclusive',
      riskScore: 15,
      summary:
        'The submitted text is too brief or lacks sufficient context to identify clear fraud patterns or verify intent.',
      indicators: [],
      positiveSignals: [],
      recommendedActions: [
        'Paste the complete message, including any links, payment instructions, or claimed sender details.',
        'Remove any personal passwords, OTPs, or full card numbers before checking.',
      ],
      whatToVerify: [
        'Check who actually sent the message and whether you expected contact from them.',
      ],
      limitations: [
        'Very short text fragments cannot establish whether a message is legitimate or fraudulent.',
        'ScamLens cannot verify sender identity or inspect external systems from text alone.',
      ],
    };
  }

  const indicators: WarningIndicator[] = [];
  const positiveSignals: string[] = [];
  let score = 0;

  // 1. Advance payment / processing / clearance / registration fee
  const feeRegex =
    /(?:pay|send|transfer|deposit)\s+(?:a\s+)?(?:small\s+)?(?:rs\.?|pkr|usd|\$|£|€)?\s*[\d,]*\s*(?:processing|clearance|registration|verification|tax|delivery|customs|activation|refundable)?\s*(?:fee|charges?|amount|deposit)|(processing charges|clearance fee|registration fee|refundable fee|advance fee)/i;
  const feeMatch = extractMatch(text, feeRegex);
  if (feeMatch) {
    score += 34;
    indicators.push({
      title: 'Advance payment or fee request',
      severity: 'high',
      evidence: feeMatch,
      explanation:
        'Requesting an upfront processing, clearance, or registration fee to unlock a prize, job, or parcel is a major hallmark of advance-fee fraud.',
    });
  }

  // 2. Unexpected prize / lottery / reward
  const prizeRegex =
    /(?:congratulations|you(?:'ve| have)? won|lucky winner|winner of|claim your prize|lottery|jackpot|reward of\s*(?:rs\.?|pkr|usd|\$)?\s*[\d,]+)/i;
  const prizeMatch = extractMatch(text, prizeRegex);
  if (prizeMatch) {
    score += 28;
    indicators.push({
      title: 'Unexpected prize or reward claim',
      severity: 'high',
      evidence: prizeMatch,
      explanation:
        'Unsolicited messages announcing cash prizes or lottery winnings are frequently used to entice recipients into paying fake fees or sharing personal information.',
    });
  }

  // 3. Urgency and artificial time pressure
  const urgencyRegex =
    /(?:expires?\s+in\s+\d+\s*(?:min|minute|minutes|hour|hours|hr)|immediately|right now|urgent(?:ly)?|today only|last chance|within\s+\d+\s*(?:minutes?|hours?)|act fast|limited time|before\s+(?:it(?:'s| is)\s+)?too late)/i;
  const urgencyMatch = extractMatch(text, urgencyRegex);
  if (urgencyMatch) {
    score += 22;
    indicators.push({
      title: 'Artificial urgency and pressure',
      severity: 'high',
      evidence: urgencyMatch,
      explanation:
        'High-pressure deadlines are designed to force quick action before you have time to verify the claim independently.',
    });
  }

  // 4. Threats / account suspension / blocking
  const threatRegex =
    /(?:account\s+(?:will be|has been|is)\s+(?:blocked|suspended|frozen|closed|terminated|deactivated)|sim\s+will\s+be\s+blocked|legal\s+action|arrest\s+warrant|parcel\s+(?:is\s+)?on\s+hold|shipment\s+held)/i;
  const threatMatch = extractMatch(text, threatRegex);
  if (threatMatch) {
    score += 24;
    indicators.push({
      title: 'Account suspension or disruption threat',
      severity: 'high',
      evidence: threatMatch,
      explanation:
        'Threatening blocked bank accounts, held deliveries, or legal consequences creates panic so victims click links or send payments without checking official channels.',
    });
  }

  // 5. Requests for OTP, password, PIN, banking details, or CNIC
  const sensitiveInfoRegex =
    /(?:otp|one[- ]time\s+password|pin\s+code|cvv|atm\s+pin|bank(?:ing)?\s+(?:password|details|credentials)|cnic|national\s+id|identity\s+card|verification\s+code|6[- ]digit\s+code)/i;
  const sensitiveMatch = extractMatch(text, sensitiveInfoRegex);
  if (sensitiveMatch) {
    score += 32;
    indicators.push({
      title: 'Request for sensitive credentials or identity data',
      severity: 'high',
      evidence: sensitiveMatch,
      explanation:
        'Legitimate organisations do not ask you to share OTPs, PINs, passwords, or sensitive identity documents via chat or unverified forms.',
    });
  }

  // 6. Bank / courier / government impersonation cues
  const impersonationRegex =
    /(?:bank\s+account|verify\s+your\s+account|customer\s+support|helpline|state\s+bank|tax\s+department|customs|courier|fedex|dhl|tcs|leopards|easypaisa|jazzcash|fbr|nadra|police)/i;
  const impersonationMatch = extractMatch(text, impersonationRegex);
  if (impersonationMatch) {
    score += 14;
    indicators.push({
      title: 'Potential institution or service impersonation',
      severity: 'medium',
      evidence: impersonationMatch,
      explanation:
        'The message references a bank, delivery service, or official body. Scammers frequently borrow trusted institutional names to appear credible.',
    });
  }

  // 7. Suspicious job or investment claims
  const jobInvestRegex =
    /(?:earn\s+(?:rs\.?|pkr|usd|\$)?\s*[\d,]+\s*(?:daily|per day|weekly|monthly)|working\s+from\s+home|no\s+experience\s+required|guaranteed\s+(?:returns?|profit)|double\s+your\s+(?:money|investment)|risk[- ]free\s+investment|passive\s+income)/i;
  const jobInvestMatch = extractMatch(text, jobInvestRegex);
  if (jobInvestMatch) {
    score += 26;
    indicators.push({
      title: 'Unrealistic job or investment promise',
      severity: 'high',
      evidence: jobInvestMatch,
      explanation:
        'Claims of unusually high daily earnings with no experience or guaranteed investment profits are common lures in task, recruitment, and investment scams.',
    });
  }

  // 8. Link / call-to-action verification trap
  const linkActionRegex =
    /(?:https?:\/\/\S+|bit\.ly\/\S+|tinyurl\.com\/\S+|t\.co\/\S+|using\s+this\s+link|through\s+this\s+link|click\s+(?:here|the\s+link|below)|verify\s+(?:here|now|via\s+link))/i;
  const linkMatch = extractMatch(text, linkActionRegex);
  if (linkMatch) {
    score += 18;
    indicators.push({
      title: 'Link-based verification or payment prompt',
      severity: 'medium',
      evidence: linkMatch,
      explanation:
        'Directing users to click an embedded link to verify accounts or pay fees is a common phishing method used to capture credentials or card details.',
    });
  }

  // 9. Unusual payment channels
  const paymentChannelRegex =
    /(?:gift\s*cards?|crypto|usdt|bitcoin|binance|personal\s+account|send\s+(?:to|via)\s+(?:easypaisa|jazzcash|western\s+union|moneygram))/i;
  const paymentChannelMatch = extractMatch(text, paymentChannelRegex);
  if (paymentChannelMatch) {
    score += 20;
    indicators.push({
      title: 'Unusual or hard-to-reverse payment method',
      severity: 'medium',
      evidence: paymentChannelMatch,
      explanation:
        'Requests for gift cards, cryptocurrency, or transfers to personal wallets make funds difficult to trace or recover if fraud occurs.',
    });
  }

  // 10. Grammar / formatting anomalies (heuristic)
  const excessiveCaps = (text.match(/[A-Z]{5,}/g) || []).length >= 2;
  const excessiveExclamation = (text.match(/!{2,}/g) || []).length >= 1;
  if (excessiveCaps || excessiveExclamation) {
    score += 8;
    indicators.push({
      title: 'Formatting or stylistic pressure cues',
      severity: 'low',
      evidence: excessiveCaps
        ? 'Repeated all-caps emphasis in message'
        : 'Multiple exclamation marks used for emphasis',
      explanation:
        'Aggressive punctuation or all-caps formatting is often used in mass scam broadcasts to heighten urgency, though it is not proof of fraud on its own.',
    });
  }

  // Positive / neutral contextual cues (never proof of safety)
  if (!linkMatch && !lower.includes('http') && !lower.includes('www.')) {
    positiveSignals.push('No external web links were detected inside the submitted text.');
  }
  if (!sensitiveMatch) {
    positiveSignals.push('No explicit request for an OTP, PIN, or banking password was detected.');
  }

  // Determine risk level from score & indicator count
  const clampedScore = Math.min(96, Math.max(8, score));
  let riskLevel: ScanAnalysisResult['riskLevel'] = 'low';

  if (clampedScore >= 75 || (indicators.filter((i) => i.severity === 'high').length >= 2 && clampedScore >= 65)) {
    riskLevel = 'critical';
  } else if (clampedScore >= 50) {
    riskLevel = 'high';
  } else if (clampedScore >= 25) {
    riskLevel = 'moderate';
  } else if (indicators.length === 0) {
    // No red flags detected locally; still avoid claiming safety
    riskLevel = 'low';
  } else {
    riskLevel = 'moderate';
  }

  let summary = '';
  if (riskLevel === 'critical') {
    summary = `This message exhibits ${indicators.length} strong warning signs commonly seen in fraud attempts, including high-severity pressure or payment indicators. Treat it with extreme caution and do not send money, click links, or share personal information.`;
  } else if (riskLevel === 'high') {
    summary = `Multiple significant warning indicators were identified in the submitted text (${indicators.length} total). Do not act on the instructions until you independently verify the claim through trusted, official channels.`;
  } else if (riskLevel === 'moderate') {
    summary = `Some suspicious characteristics were detected that warrant independent verification before you respond, click any link, or share personal details.`;
  } else {
    summary = `Fewer obvious scam wording patterns were detected in this message. However, the absence of common keywords does not prove the message or sender is genuine.`;
  }

  const recommendedActions: string[] = [];
  if (feeMatch || paymentChannelMatch) {
    recommendedActions.push('Do not pay any processing, registration, clearance, or advance fee.');
  }
  if (sensitiveMatch) {
    recommendedActions.push('Do not share OTP codes, PINs, banking passwords, or CNIC/ID images.');
  }
  if (linkMatch) {
    recommendedActions.push('Do not click the link in the message; inspect any URL separately or navigate directly to the official app or website.');
  }
  if (impersonationMatch) {
    recommendedActions.push(
      'Contact the named bank, courier, or organisation using an official phone number or website you look up yourself—not details from this message.'
    );
  }
  if (recommendedActions.length === 0) {
    recommendedActions.push(
      'Verify the sender’s identity independently before replying, sharing personal information, or making any financial decision.'
    );
  }
  recommendedActions.push('If the message is unsolicited and suspicious, block the sender and avoid further engagement.');

  const whatToVerify: string[] = [
    'Confirm the sender’s phone number, email domain, or official verified account independently.',
    'Check directly inside your official banking, shopping, or courier app rather than relying on message alerts.',
  ];
  if (prizeMatch) {
    whatToVerify.push('Verify whether you ever legitimately entered a contest or promotion with that organisation.');
  }
  if (jobInvestMatch) {
    whatToVerify.push('Research the employer or investment firm through official registries and independent reviews.');
  }

  const limitations: string[] = [
    'Local pattern analysis evaluates wording only and cannot verify the real identity of the sender.',
    'ScamLens cannot confirm whether an uninspected external link or phone number belongs to a legitimate organisation.',
    'A low heuristic score never guarantees that a message is safe or authentic.',
  ];

  return {
    riskLevel,
    riskScore: clampedScore,
    summary,
    indicators,
    positiveSignals,
    recommendedActions,
    whatToVerify,
    limitations,
  };
}