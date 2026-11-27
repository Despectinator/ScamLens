import { ExampleMessage, ExampleUrl, ScamLibraryItem } from '../types/scam';

export const EXAMPLE_MESSAGES: ExampleMessage[] = [
  {
    id: 'fake-prize',
    label: 'Fake prize',
    tag: 'Advance-fee',
    text: 'Congratulations! You won Rs. 150,000. Pay Rs. 500 processing charges to receive your prize. Offer expires in 10 minutes.',
  },
  {
    id: 'fake-bank',
    label: 'Fake bank warning',
    tag: 'Impersonation',
    text: 'Your bank account will be blocked today. Verify your account immediately using this link.',
  },
  {
    id: 'suspicious-job',
    label: 'Suspicious job offer',
    tag: 'Recruitment',
    text: 'Earn Rs. 20,000 daily working from home. No experience required. Pay a refundable registration fee to start.',
  },
  {
    id: 'suspicious-delivery',
    label: 'Suspicious delivery',
    tag: 'Phishing',
    text: 'Your parcel is on hold. Pay a small clearance fee through this link to release your shipment.',
  },
];

export const EXAMPLE_URLS: ExampleUrl[] = [
  {
    id: 'typosquat-paypal',
    label: 'Typosquatted brand domain',
    url: 'https://paypa1-verify-account.xyz/signin',
  },
  {
    id: 'lookalike-bank',
    label: 'Lookalike bank portal',
    url: 'http://hbl-verify-account.support-login-portal.xyz/auth?session=8492',
  },
  {
    id: 'ip-address',
    label: 'Raw IP address URL',
    url: 'http://198.51.100.42/banking/confirm-otp.php',
  },
  {
    id: 'at-symbol',
    label: 'Deceptive @ redirect + APK',
    url: 'https://official-bank.com@192.0.2.88/login.apk',
  },
];

export const EDUCATIONAL_WARNING_SIGNS = [
  {
    title: 'Artificial urgency',
    description: 'Deadlines like "expires in 10 minutes" or "blocked today" push you to act before verifying.',
  },
  {
    title: 'Upfront fees for rewards or jobs',
    description: 'Being asked to pay processing, clearance, or registration fees before receiving money or work.',
  },
  {
    title: 'Requests for OTPs, PINs, or CNICs',
    description: 'Legitimate support teams never ask for one-time passcodes, PINs, or full banking passwords.',
  },
  {
    title: 'Unfamiliar or lookalike links',
    description: 'Shortened URLs, raw IP addresses, newly registered domains, or domains mimicking real brands.',
  },
];

export const SCAM_LIBRARY_ITEMS: ScamLibraryItem[] = [
  {
    id: 'fake-bank-messages',
    title: 'Fake bank messages',
    categoryTag: 'Impersonation',
    summary: 'SMS, WhatsApp, or email alerts claiming your bank account is suspended, restricted, or compromised.',
    howItWorks:
      'Attackers send mass messages impersonating a bank security team. They create panic by warning that your account will be blocked unless you verify details via an included link or helpline number.',
    warningSigns: [
      'Threats of immediate account suspension or card blocking',
      'Generic greetings without your actual name or verified bank sender ID',
      'Links leading to non-official domains instead of your bank’s real app or website',
      'Requests for ATM PIN, OTP, CVV, or online banking passwords',
    ],
    whatToDo: [
      'Open your official banking app directly or call the number printed on the back of your debit/credit card',
      'Check recent transactions independently through official channels',
      'Report the suspicious sender to your bank and mobile carrier',
    ],
    whatNotToDo: [
      'Do not click links inside unexpected security alerts',
      'Do not share OTP codes, PINs, or passwords with anyone claiming to be bank staff',
      'Do not call phone numbers provided inside the suspicious message',
    ],
    sampleSnippet: 'Your bank account will be blocked today. Verify your account immediately using this link.',
  },
  {
    id: 'prize-lottery-scams',
    title: 'Prize and lottery scams',
    categoryTag: 'Advance-fee',
    summary: 'Unsolicited messages claiming you won cash, electronics, or a lucky draw—requiring a small fee first.',
    howItWorks:
      'Victims are congratulated for winning an unexpected prize. To release the reward, the sender demands a "processing fee", "tax", or "verification charge", often followed by escalating requests for more payments.',
    warningSigns: [
      'You never entered the contest, raffle, or promotion',
      'Upfront payment required to unlock or deliver winnings',
      'Strict countdowns or secrecy instructions ("expires in 10 minutes")',
      'Requests for CNIC copies or personal mobile wallet transfers',
    ],
    whatToDo: [
      'Pause and verify whether you actually participated in any official promotion',
      'Confirm promotions only on the company’s verified website or official social media accounts',
      'Block and delete unsolicited prize messages',
    ],
    whatNotToDo: [
      'Never send money to claim a prize or cash reward',
      'Do not send identity documents or bank account details to strangers',
      'Do not engage in back-and-forth negotiation with the sender',
    ],
    sampleSnippet: 'Congratulations! You won Rs. 150,000. Pay Rs. 500 processing charges to receive your prize.',
  },
  {
    id: 'job-recruitment-scams',
    title: 'Job recruitment scams',
    categoryTag: 'Employment fraud',
    summary: 'Work-from-home or remote task offers promising high daily income after a registration fee or deposit.',
    howItWorks:
      'Fraudsters advertise effortless part-time tasks (reviewing products, data entry, liking videos) with unusually high daily pay. After small initial payouts or promises, they ask for "registration fees" or prepaid deposits to unlock higher-paying tasks.',
    warningSigns: [
      'Unrealistic pay for minimal effort ("Earn Rs. 20,000 daily") and "no experience required"',
      'Requests for a refundable registration, training, or equipment fee',
      'Recruitment conducted solely over WhatsApp or Telegram without formal interviews',
      'Requests to deposit funds into personal accounts or crypto wallets to unlock tasks',
    ],
    whatToDo: [
      'Research the company independently via official websites and trusted job portals',
      'Verify recruiter identities using official corporate email domains',
      'Ask trusted contacts before paying any amount linked to employment',
    ],
    whatNotToDo: [
      'Never pay a registration or security fee to start a job',
      'Do not share sensitive identity documents before verifying the employer',
      'Do not forward money or receive funds on behalf of an unverified employer',
    ],
    sampleSnippet: 'Earn Rs. 20,000 daily working from home. No experience required. Pay a refundable registration fee to start.',
  },
  {
    id: 'investment-scams',
    title: 'Investment scams',
    categoryTag: 'Financial fraud',
    summary: 'Promises of guaranteed, rapid, or risk-free returns through trading groups, crypto, or private schemes.',
    howItWorks:
      'Scammers lure people into messaging groups or fake trading dashboards showing fabricated profits. Once victims deposit larger sums, withdrawals are blocked with excuses like "tax clearance" or "liquidity fees".',
    warningSigns: [
      'Guaranteed high returns with "zero risk" or fixed daily profit percentages',
      'Pressure to invest quickly before an exclusive window closes',
      'Requests to send funds to personal mobile wallets or unverified crypto addresses',
      'Fake profit screenshots from supposed group members',
    ],
    whatToDo: [
      'Check whether the firm or platform is licensed by relevant financial regulators',
      'Be skeptical of unsolicited investment advice in chat groups or DMs',
      'Consult an independent, licensed financial advisor before committing funds',
    ],
    whatNotToDo: [
      'Do not trust profit screenshots as proof of legitimacy',
      'Do not pay additional "withdrawal taxes" to recover trapped funds',
      'Do not install unverified trading apps sent via APK files or private links',
    ],
    sampleSnippet: 'Double your investment in 7 days! Guaranteed 25% daily returns. Message admin now to join VIP group.',
  },
  {
    id: 'fake-delivery-notifications',
    title: 'Fake delivery notifications',
    categoryTag: 'Smishing',
    summary: 'Texts claiming a parcel is stuck at customs or missing an address and requires a small fee via a link.',
    howItWorks:
      'Because many people order items online, scammers send broad SMS or WhatsApp alerts about a held package. Clicking the link opens a fake courier page designed to steal card numbers, login credentials, or small payments.',
    warningSigns: [
      'Unexpected delivery notice when you are not expecting a parcel',
      'Shortened or mismatched web links that do not match the real courier company',
      'Demands for small "clearance", "redelivery", or "customs" fees',
      'Missing tracking number or generic tracking details',
    ],
    whatToDo: [
      'Check your order status directly inside the shopping app or official courier website',
      'Verify any tracking number independently on the official carrier portal',
      'Delete the message if you have no matching order',
    ],
    whatNotToDo: [
      'Do not enter debit or credit card details on links sent via unexpected delivery SMS',
      'Do not download attachments or courier tracking apps from text links',
    ],
    sampleSnippet: 'Your parcel is on hold. Pay a small clearance fee through this link to release your shipment.',
  },
  {
    id: 'romance-scams',
    title: 'Romance scams',
    categoryTag: 'Social engineering',
    summary: 'Fake online relationships built over weeks or months to extract money during manufactured emergencies.',
    howItWorks:
      'Scammers create persuasive profiles on social media or dating platforms, quickly professing deep affection while avoiding live video calls or in-person meetings. Eventually, an urgent crisis—medical bills, travel tickets, or customs fees—leads to requests for money.',
    warningSigns: [
      'Rapid declarations of love before ever meeting in person',
      'Repeated excuses avoiding video calls or face-to-face meetings',
      'Stories involving overseas work, stranded travel, or urgent financial emergencies',
      'Requests for wire transfers, mobile wallet payments, gift cards, or crypto',
    ],
    whatToDo: [
      'Slow down and discuss the relationship with a trusted friend or family member',
      'Reverse-search profile photos to check if they appear elsewhere online',
      'Keep financial boundaries strict with anyone you have only met online',
    ],
    whatNotToDo: [
      'Do not send money, gift cards, or loans to someone you have never met in person',
      'Do not share intimate photos or sensitive personal data that could be used for extortion',
    ],
    sampleSnippet: 'My luggage and passport were held at customs. Please send Rs. 35,000 urgently so I can catch my flight to see you.',
  },
  {
    id: 'impersonation-scams',
    title: 'Impersonation scams',
    categoryTag: 'Authority / Known contact',
    summary: 'Messages pretending to be government officials, police, tech support, or even a friend using a new number.',
    howItWorks:
      'Attackers pose as trusted authorities (tax bodies, telecom regulators, law enforcement) or a relative claiming they lost their phone and need emergency cash transferred immediately.',
    warningSigns: [
      'A known contact messaging from an unfamiliar number asking urgently for money',
      'Threats of legal action, SIM blocking, or arrest unless an immediate payment is made',
      'Pressure not to tell anyone else or verify by calling their usual number',
      'Requests to send money to a third-party account',
    ],
    whatToDo: [
      'Call your friend or family member directly on their previously saved phone number',
      'Verify government or regulatory notices through official portals or public helplines',
      'Ask a personal verification question only the real person would know',
    ],
    whatNotToDo: [
      'Do not transfer funds based solely on a WhatsApp message from a "new number"',
      'Do not allow threats of legal trouble to stop you from verifying independently',
    ],
    sampleSnippet: 'Hi, my phone broke and I am using a temporary number. Can you transfer Rs. 25,000 urgently? I will return it tonight.',
  },
  {
    id: 'otp-theft',
    title: 'OTP theft',
    categoryTag: 'Account takeover',
    summary: 'Tricks designed to convince you to read back or forward a One-Time Password sent to your phone.',
    howItWorks:
      'After initiating a password reset or bank transfer, the attacker calls or messages pretending to be customer support, a delivery rider, or a friend who "accidentally sent a code to your number" and asks you to share the 4- or 6-digit code.',
    warningSigns: [
      'Someone asks you to share a verification code you just received by SMS',
      'Excuse that a code was sent to your number "by mistake"',
      'A caller claims they need the OTP to cancel a transaction or upgrade your SIM/account',
      'Unexpected login or password-reset SMS arriving right before a call',
    ],
    whatToDo: [
      'Read the full SMS text carefully—it usually states what action the code authorizes',
      'Hang up immediately if someone asks for an OTP',
      'Change your account password if you suspect someone tried to access your account',
    ],
    whatNotToDo: [
      'Never share an OTP or verification code with anyone, for any reason',
      'Never forward verification messages or read codes aloud on phone calls',
    ],
    sampleSnippet: 'Sorry, I entered your number by mistake for my WhatsApp verification. Please send me the 6-digit code you just received.',
  },
  {
    id: 'payment-screenshot-fraud',
    title: 'Payment screenshot fraud',
    categoryTag: 'Marketplace / Commerce',
    summary: 'Buyers or scammers sending edited or fake bank/wallet transfer screenshots instead of real money.',
    howItWorks:
      'In peer-to-peer sales, scammers send a convincing fabricated transfer receipt or fake SMS notification claiming money was sent, then pressure the seller to hand over goods or "refund" an accidental overpayment before the funds actually arrive.',
    warningSigns: [
      'Buyer sends a screenshot or SMS instead of waiting for your official app balance to update',
      'Claims they "accidentally sent extra" and asks you to immediately refund the difference',
      'Rushing a courier or rider to pick up goods before settlement clears',
      'Subtle font, alignment, or timestamp discrepancies on payment receipts',
    ],
    whatToDo: [
      'Log directly into your banking or mobile wallet app and confirm the actual available balance',
      'Wait until funds are genuinely credited and settled before releasing items or refunding',
      'Cross-check transaction IDs inside your official app history',
    ],
    whatNotToDo: [
      'Never rely solely on a screenshot or forwarded SMS as proof of payment',
      'Never send a "refund" for an overpayment until the incoming funds are verified in your account',
    ],
    sampleSnippet: 'I transferred Rs. 45,000 by mistake instead of Rs. 4,500. Here is the screenshot, please send back Rs. 40,500 right now.',
  },
  {
    id: 'phishing-websites',
    title: 'Phishing websites',
    categoryTag: 'Credential harvesting',
    summary: 'Fake login pages styled to look identical to banks, email providers, or courier services.',
    howItWorks:
      'Phishing links direct victims to lookalike websites using deceptive domains (such as extra hyphens, unusual extensions, or subdomains). Entering credentials hands them directly to the attacker.',
    warningSigns: [
      'Domain name does not exactly match the organisation’s official domain',
      'Use of raw IP addresses, URL shorteners, or deceptive "@" characters in the URL',
      'Forms requesting passwords, PINs, card numbers, or recovery phrases on unexpected pages',
      'Using HTTPS padlock as a disguise—scam sites frequently have SSL certificates too',
    ],
    whatToDo: [
      'Type the official website address manually or use your own saved bookmarks',
      'Inspect the full domain name (especially the part immediately before the first "/") carefully',
      'Use a password manager, which refuses to auto-fill credentials on lookalike domains',
    ],
    whatNotToDo: [
      'Do not assume a site is trustworthy just because it has a padlock icon (HTTPS)',
      'Do not enter passwords or financial details on links reached through unexpected messages',
    ],
    sampleSnippet: 'https://secure-login-update.account-verify-portal.xyz/signin',
  },
];