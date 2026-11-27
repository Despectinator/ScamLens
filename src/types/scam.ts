export type RiskLevel = 'low' | 'moderate' | 'high' | 'critical' | 'inconclusive';

export type IndicatorSeverity = 'low' | 'medium' | 'high';

export type ScanCategory = 'message' | 'link' | 'screenshot';

export type AppTab = 'home' | 'scan' | 'history' | 'library' | 'about';

export interface WarningIndicator {
  title: string;
  severity: IndicatorSeverity;
  evidence: string;
  explanation: string;
}

export interface ScanAnalysisResult {
  riskLevel: RiskLevel;
  riskScore: number;
  summary: string;
  indicators: WarningIndicator[];
  positiveSignals: string[];
  recommendedActions: string[];
  whatToVerify: string[];
  limitations: string[];
}

export interface UrlCharacteristic {
  label: string;
  value: string;
  status: 'neutral' | 'caution' | 'warning';
}

export interface UrlInspectionDetails {
  rawInput: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  pathname: string;
  port: string;
  hasQueryParams: boolean;
  characteristics: UrlCharacteristic[];
}

export type DnsSecurityStatus =
  | 'blocked'
  | 'nxdomain'
  | 'not_listed'
  | 'no_records'
  | 'skipped'
  | 'unavailable';

export interface DnsThreatCheckResult {
  status: DnsSecurityStatus;
  resolvedIps: string[];
  detail: string;
  provider: string;
}

export type RdapLookupStatus = 'found' | 'not_found' | 'skipped' | 'unavailable';

export interface RdapDomainInfo {
  status: RdapLookupStatus;
  registrableDomain: string;
  registrationDate?: string;
  ageDays?: number;
  registrar?: string;
  detail: string;
}

export interface BrandLookalikeMatch {
  isOfficialDomain: boolean;
  matchedBrand?: string;
  officialDomains?: string[];
  matchType?: 'exact_official' | 'typosquatting' | 'brand_impersonation';
  detail?: string;
}

export interface ExtractedUrlAnalysis {
  rawUrl: string;
  details: UrlInspectionDetails;
  riskLevel: RiskLevel;
  riskScore: number;
  indicators: WarningIndicator[];
  lookalike: BrandLookalikeMatch;
  inLocalWatchlist: boolean;
  dnsCheck: DnsThreatCheckResult;
  rdapInfo: RdapDomainInfo;
}

export interface WatchlistEntry {
  domain: string;
  addedAt: string;
  note?: string;
}

export interface CompletedScan {
  id: string;
  createdAt: string;
  category: ScanCategory;
  inputPreview: string;
  rawInput: string;
  engine: 'gemini' | 'local';
  analysis: ScanAnalysisResult;
  urlDetails?: UrlInspectionDetails;
  extractedUrls?: ExtractedUrlAnalysis[];
}

export interface ScanHistoryEntry {
  id: string;
  createdAt: string;
  category: ScanCategory;
  inputPreview: string;
  summary: string;
  riskLevel: RiskLevel;
  riskScore: number;
  engine: 'gemini' | 'local';
  scan: CompletedScan;
}

export interface ExampleMessage {
  id: string;
  label: string;
  tag: string;
  text: string;
}

export interface ExampleUrl {
  id: string;
  label: string;
  url: string;
}

export interface ScamLibraryItem {
  id: string;
  title: string;
  categoryTag: string;
  summary: string;
  howItWorks: string;
  warningSigns: string[];
  whatToDo: string[];
  whatNotToDo: string[];
  sampleSnippet: string;
}