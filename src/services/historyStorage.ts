import { CompletedScan, ScanHistoryEntry } from '../types/scam';

const STORAGE_KEY = 'scamlens_scan_history_v1';
const MAX_HISTORY_ITEMS = 100;

export function generateScanId(): string {
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID().slice(0, 8).toUpperCase()
      : Math.random().toString(36).substring(2, 10).toUpperCase();
  return `SL-${randomPart}`;
}

export function getScanHistory(): ScanHistoryEntry[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is ScanHistoryEntry =>
        Boolean(item && typeof item === 'object' && item.id && item.analysis && item.scan) ||
        Boolean(item && typeof item === 'object' && item.id && item.scan?.analysis)
    );
  } catch {
    return [];
  }
}

export function saveScanToHistory(scan: CompletedScan): ScanHistoryEntry[] {
  const existing = getScanHistory();
  const deduped = existing.filter((entry) => entry.id !== scan.id);

  const newEntry: ScanHistoryEntry = {
    id: scan.id,
    createdAt: scan.createdAt,
    category: scan.category,
    inputPreview: scan.inputPreview,
    summary: scan.analysis.summary,
    riskLevel: scan.analysis.riskLevel,
    riskScore: scan.analysis.riskScore,
    engine: scan.engine,
    scan,
  };

  const updated = [newEntry, ...deduped].slice(0, MAX_HISTORY_ITEMS);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Storage quota exceeded or blocked; return updated list gracefully
  }
  return updated;
}

export function deleteScanFromHistory(id: string): ScanHistoryEntry[] {
  const updated = getScanHistory().filter((entry) => entry.id !== id);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage write errors
  }
  return updated;
}

export function clearScanHistory(): ScanHistoryEntry[] {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage removal errors
  }
  return [];
}

export function searchScanHistory(entries: ScanHistoryEntry[], query: string): ScanHistoryEntry[] {
  const q = query.trim().toLowerCase();
  if (!q) return entries;
  return entries.filter(
    (entry) =>
      entry.id.toLowerCase().includes(q) ||
      entry.inputPreview.toLowerCase().includes(q) ||
      entry.summary.toLowerCase().includes(q) ||
      entry.riskLevel.toLowerCase().includes(q) ||
      entry.category.toLowerCase().includes(q)
  );
}