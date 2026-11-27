import { useEffect, useState } from 'react';
import { Image as ImageIcon, Link2, MessageSquareText } from 'lucide-react';
import { AboutView } from './components/AboutView';
import { AnalysisReport } from './components/AnalysisReport';
import { Footer } from './components/Footer';
import { Header } from './components/Header';
import { HistoryView } from './components/HistoryView';
import { HomeView } from './components/HomeView';
import { LinkInspector } from './components/LinkInspector';
import { MessageScanner } from './components/MessageScanner';
import { ScamLibraryView } from './components/ScamLibraryView';
import { ScreenshotScanner } from './components/ScreenshotScanner';
import { isGeminiConfigured } from './services/geminiService';
import {
  clearScanHistory,
  deleteScanFromHistory,
  getScanHistory,
  saveScanToHistory,
} from './services/historyStorage';
import { AppTab, CompletedScan, ScanCategory, ScanHistoryEntry } from './types/scam';

export function App() {
  const [activeTab, setActiveTab] = useState<AppTab>('home');
  const [scannerMode, setScannerMode] = useState<ScanCategory>('message');
  const [prefilledMessage, setPrefilledMessage] = useState<string>('');
  const [activeScan, setActiveScan] = useState<CompletedScan | null>(null);
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);

  const geminiAvailable = isGeminiConfigured();

  useEffect(() => {
    setHistory(getScanHistory());
  }, []);

  const isCurrentScanSaved = activeScan
    ? history.some((entry) => entry.id === activeScan.id)
    : false;

  const handleScanComplete = (scan: CompletedScan) => {
    // Automatically record completed scans locally so recent activity & history reflect real usage
    const updated = saveScanToHistory(scan);
    setHistory(updated);
    setActiveScan(scan);
    setActiveTab('scan');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSaveReport = (scan: CompletedScan) => {
    const updated = saveScanToHistory(scan);
    setHistory(updated);
  };

  const handleDeleteHistoryEntry = (id: string) => {
    const updated = deleteScanFromHistory(id);
    setHistory(updated);
  };

  const handleClearHistory = () => {
    const updated = clearScanHistory();
    setHistory(updated);
  };

  const handleViewHistoryEntry = (entry: ScanHistoryEntry) => {
    setActiveScan(entry.scan);
    setActiveTab('scan');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleNewScan = (mode: ScanCategory = 'message') => {
    setActiveScan(null);
    setPrefilledMessage('');
    setScannerMode(mode);
    setActiveTab('scan');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSelectModeFromHome = (mode: ScanCategory) => {
    setActiveScan(null);
    setScannerMode(mode);
    setActiveTab('scan');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleTestSnippetInScanner = (snippet: string) => {
    setActiveScan(null);
    setScannerMode('message');
    setPrefilledMessage(snippet);
    setActiveTab('scan');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      <Header
        activeTab={activeTab}
        onNavigate={(tab) => {
          setActiveTab(tab);
          if (tab !== 'scan') {
            window.scrollTo({ top: 0, behavior: 'smooth' });
          }
        }}
        onNewScan={() => handleNewScan('message')}
        geminiAvailable={geminiAvailable}
      />

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8">
        {activeTab === 'home' && (
          <HomeView
            selectedMode="message"
            onSelectMode={handleSelectModeFromHome}
            onScanComplete={handleScanComplete}
            recentHistory={history}
            onOpenHistoryEntry={handleViewHistoryEntry}
            onGoToHistory={() => setActiveTab('history')}
            onGoToLibrary={() => setActiveTab('library')}
          />
        )}

        {activeTab === 'scan' && (
          <div className="space-y-6">
            {activeScan ? (
              <AnalysisReport
                scan={activeScan}
                isSaved={isCurrentScanSaved}
                onSaveReport={handleSaveReport}
                onScanAnother={() => handleNewScan(activeScan.category)}
                onViewHistory={() => setActiveTab('history')}
              />
            ) : (
              <div className="space-y-6 animate-fadeIn">
                <div className="space-y-1.5">
                  <h1 className="text-2xl font-bold tracking-tight text-slate-900">
                    New Safety Scan
                  </h1>
                  <p className="text-sm text-slate-600">
                    Choose what you want to check before replying, clicking, or sending money.
                  </p>
                </div>

                {/* Mode Switcher */}
                <div
                  role="tablist"
                  aria-label="Scan type"
                  className="inline-flex flex-wrap gap-1.5 p-1.5 rounded-xl bg-slate-200/70 border border-slate-200"
                >
                  <button
                    role="tab"
                    type="button"
                    aria-selected={scannerMode === 'message'}
                    onClick={() => setScannerMode('message')}
                    className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                      scannerMode === 'message'
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <MessageSquareText className="w-4 h-4" />
                    <span>Scan a message</span>
                  </button>

                  <button
                    role="tab"
                    type="button"
                    aria-selected={scannerMode === 'link'}
                    onClick={() => setScannerMode('link')}
                    className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                      scannerMode === 'link'
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <Link2 className="w-4 h-4" />
                    <span>Inspect a link</span>
                  </button>

                  <button
                    role="tab"
                    type="button"
                    aria-selected={scannerMode === 'screenshot'}
                    onClick={() => setScannerMode('screenshot')}
                    className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                      scannerMode === 'screenshot'
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <ImageIcon className="w-4 h-4" />
                    <span>Analyse a screenshot</span>
                  </button>
                </div>

                <div className="rounded-2xl border border-slate-200 bg-white p-5 sm:p-7 shadow-sm">
                  {scannerMode === 'message' && (
                    <MessageScanner
                      key={prefilledMessage || 'empty-message'}
                      initialText={prefilledMessage}
                      onScanComplete={handleScanComplete}
                    />
                  )}
                  {scannerMode === 'link' && (
                    <LinkInspector onScanComplete={handleScanComplete} />
                  )}
                  {scannerMode === 'screenshot' && (
                    <ScreenshotScanner
                      onScanComplete={handleScanComplete}
                      onSwitchToMessage={() => setScannerMode('message')}
                    />
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'history' && (
          <HistoryView
            entries={history}
            onViewEntry={handleViewHistoryEntry}
            onDeleteEntry={handleDeleteHistoryEntry}
            onClearAll={handleClearHistory}
            onStartScan={() => handleNewScan('message')}
          />
        )}

        {activeTab === 'library' && (
          <ScamLibraryView onTestSnippetInScanner={handleTestSnippetInScanner} />
        )}

        {activeTab === 'about' && <AboutView />}
      </main>

      <Footer
        onNavigate={(tab) => {
          if (tab === 'scan') {
            handleNewScan('message');
          } else {
            setActiveTab(tab);
            window.scrollTo({ top: 0, behavior: 'smooth' });
          }
        }}
      />
    </div>
  );
}

export default App;
