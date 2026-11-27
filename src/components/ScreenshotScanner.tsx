import React, { useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Image as ImageIcon,
  Loader2,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';
import { isGeminiConfigured } from '../services/geminiService';
import { CompletedScan } from '../types/scam';

interface ScreenshotScannerProps {
  onScanComplete: (scan: CompletedScan) => void;
  onSwitchToMessage: () => void;
}

const ACCEPTED_TYPES = ['image/png', 'image/jpeg', 'image/webp'];
const MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024; // 5MB

export const ScreenshotScanner: React.FC<ScreenshotScannerProps> = ({
  onScanComplete: _onScanComplete,
  onSwitchToMessage,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [fileName, setFileName] = useState<string>('');
  const [mimeType, setMimeType] = useState<string>('');
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [base64Data, setBase64Data] = useState<string | null>(null);
  const [optionalNote, setOptionalNote] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const geminiReady = isGeminiConfigured();

  const processFile = (file: File) => {
    setError(null);

    if (!ACCEPTED_TYPES.includes(file.type)) {
      setError('Unsupported image format. Please upload a PNG, JPG, or WebP screenshot.');
      return;
    }

    if (file.size > MAX_FILE_SIZE_BYTES) {
      setError('Image is larger than 5 MB. Please upload a smaller or cropped screenshot.');
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIndex = result.indexOf(',');
      if (commaIndex === -1) {
        setError('Could not read image data.');
        return;
      }
      setPreviewUrl(result);
      setBase64Data(result.slice(commaIndex + 1));
      setMimeType(file.type);
      setFileName(file.name);
    };
    reader.onerror = () => {
      setError('Failed to read the selected file.');
    };
    reader.readAsDataURL(file);
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      processFile(file);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) {
      processFile(file);
    }
  };

  const handleRemoveImage = () => {
    setPreviewUrl(null);
    setBase64Data(null);
    setFileName('');
    setMimeType('');
    setError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleAnalyse = async () => {
    if (!base64Data || !mimeType) {
      setError('Please upload a screenshot first.');
      return;
    }

    setIsAnalyzing(true);
    await new Promise((resolve) => setTimeout(resolve, 350));
    setError('Image analysis is unavailable in this browser-only prototype. Copy visible text into the Message Scanner for local analysis.');
    setIsAnalyzing(false);
  };

  return (
    <div className="space-y-5">
      {/* Redaction warning */}
      <div className="flex items-start gap-2.5 px-3.5 py-2.5 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-900">
        <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
        <p>
          <strong>Redact before uploading:</strong> Crop or blur phone numbers, CNIC numbers, full
          bank account numbers, OTPs, and personal photos before submitting a screenshot.
        </p>
      </div>

      {/* Availability warning if Gemini is not configured */}
      {!geminiReady && (
        <div className="flex items-start justify-between gap-3 px-4 py-3 rounded-xl bg-slate-100 border border-slate-200 text-xs text-slate-700">
          <div className="flex items-start gap-2.5">
            <AlertCircle className="w-4 h-4 text-slate-600 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-slate-900 mb-0.5">
                AI screenshot reading is currently unavailable
              </p>
              <p>
                AI image analysis needs a secure server integration, which is not connected in this prototype. You can still preview an image
                here, or copy the message text into the Message Scanner for deterministic local
                checks.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onSwitchToMessage}
            className="shrink-0 px-3 py-1.5 rounded-lg bg-white border border-slate-300 font-medium text-slate-800 hover:bg-slate-50"
          >
            Use Text Scanner
          </button>
        </div>
      )}

      {/* Upload Dropzone or Preview */}
      {!previewUrl ? (
        <div
          onDragOver={(e) => e.preventDefault()}
          onDrop={handleDrop}
          className="border-2 border-dashed border-slate-300 rounded-xl bg-slate-50/70 hover:bg-slate-50 hover:border-slate-400 transition-colors p-8 text-center"
        >
          <div className="w-11 h-11 rounded-full bg-white border border-slate-200 flex items-center justify-center mx-auto mb-3 shadow-sm">
            <Upload className="w-5 h-5 text-slate-700" />
          </div>
          <p className="text-sm font-medium text-slate-900 mb-1">
            Upload a screenshot of a chat, SMS, email, or payment receipt
          </p>
          <p className="text-xs text-slate-500 mb-4">PNG, JPG, or WebP up to 5 MB</p>
          <input
            ref={fileInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            onChange={handleFileChange}
            className="hidden"
            id="screenshot-upload-input"
          />
          <label
            htmlFor="screenshot-upload-input"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-white border border-slate-300 text-sm font-medium text-slate-800 hover:bg-slate-100 cursor-pointer transition-colors shadow-sm"
          >
            <ImageIcon className="w-4 h-4" />
            <span>Choose Image</span>
          </label>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-700 truncate">{fileName}</span>
            <button
              type="button"
              onClick={handleRemoveImage}
              disabled={isAnalyzing}
              className="inline-flex items-center gap-1 text-xs font-medium text-red-700 hover:text-red-800 disabled:opacity-50"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Remove</span>
            </button>
          </div>
          <div className="p-4 bg-slate-100/70 flex justify-center">
            <img
              src={previewUrl}
              alt="Uploaded screenshot preview"
              className="max-h-72 rounded-lg border border-slate-200 shadow-sm object-contain bg-white"
            />
          </div>
        </div>
      )}

      {/* Optional context */}
      <div>
        <label htmlFor="screenshot-note" className="block text-xs font-medium text-slate-700 mb-1.5">
          Optional context (how you received this)
        </label>
        <input
          id="screenshot-note"
          type="text"
          value={optionalNote}
          onChange={(e) => setOptionalNote(e.target.value)}
          disabled={isAnalyzing}
          placeholder="e.g. Sent on WhatsApp by an unknown number claiming to be a buyer..."
          className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
        />
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 px-3.5 py-3 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800"
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <p>{error}</p>
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="button"
          onClick={handleAnalyse}
          disabled={!previewUrl || isAnalyzing}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium shadow-sm disabled:opacity-45 disabled:cursor-not-allowed transition-colors"
        >
          {isAnalyzing ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Analysing Screenshot...</span>
            </>
          ) : (
            <>
              <span>Analyse Screenshot</span>
              <ArrowRight className="w-4 h-4" />
            </>
          )}
        </button>
      </div>
    </div>
  );
};






