/**
 * Gemini is intentionally unavailable in this browser-only prototype.
 * Adding a Vite environment substitution would ship the API key to every visitor.
 * A server-side proxy can be added later without changing the local fallback.
 */
export function isGeminiConfigured(): boolean {
  return false;
}