# ScamLens

**Think twice. Check first.**

ScamLens is a browser-based digital safety demo for reviewing suspicious messages and links. Message and URL checks run locally. Optional Cloudflare Security DNS and RDAP lookups are off by default and query only extracted hostnames. The app never opens submitted links. Uploaded screenshots can be previewed, but screenshot analysis is not connected in this browser-only version.

## Run locally

Requirements: Node.js 18 or later.

```bash
npm install
npm run dev
```

Create a production build with:

```bash
npm run build
```

## Privacy notes

- Scan history and the local threat watchlist stay in browser local storage.
- Enabling live domain intelligence sends hostnames to Cloudflare Security DNS and RDAP.org. Those services may also receive ordinary connection metadata such as your IP address.
- No Gemini API key is included in browser code.
- ScamLens is an informational aid; low-risk or unlisted results do not prove a site or message is safe.