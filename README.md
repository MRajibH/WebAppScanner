# SecureScan: multi-language code security scanner

SecureScan is a static code scanner that runs entirely in your browser. Paste code, pick files or open a whole project folder, and it flags security issues in JavaScript/TypeScript, React, Next.js, Python, PHP, Go and C/C++. For every finding it shows the line, a code snippet, the CWE and a suggested fix.

**Your code never leaves your machine.** There is no backend and no network call: scanning happens client-side in the page.

## What it checks

89 pattern-based rules, each mapped to a CWE:

| Area | Examples |
|---|---|
| XSS | `dangerouslySetInnerHTML`, `innerHTML` / `outerHTML`, `document.write`, unsanitized `href`/`src` |
| Injection | SQL built from strings or templates, command injection, prototype pollution |
| Secrets and sensitive data | hardcoded API keys, passwords, tokens and JWT secrets |
| Insecure code | `eval()`, string timers, weak crypto (MD5/SHA1), `Math.random()` for security |
| Authentication | API routes without auth checks, missing CSRF protection, insecure cookies |
| Misconfiguration | missing security headers, permissive CSP, HTTP instead of HTTPS, unsafe image domains |
| Next.js and React | server actions without validation, exposed source maps, unvalidated redirects, `findDOMNode`, string refs |
| Python | `subprocess(shell=True)`, `os.system`, pickle, unsafe YAML load, Jinja2 without auto-escape, debug mode |
| PHP | `system`/`exec`, file inclusion (LFI/RFI), `unserialize`, `extract()`, SQL with superglobals |
| Go | `os/exec` injection, `InsecureSkipVerify`, path traversal, unescaped templates |
| C/C++ | `gets`, `strcpy`, `sprintf`, `strcat`, `scanf` buffer overflows, format strings, use-after-free, `system()` |

Language-specific rules only run on matching file types, and findings inside `//` comments are skipped.

## Features

- **Three input modes:** paste code, upload files, or scan a folder (skips `node_modules`, `.next`, `.git`, `dist`, `build` and caches)
- **Results by severity:** sorted critical → low, with a summary and category filters
- **Reports:** export a PDF report (jsPDF) or the raw results as JSON
- **Static export:** deploys as a plain static site via GitHub Actions to GitHub Pages

## Run it locally

```bash
git clone https://github.com/MRajibH/WebAppScanner.git
cd WebAppScanner
npm install
npm run dev
```

Then open http://localhost:3000/WebAppScanner (the app uses `/WebAppScanner` as its base path).

## Tech stack

Next.js 14 (static export) · React 18 · TypeScript · jsPDF + jspdf-autotable · GitHub Actions → GitHub Pages

## Limitations

SecureScan matches code patterns; it does not trace data flow. Expect some false positives and treat it as a fast first pass, not a replacement for a full SAST tool or a manual review.

---

Built by [Muhammad Rajib Hawlader](https://rajib.uk).
