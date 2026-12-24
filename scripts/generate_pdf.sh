#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
HTML_FILE="$SCRIPT_DIR/documentation.html"
OUT_PDF="${1:-$ROOT_DIR/documentation.pdf}"

if [[ ! -f "$HTML_FILE" ]]; then
  echo "Error: $HTML_FILE not found" >&2
  exit 1
fi

if command -v weasyprint >/dev/null 2>&1; then
  weasyprint "$HTML_FILE" "$OUT_PDF"
elif command -v wkhtmltopdf >/dev/null 2>&1; then
  wkhtmltopdf --quiet "$HTML_FILE" "$OUT_PDF"
elif command -v google-chrome >/dev/null 2>&1; then
  google-chrome --headless --disable-gpu --print-to-pdf="$OUT_PDF" "file://$HTML_FILE"
elif command -v chromium >/dev/null 2>&1; then
  chromium --headless --disable-gpu --print-to-pdf="$OUT_PDF" "file://$HTML_FILE"
elif [[ "$(uname -s)" == "Darwin" ]] && command -v swift >/dev/null 2>&1; then
  TMP_SWIFT="$(mktemp /tmp/html2pdf.XXXXXX.swift)"
  trap 'rm -f "$TMP_SWIFT"' EXIT
  cat > "$TMP_SWIFT" <<'EOF'
import Foundation
import AppKit
import WebKit

let args = CommandLine.arguments
guard args.count == 3 else { exit(1) }
let inputURL = URL(fileURLWithPath: args[1])
let outputURL = URL(fileURLWithPath: args[2])

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)

class Renderer: NSObject, WKNavigationDelegate {
    let webView: WKWebView
    let outputURL: URL
    init(outputURL: URL) {
        self.outputURL = outputURL
        self.webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 794, height: 1123), configuration: WKWebViewConfiguration())
        super.init()
        self.webView.navigationDelegate = self
    }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.createPDF(configuration: WKPDFConfiguration()) { result in
            switch result {
            case .success(let data):
                try? data.write(to: self.outputURL)
                exit(0)
            case .failure(let err):
                fputs("PDF error: \(err)\n", stderr)
                exit(1)
            }
        }
    }
}

let renderer = Renderer(outputURL: outputURL)
renderer.webView.loadFileURL(inputURL, allowingReadAccessTo: inputURL.deletingLastPathComponent())
RunLoop.main.run(until: Date(timeIntervalSinceNow: 20))
fputs("Timed out rendering PDF\n", stderr)
exit(1)
EOF
  swift "$TMP_SWIFT" "$HTML_FILE" "$OUT_PDF"
else
  echo "Error: No PDF renderer found (install weasyprint, wkhtmltopdf, chrome, or run on macOS with swift)" >&2
  exit 1
fi

echo "Generated: $OUT_PDF"
