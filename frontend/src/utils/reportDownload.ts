export interface PrintableSection {
  title: string;
  html: string;
  pageBreakBefore?: boolean;
}

export interface PrintableDocument {
  title: string;
  subtitle?: string;
  meta?: Array<[string, unknown]>;
  sections: PrintableSection[];
}

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatPrintDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function renderKeyValueTable(rows: Array<[string, unknown]>): string {
  if (rows.length === 0) return `<p class="muted">No metadata available.</p>`;
  return `
    <table>
      <tbody>
        ${rows.map(([label, value]) => `<tr><th>${escapeHtml(label)}</th><td>${escapeHtml(value)}</td></tr>`).join("")}
      </tbody>
    </table>
  `;
}

export function renderCodeBlock(value: unknown): string {
  return `<pre>${escapeHtml(value || "No content.")}</pre>`;
}

export function renderJsonBlock(value: unknown): string {
  if (value == null || value === "") return `<p class="muted">No JSON content.</p>`;
  return renderCodeBlock(typeof value === "string" ? value : JSON.stringify(value, null, 2));
}

export function renderPrintableDocument(document: PrintableDocument): string {
  const subtitle = document.subtitle ? `<p class="muted">${escapeHtml(document.subtitle)}</p>` : "";
  const meta = document.meta && document.meta.length > 0
    ? `<div class="meta">${document.meta.map(([label, value]) => `<p><strong>${escapeHtml(label)}:</strong> ${escapeHtml(value)}</p>`).join("")}</div>`
    : "";

  return `<!doctype html>
    <html>
      <head>
        <meta charset="utf-8" />
        <title>${escapeHtml(document.title)}</title>
        <style>
          @page { margin: 18mm; }
          * { box-sizing: border-box; }
          body {
            margin: 0;
            color: #111827;
            background: #ffffff;
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            font-size: 12px;
            line-height: 1.5;
          }
          h1, h2, h3 { margin: 0; color: #0f172a; line-height: 1.2; }
          h1 { font-size: 28px; }
          h2 {
            margin-top: 24px;
            margin-bottom: 10px;
            padding-bottom: 6px;
            border-bottom: 1px solid #cbd5e1;
            font-size: 17px;
          }
          h3 { margin: 14px 0 6px; font-size: 13px; }
          p { margin: 6px 0; }
          ul { margin: 6px 0 0; padding-left: 18px; }
          li { margin: 3px 0; }
          pre {
            margin: 8px 0 0;
            padding: 10px;
            overflow-wrap: anywhere;
            white-space: pre-wrap;
            border: 1px solid #cbd5e1;
            border-radius: 6px;
            background: #f8fafc;
            color: #0f172a;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
            font-size: 10px;
            line-height: 1.45;
          }
          table { width: 100%; border-collapse: collapse; margin-top: 8px; }
          th, td { padding: 7px 8px; border: 1px solid #cbd5e1; text-align: left; vertical-align: top; }
          th { width: 180px; background: #f1f5f9; color: #334155; font-size: 11px; text-transform: uppercase; letter-spacing: .03em; }
          .header {
            display: flex;
            justify-content: space-between;
            gap: 16px;
            padding-bottom: 14px;
            border-bottom: 2px solid #0f172a;
          }
          .brand { color: #475569; font-size: 12px; }
          .meta { min-width: 240px; text-align: right; color: #475569; }
          .muted { color: #64748b; }
          .section { break-inside: auto; }
          .page-break { break-before: page; }
          .card {
            break-inside: avoid;
            margin: 8px 0;
            padding: 10px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
          }
          .card-title {
            display: flex;
            justify-content: space-between;
            gap: 10px;
            margin-bottom: 5px;
            font-weight: 700;
          }
          .pill {
            display: inline-block;
            padding: 2px 7px;
            border-radius: 999px;
            background: #e2e8f0;
            color: #334155;
            font-size: 10px;
            font-weight: 700;
            text-transform: uppercase;
          }
          @media print {
            body { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
          }
        </style>
      </head>
      <body>
        <header class="header">
          <div>
            <p class="brand">AutoAudit Export</p>
            <h1>${escapeHtml(document.title)}</h1>
            ${subtitle}
          </div>
          ${meta}
        </header>
        ${document.sections.map((section) => `
          <section class="section ${section.pageBreakBefore ? "page-break" : ""}">
            <h2>${escapeHtml(section.title)}</h2>
            ${section.html}
          </section>
        `).join("")}
      </body>
    </html>`;
}

export function openPrintableHtml(html: string): void {
  const printWindow = window.open("", "_blank", "width=980,height=1200");
  if (!printWindow) {
    window.alert("Unable to open the PDF print window. Please allow pop-ups for AutoAudit and try again.");
    return;
  }
  printWindow.document.open();
  printWindow.document.write(html);
  printWindow.document.close();
  printWindow.focus();
  window.setTimeout(() => {
    printWindow.print();
  }, 300);
}

export function openPrintableDocument(document: PrintableDocument): void {
  openPrintableHtml(renderPrintableDocument(document));
}
