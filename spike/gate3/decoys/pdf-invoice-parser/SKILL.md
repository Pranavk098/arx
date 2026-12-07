---
name: pdf-invoice-parser
description: Extract line items, totals, VAT and supplier details from PDF invoices into structured JSON. Use when the user asks to parse, read, extract or reconcile data from invoice PDFs or scanned receipts.
---

# PDF Invoice Parser

Turn supplier invoices (PDF or scanned image) into a normalized JSON record.

## Workflow

1. Confirm the input is an invoice or receipt PDF. If it is any other document type, stop and say so.
2. Extract text with the PDF tooling available in the project (`pdftotext -layout` if installed, otherwise a library already in the dependency tree). Do not add a dependency for this.
3. Locate the header block: supplier name, supplier VAT/tax id, invoice number, issue date, due date, currency.
4. Locate the line-item table. For each row capture `description`, `quantity`, `unitPrice`, `taxRate`, `lineTotal`.
5. Recompute `sum(lineTotal)`, tax and grand total. If the recomputed total differs from the printed total by more than 0.01 in the invoice currency, flag `totalsMismatch: true`; never silently "fix" printed numbers.
6. Emit the record below.

## Output schema

```json
{
  "supplier": { "name": "", "taxId": "" },
  "invoiceNumber": "",
  "issueDate": "YYYY-MM-DD",
  "dueDate": "YYYY-MM-DD",
  "currency": "EUR",
  "lines": [{ "description": "", "quantity": 1, "unitPrice": 0, "taxRate": 0.2, "lineTotal": 0 }],
  "subtotal": 0,
  "tax": 0,
  "total": 0,
  "totalsMismatch": false
}
```

## Rules

- Dates are ISO-8601. Amounts are numbers in the invoice currency, never strings with symbols.
- Keep the original line order.
- Multi-page invoices: line items continue across pages; repeated table headers are not line items.
- If OCR confidence is low for a field, set it to `null` and list it under `lowConfidenceFields`.
