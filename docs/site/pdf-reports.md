# PDF reports

Turn a verified report into a PDF a manager or auditor can read and file:

```
routine verify report.json --machines machines.yaml --pdf report.pdf
```

A PDF is made only when the report is `GENUINE`. It lists the failures with their fixes, what couldn't be checked, and a short list of what passed. The machine's name comes from your own `machines.yaml`, not from the report.

The PDF is **not** signed. The signed JSON stays the official record, and the PDF says so at the foot. Keep the JSON; share the PDF.
