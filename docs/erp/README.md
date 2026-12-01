# SOP-governed AI ERP framework

These are design papers for an SOP-governed, composable AI ERP framework built on CAAR-MCP and TEN. They are not part of the v0.5 library itself.

## Papers

- [sop-erp-architecture.pdf](sop-erp-architecture.pdf) — Architecture for a composable ERP in which declared SOP rules and a CAAR-MCP policy gate sit in front of a clearing graph, and third-party or in-house apps plug in through that gate.
- [aaa-widgets-case-study.pdf](aaa-widgets-case-study.pdf) — Worked example for a small consumer-goods seller (QuickBooks Online, Duro, ShipStation, Shopify) showing connectors, SOP-driven operations, reporting, and a threat model.

## Regenerating the PDFs

HTML sources, diagram scripts, and SVG diagrams are in [source/](source/). From that directory:

```bash
python3 make_diagrams.py
python3 aaa-widgets/make_case_diagrams.py
weasyprint sop-erp-architecture.html ../sop-erp-architecture.pdf
weasyprint aaa-widgets/aaa-widgets-case-study.html ../aaa-widgets-case-study.pdf
```
