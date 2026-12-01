"""Generates the SVG diagrams used in sop-erp-architecture.html."""
import html, os
OUT = os.path.join(os.path.dirname(__file__), "diagrams")
FONT = "IBM Plex Sans, sans-serif"
C = dict(ink="#1b2430", mute="#5b6675", line="#7a8696", gate="#0f4c81", gatebg="#e8f0f8",
         ledger="#7a3e00", ledgerbg="#fbf1e6", graph="#1f6b45", graphbg="#e9f5ee",
         tool="#5a3d8a", toolbg="#f1ecf8", inbg="#f4f6f8", warn="#a3261b", warnbg="#fbecea")

class S:
    def __init__(s, w, h): s.w, s.h, s.p = w, h, []
    def box(s, x, y, w, h, label, sub=None, fill=C["inbg"], stroke=C["line"], color=C["ink"], fs=12, bold=True, rx=6, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        s.p.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="1.2"{d}/>')
        lines = label.split("\n")
        n = len(lines) + (len(sub.split("\n")) if sub else 0)
        lh = fs + 3
        ty = y + h/2 - (n-1)*lh/2 + fs*0.35
        for ln in lines:
            s.text(x+w/2, ty, ln, fs, color, "middle", 600 if bold else 400); ty += lh
        if sub:
            for ln in sub.split("\n"):
                s.text(x+w/2, ty, ln, fs-2, C["mute"], "middle", 400); ty += lh
    def text(s, x, y, t, fs=11, color=C["ink"], anchor="start", weight=400, italic=False):
        st = ' font-style="italic"' if italic else ""
        s.p.append(f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{fs}" fill="{color}" text-anchor="{anchor}" font-weight="{weight}"{st}>{html.escape(t)}</text>')
    def arrow(s, pts, color=C["line"], dash=None, w=1.4, label=None, lx=None, ly=None, head=True):
        d = " ".join(f"{'M' if i==0 else 'L'}{x},{y}" for i,(x,y) in enumerate(pts))
        da = f' stroke-dasharray="{dash}"' if dash else ""
        mk = f' marker-end="url(#ah{color[1:]})"' if head else ""
        s.p.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{w}"{da}{mk}/>')
        if label:
            s.text(lx, ly, label, 10, C["mute"], "middle")
    def save(s, name):
        cols = {v for k,v in C.items() if not k.endswith("bg")}
        defs = "".join(f'<marker id="ah{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>' for c in cols)
        svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="{s.w}" height="{s.h}" viewBox="0 0 {s.w} {s.h}"><defs>{defs}</defs>' + "".join(s.p) + "</svg>"
        open(os.path.join(OUT, name), "w").write(svg)

# ---------- 1. System overview ----------
s = S(720, 470)
s.text(10, 18, "Callers (all speak CAAR-MCP hops; none touch storage directly)", 11, C["mute"], weight=600)
callers = [("App connectors", "third-party &\nin-house apps"), ("AI agents", "scopes per SOP"),
           ("ERP modules", "sales · allocation · AP"), ("Queries & BI", "analysts · dashboards"), ("TEN partner", "inbound EDI")]
for i,(a,b) in enumerate(callers):
    x = 10 + i*142
    s.box(x, 28, 130, 56, a, b, fs=11.5)
    s.arrow([(x+65, 84), (x+65, 120)], C["gate"])
s.box(10, 122, 700, 120, "", fill=C["gatebg"], stroke=C["gate"])
s.text(22, 141, "CAAR Gate — the single policy enforcement point", 12.5, C["gate"], weight=700)
steps = [("1  Verify hop", "CapCert · signature\nnonce · audience · TTL"), ("2  Scope check", "action ∈ CapCert\nscopes & tools"),
         ("3  Load facts", "declared graph +\nledger reads, snapshot"), ("4  Evaluate SOPs", "SOP-YAML + CEL\neffective-dated"),
         ("5  Decide & sign", "allow · approve · deny\nsigned receipt")]
for i,(a,b) in enumerate(steps):
    x = 22 + i*137
    s.box(x, 152, 124, 78, a, b, fill="#ffffff", stroke=C["gate"], color=C["gate"], fs=11.5)
    if i < 4: s.arrow([(x+124, 191), (x+137, 191)], C["gate"])
# left support boxes
s.box(10, 270, 160, 58, "CapCert issuer", "issuer.caar-mcp.dev /\ntenant issuer", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(10, 340, 160, 58, "SOP registry", "signed, content-addressed\nrule bundles (git)", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(10, 410, 160, 50, "Receipt chain", "per-tenant hash chain", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
s.arrow([(90, 270), (90, 242)], C["gate"], dash="4,3")
# commit service
s.box(200, 270, 170, 50, "Clearing service", "only writer of clearing records", fill="#fff", stroke=C["ink"], fs=11.5)
s.arrow([(285, 242), (285, 270)], C["ink"])
# postgres
s.box(200, 338, 330, 122, "", fill="#fafafa", stroke=C["ink"])
s.text(212, 355, "PostgreSQL (one ACID transaction boundary)", 11.5, C["ink"], weight=700)
s.box(212, 364, 100, 86, "Clearing\nledger", "cleared txns →\nderived books", fill=C["ledgerbg"], stroke=C["ledger"], color=C["ledger"], fs=11.5)
s.box(320, 364, 100, 86, "Clearing\ngraph", "Apache AGE\nobjects · xrefs", fill=C["graphbg"], stroke=C["graph"], color=C["graph"], fs=11.5)
s.box(428, 364, 92, 86, "Outbox +\nreceipts", "events for\nprojections", fill="#fff", stroke=C["line"], fs=11.5)
s.arrow([(285, 320), (285, 338)], C["ink"])
# tools
s.box(560, 270, 150, 190, "", fill=C["toolbg"], stroke=C["tool"])
s.text(635, 288, "Linked apps & tools", 12, C["tool"], "middle", 700)
s.text(635, 302, "one contract, attested", 10, C["mute"], "middle")
for i,t in enumerate(["Odoo · QuickBooks", "Salesforce · PDM", "In-house gap apps", "Gmail · Drive", "SQL · MongoDB", "Informix (legacy, read)", "TEN (outbound EDI)"]):
    s.text(635, 324 + i*19, t, 11, C["tool"], "middle")
s.arrow([(640, 242), (640, 270)], C["tool"], label="gated apply / read", lx=588, ly=259)
s.arrow([(530, 400), (560, 400)], C["line"], dash="4,3")
s.save("01-system-overview.svg")

# ---------- 2. Object graph sample ----------
s = S(720, 300)
def node(x, y, label, kind="g", w=118):
    fill, st = (C["graphbg"], C["graph"]) if kind=="g" else (C["ledgerbg"], C["ledger"])
    s.box(x, y, w, 34, label, fill=fill, stroke=st, color=st, fs=11.5, rx=17)
def edge(a, b, lab, lx, ly, color=C["graph"], dash=None):
    s.arrow([a, b], color, dash=dash); s.text(lx, ly, lab, 9.5, C["mute"], "middle", italic=True)
node(20, 40, "Customer"); node(20, 140, "ShipTo"); node(220, 40, "SalesOrder"); node(220, 140, "SalesOrderLine", w=130)
node(440, 140, "Item"); node(440, 40, "PriceList"); node(600, 140, "Warehouse", w=100); node(220, 240, "Allocation"); node(440, 240, "Supplier")
node(600, 240, "PurchaseOrder", w=110); node(600, 40, "SOP vX", w=100)
node(20, 240, "AR balance", "l")
edge((138, 57), (220, 57), "PLACED", 179, 51)
edge((79, 74), (79, 140), "HAS_SHIP_TO", 112, 110)
edge((279, 74), (279, 140), "HAS_LINE", 310, 110)
edge((350, 157), (440, 157), "FOR_ITEM", 395, 151)
edge((499, 140), (499, 74), "PRICED_BY", 532, 110)
edge((558, 157), (600, 157), "STOCKED_AT", 579, 133)
edge((279, 174), (279, 240), "ALLOCATED_BY", 318, 210)
edge((499, 240), (499, 174), "SUPPLIES", 528, 210)
edge((558, 257), (600, 257), "ISSUED_TO", 579, 277)
s.arrow([(279, 40), (279, 30), (650, 30), (650, 40)], C["gate"], dash="4,3"); s.text(470, 26, "GOVERNED_BY (via receipt)", 9.5, C["mute"], "middle", italic=True)
s.arrow([(20, 257), (8, 257), (8, 57), (20, 57)], C["ledger"], dash="4,3")
s.text(20, 296, "ledger_ref (balance lives in SQL, graph keeps the pointer)", 9.5, C["ledger"], italic=True)
s.text(20, 12, "Illustrative fragment of the logon tenant ontology (not exhaustive)", 11, C["mute"], weight=600)
s.save("02-object-graph.svg")

# ---------- 3. Four callers, one gate ----------
s = S(720, 350)
rows = [("App connector", "Odoo edit re-enters", "connector CapCert", "clear:SalesOrder"),
        ("UI action", "user clicks Confirm", "user+device CapCert", "orders.commit"),
        ("Agent tool call", "LLM proposes order", "agent CapCert", "orders.draft"),
        ("Module → module", "allocation reserves stock", "service CapCert +\non_behalf_of chain", "inventory.reserve"),
        ("Ad hoc query", "\"open orders > $10k\"", "analyst CapCert", "query.read:sales")]
for i,(a,b,c,d) in enumerate(rows):
    y = 28 + i*62
    s.box(10, y, 130, 52, a, b, fs=11.5)
    s.box(170, y, 150, 52, "signed hop", c, fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
    s.arrow([(140, y+26), (170, y+26)], C["gate"])
    s.text(330, y+20, "scope:", 10, C["mute"]); s.text(330, y+35, d, 11, C["gate"], weight=600)
    s.arrow([(432, y+26), (472, 175)], C["gate"])
s.box(472, 120, 128, 110, "CAAR Gate", "same verifier\nsame fact catalog\nsame SOP bundle\nsame receipt format", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=12.5)
s.arrow([(600, 155), (622, 135)], C["graph"]); s.arrow([(600, 195), (622, 215)], C["warn"])
s.box(622, 110, 94, 40, "allow / approve", fill=C["graphbg"], stroke=C["graph"], color=C["graph"], fs=11)
s.box(622, 200, 94, 40, "deny + why", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=11)
s.text(669, 265, "both outcomes", 10, C["mute"], "middle"); s.text(669, 278, "get a signed receipt", 10, C["mute"], "middle")
s.text(10, 16, "Every path converges on one enforcement point", 11, C["mute"], weight=600)
s.save("03-one-gate.svg")

# ---------- 4. Ingestion pipeline ----------
s = S(720, 330)
srcs = ["Voice", "Handwritten image", "Email (+attachments)", "Spreadsheet", "Text file", "TEN EDI message"]
for i,t in enumerate(srcs):
    s.box(10, 20 + i*42, 120, 32, t, fill=C["inbg"], fs=11)
    s.arrow([(130, 36+i*42), (152, 140)], C["line"])
stages = [(152, "Capture", "store original\nSHA-256 hash"), (262, "Normalize", "ASR · OCR/vision\nparse MIME/xlsx"),
          (372, "Extract (LLM)", "JSON schema +\nevidence span\nper field"), (482, "Ground", "resolve IDs in graph\nprices from price list\nre-check spans"),
          (592, "Draft", "orders.draft via gate\ndraft SOPs run")]
for x,a,b in stages:
    s.box(x, 105, 100, 76, a, b, fill="#fff" if a!="Extract (LLM)" else C["toolbg"], stroke=C["tool"] if a=="Extract (LLM)" else C["ink"], color=C["tool"] if a=="Extract (LLM)" else C["ink"], fs=11.5)
for x in (252, 362, 472, 582): s.arrow([(x, 143), (x+10, 143)], C["ink"])
s.box(592, 220, 120, 50, "Verify (if SOP)", "person, second person\nor auto rule", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(430, 220, 130, 50, "Commit", "orders.commit (holder\nper SOP) · full SOPs", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(268, 220, 130, 50, "Receipt", "decision · SOP hash\nfacts hash · source hash", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
s.arrow([(652, 181), (652, 220)], C["gate"]); s.arrow([(592, 245), (560, 245)], C["gate"]); s.arrow([(430, 245), (398, 245)], C["gate"])
s.box(430, 290, 282, 34, "Exceptions queue", "unresolved / low-confidence / denied", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=11)
s.arrow([(576, 181), (576, 290)], C["warn"], dash="4,3")
s.text(152, 205, "LLM output is a proposal: no ID, price,", 10, C["mute"], italic=True)
s.text(152, 218, "or total is trusted unless grounded.", 10, C["mute"], italic=True)
s.save("04-ingestion.svg")

# ---------- 5. Consistency ----------
s = S(720, 250)
s.box(10, 30, 150, 60, "Clearing service", "receives allowed decision\n+ fact versions", fs=11.5)
s.box(200, 10, 340, 200, "", fill="#fafafa", stroke=C["ink"])
s.text(212, 28, "BEGIN (SERIALIZABLE or per-key lock)", 11, C["ink"], weight=700)
items = [("re-check fact versions", "#fff", C["ink"]), ("INSERT cleared txn → derive postings (books)", C["ledgerbg"], C["ledger"]),
         ("MERGE nodes / edges / KNOWN_AS (AGE)", C["graphbg"], C["graph"]), ("INSERT outbox event", "#fff", C["line"]),
         ("INSERT receipt (chain link)", C["gatebg"], C["gate"])]
for i,(t,f,st) in enumerate(items):
    s.box(212, 38 + i*32, 316, 26, t, fill=f, stroke=st, color=st, fs=11, bold=False)
s.text(212, 204, "COMMIT — all or nothing", 11, C["ink"], weight=700)
s.arrow([(160, 60), (200, 60)], C["ink"])
s.box(580, 20, 130, 44, "Search / vector", "projection", fill="#fff", fs=11)
s.box(580, 80, 130, 44, "Analytics graph", "optional LadybugDB", fill="#fff", fs=11)
s.box(580, 140, 130, 44, "TEN / webhooks", "notifications", fill="#fff", fs=11)
for y in (42, 102, 162): s.arrow([(540, 150), (580, y)], C["line"], dash="4,3")
s.text(712, 228, "relay reads outbox; projections are idempotent, rebuildable", 10, C["mute"], "end", italic=True)
s.text(712, 242, "and never consulted for money decisions", 10, C["mute"], "end", italic=True)
s.save("05-consistency.svg")

# ---------- 6. Milestone phases ----------
s = S(720, 170)
ph = [("Phase 0", "Foundations", "registry · gate · SOPs\nclearing · receipts"), ("Phase 1", "Third-party\napp linked", "Odoo connector\nRECONCILED"),
      ("Phase 2", "In-house\ngap app", "Order Intake\nGATED · all inputs"), ("Phase 3", "Hardening", "GUI-bypass tests\nparallel run"),
      ("Next", "Allocation", "rank SOPs ·\nreserve/commit"), ("Then", "AP", "three-way match\npayment release")]
for i,(a,b,c) in enumerate(ph):
    x = 10 + i*118
    first = i < 4
    s.box(x, 40, 106, 100, b, c, fill=C["gatebg"] if first else "#fff", stroke=C["gate"] if first else C["line"], color=C["gate"] if first else C["mute"], fs=12, dash=None if first else "4,3")
    s.text(x+53, 32, a, 10.5, C["mute"], "middle", 600)
    if i < 5: s.arrow([(x+106, 90), (x+118, 90)], C["line"])
s.p.append(f'<path d="M10,152 L478,152" stroke="{C["gate"]}" stroke-width="3"/>')
s.text(244, 166, "Milestone 1: composable order entry (logon tenant)", 11, C["gate"], "middle", 700)
s.p.append(f'<path d="M482,152 L710,152" stroke="{C["line"]}" stroke-width="3" stroke-dasharray="5,4"/>')
s.text(596, 166, "later milestones (outline only)", 10.5, C["mute"], "middle")
s.text(10, 14, "Phases are ordered by dependency, not by calendar", 11, C["mute"], weight=600)
s.save("06-milestones.svg")

# ---------- 7. Composable architecture ----------
s = S(720, 430)
s.text(10, 14, "Apps of record around the gate; GUIs outside the trust boundary", 11, C["mute"], weight=600)
# trust boundary
s.p.append(f'<rect x="96" y="88" width="528" height="262" rx="14" fill="none" stroke="{C["gate"]}" stroke-width="1.4" stroke-dasharray="6,4"/>')
s.text(360, 346, "trust boundary: only connectors cross it", 10, C["gate"], "middle", 600, italic=True)
# gate core
s.box(250, 118, 220, 196, "", fill=C["gatebg"], stroke=C["gate"])
s.text(360, 136, "CAAR Gate + SOP engine", 12.5, C["gate"], "middle", 700)
s.box(264, 146, 192, 42, "Clearing graph", "objects · erp_id · KNOWN_AS", fill=C["graphbg"], stroke=C["graph"], color=C["graph"], fs=11.5)
s.box(264, 196, 192, 42, "Clearing ledger → books", "cleared txns · derived postings", fill=C["ledgerbg"], stroke=C["ledger"], color=C["ledger"], fs=11.5)
s.box(264, 246, 192, 56, "App Registry · receipts", "who owns what · mode\nprecedence · signed decisions", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
def app(x, y, name, prod, mode, side):
    gated = mode == "GATED"
    s.box(x, y, 118, 58, name, prod + "\n" + mode, fill="#fff", stroke=C["gate"] if gated else C["tool"], color=C["gate"] if gated else C["tool"], fs=11.5)
    if side == "L":
        s.arrow([(x+118, y+29), (250, y+29)], C["gate"]); s.text(x+124, y+24, "conn", 9.5, C["mute"])
        s.box(8, y+10, 72, 38, "GUI", "humans", fill="#fff", stroke=C["line"], fs=11, dash="4,3")
        s.arrow([(80, y+29), (x, y+29)], C["line"], dash="4,3")
    else:
        s.arrow([(x, y+29), (470, y+29)], C["gate"]); s.text(x-6, y+24, "conn", 9.5, C["mute"], "end")
        s.box(640, y+10, 72, 38, "GUI", "humans", fill="#fff", stroke=C["line"], fs=11, dash="4,3")
        s.arrow([(640, y+29), (x+118, y+29)], C["line"], dash="4,3")
app(104, 120, "A · Accounting", "QuickBooks", "RECONCILED", "L")
app(104, 236, "B · PDM", "in-house app", "GATED", "L")
app(498, 120, "C · CRM", "Salesforce", "RECONCILED", "R")
app(498, 236, "Sales orders", "Odoo", "RECONCILED", "R")
# top
s.box(196, 26, 150, 50, "Order Intake", "in-house gap app · GATED", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(374, 26, 150, 50, "AI agents", "primary users · CAAR-MCP", fill=C["inbg"], fs=11.5)
s.arrow([(300, 76), (300, 118)], C["gate"]); s.arrow([(420, 76), (420, 118)], C["gate"])
s.box(104, 30, 80, 40, "GUI", "humans", fill="#fff", stroke=C["line"], fs=11, dash="4,3")
s.arrow([(184, 50), (196, 50)], C["line"], dash="4,3")
# bottom
s.box(196, 368, 150, 50, "Dashboards & reports", "consolidated, all apps", fill=C["inbg"], fs=11.5)
s.box(374, 368, 150, 50, "TEN partners", "inter-company EDI", fill=C["inbg"], fs=11.5)
s.arrow([(300, 314), (300, 366)], C["gate"]); s.arrow([(420, 366), (420, 314)], C["gate"])
s.box(560, 372, 152, 44, "GUI edits change only", "app-local data; they re-enter\nvia the connector", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=10.5)
s.save("07-composable.svg")

# ---------- 8. GUI reconciliation flow ----------
s = S(720, 350)
s.text(10, 16, "RECONCILED — change happens in the app first, checked when it re-enters", 11, C["tool"], weight=700)
s.box(10, 30, 80, 52, "Person", "in app GUI", fill="#fff", stroke=C["line"], fs=11.5, dash="4,3")
s.box(106, 30, 100, 52, "App local data", "Odoo record\nchanged", fill=C["toolbg"], stroke=C["tool"], color=C["tool"], fs=11.5)
s.box(222, 30, 104, 52, "Change event", "webhook · feed\npoll backstop", fill="#fff", stroke=C["tool"], color=C["tool"], fs=11.5)
s.box(342, 30, 100, 52, "Connector", "clear:SalesOrder\nCapCert, signed hop", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(458, 30, 110, 52, "Gate", "owner · precedence\nSOPs after the fact", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=11.5)
for a,b in [(90,106),(206,222),(326,342),(442,458)]: s.arrow([(a,56),(b,56)], C["ink"])
s.box(590, 24, 122, 34, "Cleared", "graph + ledger + receipt", fill=C["graphbg"], stroke=C["graph"], color=C["graph"], fs=11)
s.box(590, 66, 122, 34, "Exceptions queue", "not cleared, visible", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=11)
s.arrow([(568, 48), (590, 41)], C["graph"]); s.arrow([(568, 64), (590, 83)], C["warn"])
s.text(712, 118, "resolve via gate: approve & clear ·", 9.5, C["mute"], "end", italic=True)
s.text(712, 130, "correct in app via connector · escalate", 9.5, C["mute"], "end", italic=True)
s.p.append(f'<path d="M10,146 L710,146" stroke="#d6dee8" stroke-width="1"/>')
s.text(10, 166, "GATED — checked first, then applied; clears when the app's echo matches the decision", 11, C["gate"], weight=700)
s.box(10, 180, 110, 52, "Agent / ERP UI /", "in-house app\nstarts action", fill=C["inbg"], fs=11.5)
s.box(140, 180, 110, 52, "Gate", "SOPs before\nanything changes", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(270, 180, 110, 52, "Connector apply", "idempotency key\n= decision id", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11.5)
s.box(400, 180, 140, 52, "App local data", "change applied;\napp emits echo event", fill=C["toolbg"], stroke=C["tool"], color=C["tool"], fs=11.5)
s.box(560, 180, 152, 52, "Cleared", "echo matched to decision;\nmismatch → exception", fill=C["graphbg"], stroke=C["graph"], color=C["graph"], fs=11.5)
for a,b in [(120,140),(250,270),(380,400),(540,560)]: s.arrow([(a,206),(b,206)], C["ink"])
s.p.append(f'<path d="M10,250 L710,250" stroke="#d6dee8" stroke-width="1"/>')
s.text(10, 270, "HIGH-RISK — payments · vendor master / bank details · price overrides", 11, C["warn"], weight=700)
s.box(10, 282, 340, 58, "gate_initiated", "action must start at the gate; app GUI only displays;\nany GUI-originated change of this type = automatic exception", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=11.5)
s.box(372, 282, 340, 58, "second_approver: outside_app", "a second approver acts through the gate, so one\ncompromised app account is not enough", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=11.5)
s.save("08-gui-reconcile.svg")
print("ok")
