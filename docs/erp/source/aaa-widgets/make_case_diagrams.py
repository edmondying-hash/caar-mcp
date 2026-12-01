"""Generates the SVG diagrams used in aaa-widgets-case-study.html."""
import html, os
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "diagrams")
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


# ---------- 1. AAA stack around the gate ----------
s = S(720, 440)
s.text(10, 14, "AAA Widgets: vendor apps connect only through framework-built CAAR-MCP connectors", 11, C["mute"], weight=600)
s.p.append(f'<rect x="150" y="96" width="420" height="250" rx="14" fill="none" stroke="{C["gate"]}" stroke-width="1.4" stroke-dasharray="6,4"/>')
s.text(360, 340, "trust boundary: vendor API credentials live here, never in apps or scripts", 10, C["gate"], "middle", 600, italic=True)
s.box(262, 120, 196, 196, "", fill=C["gatebg"], stroke=C["gate"])
s.text(360, 138, "CAAR Gate + SOPs", 12.5, C["gate"], "middle", 700)
s.box(274, 148, 172, 38, "Clearing graph + ledger", "orders · items · stock · bills", fill=C["graphbg"], stroke=C["graph"], color=C["graph"], fs=11)
s.box(274, 192, 172, 38, "Credential vault", "OAuth / API keys per vendor", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=11)
s.box(274, 236, 172, 34, "App Registry · receipts", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11)
s.box(274, 276, 172, 32, "Dashboard & reports", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11)
def conn(x, y, name, prod, mode, side, gui):
    s.box(x, y, 104, 56, name, prod + "\n" + mode, fill="#fff", stroke=C["tool"], color=C["tool"], fs=11)
    if side == "L":
        s.box(170, y+14, 70, 28, "connector", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=10)
        s.arrow([(x+104, y+28), (170, y+28)], C["tool"])
        s.arrow([(240, y+28), (262, y+28)], C["gate"])
        s.box(4, y+60 if False else y+8, 1, 1, "", fill="none", stroke="none")
    else:
        s.box(480, y+14, 70, 28, "connector", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=10)
        s.arrow([(x, y+28), (550, y+28)], C["tool"])
        s.arrow([(480, y+28), (458, y+28)], C["gate"])
    gy = y+66 if y < 200 else y-36
    s.box(x+12, gy, 80, 26, "GUI: " + gui, fill="#fff", stroke=C["line"], fs=10, dash="4,3", bold=False)
    s.arrow([(x+52, gy if y < 200 else gy+26), (x+52, y+56 if y < 200 else y)], C["line"], dash="3,3")
conn(10, 116, "Shopify", "orders · listings", "RECONCILED", "L", "staff")
conn(10, 262, "QuickBooks", "Online · books", "RECON / GATED", "L", "bookkeeper")
conn(606, 116, "ShipStation", "3PL account", "RECONCILED", "R", "3PL staff")
conn(606, 262, "Duro PLM", "items · BOM · ECO", "RECONCILED", "R", "engineers")
s.box(212, 26, 140, 48, "AAA Ops console", "in-house · native CAAR-MCP", fill="#fff", stroke=C["gate"], color=C["gate"], fs=11)
s.box(368, 26, 140, 48, "AI agents", "scoped CapCerts", fill=C["inbg"], fs=11)
s.arrow([(282, 74), (300, 120)], C["gate"]); s.arrow([(438, 74), (420, 120)], C["gate"])
s.box(212, 372, 140, 48, "Management", "dashboard · reports", fill=C["inbg"], fs=11)
s.box(368, 372, 140, 48, "TEN", "suppliers · 3PL EDI", fill=C["inbg"], fs=11)
s.arrow([(300, 316), (282, 370)], C["gate"]); s.arrow([(438, 370), (420, 316)], C["gate"])
s.save("01-aaa-stack.svg")

# ---------- 2. Order to cash ----------
s = S(720, 330)
s.text(10, 14, "Order to cash: four vendors, one clearing record", 11, C["mute"], weight=600)
lanes = [("Shopify", 30), ("Gate / clearing", 108), ("ShipStation (3PL)", 186), ("QuickBooks Online", 264)]
for name, y in lanes:
    s.p.append(f'<rect x="10" y="{y}" width="700" height="66" rx="4" fill="#fafbfc" stroke="#e1e6ec"/>')
    s.text(18, y+14, name, 10.5, C["mute"], weight=600)
def st(x, y, a, b, k="ink", w=110):
    pal = {"ink": ("#fff", C["ink"]), "gate": (C["gatebg"], C["gate"]), "tool": (C["toolbg"], C["tool"]), "graph": (C["graphbg"], C["graph"]), "warn": (C["warnbg"], C["warn"])}
    f, c = pal[k]; s.box(x, y, w, 42, a, b, fill=f, stroke=c, color=c, fs=10.5)
st(20, 48, "1 Order placed", "orders/create webhook", "tool")
st(150, 126, "2 Verify + clear", "HMAC · dedupe · SOPs", "gate")
st(150, 204, "3 Order imported", "3PL's native store link", "tool")
st(290, 204, "4 Label / shipped", "SHIP_NOTIFY · v2 signed", "tool")
st(290, 126, "5 Clear shipment", "match order lines", "gate")
st(150, 48, "6 Tracking + paid", "fulfillment on order", "tool")
st(430, 126, "7 Post sales", "daily summary per SOP", "gate")
st(430, 282, "8 JournalEntry", "via QBO connector", "tool")
st(570, 48, "9 Payout", "Payments payouts API", "tool")
st(570, 126, "10 Reconcile", "payout = orders − refunds\n− fees; deposit match", "graph", 136)
st(570, 282, "11 Deposit in QBO", "bank feed / Deposit", "tool", 136)
s.arrow([(75, 90), (150, 140)], C["ink"]); s.arrow([(205, 168), (205, 204)], C["line"], dash="4,3", label="observed", lx=236, ly=190)
s.arrow([(75, 90), (150, 214)], C["line"], dash="4,3")
s.arrow([(260, 225), (290, 225)], C["ink"]); s.arrow([(345, 204), (345, 168)], C["ink"])
s.arrow([(290, 140), (260, 90)], C["line"], dash="4,3")
s.arrow([(400, 147), (430, 147)], C["ink"]); s.arrow([(485, 168), (485, 282)], C["ink"])
s.arrow([(625, 90), (630, 126)], C["ink"]); s.arrow([(638, 282), (638, 168)], C["ink"])
s.save("02-o2c.svg")

# ---------- 3. Procure to receive ----------
s = S(720, 300)
s.text(10, 14, "Procure to receive under the 3PL Receiving & Put-Away SOP", 11, C["mute"], weight=600)
row = [(10, "PO created", "AAA Ops console\nGATED · approval", "gate"), (130, "PO to supplier\n+ 3PL", "TEN (proposed) /\nShipStation v2 PO", "tool"),
       (250, "ASN", "carrier · tracking ·\nlines · ETA", "tool"), (370, "Receive at 3PL", "v2 receives: received /\nrejected qty · location", "tool"),
       (490, "Clear receipt", "SOPs: ASN, count vs\nPO/ASN, threshold", "gate"), (610, "Inventory\nupdated", "ledger movement;\n3PL owns on-hand", "graph")]
for x, a, b, k in row:
    f, c = {"gate": (C["gatebg"], C["gate"]), "tool": (C["toolbg"], C["tool"]), "graph": (C["graphbg"], C["graph"])}[k]
    s.box(x, 34, 102, 70, a, b, fill=f, stroke=c, color=c, fs=10.5)
for x in (112, 232, 352, 472, 592): s.arrow([(x, 69), (x+18, 69)], C["ink"])
s.box(430, 150, 140, 52, "Discrepancy claim", "over threshold → claim\nto 3PL; AP hold on lines", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=10.5)
s.arrow([(541, 104), (520, 150)], C["warn"], dash="4,3")
s.box(130, 150, 140, 52, "Supplier bill", "QBO Bill (bookkeeper\nor intake app)", fill=C["toolbg"], stroke=C["tool"], color=C["tool"], fs=10.5)
s.box(290, 150, 120, 52, "Three-way match", "Bill vs PO vs\nreceived qty", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=10.5)
s.arrow([(270, 176), (290, 176)], C["ink"]); s.arrow([(560, 104), (410, 160)], C["graph"], dash="4,3", label="received qty", lx=420, ly=128)
s.box(290, 228, 120, 52, "Payment release", "gate_initiated +\nsecond approver", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=10.5)
s.box(450, 228, 140, 52, "BillPayment in QBO", "recorded via connector;\nmoney moves at bank", fill=C["toolbg"], stroke=C["tool"], color=C["tool"], fs=10.5)
s.arrow([(350, 202), (350, 228)], C["gate"]); s.arrow([(410, 254), (450, 254)], C["ink"])
s.save("03-p2r.svg")

# ---------- 4. New product introduction ----------
s = S(720, 220)
s.text(10, 14, "New product: PLM release to Shopify listing and 3PL item setup", 11, C["mute"], weight=600)
row = [(10, "ECO approved", "Duro CHANGE_ORDER_\nRESOLUTION webhook", "tool"), (128, "Pull + verify", "HMAC · eventId dedupe\nGraphQL pull", "gate"),
       (246, "Mint SKU", "erp_id + SKU from\npart number rule", "gate"), (364, "Shopify DRAFT", "productCreate as draft\n(GATED write)", "tool"),
       (482, "3PL SKU notice", "TEN / email + 3PL\nconfirms SKU exists", "tool"), (600, "Publish gate", "listing SOP: fields,\nprice, 3PL ready", "gate")]
for x, a, b, k in row:
    f, c = {"gate": (C["gatebg"], C["gate"]), "tool": (C["toolbg"], C["tool"])}[k]
    s.box(x, 34, 110, 70, a, b, fill=f, stroke=c, color=c, fs=10.5)
for x in (120, 238, 356, 474, 592): s.arrow([(x, 69), (x+8, 69)], C["ink"])
s.box(300, 136, 290, 50, "Marketing adds images / SEO in Shopify GUI", "RECONCILED: checked against listing SOP before publish", fill="#fff", stroke=C["line"], fs=10.5, dash="4,3")
s.arrow([(420, 136), (420, 104)], C["line"], dash="4,3")
s.box(610, 136, 100, 50, "Published", "status ACTIVE\nvia connector", fill=C["graphbg"], stroke=C["graph"], color=C["graph"], fs=10.5)
s.arrow([(655, 104), (660, 136)], C["graph"])
s.save("04-npi.svg")

# ---------- 5. Reporting ----------
s = S(720, 250)
s.text(10, 14, "Reports come from the clearing record; QBO remains the statutory book and is reconciled", 11, C["mute"], weight=600)
for i,(a,b) in enumerate([("Shopify", "orders · refunds · payouts"), ("ShipStation", "shipments · on-hand"), ("QuickBooks", "bills · JEs · reports API"), ("Duro", "ECOs · lifecycle")]):
    s.box(10, 30 + i*52, 130, 42, a, b, fill=C["toolbg"], stroke=C["tool"], color=C["tool"], fs=11)
    s.arrow([(140, 51 + i*52), (190, 125)], C["tool"])
s.box(190, 70, 170, 110, "Clearing graph\n+ ledger", "derived books ·\nper-app freshness ·\nopen exceptions", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=12)
reps = [("Monthly BS + P&L", "after close; tie-out to QBO"), ("Daily sales", "T+1 morning"), ("Daily fulfillment", "T+1 morning; SLA view"), ("Weekly PLM pipeline", "Mondays"), ("Live dashboard", "freshness shown per tile")]
for i,(a,b) in enumerate(reps):
    s.box(420, 22 + i*44, 170, 36, a, b, fill="#fff", stroke=C["gate"], color=C["gate"], fs=10.5)
    s.arrow([(360, 125), (420, 40 + i*44)], C["gate"])
s.box(610, 70, 100, 70, "QBO reports", "ProfitAndLoss ·\nBalanceSheet API", fill=C["ledgerbg"], stroke=C["ledger"], color=C["ledger"], fs=10.5)
s.arrow([(590, 40), (610, 95)], C["ledger"], dash="4,3", label="tie-out", lx=640, ly=60)
s.save("05-reporting.svg")

# ---------- 6. Before / after ----------
s = S(720, 300)
s.text(180, 16, "Typical point-to-point", 12, C["warn"], "middle", 700)
s.text(540, 16, "Framework", 12, C["gate"], "middle", 700)
apps = [("Shopify", 30, 40), ("QBO", 250, 40), ("ShipStation", 30, 200), ("Duro", 250, 200)]
for n, x, y in apps: s.box(x, y, 90, 40, n, fill=C["toolbg"], stroke=C["tool"], color=C["tool"], fs=11)
for x, y in [(120, 60), (250, 60), (120, 220), (250, 220)]:
    s.arrow([(x, y), (180, 140)], C["warn"], head=False)
s.arrow([(120, 55), (250, 55)], C["warn"], head=False); s.arrow([(75, 80), (75, 200)], C["warn"], head=False); s.arrow([(295, 80), (295, 200)], C["warn"], head=False)
s.box(130, 110, 100, 60, "Zapier / scripts", "long-lived keys\nin each tool", fill=C["warnbg"], stroke=C["warn"], color=C["warn"], fs=10.5)
for i,t in enumerate(["each link holds its own credential", "no shared policy; GUI edits flow straight through", "webhooks trusted if they parse", "no single audit trail"]):
    s.text(20, 268 + i*0 if False else 262 + (i%2)*0, "", 1)
s.text(180, 262, "keys copied into tools · no common policy", 10, C["warn"], "middle", italic=True)
s.text(180, 276, "GUI edits flow on unchecked · scattered logs", 10, C["warn"], "middle", italic=True)
s.p.append(f'<path d="M360,24 L360,290" stroke="#d6dee8" stroke-width="1"/>')
for n, x, y in [("Shopify", 390, 40), ("QBO", 610, 40), ("ShipStation", 390, 200), ("Duro", 610, 200)]:
    s.box(x, y, 90, 40, n, fill=C["toolbg"], stroke=C["tool"], color=C["tool"], fs=11)
s.box(490, 100, 110, 80, "CAAR Gate", "vault · SOPs ·\nclearing · receipts", fill=C["gatebg"], stroke=C["gate"], color=C["gate"], fs=11)
for x, y, tx, ty in [(480, 60, 490, 115), (610, 60, 600, 115), (480, 220, 490, 165), (610, 220, 600, 165)]:
    s.arrow([(x, y), (tx, ty)], C["gate"])
s.text(545, 262, "one place holds credentials · every change checked", 10, C["gate"], "middle", italic=True)
s.text(545, 276, "signed receipt per decision · remaining direct links reconciled", 10, C["gate"], "middle", italic=True)
s.save("06-before-after.svg")
print("ok")
