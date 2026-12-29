"""Trích ABox từ cấu hình ĐANG CHẠY (không phải từ ý định thiết kế) rồi suy ra sổ rủi ro.

Nguồn: controls.yaml + env thật của container · kong.yml đang nạp · quyền Vault do chính workload tự hỏi
(sys/capabilities-self) · pg_class/pg_policies/pg_roles · realm-sme.json · corpus token D3.
Chạy: python ontology/extract_abox.py   ->  results/abox_<tag>.ttl, results/risk_register_<tag>.json
"""
import glob
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor

import pyshacl
import yaml
from rdflib import RDF, Graph, Literal, Namespace, URIRef

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [f"{ROOT}/tests", f"{ROOT}/scripts"]
from common_admin import db  # noqa: E402
from lib import OUT, TAG, flags, probe  # noqa: E402

S = Namespace("https://example.test/sme-sec#")
D = Namespace("https://example.test/abox#")
KINDS = {"list": S.ListEndpoint, "privileged": S.PrivilegedEndpoint, "admin": S.AdminEndpoint,
         "webhook": S.WebhookEndpoint, "decrypts": S.DecryptingEndpoint}


def n(x) -> URIRef:
    return D[re.sub(r"[^\w-]+", "_", str(x)).strip("_")]


def extract() -> Graph:
    g = Graph()
    g.bind("", S)
    g.bind("d", D)

    def add(s, *po, ev=None):
        for p, o in zip(po[::2], po[1::2]):
            g.add((s, p, o if isinstance(o, URIRef) else Literal(o)))
        if ev:
            g.add((s, S.evidence, Literal(ev)))
    m = yaml.safe_load(open(f"{ROOT}/manifests/controls.yaml"))
    svcs = ("document-api", "approval-api", "webhook-receiver")
    kek, store = n("pii-kek"), n("documents")

    with ThreadPoolExecutor() as ex:  # hỏi song song: mỗi workload tự khai quyền của mình với Vault
        caps = dict(zip(svcs, ex.map(lambda s: probe(
            s, op="vault", method="POST", path="sys/capabilities-self", body={"paths": ["transit/decrypt/pii-kek"]}), svcs)))
        conn = ex.submit(probe, "document-api", op="sql", tenant="tenant-a").result()

    # Workload, quyền dùng khóa, log
    add(kek, RDF.type, S.KEK, S.storedIn, n("vault"))
    add(n("vault"), RDF.type, S.KMS)
    add(n("keycloak"), RDF.type, S.IdP)
    add(n("opa"), RDF.type, S.PDP)
    for s in svcs:
        add(n(s), RDF.type, S.Workload, S.writesLog, f"/logs/{s}.jsonl", ev=f"env LOG_REDACT={flags(s)['LOG_REDACT']}")
        if flags(s)["LOG_REDACT"]:
            add(n(s), S.enforces, S.Redaction)
        got = caps[s].get("data", {}).get("data", {}).get("capabilities", [])
        if {"update", "root"} & set(got):
            add(n(s), S.canDecrypt, kek, ev=f"Vault capabilities-self transit/decrypt/pii-kek = {got}")
    for s in m["needs_decrypt"]:
        add(n(s), S.needsDecrypt, kek)

    # Endpoint và kiểm soát
    for e in m["endpoints"]:
        u, f = n(e["id"]), flags(e["service"])
        add(u, RDF.type, S.Endpoint, S.servedBy, n(e["service"]),
            ev=f"{e['service']} {e['op']}: " + ", ".join(f"{x}={f[x]}" for x in e["enforces"].values()))
        for k in e["kind"]:
            if k == "byId":
                add(u, S.exposesById, S.Document)
            else:
                add(u, RDF.type, KINDS[k])
        if e["service"] == "document-api":
            add(u, S.readsFrom, store)
        for c, flag in e["enforces"].items():
            if f[flag]:
                add(u, S.enforces, S[c])
    for s in ("document-api", "approval-api"):
        v = n(f"verifier-{s}")
        add(v, RDF.type, S.TokenVerifier, S.enforcedAt, n(s))
        if flags(s)["VERIFY_JWT_BACKEND"]:
            add(v, S.allowedAlg, "ES256")

    # PostgreSQL
    with db() as c, c.cursor() as cur:
        cur.execute("""SELECT relrowsecurity AND relforcerowsecurity AND EXISTS
                       (SELECT 1 FROM pg_policies WHERE tablename='documents') AS on FROM pg_class WHERE relname='documents'""")
        rls = cur.fetchone()["on"]
        add(store, RDF.type, S.DataStore, S.rowLevelSecurity, rls)
        role = n("dbrole-" + conn["user"])
        add(role, S.bypassesRls, conn["bypass_rls"],
            ev=f"Document API nối DB bằng {conn['user']}, bypass RLS={conn['bypass_rls']}, bảng bật RLS={rls}")
        add(n("document-api"), S.connectsAs, role)
        cur.execute("SELECT tenant_id, key_version, dek_wrapped FROM tenant_deks")
        for r in cur.fetchall():
            add(n(r["tenant_id"]), RDF.type, S.Tenant)
            add(n(f"dek-{r['tenant_id']}-{r['key_version']}"), RDF.type, S.DEK, S.belongsTo, n(r["tenant_id"]))
            if r["dek_wrapped"].startswith("vault:v"):
                add(n(f"dek-{r['tenant_id']}-{r['key_version']}"), S.wrappedBy, kek)
        cur.execute("SELECT id, tenant_id, key_version FROM documents")
        for r in cur.fetchall():
            add(n(f"doc-{r['id']}"), RDF.type, S.Document, S.belongsTo, n(r["tenant_id"]),
                S.encryptedBy, n(f"dek-{r['tenant_id']}-{r['key_version']}"))

    # Kong đang nạp gì
    kong = yaml.safe_load(open("/kong/kong.yml"))
    k = n("verifier-kong")
    add(n("kong"), RDF.type, S.PEP)
    names = {p["name"] for s in kong["services"] for r in s["routes"] for p in r.get("plugins", [])}
    if "jwt" in names:
        add(k, RDF.type, S.TokenVerifier, S.enforcedAt, n("kong"))
        for a in {j["algorithm"] for c in kong["consumers"] for j in c["jwt_secrets"]}:
            add(k, S.allowedAlg, a)
    if "rate-limiting" in names:
        add(n("kong"), S.enforces, S.RateLimit)

    # Kênh nội bộ: với Kong xem kong.yml thật, với API xem cờ của bên nhận
    for c in m["channels"]:
        u = n(f"ch-{c['from']}-{c['to']}")
        on = flags(c["to"])[c["flag"]]
        ev = f"{c['to']} {c['flag']}={on}"
        if c["from"] == "kong":
            s = next(s for s in kong["services"] if s["name"] == c["to"])
            on = on and s["protocol"] == "https" and s.get("tls_verify") and "client_certificate" in s
            ev += f"; kong.yml protocol={s['protocol']}"
        add(u, RDF.type, S.Channel, S.crosses, n("TB2"), S.channelFrom, n(c["from"]), S.channelTo, n(c["to"]), ev=ev)
        if on:
            add(u, S.protectedBy, S.MutualTLS)

    # Ủy quyền T3/T6
    for x in m["delegations"]:
        a, t = flags(x["actor"]), flags(x["target"])
        u, tok, orig = n(f"deleg-{x['actor']}"), n("token-delegated"), n("token-user")
        add(orig, RDF.type, S.AccessToken, S.audience, x["actor"])
        add(u, RDF.type, S.Delegation, S.delegate, n(x["actor"]), S.delegationTarget, n(x["target"]),
            ev=f"{x['exchange']}={a[x['exchange']]}, {x['bound']}={t[x['bound']]}")
        if a[x["exchange"]]:
            add(tok, RDF.type, S.ExchangedToken, S.exchangedFrom, orig, S.audience, x["target"])
            add(n(x["actor"]), S.actsOnBehalfOf, n("nguoi-dung"))
        else:
            tok = orig
        add(u, S.usesToken, tok)
        if t[x["bound"]]:
            add(tok, S.boundTo, n("workload-cert"))

    for x in m["lifecycle"]:
        on = flags(x["service"])[x["flag"]]
        add(n(x["id"]), RDF.type, S[x["class"]], ev=f"{x['flag']}={on}")
        if on:
            add(n(x["id"]), S.enforces, S[x["control"]])

    realm = json.load(open(f"{ROOT}/keycloak/realm-sme.json"))
    for c in realm["clients"]:
        if c.get("standardFlowEnabled"):
            add(n("client-" + c["clientId"]), RDF.type, S.Client,
                S.requiresPkce, c["attributes"].get("pkce.code.challenge.method") == "S256")
    return g


def infer(g: Graph) -> dict:
    tbox = Graph().parse(f"{ROOT}/ontology/sme-sec.ttl")
    full = g + tbox
    # Suy diễn lớp cha (rdfs:subClassOf*) trước khi chạy luật có phủ định.
    full.update("""PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
        INSERT { ?x a ?sup } WHERE { ?x a ?c . ?c rdfs:subClassOf+ ?sup }""")
    risks = []
    for p in sorted(glob.glob(f"{ROOT}/ontology/rules/L*.rq"), key=lambda p: int(re.search(r"L(\d+)", p)[1])):
        q = open(p).read()
        meta = dict(re.findall(r"^# (\w+): (.+)$", q, re.M))
        hits = [{"target": str(r.target).split("#")[1], "evidence": str(r.why)} for r in full.query(q)]
        if hits:
            li, im = int(meta["likelihood"]), int(meta["impact"])
            risks.append({"rule": os.path.basename(p)[:-3], **{k: meta[k] for k in ("name", "topic21", "test", "fix")},
                          "likelihood": li, "impact": im, "score": li * im,
                          "hits": sorted(hits, key=lambda h: h["target"])})
    ok, _, text = pyshacl.validate(g, shacl_graph=f"{ROOT}/ontology/shapes.ttl", ont_graph=tbox, inference="none")
    msgs = sorted(set(re.findall(r"Message: (.+)", text)))
    return {"mode": TAG, "triples": len(g), "risks": risks, "shacl": {"conforms": ok, "violations": msgs}}


if __name__ == "__main__":
    abox = extract()
    abox.serialize(f"{OUT}/abox_{TAG}.ttl", format="turtle")
    reg = infer(abox)
    for name in (f"risk_register_{TAG}.json", "risk_register.json"):
        with open(f"{OUT}/{name}", "w") as f:
            json.dump(reg, f, ensure_ascii=False, indent=1)
    print(f"{TAG}: {reg['triples']} bộ ba, {len(reg['risks'])} luật khớp:", " ".join(r["rule"] for r in reg["risks"]) or "không có")
    for r in reg["risks"]:
        print(f"  {r['rule']:4} {r['score']:>2}  {r['name']} ({len(r['hits'])} chỗ) → test {r['test']}")
    print("  SHACL:", "đạt" if reg["shacl"]["conforms"] else "; ".join(reg["shacl"]["violations"]))
