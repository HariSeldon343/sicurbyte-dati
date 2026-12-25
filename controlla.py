"""Confronta l'elenco nuovo con quello pubblicato: se qualcosa non torna, quello vecchio resta.

    python controlla.py PUBBLICATO.json NUOVO.json
"""
import datetime as dt, json, re, sys


def controlla(vecchio, nuovo, oggi):
    """I motivi per non pubblicare l'elenco nuovo."""
    no = []
    giorni = lambda x: (oggi - dt.date.fromisoformat(x)).days
    if not 0 <= giorni(nuovo["data"]) <= 1:
        no.append(f"la data è {nuovo['data']}")
    nomi = [p["id"] for p in nuovo["prodotti"]]
    doppi = sorted({x for x in nomi if nomi.count(x) > 1})
    if doppi:
        no.append(f"compaiono due volte: {', '.join(doppi)}")
    quante = lambda a: {p["id"]: sum(len(g["cve"]) for g in p["gruppi"]) for p in a["prodotti"]}
    prima, dopo = quante(vecchio), quante(nuovo)
    mancano = prima.keys() - dopo.keys()
    if len(mancano) * 20 > len(prima):
        no.append(f"mancano {len(mancano)} prodotti")
    for nome, n in prima.items():
        if n >= 20 and dopo.get(nome, n) < n / 2:
            no.append(f"{nome} passa da {n} a {dopo[nome]} CVE")
    if sum(dopo.values()) < sum(prima.values()) * 0.95:
        no.append(f"le CVE passano da {sum(prima.values())} a {sum(dopo.values())}")
    correzioni = [x["data"] for elenco in nuovo["windows"].values() for x in elenco]
    if any(x["ubr"] <= 0 for elenco in nuovo["windows"].values() for x in elenco):
        no.append("una correzione di Windows non è valida")
    if not correzioni or giorni(max(correzioni)) > 62:
        no.append("mancano le correzioni recenti di Windows")
    if not nuovo["office"] or giorni(max(x["data"] for x in nuovo["office"])) > 75:
        no.append("mancano le correzioni recenti di Microsoft 365")
    testi = [g["titolo"] for p in nuovo["prodotti"] for g in p["gruppi"]]
    if any(len(t) > 400 or re.search(r"[\x00-\x1f]", t) for t in testi):
        no.append("un titolo non è valido")
    gruppi = [g for p in nuovo["prodotti"] for g in p["gruppi"]]
    cve = re.compile(r"[0-9]+-[0-9]+")
    if any(not 0 <= g["sfruttate"] <= len(g["cve"]) or not g["cve"] or not g["i"] or not all(map(cve.fullmatch, g["cve"])) for g in gruppi):
        no.append("l'elenco delle CVE di un gruppo non è valido")
    return no


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    vecchio, nuovo = (json.load(open(x, encoding="utf-8")) for x in sys.argv[1:3])
    motivi = controlla(vecchio, nuovo, dt.date.today())
    print("\n".join(motivi) or "L'elenco nuovo si può pubblicare.")
    sys.exit(bool(motivi))
