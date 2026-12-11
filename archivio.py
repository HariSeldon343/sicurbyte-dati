"""Costruisce l'archivio delle vulnerabilità usato da Sicurbyte.

Fonti pubbliche: pacchetto ufficiale delle CVE (CVEProject/cvelistV5), elenco CISA delle falle già
sfruttate, EPSS di FIRST, bollettini di Microsoft (MSRC). Solo libreria standard.

    python archivio.py --lavoro CARTELLA --uscita ../app/dati/vulnerabilita.json [--cve FILE.zip]
"""
import argparse, csv, datetime as dt, gzip, json, os, pathlib, re, shutil, sys, time, urllib.error, urllib.request, zipfile

QUI = pathlib.Path(__file__).parent
AGENTE = {"User-Agent": "Sicurbyte", "Accept": "application/json"}


# ---------------------------------------------------------------- versioni
class Versione(tuple):
    """I numeri di una versione, con il testo da mostrare: 26.06 non è 26.6."""

    testo = ""


def ver(t):
    """I numeri della versione, oppure None se il testo non comincia con una versione."""
    t = str(t).strip().lower().replace(".windows.", ".")
    # I codici dei commit di Git cominciano spesso con una cifra, ma non sono versioni.
    if re.fullmatch(r"[0-9a-f]{7,}", t) and re.search(r"[a-f]", t):
        return None
    m = re.match(r"v?\.?\s*(\d+(?:\.\d+)*)", t)
    if not m:
        return None
    v = Versione(int(x) for x in m.group(1).split(".")[:6])
    v.testo = m.group(1)
    return v


def cfr(a, b):
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


NULLE = {"", "unspecified", "n/a", "*", "-", "all", "unknown", "0"}
V = r"v?\d+(?:\.\d+)*(?:\.windows\.\d+)?"


def dal_testo(t):
    """(da, a, compreso) ricavati da un testo libero, oppure None."""
    t = t.strip().lower()
    # Un codice di commit non è una versione.
    if any(re.search(r"[a-f]", x) for x in re.findall(r"\b[0-9a-f]{12,40}\b", t)):
        return None
    vincoli = re.findall(r"(>=|<=|=<|<|>|=)\s*(" + V + ")", t)
    if vincoli:
        da, a, inc = (0,), None, False
        for op, v in vincoli:
            v = ver(v)
            if op in (">=", ">"):
                da = v
            elif op == "=":
                da, a, inc = v, v, True
            else:
                a, inc = v, op != "<"
        return (da, a, inc) if a else None
    m = re.search(r"(?:prior to and including|up to and including|through|up to)\s+(" + V + ")", t)
    da = re.match(r"(" + V + r")\s*(?:through|up to|to)\b", t)
    if m:
        return (ver(da.group(1)) if da else (0,), ver(m.group(1)), True)
    m = re.search(r"(?:prior to|before|earlier than|below)\s+(" + V + ")", t)
    if m:
        return ((0,), ver(m.group(1)), False)
    m = re.search(r"(" + V + r")\s+(?:and|or)\s+(?:earlier|below|prior|older|all prior)", t)
    if m:
        return ((0,), ver(m.group(1)), True)
    m = re.fullmatch(r"(" + V + r")\s*(?:-|to)\s*(" + V + ")", t)
    if m:
        return (ver(m.group(1)), ver(m.group(2)), True)
    m = re.fullmatch(r"(\d+(?:\.\d+)*)\.[x*]", t)
    if m:
        b = ver(m.group(1))
        return (b, b[:-1] + (b[-1] + 1,), False)
    if re.fullmatch(V + r"(?:[ +(_-].*)?", t):
        v = ver(t)
        return (v, v, True)
    return None


def estremo(v, lt, lte):
    """Intervallo di una voce con un limite superiore scritto a parte."""
    alto = str(lt or lte).strip()
    if alto in ("*", ""):
        return None
    m = re.fullmatch(r"(\d+(?:\.\d+)*)\.\*", alto)
    if m:
        b = ver(m.group(1))
        a, inc = b[:-1] + (b[-1] + 1,), False
    else:
        a, inc = ver(alto.lstrip("<= ")), not lt
        if alto.startswith("<") and not alto.startswith("<="):
            inc = False
    if a is None:
        return None
    da = (0,) if str(v).strip().lower() in NULLE else (ver(v) or (0,))
    # Alcuni produttori, per esempio Google, scrivono la versione corretta in tutti e due i campi.
    if lt and cfr(da, a) == 0:
        da = (0,)
    return (da, a, inc) if cfr(da, a) <= 0 else None


def intervalli(aff):
    """Intervalli colpiti e numero di voci non interpretabili."""
    voci, base = aff.get("versions") or [], aff.get("defaultStatus")
    voci = [v for v in voci if v.get("versionType") != "git"]
    colpite = [v for v in voci if v.get("status") == "affected"]
    sane = [v for v in voci if v.get("status") == "unaffected"]
    if not colpite:
        if base == "unaffected" or not sane:
            return [], int(not sane)
        # Colpito tutto ciò che non è dichiarato sano, come nei record di Mozilla.
        fuori, limite = [], (0,)
        parti = []
        for v in sane:
            da = ver(v.get("version")) or (0,)
            alto = str(v.get("lessThan") or v.get("lessThanOrEqual") or "")
            m = re.fullmatch(r"(\d+(?:\.\d+)*)\.\*", alto)
            fine = None
            if m:
                b = ver(m.group(1))
                fine = b[:-1] + (b[-1] + 1,)
            elif alto == "*":
                fine = (10**9,)
            else:
                fine = ver(alto) or da + (1,)
            parti.append((da, fine))
        for da, fine in sorted(parti):
            if cfr(limite, da) < 0:
                fuori.append((limite, da, False))
            limite = max(limite, fine)
        return fuori, 0
    trovati, dubbi = [], 0
    for v in colpite:
        lt, lte = v.get("lessThan"), v.get("lessThanOrEqual")
        cambi = [c for c in v.get("changes") or [] if c.get("status") == "unaffected" and ver(c.get("at"))]
        x = estremo(v.get("version"), lt, lte) if (lt or lte) else dal_testo(str(v.get("version") or ""))
        if x is None:
            dubbi += 1
            continue
        for c in cambi:
            at = ver(c["at"])
            if cfr(x[0], at) < 0 and cfr(at, x[1]) < 0:
                x = (x[0], at, False)
        trovati.append(x)
    # Più rami con lo stesso inizio assente: dal secondo in poi l'inizio è quello del ramo.
    liberi = sorted((x for x in trovati if cfr(x[0], (0,)) == 0), key=lambda x: x[1] + (0,) * (6 - len(x[1])))
    if len(liberi) > 1:
        rami = [liberi[0]]
        for x in liberi[1:]:
            p = rami[-1][1]
            if x[1][0] != p[0]:
                da = x[1][:1]
            elif len(x[1]) > 1 and len(p) > 1 and x[1][1] != p[1]:
                da = x[1][:2]
            else:
                da = (0,)
            rami.append((da, x[1], x[2]))
        trovati = [x for x in trovati if cfr(x[0], (0,)) != 0] + rami
    return trovati, dubbi


# ---------------------------------------------------------------- sistema operativo
ALTRI = re.compile(r"\b(linux|mac ?os|macos|os x|mac|android|ios|ipados|chrome ?os|chromeos|unix|freebsd|solaris)\b", re.I)
WIN = re.compile(r"windows|win32|win64", re.I)


def riguarda_windows(aff, titolo, descr):
    p = [str(x) for x in aff.get("platforms") or []]
    if p:
        if any(WIN.search(x) for x in p):
            return True
        if any(ALTRI.search(x) for x in p):
            return False
    for t in (titolo, descr):
        if re.search(r"\b(?:for|on|in)\s+(?:the\s+)?(?:linux|mac ?os|macos|os x|mac\b|android|ios|ipados|chrome ?os|chromeos)", t, re.I):
            return bool(WIN.search(t))
    return True


# ---------------------------------------------------------------- filtri di prodotto
def filtro_runtime(x):
    # Nei record di .NET i numeri da 100 in su sono quelli dell'SDK, non del runtime.
    return len(x[1]) < 3 or x[1][2] < 100


def filtro_ramo(x):
    # Visual Studio e .NET: senza inizio dichiarato, il limite vale per il suo ramo (18.12.0 non riguarda 17.14).
    return (x[1][:2], x[1], x[2]) if cfr(x[0], (0,)) == 0 else x


def nvidia(r, affs):
    """I rami stanno nella piattaforma, per esempio 'Windows(R610)'."""
    rami = {}
    for a in affs:
        for p in a.get("platforms") or []:
            m = re.search(r"windows\s*\(?\s*r(\d{3})", p, re.I)
            for v in a.get("versions") or []:
                lt, lte = v.get("lessThan"), v.get("lessThanOrEqual")
                x = estremo(v.get("version"), lt, lte) if lt or lte else dal_testo(str(v.get("version") or ""))
                if m and x and v.get("status") == "affected":
                    rami[int(m.group(1))] = (x[1], x[2])
    out, prima = [], None
    for k in sorted(rami):
        out.append(((0,) if prima is None else (prima + 5,), *rami[k]))
        prima = k
    return out


# ---------------------------------------------------------------- scarico
def scarica(url, dove, tentativi=5, attesa=20):
    if dove.exists() and dove.stat().st_size:
        return dove
    # Un file scaricato a metà non deve sembrare completo al giro dopo.
    parte = dove.with_name(dove.name + ".parte")
    for n in range(tentativi):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=AGENTE), timeout=300) as x, open(parte, "wb") as f:
                shutil.copyfileobj(x, f)
            parte.replace(dove)
            return dove
        except urllib.error.HTTPError as e:
            if n == tentativi - 1 or e.code not in (429, 500, 502, 503):
                raise
            time.sleep(attesa * (n + 1))


def pacchetto(lavoro):
    u = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=20"
    # Senza un token GitHub accetta poche richieste dallo stesso indirizzo.
    chiave = os.environ.get("GITHUB_TOKEN")
    testate = AGENTE | ({"Authorization": f"Bearer {chiave}"} if chiave else {})
    for r in json.load(urllib.request.urlopen(urllib.request.Request(u, headers=testate), timeout=60)):
        for a in r["assets"]:
            if "all_CVEs_at_midnight" in a["name"]:
                return scarica(a["browser_download_url"], lavoro / a["name"])
    raise SystemExit("Pacchetto delle CVE non trovato.")


def sfruttate(lavoro, oggi):
    """Le CVE già sfruttate secondo la CISA, dal suo sito oppure dalla sua copia su GitHub."""
    dove = lavoro / f"kev-{oggi}.json"
    try:
        scarica("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", dove)
    except urllib.error.URLError:
        scarica("https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json", dove)
    return {x["cveID"] for x in json.load(open(dove, encoding="utf-8"))["vulnerabilities"]}


def punteggio(r):
    p, att = 0.0, False
    for x in [r["containers"]["cna"]] + r["containers"].get("adp", []):
        for q in x.get("metrics", []):
            for k, v in q.items():
                if k.startswith("cvss") and isinstance(v, dict):
                    p = max(p, float(v.get("baseScore") or 0))
            o = q.get("other")
            if isinstance(o, dict):
                att |= o.get("type") == "kev"
                if o.get("type") == "ssvc":
                    att |= any(y.get("Exploitation") == "active" for y in (o.get("content") or {}).get("options", []))
    return p, att


# ---------------------------------------------------------------- Windows
def windows(lavoro, mesi=12):
    doc = json.load(open(scarica("https://api.msrc.microsoft.com/cvrf/v3.0/updates", lavoro / f"msrc-{dt.date.today()}.json"), encoding="utf-8"))
    regolari = [x for x in doc["value"] if re.fullmatch(r"\d{4}-[A-Z][a-z]{2}", x["ID"])]
    regolari.sort(key=lambda x: x["InitialReleaseDate"])
    tavola = {}
    for x in regolari[-mesi:]:
        # Il bollettino dell'ultimo mese si riscarica ogni giorno: Microsoft lo aggiorna.
        nome = f"{x['ID']}-{x['CurrentReleaseDate'][:10]}.json"
        d = json.load(open(scarica("https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/" + x["ID"], lavoro / nome), encoding="utf-8"))
        time.sleep(1)
        prodotti = {p["ProductID"]: p["Value"] for p in d["ProductTree"]["FullProductName"]}
        client = {k for k, v in prodotti.items() if re.match(r"Windows 1[01] .*x64-based", v)}
        for v in d["Vulnerability"]:
            sfr = any("Exploited:Yes" in ((t.get("Description") or {}).get("Value") or "") for t in v.get("Threats", []))
            p = max([float(s.get("BaseScore") or 0) for s in v.get("CVSSScoreSets", [])] or [0])
            per_build = {}
            for m in v.get("Remediations", []):
                f = re.fullmatch(r"10\.0\.(\d+)\.(\d+)", m.get("FixedBuild") or "")
                if f and set(m.get("ProductID") or []) & client:
                    b, u = f.group(1), int(f.group(2))
                    kb = (m.get("Description") or {}).get("Value") or ""
                    if b not in per_build or u < per_build[b][0]:
                        per_build[b] = (u, kb)
            for b, (u, kb) in per_build.items():
                e = tavola.setdefault(b, {}).setdefault(u, {"ubr": u, "kb": kb, "data": x["InitialReleaseDate"][:10], "cve": set(), "sfruttate": set(), "massimo": 0})
                e["cve"].add(v["CVE"])
                e["data"] = max(e["data"], x["InitialReleaseDate"][:10])
                e["massimo"] = max(e["massimo"], p)
                if sfr:
                    e["sfruttate"].add(v["CVE"])
    return {b: [{**e, "cve": len(e["cve"]), "sfruttate": sorted(e["sfruttate"])} for _, e in sorted(t.items())] for b, t in sorted(tavola.items())}


# ---------------------------------------------------------------- Microsoft 365
def office(lavoro, mesi=12):
    """Per ogni bollettino: build corrette per ramo e CVE, dalla pagina di Microsoft."""
    u = "https://learn.microsoft.com/en-us/officeupdates/microsoft365-apps-security-updates"
    t = open(scarica(u, lavoro / f"office-{dt.date.today()}.html"), encoding="utf-8").read()
    parti = re.split(r'<h2 id="[a-z]+-\d+-\d{4}">([^<]+)</h2>', t)
    out = []
    for data, corpo in list(zip(parti[1::2], parti[2::2]))[:mesi]:
        build = {}
        for b, m in re.findall(r"\(Build (\d+)\.(\d+)\)", corpo.split("<h3", 1)[0]):
            build[b] = min(int(m), build.get(b, 10**9))
        corrente = re.search(r"Current Channel: Version \d+ \(Build ([\d.]+)\)", corpo)
        cve = sorted(set(re.findall(r"CVE-\d{4}-\d+", corpo)))
        if build and cve:
            out.append({"data": dt.datetime.strptime(data.strip(), "%B %d, %Y").date().isoformat(), "build": build,
                        "corrente": corrente.group(1) if corrente else "", "cve": cve})
    if not out:
        raise SystemExit("Pagina degli aggiornamenti di Microsoft 365 non riconosciuta.")
    return out


# ---------------------------------------------------------------- archivio
def testo(v):
    return getattr(v, "testo", "") or ".".join(map(str, v))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--lavoro", type=pathlib.Path, required=True)
    ap.add_argument("--uscita", type=pathlib.Path, required=True)
    ap.add_argument("--cve", type=pathlib.Path)
    q = ap.parse_args()
    q.lavoro.mkdir(parents=True, exist_ok=True)
    oggi = dt.date.today().isoformat()
    cat = json.load(open(QUI / "catalogo.json", encoding="utf-8"))["prodotti"]
    for p in cat:
        p["_rx"] = re.compile(p["cve"], re.I)
    kev = sfruttate(q.lavoro, oggi)
    with gzip.open(scarica("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", q.lavoro / f"epss-{oggi}.csv.gz"), "rt", encoding="utf-8") as f:
        next(f)
        epss = {x["cve"]: float(x["epss"]) for x in csv.DictReader(f)}

    sorgente = q.cve or pacchetto(q.lavoro)
    interno = q.lavoro / (sorgente.name + ".cves.zip")
    if not interno.exists():
        parte = interno.with_name(interno.name + ".parte")
        with zipfile.ZipFile(sorgente) as z, z.open("cves.zip") as a, open(parte, "wb") as b:
            shutil.copyfileobj(a, b, 1 << 22)
        parte.replace(interno)
    uff = office(q.lavoro)
    di_office = {c: None for b in uff for c in b["cve"]}
    trovate = {p["id"]: [] for p in cat}
    dubbie = {p["id"]: [] for p in cat}
    z = zipfile.ZipFile(interno)
    for nome in z.namelist():
        m = re.search(r"CVE-(\d{4})-\d+\.json$", nome)
        if not m or int(m.group(1)) < 2018:
            continue
        grezzo = z.read(nome)
        r = json.loads(grezzo)
        if r["cveMetadata"].get("state") != "PUBLISHED":
            continue
        cna = r["containers"]["cna"]
        if r["cveMetadata"]["cveId"] in di_office:
            di_office[r["cveMetadata"]["cveId"]] = punteggio(r)
        # I record contestati dal produttore non si usano.
        if "disputed" in (cna.get("tags") or []):
            continue
        affs = [a for x in [cna] + r["containers"].get("adp", []) for a in x.get("affected", [])]
        chiavi = {f"{a.get('vendor') or ''}/{a.get('product') or a.get('packageName') or ''}".lower() for a in affs}
        data = (r["cveMetadata"].get("datePublished") or "")[:10]
        for p in cat:
            if data < p.get("dal", "") or not any(p["_rx"].search(k) for k in chiavi):
                continue
            cve = r["cveMetadata"]["cveId"]
            titolo = (cna.get("title") or "").strip()
            descr = next((x["value"] for x in cna.get("descriptions", []) if x.get("lang", "").startswith("en")), "").strip()
            sue = [a for a in affs if p["_rx"].search(f"{a.get('vendor') or ''}/{a.get('product') or a.get('packageName') or ''}".lower())]
            if p.get("filtro") == "nvidia":
                inter, dub = nvidia(r, sue), 0
                if not inter:
                    continue
            else:
                inter, dub = [], 0
                sue = [a for a in sue if riguarda_windows(a, titolo, descr)]
                # La voce del produttore vale più di quella aggiunta da altri allo stesso record.
                del_cna = [a for a in sue if a in cna.get("affected", [])]
                for a in del_cna or sue:
                    i, n = intervalli(a)
                    inter += i
                    dub += n
                if p.get("filtro") == "runtime":
                    inter = [filtro_ramo(x) for x in inter if filtro_runtime(x)]
                if p.get("filtro") == "ramo":
                    inter = [filtro_ramo(x) for x in inter]
                if p.get("filtro") == "chromium":
                    # Chi usa il motore di Chrome ne segue solo il primo numero di versione.
                    inter = [(da[:1], a[:1], False) for da, a, _ in inter]
            if not inter:
                if dub:
                    dubbie[p["id"]].append((data, cve, [str(v.get("version"))[:60] for a in sue for v in a.get("versions") or []][:3]))
                continue
            punti, att = punteggio(r)
            corto = re.sub(r"\s+", " ", titolo or descr)
            trovate[p["id"]].append({
                "cve": cve, "data": data, "punti": punti, "sfruttata": att or cve in kev, "epss": epss.get(cve, 0.0),
                "titolo": corto if len(corto) <= 140 else corto[:140].rsplit(" ", 1)[0] + "...", "inter": sorted(set(inter)),
            })

    prodotti = []
    for p in cat:
        gruppi = {}
        for v in trovate[p["id"]]:
            gruppi.setdefault(tuple(v["inter"]), []).append(v)
        uscita = []
        for inter, voci in gruppi.items():
            voci.sort(key=lambda v: (v["sfruttata"], v["punti"], v["epss"]), reverse=True)
            uscita.append({
                "i": [[testo(da), testo(a), int(inc)] for da, a, inc in inter],
                "cve": [v["cve"][4:] for v in voci],
                "sfruttate": sum(v["sfruttata"] for v in voci),
                "punti": max(v["punti"] for v in voci),
                "epss": round(max(v["epss"] for v in voci), 3),
                "titolo": voci[0]["titolo"],
                "data": max(v["data"] for v in voci),
            })
        uscita.sort(key=lambda g: g["data"], reverse=True)
        voce = {k: v for k, v in p.items() if k not in ("cve", "filtro", "_rx", "dal", "eol", "sito")} | {"gruppi": uscita}
        if p.get("eol"):
            # L'ultima versione uscita: una correzione annunciata per una versione futura non si può installare.
            cicli = json.load(open(scarica(f"https://endoflife.date/api/{p['eol']}.json", q.lavoro / f"eol-{p['eol']}-{oggi}.json"), encoding="utf-8"))
            voce["ultima"] = testo(max(filter(None, (ver(c.get("latest") or "") for c in cicli))))
        # Vulnerabilità dell'ultimo anno di cui le fonti non dicono le versioni colpite.
        un_anno_fa = str(dt.date.fromisoformat(oggi) - dt.timedelta(365))
        if n := len({d[1] for d in dubbie[p["id"]] if d[0] > un_anno_fa}):
            voce["dubbie"] = n
        prodotti.append(voce)
        print(f"{p['id']:20} CVE {len(trovate[p['id']]):5}  gruppi {len(uscita):4}  non interpretabili {len(dubbie[p['id']]):4}")
        # Le più recenti si guardano a mano: il loro prodotto può sembrare a posto senza esserlo.
        for d in sorted(dubbie[p["id"]])[-3:]:
            print("   ", *d)
    for b in uff:
        v = [(c, di_office[c]) for c in b.pop("cve")]
        b["cve"] = len(v)
        b["sfruttate"] = sorted(c for c, x in v if c in kev or (x and x[1]))
        b["massimo"] = max([x[0] for _, x in v if x] or [0])
    esito = {"data": oggi, "prodotti": prodotti, "windows": windows(q.lavoro), "office": uff}
    q.uscita.write_text(json.dumps(esito, ensure_ascii=False, separators=(",", ":")), encoding="utf-8", newline="")
    print(q.uscita, q.uscita.stat().st_size >> 10, "KB; gzip", len(gzip.compress(q.uscita.read_bytes())) >> 10, "KB")


if __name__ == "__main__":
    main()
