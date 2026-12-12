"""Costruisce l'elenco degli indirizzi usati negli attacchi che Sicurbyte riconosce.

La fonte è IPsum, https://github.com/stamparm/ipsum, aggiornata ogni giorno. Si prendono gli
indirizzi che compaiono in almeno cinque elenchi pubblici. Solo libreria standard.

    python indirizzi.py USCITA.txt
"""
import ipaddress, pathlib, sys, urllib.request

FONTE = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt"


def scegli(testo):
    """Gli indirizzi pubblici dell'elenco, in ordine. Un elenco fuori misura non è utilizzabile."""
    indirizzi = {ipaddress.ip_address(r.strip()) for r in testo.splitlines() if r.strip() and not r.startswith("#")}
    pubblici = sorted((x for x in indirizzi if x.is_global), key=lambda x: (x.version, x))
    if not 500 <= len(pubblici) <= 20000:
        raise ValueError(f"l'elenco ha {len(pubblici)} indirizzi")
    return pubblici


if __name__ == "__main__":
    with urllib.request.urlopen(FONTE, timeout=60) as r:
        pubblici = scegli(r.read().decode())
    pathlib.Path(sys.argv[1]).write_text("".join(f"{x}\n" for x in pubblici), encoding="ascii", newline="\n")
    print(len(pubblici), "indirizzi")
