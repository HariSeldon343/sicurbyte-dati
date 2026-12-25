"""Costruisce l'elenco degli indirizzi usati negli attacchi che Sicurbyte riconosce.

La fonte è IPsum, https://github.com/stamparm/ipsum, aggiornata ogni giorno. Si prendono gli
indirizzi che compaiono in almeno cinque elenchi pubblici. Solo libreria standard.

    python indirizzi.py USCITA.txt
"""
import ipaddress, pathlib, sys, time, urllib.request

FONTE = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt"


def scegli(testo):
    """Gli indirizzi pubblici dell'elenco, in ordine. Un elenco fuori misura non è utilizzabile."""
    indirizzi = set()
    for riga in filter(None, map(str.strip, testo.splitlines())):
        try:
            indirizzi.add(ipaddress.ip_address(riga))
        except ValueError:
            # Fra gli indirizzi la fonte può lasciare commenti e avvisi, per esempio "[!] feed ...".
            print("Riga ignorata:", ascii(riga[:120]))
    pubblici = sorted((x for x in indirizzi if x.is_global), key=lambda x: (x.version, x))
    if not 500 <= len(pubblici) <= 20000:
        raise ValueError(f"l'elenco ha {len(pubblici)} indirizzi")
    return pubblici


def scarica():
    """Il servizio che ospita la fonte può non rispondere per qualche istante."""
    for attesa in (15, 60, 120, None):
        try:
            with urllib.request.urlopen(FONTE, timeout=60) as r:
                return r.read().decode()
        except OSError as e:
            if attesa is None:
                raise
            print(f"{e}. Nuovo tentativo fra {attesa} secondi.", flush=True)
            time.sleep(attesa)


if __name__ == "__main__":
    pubblici = scegli(scarica())
    pathlib.Path(sys.argv[1]).write_text("".join(f"{x}\n" for x in pubblici), encoding="ascii", newline="\n")
    print(len(pubblici), "indirizzi")
