# Elenco delle vulnerabilità di Sicurbyte

Sicurbyte è un'app gratuita per Windows che confronta i programmi installati con le vulnerabilità pubbliche. La sua pagina è https://fortibyte.it/sicurbyte.

In questo repository ci sono l'elenco delle vulnerabilità che l'app scarica e l'annuncio della sua ultima versione. L'elenco si aggiorna ogni giorno da fonti pubbliche. Il confronto con i programmi installati avviene sul computer di chi usa l'app.

| File | Contenuto |
|---|---|
| `vulnerabilita.json` | L'elenco che Sicurbyte scarica |
| `aggiornamento.json` | L'annuncio firmato dell'ultima versione di Sicurbyte |
| `catalogo.json` | I programmi che Sicurbyte riconosce |
| `archivio.py` | Costruisce l'elenco dalle fonti pubbliche |
| `controlla.py` | Confronta l'elenco nuovo con quello pubblicato e lo ferma se è incompleto |

L'elenco non copre tutti i programmi e può contenere errori. Le fonti e le loro condizioni d'uso sono in [LICENZE-DATI.txt](LICENZE-DATI.txt). Gli script hanno la licenza MIT, riportata in [LICENSE](LICENSE).
