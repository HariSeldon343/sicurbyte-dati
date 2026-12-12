# Dati pubblici di Sicurbyte

Sicurbyte è un'app gratuita per Windows che confronta i programmi installati con le vulnerabilità pubbliche e avvisa se il computer si collega a un indirizzo usato negli attacchi. La sua pagina è https://fortibyte.it/sicurbyte.

In questo repository ci sono i due elenchi che l'app scarica e l'annuncio della sua ultima versione. Gli elenchi si aggiornano ogni giorno da fonti pubbliche e sono uguali per tutti. Il confronto avviene sul computer di chi usa l'app.

| File | Contenuto |
|---|---|
| `vulnerabilita.json` | L'elenco delle vulnerabilità |
| `indirizzi.txt` | L'elenco degli indirizzi usati negli attacchi |
| `aggiornamento.json` | L'annuncio firmato dell'ultima versione di Sicurbyte |
| `catalogo.json` | I programmi che Sicurbyte riconosce |
| `archivio.py` | Costruisce l'elenco delle vulnerabilità dalle fonti pubbliche |
| `controlla.py` | Confronta l'elenco nuovo delle vulnerabilità con quello pubblicato e lo ferma se è incompleto |
| `indirizzi.py` | Costruisce l'elenco degli indirizzi |

Gli elenchi non sono completi e possono contenere errori. Un indirizzo può cambiare proprietario, quindi un collegamento segnalato va chiarito prima di trarre conclusioni. Le fonti e le loro condizioni d'uso sono in [LICENZE-DATI.txt](LICENZE-DATI.txt). Gli script hanno la licenza MIT, riportata in [LICENSE](LICENSE).
