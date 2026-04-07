# Controllo di Gestione — CDG Platform

Applicazione web per il controllo di gestione con calcolo EBITDA per linee di ricavo.

## Credenziali iniziali
- Username: `admin`
- Password: `admin123`

⚠️ **Cambia la password admin appena entri!**

## Deploy su Railway

1. Carica questa cartella su GitHub
2. Vai su railway.app e crea un nuovo progetto da GitHub
3. Aggiungi un database PostgreSQL dal pannello Railway
4. Railway imposta automaticamente la variabile `DATABASE_URL`
5. L'app si avvia automaticamente

## Struttura file
- `main.py` — backend FastAPI
- `index.html` — frontend (interfaccia utente)
- `requirements.txt` — dipendenze Python
- `Procfile` — istruzioni avvio per Railway
