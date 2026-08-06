# security-portal

Egyetlen Streamlit webapp (localhost), amiben külön füleken elérhető:

- 🔐 **PyVault** (jelszó vault)
- 🗒️ **Secure Notes** (titkosított tudásbázis + csatolmányok)
- 🕵️ **Secrets Scanner**
- 📄 **PDF Toolkit** (merge/split/reorder/search + export)

## Telepítés

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -U pip
pip install -e .
```

## Indítás (1x)

```bash
streamlit run portal_app.py
```

Alapból: http://localhost:8501

## Windows PowerShell: ha az Activate.ps1 tiltva van

PowerShell alapból letilthatja a venv aktiválást. Két egyszerű megoldás:

**A) Csak erre az ablakra engedélyezed (ajánlott):**
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

**B) Aktiválás nélkül is lehet futtatni (mindig működik):**
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m streamlit run portal_app.py
```

Ha korábban telepítetted a `sec-suite` csomagot globálisan, javasolt venv-ben futtatni, így nem lesz ütközés.


## Fontos: venv-es pip-et használd
Ha a `.venv\Scripts\activate` tiltva van, **NE** a globális `pip`-et futtasd, mert összeakad a korábbi `sec-suite` telepítéssel.
Használd így:
```powershell
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m streamlit run portal_app.py
```
Vagy egyszerűen: `run_portal.bat`


## UI
A `portal_app.py` tartalmaz egy modernizált (CSS) megjelenést és egy **Dashboard** fület gyors áttekintéshez.


## Portable futtatás (Python nélkül)
Nézd: `PORTABLE_WINDOWS.md`
