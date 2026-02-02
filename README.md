# pyvault

Lokális, Pythonos "vault" (mini jelszókezelő), amely *mindent* titkosítva tárol:
- site / szolgáltatás (pl. gmail.com)
- felhasználónév
- jelszó
- URL
- jegyzetek
- tagek
- created_at / updated_at

**Kriptó:**
- Kulcsszármaztatás: **Argon2id**
- Titkosítás + integritás: **AES-256-GCM (AEAD)**
- Minden rekord külön-külön AEAD-del titkosítva
- AAD köti a rekordot a vault-hoz és az ID-hoz (record-swap elleni védelem)

> Megjegyzés: ez egy erős, portfólió/projekt jellegű vault. "Production" szinten tipikusan KDBX/KeePass jellegű, auditált ökoszisztémát szokás választani.

## Telepítés

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -U pip
pip install -e .
```

## Alap használat

```bash
pyvault init vault.json
pyvault add vault.json --site "gmail.com" --username "user@gmail.com" --generate --length 24 --tags "mail,personal"
pyvault list vault.json
pyvault get vault.json --query gmail --copy
pyvault update vault.json --entry-id <ID> --generate --length 28
pyvault delete vault.json --entry-id <ID>
pyvault rekey vault.json
```

## Biztonsági tippek

- Használj hosszú passphrase-t mesterjelszónak.
- Tartsd titkosított lemezen a vault fájlt (BitLocker/FileVault/LUKS).
- Backuplj, de titkosított helyre.
- Ne exportálj plaintextet, hacsak tényleg muszáj.


## Vizuális felület (Streamlit)

```bash
pip install streamlit
streamlit run streamlit_app.py
```
