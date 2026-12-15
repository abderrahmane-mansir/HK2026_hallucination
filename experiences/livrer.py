"""Archive à remettre et son empreinte SHA-256 : livraison/HK2026_PHASE2_hallucination.zip"""
import hashlib,zipfile; from pathlib import Path
R=Path(__file__).resolve().parents[1]; S=R/"HK2026_PHASE2_hallucination"; Z=R/"livraison"/(S.name+".zip"); Z.parent.mkdir(exist_ok=True)
EXCLUS={"__pycache__",".venv",".git","resultats",".env","decisions.jsonl"}
with zipfile.ZipFile(Z,"w",zipfile.ZIP_DEFLATED) as z:
    for f in sorted(S.rglob("*")):
        if f.is_file() and not EXCLUS&set(f.relative_to(S).parts): z.write(f,f.relative_to(R).as_posix()); print(f.relative_to(R).as_posix())
print(f"\n{Z}  {Z.stat().st_size/1e6:.1f} Mo\nSHA-256  {hashlib.sha256(Z.read_bytes()).hexdigest()}")
