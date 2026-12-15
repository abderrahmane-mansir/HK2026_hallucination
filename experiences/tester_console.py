"""Tests de la console : enregistrement, refus, échappement, chaîne du journal, autre dossier de résultats, fichiers absents."""
import subprocess,sys,os,json,time,tempfile,urllib.request as U,urllib.parse as Q,urllib.error,shutil; from pathlib import Path
R=Path(__file__).resolve().parents[1]; A=R/"HK2026_PHASE2_hallucination"; T=Path(tempfile.mkdtemp()); P=8092; B=f"http://127.0.0.1:{P}"
class NR(U.HTTPRedirectHandler):
    def redirect_request(s,*a): return None
op=U.build_opener(NR)
def req(u,d=None,h={}):
    try: r=op.open(U.Request(B+u,data=Q.urlencode(d).encode() if d else None,headers=h)); return r.status,r.read().decode(),r.headers
    except urllib.error.HTTPError as e: return e.code,e.read().decode(),e.headers
def lancer(res):
    p=subprocess.Popen([sys.executable,str(A/"dashboard/admin/app.py")],env={**os.environ,"HK_RESULTATS":str(res),"HK_SOUMISSION":str(A),"HK_DECISIONS":str(T/"j/d.jsonl"),"HK_PORT":str(P),"PYTHONIOENCODING":"utf-8"},stdout=subprocess.DEVNULL)
    for _ in range(80):
        try: req("/sante"); return p
        except Exception: time.sleep(.25)
ok=lambda n,c: (print("OK  " if c else "ECHEC",n),c)[1]; tout=[]
p=lancer(R/"repetition/final/res"); al=[json.loads(l) for l in open(R/"repetition/final/res/alertes.jsonl",encoding="utf-8")]; i=al[0]["event_id"]
c,_,h=req("/decision",{"event_id":i,"decision":"valider","motif":"<script>x</script>","auteur":"Test","proposition":"p","retour":"/alertes"}); tout.append(ok("décision enregistrée et retour",c==303 and h["Location"]=="/alertes"))
c,_,h=req("/decision",{"event_id":"D1","decision":"accepter","motif":"m","auteur":"Test","retour":"//mal.example"}); tout.append(ok("retour externe ignoré",c==303 and h["Location"]=="/"))
for n,d in (("sans motif",{"event_id":i,"decision":"valider","auteur":"a"}),("alerte inexistante",{"event_id":"zz","decision":"valider","motif":"m","auteur":"a"}),("décision inventée",{"event_id":i,"decision":"effacer","motif":"m","auteur":"a"})): tout.append(ok("refus : "+n,req("/decision",d)[0]==400))
tout.append(ok("refus : autre origine",req("/decision",{"event_id":i,"decision":"valider","motif":"m","auteur":"a"},{"Origin":"http://mal.example"})[0]==403))
j=req("/journal")[1]; tout.append(ok("journal : 2 lignes, chaîne intacte, HTML échappé","Chaîne intacte : 2" in j and "<script>x" not in j)); a=req("/")[1]; tout.append(ok("accueil : D1 à D4, 999 en attente",all(f'id="D{k}"' in a for k in range(1,5)) and ">999<" in a))
x=req("/export.csv?etat=toutes"); import csv as C,io; l=list(C.reader(io.StringIO(x[1].lstrip("\ufeff")),delimiter=";")); tout.append(ok("export : 1000 alertes, 12 colonnes, téléchargement",len(l)==len(al)+1 and all(len(r)==12 for r in l) and "attachment" in x[2]["Content-Disposition"]))
req("/decision",{"event_id":al[1]["event_id"],"decision":"escalader","motif":"=1+1","auteur":"Test"}); x=req("/export.csv?etat=escalader")[1]; tout.append(ok("export : filtre et formule neutralisée","'=1+1" in x and len(x.strip().splitlines())==2))
tout.append(ok("filtres, colonnes, état vide, alerte inconnue",req("/alertes?vue=colonnes")[0]==200 and "Aucune alerte ne correspond" in req("/alertes?etat=rejeter")[1] and req("/alerte?id=zz")[0]==404 and req(f"/alerte?id={i}")[0]==200 and req("/alertes?famille=%22%3E%3Cscript%3E&jour=x&etat=y&page=999")[0]==200))
tout.append(ok("les 1000 pages d'alerte s'affichent",all(req("/alerte?"+Q.urlencode({"id":a["event_id"]}))[0]==200 for a in al)))
f=T/"j/d.jsonl"; L=f.read_text(encoding="utf-8"); f.write_text(L.replace("valider","rejeter"),encoding="utf-8"); tout.append(ok("modification du journal détectée","Chaîne rompue à la ligne 1" in req("/journal")[1])); f.write_text(L,encoding="utf-8")
p.kill(); p.wait(); p=lancer(R/"validation/res"); b=req("/")[1]; tout.append(ok("autre dossier : chiffres différents",a!=b and "1 188 626" in b)); p.kill(); p.wait()
v=T/"vide"; v.mkdir(); p=lancer(v); tout.append(ok("dossier vide : toutes les pages répondent",all(req(u)[0]==200 for u in ("/","/d1","/d2","/d4","/alertes","/journal")))); p.kill(); p.wait(); shutil.rmtree(T); print(sum(tout),"/",len(tout)); sys.exit(not all(tout))
