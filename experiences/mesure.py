"""Lance une commande, relève durée et pic de mémoire anonyme du conteneur (cgroup v2)."""
import subprocess,sys,time,json,threading
pic=0; fin=False
def lit():
    for l in open("/sys/fs/cgroup/memory.stat"):
        if l.startswith("anon "): return int(l.split()[1])
def suivre():
    global pic
    while not fin: pic=max(pic,lit()); time.sleep(.25)
t=threading.Thread(target=suivre); t.start(); t0=time.time(); r=subprocess.run(sys.argv[2:]); d=time.time()-t0; fin=True; t.join()
json.dump({"s":round(d,1),"memoire_mo":round(pic/1e6),"code":r.returncode},open(sys.argv[1],"w")); print("MESURE",sys.argv[1],round(d),"s",round(pic/1e6),"Mo code",r.returncode,flush=True); sys.exit(r.returncode)
