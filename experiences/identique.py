import sys; sys.path.insert(0,"experiences/modules"); import pandas as pd,numpy as np,variables as V,psutil,threading,time
x=pd.concat([pd.read_parquet(f"experiences/cache/j{i:02d}.parquet") for i in (17,18,19,20)],ignore_index=True); p=psutil.Process(); b=p.memory_info().rss; pic=[b]; go=[1]
def f():
    while go: pic[0]=max(pic[0],p.memory_info().rss); time.sleep(.05)
t=threading.Thread(target=f); t.start(); X,par=V.construire(x); go.clear(); t.join(); o=pd.read_parquet("experiences/cache/X_v4F.parquet"); print("colonnes",list(o)==list(X),"identique",np.array_equal(o.to_numpy(),X.to_numpy(),equal_nan=True),"entree Mo",b//10**6,"pic Mo",pic[0]//10**6)
