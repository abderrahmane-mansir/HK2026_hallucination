import sys; from pathlib import Path; sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"experiences/modules"))
import pandas as pd, nettoyage as N
def u(s): 
    r=N.lire_dates(pd.Series([s],dtype="string"))[0]; return None if pd.isna(r) else r.strftime("%Y-%m-%dT%H:%M:%S")
def test_heure_locale_avant_apres_changement():
    assert u("28/03/2026 12:00:00")=="2026-03-28T11:00:00"; assert u("29/03/2026 01:59:59")=="2026-03-29T00:59:59"
    assert u("29/03/2026 03:00:00")=="2026-03-29T01:00:00"; assert u("30/03/2026 12:00:00")=="2026-03-30T10:00:00"
def test_autres_formats():
    assert u("1774224090965")=="2026-03-23T00:01:30"; assert u("2026-03-20 00:01:21.734+00:00")=="2026-03-20T00:01:21"
    assert u("2026-03-20T00:01:21.734Z")=="2026-03-20T00:01:21"
    for s in ("","N/A","0000-00-00 00:00:00","1970-01-01T00:00:00Z"): assert u(s) is None
def test_ip():
    v=N.lire_ip(pd.Series(["62.173.182.117"," 062.173.182.117","::ffff:62.173.182.117 ","62.173.182.117:80","999.999.1.1","-","unknown","",None]))
    assert v.iloc[:4].nunique()==1 and (v.iloc[4:]==-1).all()
def test_nombres():
    v=N.lire_nombre(pd.Series(["15 320","15,320","1.2 kB","512 B","1 234 567","NaN","","-1","2.5 MB",None]))
    assert v.iloc[:5].tolist()==[15320,15320,1200,512,1234567] and v.iloc[5:7].isna().all() and v[7]==-1 and v[8]==2.5e6 and pd.isna(v[9])
