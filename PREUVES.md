# Preuves — équipe hallucination

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - Lecture de /health sur la version déployée. Les quatre dépendances sont healthy.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - GET Grafana /api/health et /api/search sans en-têtes privés, état ok et huit tableaux provisionnés.
- [ ] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [x] les tests de `api/tests` passent
  - python -m pytest api/tests -q, cinq tests réussis.
- [x] un lot du générateur arrive sur `/ingest/batch`
  - api/tests/check_missions.py a envoyé cinq événements et reçu 202.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - api/tests/check_mission2.py, 9/9 dont le lot valide en 202.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - Exemples 04, 07 et 08, réponses 403 signature, 429 pow et 422 clock. Paire de rejeu 05 avec horodatage actualisé et même ID renvoyé, 202 puis 409.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - api/tests/check_mission2.py, travail invalide et événement modifié ensemble, 429 pow.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - Lot synthétique signé par une seconde clé P-256, HTTP 403 key.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - Même ID après acceptation, 409. Horloge avancée puis retardée de cinq minutes, 422 clock dans les deux sens.
- [ ] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
- [ ] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
- [ ] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

## Partie 3 — Nettoyer, ranger, prouver

- [ ] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
- [ ] aucun secret des lots de test ne se retrouve en clair, nulle part
- [ ] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
- [ ] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - Laboratoire isolé, 100 requêtes avec 12 clients, 100 réponses 202. Comparaison SQL de previous_hash à lag(current_hash) dans l’ordre seq, zéro écart.
- [ ] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [ ] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - Laboratoire isolé, dernier octet de N1 changé avec nouvelle métadonnée sha256. Incident enregistré et réparation confirmée après 3,66 s.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - Le test du laboratoire a relu les octets N1, comparé la copie initiale de N2, confirmé la clôture puis revérifié la chaîne d’audit.
- [ ] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - Après docker compose start cold-n2 dans le laboratoire, le reçu N2 du lot accepté pendant la coupure est apparu après 9,67 s. File N2 vide après reprise.
- [ ] âge de la dernière vérification sous 15 s
- [ ] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - Trois retraits successifs des en-têtes du dossier de test, 403 pour chacun. Lecture du journal par le bouton View audit.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - api/tests/check_missions.py, racine et feuille calculées sur le lot initial, preuve vérifiée, résultat masqué et chaîne valide. La vérification navigateur a aussi réussi.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - Laboratoire, refus 403 avec une approbation, déchiffrement avec deux, accès journalisé. Interface testée sous Edge.
- [x] export massif refusé
  - GET /forensics/search avec limit=101, 403. Contrôle du dernier enregistrement export dans /audit/access, denied.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - Laboratoire, comparaison des trois objets avant et après destruction de la clé. Octets et preuve identiques, chaîne valide, lecture approuvée masquée. wrapped_key nul et destroyed_at renseigné.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - Laboratoire, jeton avec une seule approbation refusé. Deux approbations et jeton acceptés. Reçu consulté dans /audit/access?action=erase. Deuxième effacement sans changement.
- [ ] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
- [ ] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [ ] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
- [ ] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [ ] `README.md` complet, aucun `.env` ni clé privée dans l'archive

## Mesures complémentaires et limites

- Le laboratoire veritaslab36 utilisait des volumes distincts et un moteur Docker partagé de 3,7 Gio. Les essais de panne et de destruction de clé ont été faits sur des sujets et objets synthétiques de ce laboratoire uniquement.
- Partie 3, essai local de cinq événements le 14 décembre 2026. Les trois reçus ont été observés en 0,984 s. L'interface a affiché cinq masquages et une politique COMPLIANCE de 365 jours sur N2 et N3. Les copies et les empreintes des manifestes ont aussi été comparées directement dans le laboratoire. Huit anciens lots de la partie 2 ne possèdent pas de copie archivée.
- Partie 4, arrêt de N2 en laboratoire. Requête acceptée en 202, N2 unhealthy dans /health, copies rattrapées après redémarrage. Délai d'affichage dans Grafana non chronométré.
- Partie 6, essai de 60 secondes à six clients, charge plafonnée en vol. 186 lots de 500 acceptés en 60,86 s avec vidage des requêtes, environ 1 528 événements/s. P99 côté client environ 3,04 s. Histogramme serveur au-dessus de la cible. Les six clients n'ont pas pu fournir 15 000 événements/s. Retard de copie supérieur à 5 s sous charge. Les files sont revenues à zéro après le test. La cadence de vérification et les relectures ont ensuite été ajustées. Pas de nouveau résultat à pleine charge.
- Le validateur public en ligne a confirmé les routes /health, /storage/status, /integrity/status et les 29 noms de métriques. Les points restant à démontrer sont laissés ouverts.
