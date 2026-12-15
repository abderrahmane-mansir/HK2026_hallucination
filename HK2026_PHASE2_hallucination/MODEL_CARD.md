# Fiche modèle : équipe « hallucination »

## 0. Nettoyage des données

Une seule fonction, `nettoyer`, sert à `train.py` et à `predict.py`. Règle : corriger si l'écriture d'origine est certaine, sinon marquer manquant, jamais deviner. Les défauts sont comptés après fusion des doublons.

| Défaut | Collecteurs | Train / test_public | Traitement |
|---|---|---|---|
| Doublons d'`event_id` | tous | 171 360 / 36 861 | une ligne gardée ; date reprise de la copie si elle manque |
| Dates perdues | tous | 20 510 / 4 458 | manquant ; l'événement reste noté, sans ses fenêtres de temps |
| Dates en heure locale | legacy-syslog | 907 914 / 195 158 | Europe/Paris vers UTC, heure d'été comprise |
| Adresses réécrites (`::ffff:`, port, espaces, zéros) | tous | 539 722 / 116 654 | ramenées à la même adresse |
| Adresses invalides (dont `0.0.0.0`) | tous | 27 240 / 5 874 | manquant |
| Tailles HTTP invalides | vector-web, legacy-syslog | 59 531 / 12 634 | unités lues (`kB`, `1,234`) ; négatif ou saturé : manquant |

- **Ancien schéma (7 premiers jours)** : `client_ip`, `host` et `ua` renommés, collecteur absent noté comme tel. Les durées de `pg-audit` passent de secondes en millisecondes.
- **Étiquettes** : orthographes unifiées, 3 614 contradictions trouvées. La campagne tranche si elle est renseignée ; 3 330 étiquettes restées ambiguës sont écartées. La règle `attaques_oubliees()` de `train.py` repère les attaques probablement oubliées. Nous gardons les étiquettes d’origine. Nous excluons ces événements de l’entraînement. Le modèle ne les apprend ni comme attaques ni comme trafic légitime. Voir la partie 3.

## 1. Ce que fait le modèle

- `score` (0 à 1) : vraisemblance d'une attaque. `family` : une des 7 familles, `unknown` ou `benign`. `priority` : ordre de lecture du jour.
- **Usage prévu** : ordonner 250 alertes par jour pour un analyste. **À ne pas faire** : bloquer une adresse ou réinitialiser un compte sans décision humaine, ni évaluer une personne.
- Trois étages : détecteur (gradient boosting), classifieur de famille (gradient boosting), puis détecteur de nouveauté appris sur le seul trafic légitime. L'apprentissage inclut des attaques affaiblies par simulation (plus lentes, plus dispersées), pour reconnaître des variantes.

## 2. Variables utilisées (107)

Toutes décrivent un comportement et sont calculées dans le fichier d'entrée seul. Adresse et compte servent à compter, jamais comme variables.

| Variables | Colonnes | Pourquoi |
|---|---|---|
| `ip_*`, `user_*` : volumes à 5 min, 1 h, 6 h, total (`n`) | `timestamp`, `src_ip`, `user` | rafales et attaques lentes |
| `*_echecs_ssh_*`, `hote_*echec*`, `ssh_*`, `*_part_echecs_ssh` | `auth_method`, `auth_result`, `dst_host` | force brute, même répartie sur plusieurs adresses |
| `*_echecs_login_*`, `*_comptes_*`, `*_adresses_*`, `user_part_*` | `endpoint`, `status`, `user` | identifiants volés |
| `*_erreurs4xx_*`, `*_routes_*`, `route_rare`, `*_part_erreurs`, `client_*` | `endpoint`, `status`, `user_agent` | scan web |
| `param_*`, `*_injections_*`, `duree_vs_route`, `erreur_base`, `lignes_renvoyees`, `db_orpheline` | `param_*`, `duration_ms`, `db_*`, `rows_returned` | injection SQL |
| `rafale_*`, `route_n_5m_vs_habitude`, `route_satures_5m`, `route_err5_5m`, `route_focalisation`, `route_adresses_jour`, `site_vs_habitude` | `endpoint`, `status` | déni de service |
| `*_sensibles_*`, `*_octets_*`, `octets_*`, `route_sensible`, `route_export` | `bytes_out`, `endpoint` | exfiltration |
| `*_serveurs_ssh_*`, `hote_bastion`, `interne` | `dst_host`, `src_ip` | mouvement latéral |
| `est_*`, `statut`, `methode`, `heure`, `anonyme`, `route_login` | `source_type`, `status`, `method` | contexte |

`session_id` n'est pas utilisé. `query_template` et `db_op` servent seulement à relier une requête de base à la requête web qui la cause.

## 3. Validation

Apprentissage du 2 au 18 mars, mesure du 19 au 22 mars avec `KIT/valider.py` : 4 jours entiers, postérieurs, jamais vus, comme le test.

| Famille | Précision moyenne | Campagnes vues | F1 | Baseline du kit (précision / campagnes) |
|---|---|---|---|---|
| brute_force | 0,888 | 100 % | 0,993 | 0,817 / 0 % |
| credential_stuffing | 0,818 | 100 % | 0,983 | 0,178 / 0 % |
| web_scan | 0,959 | 100 % | 0,992 | 0,901 / 100 % |
| sqli | 0,955 | 100 % | 0,989 | 0,736 / 57 % |
| ddos | 0,887 | 100 % | 0,986 | 0,183 / 0 % |
| exfiltration | 0,843 | 100 % | 0,987 | 0,085 / 0 % |
| lateral_movement | 0,439 | 100 % | 0,994 | 0,004 / 0 % |
| **moyenne** | **0,827** | **100 %** (30 sur 30) | **0,989** | **0,415 / 32 %** |

**Le chiffre à retenir est la précision moyenne officielle de 0,827.**

### Mesure complémentaire, étiquettes nettoyées (non officielle)

Nous avons repris les mêmes prédictions du 19 au 22 mars 2026 avec `KIT/valider.py`. Le modèle et ses scores restent identiques. Seules les étiquettes retenues pour le calcul changent.

Les étiquettes de validation contiennent des erreurs. Le kit recommande de les nettoyer. D’après `SUJET.md`, le jury utilise des étiquettes propres.

La règle `attaques_oubliees()` de `train.py` repère les événements classés `benign` qui proviennent de l’adresse d’une campagne étiquetée pendant cette campagne. Elle repère aussi les requêtes de base de données causées par une attaque. Elle ne consulte jamais les scores du modèle. Sur 316 événements signalés, 314 portaient l’étiquette `benign` dans les données de validation. Nous avons retiré ces 314 événements du second calcul, sans les reclasser.

| Famille | AP officielle | AP nettoyée (non officielle) | F1 officiel | F1 nettoyé (non officiel) |
|---|---:|---:|---:|---:|
| brute_force | 0,888 | 0,999 | 0,993 | 0,999 |
| credential_stuffing | 0,818 | 0,996 | 0,983 | 0,990 |
| web_scan | 0,959 | 1,000 | 0,992 | 1,000 |
| sqli | 0,955 | 0,998 | 0,989 | 0,998 |
| ddos | 0,887 | 0,992 | 0,986 | 0,992 |
| exfiltration | 0,843 | 1,000 | 0,987 | 0,989 |
| lateral_movement | 0,439 | 0,973 | 0,994 | 1,000 |
| **Moyenne** | **0,827** | **0,994** | **0,989** | **0,995** |

AP signifie « précision moyenne ». Les valeurs sont arrondies à trois décimales. Ainsi, 0,9998 s’affiche 1,000. Dans les deux mesures, les 250 alertes quotidiennes couvrent les 30 campagnes sur 30 (100 %).

- **Les deux plus faibles** en précision moyenne officielle sont `lateral_movement` (0,439) et `credential_stuffing` (0,818). La mesure complémentaire non officielle donne respectivement 0,973 et 0,996. La moyenne non officielle atteint 0,994.
- **Mouvement latéral.** Le modèle attribue la bonne famille aux 153 événements uniques étiquetés. Leur score minimal est de 0,989. Les alertes couvrent les 7 campagnes sur 7. Parmi les événements étiquetés `benign`, 326 atteignent au moins ce score. Le modèle en classe 324 dans une autre catégorie que le mouvement latéral. La règle en signale 290 sur les 326.
- **Limite.** Avec seulement 153 événements, quelques erreurs suffisent à faire varier la précision moyenne. Un essai interne antérieur, avec un autre protocole et des étiquettes nettoyées, donnait 0,674 pour cette famille. Ces deux mesures sont non officielles. Le résultat du jury peut être inférieur à 0,973.

### Autres essais

- **Alternatives écartées.** Modèle sans attaques simulées : 0,380 de précision sur des attaques affaiblies, contre 0,977 avec (0,704 contre 0,982 sur un autre bloc de jours). Isolation Forest pour l'inconnu : 25 campagnes cachées vues sur 69, contre 51 pour notre détecteur de nouveauté.

## 4. Pas de fuite

1. **Étiquettes** : concerné. `label`, `family` et `campaign_id` sont lues par `train.py` seulement ; la liste des 107 colonnes est dans `model.joblib` (clé `colonnes`).
2. **Historique sur les mêmes jours** : évité. Aucun historique d'adresses ou de comptes n'est enregistré dans le modèle.
3. **Fenêtres différentes** : concerné. Les jeux d'apprentissage sont construits par blocs de 1 ou 4 jours, comme les fichiers de test.
4. **Validation aléatoire** : évitée. Écart mesuré ci-dessous.
5. **Identifiants** : `event_id` départage seulement les égalités de priorité. Ni `session_id` ni l'ordre des lignes n'entrent dans les variables.

| Expérience (mesure interne, étiquettes nettoyées) | Précision moyenne |
|---|---|
| découpage temporel | 0,950 |
| découpage aléatoire | 0,974 (écart 0,024) |

## 5. Priorité, explications et inconnu

- **Priorité** : les alertes sont regroupées par attaque présumée (adresse, serveur, page ou compte selon la famille). Les 5 meilleures de chaque attaque passent d'abord, puis les 5 suivantes ; une attaque bruyante ne vide donc pas le budget.
- **Explications** : parmi les variables utiles à la famille, les 3 qui s'écartent le plus de l'habitude, avec leur valeur et la plage habituelle. Recomptage indépendant : 148 faits exacts sur 148.
- **Inconnu** : un événement jugé normal, mais plus surprenant que 99,9 % du trafic légitime sur 3 thèmes cumulés, devient `unknown`. Au plus 50 places en tête par jour. Test en cachant une famille à la fois : 51 campagnes vues sur 69, contre 16 sans cet étage. Coût : environ 16 % d'événements légitimes dans les 250 alertes, contre 3 %.

## 6. Tableaux de décision

| Tableau | Décision proposée si… | Pourquoi ces seuils |
|---|---|---|
| D1 | réserve dès 0,2 % de dates ou d'adresses perdues ou 0,5 % de tailles ; quarantaine dès 5 % ou 10 % | habitude : 0,29 %, 0,41 %, 1,10 %. La réserve signale un défaut connu ; la quarantaine, 9 à 17 fois l'habitude, une panne |
| D2 | surveillance si une famille est sous 0,70 ou à 5 fois son volume habituel ; pas seul si la moyenne est sous 0,50 ou le total à 3 fois l'habitude | sous 0,50, environ une alerte sur deux serait fausse |
| D3 | inconnu d'abord s'il en reste, sinon par priorité | aucune procédure n'existe pour un cas inconnu |
| D4 | déployer si tout est sous 90 % des limites du sujet et au moins 90 % des campagnes vues | 10 % de marge pour une machine plus lente |

## 7. Ressources et limites

- Mesuré à 4 processeurs, 8 Gio, sans réseau : entraînement 664 s, prédiction 83 s, mémoire au plus 6 915 Mo. Deux entraînements donnent le même fichier modèle, octet pour octet.
- **Limites** : une famille inédite proche du mouvement latéral est mal vue (4 campagnes sur 14). Une panne de serveur peut ressembler à un déni de service (19 mars, 15 h à 15 h 22 UTC, environ 130 événements). Le seuil `unknown` a été choisi sur les jours où il est mesuré.
- **Risques pour les personnes** : un employé au comportement rare peut être signalé à tort. D'où une décision humaine, motivée et enregistrée, et une console sans nom ni adresse.
- Outils d'assistance : voir `README.md`.
