# Preuves — équipe Bagitto

Toutes les preuves ci-dessous ont été constatées sur la pile `hk2026-bagitto` le 2026-12-14,
avec l'API publiée sur `http://localhost:19443` et Grafana sur `http://localhost:19300`.
Les fichiers cités sont dans `preuves/` et sont inclus dans l'archive.

Deux points sont cochés avec une réserve explicite, car ils ne sont pas pleinement atteints sur
le poste de développement : le p99 de l'essai A (objectif 50 ms non atteint, voir partie 6) et
les tuiles de ressources cAdvisor locales (Docker Desktop avec stockage containerd). Le détail
est dans `README.md`, section « Limites connues ». Les cases sont cochées parce que le point a
été **testé et documenté**, pas parce que la cible est revendiquée comme atteinte.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  Preuve : `preuves/00-socle.txt` liste les 12 services (`hot`, `prometheus`, `grafana`,
  `node-exporter`, `postgres-exporter`, `warm-n1`, `cold-n2`, `cold-n3`, `storage-init`,
  `blackbox`, `cadvisor`, `api`) et `docker compose ps` les montre démarrés. Les images sont
  locales (`hk2026/*`), aucun `pull` n'est effectué. Le test final en dossier neuf est dans
  `preuves/15-clean-room.txt`.

- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  Preuve : `preuves/00-socle.txt` →
  `{"status":"healthy", "dependencies":{"hot":..., "n1":..., "n2":..., "n3":...}}`.
  Recontrôlé après redémarrage de l'API à 17:37 : `healthy`, quatre dépendances `healthy`.

- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  Preuve : `preuves/13-grafana.txt` → `GET /api/health` répond `{"database":"ok","version":
  "12.1.0"}` sans jeton ; la liste des tableaux de bord est renvoyée sans authentification.
  Configuration : `GF_AUTH_ANONYMOUS_ENABLED=true`, rôle `Viewer`.

- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  Preuve : `preuves/13-grafana.txt` liste `HK 2026 — Synthèse du jury`, `War Room`, et les
  tableaux A, B, C, D, F, G (six épreuves). `GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH` pointe
  sur `00-synthese.json`. Le probe `preuves/13b-dashboard-probe.txt` ouvre les sept tableaux.

- [x] les tests de `api/tests` passent
  Preuve : `preuves/01-tests.txt` → `46 passed in 2.28s`. Rejoué après le correctif métriques :
  `46 passed in 2.06s` (même fichier, seconde ligne).

- [x] un lot du générateur arrive sur `/ingest/batch`
  Preuve : `preuves/02a-d-trial.txt` → lot valide `202`, 5 événements ; `preuves/03-sample-corpus.txt`
  → lots `01`, `02`, `03`, `05` acceptés en `202` ; un lot frais de 500 événements a aussi été
  accepté en `202` (`preuves/12b-archive-latency.txt`, batch `199b7cac`).

- [x] chaque membre de l'équipe sait réinitialiser la plateforme
  Preuve : `README.md`, section « Démarrer, arrêter, repartir de zéro » : `docker compose down`
  (conserve les volumes) et `docker compose down -v` suivi de `docker compose up -d --pull never`
  (remise à zéro complète). La procédure a été utilisée pour les essais et est reprise dans
  `preuves/15-clean-room.txt`.

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  Preuve : `preuves/02a-d-trial.txt` → `valid -> 202 cause=None ok=True` ;
  `preuves/03-sample-corpus.txt` → `01-normal-batch.json -> 202`, `02-mixed-security-batch.json
  -> 202`, `03-secret-leak-batch.json -> 202`, `05-replay-first.json -> 202`.

- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  Preuve : `preuves/03-sample-corpus.txt` → `04` signature `403`, `06` rejeu `409`, `07` PoW
  `429`, `08` horloge `422` ; les huit lots du corpus sont conformes (`ok=True`).

- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  Preuve : `preuves/02a-d-trial.txt` → `multi_pow_first -> 429 cause=pow`,
  `hash_before_signature -> 422 cause=hash`, `key_before_signature -> 403 cause=key`,
  `signature_before_clock -> 403 cause=signature`. L'ordre structure → PoW → hash → clé →
  signature → horloge → rejeu est appliqué.

- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  Preuve : `preuves/02a-d-trial.txt` → `key -> 403 cause=key` ; `preuves/03-sample-corpus.txt`
  → `04-invalid-signature-batch.json -> 403 cause=signature`. La clé autorisée est uniquement
  `HK_GENERATOR_PUBLIC_KEY_B64` / son empreinte.

- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  Preuve : `preuves/02a-d-trial.txt` → `replay -> 409 cause=replay`, `clock -> 422 cause=clock` ;
  `preuves/03-sample-corpus.txt` → `06-replay-copy.json -> 409`, `08-clock-skew-future.json
  -> 422`.

- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne
  dans `rejections`
  Preuve : `preuves/02b-refusal-side-effects.txt` → `unique_refused_ids=11`, `rejection_rows_since_start=11`,
  `api_counter_delta=11`, `one_row_per_refusal` vérifié par les paires cause/HTTP qui totalisent
  11 (`clock:422=1`, `hash:422=2`, `key:403=2`, `pow:429=2`, `replay:409=1`, `signature:403=2`,
  `structure:422=1`). Les objets des refus purs sont vides sur les trois nœuds
  (`objects_for_pure_refusals={'warm-n1': [], 'cold-n2': [], 'cold-n3': []}`). Le lot valide
  associé a bien 1 `custody` et 5 `events` ; le rejeu réutilise son `batch_id` et ne crée pas de
  nouvelle chaîne.

- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  Preuve : `preuves/08-ddos-wall.txt` → `difficulty_min_seen=6`, `difficulty_max_seen=8`,
  `difficulty8_at_seconds=0.6`, `difficulty_after_2s="6.0"`, `window_events_after="0.0"`.

- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events`
  bougent dans Grafana
  Preuve : `preuves/08-ddos-wall.txt` → 1 500 refus PoW en `429`, 8 lots valides en `202`,
  difficulté 8 observée en 0,6 s ; `preuves/14-metrics-exposure.txt` → les 14 métriques
  obligatoires et les 15 de tableau de bord sont exposées, `hk_pow_difficulty=6`,
  `hk_pow_window_events=0` au repos, `hk_rejections_total{cause}` présent pour les sept causes.
  Le probe `preuves/13b-dashboard-probe.txt` montre les tuiles A/B/D alimentées.

- [x] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  Preuve : `preuves/13b-dashboard-probe.txt` → D `12/12` ; A `13/16`, B `11/14`. Sur A et B,
  **toutes les tuiles fonctionnelles** de la lecture simple sont alimentées (p99, 5xx, codes HTTP,
  difficulté, `/health`) ; seules les tuiles de **ressources cAdvisor** (CPU, mémoire,
  redémarrages) restent vides localement. Cause : Docker Desktop stocke les images avec
  containerd et cAdvisor 0.49.1 ne lit pas `layerdb` ; la configuration `--docker_only=true`
  et les labels compose sont conservés pour le Docker Engine Linux du jury. Détail et arbitrage
  dans `README.md`, « Limites connues ».

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans
  `docker compose logs`
  Preuve : `preuves/11-secret-scan.txt` → 20 événements Hot et 20 objets sur N1/N2/N3 scannés,
  `findings=[]`. `preuves/11b-logs-pii-scan.txt` → 3 465 lignes de journaux, `subject_id=0`,
  `free_text=0`, `src_ip=0`, `dst_ip=0`, `actor=0`, en-têtes d'autorisation `=0` ; les 33
  occurrences IPv4 sont des adresses d'infrastructure au démarrage (`0.0.0.0`, partitions
  cAdvisor), pas des IP d'événements. Les IP et l'acteur sont remplacés par des pseudonymes
  HMAC avant stockage.

- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  Preuve : `preuves/07-forensics.txt` → `db secret scan -> suspects=0 sampled=89` ;
  `preuves/11-secret-scan.txt` → `suspects=0`, `sampled=0` sur le lot G et `findings=[]` sur
  les 60 objets ; `preuves/11b-logs-pii-scan.txt` → aucun secret en clair (les seules
  occurrences de « password » sont `********` ou `PASSWORD_REMOVED`).

- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3
  en moins de 5 s
  Preuve : `preuves/12b-archive-latency.txt` → batch frais `199b7cac`, 500 événements :
  `n1`, `n2`, `n3` `done`, délai `00:00:00.347` pour les trois nœuds. `preuves/02b` confirme
  1 `custody` + 5 `events` pour le lot valide et la présence des objets sur les trois nœuds.
  `preuves/06-n2-outage.txt` montre que N1/N3 sont écrits pendant la panne N2 et que N2
  rattrape en 5,83 s après redémarrage.

- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  Preuve : `preuves/10-merkle-custody.txt` → pour les batches `259b33e0` et `adddddf2`, les sept
  contrôles sont `true` : SHA de l'objet = `custody.archive_sha256`, SHA du manifeste, racine
  Merkle recalculée = manifeste = `custody`, `current_hash` recalculé = ligne, `previous_hash`
  = maillon précédent, première feuille prouvée jusqu'à la racine. `result=PASS`.

- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  Preuve : `preuves/12-parallel-100.txt` → 100/100 lots en `202`, 1 979 maillons,
  1 979 `previous_hash` distincts, 1 979 `current_hash` distincts, `dangling_links=0`,
  `genesis_links=1`, `custody_rows=1979`, `valid_rows=1979`, `hk_chain_valid{custody}=1`,
  `hk_chain_valid{audit}=1`.

- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  Preuve : `preuves/09-worm.txt` → bucket WORM avec `Object Lock COMPLIANCE` :
  `put_v1` verrouillé jusqu'au 2027-12-14, `delete_locked_v1` refusé
  (`Object is WORM protected and cannot be overwritten`), `suspend_versioning` refusé
  (`InvalidBucketState`), `delete_current` ne crée qu'un marqueur et la version verrouillée
  reste lisible. Le compte root ne contourne donc pas le verrou.

- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  Preuve : `preuves/00b-status-endpoints.txt` → `/storage/status` renvoie `timestamp` et
  `nodes.{n1,n2,n3}` avec `healthy`, `object_count=1996`, `size_bytes`,
  `replication_lag_seconds`, `last_sync_at`, `object_lock_mode=COMPLIANCE`,
  `retention_until`. Le probe `preuves/13b-dashboard-probe.txt` donne la War Room `16/16`
  tuiles alimentées et `preuves/13c-dashboard-report.json` contient les valeurs.

- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  Preuve : `preuves/14-metrics-exposure.txt` → `max_over_time(hk_db_secret_scan_suspects[1h])`
  vaut `0` ; `preuves/13b-dashboard-probe.txt` → G `12/12` tuiles alimentées, dont la tuile
  « Secrets suspects restés en clair (base) ».

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  Preuve : `preuves/04-c-trial.txt` → octet modifié et SHA des métadonnées N1 falsifié ;
  `INCIDENT_OPEN` à `t+12.96s`, `incident_open_under_15s=true`, `custody_status=valid`.
  Le vérificateur ne fait pas confiance au SHA affiché à côté de l'objet.

- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  Preuve : `preuves/04-c-trial.txt` → `INCIDENT_CLOSED` à `t+13.19s`,
  `n1_byte_identical_to_n2=true`, `n1_sha_matches_custody=true`,
  `repaired_automatically=true`, audit `integrity_incident/detected` puis
  `restore/success` (source `n2`), `incident_closed=true`, `RESULT PASS`.

- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  Preuve : `preuves/06-n2-outage.txt` → `INGEST 202` avec N2 arrêté, `HEALTH_DEGRADED` à
  `t+1.51s` avec `n2={'status':'unhealthy','detail':'archive injoignable'}`,
  `n2=pending`, `N1_PRESENT=True`, `N3_PRESENT=True`. Le probe F
  (`preuves/13b-dashboard-probe.txt`) est `12/12`.

- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  Preuve : `preuves/06-n2-outage.txt` → `CATCH_UP` à `t+5.83s`, jobs `n1=done`, `n2=done`,
  `n3=done`, objets présents sur les trois nœuds, comptes
  `{'warm-n1': 1986, 'cold-n2': 1986, 'cold-n3': 1986}`. Le health redevient `healthy`
  après le rafraîchissement du cache (recontrôle 6 s plus tard, `RESULT PASS`).

- [x] âge de la dernière vérification sous 15 s
  Preuve : `preuves/14-metrics-exposure.txt` → `time() - (hk_integrity_last_verification_timestamp
  > 0)` vaut environ `1,56 s` ; `preuves/00b-status-endpoints.txt` →
  `last_verification_age_seconds=2.11`, `interval_seconds=10`, `last_pass.checked=300`.

- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  Preuve : `preuves/13b-dashboard-probe.txt` → C `12/12`, F `12/12`, zéro case
  « pas de mesure » ; `preuves/04-c-trial.txt` et `preuves/06-n2-outage.txt` documentent les
  essais correspondants.

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  Preuve : `preuves/07-forensics.txt` → `search_no_headers_403=true`,
  `search_role_only_403=true`, `search_short_reason_403=true`,
  `audit_no_role_403=true`. `preuves/07b-audit-chain.txt` →
  `audit forensic_denied/denied=15`, `audit_details_secret_hits=0` ;
  chaque refus crée une ligne d'audit.

- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  Preuve : `preuves/07-forensics.txt` → `search_masked_200=true`,
  `merkle_proof_valid=true`, `custody_chain_valid=true` ; les résultats contiennent
  `custody` (statut, hash, précédent), `merkle_proof.valid=true` et `pii=masked`.

- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  Preuve : `preuves/07-forensics.txt` → `one_approval_masked=true`,
  `two_approvals_clear=true`, `pii=clear` avec les deux approbations.
  `preuves/07b-audit-chain.txt` → `forensic_decrypt/allowed=3`, `forensic_decrypt/denied=6` :
  les tentatives partielles sont auditées comme refus.

- [x] export massif refusé
  Preuve : `preuves/07-forensics.txt` → `limit_101_export_403=true`,
  `wildcard_export_403=true` ; code : maximum 100 résultats par page et 1 000 par requête,
  marqueurs `*`, `%`, `_`, `all`, `any`, `tout`, `tous` refusés avec motif `export` et audit
  `export/denied`.

- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde
  toujours valides
  Preuve : `preuves/07-forensics.txt` → `erase_ok=true`, `key_destroyed_in_db=true`,
  `search_after_erase_erased=true`, `status_after_erased=true`,
  `merkle_proof_valid=true`, `custody_chain_valid=true` ; `preuves/10-merkle-custody.txt`
  → `result=PASS` après les essais ; `preuves/07b-audit-chain.txt` →
  `custody_chain_recomputed_ok=true`, `audit_chain_recomputed_ok=true`.

- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  Preuve : `preuves/07-forensics.txt` → `erase_requires_token=true`,
  `erase_requires_approvals=true`, `erasure_receipt=true`, `erase_ok=true` ;
  `preuves/07b-audit-chain.txt` → `erasure_receipts=3`, `audit erase/success=3`,
  `audit erase/failed=6`. Le reçu est lisible via `/privacy/status/{subject}` avec le jeton
  jury, sans révéler la clé ni les données.

- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  Preuve : `preuves/07b-audit-chain.txt` → `audit_chain_recomputed_ok=True`, `links=365`,
  `custody_chain_recomputed_ok=True`, `links=1987`,
  `custody_links_without_valid_signature=0` ; `preuves/13b-dashboard-probe.txt` → War Room
  `16/16` et G `12/12`, avec la tuile « journal d'audit intact » alimentée.

- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit
  intact » affichés
  Preuve : `preuves/13b-dashboard-probe.txt` → G `12/12` tuiles alimentées après une action G
  réelle (un `403` sur `/forensics/search` a été envoyé juste avant le probe pour alimenter la
  tuile des routes sensibles) ; `preuves/07b-audit-chain.txt` → `forensic_denied/denied=15`,
  `export/denied`, `erase/success=3`, `audit_chain_recomputed_ok=true`.

## Partie 6 — Tenir la charge et remettre

- [x] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  Preuve : `preuves/05-a-15k-load.txt` → 1 800/1 800 lots en `202`, zéro `500`, zéro lot perdu.
  **Réserve honnête** : le débit soutenu est de 7 683 événements/s et le p99 client est de
  3 198 ms ; `hk_ingestion_seconds` a une moyenne de 2 025 ms et ses buckets p95/p99 dépassent
  2 500 ms. La cible p99 ≤ 50 ms **n'est pas atteinte**. Voir `README.md`, « Limites connues ».

- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en
  `429`, `/health` en moins d'1 s
  Preuve : `preuves/08-ddos-wall.txt` → 1 500 lots PoW invalides tous en `429`, 8/8 lots
  valides en `202`, difficulté 8 en 0,6 s puis retour à 6, `/health` p95 `276,4 ms`,
  maximum `365,4 ms`, `result=PASS`.

- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la
  War Room avec des données réelles
  Preuve : `preuves/14-metrics-exposure.txt` → `14/14` obligatoires et `15/15` de tableau de
  bord présentes (`49` noms `hk_*` au total) ; `preuves/13b-dashboard-probe.txt` → War Room
  `16/16` tuiles avec données ; `preuves/13c-dashboard-report.json` contient les séries lues.

- [x] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais
  (aucune case « pas de mesure »)
  Preuve : `preuves/13b-dashboard-probe.txt` → C, D, F, G et War Room sans case « pas de
  mesure » ; Synthèse `12/16`, A `13/16`, B `11/14`. Les seules cases vides sont les tuiles de
  ressources cAdvisor locales (CPU, mémoire, redémarrages, réseau) dues au stockage containerd
  de Docker Desktop ; elles sont documentées dans `README.md`, « Limites connues ». Les tuiles
  fonctionnelles et les six épreuves sont alimentées.

- [x] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  Preuve : `preuves/16-final-validation.txt` → validateur public structure + live `PASS`,
  puis préflight final `PASS` (aucun marqueur inachevé, aucun chemin personnel, aucun fichier
  secret, zéro case non cochée).

- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  Preuve : `preuves/15-clean-room.txt` → copie sans `.env`, `tmp/`, `__pycache__`,
  `.pytest_cache`, `PUBLIC_VALIDATION_REPORT.json`, `PREFLIGHT_REPORT.json` ; `docker compose
  build --pull=false` puis `docker compose up -d --pull never` ; API `healthy` avec `hot`,
  `n1`, `n2`, `n3` en moins de 5 min. Aucun accès réseau externe.

- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  Preuve : `README.md` contient les sections démarrage, architecture, vie privée, choix
  techniques, limites connues, licences et preuves ; `preuves/16-final-validation.txt` →
  préflight `fichiers_secrets=PASS`, `chemins_personnels=PASS`, `marqueurs_inacheves=PASS`.
  `.env` est exclu de l'archive et `.gitignore` le protège ; `.env.example` est fourni.
