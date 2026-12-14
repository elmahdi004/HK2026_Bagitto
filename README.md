# Équipe Bagitto — Chronique de confiance

Bagitto est un pipeline de journaux **vérifiable de bout en bout** construit sur le socle HK 2026.
La passerelle API applique les sept contrôles du contrat dans l'ordre, n'écrit qu'une seule
transaction durable dans Hot, puis réplique chaque lot vers N1, N2 et N3 en arrière-plan. Un
vérificateur tournant relit N1, détecte une corruption, restaure depuis N2 et referme l'incident.
Les enquêtes forensiques sont liées à un dossier et à une justification, masquées par défaut, et
l'effacement détruit la clé de chiffrement du sujet sans toucher aux preuves WORM.

## Démarrer, arrêter, repartir de zéro

Prérequis : Docker Desktop ou Docker Engine avec Compose, et les images du kit chargées.
Aucune intervention manuelle n'est nécessaire au démarrage : les migrations 001 à 004 sont
appliquées par TimescaleDB sur un volume vide, `storage-init` crée les buckets et les verrous
WORM, puis l'API attend que Hot soit sain.

```bash
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps
curl http://localhost:19443/health
```

- API : `http://localhost:19443` (seul point d'entrée applicatif, publié sur le port 8080 du conteneur).
- Grafana : `http://localhost:19300` (lecture anonyme, Synthèse du jury par défaut).
- Prometheus, TimescaleDB et les trois MinIO ne sont **pas** publiés sur l'hôte.

Arrêt et remise à zéro :

```bash
docker compose down          # arrête les conteneurs, conserve les volumes
docker compose down -v       # efface base, archives, tableaux de bord et mesures
docker compose up -d --pull never
```

Tests et diagnostic :

```bash
python -m pytest api/tests -q                 # 46 tests, aucun accès réseau externe
docker compose logs --tail=100 api            # journaux sans PII ni secret
curl http://localhost:19443/storage/status
curl http://localhost:19443/integrity/status
```

Le fichier `.env` local n'est jamais versionné ni archivé. Le jury injecte ses propres valeurs
`HK_GENERATOR_*`, `HK_JURY_TOKEN`, `HK_APPROVAL_*`, `HK_HMAC_KEY` et `HK_MASTER_KEY` ; aucun
secret du générateur de développement n'est requis au démarrage.

## Notre architecture

Douze services, aucun service supplémentaire, seuls `gateway` (API) et `grafana` sont publiés.

1. **Chemin chaud.** L'API vérifie la taille du corps, le JSON et le schéma, puis les sept
   contrôles dans l'ordre imposé : structure `422`, preuve de travail `429`, hash `422`, clé
   `403`, signature `403`, horloge `422`, rejeu `409`. La difficulté PoW est décidée par le
   serveur avec une fenêtre glissante d'une seconde (6 bits, 8 bits au-delà de 20 000
   événements/s). Le lot accepté est minimisé, pseudonymisé, masqué, chiffré, puis écrit dans
   **une seule transaction Hot** : lignes `events`, maillon `custody`, objet en attente
   `archive_pending` et trois `replication_jobs`. Le `202` n'est renvoyé qu'après le commit ;
   aucun appel MinIO n'a lieu avant.
2. **Archivage asynchrone.** Un worker unique consomme l'outbox durable et écrit un seul objet
   `batches/<batch_id>.json` sur N1, N2 et N3. L'objet contient le lot canonique **et** son
   manifeste embarqué (feuilles Merkle, hash, chaîne), donc les trois nœuds ont exactement le
   même nombre d'objets pour l'épreuve F. Les échecs sont réessayés avec backoff ; l'outbox
   survit à un redémarrage et rattrape N2 après une panne.
3. **Intégrité.** Le vérificateur relit N1 par rotation (intervalle ≤ 10 s), compare l'octet
   attendu à `custody.archive_sha256` — jamais au SHA affiché dans les métadonnées N1 — ouvre un
   incident, restaure depuis N2, écrit une nouvelle version N1, referme l'incident et audite la
   détection puis la restauration. Les chaînes `custody` et `audit` sont sérialisées par verrou
   consultatif et contrainte d'unicité ; `hk_chain_valid` n'est publié qu'après un recalcul réel.
4. **Enquête et effacement.** Trois en-têtes (`X-HK-Role`, `X-HK-Case`, `X-HK-Reason`) sont
   exigés ; le résultat est masqué par défaut ; deux approbations constant-time déchiffrent le
   contenu ; chaque autorisation et chaque refus est audité. L'effacement détruit la clé de
   données emballée du sujet et laisse un reçu non-PII ; les preuves Merkle et les chaînes
   restent valides.
5. **Observabilité.** Les 29 métriques obligatoires et de tableau de bord sont initialisées à 0,
   puis alimentées par le chemin chaud, le worker, le vérificateur et les exporteurs. La War Room
   et les six tableaux de bord du jury sont provisionnés sans dépendance réseau.

## Nos choix de vie privée

- **Champs conservés en clair** : uniquement des pseudonymes HMAC-SHA256 (16 caractères hex)
  pour le sujet, les IP source/destination et l'acteur, le texte `action` et `free_text` après
  masquage, les métadonnées opérationnelles (type, nœud, statut, horodatage), les hashes et les
  feuilles Merkle.
- **Champs supprimés ou chiffrés** : `subject_id`, `src_ip`, `dst_ip`, `actor`, ainsi que le
  contenu original, ne sont jamais stockés en clair. Ils sont placés dans une enveloppe
  AES-256-GCM par sujet, dont la clé de données est emballée par `HK_MASTER_KEY`. Hot ne garde
  que les pseudonymes ; l'enveloppe chiffrée est dans l'objet d'archive.
- **Secrets** : un détecteur couvre mots de passe, jetons, cookies, clés PEM, JWT et clés
  d'accès. Le remplacement est irréversible (`[REDACTED:kind]`), suivi d'une seconde passe
  indépendante avec l'expression exacte du scanneur du jury. Un secret ne peut donc être stocké
  ni dans Hot, ni dans N1/N2/N3, ni dans les journaux.
- **Chiffrement par sujet** : une clé AES-256-GCM par sujet, créée à la première réception,
  emballée par la clé maîtresse. Le déchiffrement forensique recharge la clé, jamais le texte
  clair. L'effacement met `wrapped_key` à `NULL`, détruit la clé en mémoire et écrit un reçu
  `erasure_receipts` avec une référence de clé non réversible.
- **Limite d'export** : 50 résultats par défaut, 100 maximum par page, 1 000 maximum par
  requête. Les requêtes `*`, `%`, `_`, `all`, `any`, `tout` ou `tous` sont refusées comme export
  massif, avec une ligne d'audit et le motif `export`.
- **Purpose binding** : rôle `investigator`, numéro de dossier non vide et justification de 20 à
  300 caractères. Un en-tête absent ou une justification trop courte renvoie `403` et crée une
  ligne d'audit. Une seule approbation ne déchiffre rien ; deux approbations correctes
  déchiffrent et sont auditées. L'effacement exige le jeton jury et les deux approbations.
- **Rétention** : Hot 24 h, WORM 365 jours. Les objets WORM ne sont ni modifiés ni supprimés ;
  l'effacement est cryptographique, pas une suppression de preuve.

## Nos choix techniques

1. **Commit Hot puis outbox durable, plutôt que trois écritures MinIO synchrones.** Le `202`
   arrive après le commit PostgreSQL, ce qui protège la durabilité et garde le chemin chaud
   court. L'outbox et les jobs sont dans la même transaction : un redémarrage ne perd rien. Lors
   de l'essai F, l'ingestion a répondu `202` avec N2 arrêté, N2 est apparu `unhealthy` en 1,51 s,
   puis le rattrapage a terminé en 5,83 s avec des comptes d'objets égaux. L'alternative
   synchrone aurait ajouté la latence des trois PUT et fait échouer l'ingestion pendant la panne.
2. **Un seul worker uvicorn, plutôt que plusieurs processus.** La fenêtre PoW et l'état de
   chaîne sont partagés sans coordination inter-processus, et les métriques ne sont pas
   dupliquées. Mesure honnête de l'essai A à 15 000 événements/s offerts : **1 800/1 800 lots
   acceptés en `202`, zéro `500`, zéro lot légitime perdu**, mais un débit soutenu d'environ
   **7 020 à 7 683 événements/s** et un p99 d'environ **3,2 s**, donc l'objectif de 50 ms n'est
   pas atteint. Un prototype à trois workers n'a pas amélioré la latence client à 5 000
   événements/s et n'a pas été retenu.
3. **Manifeste embarqué dans un objet unique par nœud, hash attendu dans `custody`.** Les comptes
   d'objets N1/N2/N3 restent égaux pour l'épreuve F, sans second objet à répliquer. Le
   vérificateur ne fait jamais confiance au SHA affiché à côté de l'objet N1 : lors de l'essai C,
   un octet a été modifié et le SHA des métadonnées N1 a été falsifié pour correspondre ; seul
   `custody.archive_sha256` a permis la détection en 12,96 s, puis la restauration octet pour
   octet depuis N2.
4. **Sérialisation en base plutôt que verrous applicatifs.** `pg_advisory_xact_lock`,
   `UNIQUE(previous_hash)` et `UNIQUE(batch_id)` empêchent toute branche de chaîne et tout rejeu
   concurrent. Cent lots envoyés en parallèle ont produit 1 979 maillons, 1 979 `previous_hash`
   distincts, zéro lien pendant et zéro branche. Les insertions groupées `COPY` évitent 500
   allers-retours par lot.

## Limites connues

- **Performance.** L'objectif « 15 000 événements/s avec p99 ≤ 50 ms » n'est pas atteint sur le
  poste de développement : le débit soutenu observé est d'environ 7 000 à 7 700 événements/s et
  le p99 reste autour de 3 s. Tous les lots ont été acceptés (`202`), sans `500` ni perte, mais
  le temps d'enregistrement serveur et la latence client dépassent la cible. Ce point est
  documenté tel quel, sans revendication inverse.
- **Ressources locales.** Docker Desktop utilise ici le stockage d'images containerd ; cAdvisor
  0.49.1 ne lit pas les métadonnées de couche par conteneur dans ce mode. Les tuiles CPU,
  mémoire, redémarrages et réseau de cAdvisor restent donc vides **localement**, alors que les
  métriques API, node-exporter, postgres-exporter et MinIO sont alimentées. La configuration
  `--docker_only=true` a été conservée volontairement : la désactiver risque de dupliquer les
  métriques sur le Docker Engine Linux du jury. Sur un hôte Linux classique, ces tuiles devraient
  se remplir ; ce n'est pas garanti pour toutes les configurations.
- **Panneau G « routes sensibles ».** Il est volontairement événementiel : il se remplit pendant
  une action forensique réelle (un refus `403` suffit), pas au repos. C'est le comportement
  attendu par l'épreuve G ; les autres tuiles G sont alimentées en permanence.
- **Base locale historique.** Les volumes de développement contiennent les traces des essais
  précédents (incidents déjà réparés, lots de charge). Un `docker compose down -v` suivi d'un
  démarrage neuf donne une base propre ; `/integrity/status` et les compteurs sont alors la
  vérité de la base, sans reprise de l'historique local.
- **Pas d'IA à l'exécution.** Aucun appel réseau externe, aucun LLM dans le runtime : le jury
  peut démarrer et évaluer hors ligne. L'assistance IA n'a servi qu'à la construction.
- **Portée de la réparation.** Le vérificateur restaure depuis N2. Si N2 et N3 étaient
  simultanément indisponibles, la restauration attendrait leur retour ; l'ingestion Hot reste
  disponible et l'outbox conserve les objets.

## Outils d'assistance et licences

Une assistance par IA a été utilisée pour une partie du code, des tests et de la documentation.
L'équipe reste responsable de l'ensemble du code livré et peut en expliquer chaque partie.
Aucun modèle ni service externe n'est appelé à l'exécution.

Le point de départ est le socle fourni par l'organisation (squelette d'API, `docker-compose.yml`,
tableaux de bord) ; le code métier, les migrations complémentaires et les tests ont été écrits
par l'équipe. `hklib.py` est la bibliothèque fournie et vérifiée par le kit.

Bibliothèques ajoutées, embarquées sous forme de roues Linux dans `vendor/wheels/` :

- FastAPI — MIT
- Uvicorn — BSD-3-Clause
- psycopg et psycopg-pool — LGPL-3.0
- MinIO — Apache-2.0
- cryptography — Apache-2.0 ou BSD-3-Clause
- prometheus-client — Apache-2.0

Les dépendances transitives (Starlette, Pydantic, AnyIO, etc.) sont distribuées sous licences
permissives (MIT/BSD/Apache-2.0). Les images Docker du socle sont fournies par l'organisation
avec leurs licences.

## Preuves et vérification

Les commandes, résultats et références de chaque point du sujet sont dans `PREUVES.md` et dans
le dossier `preuves/`. Le validateur public et le préflight peuvent être rejoués :

```bash
python "../Phase 1 HK_2026/KIT/validator-public/validate.py" --submission . \
  --base-url http://localhost:19443 --jury-token "$HK_JURY_TOKEN"
python "../Phase 1 HK_2026/KIT/scripts/preflight-submission.py" . --stage final
```
