# Équipe `bagitto` — Chronique de confiance

Ce dépôt livre la plateforme HK 2026 « Chronique de confiance ». Le projet Compose conservé est `hk2026-chronos` ; l’identifiant officiel de remise est `bagitto`.

## Démarrage hors ligne

Les images nécessaires doivent être préchargées localement. Aucun téléchargement réseau n’est requis au démarrage.

```powershell
cd <dossier-du-rendu>
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps
```

La plateforme devient prête lorsque l’API répond `status: healthy` :

- API : `http://localhost:19443`
- Santé : `http://localhost:19443/health`
- Grafana : `http://localhost:19300`
- Synthèse du jury : `http://localhost:19300/d/hk2026-jury-synthese`

Grafana est accessible anonymement en lecture. Aucun mot de passe n’est nécessaire pour consulter les tableaux de bord.

Arrêt avec conservation des données :

```powershell
docker compose down
```

Remise à zéro complète :

```powershell
docker compose down -v --remove-orphans
docker compose up -d --pull never
```

## Architecture

À la réception de `/ingest/batch`, l’API vérifie d’abord la structure, la fraîcheur, le PoW, l’identifiant de rejeu, la clé connue et la signature ECDSA. Les refus produisent une entrée dans `rejections` sans créer de lignes `events`/`custody` ni d’objet.

Pour un lot accepté, les événements sont dépersonnalisés puis insérés dans TimescaleDB. Les sujets sont représentés par des identifiants pseudonymes, les champs sensibles sont chiffrés avec une clé dérivée par sujet, et les secrets détectés sont masqués. L’événement, le registre de garde, la chaîne et les objets constituent une unité de preuve.

N1 reçoit les objets courants, tandis que N2/N3 constituent les archives répliquées avec Object Lock en mode COMPLIANCE. Les services de fond vérifient périodiquement l’intégrité, détectent les incidents, réparent N1 depuis N2/N3 et ferment les incidents dans le journal d’audit. Prometheus collecte les métriques et Grafana les présente dans la Synthèse et les tableaux de bord d’épreuves.

## Confidentialité et effacement

- Les adresses IP, identifiants de sujet et acteurs ne sont pas conservés en clair dans les tables opérationnelles.
- Les secrets présents dans les lots sont détectés puis masqués avant conservation.
- Les événements sont chiffrés par sujet avec des clés distinctes dérivées sous contrôle applicatif ; la suppression nécessite les approbations A et B.
- Les clés sont effacées après suppression du sujet. Les preuves Merkle et la chaîne de garde restent consultables et ne contiennent pas les données personnelles effacées.
- Les accès médico-légaux exigent `X-HK-Role: investigator`, un identifiant de dossier non vide et une justification de 20 à 300 caractères.
- Le déchiffrement exige `X-HK-Approval-A` et `X-HK-Approval-B`. Une approbation seule ne révèle aucune donnée.
- Les exportations massives sont limitées : le dépassement est refusé en HTTP 429 avec la cause `export`.
- L’accès refusé ou l’effacement est inscrit dans `audit_log` avec une chaîne cryptographique vérifiable.

## Choix techniques

1. **Garde en groupe pour les écritures chaudes.** Plusieurs écritures sont regroupées en un seul lot afin de réduire les transactions PostgreSQL. Le groupe est limité à 16 écritures ; en cas de pression ou d’indisponibilité, le chemin de repli reste disponible sans perdre l’identité de la chaîne.
2. **Archivage triple N1/N2/N3.** N1 permet des lectures courantes rapides, N2/N3 offrent une résilience avec rétention Object Lock COMPLIANCE et réparation automatique depuis les copies froides.
3. **Validation avant stockage.** Les contrôles structurels, temporels, PoW, rejeu, clé et signature interviennent avant toute écriture ; cela évite les lignes orphelines et les objets pour les lots refusés.

## Ressources et données persistantes

- Budget déclaré : 4 vCPU et 6 Gio de mémoire au maximum.
- Les volumes Docker persistent : base `hot`, archives N1/N2/N3 et données Prometheus.
- Les ports publiés sont uniquement l’API `19443 -> 8080` et Grafana `19300 -> 3000`.
- Les services internes restent sur des réseaux Compose internes.
- Aucun accès réseau externe n’est requis pendant l’exécution.

## Limites connues

- Le rendu a déjà enregistré des essais ; les mesures d’une charge normale cible de 15 000 événements/s pendant 60 s doivent être refaites sur la machine du jury. La cible A reste donc non validée et doit être vérifiée honnêtement dans `PREUVES.md`.
- La réplication partagée peut dépasser 5 s lors d’une charge parallèle sur l’environnement actuel ; les mesures temporelles restent indiquées dans `preuves/resultats/part3.json`.
- MinIO Object Lock COMPLIANCE empêche la suppression ou l’écrasement d’une version verrouillée avec le compte root. Une écriture root sur une clé existante crée une nouvelle version ; une suppression sans identifiant de version crée un delete marker. Les suppressions ne remplacent donc pas les versions verrouillées existantes.
- Les fonctionnalités reposent sur les images locales préchargées et ne téléchargeant aucune dépendance au démarrage.

## Validation

Depuis la racine du dossier :

```powershell
python <KIT>/validator-public/validate.py --submission . --base-url http://localhost:19443
python <KIT>/scripts/preflight-submission.py --stage final .
python <KIT>/scripts/remettre.py
```

Les chemins ci-dessus sont des exemples locaux pour l’outil du jury. Ils ne sont pas embarqués dans les scripts de preuve.

## Assistance IA et licences

Une assistance de programmation par IA a été utilisée pour organiser le dépôt, rédiger la documentation, adapter les preuves et vérifier les fichiers de remise. Le code applicatif et les scripts ont été vérifiés sur l’implémentation locale et les résultats ont été conservés sans chemins personnels ni secrets.

Les composants principaux proviennent du socle HK 2026 : TimescaleDB/PostgreSQL, MinIO, Prometheus, Grafana, cAdvisor, node-exporter, postgres-exporter et blackbox-exporter. Leurs licences et images sont celles fournies par le socle et les auteurs des images. Les dépendances Python sont celles définies dans les fichiers Docker/API du dépôt.
