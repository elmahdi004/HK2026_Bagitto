-- HK 2026 — optimisations du chemin chaud (équipe chronos).
-- Appliqué au premier démarrage ; l'API rejoue les mêmes DROP au démarrage
-- pour les volumes déjà initialisés.

-- Ces index du socle ne sont utilisés par aucune requête de l'API : la
-- recherche forensique interroge batch_id, src_ip_pseudo (indexés ci-dessous),
-- ou compare des UUID convertis en texte (aucun index btree ne peut servir).
-- Les conserver coûtait ~5 ms par COPY de 500 événements et ralentissait
-- l'ingestion sous charge.
DROP INDEX IF EXISTS events_subject;
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
DROP INDEX IF EXISTS events_log_id;

-- L'inventaire des objets est lu par batch_id (storage_objects_batch_idx) :
-- le GIN sur custody.storage n'était jamais sollicité et alourdissait chaque
-- mise à jour de la réplication.
DROP INDEX IF EXISTS custody_storage_gin;
