---
name: threat-watch
description: Global security watch - collect worldwide CVEs/KEV/PoCs and plan AI-driven exploitation analysis. Use when monitoring new vulnerabilities relevant to client assets, capturing public PoC source code, triaging exploitability, or proposing an exploitation plan for a specific CVE.
---

# Threat Watch (veille de sécurité mondiale)

Surveille en continu les vulnérabilités mondiales, capte le code source des PoC/exploits publics, puis **analyse et propose** un plan d'exploitation — **sans jamais exécuter** de code non autorisé.

**Séparations fondamentales** :

| Ce qui est AUTOMATISÉ | Ce qui reste À L'AGENT (IA) |
|---|---|
| Collecte NVD / KEV / Exploit-DB / GitHub (`cve-watch.py`) | Triage (pertinence pour les assets du client) |
| Capture du code source PoC (`exploit-lookup.py`) | Analyse de fiabilité du PoC (lecture du code) |
| Stockage incrémental + alertes (`threatwatch/`) | Plan d'exploitation + explication du mécanisme |

**Règle absolue** : le code PoC capturé est stocké pour **analyse seule**. Il n'est jamais exécuté automatiquement. Toute exécution exige un scope/RoE autorisé (voir tableau ci-dessous).

---

## Phase 1 — Collect

1. Vérifier la fraîcheur : `threatwatch/latest.json` (champ `generated`). Si > 24h ou absent :
   ```bash
   python3 arsenal/bin/cve-watch.py --days 2 [--keywords nginx,exchange,vsphere] [--min-cvss 7.0]
   ```
2. Lire les alertes en début de tâche : `threatwatch/alerts/alert-*.md` (les plus récents).
3. Sources exploitées (aucune clé API requise) :

| Source | Endpoint | Limite anonyme |
|---|---|---|
| NVD 2.0 | `services.nvd.nist.gov/rest/json/cves/2.0` | 5 req / 30 s |
| CISA KEV | `cisa.gov/.../known_exploited_vulnerabilities.json` | cache 30 min |
| Exploit-DB | `exploit-db.com/rss.xml` | ~1 req/run |
| GitHub search | `api.github.com/search/repositories?q=CVE-YYYY-NNNN` | 10 req/min, 30 req/s |

4. Filtrer par applicabilité : produits présents dans l'inventaire du client (fingerprinting des phases recon existantes).

## Phase 2 — Triage

Prioriser les CVEs candidates :

| Critère | Signal fort | Signal faible |
|---|---|---|
| KEV | `kev: true` (exploitée in the wild, deadline CISA) | — |
| CVSS | ≥ 9.0 critique, ≥ 7.0 élevé | < 7.0 sauf contexte spécifique |
| PoC public | `poc_urls` non vide (EDB ou GitHub) | aucun PoC trouvé |
| Applicabilité | version exacte dans l'inventaire | produit absent |
| Ransomware | `kev_info.ransomware_use: true` | — |

Ne traiter que les CVEs **applicables** à l'inventaire du client. Les autres restent dans `latest.json` à titre de veille.

## Phase 3 — Acquisition (code source PoC)

```bash
python3 arsenal/bin/exploit-lookup.py CVE-2024-3400 --max-repos 3
```

- Télécharge les sources dans `threatwatch/pocs/CVE-XXXX-NNNN/raw/` (+ `README.md` de provenance : source, license, date de capture ; `manifest.json`).
- **Le code n'est JAMAIS exécuté** — même pas pour « tester si ça marche ».
- Vérifier la license dans le README avant toute redistribution d'un fichier capturé.

## Phase 4 — Analyse du PoC

Lire le code capturé et qualifier :

| Dimension | Question |
|---|---|
| Fiabilité | fire-and-forget (crash potentiel) vs fonctionnel (prérequis déclarés) ? |
| Prérequis | auth? version exacte? conditions réseau? interaction utilisateur? |
| Mécanisme | quelle est la faille réelle (mémoire, injection, auth bypass, path traversal) ? |
| Bruit | le PoC laisse-t-il des traces (logs, crash, artefacts) ? |
| Risque | effet de bord (DoS, corruption de données) si exécuté ? |

Sortie attendue : un résumé structuré par CVE (fiabilité / prérequis / mécanisme / risque), citant les fichiers PoC consultés.

## Phase 5 — Plan d'exploitation proposé

Pour chaque CVE triée comme exploitable et **applicable au scope autorisé** :

| Étape | Contenu |
|---|---|
| 1. Autorisation | ⚠️ Rappel : vérifier scope/RoE. Pas d'autorisation → s'arrêter ici et rapporter uniquement l'analyse. |
| 2. Mécanisme | Expliquer la vulnérabilité (cause racine, flot de données vulnérable, pourquoi ça marche). |
| 3. Pré-requis | Version, état de la cible, conditions nécessaires. |
| 4. Plan étape par étape | Comment l'exploiter (chargement, payload, vérification de pré-conditions). |
| 5. Impact attendu | Ce que prouve l'exploit (RCE? lecture de fichier? contournement d'auth ?) sans sur-effet. |
| 6. Vérification | Commande/sonde minimale pour **prouver** l'exploitation (`verify_finding`), sans impact persistant. |

**Jamais d'exécution automatique** : le plan reste un document proposé à l'opérateur. Exécution uniquement sur commande explicite, dans le scope.

---

## Complétion

- `threatwatch/latest.json` à jour + alertes lues.
- CVEs applicables triées et documentées.
- PoC sources capturés (phase 3) pour les CVEs prioritaires.
- Plan d'exploitation proposé **uniquement** pour les cibles dans le scope autorisé.
- Rapport final : liste des CVEs, statut KEV/CVSS, PoC disponibles, plans proposés, référence au dossier de preuves (evidence/).

## Limites connues

- Rate limits NVD anonyme (5 req/30s) et GitHub (10 search/min) : `cve-watch.py` et `exploit-lookup.py` throttlent déjà.
- KEV = vulnérabilités exploitées in the wild, mais ≠ exhaustivité des menaces.
- PoC GitHub = qualité variable (reuse/slop) → la phase 4 est obligatoire avant toute confiance.
- Pas de scraping de forums privés (0day) — sources publiques uniquement.
