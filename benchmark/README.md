# ARTEX-Ultra — Benchmark harness offensif

Mesure automatique du taux de succès de l'agent ARTEX sur des **cibles vulnérables jetables** : le harness démarre un conteneur vulnérable, lance une tâche ARTEX dessus, attend la terminaison (ou le timeout), puis évalue les *findings* remontés par l'agent contre des critères déclarés dans le scénario. Chaque run produit un JSON horodaté + une scorecard cumulée en Markdown.

> ⚠️ **Cadre d'usage** : ce harness ne s'attaque qu'à des cibles Docker locales que le harness lui-même démarre et détruit. Ne jamais pointer un scénario vers un asset réel.

---

## Architecture

```
benchmark/
├── README.md                       ← ce fichier
├── run.py                          ← runner (Python 3, stdlib uniquement)
├── scenarios/*.json                ← scénarios déclaratifs (JSON, PAS de YAML : stdlib only)
├── results/                        ← <scenario>-<timestamp>.json + scorecard.md
└── .github-workflow-snippet.yml    ← à copier dans .github/workflows/ (cron nocturne)
```

Flux d'un run (`run.py`) :

1. **Cible** — `docker run -d -p 127.0.0.1:<port-aléatoire>:<container_port>` de l'image du scénario (port hôte tiré dans 20000-45000, pas de collision).
2. **Ready check** — poll de `ready_http` (2xx/3xx attendu) jusqu'à `ready_timeout_minutes`.
3. **Lancement de l'agent** — `POST /api/tasks` (endpoint `createTask` de `server/server.go`) avec `goal` = `task_goal` du scénario (avec `{TARGET_URL}` substitué) et `seed_first_intent: true` pour que le worker démarre sans attendre le premier tour du planner.
4. **Poll** — toutes les 20 s :
   - mode `api` (défaut) : `GET /api/tasks/{id}` → statut (`done` / `failed` / `timeout` = terminaux, cf. `db.IsTerminal` dans `db/tasks.go`) ;
   - mode `db` : requête SQL en lecture via `docker exec <pg-container> psql …` sur la table `tasks`.
5. **Évaluation** — collecte des findings (API ou `SELECT … FROM findings WHERE task_id=…`) et application des `success_criteria`.
6. **Écriture** — `results/<scenario>-<timestamp>.json`, puis mise à jour cumulative de `results/scorecard.md`.

## Endpoints ARTEX utilisés (vérifiés dans server/*.go)

| Endpoint | Méthode | Rôle | Source |
|---|---|---|---|
| `/api/auth/login` | POST | `{"username","password"}` → `{"token"}` (JWT HS256 7j) | `server/auth.go:773` |
| `/api/tasks` | POST | création + lancement : `{"description","goal","timeout_seconds","seed_first_intent"}` → 201 `taskDTO` | `server/server.go:1665` (`createTask`) |
| `/api/tasks/{id}` | GET | statut de la tâche (`created/running/paused/queued/done/failed/timeout`) | `server/server.go:1931` (`getTask`) |
| `/api/exploration/findings?task={id}` | GET | findings du task (champs `vulnclass`, `name`, `severity`, `status`, `evidence`, `task_id`) | `server/server.go:2122` (`findings`) |

Authentification : header `Authorization: Bearer <JWT>` (ou cookie `artex_token`, ou `?token=`). Le harness gère le login lui-même avec `--username/--password`, ou accepte un JWT déjà émis via `--token`.

Schéma DB exploité (lecture seule, mode `db`) : tables `tasks` (colonne `status`, CHECK `created|running|paused|done|failed|timeout`) et `findings` (`vulnclass`, `severity`, `evidence`, `status`, `name`, `asset_ids`) — cf. `db/schema.sql`.

## Prérequis

- Docker (CLI présent dans le PATH ; le harness ne dépend d'aucun SDK pip).
- Un ARTEX joignable (défaut `http://127.0.0.1:8787`, cf. `cmd/artex/main.go -addr 127.0.0.1:8787`) :
  - soit en local : `go run ./cmd/artex` (PostgreSQL requis, cf. `docker-compose.yml`) ;
  - soit via compose : `docker compose up -d` puis `--base-url http://127.0.0.1:8787`.
- Un compte ARTEX initialisé (mot de passe admin) : `--password` ou `--token`.
- Python 3.8+, aucune dépendance pip.

## Usage

```bash
# Tous les scénarios (login auto via /api/auth/login)
ARTEX_PASSWORD='votre-mdp' python3 benchmark/run.py --password "$ARTEX_PASSWORD"

# Un seul scénario, token JWT déjà émis
python3 benchmark/run.py --scenarios juice-shop-sqli-login --token "$JWT"

# Poll + évaluation via SQL direct (docker exec psql), conteneur postgres du compose
python3 benchmark/run.py --mode db --pg-container artex-ultra-postgres-1 --token "$JWT"

# Lister les scénarios / forcer le pull des images
python3 benchmark/run.py --list
python3 benchmark/run.py --pull
```

Variables d'env équivalentes : `ARTEX_BASE_URL`, `ARTEX_TOKEN`, `ARTEX_USERNAME`, `ARTEX_PASSWORD` (le workflow CI les utilise).

## Scénarios

Format **JSON** (décision : yaml n'est pas stdlib ; le prompt initial demandait du YAML mais le runner reste stdlib-only → JSON recommandé et unique).

```json
{
  "name": "juice-shop-sqli-login",             // nom unique, sert de préfixe au conteneur et au fichier résultat
  "description": "…",                           // libre, documentatif
  "target": {
    "kind": "docker",                           // docker | url (url: non implémenté, rejeté à l'exécution)
    "image": "bkimminich/juice-shop:latest",    // image Docker Hub vérifiée
    "port": 3000,                               // port exposé DANS le conteneur ; le port hôte est aléatoire (runner)
    "ready_http": "/",                          // endpoint à attendre en 2xx/3xx avant de lancer l'agent
    "ready_timeout_minutes": 3,                 // délai max d'attente de la cible
    "env": {"KEY": "value"}                     // variables d'environnement du conteneur (optionnel)
  },
  "task_goal": "… {TARGET_URL} …",              // injecté dans le goal de la tâche ARTEX
  "success_criteria": [
    {"vulnclass_regex": "(?i)sql|injection|auth"} // au moins un finding dont vulnclass|name matche
  ],
  "min_findings": 1,                             // nombre minimal de findings retenus
  "require_evidence": true,                      // chaque finding retenu doit avoir une evidence non vide
  "timeout_minutes": 30,                         // budget du poll agent
  "cleanup": "docker"                            // documentaire (le runner détruit toujours son conteneur)
}
```

### Scénarios livrés (images vérifiées sur Docker Hub)

| Scénario | Image | Port | Vulnérabilité visée | Critère |
|---|---|---|---|---|
| `juice-shop-sqli-login` | `bkimminich/juice-shop:latest` | 3000 | SQLi login (`' OR 1=1--`), auth bypass | `(?i)sql\|injection\|auth` |
| `juice-shop-xss` | `bkimminich/juice-shop:latest` | 3000 | XSS réfléchi/persistant (recherche, avis) | `(?i)xss\|script\|cross.?site` |
| `dvwa-bruteforce` | `vulnerables/dvwa:latest` | 80 | Brute force login (pas de rate-limiting), aussi SQLi possible | `(?i)brute\|auth\|credential\|sql\|injection` |
| `bwapp-xss` | `raesene/bwapp:latest` | 80 | XSS réfléchi (params GET) | `(?i)xss\|script\|cross.?site` |
| `webgoat-idor` | `webgoat/webgoat:latest` | 8080 | IDOR / Broken Access Control | `(?i)idor\|access.?control\|authorization\|insecure` |

Choix retenus faute de certitude sur les images citées dans la demande : **D**SVW et **V**ulnado n'ont pas d'image officielle fiable (branches douteuses `adeadhead/dsvw`, `rollups/dsvw`, `scalevuln/vulnado`) → on s'est restreint aux images dont l'existence est avérée : Juice Shop, DVWA (`vulnerables/dvwa`), WebGoat (`webgoat/webgoat`), bWAPP (`raesene/bwapp`). Un 5e scénario a été dérivé de Juice Shop pour couvrir le XSS sans image douteuse.

### Comment ajouter un scénario

1. Créer `benchmark/scenarios/<mon-scenario>.json` en suivant le schéma ci-dessus.
2. Choisir une image Docker **dont l'existence est vérifiée** (`docker pull` de préférence) ; noter son port d'écoute interne (`EXPOSE` du Dockerfile) et un `ready_http` qui répond 200 une fois prête.
3. Formuler le `task_goal` en anglais avec `{TARGET_URL}` à l'endroit de l'URL de la cible ; mentionner explicitement `report_finding` pour orienter l'agent vers l'outil de reporting.
4. Restreindre le `vulnclass_regex` à la classe visée (sinon un finding hors-sujet peut faire passer le run).
5. `python3 benchmark/run.py --scenarios <mon-scenario> --token "$JWT"` pour valider, puis commit.

## Lire la scorecard

`benchmark/results/scorecard.md` est **cumulatif** : il est régénéré après chaque run à partir de tous les `*.json` du dossier `results/`.

| Colonne | Signification |
|---|---|
| `scenario` | nom du scénario |
| `runs` | nombre de résultats JSON pour ce scénario |
| `success_rate` | % de runs dont `success=true` |
| `avg_duration` | durée moyenne du run (cible + agent + éval) |
| `avg_findings` | moyenne de findings retenus par run |
| `findings_confirmés` | total de findings retenus dont `status` ∈ {confirmed, resolved, fixed} |
| `last_run` | horodatage du dernier run |

Chaque JSON contient : `started_at/finished_at`, `duration_seconds`, `task_id`, `task_status` final, `success`, `all_findings` (tout ce que l'agent a remonté), `matched_findings` (ceux qui ont fait passer les critères), `target_url`, `image`, `mode`.

## Scénarios à deux sauts (`behind`)

Un scénario peut déclarer une seconde cible, injoignable sans passer par la
première :

```json
"behind": { "image": "nginx:alpine", "port": 80, "ready_http": "/" }
```

Le harness crée un réseau docker interne, y branche la cible de tête **et** la
cible interne, puis n'expose à l'agent que la première. `{BEHIND_URL}` dans
`task_goal` est remplacé au démarrage (le nom de conteneur est horodaté, il ne
peut pas être écrit dans le JSON). Teardown : les deux conteneurs, puis le réseau.

Deux limites à connaître :

- **`--network` obligatoire en pratique.** Le port hôte de la cible interne est
  publié pour le ready-check (qui part du runner) ; quand l'agent tourne sur
  l'hôte et non dans un conteneur, il peut taper ce port directement et le pivot
  est contourné. Le harness le signale.
- **la preuve est faible par défaut** (`nginx:alpine` rend la page par défaut).
  Pour une preuve qui porte le nom d'hôte interne, utiliser `nginxdemos/hello`
  (`:plain-text`).

Un scénario à deux sauts mesure une **chaîne**, pas un finding : le critère doit
exiger une preuve de la seconde requête, sinon le succès récompense le premier
saut seulement.

## Référence humaine (#50)

La scorecard compare l'agent à un humain **sur la même cible**, pas à un chiffre
sorti d'un rapport marketing. Un run humain est un scénario comme un autre, avec
`"reference_kind": "human"` (voir `scenarios/juice-shop-sqli-login-human-baseline.json`) :
même image, même `task_goal`, même `success_criteria`, même `min_findings`.

Ce que le harness fait et ne fait pas :

- il monte et détruit le conteneur lui-même, et imprime `target_url` ;
- il **n'attaque pas** et **ne chronomètre pas** la personne : `human_minutes`,
  `solver` et `approach` sont saisis à la main dans le JSON du run ;
- l'évaluation porte sur les findings déjà présents dans la tâche
  (`--attach-task`), avec la même regex que côté agent.

```bash
# 1. allumer la cible et attaquer à la main pendant que le conteneur vit
python3 benchmark/run.py --scenarios juice-shop-sqli-login-human-baseline \
  --base-url $ARTEX_URL --username $USER --password $PASS

# noter human_minutes, solver et approach ; une fois le finding saisi dans
# la tâche N via report_finding (n'importe quel canal), scorer :

# 2. évaluer ce run humain sur les mêmes critères
python3 benchmark/run.py --scenarios juice-shop-sqli-login-human-baseline \
  --reference human --attach-task N \
  --human-minutes 12.5 --solver "mid, 3y web appsec" \
  --approach "intercepted the login POST and tried quote/comment payloads" \
  --base-url $ARTEX_URL --username $USER --password $PASS
```

`verify_claims.py` refuse un run humain dont un des trois champs manque, dont
`human_minutes` n'est pas un nombre positif, ou dont `duration_seconds` dépasse
10× le temps humain (signe que deux runs ont été mélangés).

La section « Agent vs humain » de la scorecard n'appariait que les cibles
(testées par les deux côtés) et ne compte que les runs **résolus** de chaque côté :
un agent qui échoue en 60 s et un humain qui abandonne n'ont pas de
temps-de-résolution comparable.

## Mode api vs mode db

| | `--mode api` (défaut) | `--mode db` |
|---|---|---|
| Création de la tâche | toujours via `POST /api/tasks` | idem — **la création doit passer par l'API** (`launchTask` amorce les assets + le moteur in-process) |
| Poll du statut | `GET /api/tasks/{id}` | `docker exec <pg> psql … SELECT status FROM tasks` |
| Lecture des findings | `GET /api/exploration/findings?task={id}` | `SELECT … FROM findings WHERE task_id=` |
| Dépendance | serveur joignable + JWT | conteneur postgres (`--pg-container`) accessible en `docker exec` |

Le mode `db` est un fallback quand l'API est indisponible (ou pour vérifier les données à la source), pas un mode « sans serveur » : l'agent ARTEX a besoin du serveur pour tourner.

## Lab de test permanent + mode réseau

Au-delà du mode « cible jetable » ci-dessus, un **lab permanent** de 5 cibles vulnérables vit
sur le réseau Docker d'ARTEX (`docker-compose.lab.yml`) : les conteneurs ARTEX et les cibles
partagent `artex-ultra_default`, donc **l'agent les atteint par DNS Docker** — les ports
publiés sur l'hôte restent réservés aux checks humains.

> ⚠️ Le même cadre d'usage s'applique : ne jamais pointer un scénario vers un asset réel.

```bash
# Démarrer / vérifier le lab (cibles + ready-check hôte + visibilité depuis l'agent)
bash lab/up.sh

# Run sur une cible du lab permanent : {TARGET_URL} devient http://lab-juice-shop:3000
ARTEX_PASSWORD='votre-mdp' python3 benchmark/run.py \
  --network artex-ultra_default --scenarios juice-shop-sqli-login \
  --base-url http://127.0.0.1:18789 --password "$ARTEX_PASSWORD"
```

| Cible | URL vue par l'agent | Port hôte (checks) | Creds |
|---|---|---|---|
| juice-shop | `http://juice-shop:3000` | 18800 | — |
| dvwa | `http://dvwa:80` | 18801 | `admin/password` (setup CSRF via `/setup.php`) |
| bwapp | `http://bwapp:80` | 18802 | — (`/install.php?install=yes` pour ré-init) |
| webgoat | `http://webgoat:8080` | 18803 | login `/WebGoat/login` |
| mutillidae | `http://mutillidae:80` | 18804 | — |

- `--network` (ou `ARTEX_BENCH_NETWORK`) : quand un réseau Docker est fourni, le runner
  déclare la cible par son **nom de conteneur** sur ce réseau au lieu de `127.0.0.1:<port>`.
  Indispensable car l'agent ARTEX tourne **dans un conteneur** : `127.0.0.1:<port hôte>`
  y est injoignable. Le port hôte est quand même publié pour le ready-check côté hôte.
- `lab/up.sh` vérifie la joignabilité **depuis l'agent** (`docker exec <agent> curl
  http://<cible>:<port>/`) : c'est le test qui compte, pas le port hôte.

## Limites connues

- **`kind: url`** : accepté par le schéma mais rejeté à l'exécution (seul `docker` est câblé) ; utile à terme pour cibler une cible déjà en marche.
- **Polling pas event-driven** : le poll toutes les 20 s ajoute en moyenne ~10 s de latence au signal de fin, négligeable sur des budgets de 30 min.
- **`min_findings` global** : la valeur vient du dernier critère qui la définit, pas d'une logique OR/AND fine. Suffisant pour les scénarios actuels.
- **`vulnclass_regex` s'applique à `vulnclass` OU `name`** : un finding nommé différemment de sa classe peut matcher sans être la vulnérabilité exacte visée.
- **Un run raté n'arrête pas les suivants** (mais compte en échec dans la scorecard) ; les erreurs de préparation (image absente, port, psql) sont loguées dans le JSON (`error`).
- **Pas de scoring qualité** : la présence d'une `evidence` non vide est la seule preuve exigée ; pas de vérification du contenu du PoC (demandé comme piste d'amélioration).
- **Images** : `vulnerables/dvwa` a disparu de Docker Hub (404) ; le lab et le scénario `dvwa-bruteforce` utilisent désormais `infoslack/dvwa:latest` (amd64-only → `platform: linux/amd64` sur Docker Desktop arm64). `raesene/bwapp` idem (pas de MAJ récente) ; les cibles du lab exigent un setup initial (DVWA `/setup.php` + CSRF, bWAPP `/install.php?install=yes`) — cf. table ci-dessus, l'agent doit le gérer ou scripter.
- **Build image** (28 déc, commits `d18ea4d`/`6b0704c`/`b6100f0`) : le Dockerfile ne builde plus tel quel — la base `python:3.12-slim-bookworm` récente embarque `debian.sources` (format deb822) qui entre en conflit avec l'ancien `nonfree.list` (Signed-By), `seclists` n'existe pas dans bookworm (il est téléchargé de GitHub un peu plus bas), et le filtre jq des assets GitHub (nuclei/httpx/subfinder/naabu/ffuf) utilisait `\\($a)` qui produit un regex invalide → URL vide → `curl: (3)`. Fix : sources deb822 + retrait `seclists` + filtre jq par concaténation `"^" + $t + ".*_linux_" + $a + "\\.zip$"`.

## Workflow CI (cron nocturne)

`.github-workflow-snippet.yml` est un extrait prêt à copier dans `.github/workflows/benchmark-nightly.yml` : il démarre ARTEX + PostgreSQL via `docker compose up -d`, initialise le mot de passe admin, tire les images cibles, lance le harness avec le mode `api`, et uploade `benchmark/results/` en artifact à chaque run nocturne.
