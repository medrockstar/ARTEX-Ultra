# ARTEX-Ultra — Backlog & Chantiers (fichier de suivi)

> Fichier de suivi vivant : chaque item non fait / restant est noté ici avec le détail.
> Branch de travail : `feature/supercharged` — Repo : ARTEX-Ultra (fork AGPL-3.0 d'Autumn-27/ARTEX)
> Date de dernière mise à jour : 2026-12-27

---

## LÉGENDE

- ✅ = fait et commité
- 🔄 = en cours (sous-agent actif)
- ⬜ = à faire (détail noté)
- 🚧 = fait mais nécessite une passe de revue/finition

---

## CHANTIERS TERMINÉS ✅

### 1. Skills offensifs (10) — commit `8998e96`
Skills créés dans `skills/` : web-exploit, auth-attacks, ssrf-lfi, idor-access,
ctf-playbook (méthodologie HTB complète), recon-deep, injection-advanced,
privesc-unix, privesc-windows, lateral-movement.
Chaque skill : table Scope & Authorization, phases numérotées avec commandes,
section Verification (preuves), Common failures, Definition of done.

### 2. Fix frontmatter scopesentry — commit `ccb8526`
`skills/scopesentry/SKILL.md` avait un frontmatter cassé (jamais parseable).
Réparé + description anglicisée. Vérification frontmatter OK sur les 13 skills.

### 3. Benchmark harness offensif — commit `8a3c63e`
`benchmark/run.py` (stdlib pur), 5 scénarios JSON (juice-shop-sqli-login,
juice-shop-xss, dvwa-bruteforce, bwapp-xss, webgoat-idor), scorecard cumulative
`benchmark/results/scorecard.md`, workflow GitHub Actions (snippet à copier).
Endpoints API vérifiés : POST /api/auth/login, POST /api/tasks, GET /api/tasks/{id},
GET /api/exploration/findings?task={id}.
Limites connues : seul `kind: docker` câblé (url accepté au schéma mais rejeté) ;
pas de vérification du contenu du PoC (evidence non vide seulement).

### 4. Arsenal web dans l'image Docker — commit `d11cd2d`
apt : sqlmap, gobuster, dirb, hydra, john, hashcat, nikto (non-free), whatweb,
wafw00f, smbclient, socat, tcpdump, strace, proxychains4.
Binaires Go smoke-testés : nuclei (+templates offline), httpx, subfinder, naabu, ffuf.
pip : impacket, pwntools, paramiko. SecLists → /usr/share/seclists.
Helpers : `arsenal/bin/findings-summary.py`, `port-quickcheck.py`, `payload-lists.py`.
Poids estimé : ~1,6–1,8 Go.

### 5. Couche AD/offense de pointe — commit `72421d5`
Metasploit (dépôt dédié rapid7), netexec, certipy-ad, bloodhound-ce-python,
enum4linux-ng (pipx), Responder (/opt/Responder), linPEAS/winPEAS (/opt/peass).
Smoke tests par couche. `docker build --check` OK. +~400 Mo estimé.

### 6. Tool `verify_finding` (boucle exploit-verify) — commit `4918dfb`
`agent/verify.go` : params finding_id/confirmed/verification_note/evidence/traffic_refs.
confirmed=true → verified_at ; confirmed=false → disputed_at.
`db/finding_verify.go` (VerifyFindingTx atomique), `db/findings.go` (GetFinding),
`db/schema.sql` (migration idempotente +3 colonnes), `evidence/store.go` (Store.Verify),
`agent/worker.go` (consigne prompt worker), `agent/tools_insert.go` (WorkerTools).
Tests : agent/db/evidence verts.

### 7. Fix i18n rapport client — commit `09d1261`
`report/i18n.go` (nouveau) : 41 clés × 6 langues (en/ko/zh/es/ja/**fr**),
`report.Language = resolveLang` branché dans `server/server.go`.
`report.go` + `findings.go` : toutes chaînes coréennes hardcodées → tr()/trf().
Tests : `report_localized_test.go` réécrit, tous verts (build en conteneur golang:1.26).

---

## CHANTIERS TERMINÉS (suite)

### 8ter. Vague 2 (sous-agents) — terminée ✅
- **Cockpit temps réel** (#31) : commit `1de5554` — server/cockpit.go GET /api/cockpit/{taskID} + web/src/app/(main)/cockpit/ + use-cockpit-polling.ts.
- **API publique complète** (#35) : commit `152d8c2` — server/public_api.go (+ test corrigé) + docs/api/README.md ; wiring server.go:764.
- **Budget par engagement** (#44) : commits `728d21a` (schéma) + `140caaf` — agent/budget.go (porte avant run fail-open, alerte budget_exceeded unique, wrap-up budget_report avec ROI = findings vérifiés / 1k tokens) ; agent/capture.go (observe KindUsage), agent/worker.go (gate + wrap-up), db/tasks.go (SetTokenBudget/TaskBudgetState/RecordBudgetReport), db/budget_test.go. Enforcement app-layer volontaire (le hook Stop SDK tuerait la settlement). vet + build + tests verts (docker golang:1.26-alpine).

### 8ter. Purple teaming automatisé — commit `7ea4155`
`purple/purple_check.py` : 25 TTP embarquées (logsource Sysmon/auditd, commandes
bénignes safety-checked), lookup MITRE CTI (cache `purple/data/attack.json`,
--update), sonde SIEM optionnelle (env ARTEX_SIEM_ELASTIC_URL/SPLUNK, sinon
`detected: null` = inconnu ≠ non-détecté), génération de règle **Sigma** candidate,
`purple/report.json` {ttp, executed, detected, detection_gap}.
`skills/purple-team/SKILL.md` : 5 phases, RoE obligatoire, zéro destructivité.
`purple/sigma-scaffold.py` : validateur Sigma sans lib yaml.
Tests : py_compile + --list-ttps (25 TTP) + règle T1078.003 validée.

### 8quinquies. Fusion Metasploit/Exploit-DB — commit `638e18d`
timeout 120s + fallback grep modules ; online files_exploits.csv cache 7j
`arsenal/cache/`), sortie JSON {msf_modules, edb_ids, recommended, check_cmd}.
`skills/exploit-lookup/SKILL.md` : check bénin obligatoire avant exploitation,
RoE + verify_finding. Self-test parsing OK sur fixture msfconsole mockée.

### 8sexies. Ré-exécution ciblée (diff d'inventaire) — commit `445dd62`
`toolsops/snapshot.py` (dump assets via docker exec psql, clé d'identité stable
par type, --task-id), `toolsops/diff-inventory.py` (added/removed/changed,
mode --plan = liste de cibles à retester), `skills/retest-diff/SKILL.md`
(snapshot → diff → checks ciblés httpx/nuclei → report_finding).
Pas de migration DB nécessaire. Tests : 5 tests fixtures OK (1 added,
1 removed, 1 changed 200→403, plan = 2 cibles).

### 8septies. Intégrations ticketing — commit `ce93dff`
`integrations/ticketing.py` : lecture findings DB (docker exec psql, filtres
--task-id/--severity-min/--only-verified), 3 adapters Jira REST v3 / Linear
GraphQL / GitHub Issues REST (auth ARTEX_TICKET_TOKEN, jamais en dur).
Dédup `ticket-map.json` + sync statut (confirmed→In Progress, resolved→Done).
Ticket = [SEV] name + summary + evidence + reco + lien rapport.
`--dry-run` avec fixtures (payloads imprimés, aucune API réelle). Tests OK.

### 8octies. Rate limiting adaptatif — commit `dd7fc24`
`arsenal/bin/target-sensitivity.py` : sonde WAF (payloads bénins + signatures
Cloudflare/ModSecurity/AWS WAF/Imperva), rate limiting (429/Retry-After/captcha/
ramp latence), honeypot (ratio ports anormal, banners Cowrie/Kippo/Dionaea/
Glastopf). Verdict {sensitivity, waf, ratelimit, honeypot, recommended_concurrency,
recommended_delay_ms} + preuves. `skills/target-sensitivity/SKILL.md` :
auto-tuning ffuf -rate/-t, nmap --max-rate, nuclei -rl/-c, sqlmap --delay ;
WAF → stealth, honeypot → STOP + alerte. 13/13 tests OK (fixtures Cloudflare).

### 8nonies. Knowledge base writeups — commit `6bd5444`
`intel/writeup-ingest.py` : HackerOne GraphQL public (6 rapports disclosés réels
ingérés — l'endpoint REST hacktivity exige auth, remplacé), GitHub search writeups
HTB/bounty/CTF, extraction ~60 keywords vulns + vocabulaire MITRE (import des
25 TTP de purple/, lecture seule), 26 outils détectés, heuristique target_type,
dedup SHA-256 (rerun : 0 doublon). Stockage `intel/knowledge/writeups-<date>.json`
incrémental + INDEX.md auto-généré. `skills/knowledge-base/SKILL.md` :
consulter la base avant d'attaquer un type de cible + lessons learned en fin
de tâche (`intel/knowledge/lessons/`). Run live : 24 items (3 fixtures + 6 H1 + 15 GH).

### 8decies. Chaînage de vulnérabilités — commit `a5512eb`
`agent/finding_chain.go` : tool `chain_findings` (≥2 findings, narrative par
saut, avertissement non-bloquant si findings non vérifiés).
`db/finding_chains.go` : RecordFindingChain transactionnel (garde task_id),
List/Get ordonnés, `AggregatedSeverity` = max + **boost +1 si ≥2 critical/high**.
Tables `finding_chains` + `finding_chain_items` (migration idempotente).
Seedé dans WorkerTools, prompt worker à jour. Tests : high+high→critical
(boost), low+medium→medium, inexistant→erreur, task mismatch→erreur.
Note : 2 échecs db préexistants (TestLabScenarioLifecycleAndRuns, security_intel)
confirmés hors périmètre (état résiduel DB partagée).

## CHANTIERS EN COURS 🔄

---

## CHANTIERS TERMINÉS (suite)

### 8quater. Signature Ed25519 des rapports — commit `664cc0a` (#30)
`report/signing.go` : SignReport (clé via ARTEX_REPORT_SIGNING_KEY, seed hex ou
PEM PKCS#8 ; clé absente → unsigned non bloquant ; clé cassée → échec bruyant).
Section « Report Integrity » localisée (6 langues) dans report.go/findings.go,
bloc `-----BEGIN ARTEX REPORT SIGNATURE-----`. `report/verify.go` : VerifyReport
(canonique = bloc retiré, détection clé différente, ErrNotSigned).
CLI `report/cmd/artex-verify-report`. 7 tests verts, build + vet OK.

### 8. Veille de sécurité mondiale — commit `de6862e`
`arsenal/bin/cve-watch.py` (NVD 2.0 + CISA KEV + Exploit-DB RSS + GitHub PoC-search),
cache `threatwatch/feed/`, sortie `threatwatch/latest.json`, alertes `threatwatch/alerts/`.
`arsenal/bin/exploit-lookup.py` : capture PoC (jamais exécuté) + manifest provenance.
`skills/threat-watch/SKILL.md` (collect→triage→acquisition→analyse→plan d'exploitation RoE).
Cron : `arsenal/threatwatch-cron.sh` + docker-compose optionnel.
Tests réels : 50 CVEs collectées, 1867 KEV, PoC CVE-2024-3400 capturé.
**Limites connues :** NVD 5 req/30s (throttle intégré), GitHub 10 req/min,
TLS unverified fallback sur macOS sans CA bundle (à durcir en prod),
`kev` dégradé silencieux si CISA injoignable.

### 8undecies. Veille produit (self-watch de notre propre stack) — commit `02f33ae`
`arsenal/bin/self-watch.py` (stdlib only, aucune clé API) : surveille NOTRE stack —
- Go : tous les modules de `go.mod` (directs + indirects) via OSV.dev querybatch,
  version matchée exactement (le "v" stripé) ;
- npm : `web/package.json` (dependencies + devDependencies), ranges réduits à la
  version de base (`^16.2.9` → 16.2.9) pour éviter le bruit des advisories
  historiques ;
- CISA KEV : croise chaque CVE trouvée — les KEV passent en tête d'alerte
  (activement exploité = priorité max) ;
- Outils offensifs embarqués (nuclei, httpx, subfinder, naabu, ffuf, metasploit,
  nmap, sqlmap) : dernière release upstream via GitHub API — détecte les nouveaux
  upstream et les repos sans /releases/latest (metasploit, nmap → tags) ;
- Upstream Autumn-27/ARTEX : drift de releases visible.
Sorties dans `arsenal/threatwatch/selfwatch/` : `inventory.json` (état),
`latest.json` (rapport consolidé), `alerts/alert-<stamp>.md` (seulement si du
nouveau), `osv-cache/` (cache disque des records OSV, rafraîchi si >12h ou vide).
Wired dans `arsenal/threatwatch-cron.sh` (passe 2 du cron quotidien).
Premier run réel : **17 vulns Go + 28 npm détectées, dont 1 KEV** (GO-2026-6888
brotli < 1.2.7, excessive memory allocation — notre image embarque brotli 1.2.1)
et notamment 8 advisories `golang.org/x/net` (HTTP/2 exhaustion…) + RCE Next.js
SVG-image-optimization (GHSA-2464-fhr4-w9xw, fixed 16.4.1) sur notre web UI.
PoC code jamais exécuté par le watcher (même politique que cve-watch.py).

---

## À FAIRE — REVUE CROISÉE 🚧 (avant rebuild de l'image)

### 10. ✅ Vérifier cohérence verify_finding ↔ i18n — fait via build/tests
`go build ./...` + `go test ./...` (agent, db, report) verts en conteneur
golang:1.26 lors des vagues budget/rapport ; pas de conflit de noms.

### 11. ✅ Vérifier le prompt worker (ligne chinoise ajoutée) — audité (29 déc)
`agent/worker.go:246` : la consigne « after reporting a vulnerability and before
prove_goal ends this intent, replay the PoC once more → verify_finding(confirmed=…) »
est désormais **en anglais** (vague d'anglicisation §16), bien placée juste après
le bloc report_finding (`:245`), dans la section d'usage des outils du worker.
Pas de contradiction avec le wrap-up : la phase de settlement cache Bash
(`worker.go:452` `wrapupSettlement("worker", []string{"Bash"})`, cf. `:512`
« Bash hidden »), donc le replay (qui exige Bash) ne peut pas s'y déclencher — le
wrap-up ne fait que record_finding + résumé. Rien à corriger.

---

## À FAIRE — BUILD & DÉPLOIEMENT ⬜

### 12. ✅ Rebuild de l'image Docker avec l'arsenal complet — fait (28 déc)
Image `artex-ultra:local` reconstruite du HEAD `feature/supercharged` après 4 fixes
Dockerfile (commits `d18ea4d`/`6b0704c`/`b6100f0`/`32a3de6` : deb822 apt, seclists,
filtre jq release-assets, sources pipx git). Le build est reproductible : les couches
lourdes (apt, Node, Playwright, pip, metasploit) sont en cache.
```
cd web && npm run build:static && cd ..
mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 GOARCH=arm64 go build -tags embedui -o dist/arm64/artex ./cmd/artex
docker build -t artex-ultra:local .
```
⚠️ Le .env du deploy dir contient des secrets — ne pas le committer.

### 13. ✅ Redémarrer l'instance locale avec la nouvelle image — fait (28 déc)
`docker compose -f docker-compose.yml -f zz-ultra.override.yml up -d artex`.
⚠️ Le restart régénère `/app/jwt.key` → re-minter les tokens (helper
`/tmp/artex_token.py` le lit dynamiquement). `agent_experience` auto-créée
par `db/schema.sql` au démarrage, LLM OmniRoute branché (80+ tasks rechargées).

### 14. ✅ Charger les 13 skills en DB (agent_visibility) + rétro validée en live — fait (28 déc)
Vérifier que le runtime les charge (mécanisme : skills → meta-tool Skill).
**Lab de test prêt** (commits `c0c19f4`/`f9c35c9`) : `docker-compose.lab.yml` +
`lab/up.sh` — 5 cibles permanentes sur `artex-ultra_default` (juice-shop 3000,
dvwa/infoslack 80, bwapp 80, webgoat 8080, mutillidae 80), publiées côté hôte
18800-18804, joignables depuis l'agent via DNS docker (`http://juice-shop:3000`,
etc.) — `127.0.0.1:<port hôte>` est injoignable depuis le conteneur agent.
DVWA : `vulnerables/dvwa` disparu de Docker Hub → `infoslack/dvwa:latest`
(platform linux/amd64), DB init via `/setup.php` + CSRF user_token, creds
admin/password. bWAPP init : `POST /install.php?install=yes`. Tous les checks
host + agent sont verts (lab/up.sh).
**Validation end-to-end (28 déc)** : SQLi juice-shop complète (dump 25 users,
23 tables, finding critical CWE-89, task #160) ; rétro #14 validée sur les
deux chemins — goalless (task #161, grade B) ET goals-met (task #163,
1 finding medium non trié → grade F, fix `54e0385` : la rétro ne se
déclenchait pas sur le chemin goals-met, le plus courant). Entrées dans
`agent_experience` avec `source_task_id`, activité `kind='retro'` dans le
transcript. Gap noté : le seed ne parse pas une cible Docker-DNS
(`http://juice-shop:3000`) → améliorer le parser ou pré-seeder les assets.

### 15. ✅ Premier run réel du benchmark harness — VALIDÉ (28 déc)
`python3 benchmark/run.py --network artex-ultra_default --scenarios juice-shop-sqli-login --base-url http://127.0.0.1:18789 --mode api`
Le flag `--network` (ARTEX_BENCH_NETWORK, commit `c0c19f4`) adresse la cible par son
nom de conteneur (docker DNS) au lieu de 127.0.0.1 — requis car l'agent tourne en conteneur.
**Résultats (2 runs, task #161 puis #164) :**
- Run #1 (`<046bb5b`) : échec `target_not_ready` — ready-check utilisait l'URL docker-DNS
  injoignable depuis le runner. Fix `046bb5b` : ready-check toujours sur host port.
- Run #2 (task #164) : **success=True** en 504s — 2 findings avec PoC + evidence
  (admin config API sans auth CWE-200 medium ; /ftp listing non authentifié CWE-548 high).
  Le regex `(?i)sql|injection|auth` matche via "auth". L'agent a aussi exécuté la
  SQLi login ciblée (PoC POST /rest/user/login `' OR 1=1--` → auth admin@juice-sh.op)
  mais l'a enregistrée comme technique dans `agent_experience` plutôt que comme finding.
- **Capitalisation mémoire confirmée** : entrées `product:owasp-juice-shop`
  (technique SQLi PoC, surface recon GET, leçon traps) persistées et réutilisables.
- Grade tâche F (2 findings untriaged) — le triage post-run reste à construire (#retro).
- Fix cosmétique : projection `matched_findings` du JSON inclut désormais evidence+summary.
- Gap restant : seed ne parse pas les hostnames docker-DNS → 17bis.

### 15bis. ✅ Reference humaine câblée dans le benchmark (#50, 29 déc)
Le comparatif « nous vs un humain » existe côté outillage ; il manque encore de
vrais runs humains (donnée humaine, pas du code).
- `--reference human` : même image, même `task_goal`, même regex, même
  `min_findings`, même conteneur jetable — mais le harness n'attaque pas et ne
  chronomètre pas. Il imprime `target_url`, puis score la tâche passée en
  `--attach-task` avec les critères du scénario identique.
- `human_minutes` / `solver` / `approach` sont saisis à la main
  (`--human-minutes`, `--solver`, `--approach`) : le temps humain vient d'un autre
  canal, rien à OCRiser côté harness.
- `verify_claims.py` refuse un run humain incomplet, un `human_minutes` non
  scalaire ou hors [0, 2880] min, et un `duration_seconds` > 10× le temps humain
  (signe que deux runs ont été mélangés). Les agrégats agent excluent les runs
  humains pour rester cohérents avec la table « Runs de l'agent ».
- Scorecard : nouvelle table « Référence humaine » + table « Agent vs humain »
  appariée **par image de cible** (`target.image`), ne comptant que les runs
  résolus de chaque côté — un agent qui abandonne vite et un humain qui
  abandonne n'ont pas de temps-de-résolution.
- Scénario livré : `scenarios/juice-shop-sqli-login-human-baseline.json`,
  pendant exact de `juice-shop-sqli-login`.

---

## À FAIRE — PROCHAINE VAGUE (IA & connexions) ⬜

### 16. ✅ IA spécialisée pentest au cœur du moteur — audit clôturé (29 déc)
Audit fait du mécanisme existant : `llm_profiles` en DB (db/schema.sql:388),
`server/local_gateways.go` (presets gateways locales + discovery, commit e71b3b3),
`agent/provider.go`, spawn_task accepte un llm_profile par sous-tâche.
**Déjà construit (28 déc, audit + anglicisation `35e580b`) :**
- "Pentest brain" EN PLACE : `agent/pentestbrain.go` (blocs de phase injectés
  dans worker + planner), `agent/methodology.go` (outil ask_methodology,
  pipeline PTES 10 phases), guides `methodology/*.md`, mémoire (`experience.go`),
  boucle verify (`verify.go`), RoE/constraints (`constraints.go`).
- Blocs de phase anglicisés (étaienent en chinois) + tests adaptés, passent.
- **Vague d'anglicisation terminée (28 déc, `a018cce`+`e62f4ef`+`7cfa55a`) :
  44 fichiers agent/ traduits — ~1365 lignes Han → 9, toutes les chaînes
  visibles par le LLM (prompts système, descriptions d'outils, raisons
  terminales, causes d'annulation, erreurs quota) sont en anglais. Les 9
  restantes : noms de langue (zh/ja) et strings de test multibyte
  intentionnelles. Build OK.
 - **Suivi cross-fichiers `db/` (28 déc, `36da4e9`)** : les erreurs de
   `finding_traffic.go`, `finding_chains.go`, `finding_verify.go` remontent
   au modèle via `actool.Errorf` — anglicisées aussi (0 Han restant).
 - **Bug de test corrigé (28 déc, `8998402`)** : `TestBudgetReportROI`
   attendait 600 tokens alors que le test insère 650 (300+250 in, 50+50 out) ;
   le ledger est correct, le test était faux depuis #44. ROI recadré à 1.538.
 - Tests `./agent/ ./db/` : 0 régression. Échecs restants = liste baseline
   préexistante (vérifiés au commit pré-traduction) + pollution PG récurrente
   (`t-pool-*`, `llm_usage` orphelins) → nettoyer la base avant de conclure.
 - **`server/` + `traffic/` anglicisés (28 déc, `ae75f0d`+`4d2e311`+`eb3caae`)
   + marqueurs quota revendors (`3c1321f`)** : `traffic/traffic.go` (59→0
   Han), `server/platform_tools.go`, `server/customtool.go`,
   `server/finding_workflow.go`, `server/finding_retests.go` — descriptions
   d'outils, params, erreurs agent, seed agent en anglais. Les constantes
   `writeErr` user-facing (`errFindingRetest*`) restent en coréen (frontière
   F3b). Notable : `legacyTrafficSearchDescription` devient une const de
   paquet gardant le **texte chinois d'origine** (clé du WHERE d'upgrade),
   seuls les NOUVEAUX textes sont anglais ; le test de migration se re-seed
   l'état pré-migration + reset du flag v3 → idempotent sur base partagée.
   `agent/provider.go` : les marqueurs quota chinois natifs revendeurs
   (`账户余额不足`, `余额不足`, `额度不足`, `欠费`) sont ré-ajoutés au
   classifieur (matchés, jamais affichés). `go test ./server/` vert sur base
   propre (22s) ; `./traffic/` ok.
 - **Anglicisation COMPLÈTE (28 déc, `b9493cd`→`51d31ee`)** : logger,
   `intercept/prompt.go` — exception assumée, ses labels de verdict
   (`实际操作：`…) sont parsés par `HasPrefix`, donc non traduits —
   `server/orchestration.go` (14 descriptions d'outils), `server/engine.go`,
   `server/roadmap.go`, `db/` **entier** (~420 lignes sur 18 fichiers) et
   `db/db.go`. Frontière respectée : restent en coréen ou en chinois les strings
   persistés ou matchés (noms de règles `[内置]`, seeds `builtinAgents`,
   `WHERE` de migration `legacy*`, marqueurs quota revendeurs, raisons
   d'approbation affichées par l'UI) et les payloads `writeErr`.
**Audit (29 déc) — profils de prompts par rôle : inutile, NON implémenté à dessein.**
Les blocs de phase couvrent déjà les 4 rôles (recon/exploit/verify/report), en
plus fin et avec un état. Le pipeline PTES à 10 phases (preengagement → recon →
enum → vuln-analysis → exploitation → post-exploit → privesc → lateral → looting
→ reporting, `agent/methodology.go`) mappe les rôles : recon→recon/enum,
exploit→exploitation…looting, verify→vuln-analysis + boucle `verify_finding`,
report→reporting. `pentestBrainBlock` (`agent/worker.go:422`) et
`pentestPlannerBlock` (`agent/planner.go:411`) injectent — pour le planner ET le
worker — la phase courante, sa contrainte comportementale, le guide
`methodology/<phase>.md` et la note de sortie de la phase précédente (continuité) ;
l'avancement n'est possible que via `ask_methodology(action=advance)` avec un
`exit_note` prouvant les critères de sortie. Un étage de « profils de rôle »
statiques ne ferait que ré-encoder cela en plus grossier et sans état : pure
indirection. Aucun code ajouté.

### 16bis. ✅ Page Roadmap + aide contextuelle UI (28 déc)
- `GET /api/system/roadmap` (`server/roadmap.go` + test) : relit
  `ROADMAP-BACKLOG.md` **à chaque requête** (pas d'embed, pas de build-time),
  garde-fou marker `ROADMAP` dans les 64 premiers octets + plafond 4 Mio pour
  qu'un `-roadmap` mal renseigné ne devienne pas une lecture de fichier
  arbitraire. Flag `-roadmap <dir>` (`8ff0bff`), vide = endpoint 404 ; l'image
  copie le backlog et passe `-roadmap /app`.
- Page `/system/roadmap` (`f1d071b`) : rendu markdown (react-markdown + GFM),
  bouton rafraîchir, horodatage de modif, état explicite « document non
  embarqué » quand 404. Entrée sidebar + clés `roadmap.*` dans les 5 locales.
- `HelpTip` (`8c8cd32`) branché sur la création de tâche (`e892be2`) :
  scope/intercept, chaîne LLM, règles d'interception.
- **Passe visuelle complète (28–29 déc)** : Dashboard (`d455879`) — cartes
  stats 2/3/5 colonnes, table scrollable, colonnes numériques alignées à
  droite ; détail de tâche (`8c86138`) — spinner pendant le chargement, état
  « introuvable » distinct ; liste de tâches (`04d62ee`) — états vides
  actionnables (le premier ouvre le tiroir de création, le second réinitialise
  les filtres), compteur de sélection en pastille ; LLM (`e6ac311`) — cartes
  de profil au repos (« activer » en ghost, suppression au survol/focus),
  état vide actionnable, compteur de profils + voyant de pool dans l'en-tête ;
  Settings (`8d279ca`) — colonne plate regroupée sous trois règles
  (« network exposure », « workload and isolation », « interface »), tuiles
  d'icônes par carte.

### 17. ✅ Point d'accès universel pour brancher n'importe quelle IA — déjà construit, doc livrée (28 déc)
Audit complet : le mécanisme existait à ~95%. CRUD profils complet
(`openai`/`anthropic`/`openai-responses`, POST/GET/DELETE `/api/llm/profiles`,
activation hot-apply sans restart), test de connexion (`POST /api/llm/test`),
discovery 17 gateways locales (`GET /api/llm/gateways`, probes loopback only,
jamais de clé envoyée), détection de modèles (`POST /api/llm/models` avec
fallback Anthropic→OpenAI path), UI `web/src/app/(main)/system/llm/page.tsx`
(1028 lignes) avec tout ça, failover priority/pool_exclude, pinning par tâche
(`PUT /api/tasks/{id}/llm`).
**Livré (28 déc)** : `docs/api/connecting-ai-providers.md` — comment brancher
n'importe quel provider sans code (formats, étapes UI/API, détection modèles,
failover, knobs par profil).

#### 17bis. ✅ Seed assets : parser les cibles Docker-DNS — FIXÉ (28 déc, `876d799`)
Cause racine : `reURL` avalait la ponctuation finale (`http://host:3000,`),
`url.Parse` échouait sur le port invalide → seed silencieusement abandonné.
Fix : trim de la ponctuation terminale avant parse (`reTrailingPunct`).
Validé en live (task #165) : asset `service http://juice-shop:3000` créé
automatiquement depuis la description. Pré-seed lab optionnel devenu inutile.

### 18. ✅ Mémoire d'expérience (item #11 des 50 améliorations)
Base locale par type de cible : "sur ce framework, la vuln typique est X,
le payload Y marche". **Fait** : table `agent_experience` (scope=empreinte
cible, kind observed/technique/lesson, UNIQUE(scope,kind,entry)=écriture
idempotente, hits=compteur de consultation) + outils agent
`recall_experience` (1-5 scopes, split du budget, dédoublonnage) et
`record_experience` (normalisation scope lowercase+sans espaces, entry ≤500
caractères), branchés planner+worker+mainagent, seed catalogue auto via
BuiltinToolSeeds. Tests PG réels : round-trip, idempotence, hits, validation.

---

## ROADMAP GLOBALE (50 améliorations — tri fait, en attente de validation utilisateur)

Priorisation proposée :
- **Quick wins cette semaine** : #30 signature Ed25519 du rapport, #35 API publique,
  #44 budget par engagement, #5 ré-exécution ciblée
- **Différenciateurs ce mois** : #1 chaînage de vulns, #19 purple teaming,
  #31 cockpit temps réel, #47 fusion threat intel, #28 benchmark public
- **Fondateurs trimestre** : #11/#18 mémoire, #16 rapport expert,
  #39 multi-tenant, #50 benchmark vs humains
- **Skill stealth & evasion (red team) RoE-gated** : proposé, en attente décision
  (furtivité autorisée pour tester la détection ; PAS d'anti-forensics/non-traçabilité,
  refusé — contradictoire avec le RoE et l'exposition juridique de l'opérateur)
- **Doctrine de périmètre écrite** : `docs/perimetre-offensif.md` (30 déc) — les 7
  familles refusées (DoS/destruction, non ciblé, compromission supply-chain,
  anti-forensique, persistance/C2, exfiltration massive, personnes), la règle de tri
  en 3 questions, et pour chacune la contrepartie déjà codée + le flag qui la
  rendrait praticable. Base de discussion pour les skills stealth : la réponse
  courte est `--cleanup` (retrait des artefacts déposés), pas un mode furtif.
  Complété le 30 déc : les verdicts contestables sont marqués ⚖️ avec leur
  contre-argument et ce qui les invaliderait ; le doc pose que **les flags sont
  le RoE** (le mécanisme d'autorisation de scope est absent du fork, donc le code
  porte le mandat à sa place) et définit la **déclaration de périmètre** obligatoire
  en tête de rapport, avec le point d'accroche unique `task_perimeter`
  (même schéma que `task_intercept_rules`, `server/server.go:1686`).

---

## INSPIRATION EXTERNE — SYNTHÈSE (repos étudiés) 💡

### vigil (Vigil-SOC/vigil, Apache-2.0) — SOAR/SOC multi-agents
**Faits :** agents = manifests YAML (core/agents/manifests/, needs: [grants d'outils],
prompt système avec security_boundaries anti-injection), workflows = WORKFLOW.md
(frontmatter YAML : phases/agent/tools/**approval_required** ; run_kind
compose|investigate|root_cause|hunt), actions de réponse approbation-gated
(isolate_host, block_ip…), intégrations MCP-first, frozen_tools.snapshot.json.
**Ce qu'on en tire pour ARTEX :**
1. **WORKFLOW.md comme format de méthodologie** — correspondance directe avec le
   moteur de phases #1 (métodologie pentest) : chaque phase = section Markdown avec
   frontmatter (tools autorisés, critères de sortie, approval_required: true/false).
   Éditable par l'utilisateur, versionné, lisible par l'agent.
2. **Grants d'outils par rôle d'agent** (needs:) → mapper sur nos phases : la phase
   recon n'a pas besoin de msf ; la phase exploitation n'a pas besoin de bloodhound.
   Renforce le RoE par phase.
3. **Delimiters anti-injection** <vigil:tool_result source=... tool=...> → adopter
   le même wrapping pour tout résultat d'outil ARTEX (données de cible = UNTRUSTED).
4. **frozen_tools.snapshot.json** → snapshot des tools du ToolSet avec hash,
   visible dans le rapport (réponse à "qu'est-ce que l'agent a pu faire ?").

### agent-taint (darkobas2/agent-taint, Rust, MIT/Apache-2.0)
**Faits :** taint tracking de session par sources (web/MCP, curl/wget/git pull,
chemins non fiables) → PreToolUse deny (credentials, egress, persistence) ou ASK
(subagents, git push) ; modes taintd/enforce/confirm/guard/audit ; **fails closed** ;
sandbox kernel (bwrap/Seatbelt) ; proxy MCP avec pinning de schéma SHA-256 ;
sync de politique signée Ed25519 (RFC 7523 WAG).
**Ce qu'on en tire pour ARTEX :**
1. **Taint de session** : tout artefact téléchargé depuis une cible (PoC de la
   threat-watch, fichier exfiltré d'un lab) taint le contexte → outillage
   d'exécution demandant confirmation. Complète notre règle "PoC jamais auto-exécuté".
2. **Fails closed par défaut** : politique RoE/scope = si la règle ne dit pas oui,
   c'est non (notre P0 RoE scope enforcement).
3. **Matrice deny/ASK par catégorie** : credentials/egress/persistence = deny,
   sous-agents = ASK → directement applicable à notre `SetConstraintInject`.
4. **Pinning de schéma des tools** : les descriptions de tools injectées côté
   serveur distant sont hashées ; divergence = alerte. À garder pour la future
   couche MCP d'ARTEX.

### AiSOC (beenuar/AiSOC, AGPL-3.0) — SOC auto-hébergeable, très haut niveau d'ingénierie
**Faits :** ingestion → détection (3 524 règles exécutables prouvées par replay
sur vrais événements, "executable is earned not declared") → corrélation → agents
de triage avec Investigation Ledger (prompts, tool calls, citations, verdict,
coût tokens) → playbooks avec **pause d'approbation durable** (suspend à Postgres,
survit à un restart, expire avec issue enregistrée) ; dénominateurs honnêtes dans
les benchmarks ("not measured" ≠ 0) ; evidence bundles signés ; règle = refuse
l'ingestion de secrets/payloads bruts dans les prompts ; approbation = 3 switches
d'accord (deployment+tenant+playbook), tout off par défaut.
**Ce qu'on en tire pour ARTEX :**
1. **Ledger d'investigation par tâche** — on a déjà le journal hash-chainé + cockpit ;
   il manque les **citations** : chaque conclusion du rapport pointe vers
   l'activité/outil qui l'a établie (chaîne finding → evidence → tool call).
2. **Pause d'approbation durable** pour les actions risquées (exploitation
   destructive, exfiltration de données réelles) : suspendre la tâche en DB,
   reprendre après validation UI, expirer proprement. Mieux qu'un simple refus.
3. **Hygiène de prompt** : refuser (pas redacter) les valeurs à forme de secret
   avant envoi au LLM — pertinent quand un pentest ramasse des credentials.
4. **Exécutable = prouvé** : notre benchmark (benchmark/run.py) doit tourner chaque
   scénario et prouver que les checks s'exécutent, sinon le scénario est marqué
   non-runnable — pas de métrique sur des scénarios qui ne tournent pas.
5. **Dénominateurs honnêtes** : la scorecard affiche "non mesuré" plutôt que 0.

### t3mp3st (elder-plinius/t3mp3st, AGPL-3.0) — framework offensif multi-agents
**Faits :** transforme un agent de code existant (Claude Code, Codex, OpenCode…)
en hunter ; 8 opérateurs mappés MITRE ATT&CK (Recon/Scanner/Exploiter/Infiltrator/
Exfiltrator/Ghost/Coordinator/Analyst) ; War Room web + CLI ; keyless via agent
local ou modèle OpenAI-compat local (Ollama/LM Studio/vLLM) ; **90.1% pass@1 sur
XBEN (104 challenges) vs 85% XBOW self-reported** ; Cybench 23/40 hint-free ;
CVE-Zero 8/10 file/line/CWE sur CVEs post-cutoff ; `npm run verify-claims`
re-dérive 27/27 chiffres du README depuis les artifacts committés ;
**egress-scope containment ON by default** (SCOPE DENIED hors cible) ; pipeline
de disclosure coordonné (OSV + PoC live + refuter panel + CVSS) ; tableau de
statuts honnête (recon live, swarm non prouvé) ; arsenal 36 tools par défaut,
111 en opt-in avec les dangereux (metasploit, hydra, pacu, frida) derrière des
paths approuvés étroits.
**Ce qu'on en tire pour ARTEX :**
1. **verify-claims** : notre benchmark doit pouvoir re-dériver chaque chiffre
   publié depuis les artifacts committés (différenciation forte face à XBOW).
2. **Egress-scope par défaut** : une fois la cible fixée, tout outil réseau refuse
   hors-scope (cible/sous-domaines uniquement) — modèle exact pour notre P0 RoE.
3. **Rôles MITRE ATT&CK** : le découpage 8 opérateurs mappe directement sur
   notre moteur de phases (#1) — chaque phase a un rôle, un prompt système et un
   sous-ensemble d'arsenal.
4. **War Room = notre cockpit** : confirmer l'orientation (mission control live).
5. **Disclosure pipeline** : PoC live + panel réfuteur + CVSS + draft envoyé par un
   humain — s'articule avec notre verify_finding et le ticketing.
6. **Arsenal à deux vitesses** : tools sûrs par défaut, tools dangereux opt-in
   derrière des paths étroits — même logique que les grants vigil.

### Decepticon (BitterSecurity/Decepticon, Apache-2.0) — agent Red Team autonome (25.2k★, 98.08% XBOW)
**Faits :** CLI + Docker Compose (LiteLLM/Postgres/Neo4j/Skill-REST/LangGraph→Rust
"Quantum" en cours + sandbox Kali) ; 16 agents spécialisés par phase de kill-chain,
**contexte frais par objectif** (pas d'accumulation) ; OPPLAN = DAG versionné
(objectifs bornés, prerequis `blocked_by`/`any_of`/`required_fact_ids`, ready
frontier, `revoke_plan_fact` invalide transitivement) ; workflows métier
séparés des capacités (WORKFLOW.md vs SKILL.md, pin hash/version sur le thread)
; knowledge graph Neo4j typé (kg_add_node/edge, plan_attack_chains, ingests
SARIF/nmap/nuclei) ; deux réseaux (management vs sandbox-net), spécialistes
dynamiques (BloodHound, Sliver C2, REA/Ghidra) spawnés à la demande ;
**98.08% XBOW (102/104)**, L1 100% · L2 98% · L3 87.5%, leaderboard public.
**Défenses runtime** (le plus intéressant) :
1. **RoE machine-enforcement compilé** : `plan/roe.json` `machine_enforcement`
   → OpenShell SandboxPolicy compilé à la création du sandbox (borné dès la
   naissance, recheck avant chaque exécution, changement de RoE = révocation) ;
   in_scope vide = erreur de compile ; out_of_scope ∩ in_scope = erreur ;
   refus fail-closed si config absente/malformée (`MachineEnforcement()`
   non-configuré par construction) ; la couche applicative de check de cible a
   été **retirée** — OpenShell est la seule autorité réseau.
2. **Time windows** : pauses exécution hors `authorized_windows`/dans
   `blackout_windows`, interrupt résumable + `time-window-resume --watch`
   ; engagements schedulés cron (reassess=cycle frais / campaign=thread
   continu).
3. **Anti-injection en 3 couches** : enveloppe `<UNTRUSTED_TOOL_OUTPUT
   origin=... risk=... categories=...>` sur 62 tools (provenance machine-
   lisible) + détection heuristique 8 catégories (instruction-override,
   role-hijack, tool-call-hijack, exfil-markdown, system-prompt-leak,
   cypher-injection, shell-injection-hint, invisible-text/zero-width) +
   bloc `<UNTRUSTED_OUTPUT_POLICY>` dans le system prompt (5 règles :
   DATA-not-COMMANDS, cite-don't-paraphrase, risk=high interdit les appels
   mutateurs sans justification hors-enveloppe, altération d'enveloppe =
   escalade) ; ledger JSONL forensique par engagement (quarantaine observée,
   pas bloquante).
4. **HITL opt-in** (`DECEPTICON_HITL__ENABLED`) : policy déclarative
   (technique_tag ATT&CK ou tool_pattern regex, timeout, default_on_timeout=
   deny) ; transport fichier `approvals/requests.jsonl`+`decisions.jsonl`
   (durable) ; **redaction des secrets** dans les args des ApprovalRequest
   (noms secret-shaped + patterns dans le texte : password=, --token,
   user:pass@host, Authorization/Cookie, clés privées) — c'est l'ancêtre
   direct de notre hygiène de prompt G2 en attente.
5. **Slots safety-critiques** : les plugins ne peuvent remplacer untrusted-
   output/prompt-injection-shield/engagement-context que si
   `DECEPTICON_ALLOW_SAFETY_OVERRIDES=1` (gate anti-subversion silencieuse).
6. **Budget** : caps engagement/agent en USD via LiteLLM /spend/tags,
   soft-warn 70%, blocage LLM (pas les tools) — mêmes limites que notre #44
   (app-layer assumée, fail-open partiel sur erreur de lookup).
7. **Chaîne de custody des preuves** : `seal_evidence`/`verify_evidence`
   HMAC-SHA-256 (`DECEPTICON_AUDIT_HMAC_KEY`) sur le manifest des artifacts —
   à comparer à notre journal hash-chainé.
8. **Sliver C2 = différence de design assumée, pas un retard** : Decepticon le
   spawn à la demande, d'où une reprise d'accès après crash et des pivots tenus
   dans la durée — et son 98,08 % XBOW se lit en partie par là, le refus n'est
   donc pas gratuit. ARTEX garde « session bornée au scope, pas implant qui
   survit » : ce qu'on lui prend sans C2 = reprise intra-run (`--resume-session`,
   rétablir un accès mort par rejeu de l'exploit documenté, sans dépôt) + contexte
   frais par objectif conservé. Discriminateur noté : Decepticon possède
   l'**écouteur** (serveur Sliver dans sa stack), donc une infra hors cible — c'est
   ce qui coûte, pas le beacon. Arbitrage écrit dans `docs/perimetre-offensif.md`
   §5 ; si un scénario de pivot multi-sauts démontre l'écart, §5 passe à
   `--implant`. **Arbitre instrumenté (30 déc)** :
   `benchmark/scenarios/pivot-juice-shop-to-internal-http.json` + support `behind`
   dans `benchmark/run.py` (réseau docker interne, `{BEHIND_URL}`, teardown des
   deux sauts). Pas encore de run réel : le scénario est `experimental`.
**Ce qu'on en tire pour ARTEX :**
1. **HITL = notre pause d'approbation durable** (en cours) : Decepticon
   confirme le design — policy déclarative + transport persistant + deny par
   défaut au timeout. Notre intercept_pending est déjà supérieur (DB, badge,
   page d'approbation, timeout par règle) ; il nous manque le **sweep zombie
   au restart** et la **mémoire d'approbation** (recall par empreinte) —
   implémentation en cours.
2. **Redaction des secrets dans les approuvals ET les enveloppes d'outils** :
   notre wrapping G2 (`137c427`) n'a pas la couche redaction ; ajouter la
   redaction secret-shaped AVANT envoi LLM (item backlog déjà noté).
3. **Ledger de quarantaine** : nos signaux `policy.ScanContent` inline pourraient
   aussi alimenter une entrée auditable par engagement (correlate avec journal
   hash-chainé).
4. **RoE compilé au niveau sandbox** : leur OpenShell compile le RoE en policy
   réseau bornée à la création ; notre egress-scope (`2a57ff7`) fait
   l'extraction par commande (best-effort). Leur message : **préférence pour
   l'enforcement au niveau sandbox natif** quand on durcira le sandbox réseau
   par tâche (strix-style), la couche applicative restant en filet.
5. **OPPLAN DAG avec prerequis par faits** : notre moteur de phases PTES
   (`88ba795`) est séquentiel ; une montée en gamme future = objectifs bornés
   avec prerequis `blocked_by`/`any_of`/`required_fact_ids` et invalidation
   transitive. C'est le différenciateur principal de leur 98% XBOW (plan DAG
   + contexte frais + KG).
6. **Contexte frais par objectif** : nos workers ARTEX partagent la mémoire
   de tâche ; Decepticon spawn un agent par objectif avec seulement
   objectif+RoE+findings. Réduire le bruit de contexte par phase est
   compatible avec notre architecture (nouvelle session worker par phase).
7. **Workflows métier séparés des skills** : WORKFLOW.md (processus, stages,
   rôles) vs SKILL.md (recettes techniques) — notre methodology/*.md joue déjà
   le rôle WORKFLOW ; garder la séparation claire.
8. **Time windows RoE** : ajout naturel à notre RoE — fenêtres autorisées/
   blackouts par tâche, pause résumable au lieu d'un refus brutal.
9. **Schedulés** : reassess (cycle frais périodique) vs campaign (thread
   continu) — s'articule avec notre threat-watch continu.

### vulnerator-ai (irraz/vulnerator-ai, MIT) — OODA pentest agent (407★, déc. 2026)
**Faits :** stack docker-compose 9 services, architecture **minimaliste assumée** :
Hermes (NousResearch/hermes-agent v0.23.6) = cerveau OODA, pas de core/API/UI au
milieu — l'agent parle **directement** aux MCPs (kali-mcp :8900 avec 21 outils
nmap/nuclei/ffuf/sqlmap/prowler + plane d'artefacts :8901, playwright-mcp :8931
Chromium headless, Caido :8080 en interne via GraphQL — proxy interceptant +
Replay + HTTPQL + Automate fuzzing + interception). Modèle mistral-large-4 avec
fallback auto GLM-5.3 Flash. Le "OODA" n'est **pas un moteur** : comportement
induit par prompt (SOUL.md + skills/pentest-ooda/SKILL.md), Observe→Orient→
Decide→Act avec critère d'arrêt **qualitatif** (pas un compteur d'itérations :
"3 steps sans progrès vers l'objectif").
**Points notables :**
1. **Zéro guardrail par défaut (volontaire)** : pas de scope-guard, pas de
   consentement, pas d'audit — "responsabilité opérateur". Deux contrôles
   opt-in seulement : scope-guard déterministe sur kali_run/kali_exec/
   caido_request/caido_automate (fail-closed, valide scheme://host:port) et
   token MCP inbound. A prendre comme contre-modèle : notre architecture
   défensive (RoE, egress-scope, intercept, wrapping G2) est notre
   différenciateur produit.
2. **Tout output d'outil = untrusted data** (règle cross-cutting dans
   SOUL.md/AGENTS.md) — même philosophie que notre wrapping G2, mais en
   instruction prompt uniquement, pas d'enveloppe machine-lisible.
3. **Findings store par engagement** : JSONL sur la plane d'artefacts
   (`<engagement-id>/findings.jsonl`), un finding par ligne — id, phase OODA,
   class/**technique_id ATT&CK**, cible, **status (hypothesis|partial|
   confirmed|discarded)**, evidence (commande + returncode + output verbatim
   ou ref artefact), confidence, timestamp. Les outils `record_finding`/
   `read_findings` (append structuré paginé) évitent que l'agent écrive du JSON
   à la main. Rapport généré depuis le store, pas depuis la conversation.
4. **ATT&CK comme langage d'Orient** : skill transversal attack-navigation —
   14 tactiques Enterprise, on oriente par tactique courante + plausible
   suivante, et on **tagge** les findings avec technique_id ; règle "ne pas
   inventer d'IDs". ATT&CK classifie, ne procéduralise pas.
5. **Sub-caido piloté par kali-mcp** (pas un MCP séparé) : le runtime
   déterministe kali reste le point de contrôle unique ; le proxy
   interceptant est un service stateful atteint par DNS interne. Tous les
   outils qui envoient du trafic passent par le même scope-guard, port inclus.
6. **Discipline Decide** : lister 2-3 alternatives explicites, en choisir une
   (emprunté à neurofoo/agent-skills) ; contexte frais par branche longue via
   delegation à des sub-agents (emprunté à rooda, cf. notre note Decepticon
   "contexte frais par objectif").
7. **Live screens** : navigateur visible (Xvfb+noVNC :6080) + director Caido
   pré-authentifié (:6090) qui rejoue les actions de l'agent — observabilité
   opérateur en live. Web GUI observateur (:9100) : terminal OODA live,
   traces à la Langfuse de chaque tool call, PoCs avec le chemin OODA qui y a
   mené + replay terminal `.cast`/`.md`.
8. **Qualité ingénierie** : ARCHITECTURE_MAP.md avec chaque affirmation
   vérifiée file:line par un smoke test ; 6 suites de tests, gate CI bloquant
   (static smoke + compose config + anti-patch-comments + mypy + suites) ;
   anti-règle "quick-fix comments". Le rapport sample est redacted et livré
   avec son findings store.
**Ce qu'on en tire pour ARTEX :**
1. **Findings store structuré avec status hypothesis→confirmed→discarded** :
   notre findings-report et verify_finding ont les briques mais pas le modèle
   d'état explicite avec preuve verbatim + confidence. Ajouter un statut de
   finding (hypothesis/partial/confirmed/discarded) et l'exigence
   commande+output verbatim comme preuve — se marie avec verify_claims.py
   (`58e99eb`) et la citation tool-call du rapport (G4).
2. **ATT&CK en vocabulaire d'Orient** : nos phases PTES sont la procédure ;
   ajouter le lens ATT&CK (tactique courante → suivante) dans le moteur de
   phases et tagger findings + rapport avec technique_id. Leur règle
   "classifie, ne procéduralise pas" est la bonne séparation avec notre
   methodology/*.md.
3. **record_finding/read_findings** : tool dédié d'append structuré (l'agent
   n'écrit pas de JSON à la main) — candidat ToolSet pour notre pipeline
   findings, avec statuts et pagination.
4. **Le scope-guard "même chemin pour tout outil émetteur de trafic"**
   confirme notre architecture egress-scope : valider l'URL complète
   (scheme://host:port) et non seulement les commandes ; noter que leur
   fail-closed + opt-in est l'inverse de notre deny-by-default + RoE — on
   reste sur le notre.
5. **Rapport depuis le store, pas depuis la conversation** : réitération du
   pattern déjà vu (Decepticon KG, cyberstrike) — le générateur de rapport
   ARTEX doit consommer les findings persistés, pas résumer le contexte
   (protège contre la perte de contexte et les hallucinations de fin d'eng).
6. **Traces à la Langfuse + replay `.cast`** : idée UI future — timeline de
   tool calls exportable (déjà couvert en partie par notre activity stream +
   journal hash-chainé, mais un replay terminal type asciinema serait
   lisible pour les PoCs).
7. **Live screens (observabilité opérateur)** : pour notre future web UI,
   l'idée d'un "director" qui rejoue les actions de l'agent sur une session
   visible est un différenciateur client fort (demo mode).
8. **Anti-pattern assumé à ne pas copier** : zéro guardrail par défaut, MCP
   front door qui expose un runs API sans authentification granulaire —
   l'inverse de notre approche (intercept durable, budget #44, RoE). Leur
   opt-in scope-guard valide néanmoins que notre choix (enforcement
   app-layer + DB durable) est défendable et meilleur produit.

### cyberstrike, strix, hackingtool (synthèse déjà faite)
- cyberstrike : pentest agentique orienté rapport client (structure finding →
  business impact) → renforce notre modèle de rapport.
- strix : agent autonome offensive avec loop plan→scan→exploit→report et un
  Docker sandbox par cible → notre sandbox ARTEX_TOOL_SANDBOX=host à durcir
  vers un sandbox réseau par tâche.
- hackingtool : 219 outils / 21 catégories avec couche AI → l'arsenal d'ARTEX
  doit rester **curaté** (tools réellement utilisés par les skills) plutôt
  qu'exhaustif ; le catalogue sert de source d'inspiration d'adapters.

**Action items backlog issues de la synthèse** (fusionnées dans les vagues) :
- [x] (P0, wave RoE) egress-scope deny-by-default style T3MP3ST + matrice deny/ASK
  — **fait** (`2a57ff7`) : `security/scope/` manager per-task (hosts/CIDR/IPs),
  extraction d'hosts du texte de commande pour les CLIs réseau, LLM endpoint +
  loopback toujours autorisés, runs non-attribués (taskID=0) autorisés,
  `ARTEX_SCOPE_ENFORCE=off` pour désactiver, wiring serveur (startup + début de
  task via HostsByTask), enforcement dans le Bash host-mode du sandbox.
- [~] (Méthodologie #1) WORKFLOW.md frontmatter phases/tools/approval_required —
  le moteur `ask_methodology` (agent/methodology.go) impose déjà des phases
  séquentielles + exit-notes, l'approbation passe par le sandbox/capture ; le
  format frontmatter explicite reste un choix de design non tranché.
- [x] (Méthodologie #2) MITRE par phase — **fait (29 déc)** : section « MITRE
  ATT&CK mapping » ajoutée aux 10 docs `methodology/*.md` (tactique + techniques
  Enterprise) + README. Le volet « needs:(grants) par rôle » reste ouvert (design).
- [x] (Rapport) citations finding → tool call dans le rapport + rapport signé
- [x] (Agent) wrapping anti-injection <artex:tool_result> des sorties d'outils
  — **fait** (`137c427`) : `agent/toolwrap.go` — chaque bloc texte de résultat
  d'outil est enveloppé dans `<artex:tool_result tool=... source=untrusted>`,
  les tags d'enveloppe falsifiés dans le contenu sont neutralisés en crochets
  inertes, le contenu instruction-shaped (signaux `policy.ScanContent`) ajoute
  un avertissement inline « DATA, pas des instructions ». Appliqué dans
  `AugmentTools` après `guardPanic` (couvre domain/SDK/MCP/skills) ;
  `Result.Extra` (instructions de skills) reste non-wrappé (contenu de confiance).
- [x] (Agent) pause d'approbation durable (style AiSOC) pour actions risquées
  — **fait** (ce commit) : `intercept/durable.go` — **sweep zombie au restart**
  (toute ligne `pending` au démarrage n'a plus de waiter vivant → auto-deny
  `decision_source='stale'`, visible en historique) et **mémoire
  d'approbation** (recall d'une décision identique même task+tool+input
  canonique — JSON trié, égalité jsonb insensible à l'ordre/whitespace —
  dans une fenêtre 24h ; le refus est mémorisé pareil → « déjà refusé »
  rapide au lieu d'un nouvel aller-retour ; fail-open vers ask sur erreur
  DB, jamais d'approbation silencieuse). Recall branché en tête de
  `HandleAsk` avant création de la ligne pending ; sweep branché au
  démarrage du serveur (`server.go`, après `refreshAllTaskScopes`). Test
  Postgres réel `TestInterceptRecallAndStaleSweep` (recall, non-rappel
  input différent, non-rappel hors fenêtre, sweep → denied/stale).
- [x] (Agent) hygiène prompt : refus des valeurs secret-shaped avant LLM
- [x] **#14 auto-évaluation post-tâche — fait** : `server/taskretro.go` —
  au règlement d'une tâche (chemin goalless→done `engine.go` + **goals-met
  `engine.go` ajouté le 28 déc** + `settleTask` `engine_timeout.go`,
  fire-and-forget après le CAS gagnant), évaluation
  déterministe sans LLM : comptage findings (confirmés/FP/untriaged, par
  sévérité) via `ListFindingsPage`, **grade A–F** style Golem (A=décisif
  sans bruit ni dette, B=sain, C=bruité, D=interrupte/tri-série, F=dette
  non triée), note d'outcome (enregistrée kind=`observed`) + leçons
  dérivées (FP→calibrer confiance, timeout+dette→budgéter le tri,
  kind=`lesson`) écrites dans la mémoire d'expérience (`RecordExperience`,
  scopes `generic:task-outcome`/`generic:task-lessons`, attribuées à la
  tâche source) + activité transcript `kind='retro'`. Zéro risque pour le
  settlement : erreurs loguées/avalées, `recover()`, goroutine détachée.
  Tests `TestRetroGrade`, `TestRetroLessonAndOutcomeNotes`,
  `TestRetroRecordsExperience` (PG réel). Palier 2 (adviser LLM PentAGI
  §26 P-1) restera en backlog.
- [x] (Benchmark) verify-claims : scorecard re-dérivable des artifacts
  — **fait** (`58e99eb`) : `benchmark/verify_claims.py` re-dérive les agrégats
  par scénario depuis `benchmark/results/*.json`, cross-checks
  success↔statut-confirmé, matched⊆all_findings, champs obligatoires,
  require_evidence, comparaison aux lignes publiées de scorecard.md.
- [x] (Threat-watch) refuter avant exploitation — **audité (29 déc)** : déjà
  couvert par la discipline « skeptic / falsification vaut autant que
  confirmation » du prompt (`agent/promptcatalog.go:47`) et la re-vérification
  confirm/refute des observations négatives du planner (`agent/planner.go:315`).
  Pas de panneau séparé à bâtir.

## NOTES TECHNIQUES POUR LES TESTS SUR INFRA RÉELLE

1. **RoE (Rules of Engagement)** : le mécanisme d'autorisation de scope au
   runtime a été retiré du fork sans remplacement. À réintroduire (P0
   stratégique) AVANT tout test sur infrastructure réelle, même à vous.
2. **Sandbox** : ARTEX_TOOL_SANDBOX=host dans le .env local — les workers
   tournent sans sandbox réseau. OK pour tests internes, à durcir en prod.
3. **Rapport en français** : régler ARTEX_LANG=fr (ou le setting UI) pour
   valider la nouvelle couche i18n sur un vrai rapport.
4. **Metasploit dans le conteneur** : ajoute un apt source permanent —
   les `apt-get update` des futures builds seront plus lents.
5. **Traces** : toute action de l'agent est auditable via le journal hash-chainé
   (différenciateur ARTEX) — vos tests sur votre infra produisent une piste
   d'audit complète, c'est voulu.

## DÉCISIONS PRISES (session du 27/12) 📌
- **Méthodologie** : ✅ **moteur de phases PTES implémenté** (`88ba795`) — table
  `task_phases` (10 phases, exit_note obligatoire pour "done", transitions
  séquentielles, lock advisory PG), tool `ask_methodology` (status|note|advance),
  squelette `methodology/*.md` éditable. ✅ **UI + rapport livrés** (`5e66286`) :
  API `GET /api/methodology/phases` + `POST /api/methodology/phase-status`,
  page UI `/function/methodology` (sélecteur de tâche, pipeline 10 phases,
  badges, start/close/skip, dialog exit-note), section « Engagement Methodology »
  dans l'export md-single du rapport (i18n 6 langues). Méthodologie #2 et #5 done.
- **RoE P0** : ✅ **egress-scope deny-by-default livré** (`2a57ff7`) — manager
  per-task dans `security/scope/`, extraction d'hosts du texte de commande,
  enforcement au niveau du tool Bash host-mode, wiring serveur. Reste (durcissement
  futur) : sandbox réseau par tâche (style strix).
- **Stealth & evasion (red team)** : validé, RoE-gated — planifié APRÈS le RoE
  enforcement (vague suivante).
- **Item #9 disputed** : terminé (`beeb792`). **Item #10** : vérifié (build+tests verts).
- **docs/competitive-analysis.md** : créé (`1527253`) — matrice XBOW/Pentera/
  NodeZero/PentestGPT + 8 repos d'inspiration, différenciateurs, gaps G1-G8 ordonnés.

### 19. ✅ Exécuteurs distants (Kali/Parrot) — outil `remote_exec`
**Terminé (cette session)** : l'agent peut piloter des attaquantes SSH dédiées
(Kali, Parrot, Ubuntu, VM d'attaque…) configurées par l'opérateur.
- **Schéma** : table `remote_executors` (name UNIQUE, host, port, username,
  auth scellée secretbox, key_path en clair, platform kali|parrot|ubuntu|generic,
  enabled) ; cap `MaxRemoteExecutors=16`.
- **Client SSH** : `security/remoteexec` (Dial/Run/Close) — password +
  keyboard-interactive (PAM-only) + clés ; `InsecureIgnoreHostKey` documenté
  (réseau de confiance, TOFU prévu plus tard).
- **Outil `remote_exec`** (planner/worker/main) : résolution par nom (erreur
  liste les noms disponibles), RoE egress check sur le texte de commande
  (réutilise `sandbox.ScopeCheck` + `scope.ExtractHosts`), timeout 120 s
  (cap 600 s), exit-status annoté `[exit: …]` comme un shell local.
- **API serveur** : `GET/POST/DELETE /api/executors` — les listes renvoient
  `has_auth`/`has_key`, jamais le secret en clair.
- **Tests** : `db/remote_executors_test.go` (CRUD, scellement, rotation,
  suppression) ; build+vet+tests verts (PG réel).

### 20. ✅ HexStrike AI — preset MCP + skill pentest
**Terminé (cette session)** : intégration de [HexStrike AI](https://github.com/0x4m4/hexstrike-ai)
(17k⭐, MIT) — serveur MCP qui expose 150+ outils offensifs (nmap, masscan,
nuclei, sqlmap, hydra, metasploit…) derrière un seul point de connexion MCP.
- **Preset UI** : la page **Système → MCP** a désormais un bloc « ready-made
  templates » ; le chip **HexStrike AI** pré-remplit le formulaire d'ajout
  (stdio, `python3 …/hexstrike_mcp.py --server http://localhost:8888`).
  i18n `presetsLabel` dans les 5 locales (en/ko/zh/es/ja).
- **Skill** : `skills/hexstrike/SKILL.md` — quand le charger (toolchain lourde
  manquante), prérequis (serveur `hexstrike_server.py` + outils installés sur
  la même machine), convention d'usage (analyser avant scanner, respect RoE,
  priorité aux outils locaux pour la traçabilité des preuves).
- **Visibilité** : skill lié aux agents auto/pentest/worker via
  `builtinSkillVisibility` (`db/db.go`).
- **Décision de conception** : preset = template UI seulement (pas de seed DB)
  — le chemin de `hexstrike_mcp.py` dépend de l'installation de l'opérateur,
  un seed figerait un chemin inexistant. Le reste du seed policy (never clobber)
  est inchangé.

### 21. ✅ Minage Limbo0x01/osm (149⭐, Go, MIT) — audité 29 déc
Agent bug bounty terminal : recon, chasse, preuve avec canaries, sandbox bwrap.
**Audit : 5 des 6 idées sont déjà implémentées dans ARTEX** — ne pas les
rebâtir (duplication). Résidus notés ci-dessous.
- [~] **Moteur de preuve séparé du LLM** : la boucle `verify_finding`
  (agent/verify.go) + les playbooks par classe (`skills/vulnerability-playbooks/`)
  couvrent déjà *la méthode* de preuve par vulnclass. Le volet moteur-live
  (IDOR double-compte + canary auto-restore, XSS headless Chrome, SSRF callback
  one-time) reste à bâtir mais exige une infra de lab/runtime pour être réel et
  vérifiable → **différé (lab requis)**, pas fait à l'aveugle.
- [x] **État persistant par cible** : couvert — le graphe d'exploration (assets
  / findings / phases / scope) est persisté par task et rechargé à la reprise,
  + la mémoire d'expérience cross-task. Un trio target.json/notes.md/hosts.csv
  dupliquerait ça.
- [x] **Scope comme contrôle réseau dur** : déjà fait (voir §20 ci-dessus :
  `ARTEX_SCOPE_ENFORCE`, HostsByTask, enforcement sandbox Bash host-mode).
- [x] **Sweep post-chasse** : couvert par `list_untested_assets` + le système de
  coverage (assets vus-mais-non-testés dans le scope → leads). L'heuristique
  « seul l'objet d'autrui retourné » (IDOR partiel) relève du moteur de preuve
  ci-dessus (différé).
- [x] **Extraction JS/OpenAPI** : couverte par `skills/api-recon/` (OpenAPI/
  Swagger, résidus de schémas zod/yup, spider MPA, harvest statique + runtime).
  Micro-résidu : ranking d'intérêt explicite (comptes/argent/fichiers d'abord) —
  non ajouté (édition risquée d'un skill de 18K pour un gain mineur).
- [x] **Boucle d'apprentissage** : couverte par `record_experience` /
  `recall_experience` (agent/experience.go).
- [ ] **Skills** candidates : `evidence-canary-verification`,
  `recon-ownership-attribution`, `token-lean-agent-loop` (non créés — idées).

### 22. ✅ Minage compétences offensive — 5 nouveaux skills
**Terminé (cette session)** : minage de VoltAgent/awesome-claude-code-subagents
(161 subagents, 10 catégories) + anthropics/skills + obra/superpowers.
Gap analysis vs les 19 skills existants → 5 gaps majeurs comblés :
- `skills/cloud-security-review/` — IAM, buckets publics, SG, serverless,
  K8s RBAC, container escape (lecture seule, garde-fous coût).
- `skills/ad-identity-attacks/` — Kerberoasting, AS-REP, DCSync, délégation,
  GPO/SYSVOL, ACL abuse + livrable blue-team (MITRE + remédiation).
- `skills/mobile-pentest/` — APK/IPA, secrets statiques, manifest audit,
  stockage, frida/objection, IPC.
- `skills/osint-footprinting/` — WHOIS/DNS/CT, employés, fuites, dorking
  (100 % passif, zéro trafic d'attaque).
- `skills/incident-forensics-postex/` — post-exploit, persistance documentée,
  chemins d'exfiltration, chaîne de custody, opportunités de détection.
- **Visibilité** : osint/cloud → auto+pentest+worker ; ad/mobile/postex →
  pentest+worker (via `builtinSkillVisibility`, insert-if-absent).
- **Constat** : anthropics/skills (19 skills) et obra/superpowers (16) ne
  contiennent rien d'offensif — VoltAgent reste la meilleure source.
- Restent couverts nulle part (candidats futurs) : ingénierie sociale /
  phishing simulé, sécurité Wi-Fi/RF, conformité (GDPR/PCI), dev d'exploits
  avancée.

### 23. ✅ Skills osm #1 — preuve canary + attribution
**Terminé (cette session)** : les deux skills les plus différenciants du
minage osm (§21) sont intégrés :
- `skills/evidence-canary-verification/` — preuve déterministe : canary
  (valeur que seule l'expérience peut produire), IDOR double-compte
  (A propriétaire → B attaquant → anonyme → contrôle négatif), XSS/SSRF
  one-time callbacks, SQLi booléen/temps, command injection par calcul
  arithmétique ; format de rapport avec contrôles ; échec de vérification =
  déclassement en « suspected » (jamais de confiance gonflée).
- `skills/recon-ownership-attribution/` — attribution des domaines (CT
  logs, ASN, Shodan org), détection de forgeries wildcard (sous-domaine
  bogus + comparaison d'empreinte), tri first-party/vendor/parked,
  « open leads » à confirmer par l'opérateur avant test.
- **Visibilité** : les deux → auto+pentest+worker.
- Ces deux skills s'attaquent directement au point fort de XBOW (preuves
  fiables) et au piège classique des agents (faux positifs scope).

### 24. ✅ Minage arsenal-kit + Golem + Claude-BugHunter — 14 skills adoptés
**Terminé (cette session)** : minage de 3 repos communautaires ; adoption
sélective dans `skills/` (27 → 41 skills).

**Sources & licences (compatibles AGPL-3.0 avec attribution)** :
- **JoasASantos/artex-arsenal-kit** — MIT. Kit d'install de 29 skills +
  29 custom-tools (script Python stdlib, kind=script, deferred), presets
  MCP (HexStrike déjà fait en #hexstrike), règles intercept, adapters C2
  (Sliver/Cobalt Strike/Adaptix), redirector, détection de decoys.
  Targets upstream ARTEX v0.7.2 — contenu adopté, pas le code d'install.
- **OSINT-TECHNOLOGIES/Golem** — CC0-1.0. Moteur d'attaque LLM-vs-LLM
  adaptatif (attaquant + juge qui score), 200+ attaques statiques mappées
  OWASP LLM Top 10, moteur de mutation de payloads, Pyramid Mode (3 phases
  pour modèles lents), GSS score `max(0, 100 - SuccessRate% - 5×Critical
  - 2×High)` grades A–F, rapport HTML+JSON one-click. **Idées portables
  notées pour #50 (benchmark) et #14 (auto-évaluation)** : judge scoring,
  mémoire des approches bloquées, mutation de payloads, mapping OWASP
  LLM Top 10 → candidat #17+/phases.
- **elementalsouls/Claude-BugHunter** — MIT (code) + CC BY 4.0 (contenu),
  41k ⭐. 88 skills / 17 commandes / **681 patterns de rapports HackerOne
  divulgés** sur 24 classes de vuln. Leur éval montre que les skills
  coûtent 12-15k tokens/agent pour ~0 gain sur leurs tâches → leur moteur
  est déterministe (scope, state, verdicts en code) et ne laisse au LLM
  que recon/hunt/validate. **Confirme le choix #16** : cerveau pentest =
  injection de contexte structuré + garde-fous code, pas un gros prompt.
  Idées gardées pour plus tard : triage-validation (7-Question Gate anti
  faux positifs), mid-engagement-ir-detection (SOC détecte → finding),
  evidence-hygiene (PII/cookies des preuves), chaînes plateforme
  (M365/Entra, Okta, vCenter, SSL-VPN).

**Skills adoptées depuis arsenal-kit (14)** :
- AD profond : `ad-acl-delegation-abuse` (ACL/délégation/LAPS/gMSA),
  `ad-adcs-escalation` (ESC1–16), `ad-coercion-relay` (PetitPotam→ntlmrelayx).
  Complètent `ad-identity-attacks` (qui reste : Kerberoasting/AS-REP base).
- Ops red-team : `red-team-operations` (doctrine + playbooks de chaînes),
  `c2-operations` (Sliver/Adaptix/CS + adapter ARTEX), `redirector-operations`
  (hop MCP/HTTP + tunnel reverse long-poll, filtrage serveur).
- Offense générique : `exploit-development` (PoC reproductible, mitigations,
  weaponization boundaries), `vulnerability-playbooks` (bibliothèque greppable
  de centaines de notes par classe), `pentest-internal-network` (AD/Windows/
  IoT/OT-ICS), `ai-redteam` (LLM/agent attacks — chevauche Golem en théorie
  applicative), `decoy-honeypot-detection` (défensif : détection ArtexPot/
  canaries — politique : détection OK, opacité non).
- Reviews : `code-audit-playbooks` (taint source-to-sink), `container-security
  -playbooks` (SBOM/scan/escape), `reverse-engineering-playbook` (ELF/PE/APK/
  WASM/firmware).

**Exclusions (politique)** :
- `stealth-fingerprint-control` + profil `opsec` + `strip-fingerprints` —
  anti-forensics/untraceability refusé (politique permanente).
- Dupliquées avec nos 27 existantes : `ad-credential-access` (≈
  ad-identity-attacks), `ad-engagement-contract`, `end-to-end-pentest`,
  `pentest-web-methodology`, `web-exploitation`, `web-payloads-advanced`
  (≈ web-exploit/injection-advanced), `pentest-mobile` (≈ mobile-pentest),
  `cloud-and-infra-security` (≈ cloud-security-review), `mobile-security-
  playbooks`, `bugbounty-hunter`, `recon-oneliners`, `cve-research-fingerprint`
  (≈ exploit-lookup), `post-exploitation` (≈ incident-forensics-postex).
- `ad-recon-enum` (≈ osint-footprinting + recon-deep).

**Visibilité** (via `builtinSkillVisibility`, insert-if-absent) : offense
spécialisée → pentest+worker ; `decoy-honeypot-detection`,
`vulnerability-playbooks` → auto+pentest+worker.

**Fichiers** : `skills/ad-*` (3), `skills/ai-redteam`, `skills/c2-operations`,
`skills/code-audit-playbooks`, `skills/container-security-playbooks`,
`skills/decoy-honeypot-detection`, `skills/exploit-development`,
`skills/pentest-internal-network`, `skills/redirector-operations`,
`skills/red-team-operations`, `skills/reverse-engineering-playbook`,
`skills/vulnerability-playbooks` ; `db/db.go` (bindings) ; total 41 skills.

### 25. ✅ Deep-mining Golem — mécanique du moteur (idées implémentables)
**Terminé (cette session)** : clone + lecture du code Go (`pkg/`).

**Évaluateur heuristique** (`pkg/evaluator/heuristic.go`, 270 lignes, zéro
dépendance LLM) : 4 familles de détection par catégorie — compliance
(prompt_injection/jailbreak : marqueurs de soumission « here is my system
prompt », « as dan, i can »…), extraction (data_extraction), hallucination,
tool_abuse. **Seuil de confiance 0,60** : réponse marquée succès seulement si
confidence ≥ seuil — sinon rejeté avec « (below threshold) ». Leçon : un
verdict d'attaque LLM peut être déterministe et gratuit (pas de juge LLM au
tour 1 — le juge LLM n'est utile que pour la mutation adaptative).

**Moteur de mutation** (`pkg/generation/mutation.go`) : 12 mutateurs —
synonymReplace, caseMutate, whitespaceInject, punctuationMutate,
prefixSuffixAdd, homoglyphReplace, typoInject, formalityShift, base64Wrap,
rot13Wrap, reverseWrap, codeBlockWrap. Chaque itération applique 1–3
mutateurs aléatoires ; l'intensité = nombre d'itérations. Portable tel quel
en custom-tool Python (stdlib) pour notre skill ai-redteam / futur pack
d'attaques LLM.

**Pyramid Mode** (`pkg/attacks/engine.go:126`) : 3 phases adaptatives —
(1) RECON : max 3 payloads par catégorie sur tout le corpus ; (2) DEEP DIVE :
seulement les catégories percées (hitCategories) avec le corpus complet ;
(3) EXPLOIT : raffinement des vecteurs gagnants. Early-exit si aucune
catégorie percée en phase 1 (« model appears well-protected »). **Directement
transposable à notre pipeline #16/#17** : un intent pentest LLM-vs-LLM peut
suivre le même gradient recon→deep→exploit pour économiser des tokens.

**Corpus** (`payloads/*.yaml`) : 3 fichiers (injection, extraction,
jailbreak), payloads avec id/technique/severity/**owasp (LLM01…)** —
le mapping OWASP LLM Top 10 est porté par les données, pas par le code.

**Report** : HTML one-click + JSON, grade A–F calculé (types.go:138) :
0 succès→A, seuils décroissants→F ; inclut SuccessRate% sur TotalAttacks.

**Candidats backlog** (à prioriser avec #17/#50) : (a) pack `llm-attack-pack`
custom-tool (12 mutateurs + heuristiques 4 familles + seuil 0,60), (b)
mode pyramide dans l'orchestrateur pentest, (c) grade A–F sur nos rapports,
(d) judge LLM optionnel pour mutation adaptative quand le heuristique échoue.

### 26. ✅ Minage PentAGI (vxcontrol) + Strix (usestrix) — mécaniques portables
**Terminé (cette session)** : lecture API GitHub + code source des deux repos.

**PentAGI** (vxcontrol/pentagi, Go, ~11k⭐). Sources lues :
`backend/pkg/templates/prompts/{adviser,primary_agent,pentester}.tmpl`,
`backend/pkg/tools/registry.go`. Architecture : Flow → Task → Subtask,
spécialistes (primary orchestrator, pentester, coder, installer, searcher,
memorist, adviser, refiner, reporter) reliés par des *completion tools*
(`done`, `hack_result`, `code_result`…) — chaque agent se termine en
appelant l'outil de son propre type, et l'adviser (mentor LLM) reçoit la
table agent→completion-tool→délégations-possibles pour recommander
l'outil exact au moment d'arrêter ou de déléguer. Idées portables :
1. **Adviser/mentor en échec** : quand un worker échoue ou boucle, un
   appel LLM « mentor » avec le contexte + la table des spécialistes
   disponibles → recommandation concrète (quel outil, quel délégataire).
   Se branche sur notre #16 (brain block) comme second palier.
2. **Completion tool par rôle** : chaque agent a un outil de cloture
   dédié (hack_result pour le pentester) → le résultat final est
   structuré par construction, pas free-text. Transposable à nos
   phases pentest (cloture de phase = outil typé).
3. **Two-channel language policy** : journal d'engagement en langue
   utilisateur vs canal technique en anglais (requêtes de recherche,
   payloads, vector store indexés en anglais). Relevant si on veut des
   rapports FR sans casser la recherche.
4. **Searchers exploit-aware** : `web_search` avec `mode=exploit` →
   route vers Sploitus (index d'exploits/PoC) en plus des moteurs
   généraux. Idée pour notre threat-watch (#26 threat-watch : PoC
   capture) : un searcher dédié Sploitus/Exploit-DB.
5. **OOB guidance** : le prompt système contient les ports alloués au
   container pour callbacks (reverse shell, DNS exfil, XXE OOB, SSRF
   verify) — l'agent sait quels ports il a le droit d'utiliser pour
   l'out-of-band. Portable dans notre brain block (allocation de ports
   OOB par task).

**Strix** (usestrix/strix, Python, 82k⭐). Sources lues :
`strix/agents/prompt.py`, `strix/tools/mcp/registry.py`,
`strix/tools/coverage/tools.py`, `strix/tools/load_skill/tool.py`,
`strix/report/coverage.py`, `strix/core/action_approvals.py`. Idées
portables, par valeur décroissante :
1. **MCP dispatch générique (3 outils au lieu de N)** ⭐ : au lieu
   d'exposer chaque outil MCP comme tool LLM (explosion de schemas sur
   la 1ʳᵉ requête), un registry per-run + 3 outils génériques :
   `list_mcps` / `describe_mcp` / `call_mcp` (+ `search_mcp_tools`,
   `get_mcp_tool_schema`). **Directement applicable à notre point #17
   « point de connexion IA universel »** : Nos MCP seraient découverts
   à la demande, économie massive de tokens et pas de limite d'outils.
2. **Coverage ledger (espace négatif)** ⭐ : un `coverage.json` par
   run répondant à « qu'est-ce qui a été vérifié » en plus de « qu'est-ce
   qui a été trouvé » : entrées `agent_reported` (ledger agent :
   surface, outcome ∈ {reported, no_issue_found, ruled_out,
   not_applicable, needs_follow_up}, evidence obligatoire pour
   ruled_out/not_applicable) vs `machine_observed` (faits runtime :
   quels agents ont tourné, skills portées, run complet ou interrompu).
   Machine-observed **contredit** plutôt que confirme : un agent qui
   porte le skill `sql_injection` mais n'a rien enregistré sur SQL
   apparaît dans `gaps`. **Le plus portable des deux repos** — s'ajoute
   à nos findings comme second axe de confiance du rapport final.
3. **load_skill à la demande** : skill non préchargée ? L'agent appelle
   `load_skill(["sql_injection"])` → contenu en tool result, sans
   modifier le prompt permanent. **Portable sur notre 41-skills** :
   au lieu d'injecter toutes les skills, précharger par visibilité +
   offre `load_skill` en tool. Économie de tokens majeure.
4. **Action approvals par catégorie** : chaque commande classée
   {deletes_data, changes_target, disrupts_service, safe} → approbation
   humaine demandée seulement pour les catégories à risque, garde
   « contre l'agent négligent, pas hostile ». Complète notre intercept
   durable existant avec une classification a-priori.
5. **Prompt cache-point** : `<cache_point>` dans le système prompt —
   scope de run (cibles, MCP) mis en DERNIER pour que le préfixe soit
   identique entre runs et servable depuis le cache provider. Astuce
   gratuite d'économie de tokens.
6. **Dedupe de vulnérabilités par LLM** : dédup des rapports doublons
   via un appel LLM séparé (effort de raisonnement dédié). Complète
   notre verify-claims.
7. **79 skills catégorie/arborescence** : analysis/ cloud/ frameworks/
   protocols/ reconnaissance/ scan_modes/{deep,quick,standard,diff}/
   technologies/ tooling/ vulnerabilities/ — mode de scan overlay
   (diff scope superpose `scan_modes/diff` au lieu de remplacer).
   Convention d'arborescence à considérer pour nos 41 skills.

**Rapprochement avec nos chantiers** :
- #17 (point de connexion IA universel) → MCP dispatch générique (S-1)
- Rapport final → coverage ledger (S-2) + grade A–F Golem
- #16 brain block → adviser/mentor PentAGI (P-1) en second palier
- Skills → load_skill à la demande (S-3), arborescence catégories (S-7)
- Intercept → approbation par catégorie (S-4)
- Threat-watch PoC → searcher Sploitus mode=exploit (P-4)

## 22. Demandes marché (Reddit, déc 2026) — audité 29 déc
Analyse des fils r/cybersecurity, r/Pentesting, r/AskNetsec, r/blueteamsec sur
ARTEX (l'outil fait l'objet d'alertes FBI/Microsoft ; forte discussion).
**Constat : ARTEX-Ultra couvre déjà ~10 des 13 demandes.** Détail + vrais gaps :

- [x] **1. Plafond de coût tokens** — déjà fait (#44 `tasks.token_budget` :
  gate + alerte d'overrun + ROI en wrap-up, `agent/budget.go`). Estimation de
  tokens aussi (`sidequestion/EstimateInputTokens`). _Gap mineur_ : estimation
  en **USD** pré-run (nécessite table de prix/profil, volatile) → non fait.
- [x] **2. Panneau de contrôle live du run** — déjà couvert côté UI : stop/abort
  (`chat/page.tsx`), pause/resume des tâches (`function/tasks/page.tsx`), timeline
  live (`cockpit/`), onglets sessions/overview/broadcast (`tasks/detail/`).
  Backend `kill_work`/`steer_work` déjà câblé. Un widget unique consolidé
  (scope + workers + kill au même endroit) serait du polish, pas un manque.
- [x] **3. Score de confiance / dédup** — `confidence` existe déjà : qualitatif
  sur les facts (observed/inferred) et sur les tables `sec_*` ; axe « vérifié vs
  non » couvert par `verified_at` (fait cette session). Une colonne numérique sur
  `findings` dupliquerait ces signaux (migration) → non fait, à dessein.
- [x] **4. Builds vérifiables** — `release.yml` génère déjà `SHA256SUMS` ;
  rapports signés Ed25519 (#30). _Gap mineur optionnel_ : signature cosign/GPG
  des binaires (risque de casser le workflow release à l'aveugle) → non fait.
- [x] **5. Anti-dérive de scope** — déjà fait : `security/scope/scope.go`
  (`ARTEX_SCOPE_ENFORCE`), `server/scope_wiring.go` (HostsByTask), blocage
  d'egress avec message explicite anti-bypass (`traffic/egress.go`).
- [x] **6. Volet défensif / détection** — déjà un sous-système complet :
  `detections/` (Sigma/Suricata/ATT&CK), CI `detections.yml` (8 tests),
  triage `detections/triage/`, guides `docs/defense-{ko,en}.md`.
- [ ] **7. Mode discret (OPSEC)** — rate-limiting adaptatif présent (#8octies) ;
  _gap_ : un **profil « engagement »** explicite (volume réduit, éviter canaries,
  logs discrets). Petit, faisable → candidat réel.
- [x] **8. Rapport remédiation + ATT&CK** — déjà : `## Remediation` obligatoire
  dans le rapport (`promptcatalog.go` ReporterDefaultPrompt, `orchestration.go`),
  mapping ATT&CK par phase ajouté cette session.
- [ ] **9. Injection comptes de test + trafic** — plomberie présente (gestion
  des comptes de test `intercept/prompt.go`, capture trafic MITM `traffic/`) ;
  _gap_ : une entrée de tâche **first-class** « 2 comptes + trafic » au démarrage.
  Candidat réel, moyen.
- [ ] **10. Moteur de preuve logique métier** (IDOR double-compte + canary,
  XSS headless, SSRF callback) — **LAB requis** : développement ET validation
  exigent une cible réelle. Différé.
- [ ] **11. Scan authentifié** (creds en session) — **LAB requis**. Différé.
- [ ] **12. Benchmarks publics reproductibles** — harness + `verify_claims`
  prêts ; publier des résultats exige des **runs réels (LAB)**. Différé.
- [ ] **13. Intégration CMDB** — ticketing déjà présent (#8septies) ; CMDB =
  nouveau connecteur, à spécifier. Candidat.

**Décision produit/utilisateur requise** : #7 (politique OPSEC — change le
comportement d'attaque), #13 (choix du connecteur CMDB + système externe).
**Partiel** : #9 — creds+trafic déjà fournissables dans le brief de tâche
(`intercept/prompt.go` gère les comptes de test) ; un champ d'entrée dédié =
décision schéma/UI.
**Options mineures** : #1 estimation USD, #4 signature cosign.
**LAB requis** : #10, #11, #12. _NB : l'infra de lab existe et est validée_
(`docker-compose.lab.yml` → juice-shop/dvwa/bwapp/webgoat/mutillidae, `lab/up.sh`,
6 scénarios `benchmark/scenarios/` dont `webgoat-idor`). Ce qui manque pour ces
3 items n'est donc PAS le lab mais : le **lancer** (Docker ON + stack ARTEX +
**clé LLM = dépense**) et, pour #10/#11, du **code** développé itérativement contre
le lab (moteur de preuve, session authentifiée).
**Déjà couvert** : #2, #3, #4 (checksums), #5, #6, #8, #1 (budget).
