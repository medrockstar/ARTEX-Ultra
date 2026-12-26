# ARTEX-Ultra — Backlog & Chantiers (fichier de suivi)

> Fichier de suivi vivant : chaque item non fait / restant est noté ici avec le détail.
> Branch de travail : `feature/supercharged` — Repo : ARTEX-Ultra (fork AGPL-3.0 d'Autumn-27/ARTEX)
> Date de dernière mise à jour : 2026-12-26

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

## CHANTIERS EN COURS 🔄

### 8ter. Vague 2 (sous-agents actifs)
- **Cockpit temps réel** (amélioration #31) : web/ + server/cockpit.go — relancé (1er essai : erreur API, rien commité)
- **Budget par engagement** (#44) : agent/ + db/
- **API publique complète** (#35) : server/public_api.go + docs/api/README.md

## CHANTIERS TERMINÉS (suite)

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

---

## À FAIRE — REVUE CROISÉE 🚧 (avant rebuild de l'image)

### 9. ⬜ Exclure les findings "disputed" du rapport final
Le commit verify_finding a laissé un TODO dans db/schema.sql : le rapport final
doit exclure les findings avec `disputed_at IS NOT NULL`.
**Détail :** dans `report/findings.go`, filtrer les findings disputed (les lister
dans une section "Non confirmés (exclu du rapport)" ou les exclure totalement).
Vérifier comment report.go récupère les findings (liste complète ?).
Cohérence avec la nouvelle couche i18n (chaînes déjà localisées).

### 10. ⬜ Vérifier cohérence verify_finding ↔ i18n
`agent/verify.go` et `report/i18n.go` ont été écrits par des agents différents.
Vérifier : build global `go build ./...`, tous les tests (`go test ./...`),
pas de conflit de noms dans db/findings.go.

### 11. ⬜ Vérifier le prompt worker (ligne chinoise ajoutée)
`agent/worker.go` : la consigne "avant prove_goal, rejouer le PoC puis
verify_finding" a été ajoutée en chinois. Vérifier qu'elle est au bon endroit
du prompt et qu'elle ne contredit pas le wrap-up.

---

## À FAIRE — BUILD & DÉPLOIEMENT ⬜

### 12. ⬜ Rebuild de l'image Docker avec l'arsenal complet
Une fois 9-11 faits :
```
cd web && npm run build:static && cd ..
mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 GOARCH=arm64 go build -tags embedui -o dist/arm64/artex ./cmd/artex
docker build -t artex:supercharged .
```
⚠️ Build multi-arch arm64 = couches apt en émulation QEMU (lent). Prévoir 20-60 min.
⚠️ Le .env du deploy dir contient des secrets — ne pas le committer.

### 13. ⬜ Redémarrer l'instance locale avec la nouvelle image
docker-compose (deploy dir). Sauvegarder le volume postgres avant le swap
si changement de schéma (migration idempotente prévue, mais prudence).

### 14. ⬜ Charger les 13 skills en DB (agent_visibility)
Vérifier que le runtime les charge (mécanisme : skills → meta-tool Skill).
Faire une première tâche de test sur une cible vulnérable locale pour valider
que l'agent utilise les skills + l'arsenal (ex: lancer le scénario
juice-shop-sqli-login du benchmark).

### 15. ⬜ Premier run réel du benchmark harness
`python3 benchmark/run.py --scenario juice-shop-sqli-login --mode api`
Générer la première scorecard. Si échec de l'agent : analyser (tooling manquant ?
prompt ? budget turns trop court ?).

---

## À FAIRE — PROCHAINE VAGUE (IA & connexions) ⬜

### 16. ⬜ IA spécialisée pentest au cœur du moteur
Audit fait du mécanisme existant : `llm_profiles` en DB (db/schema.sql:388),
`server/local_gateways.go` (presets gateways locales + discovery, commit e71b3b3),
`agent/provider.go`, spawn_task accepte un llm_profile par sous-tâche.
**Détail à construire :**
- Profils de prompts spécialisés pentest par rôle (recon/exploit/verify/report)
  — actuellement les prompts internes sont chinois, à angliciser progressivement
- Structuration : un "pentest brain" = prompt système expert + méthodologies
  (les skills) + mémoire (voir #11 ci-dessous) + boucle verify_finding
- Garder la couche LLM interchangeable (gateway presets déjà là)

### 17. ⬜ Point d'accès universel pour brancher n'importe quelle IA
L'utilisateur veut un endroit unique où connecter N'IMPORTE QUELLE IA.
Existant : llm_profiles table (provider/base_url/model/api_key ?), presets
locales (ollama etc.). **Détail à construire :**
- UI Settings : formulaire "Connecter une IA" générique (OpenAI-compat :
  base_url + api_key + model ; Anthropic ; ollama local ; Azure ; Bedrock…)
- Test de connexion + liste des modèles détectés (discovery déjà en place)
- doc : comment ajouter un nouveau provider sans code (OpenAI-compatible = 90% du marché)

### 18. ⬜ Mémoire d'expérience (item #11 des 50 améliorations)
Base locale par type de cible : "sur ce framework, la vuln typique est X,
le payload Y marche". Stockage : nouvelle table `agent_experience` ou
fichiers dans un répertoire skills-memorable. Alimentée par l'auto-évaluation
post-tâche (item #14 des 50).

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

---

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
