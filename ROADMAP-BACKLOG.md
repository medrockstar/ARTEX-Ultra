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

### 8. Veille de sécurité mondiale (threatwatch) — sous-agent actif
Attendu : `arsenal/bin/cve-watch.py` (NVD 2.0 + CISA KEV + Exploit-DB RSS +
GitHub advisories/search), cache incrémental `threatwatch/feed/`,
`arsenal/bin/exploit-lookup.py` (capture du code source des PoC publics,
jamais exécuté), `skills/threat-watch/SKILL.md` (collecte→triage→acquisition→
analyse IA→plan d'exploitation conditionné RoE), cron quotidien + alerts.
**À la livraison : vérifier rate limits NVD (5 req/30s sans clé), tester un run réel.**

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
