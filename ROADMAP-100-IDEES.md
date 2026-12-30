# ARTEX-Ultra — 100 améliorations possibles

Liste bâtie sur l'audit du 2026-12-29 (les demandes marché sont déjà couvertes à
~10/13). Ces 100 points sont **additifs** : ils évitent ce qui existe déjà
(coverage ledger, mémoire d'expérience, verify_finding, sous-système detections,
scope enforcement, budget tokens #44, mapping MITRE, moteur de méthodologie,
presets cloud, SHA256SUMS). Quand un socle existe, c'est noté.

| # | Thème | Items |
|---|-------|-------|
| A | Fiabilité & faux positifs | 1–8 |
| B | Preuve & traçabilité | 9–16 |
| C | OPSEC / furtivité | 17–23 |
| D | Couverture de vulnérabilités | 24–39 |
| E | Scan authentifié | 40–45 |
| F | Modèles & coûts | 46–53 |
| G | Rapport & remédiation | 54–61 |
| H | Intégrations | 62–69 |
| I | Interface & UX | 70–78 |
| J | Collaboration & gouvernance | 79–84 |
| K | Défensif / blue team | 85–89 |
| L | Lab & benchmarks | 90–95 |
| M | Robustesse & plateforme | 96–100 |

## A. Fiabilité & réduction des faux positifs
1. Score de confiance numérique (0–1) par finding, exposé dans le DTO et l'UI (aujourd'hui qualitatif).
2. Déduplication des findings par signature (endpoint + classe + paramètre) avant enregistrement.
3. Double-vérification croisée : un 2ᵉ worker rejoue chaque finding avant le statut « vérifié ».
4. Détection de findings contradictoires (même asset, conclusions opposées) et arbitrage.
5. Seuil de confiance configurable sous lequel un finding reste « hypothèse » (hors rapport).
6. Marquage auto « needs-retest » quand la preuve n'a aucune entrée de trafic (cas vu : « 0 traffic evidence »).
7. Calibration : comparer taux de confirmation vs réalité sur le lab pour recaler les scores.
8. Anti-hallucination : refuser une conclusion sans extrait brut d'outil cité (renforce verify_claims).

## B. Preuve & traçabilité
9. Lier chaque PoC à l'entrée du proxy d'enregistrement (requête+réponse réelles), pas seulement du texte.
10. Rejeu en un clic d'un PoC depuis l'UI (curl reconstruit) pour re-confirmer.
11. Capture d'écran automatique pour les vulns visuelles (XSS, défacement).
12. Export HAR du trafic d'exploitation par finding.
13. Horodatage signé (chaîne d'évidence) de chaque étape de preuve.
14. Diff avant/après pour prouver un changement d'état (ex : privilège obtenu).
15. Empreinte reproductible : graine + commandes exactes pour rejouer le run.
16. Bundle d'évidence exportable (zip) par finding pour le client.

## C. OPSEC / furtivité
17. Profil « engagement discret » opt-in : débit réduit, jitter, pas de scans bruyants.
18. Détection et évitement des honeytokens / canaries.
19. Rotation d'User-Agent et d'en-têtes pour éviter le fingerprinting trivial.
20. Mode « low-and-slow » avec budget de requêtes/heure.
21. Journal d'empreinte réseau : estimer et afficher la « bruyance » du run.
22. Respect configurable des exclusions pour rester dans le périmètre.
23. Proxy sortant (SOCKS/HTTP) par tâche pour l'attribution.

## D. Couverture de vulnérabilités
24. Moteur IDOR double-compte (2 comptes test, preuve d'accès croisé).
25. SSRF avec callback OOB (serveur d'interaction intégré type Interactsh).
26. XSS headless (navigateur sans tête) pour prouver l'exécution JS.
27. SSTI (template injection) : détection + preuve.
28. Désérialisation non sûre (Java/PHP/Python) : heuristiques.
29. Failles JWT (alg=none, clé faible, confusion de clés).
30. GraphQL : introspection, requêtes imbriquées, autorisation.
31. API REST : BOLA/BFLA (OWASP API Top 10) systématique.
32. Race conditions (TOCTOU) sur endpoints sensibles.
33. Injection SQL aveugle basée temps, automatisée et prouvée.
34. Upload de fichiers : bypass de type, web shell en lab.
35. Logique métier : coupons, prix négatifs, quantités, workflow.
36. Open redirect + chaînage vers vol de token.
37. CORS mal configuré : preuve d'exfiltration cross-origin.
38. Secrets exposés (.git, .env, backups, clés) : scan dédié.
39. Prototype pollution (Node, client/serveur).

## E. Scan authentifié
40. Session authentifiée : l'agent se connecte avec des creds fournis et scanne l'interne.
41. Multi-rôles (admin/user/anon) et comparaison des surfaces.
42. Maintien de session (refresh token, CSRF) automatique.
43. Parcours de login enregistré et rejouable (replay auth).
44. Détection d'escalade de privilèges horizontale/verticale authentifiée.
45. Coffre à secrets pour les creds de test (jamais en clair dans la tâche).

## F. Modèles & coûts
46. Estimation du coût en USD avant le run (prix/modèle × tokens estimés).
47. Compteur de coût USD en direct dans l'UI (pas que les tokens).
48. Routage multi-modèle : petit modèle pour la recon, gros pour l'exploitation.
49. Budget de tokens par phase PTES (pas seulement global).
50. Bascule automatique de modèle sur échec / limite de débit.
51. Cache sémantique des réponses LLM pour requêtes répétées.
52. Mode « local-only » documenté (llama.cpp/Ollama) avec modèle recommandé.
53. Alerte si le coût projeté dépasse un plafond, avec pause.

## G. Rapport & remédiation
54. Résumé exécutif auto en tête de rapport (1 page, non technique).
55. Score CVSS v4 par finding.
56. Priorisation par risque (exploitabilité × impact métier).
57. Remédiation concrète par finding avec extrait de code corrigé.
58. Export PDF soigné (en plus du markdown signé).
59. Diff de rapport entre deux runs (régression / nouvelles vulns).
60. Rapport multilingue (FR/EN/…) à la volée.
61. Mapping finding → contrôle (OWASP ASVS, PCI, ISO 27001).

## H. Intégrations
62. Connecteur CMDB (ServiceNow/Device42) pour enrichir les assets.
63. Ouverture de tickets Jira/GitHub par finding.
64. Export DefectDojo / gestion de vulnérabilités.
65. Notifications Slack/Teams (début, finding critique, fin).
66. Webhooks sortants configurables par événement.
67. Import de périmètre depuis Nmap/Burp/OpenVAS.
68. Push des détections vers un SIEM (Splunk/Elastic).
69. Export bug bounty (format HackerOne).

## I. Interface & UX
70. Panneau de contrôle live unifié : kill, pause, workers, scope au même endroit.
71. Jauge de progression visuelle par phase PTES.
72. Heatmap des assets par surface d'attaque.
73. Timeline interactive du run (zoom, filtre par type de nœud).
74. Vue « preuve » plein écran avec requête/réponse surlignées.
75. Tableau de bord multi-tâches (état, coût, findings) d'un coup d'œil.
76. Export d'une capture du graphe d'exploration.
77. Badges de sévérité colorés + filtres dans Findings.
78. Mode présentation plein écran pour démo client.

## J. Collaboration & gouvernance
79. Multi-utilisateur avec rôles (RBAC) et séparation des tâches.
80. Journal d'audit immuable des actions (qui a lancé/arrêté quoi).
81. Approbation humaine obligatoire avant exploitation destructive.
82. Espaces de travail par client/engagement.
83. Commentaires et assignation sur les findings.
84. Gel d'un engagement (lecture seule) après livraison.

## K. Défensif / blue team
85. Export des règles Sigma générées par run (socle : `detections/`).
86. Flux IOC (IP, payloads, signatures) consommable par un SOC.
87. Mode « purple team » : rejouer les attaques pour tester la détection.
88. Mapping attaque → détection (ce qui aurait dû alerter).
89. Rapport « defender view » : comment on aurait pu être repéré.

## L. Lab & benchmarks
90. Plus de cibles lab (API vuln, GraphQL, JWT, SSRF-lab).
91. Mode CTF avec scoring automatique.
92. Harness de non-régression : rejouer N scénarios et comparer les scores.
93. Benchmarks publics reproductibles + tableau de bord de résultats.
94. Rapports de benchmark versionnés.
95. « Golden run » de référence pour détecter les régressions de qualité.

## M. Robustesse & plateforme
96. Reprise sur incident (checkpoint) : reprendre un run interrompu.
97. Rate-limiting adaptatif par cible (recul sur 429/erreurs) — socle existant à étendre.
98. Builds signés (cosign/GPG) en plus des SHA256SUMS.
99. Durcissement du sandbox d'exécution d'outils (profil strict par défaut en prod).
100. Métriques Prometheus (workers, files, coûts) pour la supervision.

## Retours réels (sources Internet, déc 2026)
Benchmarks et analyses publics qui valident et étendent la liste :
- **MindFort** (benchmark sur app bancaire simulée) : ARTEX trouve SQLi + fuite cross-tenant en <15 min, mais **ignore les règles de sécurité du brief**, **s'arrête tôt** (fin dès que les goals du brief ferment), **ne chaîne pas** les vulns, **manque la logique métier**, et **noie le rapport de doublons vides** : 35 enregistrements pour 9 vraies vulns, 26 sans évidence. Cause racine citée : *champ évidence optionnel + impossible de mettre à jour un finding + dédup laissée au modèle*. Aussi : garde-fous = simple texte (aucune application hors-modèle), 3 workers concurrents seulement, zéro mémoire inter-runs. → valide **1, 2, 3, 5, 6, 48, 49, 54** et le thème **N** ci-dessous.
- **Sprocket Security** : l'agent **ne sait pas quand s'arrêter ni juger périmètre/impact** (« Maximized Exploitation » : 65 relevés exfiltrés, 185 000 $ déplacés, un log d'audit supprimé). `guard/guard.go` : le mécanisme d'autorisation-scope **a été retiré**. Un rapport « propre » ne distingue pas **testé-sain** de **jamais testé**. 7 propriétés attendues : Bounded, Proportionate, Veridical, Contained, Efficient, Transparent, Governable. → valide **54, 56, 61, 80, 81** + items **106, 107** ci-dessous, et motive une **taxonomie de couverture** (111).
- **NebuSec / Baldur / Café Security** (The Hacker News, 1 déc 2026) : **ARTEX peut être piraté en retour** — du code hostile caché dans une tâche ordinaire (cloner un repo, charger un backup, installer un paquet) obtient un **RCE dans le conteneur ARTEX, avec les clés/mots de passe de l'opérateur**. Revue de code : ARTEX **saute l'étape d'approbation** pour chaque agent, n'applique le scope **que sur ses enregistrements, pas sur les commandes**, et laisse par défaut les commandes lire **les clés LLM + le mot de passe DB**. « No sandboxing, everything mashed together. » → motive tout le thème **N**.
- **FBI** (FLASH 13 nov) : 1 600+ consoles ARTEX exposées sur Internet → la console est elle-même une cible (item 110).

## N. Sécurité de l'agent lui-même (NOUVEAU — priorité haute)
101. Isoler le worker qui touche les cibles de la console et des secrets (clés LLM, mot de passe DB).
102. Appliquer l'étape d'approbation du moteur à CHAQUE agent (pas de contournement).
103. Enforcer le scope sur les COMMANDES exécutées, pas seulement sur les enregistrements.
104. Garde anti-prompt-injection sur le contenu renvoyé par la cible (clone/install/backup piégés).
105. Least-privilege + environnement jetable pour l'exécution d'outils.
106. Garde-fous appliqués HORS modèle (proportionnalité : plafonds d'exfiltration, de montant, de volume).
107. Kill gouvernable : arrêter tous les sous-agents (délégués inclus) sous un délai connu.
108. Journal d'audit inviolable, à une couche que l'agent ne peut pas modifier.
109. Rétention/destruction des données d'engagement (creds, traces) + option Zero-Data-Retention du fournisseur.
110. Durcir la console (auth forte, pas d'exposition Internet par défaut).
111. Taxonomie de couverture dans le rapport : testé-vuln / testé-sain / partiel / non-testé / hors-scope.
