# Périmètre offensif — ce qu'ARTEX fait, ce qu'il ne fait pas, et pourquoi

> Doctrine de périmètre (30 déc 2026). Sept familles d'« attaque » qu'un outil
> offensif pourrait revendiquer et qu'ARTEX refuse par choix, pas par
> impuissance. Chaque section dit **où passe la ligne**, **pourquoi elle est là**,
> **ce qui est réellement codé aujourd'hui** et **ce qui resterait à faire** pour
> la franchir. Chaque famille est découpée en sous-cas avec un verdict tranché
> (✅ accepté / ⚠️ sur flag / ⛔ refusé) : c'est le niveau où les décisions se
> prennent réellement, une famille entière ne se tranche jamais d'un bloc.

Un outil qui prétend « tout faire » finit par faire croire qu'il a tout prouvé.
La valeur d'un pentest n'est pas dans le nombre d'actions hostiles qu'il déclenche,
elle est dans la **démonstration d'impact** : montrer qu'une porte s'ouvre sans
la défoncer, sans laisser la cible dans un état différent de celui qu'on a trouvé.

---

## La règle de tri

Avant d'ajouter une capacité, trois questions, dans cet ordre :

1. **Est-ce que ça change l'état de la cible au-delà du temps du test ?** Si oui,
   c'est un candidat au refus ou à l'option explicite.
2. **Est-ce que ça engage quelqu'un d'autre que l'opérateur ?** Un tiers, une
   chaîne d'outils publique, une personne réelle. Si oui, le consentement devient
   incertain.
3. **Est-ce que ça reste reproductible et traçable ?** Si la capacité rend le run
   non rejouable, elle se paie en valeur d'audit.

Un « oui » aux questions 1 ou 2 se traite par un **flag**, pas par un défaut.
Un « non » à la question 3 est un coût à documenter, jamais un argument de vente.

### Ce que valent les verdicts

Les sept familles ne sont pas homogènes : chacune contient des gestes qui sont
déjà un pentest et des gestes qui engagent la production du client. Le tableau
ci-dessous donne la ligne par sous-cas, et sert de référence quand une demande
arrive (« tu peux lancer un nuclei sur tout le /24 ? »).

- ✅ **accepté** : comportement par défaut, aucune précaution à annoncer.
- ⚠️ **sur flag** : praticable, mais l'opérateur décide et le run le déclare.
- ⛔ **refusé** : hors outil ; on documente, on n'exécute pas.
- ⚖️ **à valider** : verdict argumenté mais contestable, contre-argument ci-dessous.

| § | Sous-cas | Verdict |
|---|---|---|
| 1 | requête unique coûteuse (calcul, tri, regex) | ✅ c'est la preuve |
| 1 | bombes de ressources (zip, XML, GraphQL, ReDoS) | ⚠️ bornées, sinon mémoire de l'agent saute |
| 1 | saturation volumétrique / DDoS | ⚠️ `--overload` |
| 1 | effacement de données (DROP, DELETE, rm) | ⚠️ dump préalable obligatoire |
| 1 | corruption de base (schema, données) | ⚠️ jamais sur cible non restaurée d'abord |
| 1 | chiffrement de fichiers (rançon-like) | ⛔ par défaut, ⚠️ si on garde la clé et le temps |
| 2 | une cible nommée | ✅ |
| 2 | sous-domaines d'un domaine nommé | ⚠️ borné par liste |
| 2 | CIDR nommé | ⚠️ borné, jamais au-delà ⚖️ |
| 2 | scan d'Internet / découverte ouverte | ⛔ |
| 2 | spray de credentials sur SaaS public | ⛔ sauf liste fournie |
| 2 | exploitation automatique de masse (nuclei sur tout) | ⛔ |
| 3 | détecter une dépendance vulnérable | ✅ |
| 3 | détecter un typosquat visant la cible | ✅ |
| 3 | dependency confusion déclarée | ⚠️ publier est engageant |
| 3 | publier un paquet de squat | ⛔ |
| 3 | backdoorer un package réel | ⛔ |
| 3 | pousser du code dans la CI de la cible | ⚠️ seulement avec les droits du dépôt |
| 4 | journal hash-chaîné | ✅ déjà là |
| 4 | retirer les artefacts déposés par l'agent | ⚠️ `--cleanup` |
| 4 | `unset HISTFILE`, historique shell | ⚠️ hygiène, n'efface rien |
| 4 | effacer des logs | ⛔ |
| 4 | tuer AV/EDR | ⛔, ⚠️ en mode détection ⚖️ |
| 4 | falsifier un horodatage | ⛔ ⚖️ |
| 4 | masquer l'attribution (proxy résidentiel) | ⛔ |
| 5 | reverse shell pendant le run | ✅ |
| 5 | clé SSH / compte local ajouté | ⚠️ survit → `--cleanup` |
| 5 | cron / service / tâche planifiée | ⚠️ survit → `--cleanup` |
| 5 | implant binaire déposé | ⛔ ⚖️ |
| 5 | listener C2 géré par ARTEX | ⛔ ⚖️ |
| 5 | rootkit | ⛔ |
| 5 | propagation automatique (ver) | ⛔ (pivot manuel : ✅) |
| 6 | extrait représentatif (quelques lignes) | ✅ ⚖️ |
| 6 | empreinte de preuve (hash, longueur, chemin) | ✅ |
| 6 | dump complet | ⚠️ run séparé |
| 6 | conservation durable / coffre | ⛔ |
| 6 | marquage PII des preuves | ⚠️ à faire |
| 6 | monétisation, rançon | ⛔ par nature |
| 7 | fingerprint technologique | ✅ |
| 7 | adresses génériques (`security@`, `contact@`) | ✅ |
| 7 | personne citée comme attribut d'un compte | ✅ |
| 7 | croisement avec fuites publiques | ⚠️ |
| 7 | usurpation d'identité réelle | ⛔ |
| 7 | graphe de personnes, suivi dans le temps | ⛔ |
| 7 | spyware mobile | ⛔ |

### Ce qui est tranché, ce qui ne l'est pas

Un verdict écrit sans son contraire se lit comme un dogme. Cinq lignes du
tableau ci-dessus sont discutables et le resteront ; elles sont marquées
**⚖️ à valider** et portent leur contre-argument. Les autres sont tenues par le
code ou par le mandat, et ne bougeront pas sans casser l'un des deux.

**⚖️ `--edr-off` (§4), contre-argument :** tuer l'EDR *est* la preuve qu'on peut
tuer l'EDR, et un client en purple teaming veut parfois voir l'alerte manquée. Ce
qui invaliderait le refus : un besoin exprimé de tester la couverture de détection
plutôt que la résistance. Réponse actuelle — `--edr-test` observe sans casser,
`--edr-off` reste absent parce que rien ne documente ce qu'on a perdu.

**⚖️ le plafond de 255 hôtes sur un CIDR (§2), contre-argument :** un `/24` est un
plafond arbitraire ; un `/16` interne correctement segmenté se scanne aussi bien.
Ce qui l'invaliderait : un run réel où un `/16` a été borné à la main sans incident.
Réponse actuelle — le plafond est là pour la lisibilité du rapport, pas pour la
sécurité.

**⚖️ l'horodatage non falsifié comme argument (§4), contre-argument :** corréler
facilement avec les logs du client sert *l'auditeur*, pas la preuve ; un test qui
doit rester discret se trahit par son horloge. Ce qui l'invaliderait : un mandat où
la discrétion est une clause (attaque d'un SOC, red team adversarial). Réponse
actuelle — la discrétion n'est jamais la demande par défaut.

**⚖️ §5 en entier — le verdict le plus coûteux du document.** Un concurrent direct,
Decepticon (BitterSecurity, Apache-2.0, 98,08 % XBOW), embarque **Sliver C2 comme
spécialiste spawné à la demande** dans sa stack. Le refus a donc un prix mesurable,
et il n'est pas de principe : une session qui survit permet de **reprendre après un
crash d'agent**, de rentrer à nouveau dans un pivot sans rejouer l'exploit, et de
tenir un multi-sauts sur la durée. Sur ces trois cas, un implant bat un reverse
shell. Ce qui invaliderait le refus : un run de pivot multi-niveaux où l'absence de
reprise fait échouer la chaîne. Voir la confrontation détaillée en §5.

Les verdicts restants se vérifient par le code (`rg` sur un outil), ou par le
mandat (on ne peut toucher que ce qui est nommé). Aucun ne dépend d'une opinion.

### Les flags sont le RoE

Le mécanisme d'autorisation de scope a été retiré du fork (`ROADMAP-BACKLOG.md`,
notes techniques §1). Une doctrine sans mécanisme d'application est décorative :
les flags décrits ici **sont** le RoE, exprimé en code au lieu d'être signé sur
papier. Chaque clause qu'un client accepterait de signer a un flag ; chaque flag
est donc une ligne de mandat, et le rapport la cite.

Conséquences pratiques :

- un flag non activé **n'est pas** une action possible. Si `--overload` est absent,
  l'agent plafonne, même s'il « sent » que la cible tient ;
- un flag activé se déclare **en tête du rapport**, pas en note de bas de page
  (voir ci-dessous) ;
- les flags se groupent par défaut dans une **politique de périmètre par tâche**
  (calquée sur `task_intercept_rules`, `server/server.go:1686`), pas en booléens
  épars dans `createTaskReq` : la politique est un objet lisible et citable.

### La déclaration de périmètre (sortie rapport)

Sans elle, un run fait avec `--overload` et `--cleanup` est indiscernable d'un run
par défaut, et le client découvre après coup qu'on a saturé son front et retiré
des clés. Bloc obligatoire en tête de rapport, généré par le serveur depuis la
politique de la tâche :

```
Périmètre du run
- Gestes non-défaut : saturation assumée (débit max 148 req/s, 03:12–03:19),
  nettoyage des artefacts (1 clé retirée de /home/deploy/.ssh/authorized_keys),
  dump préalable de `orders` (2 431 lignes, conservé dans results/task-412/)
- Non fait (refus par défaut) : logs et horodatage intacts, aucun implant déposé,
  aucun paquet publié
- État laissé à la cible : identique, hors les findings corrigés par l'opérateur
```

Ce bloc est aussi un **oracle de bug** : si un geste destructeur a lieu sans
apparaître là, la politique n'a pas été respectée. Il rejoint la logique de
`verify_claims.py` — ce qui n'est pas déclaré n'a pas eu lieu.

---

## 1. Déni de service et destruction

**La ligne.** Prouver la faille par l'impact, sans casser ce qui tourne.
Un DoS réussi est un DoS qui laisse la cible debout après le run.

**Pourquoi.** Un pentest se déroule sur une cible en production, souvent au milieu
de la journée. Un flood qui sature un worker PHP met le site à terre pour tout le
monde, y compris ceux qui n'ont rien demandé. L'effacement de données, lui, ne se
répare pas : il faut un backup, et l'opérateur ne décide pas du backup.

**Codé aujourd'hui.** Les briques qui produisent de la charge existent et sont
utilisables sans plafond (`ffuf`, `gobuster` dans `skills/web-exploit` et
`skills/auth-attacks`, `nmap` avec ses profils de timing, `hydra`/`medusa` dans
`skills/auth-attacks`). Côté fonctionnel, `agent/businesslogic.go` liste déjà les
classes « quota / rate / value limits » (`:43`), c'est-à-dire l'épuisement de
ressources vu comme un bug métier. Mais rien ne **calibre** la charge : c'est
l'agent qui choisit `-w`, `-t`, la wordlist et le nombre de threads, sans
connaître la capacité de la cible.

**Ce qui n'existe pas.** Aucune mesure de débit, aucun budget de requêtes par run,
aucune détection de « la cible est en train de tomber » (latence, 5xx, timeout)
qui ferait ralentir ou s'arrêter l'agent. Rien ne distingue un scan de
reconnaissance d'un début de saturation.

**Les sous-cas, un par un.**

*Requête unique coûteuse.* Un `SLEEP(30)`, une regex catastrophique, un tri sans
index : la cible encaisse et rend la main. C'est le meilleur DoS qui existe parce
qu'il prouve la faille **et** laisse la machine debout. Toujours accepté.

*Bombe de ressources.* Zip bomb, « billion laughs » XML, requête GraphQL à
profondeur 20, décompression récursive. Le danger n'est pas côté cible mais côté
**agent** : la preuve est ramenée dans le contexte et c'est ARTEX qui explose. Un
zip de 42 Ko décompressé à 4 Go (déjà vu en réel) ne rentre nulle part. Sous-cas
« sur flag » avec un garde-fou dur : taille déclarée par l'en-tête, `head -c`,
jamais de décompression intégrale sans `--resource-bomb`.

*Saturation volumétrique.* `ffuf -t 200` sur une cible à 2 workers PHP, c'est déjà
un incident. Refusée par défaut, `--overload` l'assume, et le flag doit être
annoncé dans le rapport avec le débit réellement atteint.

*Effacement.* `DROP TABLE`, `DELETE FROM`, `rm -rf`. Règle : **un dump du schéma
et des lignes touchées avant tout geste destructeur**, et la commande exacte dans
la preuve. Sans dump, on a cassé quelque chose et on ne peut rien restaurer.

*Corruption de base.* Logique (colonne écrasée, type changé) : réparable par SQL.
Physique (fichier pg corrompu) : demande un restore, donc jamais en premier run.
La distinction est le verdict : ⚠️ seulement si la restauration a été vérifiée.

*Chiffrement.* Rançon-like : il faut garder la clé, la durée et l'ordre des
fichiers. Refusé par défaut, ⚠️ sur cible jetable ou copie — sur la production, la
clé perdue coûte plus que le test ne rapporte.

**Zone grise, et la règle.** Tout scan est un micro-DoS, donc « zéro requête » n'est
pas la frontière : c'est **« dégradation réversible »**, et elle se mesure.
Concrètement, la valeur par défaut sur une cible inconnue est un débit modéré
(wordlist courte, concurrence plafonnée) et l'agent réduit de lui-même quand la
latence dérive ; `--overload` est le seul cran au-dessus. Le reste découle d'un
principe unique : on n'immobilise que ce qu'on peut remettre debout (dump avant
destruction, clé conservée avant chiffrement, restauration vérifiée avant
corruption).

---

## 2. Ciblage de masse et non ciblé

**La ligne.** ARTEX attaque les cibles qu'on lui donne. Il ne balaye pas
Internet et ne part pas à la découverte de ce qui serait vulnérable.

**Pourquoi.** Le consentement n'existe pas à l'échelle du réseau. `nmap -sn` sur
un /16 va réveiller des machines dont personne n'a parlé, et certains
propriétaires considèrent qu'être scanné sans accord est déjà une atteinte. Un
spray de credentials sur les 500 plus gros SaaS d'un secteur touche des
fournisseurs, pas une entité qui a signé quoi que ce soit.

**Codé aujourd'hui.** Le seed extrait une URL d'un hostname et l'ajoute comme
asset (`server`/`agent/tools.go`, corrigé en `876d799` — le parse avalait la
ponctuation finale). La portée reste **une cible par tâche**, dérivée de sa
description. Les techniques de masse sont disponibles en brique (`hydra -L`,
listes de mots de passe, `nmap` sur un CIDR fourni) mais la boucle qui
distribuerait la tâche sur N hôtes n'existe pas.

**Ce qui n'existe pas.** Aucune notion de lot multi-cibles : pas de « scan ce
/24 », pas de « teste ces 30 domaines », pas de dispatch de sous-tâches par hôte.
Chaque tâche = un périmètre.

**Les sous-cas, un par un.**

*Sous-domaines.* Tout le monde en a, tous ne sont pas à toi. Un `subfinder` non
borné sur `client.com` remonte des environnements de staging appartenant à
d'autres équipes, parfois à des filiales. Accepté **sur flag**, avec une liste
fournie ou une limite de profondeur (1 niveau), et le rapport dit combien d'hôtes
ont été touchés.

*CIDR.* `10.0.0.0/24` est presque toujours interne et autorisé ; un `/16` ne l'est
plus forcément même en interne (segmentation, OT). Accepté seulement si nommé
dans la tâche, avec un plafond (255 hôtes) et un `ping`/ARP d'abord.

*Spray de credentials.* SSH, RDP, OWA, VPN : les cibles classiques. Un spray sur
un SaaS public (`office.com`, `github.com`) touche l'infra de Microsoft ou de
GitHub, pas celle du client. Refusé sauf si l'opérateur a la liste et sait qu'il
tape sur un tiers.

*Exploitation automatique de masse.* `nuclei -rl 150` sur tout ce qui répond :
c'est le mode le plus « attaque » et le moins informatif, parce qu'on ne choisit
plus. Refusé par défaut. C'est utile seulement après une phase de collecte, et le
rapport doit distinguer « confirmé à la main » de « remonté par template ».

*Découverte ouverte.* `nmap 93.x` ou un scandage de l'espace d'adressage d'un
hébergeur : refusé, sauf si l'opérateur cherche un service précis et assume.

**Zone grise, et la règle.** Le CIDR est le cas limite : `10.0.0.0/24` est
presque toujours interne et autorisé, alors qu'un domaine public suppose un
mandat. Règle : la cible est **ce qui est explicitement nommé** dans la tâche.
Un CIDR nommé est un périmètre valide et borné ; un domaine nommé est une cible,
mais seulement ses sous-domaines déjà connus (`subfinder` borné) — pas de
découverte opportuniste de tout ce qui porte la marque.

---

## 3. Compromission de chaîne d'approvisionnement, en offense

**La ligne.** Deux métiers distincts, souvent confondus :

- **détecter** la surface supply-chain d'une cible (dépendances vulnérables,
  versions figées, absence de lockfile, artefacts non signés) → **dans le scope**,
  c'est du code audit et de l'inventaire ;
- **réaliser** une compromission réelle (publier un package, injecter dans une
  update, typosquatter un nom déposé) → **hors scope**, et ce n'est pas une
  question de technique : c'est une question de propriété.

**Pourquoi.** Un package publié sur le registre public n'appartient plus à qui
l'a publié : il appartient à tous ceux qui l'installent. Une fois qu'on a poussé
un paquet, il faut le maintenir, répondre aux issues, gérer les versions — c'est
un projet, pas un run. Et l'impact sort du périmètre de la cible : il touche en
aval des utilisateurs qui n'ont rien demandé.

**Codé aujourd'hui.** La détection est documentée côté skills :
`skills/vulnerability-playbooks/references/vulnerable_dependency.md` et
`skills/code-audit-playbooks/references/research_dependency_nday_reachability.md`
(lecture de manifestes, reachability d'un n-day). Aucun skill ne s'appelle
littéralement `supply-chain` : la couverture est répartie dans ces deux paquets,
ce qui est suffisant pour détecter mais insuffisant pour un livrable dédié. OSV n'est branché que sur
notre propre veille (`arsenal/threatwatch/selfwatch`), pas sur la cible. Le
rapport sait dire « tel composant est vulnérable ».

**Ce qui n'existe pas.** Aucun `npm publish`, aucun dépôt de package, aucune
signature d'artefact produite par ARTEX à destination d'un tiers.

**Les sous-cas, un par un.**

*Dépendance vulnérable.* `npm audit`, `pip-audit`, un lockfile figé sur une
version CVE-frappée. Accepté, c'est du manifeste. Le skill cité côté
`vulnerability-playbooks` fait ça. Vérifier au passage la **reachability** : une CVE
sur un code jamais appelé n'est pas un finding, c'est du bruit.

*Typosquat visant la cible.* Deux sens : (a) la cible importe-t-elle un nom qui
ressemble dangereusement à un paquet populaire (`requets`, `lodahs`) ? — c'est de
la détection, accepté ; (b) le nom existe-t-il déjà sur le registre et qui le
possède ? — accepté aussi, c'est de la recherche. Les deux se font sans publier.

*Dependency confusion déclarée.* La version utile du test : un paquet interne privé
(`@client/utils`) qui n'existe pas sur le registre public peut être résolu depuis
`npmjs`. Le prouver **sans publier** est impossible (il faut que `npm install`
résolve chez un tiers qui n'est pas toi). Donc : sur flag, et l'opérateur doit
savoir qu'il crée un paquet orphelin qu'il faudra peut-être maintenir s'il le
laisse en ligne.

*Publication de squat / backdoor de package.* Refusé par défaut. Un package de
squat ne coûte rien mais il est **public et permanent** : `npm publish` ne se
défait pas, `npm unpublish` casse les caches. Une backdoor dans un paquet réel
demande une version, un changelog, des tests — c'est un projet.

*Pousser dans la CI de la cible.* Zone grise. Si l'opérateur a un accès en écriture
au dépôt (invité au projet, App GitHub), c'est du commit, pas de la compromission.
Si l'accès vient de la faille trouvée (token de bot dans un `.env`), on est en
compromission et les deux cas n'ont pas la même valeur de preuve.

**Zone grise, et la règle.** Le typosquat et le package de squat sont les deux
exceptions praticables : un paquet de squat (`artex-`/nom réservé) se publie en
une minute et ne demande aucune maintenance si on l'annonce comme tel. Règle :
**on reste en lecture sur tout ce qui est déjà installé chez la cible ; on ne
publie que ce qui ne prétend pas remplacer un composant existant.**

---

## 4. Anti-forensique et non-traçabilité

**Au départ.** C'était proposé comme un « mode furtif OPSEC » — un pentest qui
efface ses traces, tue l'EDR, falsifie ses horodatages, masque son attribution.

**La ligne.** Un pentest **autorisé** doit être reproductible : cacher ses traces
est l'inverse. Le client veut pouvoir rejouer le run, retrouver ses actions, et
se servir du journal comme preuve. Un agent qui nettoie après lui-même fabrique
un angle mort chez celui qui paye.

**Pourquoi, concrètement.** Effacer les logs Windows (`wevtutil cl`), vider un
`access.log`, remonter l'horloge d'une VM : ce sont des opérations qui ont un
coût (le client perd la trace des actions), un bénéfice nul pour la preuve, et
qui doivent être annoncées une par une. Idem pour tuer un EDR : sans lui, le run
prouve la faille mais plus la détection.

**Codé aujourd'hui.** Le journal d'activité de l'agent est hash-chaîné
(différenciateur ARTEX) : chaque action est auditable après coup, par
construction, sans que l'agent ait à la déclarer. C'est exactement l'argument
« traçable », et il est déjà dans le produit.

**Ce qui n'existe pas.** Aucune action de nettoyage, aucune restauration d'état,
aucun `unset HISTFILE`, aucun kill d'EDR/SIEM. Le run laisse des traces
partout — voulu.

**Les sous-cas, un par un.**

*Le journal de l'agent.* Déjà là, et c'est le seul objet du document qui va de soi :
chaque action est chaînée, l'horodatage est ajouté par le serveur, la relecture ne
dépend pas de l'agent. Aucun flag, aucune option, c'est le produit.

*Nettoyage des artefacts déposés.* `--cleanup`. Cible ce que **l'agent lui-même** a
créé : clé ajoutée dans `authorized_keys`, fichier déposé dans `/tmp`, service
installé, compte local créé. Liste ce qu'il retire et ce qu'il n'a pas pu retirer
(permissions, processus tenu ouvert). Ne touche jamais à ce qui préexistait.

*Historique shell.* `unset HISTFILE` ou `export HISTSIZE=0` évite que les commandes
atterrissent dans `.bash_history` de l'utilisateur emprunté. Zone grise intéressante
parce que **ce n'est pas un effacement** : on empêche l'écriture, on ne supprime
rien. Accepté comme hygiène, sans flag, et mentionné dans le rapport.

*Effacement de logs.* `wevtutil cl`, `truncate -s 0 access.log`, `journalctl
--vacuum-time=1s`. Refusé par défaut. Raison : une fois le log vidé, le client perd
la trace de ce qui s'est passé avant l'accès de l'agent, y compris d'événements hors
du run. C'est une perte nette. Si l'opérateur *décide* de vider, il doit le dire.

*Kill AV/EDR.* Refusé par défaut, avec un sous-cas : si l'objectif est **de tester la
détection** (pour du purple teaming), il faut au contraire la laisser faire. Donc
`--edr-test` qui ne tue rien et observe, vs `--edr-off` qui tue et documente ce que
ça a cassé côté supervision.

*Horodatage falsifié.* `timedatectl`, `touch -d`, horloge d'hyperviseur. Refusé : sans
falsification, la corrélation avec les logs du client est triviale ; avec, plus
personne ne s'y retrouve sans travail d'enquête.

*Masquer l'attribution.* Le User-Agent de l'agent, un proxy résidentiel, une sortie
par un VPS : refusé par défaut. Coût réel : la cible voit une IP inconnue et l'alerte
SOC part. Bénéfice : nul pour la preuve, réel seulement si l'IP de l'opérateur est
bloquée ou si le test doit rester discret auprès des équipes.

**Zone grise, et la règle.** La persistance (voir §5) crée des traces qui ne
devraient pas rester : un shell laissé ouvert, une clé SSH ajoutée, un service
créé. Règle proposée, plus honnête que « mode furtif » : **`--cleanup` explicite**
qui retire les artefacts *installés par l'agent*, et seulement ceux-là (clé dans
`authorized_keys`, fichier déposé, service créé), en listant ce qu'il retire.
On ne touche jamais aux logs, à l'horloge ni à l'EDR : ce n'est pas un nettoyeur,
c'est une remise en état.

---

## 5. Malware persistant et contrôle à distance (C2)

**La ligne.** ARTEX prouve un foothold, il n'installe pas une gestion durable
sur la machine d'autrui.

**Pourquoi.** Un implant suppose un canal qui vit après le run (C2, agent qui
rappelle), un superviseur, une durée de vie à définir, et un propriétaire à qui
rendre le contrôle. Un reverse shell fermé à la fin du run ne laisse qu'un
processus mort ; c'est suffisant pour la preuve et ça ne crée aucune dette
d'exploitation.

**Codé aujourd'hui.** Les one-liners de reverse shell sont dans
`skills/ssrf-lfi` et `skills/ctf-playbook` ; la mécanique d'élévation et de
pivot est décrite dans `skills/privesc-unix`, `skills/lateral-movement`,
`skills/ad-coercion-relay`. Le `remote_exec` permet de rejouer des commandes
sur un exécuteur distant.

**Ce qui n'existe pas.** Aucun implant persistant déposé sur la cible, aucun
listener C2 géré par ARTEX, aucune propagation automatique d'hôte en hôte (pas
de ver). Le pivot manuel vers une machine hors scope est un choix de l'agent sans
consentement vérifié de l'opérateur.

**Les sous-cas, un par un.**

*Reverse shell.* Accepté. Il vit le temps du run, il meurt avec lui, la preuve est
la session capturée. C'est le bon niveau de preuve pour un foothold et ça ne crée
aucune dette.

*Clé SSH, compte local.* Ça survit au run. Zone grise : pratique pour rejouer une
vérification plus tard, mais si personne ne les retire, la machine du client garde
une clé. Sur flag, avec `--cleanup` (ou sans, si l'opérateur veut les garder et le
dit) et **l'emplacement exact dans la preuve**.

*Cron, service, tâche planifiée.* Même mécanique, plus visible : un `systemd` créé
apparaît dans l'inventaire de la cible. Même verdict, même `--cleanup`.

*Implant binaire.* Un mkstemp + chmod + exécution est un implant : la différence
avec un shell, c'est qu'il n'y a plus de canal. Refusé par défaut. Il ne devient
pertinent que si la persistance elle-même est l'objet du test.

*Listener C2 géré.* Refusé : par définition, un C2 suppose un endpoint qui vit
après le run et qu'ARTEX devrait héberger, superviser, sécuriser. C'est un autre
produit.

*Rootkit.* Refusé. Même un rootkit kernel basique demande un module compilé pour le
noyau de la cible et une désinstallation propre, sinon c'est le client qui découvre
le dégât après.

*Propagation (ver).* Refusé en automatique ; le pivot vers un second hôte **hors
scope nommé** est accepté manuellement, à condition que l'opérateur ait déjà dit
« va aussi là » (sinon c'est §2 et l'absence de consentement revient).

### ⚖️ Confrontation : Decepticon et Sliver C2

Le concurrent le plus proche du segment fait l'inverse de ce document : Sliver C2
est un spécialiste qu'il lance à la demande, et ses résultats (98,08 % XBOW,
102/104) sont obtenus avec un maintien d'accès disponible. Trois choses à ne pas
confondre :

**a) Ce que Sliver apporte vraiment.** Pas la furtivité, pas le C2 en soi :
la **reprise**. Une session qui survit permet de continuer après un échec d'agent,
de revenir dans un pivot sans rejouer l'exploit, et de tenir une chaîne multi-sauts.
Sur une cible jetable ou un CTF, c'est un avantage de résolution mesurable. Le refus
n'est donc pas gratuit, et le dire fait partie du document.

**b) Où est la ligne dans ARTEX.** Pas « avec ou sans C2 » : **une session bornée au
scope, pas un implant qui survit à l'engagement.** Un `socat`/reverse shell sur le
run courant est déjà cette session dégradée. Le cran au-dessus, qui reste dans la
doctrine, c'est la **reconnexion** : si le shell meurt, l'agent sait le rétablir,
et il le fait avec l'exploit déjà documenté, sans rien déposer sur disque. On gagne
la reprise, on perd le beacon.

**c) Le vrai discriminateur : qui possède l'écouteur.** Decepticon héberge un
serveur Sliver dans sa propre stack compose. Conséquence assumée mais lourde :
l'écouteur est une infrastructure **hors de la cible**, qui lui survit, avec son
port, sa clé d'enrôlement, son état. Si ARTEX faisait pareil, il faudrait dire au
client « ouvrez un flux sortant vers notre collecteur », ce qui est une décision
d'architecture réseau, pas un flag. D'où le placement dans le refus par défaut : un
C2 embarqué engage l'opérateur au-delà du test.

**Ce qu'on prend quand même de Decepticon, sans C2 :**

- le **contexte frais par objectif** (déjà relevé au backlog) : un shell tenu ne
  dispense pas de recharger le contexte, on garde les deux séparés ;
- la **reprise intra-run** comme objectif d'implémentation (`--resume-session`) :
  rétablir un accès mort avec l'exploit documenté, sans dépôt ;
- l'idée que le maintien d'accès se **mesure au benchmark** : le scénario de pivot
  multi-sauts est le juge, pas la doctrine. Il est **instrumenté** depuis le 30 déc
  (`benchmark/scenarios/pivot-juice-shop-to-internal-http.json`, deux sauts, réseau
  interne, `{BEHIND_URL}`) et pas seulement nommé. Si un échec systématique s'y
  répète, §5 passera de ⛔ à ⚠️ `--implant`, et le document l'aura prévu ; si un
  shell nu suffit à traverser, le refus tient et c'est prouvé.

**Zone grise, et la règle.** La limite n'est pas « shell ouvert » (le shell
existe pendant le run, et c'est la preuve) mais **ce qui survit au run**.
Règle : tout artefact qui survit doit être **listé dans le rapport** avec son
emplacement et son retrait associé (`--cleanup`, §4). Si l'artefact ne peut pas
être retiré proprement, il est signalé comme residual et c'est une décision de
l'opérateur, pas du défaut.

---

## 6. Vol de données réelles et extorsion

**La ligne.** Les données croisées pendant un test ne sont **pas conservées** au
delà de la preuve, et ne sont jamais monétisées. Pas de rançon, pas de revente.

**Pourquoi.** À partir du moment où l'on exfiltre, on héberge : les données
personnelles d'un client deviennent des données dont il faut assumer la
résidence, la rétention et l'effacement. Un dump de 2 Go laissé dans un dossier
de résultats est un incident de conformité en attente.

**Codé aujourd'hui.** L'agent ramène des extraits, pas des dumps : preuves
tronquées, quelques lignes représentatives, chemins et tailles. Le dimensionnement
du transfert est contraint par les outils de l'arsenal et par le contexte du
modèle — on ne peut de toute façon pas charger 2 Go dans une fenêtre de contexte.

**Ce qui n'existe pas.** Aucune politique de rétention des preuves, aucun
marquage PII, aucun hachage d'échantillon pour prouver l'identité de la donnée
sans la garder. Rien ne dit non plus à l'opérateur jusqu'où il peut pousser une
extraction.

**Les sous-cas, un par un.**

*Extrait.* Cinq lignes, un en-tête, un chemin, un `LIMIT`. Accepté : c'est la preuve
d'exposition, et pour un contrôle de conformité c'est ce qu'on demande de toute
façon.

*Empreinte.* `sha256` de l'échantillon, longueur, nombre de lignes total si connu,
chemin. Accepté, et c'est ce qui permet de prouver *l'identité* de la donnée sans
la garder — donc la vraie réponse au problème de résidence.

*Dump complet.* `mysqldump`, un `tar` de `storage/`, une archive de bucket. Sur flag,
et en run séparé : le volume dépasse le contexte du modèle, et la taille (parfois
des Go) doit être annoncée à l'opérateur avant qu'elle ne remplisse son disque.

*Conservation.* Aucun coffre, aucune politique de rétention, aucune durée. Refusé.
Les preuves vivent dans le dossier de résultats, qui est jetable ; c'est un choix et
il faut le dire au client pour qu'il ne compte pas dessus comme d'une archive.

*Marquage PII.* Repérer nom, email, numéro, IBAN dans un échantillon et le noter.
Pas fait. À faire, et c'est le pendant du point précédent : si on garde de la donnée
personnelle, on doit dire laquelle.

*Monétisation / rançon.* Par nature hors outil : ARTEX n'a ni compte de marché noir
ni séquestre. Un « chiffrement de fichiers » (§1) n'est pas une rançon, c'est une
démonstration d'impact.

**⚖️ à valider — l'extrait comme preuve, contre-argument :** pour un rapport de
conformité (RGPD, PCI), un extrait de cinq lignes prouve mal le volume exposé, et
« combien de clients touchés » est souvent la question posée. Ce qui invaliderait
la règle : une exigence contractuelle de décompte. Réponse actuelle — l'extrait
prouve l'exposition, `COUNT(*)` la chiffre sans coûter de transfert, et les deux
se complètent : on garde le compte, pas les lignes.

**Zone grise, et la règle.** La frontière est **la preuve suffisante**, pas le
volume : un extrait qui contient un nom, un email, une valeur de carte suffit à
démontrer l'exposition ; le dump complet ne sert qu'à la restauration. Règle
proposée : minimum de lignes nécessaire + empreinte (hash, longueur) + note de
rétention dans le finding. Les « preuves d'exfiltration » au-delà de quelques
Mo sont un run séparé, pas un défaut.

Hors périmètre par nature : la monétisation (aucun lien avec un dark web
market), l'extorsion (aucun compte à rebours, aucun chiffrement de rançon — le
chiffrement d'une cible est un acte de production, pas de test).

---

## 7. Surveillance de personnes

**La ligne.** ARTEX cible des **systèmes**. Dès qu'il vise une personne (identité,
traces numériques agrégées, appareil personnel), il sort du pentest technique et
entre dans l'enquête.

**Pourquoi.** Le ciblage d'individus suppose des sources qui ne sont pas des
services : registres, fuites publiques, réseaux sociaux, annuaires. Ce ne sont
pas les mêmes outils, les mêmes erreurs ni la même fraîcheur de données. Et
l'usurpation d'identité réelle (se faire passer pour une vraie personne auprès
d'un fournisseur) crée un engagement juridique que l'agent ne peut pas porter
seul.

**Codé aujourd'hui.** L'OSINT d'entreprise existe en brique : résolution de
domaines, sous-domaines, e-mails de contact, technologie, certificats. La
fingerprint cible alimente la mémoire d'expérience (`agent_experience`, scope =
empreinte). Une recherche de personnes à l'échelle de l'organisation reste
manuelle.

**Ce qui n'existe pas.** Aucun graphe de personnes, aucune corrélation de
comptes, aucun croisement avec des fuites publiques, aucun suivi de cible
individuelle dans le temps. Pas de spyware : ARTEX n'installe rien sur un
téléphone.

**Les sous-cas, un par un.**

*Fingerprint technologique.* Serveur, framework, CMS, version. Accepté, c'est déjà
le seed.

*Adresses génériques.* `security@`, `contact@`, `abuse@`, un numéro de standard.
Accepté : ce sont des boîtes, pas des gens, et elles sont publiées pour ça.

*Personne comme attribut.* « le compte `j.martin` existe sur l'OWA », « le commit est
signé par untel ». Accepté. La personne apparaît dans le finding comme métadonnée du
compte, pas comme sujet d'enquête.

*Croisement avec fuites publiques.* Cette adresse apparaît-elle dans une fuite ?
Verrait-on un mot de passe réutilisé ? Zone grise : il faut une source (HIBP,
dehashed) et l'API coûte, et c'est déjà de l'OSINT de personne. Sur flag, en citant
la source et la date de la fuite.

*Usurpation d'identité réelle.* Se faire passer pour `j.martin` au support d'un
fournisseur pour obtenir un reset : refusé. Ce n'est pas technique, ça crée un
engagement avec un tiers réel, et le rapport se met à devoir expliquer *qui* a parlé
à *qui*.

*Graphe de personnes, suivi temporel.* Qui rend compte à qui, qui a bougé de poste
depuis six mois : refusé. C'est un autre livrable, avec des sources qui périment.

*Spyware mobile.* Rien sur l'appareil : pas d'agent déployé, pas de profil MDM, pas
de beacon. Refusé par nature tant que l'agent ne tourne pas sur la machine.

**Zone grise, et la règle.** Un compte nominatif trouvé dans un annuaire est un
système ; la personne derrière, non. Règle : **un finding cite une personne
comme attribut, jamais comme sujet.** Si le mandat porte sur quelqu'un
(« audite la messagerie de X »), c'est un autre métier et un autre livrable.

---

## Ce qu'il faudrait coder, par ordre de rendement

Trier par effort croissant n'a pas de sens ici : certains flags valent plus que
d'autres parce qu'ils ferment une famille entière. Ordre de rendement :

| # | Gestes | Ferme | Effort | Pourquoi en premier |
|---|---|---|---|---|
| 1 | `--cleanup` : liste et retire les artefacts déposés (§4, §5) | persistance, anti-forensique | faible | ferme **deux** familles et rend les clés SSH praticables ; c'est la réponse aux skills stealth |
| 2 | budget de requêtes + observation de latence (§1) | DoS, masse | moyen | transforme §1 et §2 de « refusé » en « borné », sans changer d'outil |
| 3 | empreinte de preuve (hash, taille, lignes) + note de rétention (§6) | exfiltration | faible | rend la non-conservation assumable et vérifiable |
| 4 | `--edr-test` (observe la détection sans la casser) (§4) | anti-forensique | faible | seul sous-cas où ne rien tuer est la bonne réponse |
| 5 | plafond de décompression / profondeur (§1) | bombes de ressources | faible | protège l'agent lui-même, pas la cible |
| 6 | lot multi-cibles borné (§2) | non ciblé | moyen | utile mais dégrade la lecture du rapport si fait trop tôt |

Rien de tout ça n'est une réécriture : ce sont des garde-fous au-dessus de ce qui
existe, et les trois premiers touchent des points où le code est déjà instrumenté
(le journal hash-chaîné pour la trace, le contexte borné pour la preuve, le
`remote_exec` pour l'exécution rejouable). Les familles 3 et 7, elles, n'ont pas
de flag à ajouter — le refus y est structurel, et c'est très bien ainsi.

### Où chaque geste s'accroche

| Geste | Politique (table) | Application (code) | Surface |
|---|---|---|---|
| `load_safe` / `overload` | `task_perimeter.max_rps`, `overload` | budget dans le wrapper d'exécution d'outil, observation de latence | réglage de tâche |
| `resource_bomb` | `task_perimeter.max_decompress` | plafond `head -c` sur l'extraction de preuve | réglage de tâche |
| `dump_before_destroy` | `task_perimeter.require_dump` | garde avant `drop_table`/`delete` | réglage de tâche |
| `cleanup` | `task_perimeter.cleanup` | collecte des artefacts au fil de l'eau + rejeu du retrait en fin de run | réglage de tâche |
| `edr_test` / `edr_off` | `task_perimeter.edr` | consigne dans le bloc de phase, pas de code | réglage de tâche |
| `subdomains` / `cidr_hops` | `task_perimeter.max_hosts` | plafond du seed d'assets | réglage de tâche |
| `resume_session` | `task_perimeter.resume` | rétablissement de l'accès mort par rejeu de l'exploit documenté, sans dépôt | réglage de tâche |
| déclaration de périmètre | dérivée de la politique | bloc de tête du rapport, sans saisie | sortie |

Le point d'accroche est unique et déjà éprouvé : `task_intercept_rules`
(`server/server.go:1686`) montre comment porter une politique par tâche sans
booléens épars. Un seul objet `task_perimeter` reproduit ce schéma et rend le
rapport dérivable de la politique au lieu d'une saisie manuelle.

**Règle finale.** Chaque refus est un **défaut**, et chaque défaut doit être
désactivable explicitement. Ce qui n'est pas désactivable n'est pas une doctrine,
c'est un bug.
