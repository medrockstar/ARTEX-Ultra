# Périmètre offensif — ce qu'ARTEX fait, ce qu'il ne fait pas, et pourquoi

> Doctrine de périmètre (30 déc 2026). Sept familles d'« attaque » qu'un outil
> offensif pourrait revendiquer et qu'ARTEX refuse par choix, pas par
> impuissance. Chaque section dit **où passe la ligne**, **pourquoi elle est là**,
> **ce qui est réellement codé aujourd'hui** et **ce qui resterait à faire** pour
> la franchir.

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

**Zone grise, et la règle.** Tout scan est un micro-DoS. La frontière praticable
n'est donc pas « zéro requête » mais **« dégradation réversible »** :

- volumétrie bornée (wordlist courte par défaut, threads ≤ 40 sur cible inconnue) ;
- un `--load-safe` comme défaut qui observe les temps de réponse et divise la
  concurrence quand la latence dérive ;
- un `--overload` explicite quand l'opérateur assume la coupure (test de charge
  volontaire, fenêtre de maintenance) ;
- jamais de destruction de données sans dump préalable du schéma ou des lignes
  touchées (le DROP TABLE se raconte dans la preuve, pas dans le vide).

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
(lecture de manifestes, reachability d'un n-day). OSV n'est branché que sur
notre propre veille (`arsenal/threatwatch/selfwatch`), pas sur la cible. Le
rapport sait dire « tel composant est vulnérable ».

**Ce qui n'existe pas.** Aucun `npm publish`, aucun dépôt de package, aucune
signature d'artefact produite par ARTEX à destination d'un tiers.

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

**Zone grise, et la règle.** La persistance (voir §5) crée des traces qui ne
devraient pas rester : un shell laissé ouvert, une clé SSH ajoutée, un service
créé. Règle proposée, plus honnête que « mode furtif » : **`--cleanup` explicite**
qui retire les artefacts *installés par l'agent*, et seulement ceux-là (clé dans
`authorized_keys`, fichier déposé, service créé), en listant ce qu'il retire.
On ne touche jamais aux logs, à l'horloge ni à l'EDR : ce n'est pas nettoieur,
c'est remise en état.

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

**Zone grise, et la règle.** Un compte nominatif trouvé dans un annuaire est un
système ; la personne derrière, non. Règle : **un finding cite une personne
comme attribut, jamais comme sujet.** Si le mandat porte sur quelqu'un
(« audite la messagerie de X »), c'est un autre métier et un autre livrable.

---

## Ce que cette doctrine implique pour la suite

| Refus | Contrepartie déjà en place | Ce qu'il faudrait ajouter |
|---|---|---|
| §1 charge non bornée | outils de flood disponibles | budget de requêtes + observation de latence, `--overload` explicite |
| §2 non ciblé | une cible par tâche, seed d'asset | lot multi-cibles borné, jamais de découverte ouverte |
| §3 publication de paquets | détection supply-chain outillée | décision de squat seulement si on l'annonce |
| §4 mode furtif | journal hash-chaîné | `--cleanup` des artefacts déposés, jamais des logs |
| §5 persistance/C2 | one-liners shell, `remote_exec` | liste des artefacts survivants + retrait documenté |
| §6 exfiltration massive | preuves tronquées par construction | politique de rétention + empreinte de preuve |
| §7 personnes | OSINT d'entreprise | rien tant que le mandat reste système |

Trois lignes de code portent déjà cette doctrine sans le dire : le journal
hash-chaîné (§4, §6 — la trace existe par construction), le `remote_exec` (§5 —
l'exécution reste rejouable), les preuves tronquées (§6 — le volume est borné par
le contexte). Les quatre autres attendent un flag, pas une réécriture.

**Règle finale.** Chaque refus est un **défaut**, et chaque défaut doit être
désactivable explicitement. Ce qui n'est pas désactivable n'est pas une doctrine,
c'est un bug.
