# Audit de sécurité — blockchain Wolf (Cran 1)

**Date :** 2026-07-21
**Périmètre :** workspace Rust à 8 crates — `wolf-crypto`, `wolf-types`, `wolf-state`,
`wolf-economics`, `wolf-bourse`, `wolf-consensus`, `wolf-net`, `wolf-node`.
100 % du code source non-test a été lu et analysé.

## Méthode

On sépare strictement :

- **(a)** les *failles réelles exploitables* dans le code implémenté ;
- **(b)** les *raccourcis M1 déjà assumés* dans [`Wolf_Modele_de_Menace_v1.md`](../Wolf_Modele_de_Menace_v1.md)
  et [`README_RUST.md`](../README_RUST.md) : aléa placeholder (A4), pas de preuves de fraude
  d'état (A7), view-change à timers locaux, poids de consensus nominal, scellement de
  stockage (E1).

**Toutes les entrées ci-dessous sont de type (a)**, sauf mention explicite. Chaque faille
a été vérifiée contre le code (fichier:ligne).

> **Limite de l'audit.** La passe de vérification adversariale automatisée
> (workflow multi-agents) n'a pas pu s'achever (limite de session). Les failles ont été
> vérifiées manuellement contre le code. Une seconde passe indépendante sur les chemins de
> vol de fonds (C1, H1, H2) reste recommandée.

## Tableau de synthèse

| ID | Sévérité | Titre | Zone | Cœur on-chain ? |
|----|----------|-------|------|-----------------|
| C1 | 🔴 Critique | Rejeu d'état de bourse entre réincarnations du canal | bourses | Oui |
| H1 | 🟠 Élevé | `NameReveal` sans âge minimum d'engagement (front-running) | noms | Oui |
| H2 | 🟠 Élevé | Consentement d'ouverture de bourse rejouable | bourses | Oui |
| H3 | 🟠 Élevé | Grappe de DoS de la couche transport M2 | réseau | Non (prototype) |
| M1 | 🟡 Moyen | Aucune détection/sanction de l'équivoque validateur | consensus | Oui |
| B1 | 🟢 Faible | Engagements de nom jamais expirés | noms | Oui |
| B2 | 🟢 Faible | `BourseContest` ne vérifie pas la deadline | bourses | Oui |
| B3 | 🟢 Faible | PayWord `accept(k)` non borné (DoS CPU hors-chaîne) | bourses | Non |
| B4 | ⚪ Info | Incohérence `saturating_add` vs `checked_add` | état | Oui |
| B5 | ⚪ Info | `merkle_root` : duplication du dernier nœud (latent) | crypto | Oui |
| B6 | ⚪ Info | Arithmétique sans `checked_*` en release | divers | Oui |

---

## 🔴 CRITIQUE

### C1 — Rejeu d'un état de bourse entre deux « réincarnations » du canal → vol de fonds répétable

**Fichiers :** `crates/wolf-types/src/bourse.rs:119` · `crates/wolf-state/src/exec.rs:270-404`

`bourse_id = H(chain_id ‖ party_a ‖ party_b ‖ salt)` ne contient **aucun compteur
d'incarnation ni les dépôts**. La fermeture appelle `remove_bourse(id)`
(`exec.rs:198`), qui **libère l'id**. Rouvrir avec le même `salt` recrée un canal ayant
**exactement le même id**. `BourseClose` ne vérifie ni la séquence, ni aucune liaison à
l'incarnation courante — seulement : émetteur = partie, co-signatures valides,
`balance_a + balance_b == total`, statut `Open`.

**Conséquence.** Tout `BourseState` co-signé pendant l'incarnation #1 est rejouable tel
quel sur l'incarnation #2. Le commentaire du module (`bourse.rs:2-7`) affirme pourtant
« *It carries the bourse_id so a state cannot be replayed on another channel* » —
faux : la réincarnation au même `salt` **est** un autre canal, au même id.

**Scénario (vérifié pas à pas).**

1. A & B ouvrent (dépôts 500/500, `total = 1000`, salt `S`). B signe les termes une fois.
2. Le canal fonctionne ; A rembourse B ; état final co-signé `balance_a=100 / balance_b=900,
   is_final=true`. Fermeture coopérative → externe : A −400, B +400.
3. A rejoue `BourseOpen` (même `salt`, **même signature de consentement de B**, cf. H2) :
   B est re-débité 500, A dépose 500, nouveau canal, **même id**, `total = 1000`.
4. A soumet `BourseClose` avec un **vieil** état co-signé favorable (`balance_a=900,
   balance_b=100, is_final=true`) : co-signatures valides pour ce `bourse_id`, somme = total,
   statut `Open` → **règlement immédiat, sans fenêtre de contestation**. A reçoit 900.

Bilan par cycle : **A +400, B −400**, répétable tant que B a ≥ 500 à re-verrouiller. Pour
un état `is_final=false`, B n'est protégé que s'il surveille activement (contestation) un
canal qu'il croyait clos — ce qu'il ne fait pas.

**Correctif.** Introduire un **nonce d'incarnation monotone par `(a, b, salt)`** dans
`bourse_id` (ou interdire la réouverture d'un id déjà réglé) et lier chaque `BourseState`
à cette incarnation. Ne jamais régler un `is_final` sans vérifier l'incarnation.

---

## 🟠 ÉLEVÉ

### H1 — `NameReveal` n'impose aucun âge minimum à l'engagement → vol de nom par front-running (parade F4 défaite)

**Fichier :** `crates/wolf-state/src/exec.rs:252-268`

Le bras `NameReveal` ne vérifie que l'**existence** de l'engagement (`exec.rs:258`). Il ne
lit jamais `NameCommit.height` (`records.rs:148`, pourtant écrit « for a future timeout »),
ni ne le compare à `ctx.height`. **Rien n'interdit un `NameCommit` et son `NameReveal`
dans le même bloc.** Le proposeur contrôle intégralement l'ordre des transactions
(`chain.rs:204-212` ; `validate_block` rejoue le même ordre, `chain.rs:277-278`).

Le commentaire `transaction.rs:42-43` affirme « *parade F4 — the block proposer cannot
front-run a name it cannot yet see* » : **affirmation fausse en l'état.** La liaison au
propriétaire (`H(name ‖ nonce ‖ owner)`) est correcte, mais elle n'empêche pas l'attaque,
car le voleur fabrique son *propre* engagement.

**Scénario.** Le proposeur voit dans le mempool `NameReveal{name, nonce}` de la victime. Il
fabrique, signés de sa clé : (1) `NameCommit{ H(name ‖ nonce' ‖ attaquant) }`, puis
(2) `NameReveal{ name, nonce' }`. Il les place **avant** la révélation de la victime dans le
bloc → il enregistre le nom ; la révélation de la victime échoue en `NameTaken`
(`exec.rs:262-264`) et est écartée. La victime a payé son engagement pour rien.

**Correctif.** Exiger `commit.height + DÉLAI_MIN ≤ ctx.height` (au moins 1 bloc finalisé
entre commit et reveal), interdisant tout engagement fabriqué dans le bloc de la révélation.

### H2 — Consentement d'ouverture de bourse rejouable (ni nonce, ni expiration)

**Fichier :** `crates/wolf-types/src/bourse.rs:129-146`

`bourse_open_terms` couvre `tag ‖ chain_id ‖ party_a ‖ party_b ‖ deposit_a ‖ deposit_b ‖
salt` — **aucun nonce, aucune hauteur d'expiration, aucun marqueur d'usage unique.** Le
dépôt de B est prélevé sur la seule foi de cette signature (`exec.rs:299-311`), et le seul
garde-fou anti-rejeu est `BourseExists` (`exec.rs:294`) — que la fermeture annule en
libérant l'id. Le nonce de compte (`records.rs:80-88`) ne protège que l'enveloppe de la
transaction de A, pas le consentement de B.

**Conséquence.** A peut **réutiliser indéfiniment** l'unique signature de B pour forcer B à
re-déposer après chaque fermeture. C'est la brique d'amorçage de **C1**.

**Correctif.** Ajouter à `bourse_open_terms` un nonce dédié (consommé à l'ouverture) et une
hauteur d'expiration.

### H3 — Grappe de DoS de la couche transport M2 (prototype `wolf-net` / `wolf-node`)

**Fichiers :** `crates/wolf-node/src/net.rs` · `crates/wolf-net/src/lib.rs`

Le `README` qualifie explicitement `wolf-net` de *prototype* à remplacer par libp2p. Ces
défauts restent réels et triviaux à déclencher (le handshake `Hello` n'exige que le
`chain_id`, dérivé de graines publiques ; aucune authentification d'identité) :

| # | Défaut | Réf. |
|---|--------|------|
| a | `early` (proposals de hauteurs futures) **non borné, non validé** ; blocs jusqu'à 16 Mio ; jamais purgé sauf à la hauteur atteinte | `net.rs:339-341` |
| b | `vote_buf` : votes pour `block_id` arbitraires, **jamais vérifiés à l'insertion, jamais purgés** ; `Vec` par clé illimité | `net.rs:353` |
| c | `mempool` : admission **sans vérification de signature**, dédup **O(n) → O(n²)**, re-broadcast systématique → tempête de gossip | `net.rs:188-201` |
| d | `read_frame` : `vec![0u8; len]` alloue jusqu'à 16 Mio **avant** de lire le corps (amplification 4 o → 16 Mio) ; connexions entrantes non bornées ; pairs morts jamais retirés d'`outgoing` | `wolf-net/lib.rs:116, 221-232` |
| e | `setup_conn` : **aucun timeout** sur le handshake → un pair silencieux gèle la formation de la maille (le nœud ne démarre jamais) puis l'accepteur | `wolf-net/lib.rs:135` |

**Correctifs.** Bornes de taille + purge par hauteur sur `early`/`vote_buf`/`mempool` ;
vérifier signature + `chain_id` avant `admit_tx` ; timeout sur le `read_frame` du
handshake ; plafond de connexions concurrentes ; retirer les pairs morts d'`outgoing`.

> **Point positif vérifié.** Les `.expect()` de `try_commit` / `finalize` / mutex du hub
> (`net.rs:157,172` ; `wolf-net/lib.rs:229,240,248`) **ne sont pas des panics atteignables**
> par une séquence réseau : blocs déjà validés, tête inchangée avant finalisation, verrous
> tenus brièvement sans `.await`.

---

## 🟡 MOYEN

### M1 — Aucune détection ni sanction de l'équivoque (double-signature) validateur

**Fichiers :** `crates/wolf-consensus/src/certificate.rs` · `crates/wolf-node/src/net.rs:103-133`

Le modèle de menace **A2** annonce l'équivoque « *résolue par construction* » (preuve
auto-portée, caution saisie, prime au dénonciateur). **Rien de cela n'est implémenté :** pas
de collecte de preuve de double-vote, pas de slashing. `signed_weight` dédoublonne par
votant (`BTreeSet`), donc un validateur votant pour deux blocs concurrents voit chaque vote
compté dans son certificat respectif, sans trace. La sûreté ne repose donc que sur
l'honnêteté de la super-majorité : avec `f = 2` sur `n = 4`, deux équivocateurs peuvent
faire finaliser **deux blocs contradictoires**. Le commentaire de sûreté (`net.rs:9-12`)
surévalue la garantie réelle (« quorum intersection » n'est valable que sans double-vote).

**Correctif.** Collecter les votes contradictoires en preuve d'équivoque et implémenter le
slashing (aligné sur A2) **avant** la bascule « poids = caution ».

---

## 🟢 FAIBLE / ⚪ INFO

- **B1 — Engagements de nom jamais expirés** (`records.rs:148`) : `height` stocké mais
  jamais utilisé pour l'élagage → griefing d'état lent (limité par les frais). Écart avec
  l'intention affichée dans le commentaire.
- **B2 — `BourseContest` ne vérifie pas `deadline`** (`exec.rs:357-385`) : bénin (exige une
  séquence co-signée strictement supérieure, donc plus récente), mais la « fenêtre » ne
  borne en pratique que l'instant du `settle`, pas les contestations.
- **B3 — PayWord `accept(k)` non borné** (`wolf-bourse/lib.rs:108`) : `hash_n(token,
  k - highest)` avec `k` énorme → DoS CPU hors-chaîne chez le payee ; `settlement_state`
  fait `deposit_a - paid_a_to_b` sans `checked_sub`.
- **B4 — Incohérence `saturating_add` vs `checked_add`** : `State::credit`
  (`wolf-state/lib.rs:98`) sature silencieusement là où `exec::credit`
  (`exec.rs:136`) renvoie `Overflow`. Non exploitable sous le plafond 100 M.
- **B5 — `merkle_root` : duplication du dernier nœud** (`wolf-crypto/hash.rs:73`) :
  malléabilité latente (type CVE-2012-2459). **Non exploitable actuellement** (re-exécution
  complète + racine signée dans l'en-tête), mais à corriger avant tout usage de preuves
  d'inclusion de transactions.
- **B6 — Arithmétique sans `checked_*` en release** (`emission_counter + emission`,
  `deadline = ctx.height + CONTEST_WINDOW_BLOCKS`, `bump_nonce`) : valeurs très éloignées
  des limites ; durcissement recommandé.

---

## ✅ Points vérifiés solides (assurance positive)

Le **cœur on-chain** — celui qui survivra en production — est sain sur les points suivants :

- **Conservation monétaire exacte** sur tous les chemins (transfert, nom, bourse
  open/close/settle, split de frais 70/20/10 avec brûlage) — **aucun bug de création de
  monnaie**.
- **Anti-rejeu par nonce `(lane, sequence)`** correct ; `build_block` essaie chaque
  transaction sur un clone → jamais de mutation partielle sur échec.
- **Plafond d'émission 100 M** garanti par la courbe + validation du `emission_counter` :
  impossible de sur-émettre ou de rediriger l'émission.
- **Vesting** sans double-réclamation (`released` suivi par grant).
- **Sérialisation canonique stricte** : rejet des octets superflus, tags inconnus, ordre
  non canonique (lanes et epochs strictement croissants), booléens hors `{0,1}`.
- **Preuves SMT** (appartenance / non-appartenance) correctes ; séparation de domaine
  feuille (`0x00`) / nœud (`0x01`) / vide (`ZERO`) saine ; `idx == siblings.len()` empêche
  les siblings superflus.
- **Vérification de signature** : clés/signatures malformées rejetées proprement (`false`) ;
  `chain_id` dans chaque signature (anti-rejeu inter-chaînes D4) ; le certificat ne compte
  que les votants distincts et valides.

---

## Priorités recommandées

1. **C1 + H2** (bourses) — vols de fonds dans le cœur on-chain : incarnation dans
   `bourse_id` + nonce/expiration dans le consentement.
2. **H1** (front-running de nom) — âge minimum d'engagement.
3. **M1** (équivoque) — implémenter la responsabilité promise par A2 avant de pondérer la
   finalité par la caution.
4. **H3** — durcir/remplacer le transport avant toute exposition réseau.
