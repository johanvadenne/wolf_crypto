# Wolf — implémentation Rust (Cran 1)

Espace de travail Rust du réseau **Wolf**. Il matérialise les spécifications du
Cran 1 (`Wolf_Specs_Cran1.md`) crate par crate, en suivant les jalons de
développement M1→M5 (Specs §12).

## État actuel — M1 atteint, M2 amorcé ; les 9 crates du Cran 1 en place

Une **chaîne à 3 validateurs** produit et finalise des blocs de transferts, de
noms et de **bourses** (canaux de micro-paiements avec PayWord), avec **émission**
(60/25/15), **frais** (70/20/10) et **caution auto-constituée + vesting** :
re-exécution déterministe, racine d'état vérifiée, certificat BFT > 2/3. Et depuis M2 :
**quatre processus séparés** (n = 3f+1) finalisent la même chaîne **sur TCP localhost**
— et **survivent à la panne d'un nœud** : un vote par hauteur (sûreté par intersection
de quorums), view-change sur timeout avec proposeur de secours (vivacité), commit par
certificat observé. Un **mempool gossippé** complète le cycle de vie : un processus
« wallet » externe soumet des transferts signés à un seul nœud, la transaction se
propage de mempool en mempool (dédup par id), le proposeur du tour l'inclut, tous
finalisent. Et le réseau **se répare** : un nœud tué revient, rejoue les blocs manqués
depuis ses pairs (`GetBlocks`/`Blocks` — chaque bloc revalidé avec son certificat >2/3),
puis reprend le consensus et revote. Enfin, la **messagerie chiffrée de bout en bout** :
deux clients échangent des messages scellés (ML-KEM-768 + ChaCha20-Poly1305, signature
intérieure ML-DSA, rembourrage par paliers) que les validateurs relaient **sans pouvoir
les lire**. Enfin, l'**archive-desserte** : l'histoire publique est découpée et
committée, servie sur défi chronométré avec preuve d'inclusion, et sa **diversité
géographique se mesure à la vitesse de la lumière** — une machine ne peut pas feindre
d'être en dix endroits. L'aléa du protocole n'est plus un placeholder : une **chaîne
d'engagements scellée** (A4) rend le hasard non-grindable (révélation forcée à chaque
bloc), il **tire le proposeur** de façon imprévisible (anti-censure A5, anti-ciblage A1),
et à **chaque frontière d'époque l'aléa accumulé passe par un VDF Wesolowski** (preuve
portée dans l'en-tête, re-vérifiée au commit) avant de semer l'époque suivante — le
dernier révélateur ne peut plus calculer le résultat à temps pour le retenir. Les nœuds
**persistent** leur chaîne sur disque et **reprennent après un redémarrage complet** du
réseau. Un comité corrompu qui finaliserait un **état invalide** est démasqué par une
**preuve de fraude d'état** — diffusée sur le réseau (`NetMessage::FraudAlert`) et
re-vérifiée sans état par chaque nœud en millisecondes (A7). Un validateur qui **signe deux
blocs à la même hauteur** est dénoncé par une transaction `slash_equivocation` : sa caution
est saisie, moitié au dénonciateur, moitié au feu (A2). Et l'**exposition de pont** d'une
chaîne est plafonnée à un tiers de sa caution, montant en confiance avec son âge (A1/D6).
Enfin le **solde nomade** : un compte déclare un plafond hors-ligne public, signe des
**chèques nomades** pendant une coupure, et à la reconnexion ils se règlent dans l'ordre
déterministe des séquences — dépenser deux fois le même crédit produit *deux signatures
incompatibles* qui **s'auto-dénoncent** et font saisir la caution nomade (Concept §5, R2).
**Les 9 crates du périmètre §12 existent ; 118 tests.**

| Crate | Rôle (Specs §12) | État |
|---|---|---|
| `wolf-crypto` | Primitives §1 : BLAKE3, ML-DSA-44, **ML-KEM-768**, adresses Bech32m | ✅ implémenté + tests |
| `wolf-economics` | Émission (paliers, plafond 100M), splits 60/25/15 & 70/20/10, caution/vesting, fenêtre de contestation, **barème d'exposition de pont (A1/D6)** | ✅ implémenté + tests |
| `wolf-types` | Structures §4–5, §8 : sérialisation canonique, transactions, blocs, états de bourse co-signés, **chèques nomades** (§5) | ✅ implémenté + tests |
| `wolf-state` | SMT (racine + preuves compressées + **multiproofs**), exécution avec frais, validateurs, **bourses on-chain**, **solde nomade** (plafond/caution/double-dépense), **état partiel + suivi d'accès** (A7) | ✅ implémenté + tests |
| `wolf-bourse` | Couche hors-chaîne §8 : **PayWord** (32 octets/tranche), règlement de canal | ✅ implémenté + tests |
| `wolf-consensus` | Validateurs, blocs, finalité BFT > 2/3, émission → caution, **proposeur tiré par l'aléa**, **beacon (chaîne d'engagements A4)**, **VDF Wesolowski**, **preuves de fraude d'état (A7)**, **slash d'équivocation (A2)**, exposition de pont (A1/D6) | ✅ M1 minimal + tests |
| `wolf-msg` | Messagerie §3 : enveloppes scellées ML-KEM-768 + ChaCha20-Poly1305, signature intérieure, rembourrage (B4) | ✅ implémenté + tests |
| `wolf-net` | Transport M2 : frames TCP canoniques, poignée de main par `chain_id`, hub maillé acceptant les **pairs tardifs**, relais d'enveloppes, **canal d'alerte de fraude (A7)** (tokio) | ✅ prototype + tests |
| `wolf-archive` | Archive-desserte : tranches Merkle, défi chronométré, **triangulation par la vitesse de la lumière** (C7), reçu de client mystère | ✅ implémenté + tests |
| `wolf-node` | Démos : locale, réseau 4 processus + wallet (`net-demo`), chat chiffré (`chat-demo`), **archive** (`archive-demo`), **preuve de fraude** (`fraud-demo`), **solde nomade** (`nomad-demo`) | ✅ démos runnables |

### Bourses (Specs §8) — ce qui est couvert

- `bourse_open` : ouverture à 2 parties en une transaction (consentement co-signé de B
  sur les termes), dépôts verrouillés.
- Vie hors chaîne : états co-signés `(bourse_id, sequence, soldes)` ; micro-paiements
  **PayWord** — une révélation de 32 octets par tranche au lieu d'une signature de
  2 420 octets, vérifiée en un hachage.
- `bourse_close` coopérative (état `is_final` co-signé → règlement immédiat) ou
  unilatérale (fenêtre de contestation en hauteur **finalisée**, parade C9).
- `bourse_contest` : un état de séquence supérieure neutralise la fraude ; au
  `bourse_settle`, le fraudeur **perd sa part** au profit de l'autre (parade C5).
- La bourse réglée est **effacée de l'état** (le registre sans mémoire des dettes payées).

### Raccourcis assumés au Cran 1 minimal (à lever plus tard)

- **Aléa** : la **chaîne d'engagements** (A4) est implémentée — chaque validateur
  committe à la genèse la racine d'une chaîne de hachage, et proposer un bloc révèle le
  maillon suivant (non-grindable : scellé d'avance, révélation forcée). L'aléa qui en
  résulte **tire le proposeur** (`proposer_for`) et choisit les défis d'archive. À
  **chaque frontière d'époque, l'aléa passe par le VDF Wesolowski** (`wolf_consensus::vdf`)
  avant de semer l'époque suivante : la preuve voyage dans l'en-tête (`vdf_proof`) et le
  commit la re-vérifie (`ConsensusError::VdfInvalid` sinon). Restent deux raccourcis sur
  le VDF lui-même : son module RSA est un **prototype à factorisation dérivable** (le
  lancement exige RSA-2048 aux facteurs détruits, ou un groupe de classes sans setup), et
  le **VDF-STARK** (preuve succincte de la sortie) reste à faire.
- **View-change à timers locaux** : la rotation de secours (désormais tirée par l'aléa)
  est déclenchée par timeout local, sans votes de vue ; les phases complètes
  PBFT/HotStuff sont un jalon ultérieur (garde-fou : 8 vues puis abandon).
- **Persistance** : le ledger (blocs + certificats) est journalisé sur disque et rejoué
  au démarrage ; l'état est reconstruit par re-exécution. Un instantané d'état (jalon) et
  la persistance des enveloppes en attente (store-and-forward) restent à faire.
- **Réseau** : transport TCP minimal maison (frames canoniques) — un « tuyau » au sens
  de la couche 1, conçu pour être remplacé par libp2p/multi-transport sans toucher aux
  messages. Genèse dérivée de graines fixes (démo) ; un vrai réseau embarque un fichier
  de genèse.
- **Poids consensus nominal** : au lancement semi-permissionné la caution vaut zéro, donc
  la finalité pèse les validateurs à poids égal (responsabilité par identité). La caution
  auto-constituée s'accumule en arrière-plan comme **budget de sécurité** ; la bascule vers
  `poids = caution` interviendra aux portes de décentralisation (Distribution §6).
- **Frais** : `fee = max_fee` (modèle M1) ; le barème au poids (⚙) reste à calibrer.
  L'émission par bloc simplifie l'émission par époque (mêmes totaux ; plafond 100M respecté).
- **Vesting** : le vesting relâché est réclamé pour le proposeur à chaque bloc ; une
  réclamation générale (tous validateurs / transaction dédiée) viendra plus tard.
- **Messagerie** : les enveloppes portent l'adresse du destinataire en clair (indice de
  routage pour les relais) ; une variante pleinement privée passerait par déchiffrement
  d'essai. Store-and-forward (rétention par les relais pour un destinataire absent),
  routage en oignon (B4) et sous-adresses à usage unique restent à faire.
- **Archive** : la géométrie de latence utilise `f64` — c'est un outil d'**audit
  hors-chaîne** (clients mystère, indices de prime), pas du consensus ; tout usage
  on-chain devra passer en virgule fixe/intervalles à arrondi conservateur (une métrique
  de diversité ne doit jamais sur-estimer, C7). La racine d'archive est autonome ; l'ancrer
  dans un en-tête de bloc, et servir les tranches sur le réseau, sont les étapes suivantes.

## Choix de fondation

- **Empreintes** : BLAKE3, 32 octets (Specs §0). Feature `pure` activée → aucune
  dépendance C/assembleur, compile sur tout matériel.
- **Signatures** : ML-DSA-44 via `fips204` (pur Rust), conformément à R1.7 (une
  implémentation en entiers, à temps constant, sûre sur parc hétérogène — contre
  FALCON et ses flottants).
- **Chiffrement des contenus** : ML-KEM-768 (`fips203`) + ChaCha20-Poly1305, post-quantique
  dès la v1 — parade G1 (« enregistrer aujourd'hui, déchiffrer dans vingt ans »),
  non-reportable. Une identité Wolf porte deux clés dérivées de la même graine mais
  domaine-séparées : signature (ML-DSA) et chiffrement (ML-KEM).
- **Adresses** : `BLAKE3(clé publique de signature)` en Bech32m, préfixe `wlf` (Specs §1).
- **Sérialisation** : encodage binaire canonique déterministe, little-endian, un
  seul encodage valide par objet ; le décodage rejette les octets superflus.

## Construire et tester

```powershell
cargo build
cargo test
```

Aucun compilateur C n'est requis (crates purs Rust).

## Lancer les démos

**Démo locale (M1)** — un processus, tout le protocole :

```powershell
cargo run -p wolf-node
```

Transferts avec frais, nom en deux temps, bourse + PayWord, tx invalide rejetée,
émission/caution, et une **preuve client léger** vérifiée contre le `state_root`.

**Démo réseau (M2)** — quatre processus validateurs sur TCP localhost :

```powershell
cargo run -p wolf-node -- net-demo --blocks 8              # nominal
cargo run -p wolf-node -- net-demo --blocks 8 --kill 1     # v1 meurt en plein vol
cargo run -p wolf-node -- net-demo --blocks 10 --revive 1  # v1 meurt... puis revient
```

Chaque processus détient une clé de validateur, se connecte en maille complète
(ports 42101-42104), propose à tour de rôle, vote, et finalise à 3 votes sur 4.
Un processus **wallet** rejoint ensuite le réseau en pair tardif de v0 et soumet
3 transferts signés : gossip de mempool en mempool, écho d'acquittement, inclusion
par le proposeur du tour, finalisation partout — le cycle de vie complet d'une
transaction. Avec `--kill`, le nœud visé s'arrête à mi-course : les survivants
expirent leur timeout de vue, le **proposeur de secours** prend le tour, et la
chaîne continue — même head sur tous les survivants. Avec `--revive`, le mort
**revient** : reparti de la genèse, il redemande les blocs manqués à ses pairs
(chaque bloc rejoué et revalidé, certificat compris — zéro confiance), déclare
« je reprends le consensus », et revote. Le proposeur de chaque hauteur est **tiré par
l'aléa du beacon** (plus de round-robin). (Évitez de viser v0 : c'est le point d'entrée
du wallet. Lançable aussi à la main : `wolf-node validator 0|1|2|3` dans quatre terminaux
+ `wolf-node wallet`.)

**Démo messagerie (Cran 1)** — chiffrement de bout en bout à travers des relais aveugles :

```powershell
cargo run -p wolf-node -- chat-demo
```

Les 4 validateurs deviennent des **relais** ; deux clients, `alice` et `bob`, se
connectent et échangent des messages **scellés** (ML-KEM-768 encapsule un secret frais,
ChaCha20-Poly1305 chiffre, signature ML-DSA intérieure). Chaque validateur re-diffuse les
enveloppes en les déclarant « illisibles » — toutes de 4112 octets (un palier de 4 Ko +
tag, la longueur est cachée). Chaque destinataire déchiffre **et vérifie l'expéditeur**.
(Lançable à la main : les 4 validateurs, puis `wolf-node messenger alice bob` et
`wolf-node messenger bob alice`.)

**Démo archive (Cran 1)** — desservir l'histoire publique, la lumière comme arbitre :

```powershell
cargo run -p wolf-node -- archive-demo
```

Un processus : construit une courte chaîne, **archive** ses blocs finalisés (découpage +
racine de Merkle), puis l'aléa du registre choisit une tranche à servir → **preuve
d'inclusion** vérifiée. Un **client mystère** cautionné télécharge la tranche et signe un
reçu. Enfin la **diversité par la vitesse de la lumière** : 3 archiveurs honnêtes comptent
pour 3 origines, une seule machine sous 3 contrats pour **1** (une seule prime), et un
archiveur qui ment sur sa position est démasqué par le plancher lumière puis **triangulé**
à sa vraie ville.

**Démo preuve de fraude (A7)** — la validité d'état ne repose plus sur la confiance :

```powershell
cargo run -p wolf-node -- fraud-demo
```

Un comité corrompu aux 2/3 **finalise un `state_root` mensonger** (l'attaquant s'y crédite
un million de WLF). Un client léger, qui ne vérifie que les signatures et les preuves de
Merkle, l'**accepterait**. Un plein nœud re-exécute la transition, détecte la fraude et
produit une **preuve compacte** — le témoin des seules clés touchées (ici 7) + un
multiproof. Le client léger la vérifie **sans état complet, en millisecondes** : il
reconstruit l'état partiel, rejoue la transition, recalcule la vraie racine → verdict
**`Fraudulent`**. Un bloc honnête donne **`Valid`** ; un témoin amputé donne
**`Inconclusive`** (jamais de condamnation à tort).

**Sur le réseau** — un validateur byzantin, en direct :

```powershell
cargo run -p wolf-node -- net-demo --blocks 6 --forge 1
```

Le validateur 1 propose un bloc au `state_root` mensonger. Les trois honnêtes le rejettent,
**chacun diffuse une preuve de fraude** (`NetMessage::FraudAlert`) que tous re-vérifient
sans état — le byzantin **dénonce même sa propre fraude**. Un proposeur de secours finalise
alors un bloc valide (changement de vue) : la chaîne détecte, rejette **et se rétablit**.

**Démo solde nomade (Cran 1)** — le village coupé du monde, et le chèque auto-dénonçant :

```powershell
cargo run -p wolf-node -- nomad-demo
```

Alice déclare un **plafond hors-ligne public** (50 WLF) et verrouille une caution (20 WLF) —
la boulangère connaît d'avance son risque maximal. Coupée du réseau, alice signe des
**chèques nomades** (une signature, aucun validateur) pour son café et ses courses ;
à la reconnexion ils se règlent on-chain dans l'ordre déterministe des séquences. Puis alice
**dépense deux fois** le même crédit dans deux coupures : les deux notes au même
`(voie, séquence)` sont *deux signatures incompatibles* — l'épicier lésé les publie, la
**caution nomade d'alice est saisie** (moitié à l'épicier lésé, moitié au feu). Le chèque
sans provision se dénonce lui-même.

**Démo persistance (M2)** — la chaîne survit à l'arrêt complet du réseau :

```powershell
cargo run -p wolf-node -- persist-demo
```

Les 4 validateurs journalisent chaque bloc finalisé sur disque (`wolf-persist/`), tournent
jusqu'à la hauteur 5, **tous s'arrêtent**, puis redémarrent : ils rechargent leur ledger,
reprennent à la hauteur 5 et poursuivent jusqu'à 10 — même head partout.

**Démo VDF (A4)** — la fonction à délai vérifiable, puis son rôle dans la chaîne :

```powershell
cargo run -p wolf-node -- vdf-demo
```

D'abord l'asymétrie du VDF Wesolowski pour t croissant : l'**évaluation** grandit avec t
(calcul séquentiel), la **vérification** reste quasi constante. Ensuite une chaîne à
**époques courtes** produit 7 blocs : aux blocs #3 et #6 (premiers de chaque époque),
l'en-tête porte une **preuve VDF** que le commit re-vérifie — le dernier révélateur ne
peut pas calculer l'aléa à temps pour le retenir. Module RSA prototype (voir la doc de
`wolf_consensus::vdf`).
