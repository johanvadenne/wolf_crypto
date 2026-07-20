# Wolf — implémentation Rust (Cran 1)

Espace de travail Rust du réseau **Wolf**. Il matérialise les spécifications du
Cran 1 (`Wolf_Specs_Cran1.md`) crate par crate, en suivant les jalons de
développement M1→M5 (Specs §12).

## État actuel — M1 atteint, M2 amorcé (consensus en réseau)

Une **chaîne à 3 validateurs** produit et finalise des blocs de transferts, de
noms et de **bourses** (canaux de micro-paiements avec PayWord), avec **émission**
(60/25/15), **frais** (70/20/10) et **caution auto-constituée + vesting** :
re-exécution déterministe, racine d'état vérifiée, certificat BFT > 2/3. Et depuis M2 :
**quatre processus séparés** (n = 3f+1) finalisent la même chaîne **sur TCP localhost**
— et **survivent à la panne d'un nœud** : un vote par hauteur (sûreté par intersection
de quorums), view-change sur timeout avec proposeur de secours (vivacité), commit par
certificat observé. **68 tests.**

| Crate | Rôle (Specs §12) | État |
|---|---|---|
| `wolf-crypto` | Primitives §1 : BLAKE3, ML-DSA-44, adresses Bech32m | ✅ implémenté + tests |
| `wolf-economics` | Émission (paliers, plafond 100M), splits 60/25/15 & 70/20/10, caution/vesting, fenêtre de contestation | ✅ implémenté + tests |
| `wolf-types` | Structures §4–5, §8 : sérialisation canonique, transactions, blocs, états de bourse co-signés | ✅ implémenté + tests |
| `wolf-state` | SMT (racine + preuves compressées), exécution avec frais, validateurs, **bourses on-chain** | ✅ implémenté + tests |
| `wolf-bourse` | Couche hors-chaîne §8 : **PayWord** (32 octets/tranche), règlement de canal | ✅ implémenté + tests |
| `wolf-consensus` | Validateurs, blocs, finalité BFT > 2/3, émission → caution + budget de sécurité, proposeur round-robin | ✅ M1 minimal + tests |
| `wolf-net` | Transport M2 : frames TCP canoniques, poignée de main par `chain_id`, hub maillé (tokio) | ✅ prototype + tests |
| `wolf-node` | Démo locale (`cargo run -p wolf-node`) + **démo réseau 3 processus** (`net-demo`) | ✅ démos runnables |
| `wolf-msg`, `wolf-archive` | Messagerie, archive | ⏳ à venir |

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

- **Aléa** : placeholder `H(aléa_parent ‖ hauteur)` ; la vraie source est la chaîne
  d'engagements + VDF prouvé en STARK (A4/R2) — chemin critique du lancement.
- **Réseau** : transport TCP minimal maison (frames canoniques) — un « tuyau » au sens
  de la couche 1, conçu pour être remplacé par libp2p/multi-transport sans toucher aux
  messages. Genèse dérivée de graines fixes (démo) ; un vrai réseau embarque un fichier
  de genèse.
- **View-change à timers locaux** : la rotation de secours est déclenchée par timeout
  local, sans votes de vue — un proposeur *lent mais vivant* en course avec son secours
  peut disperser les votes et bloquer une hauteur (garde-fou : 8 vues puis abandon).
  Les phases complètes PBFT/HotStuff sont un jalon ultérieur ; le cas démontré
  (nœud mort avant de proposer) est géré proprement.
- **Poids consensus nominal** : au lancement semi-permissionné la caution vaut zéro, donc
  la finalité pèse les validateurs à poids égal (responsabilité par identité). La caution
  auto-constituée s'accumule en arrière-plan comme **budget de sécurité** ; la bascule vers
  `poids = caution` interviendra aux portes de décentralisation (Distribution §6).
- **Frais** : `fee = max_fee` (modèle M1) ; le barème au poids (⚙) reste à calibrer.
  L'émission par bloc simplifie l'émission par époque (mêmes totaux ; plafond 100M respecté).
- **Vesting** : le vesting relâché est réclamé pour le proposeur à chaque bloc ; une
  réclamation générale (tous validateurs / transaction dédiée) viendra plus tard.

## Choix de fondation

- **Empreintes** : BLAKE3, 32 octets (Specs §0). Feature `pure` activée → aucune
  dépendance C/assembleur, compile sur tout matériel.
- **Signatures** : ML-DSA-44 via `fips204` (pur Rust), conformément à R1.7 (une
  implémentation en entiers, à temps constant, sûre sur parc hétérogène — contre
  FALCON et ses flottants).
- **Adresses** : `BLAKE3(clé publique)` en Bech32m, préfixe `wlf` (Specs §1).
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
cargo run -p wolf-node -- net-demo --blocks 8            # nominal
cargo run -p wolf-node -- net-demo --blocks 8 --kill 1   # v1 meurt en plein vol
```

Chaque processus détient une clé de validateur, se connecte en maille complète
(ports 42101-42104), propose à tour de rôle, vote, et finalise à 3 votes sur 4.
Avec `--kill`, le nœud visé s'arrête à mi-course : les survivants expirent leur
timeout de vue, le **proposeur de secours** prend le tour, et la chaîne continue —
les trois survivants impriment le même head. (Lançable aussi à la main :
`wolf-node validator 0|1|2|3` dans quatre terminaux.)
