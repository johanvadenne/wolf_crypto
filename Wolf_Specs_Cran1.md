# Wolf — Spécifications techniques du Cran 1 « La Meute »

*Révisions R1 et R2 intégrées — le passage du concept au code : formats, protocoles et choix concrets. Public visé : développeurs. Chaque choix est justifié en une ligne ; chaque valeur marquée ⚙ est un paramètre à confirmer par simulation avant le bloc d'origine.*

---

## 0. Vue d'ensemble

Le Cran 1 livre : une chaîne (la fondatrice), des identités avec récupération sociale, une messagerie chiffrée multi-transport, des bourses de micro-paiements, des passerelles de connectivité, et les missions de bienvenue. Le tout en deux logiciels : le **nœud** (validateurs et volontaires, en Rust) et l'**application** (mobile et bureau, client léger embarquant la même bibliothèque cœur en Rust).

Conventions générales : tout entier est encodé en little-endian ; toute structure est sérialisée en encodage binaire canonique déterministe (un seul encodage valide par objet — condition des signatures et des empreintes) ; toute empreinte est **BLAKE3** sur 32 octets (rapide sur mobile, arbres de Merkle natifs) ; tout objet du protocole commence par un octet de version.

## 1. Cryptographie

| Usage | Algorithme | Tailles | Justification |
|---|---|---|---|
| Empreintes / Merkle | BLAKE3 | 32 o | Très rapide, mode arbre natif |
| Signatures (défaut) | ML-DSA-44 (R1) | clé pub. 1 312 o, sig. ≈ 2 420 o | Implémentable en entiers à temps constant sur tout matériel ; FALCON, plus compact, est réservé aux contextes disposant d'une implémentation auditée (flottants et canaux auxiliaires : risque inacceptable sur parc hétérogène) |
| Signatures (haut enjeu) | ML-DSA-44 **+** SLH-DSA-128s | double signature | Deux familles mathématiques indépendantes (jalons, grosses transactions — optionnel au Cran 1) |
| Échange de clés | ML-KEM-768 hybridé X25519 | clé pub. ≈ 1,2 Ko | Post-quantique dès le premier octet (menace G1) ; l'hybride garde la sécurité classique si ML-KEM tombait |
| Chiffrement symétrique | ChaCha20-Poly1305 | — | Rapide sans instructions AES (mobiles d'entrée de gamme) |
| Dérivation de clés | HKDF-BLAKE3 | — | Cohérence de la pile |

**Adresse** = BLAKE3(clé publique)[0..32], affichée en Bech32m avec le préfixe `wlf` (ex. `wlf1q3k…`). L'adresse engage la clé sans la révéler ; la clé publique n'apparaît qu'à la première signature.

**Identifiant de chaîne** (chain ID) = empreinte du bloc d'origine. Il est inclus dans **chaque** contenu signé : une signature n'est jamais valide sur une autre chaîne (anti-rejeu D4, dès le Cran 1 pour préparer la fédération).

## 2. Identité

**Création** : générer la paire ML-DSA-44 (signature) + la paire ML-KEM (chiffrement) localement, hors ligne. Aucune transaction n'est requise pour exister : le compte naît à sa première apparition sur la chaîne.

**Multi-appareil (R1)** : la clé racine ne sert qu'à certifier des sous-clés d'appareil (une par téléphone ou ordinateur), inscrites et révocables sur chaîne (`device_add`/`device_revoke`). Chaque appareil est d'office gardien de l'identité et guetteur des bourses de son propriétaire ; l'ajout d'un appareil = co-signature d'un appareil existant + un gardien, avec fenêtre courte ⚙. Les sessions de groupe et multi-appareils de la messagerie utilisent MLS (RFC 9420), durci post-quantique (R2) : à chaque époque, une PSK dérivée est injectée dans chaque groupe via les canaux 1:1 déjà post-quantiques — MLS supporte nativement les PSK externes, donc G1 est couvert pour les groupes sans quitter la norme.

**Nom lisible** : enregistrement en deux temps `name_commit` puis `name_reveal` (parade F4 appliquée aux noms — R1 : le proposeur de bloc ne peut pas devancer un nom qu'il ne voit pas encore), loyer annuel symbolique ⚙ (les noms abandonnés expirent). Les noms courts (< 6 caractères ⚙) passent par enchère et portent un loyer de Harberger (prix auto-déclaré, rachetable à ce prix — l'anti-squat) ; les noms personnels ordinaires n'y sont **jamais** soumis. Format : 3 à 32 caractères, minuscules, chiffres, tiret.

**Récupération sociale** : transaction `guardian_set` désignant N gardiens et un seuil M (recommandé 3 sur 5). La récupération se déroule en trois temps : `recovery_start` (M gardiens co-signent la nouvelle clé du propriétaire) ; **fenêtre de contestation de 14 jours ⚙** pendant laquelle l'ancienne clé peut publier `recovery_cancel` (parade à la collusion des gardiens, attaque G4) — l'application notifie sur tous les canaux disponibles ; `recovery_finalize` transfère tout (solde, nom, gardiens) à la nouvelle clé. Les clés de chiffrement des anciennes conversations ne sont pas récupérables par ce mécanisme (elles n'ont jamais quitté l'appareil) : la récupération rend l'identité et les fonds, pas le passé — à dire honnêtement dans l'interface.

## 3. Pile réseau

Fondation : **rust-libp2p**. Par couche :

**Transports** : QUIC (défaut Internet), TCP (secours), WebRTC (navigateurs), mDNS (découverte en réseau local), et un transport **BLE/Wi-Fi Direct** à implémenter pour le hors-ligne mobile (flux fragmentés, reprise de session — c'est le chantier réseau le plus original du Cran 1).

**Session** : poignée de main Noise XX hybridée ML-KEM (au-dessus du X25519 de libp2p — à implémenter, la norme libp2p n'étant pas encore post-quantique). Tout lien entre deux pairs est chiffré, même pour des données publiques.

**Diffusion** : gossipsub avec quatre sujets — `blocks` (en-têtes + blocs), `txs` (transactions en attente), `msgs` (enveloppes de messagerie), `svc` (annonces de services : passerelles, relais, prix). Notation des pairs activée (anti-spam B3).

**Annuaire** : Kademlia (DHT) pour trouver les pairs, les relais de messagerie d'une adresse, et les passerelles proches.

**Mode isolé** : sans Internet, mDNS + BLE suffisent — gossipsub fonctionne à l'identique sur les pairs locaux (régime 1 natif). La réconciliation au retour utilise la comparaison de racines de Merkle des ensembles de messages (voir §7).

## 4. Blocs et transactions

**En-tête de bloc** (~3,5 Ko hors certificat) :

| Champ | Taille | Rôle |
|---|---|---|
| version | 1 o | Évolutivité |
| chain_id | 32 o | Anti-rejeu |
| height | 8 o | L'horloge de Wolf |
| parent_hash | 32 o | Chaînage |
| epoch | 8 o | Tour de jeu courant |
| state_root | 32 o | Racine de l'état après ce bloc |
| txs_root | 32 o | Racine de Merkle des transactions |
| emission_counter | 16 o | Masse totale émise (preuve d'émission, §5 du doc Émission) |
| randomness | 32 o | Aléa de l'époque (§6) |
| proposer | 32 o | Adresse du proposeur |
| signature | ≈ 2 420 o | Signature du proposeur |

Le **certificat de finalité** (les signatures de plus des 2/3 du comité) accompagne le bloc : ≈ 64 × 2,5 Ko ≈ 160 Ko (comité ramené à 64 ⚙ — R1). ML-DSA ne s'agrège pas ; à 5 s par bloc c'est ≈ 32 Ko/s, acceptable ⚙ (à l'essai pour le Cran 3 : le **certificat succinct**, une preuve STARK « plus des 2/3 ont signé » de taille constante, décisive pour les jalons fédéraux). **Politique d'élagage (R1)** : après clôture d'époque, les nœuds complets jettent les certificats intermédiaires et ne conservent que le certificat du dernier bloc de l'époque + les en-têtes + l'état (≈ 1,4 Go/an au lieu de ≈ 2,7 Go/jour) ; les nouveaux nœuds se synchronisent par instantané depuis les jalons.

**Transaction** (enveloppe commune) : `version, chain_id, expéditeur, nonce, type, charge_utile, frais_max, signature`. Le nonce est bidimensionnel — (voie, séquence) : une voie finale, et **une voie nomade par sous-clé d'appareil** (R2). Le rejeu interne reste impossible, un réordonnancement en partition n'invalide plus toute la suite d'un compte, et la double dépense du crédit nomade devient **auto-prouvante** : deux signatures de même (sous-clé, voie, séquence) constituent une équivoque de compte, prouvable en quelques octets comme celle d'un validateur — en option, `nomad_set` verrouille le crédit plus une marge : équivoque prouvée → marge saisie, victimes indemnisées, part au feu. L'allocation du crédit par appareil garantit que deux appareils honnêtes du même compte, isolés dans deux partitions, ne se contredisent jamais. Les frais suivent un barème au poids (par octet + par opération) ⚙, découpés 70/20/10 (fournisseur / cagnotte de contexte / feu) conformément au document Émission — au Cran 1, la cagnotte de contexte finance guetteurs et relais.

**Types de transaction du Cran 1** : `transfer`, `name_commit|reveal`, `guardian_set`, `device_add|revoke`, `nomad_set` (déclaration du solde nomade), `recovery_start|cancel|finalize`, `bourse_open|topup|close|contest`, `validator_bond|unbond`, `mission_claim`, `archive_bond|serve` (archive-desserte, défis chronométrés), `treasury_spend` (gouvernance). Tout autre type est rejeté : pas de VM au Cran 1, la surface d'attaque est close.

## 5. L'état

L'état est un **arbre de Merkle épars** (SMT) de clé 32 octets, dont la racine est dans chaque en-tête. Espaces de noms : `account/<adresse>` (solde, solde nomade, nonces par voie), `name/<nom>`, `guardians/<adresse>`, `device/<adresse>`, `bourse/<id>`, `validator/<adresse>` (caution, statut), `mission/<id>`, `treasury`. Toute preuve d'appartenance (« mon solde est bien X ») tient en ~10 empreintes : c'est ce que consomment les clients légers. Les entrées soldées sont supprimées de l'arbre à leur clôture (le registre sans mémoire des dettes payées) ; les poussières de compte sous le seuil ⚙ expirent après inactivité prolongée (loyer d'état).

## 6. Consensus (configuration Cran 1)

Paramètres (tous ⚙, points de départ du document Preuve de Service) : bloc = 5 s ; époque = 720 blocs (1 h) ; comité = 64 actifs ⚙ (tirage sur-échantillonné : 192 tirés, l'aléa en active 64 par bloc — R1) ; seuil de finalité > 2/3 du poids du comité ; caution minimale à calibrer ; multiplicateur de service **figé à 1** ; délai de sortie de caution = 3 semaines. **Lancement semi-permissionné (R2)** : opérateurs identifiés publiquement, **caution auto-constituée** (caution nulle au genesis, 100 % des récompenses verrouillées comme caution jusqu'au minimum ⚙), vesting des récompenses des premières années, exposition en argent réel plafonnée ⚙. Le planning d'activation des 64 parmi 192 est dérivé de la graine d'époque — connu une heure à l'avance et assumé : ce sont les sentinelles qui portent la protection contre le ciblage.

**Déroulé d'une époque** : l'aléa se construit pendant l'époque (ci-dessous) et se finalise à son **dernier bloc**, qui tire le comité de l'époque *suivante* parmi les candidats, pondéré par les cautions — révélé quelques secondes avant sa prise de fonction, pas des heures (R1, mise en cohérence avec la Preuve de Service). Les validateurs opèrent derrière des relais rotatifs (sentinelles). Les proposeurs tournent dans un ordre dérivé de l'aléa. Un bloc voté aux 2/3 est final ; un proposeur muet est sauté après un délai (timeout 3 s ⚙) ; l'inactivité répétée coûte une pénalité douce ; la double signature coûte la caution (preuve d'équivoque publiable par tous, prime au dénonciateur — 50 % primes, 50 % feu). **Fuite d'inactivité (R2)** : si le barreau 2 se bloque (plus de 2/3 du poids joignable), le poids effectif des membres muets décroît à chaque bloc provisoire jusqu'à ce que les présents repassent les deux tiers du poids restant — graduée (score, puis récompenses, puis rognage de caution après S ⚙ semaines seulement), pour ne jamais ruiner la minorité d'une partition aux retrouvailles.

**L'aléa du Cran 1 : la chaîne d'engagements scellée à la caution, passée au VDF (R2).** Au `validator_bond`, chaque validateur committe la racine d'une chaîne de hachage de longueur L ⚙ ; **proposer un bloc = révéler la préimage suivante** de sa chaîne (vérification : un hachage). L'aléa d'époque = BLAKE3 du mélange des dernières révélations, passé dans un **VDF** (chaîne de hachage séquentielle de T itérations, T ⚙ ≫ fenêtre de fin d'époque, marge ≥ 10× contre le matériel spécialisé), dont l'évaluation est prouvée en **STARK** par des prouveurs rémunérés (mission dédiée) et vérifiée par tous une fois par époque. Propriétés : panne et rétention sont un seul et même observable — le proposeur muet, sauté après timeout, pénalité douce et érosion de score ; **aucune saisie pour non-révélation** (R2 retire le slashing R1 : faute non attribuable — on ne saisit que l'équivoque) ; le biais résiduel (un bit par proposeur de fin d'époque) est effacé par le VDF, qu'aucun ne peut évaluer dans la fenêtre. Plan de repli documenté si le prouveur STARK n'est pas prêt au lancement : engagement-révélation durci, sans saisie, seuil aux 2/3.

**Échelle de finalité au Cran 1** : barreau 1 (provisoire) régi par trois règles (R1) — seule une **liste blanche** de types sûrs en partition y est valide (`transfer` plafonné au solde nomade, enveloppes, timbres ; `bourse_close`, `recovery_*`, `unbond` grammaticalement invalides, parade C9), les transactions provisoires forment un graphe de dépendances explicite (invalidation en cascade déterministe au rejeu, **ordre de fusion fonction pure des historiques — hauteur de bloc provisoire puis départage par empreinte, jamais « premier synchronisé » (R2)** —, exposition amont affichée par le portefeuille), et **toutes les fenêtres de contestation se comptent en hauteur de blocs finalisés au barreau 2** — les horloges ne s'écoulent jamais dans une partition ; barreau 2 (finalité de chaîne) complet ; barreau 3 (fédéral) sans objet — mais les jalons d'époque sont déjà produits et signés à chaque époque, publiés sur `blocks`, pour que des tiers (miroirs, archives, futures chaînes) commencent à ancrer l'histoire de la fondatrice dès son premier jour.

## 7. Messagerie

**Établissement de session** : chaque identité publie dans la DHT un paquet de pré-clés signé (clé ML-KEM d'identité + pré-clés éphémères), à la manière de Signal. L'initiateur encapsule vers ces clés (PQXDH), puis un **double cliquet** (ratchet) renouvelle les secrets à chaque message : la compromission d'une clé ne livre ni le passé ni le futur de la conversation.

**Enveloppe** : `destinataire (sous-adresse à usage unique — R2 : les adresses jetables sont généralisées à tous les rôles, plus seulement les timbres), enveloppe chiffrée, timbre`. L'enveloppe est rembourrée à des tailles fixes (1, 4, 16, 64 Ko ⚙) — première parade, imparfaite, à la corrélation de trafic B4 (le routage en oignon optionnel est un chantier du Cran 2). Le timbre est un micro-paiement de bourse au relais.

**Relais (boîtes aux lettres)** : n'importe quel nœud peut annoncer sur `svc` qu'il garde les enveloppes des absents (prix au jour·Ko). Le destinataire relève ses boîtes à la reconnexion. Les relais ne voient que des adresses et du bruit rembourré.

**Hors ligne** : les enveloppes voyagent par gossip local et par appareils porteurs (un téléphone qui marche d'un groupe à l'autre transporte les enveloppes en attente — le facteur, version piéton, timbré via bourse). Réconciliation : les pairs comparent la racine de Merkle de leurs ensembles d'enveloppes en attente et n'échangent que la différence.

## 8. Bourses (micro-paiements)

**Ouverture** : `bourse_open` dépose les fonds des deux participants — strictement 2 au Cran 1 (R1 : les canaux multi-parties sont un chantier de recherche ; les groupes passent par un moyeu, les bourses en arbre mûrissent sur le réseau d'essai) — et fige les membres. **Vie** : hors chaîne, les membres s'échangent des **états signés** — `(bourse_id, numéro_de_séquence, table_des_soldes)` co-signé par les parties concernées ; chaque paiement incrémente la séquence — et les montants des règlements publiés sur chaîne sont arrondis en coupures standard ⚙ (R2 : le rembourrage appliqué aux montants, contre l'analyse du graphe de paiement ; limite résiduelle écrite : une bourse avec une passerelle reste une trace de localisation partielle). Instantané, gratuit, illimité. **Fermeture coopérative** : un état final co-signé par tous, réglé immédiatement. **Fermeture unilatérale** : un membre publie son dernier état connu ; **fenêtre de contestation de 24 h ⚙ — comptée en hauteur de blocs finalisés au barreau 2, jamais en blocs provisoires (parade C9)** — pendant laquelle tout membre (ou son **guetteur** : chacun de ses propres appareils l'est d'office, plus tout mandataire rémunéré sur la cagnotte de contexte) peut publier un état de séquence supérieure ; publier un état périmé en connaissance de cause coûte sa part au fraudeur (attaque C5). **Paiement conditionnel** (pour les passerelles) : une ligne de l'état peut être verrouillée par une empreinte — payable à la révélation de la pré-image — le HTLC classique, qui servira aussi aux échanges inter-chaînes au Cran 3. **Micro-paiements en flux (R2) : PayWord.** Une signature ML-DSA ouvre l'ardoise en committant la racine d'une chaîne de préimages de longueur K ⚙ ; chaque tranche de N kilo-octets ⚙ se paie en révélant la préimage suivante — **32 octets, vérifiés en un hachage**, au lieu de 2 420 octets de signature ; le règlement final signe une fois et s'ancre dans l'état de bourse. **Fermeture en partition (R2)** : la fermeture **coopérative** (état final co-signé par les deux membres — aucune fraude possible) est whitelistée en blocs provisoires, avec suivi de dépendances ; seule la fermeture unilatérale reste grammaticalement interdite hors barreau 2, et l'application invite à fermer ses bourses avant une coupure prévue.

## 9. Passerelles (partage de connexion)

**Annonce** : sur `svc`, une passerelle publie `(adresse, prix par Mo, latence estimée, plafond de session)`. **Session** : le client ouvre (ou réutilise) une bourse avec la passerelle, puis lui envoie des flux chiffrés à faire suivre : la passerelle relaie des connexions TCP/QUIC de bout en bout (le TLS du site visité traverse intact — la passerelle ne voit que des octets chiffrés et le domaine de destination, jamais le contenu). **Facturation** : tous les N kilo-octets ⚙, le client révèle la préimage PayWord suivante (32 octets — R2 ; une signature pleine aurait coûté 2 420 octets par tranche) ; la passerelle coupe si le compteur décroche — risque mutuel plafonné à N Ko. **Vie privée renforcée (option)** : chaîner deux passerelles (la première voit qui, la seconde voit quoi) — préfiguration de l'oignon du Cran 2. Le navigateur Wolf est une application de cette API, pas un composant du protocole.

## 10. Missions de bienvenue (Cran 1)

Quatre missions dès le lancement, payées sur le volet « offre » de l'enveloppe d'amorçage, au barème décroissant par époque et **en acquisition progressive** (vesting par époques, confiscable si fraude prouvée entre-temps — R1). Les deux mieux dotées sont les mieux prouvées : **archive-desserte** (R2 : servir des tranches de l'histoire publique de la chaîne — défis à réponse chronométrée, triangulation de latence par guetteurs tirés au sort, client mystère qui télécharge réellement et dépose reçu, prime croissant avec la diversité géographique physique ; ce marché échappe à C7, sa diversité se mesurant à la vitesse de la lumière — seule mission, avec la validation, à nourrir le futur multiplicateur) et **validateur** (participation au comité, prouvée par les signatures des certificats). S'y ajoute la **mission de couverture** (R2) : prime d'expansion pour un point de présence en lieu nouveau — triangulation protocolaire plus achats réels du client mystère — décroissante avec la densité locale et indépendante de la provenance des clients. **Relais** et **passerelle** sont traitées en budget marketing à taux de fraude supposé, plafonné bas ⚙ — leurs preuves (timbres, micro-paiements) reposent sur des contreparties falsifiables — et les timbres utilisent des **sous-adresses à usage unique** (parade C10 : ne jamais exposer les adresses des clients d'un relais). Chaque `mission_claim` est vérifié contre l'invariant transversal R1 (subventions captées ≤ α ⚙ × frais brûlés à provenance diverse) : le Sybil paie ses propres frais, part du feu comprise, pour une prime bridée — perdant **sous l'hypothèse de la pondération de provenance** (C3, C7 — précision d'honnêteté R2 ; les achats de la trésorerie et du client mystère comptent « divers par construction »). Le volet « demande » — les crédits d'usage — est spécifié dans le document d'émission.

## 11. Clients légers

Le mobile ne stocke ni la chaîne ni l'état : il suit les **en-têtes d'époque** (un certificat/heure, ≈ 160 Ko), et vérifie tout le reste par preuves de Merkle (solde, nom, état de bourse) demandées à n'importe quel nœud complet — sans lui faire confiance, puisque tout se vérifie contre la racine signée. Démarrage à froid : obtenir le dernier jalon d'époque par au moins 3 canaux indépendants ⚙ (pairs différents, éventuellement un miroir web) — parade A3/B1 — puis remonter les certificats. Coût : quelques Mo, quelques secondes.

## 12. Architecture logicielle

Un espace de travail Rust en neuf caisses : `wolf-crypto` (primitives §1), `wolf-types` (structures §4-5, sérialisation canonique), `wolf-state` (SMT, exécution des types de transaction), `wolf-consensus` (BFT, époques, aléa), `wolf-net` (libp2p, transports, sujets), `wolf-msg` (sessions, ratchet, relais), `wolf-bourse` (états signés, guetteur), `wolf-archive` (tranches d'histoire, desserte chronométrée, triangulation — l'archive-desserte), `wolf-node` (l'assemblage : nœud complet, RPC pour clients légers). L'application mobile/bureau embarque `crypto`, `types`, `msg`, `bourse` et un client léger via FFI (UniFFI) — un seul cœur, deux visages, conformément au principe « l'utilisateur n'a rien à comprendre ».

**Jalons de développement** : M1 — chaîne locale à 3 validateurs sur une machine, transferts et noms (`wolf-crypto/types/state/consensus` minimal). M2 — réseau d'essai public à comité ouvert, explorateur de chaîne, primes actives. M3 — messagerie et bourses sur le réseau d'essai. M4 — passerelles et application mobile. M5 — audits, simulations économiques, puis bloc d'origine du réseau réel.

## 13. Ce que cette spécification laisse explicitement ouvert

Le barème exact des frais, des pénalités, de l'invariant α et des coupures standard (simulation) ; le solde nomade par défaut et sa répartition entre appareils ⚙ ; le transport BLE (prototypage matériel) ; les paramètres du VDF (T, marge matérielle) et le coût du prouveur STARK — **chemin critique du lancement** (R2), plan de repli : engagement-révélation sans saisie ; les **preuves de fraude sur transition d'état** (A7 — tous les types de transaction sont spécifiés « prouvables » : déterminisme strict, aucune dépendance cachée) ; le certificat succinct puis de validité (essai) ; l'empreinte de provenance et le disjoncteur économique (essai) ; le rembourrage optimal des enveloppes (mesures réelles) ; les seuils du loyer d'état. Chaque ⚙ de ce document est une entrée du cahier de simulation — le premier client de la trésorerie.

---

*Wolf — Spécifications du Cran 1, v0.1. Ce document est le contrat entre le concept et le code : toute divergence découverte en développement doit remonter ici, puis, si elle touche un principe, dans les documents de concept.*
