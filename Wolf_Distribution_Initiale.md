# Wolf — Distribution initiale et décentralisation progressive

*Qui détient quoi au premier jour, comment le pouvoir se disperse ensuite, et à quels critères publics on le mesure. Document compagnon mis au programme par la révision R2.*

---

## En une phrase

Wolf naît avec **zéro allocation** — personne ne détient rien au bloc d'origine, pas même ses fondateurs — puis le pouvoir se disperse selon une trajectoire à **portes mesurables** : le réseau commence petit et nominatif, et chaque élargissement de la décentralisation est déclenché par des chiffres publics, jamais par des promesses.

## Les trois idées à retenir

**1. Pas de prémine, pas d'exception.** Le principe « pas un WLF sans acte vérifiable » s'applique au premier bloc comme au millionième : ni fondateurs, ni investisseurs, ni trésorerie ne reçoivent de jetons à la naissance.
**2. La responsabilité avant la cryptoéconomie.** Tant que les cautions ne valent rien, la sécurité repose sur des opérateurs *identifiés publiquement* — on sait qui blâmer — puis la cryptoéconomie prend le relais à mesure qu'elle prend de la valeur.
**3. La décentralisation est une trajectoire mesurée, pas une déclaration.** Trois portes, chacune avec ses critères chiffrés et publiés dans les en-têtes ; on ne « se dit » pas décentralisé, on le démontre métrique par métrique.

---

## 1. Le bloc d'origine : zéro

Au bloc 0, la masse monétaire est **nulle**. Le bloc d'origine ne contient que : la règle d'émission (la formule des paliers), la liste des opérateurs de la cohorte fondatrice (chapitre 3) avec leurs clés, les paramètres du protocole, et l'empreinte de la charte de lancement. Aucun compte n'est crédité. Chaque WLF qui existera portera un acte de naissance traçable — part d'époque de validateur, mission, dépense de trésorerie votée, régénération adossée à des frais détruits — vérifiable par chemin d'empreintes jusqu'à la formule.

Ce choix coûte cher en simplicité (le paradoxe d'amorçage, chapitre 2, en découle) mais achète trois choses qui ne s'achètent pas après coup : l'auditabilité parfaite de la masse (la preuve d'émission n'a pas d'exception à gérer), l'impossibilité structurelle du procès en délit d'initié monétaire, et une position réglementaire plus claire — il n'y a pas eu d'offre initiale de jetons, parce qu'il n'y a pas eu de jetons.

## 2. Le paradoxe d'amorçage et la caution auto-constituée

Le problème : devenir validateur exige une caution en WLF, mais au bloc 0 il n'existe aucun WLF. Toute solution de facilité contredit un principe (allocation genesis → viole le zéro ; caution nulle permanente → budget de sécurité nul ; vente de jetons contre euros → rouvre tout le dossier G7).

La solution, gravée en R2 : la **caution auto-constituée**. Les opérateurs fondateurs démarrent avec une caution *nulle*, mais **100 % de leurs récompenses de validation sont automatiquement verrouillées comme caution**, jusqu'à atteindre le minimum requis ⚙ ; au-delà, le verrouillage continue à un taux dégressif ⚙ tant que dure la phase nominative. La sécurité économique du réseau croît donc exactement au rythme de son émission : au premier jour elle vaut zéro (et c'est la responsabilité nominative qui protège, chapitre 3) ; après un an, les cautions accumulées commencent à mordre ; à la première porte, elles suffisent à prendre le relais. Personne n'a rien reçu : tout a été gagné, bloc par bloc, et tout est saisissable.

## 3. Le lancement semi-permissionné : la cohorte fondatrice

Pendant la phase 0, le comité de validation est restreint à une **cohorte d'opérateurs identifiés publiquement** — nom ou raison sociale, juridiction, contact — qui signent la **charte de lancement** (publiée, son empreinte au bloc d'origine) : obligations de disponibilité, de diversité d'hébergement, d'application des mises à jour de sécurité, et acceptation explicite du calendrier de dilution de leurs privilèges (chapitre 6). La logique est assumée : *quand la caution vaut zéro, c'est la réputation qui est en jeu* — un opérateur nommé qui triche perd publiquement sa face et sa place, ce qui, au démarrage, dissuade mieux qu'une caution vide.

Composition cible de la cohorte ⚙ : 10 à 15 opérateurs, aucun ne détenant plus de 15 % du poids, répartis sur au moins 3 juridictions et 5 hébergeurs distincts, incluant des profils hétérogènes (associations techniques, universités, entreprises, particuliers expérimentés) pour qu'aucune catégorie unique ne contrôle le réseau. La société de développement peut opérer *un* validateur, aux mêmes conditions que les autres — jamais plus.

## 4. Les plafonds d'exposition : notre principe A1 appliqué à nous-mêmes

Le barème de « confiance proportionnée aux cautions » que Wolf imposera aux chaînes étrangères s'applique d'abord à sa propre chaîne fondatrice : tant que le budget de sécurité (tiers des cautions × cours) est faible, l'exposition en argent réel est **explicitement plafonnée** — plafond de valeur par bourse ⚙, plafond de solde nomade ⚙, plafond global de valeur tokenisée par organisateur partenaire ⚙, affichés dans l'application. Le pilote festival fonctionne en jetons fermés d'organisateur précisément pour cela : si tout échouait, les pertes seraient bornées au flottant d'un événement, pas aux économies d'un public. Les plafonds montent avec le budget de sécurité, mécaniquement, selon une courbe publiée — jamais par enthousiasme.

## 5. Vesting, rétention, reprise

Tout revenu d'émission des premières années est **acquis progressivement** : les récompenses de validation (vesting sur V ⚙ époques, en plus du verrouillage en caution) comme les missions. Trois effets recherchés : la pression vendeuse est étalée (on ne déverse pas la moitié de la masse sur un marché minuscule), le capital mercenaire est découragé (venir farmer et partir ne paie qu'à long terme), et la **fenêtre de reprise** reste ouverte — toute fraude prouvée pendant le vesting confisque le solde non acquis, ce qui donne au réseau des mois pour attraper ce que l'époque du délit n'a pas vu.

## 6. La trajectoire : trois portes mesurables

La décentralisation avance par portes. Chaque porte s'ouvre quand **tous** ses critères, publiés en continu dans les en-têtes, tiennent pendant une durée soutenue ⚙ (pas un pic, un plateau) — et le franchissement est voté selon la gouvernance en vigueur : la mesure déclenche le droit de voter l'ouverture, pas l'ouverture elle-même.

| Porte | Ce qui change | Critères d'ouverture (tous requis, valeurs ⚙) |
|---|---|---|
| **Porte 1 — Candidature ouverte** | N'importe qui peut devenir validateur par caution, la cohorte perd son exclusivité | Budget de sécurité > seuil S1 ; ≥ 12 mois sans incident de consensus ; audits externes du nœud publiés ; réseau d'essai ouvert ayant tourné ≥ 6 mois avec candidats libres |
| **Porte 2 — Fin des privilèges** | La charte s'éteint : plus de rôle nominatif, la cohorte devient des validateurs ordinaires ; les plafonds d'exposition passent en régime purement cryptoéconomique | Coefficient de Nakamoto ≥ N (le nombre minimal d'acteurs pour réunir 1/3 du poids) ; part de la cohorte < 33 % du poids total ; ≥ J juridictions parmi les validateurs actifs ; ratio frais réels / émission > R1 |
| **Porte 3 — Majorité économique** | La gouvernance par cautions devient souveraine (mises à jour, trésorerie), avec droit de sécession ; ouverture du Cran 3 possible | Ratio frais/émission > R2 ; trésorerie gérée par vote depuis ≥ 12 mois sans incident ; distribution des cautions : aucun acteur > 10 % ; preuves de fraude d'état (A7) en production |

Le chemin inverse existe et il est écrit : en cas de faille grave, la **gouvernance d'urgence** peut redescendre d'une porte (réactivation temporaire de la charte, abaissement des plafonds) — une capacité honteuse à utiliser, honnête à documenter.

## 7. Le tableau de bord public

Chaque en-tête d'époque publie, en plus du budget de sécurité et du ratio frais/émission déjà actés : le **coefficient de Nakamoto** (combien d'acteurs faut-il coaliser pour censurer ou stopper la chaîne), la **part de poids de la cohorte fondatrice**, la **distribution des cautions** (indice de concentration), et le **compte des juridictions et hébergeurs** des validateurs actifs. Ces chiffres ne servent pas la communication : ils *sont* le mécanisme — les portes s'ouvrent dessus, et n'importe qui peut recalculer chacun d'eux depuis l'état.

## 8. Le financement du développement

Il faut vivre deux à trois ans avant que la trésorerie ne vaille quelque chose, sans vendre de jetons (il n'y en a pas) ni trahir le zéro du bloc d'origine. La structure retenue, sous validation du conseil juridique (G7) :

**La fondation** (ou association) porte le protocole : elle détient la charte, publie les documents, ne possède aucun WLF à la naissance et n'emploie pas les développeurs. **La société de développement** vit de deux sources : la **prévente de crédits d'usage** — vendre contre euros du service futur du réseau, non transférable et expirant (mégaoctets de passerelle, tranches d'archive, jours de relais), une opération de nature substantiellement différente d'une vente de jetons, à faire qualifier juridiquement avant le premier euro — et, plus tard, des **prestations votées par la trésorerie** au tarif du marché, publiques et traçables comme toute dépense de trésorerie. Les fondateurs et l'équipe ne gagnent des WLF que comme tout le monde : en opérant (un validateur, sous vesting), en servant, ou par prestation votée. C'est plus lent que de s'allouer 15 % au genesis ; c'est aussi la seule version du projet dont les documents précédents ne rougissent pas.

## Questions fréquentes

**Est-ce vraiment décentralisé au lancement ?** Non, et le document le dit sans détour : quinze opérateurs nommés, c'est un consortium responsable, pas un réseau décentralisé. La malhonnêteté serait de prétendre l'inverse. La décentralisation de Wolf n'est pas un état de naissance, c'est une trajectoire contractuelle avec des chiffres — vérifiez les en-têtes, pas les discours.

**Pourquoi refuser la prémine alors que tout le secteur en fait ?** Parce que Wolf repose entièrement sur la preuve d'émission : « chaque WLF montre ses papiers » est la clé de voûte de la zone WLF fédérale. Une exception au bloc 0 serait une fissure dans la fondation — techniquement gérable, moralement et réglementairement coûteuse pour toujours.

**De quoi vivent les fondateurs si personne ne reçoit rien ?** De la prévente de service futur et, ensuite, de prestations votées publiquement — chapitre 8. Le projet assume d'être moins enrichissant et plus lent que la norme du secteur : c'est le prix du zéro, payé une fois, à la naissance.

**Que se passe-t-il si les portes ne s'ouvrent jamais ?** Alors le réseau n'a pas trouvé son usage, et les chiffres le diront publiquement — le ratio frais/émission stagnera, les plafonds resteront bas, et l'honnête conclusion sera visible de tous. Les portes protègent aussi de ça : un réseau qui ne mérite pas la décentralisation ne peut pas se la décerner.

**Un opérateur de la cohorte devient malveillant ou défaillant ?** Sa faute attribuable est saisie comme pour tout validateur (sur sa caution auto-constituée, croissante avec le temps), la charte permet son exclusion par les pairs à super-majorité, et son identité publique fait le reste. La cohorte est dimensionnée (aucun > 15 %) pour qu'aucune défection isolée ne menace la vivacité.

**La cohorte peut-elle refuser d'ouvrir la Porte 1 pour garder le pouvoir ?** C'est le risque assumé de la phase nominative, borné par trois choses : la charte signée (l'engagement est public, sa violation aussi), les critères mesurables (refuser d'ouvrir une porte dont les chiffres sont verts se voit dans chaque en-tête), et la trésorerie — qui finance dès la phase 0 les candidats extérieurs sur le réseau d'essai, créant la file d'attente qui rend le verrouillage intenable.

---

*Wolf — Distribution initiale et décentralisation progressive, v1. Ce document complète la base conceptuelle ; son jumeau juridique — « Structure juridique et trajectoire réglementaire » — reste à écrire avec un conseil spécialisé (G7). Toutes les valeurs ⚙ relèvent du cahier de simulation et de la charte de lancement.*
