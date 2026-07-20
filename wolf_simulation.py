# -*- coding: utf-8 -*-
"""
Wolf — Cahier de simulation, v1
Six modèles exécutables. Tous les paramètres ⚙ sont regroupés en tête.
Sorties : figures/*.png + synthèse chiffrée sur stdout (reprise dans le cahier).
Déterministe (graine fixée). Unités : WLF et époques (1 époque = 1 h), sauf mention.
"""
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

np.random.seed(42)
FIG = "/home/claude/simulation/figures/"
plt.rcParams.update({"figure.dpi": 110, "axes.grid": True, "grid.alpha": 0.3,
                     "font.size": 9, "axes.titlesize": 10})

# ============================= PARAMÈTRES ⚙ =============================
EPOCHS_PER_YEAR = 24 * 365            # 8760 époques/an
HALVING_YEARS   = 4                   # première division à 4 ans (R2)
CAP             = 100_000_000         # plafond WLF
E0              = 50_000_000 / (HALVING_YEARS * EPOCHS_PER_YEAR)  # ≈1426,9 WLF/époque
SPLIT           = dict(validateurs=0.60, amorcage=0.25, tresorerie=0.15)
AMORCAGE_SPLIT  = dict(missions=0.60, credits=0.40)   # scission R1 offre/demande
BURN            = 0.10                # part du feu
CTX             = 0.20                # cagnotte de contexte
N_COHORTE       = 12                  # opérateurs fondateurs
CAUTION_MIN     = 50_000              # caution minimale par validateur
LOCK_APRES_MIN  = 0.30                # verrouillage dégressif après le minimum
VESTING_EPOCHS  = EPOCHS_PER_YEAR     # vesting linéaire 1 an
ALPHA_GRID      = np.linspace(0.05, 1.0, 96)   # invariant α balayé
BETA_GRID       = np.linspace(0.0, 1.0, 101)   # fuite de la provenance (C7) : 0=parfaite
GAMMA_CREDITS   = 0.5                 # crédits d'usage = γ × frais brûlés divers
YEARS           = 12
T               = YEARS * EPOCHS_PER_YEAR

# ===================== MODÈLE A — Émission et masse =====================
def emission_per_epoch(t):
    palier = t // (HALVING_YEARS * EPOCHS_PER_YEAR)
    return E0 / (2 ** palier)

t = np.arange(T)
em = emission_per_epoch(t)
cum_emission = np.cumsum(em)

fig, ax = plt.subplots(1, 2, figsize=(9, 3.2))
ax[0].plot(t / EPOCHS_PER_YEAR, em)
ax[0].set(title="A1 — Émission par époque (paliers de 4 ans)",
          xlabel="années", ylabel="WLF / époque")
ax[1].plot(t / EPOCHS_PER_YEAR, cum_emission / 1e6)
ax[1].axhline(CAP / 1e6, ls="--", c="r", lw=1, label="plafond 100 M")
ax[1].set(title="A2 — Masse émise cumulée", xlabel="années", ylabel="millions de WLF")
ax[1].legend()
fig.tight_layout(); fig.savefig(FIG + "A_emission.png"); plt.close(fig)

print("== A. Émission ==")
print(f"E0 = {E0:.1f} WLF/époque ; masse à 4 ans = {cum_emission[4*EPOCHS_PER_YEAR-1]/1e6:.1f} M ;"
      f" à 8 ans = {cum_emission[8*EPOCHS_PER_YEAR-1]/1e6:.1f} M ; à 12 ans = {cum_emission[-1]/1e6:.1f} M")

# ========= MODÈLE B — Caution auto-constituée & budget de sécurité =========
val_epoch_total = em * SPLIT["validateurs"]
per_val = val_epoch_total / N_COHORTE
caution = np.zeros(T); c = 0.0
for i in range(T):
    r = per_val[i]
    if c < CAUTION_MIN:
        locked = min(r, CAUTION_MIN - c) ; rest = r - locked
        c += locked + LOCK_APRES_MIN * rest
    else:
        c += LOCK_APRES_MIN * r
    caution[i] = c
total_caution = caution * N_COHORTE
budget_secu = total_caution / 3.0    # en WLF (le cours est exogène, non modélisé)

i_min = int(np.argmax(caution >= CAUTION_MIN))
fig, ax = plt.subplots(figsize=(6.5, 3.2))
ax.plot(t[:3*EPOCHS_PER_YEAR] / EPOCHS_PER_YEAR, budget_secu[:3*EPOCHS_PER_YEAR] / 1e6)
ax.axvline(i_min / EPOCHS_PER_YEAR, ls=":", c="g", label=f"caution min atteinte (j+{i_min/24:.0f})")
ax.set(title="B — Budget de sécurité (1/3 des cautions auto-constituées), en WLF",
       xlabel="années", ylabel="millions de WLF"); ax.legend()
fig.tight_layout(); fig.savefig(FIG + "B_securite.png"); plt.close(fig)

print("\n== B. Caution auto-constituée ==")
print(f"Caution minimale ({CAUTION_MIN:,} WLF) atteinte par chaque opérateur en {i_min} époques"
      f" ≈ {i_min/24:.0f} jours ; budget de sécurité à 1 an = {budget_secu[EPOCHS_PER_YEAR-1]/1e6:.2f} M WLF,"
      f" à 3 ans = {budget_secu[3*EPOCHS_PER_YEAR-1]/1e6:.2f} M WLF")

# ===== MODÈLE C — L'attaquant multi-canaux : l'inéquation canonique =====
# L'attaquant s'auto-paie F de frais. Coût net plancher = BURN×F (il occupe
# fournisseur ET rôles de la cagnotte : correction R1, la seule taxe universelle est le feu).
# Gains plafonnés par l'invariant : missions ≤ α×β×F ; crédits ≤ γ×BURN×β×F,
# où β = fuite de la mesure de provenance (0 = C7 parfaitement filtré, 1 = inutile).
# ROI par WLF de frais : R(α,β) = β(α + γ·BURN) − BURN.  Attaque rentable si R > 0.
A, Bt = np.meshgrid(ALPHA_GRID, BETA_GRID)
ROI = Bt * (A + GAMMA_CREDITS * BURN) - BURN
beta_star = BURN / (ALPHA_GRID + GAMMA_CREDITS * BURN)   # fuite max tolérable

fig, ax = plt.subplots(1, 2, figsize=(9.5, 3.4))
im = ax[0].pcolormesh(A, Bt, ROI, cmap="RdYlGn_r", shading="auto",
                      vmin=-0.15, vmax=0.15)
ax[0].contour(A, Bt, ROI, levels=[0], colors="k", linewidths=1.5)
ax[0].set(title="C1 — ROI de l'attaquant par WLF de frais auto-payés\n(ligne noire : seuil de rentabilité)",
          xlabel="α (plafond de subventions)", ylabel="β (fuite de la provenance, C7)")
fig.colorbar(im, ax=ax[0], label="ROI (WLF / WLF de frais)")
ax[1].plot(ALPHA_GRID, beta_star)
ax[1].set(title="C2 — Fuite β maximale tolérable selon α\n(en dessous de la courbe : attaque perdante)",
          xlabel="α", ylabel="β* tolérable", ylim=(0, 1))
for a_ref in (0.15, 0.5, 1.0):
    b = BURN / (a_ref + GAMMA_CREDITS * BURN)
    ax[1].scatter([a_ref], [b], zorder=5)
    ax[1].annotate(f"α={a_ref} → β*={b:.2f}", (a_ref, b),
                   textcoords="offset points", xytext=(6, 6))
fig.tight_layout(); fig.savefig(FIG + "C_attaquant.png"); plt.close(fig)

print("\n== C. Attaquant multi-canaux ==")
for a_ref in (0.1, 0.15, 0.25, 0.5, 1.0):
    b = BURN / (a_ref + GAMMA_CREDITS * BURN)
    print(f"  α={a_ref:>4} : la mesure de provenance doit filtrer ≥ {100*(1-b):.0f}% "
          f"des frais auto-générés (β* = {b:.2f})")

# ==== MODÈLE D — Le nœud honnête à froid (passerelle en région neuve) ====
# 100 vrais clients, poids de provenance qui mûrit (ancienneté + frais brûlés cumulés).
MONTHS = 18
mois = np.arange(MONTHS)
F_mensuel = 2000.0 * (1 - np.exp(-mois / 3))       # frais réels générés (WLF/mois), montée douce
poids_prov = 1 - np.exp(-(mois + 1) / 6)            # maturité de la provenance des clients (0→1)
rev_service = 0.70 * F_mensuel                      # part fournisseur, toujours acquise
ALPHA_LANCEMENT = 0.15                               # α retenu pour le lancement (cf. modèle C)
sub_sans_R2 = ALPHA_LANCEMENT * poids_prov * F_mensuel   # subventions plafonnées par α seul
TRESORERIE_ACHATS = 300.0                            # achats/mois du protocole premier client (divers par construction)
PRIME_COUVERTURE  = 500.0 * np.exp(-mois / 6)        # prime d'expansion, décroît avec la densité
sub_avec_R2 = ALPHA_LANCEMENT * (poids_prov * F_mensuel + TRESORERIE_ACHATS) \
              + PRIME_COUVERTURE + 0.70 * TRESORERIE_ACHATS
rev_sans = rev_service + sub_sans_R2
rev_avec = rev_service + sub_avec_R2
COUT_OPE = 800.0                                     # coût d'exploitation (équivalent WLF/mois)

fig, ax = plt.subplots(figsize=(6.8, 3.4))
ax.plot(mois, rev_sans, label="sans correctifs R2 (α seul)")
ax.plot(mois, rev_avec, label="avec R2 : prime de couverture + protocole premier client")
ax.axhline(COUT_OPE, ls="--", c="r", lw=1, label="coût d'exploitation")
ax.set(title="D — Revenu mensuel d'une passerelle honnête en région neuve",
       xlabel="mois", ylabel="WLF / mois"); ax.legend()
fig.tight_layout(); fig.savefig(FIG + "D_noeud_froid.png"); plt.close(fig)

be_sans = int(np.argmax(rev_sans >= COUT_OPE)) if (rev_sans >= COUT_OPE).any() else -1
be_avec = int(np.argmax(rev_avec >= COUT_OPE)) if (rev_avec >= COUT_OPE).any() else -1
print("\n== D. Nœud honnête à froid ==")
print(f"  Seuil de rentabilité : sans R2 = mois {be_sans if be_sans>=0 else '>18'} ;"
      f" avec R2 = mois {be_avec if be_avec>=0 else '>18'}")

# ===== MODÈLE E — Scénarios d'adoption et déclenchement des portes =====
annees = np.arange(0, YEARS, 1 / 12)                 # pas mensuel
def frais_mensuels(k, t50):                          # logistique : plateau k WLF/mois
    return k / (1 + np.exp(-(annees - t50) * 1.2))
scen = {
    "rapide":  frais_mensuels(3_000_000, 2.5),
    "base":    frais_mensuels(1_200_000, 4.0),
    "retardée": frais_mensuels(600_000, 6.5),
}
em_mensuelle = np.array([emission_per_epoch(int(a * EPOCHS_PER_YEAR)) for a in annees]) * (EPOCHS_PER_YEAR / 12)
R1_SEUIL, R2_SEUIL = 0.25, 1.0                        # ratios frais/émission (portes 2 et 3)

fig, ax = plt.subplots(1, 2, figsize=(9.5, 3.4))
for nom, f in scen.items():
    ratio = f / em_mensuelle
    ax[0].plot(annees, ratio, label=nom)
    p2 = annees[np.argmax(ratio >= R1_SEUIL)] if (ratio >= R1_SEUIL).any() else None
    p3 = annees[np.argmax(ratio >= R2_SEUIL)] if (ratio >= R2_SEUIL).any() else None
    print(f"  scénario {nom:9s}: Porte 2 (ratio≥{R1_SEUIL}) ~ année "
          f"{p2:.1f}" if p2 else f"  scénario {nom:9s}: Porte 2 non atteinte", end="")
    print(f" ; Porte 3 (ratio≥{R2_SEUIL}) ~ année {p3:.1f}" if p3 else " ; Porte 3 non atteinte")
ax[0].axhline(R1_SEUIL, ls=":", c="gray"); ax[0].axhline(R2_SEUIL, ls="--", c="gray")
ax[0].set(title="E1 — Ratio frais réels / émission (3 scénarios)",
          xlabel="années", ylabel="ratio", yscale="log")
ax[0].legend()

# Émission gouvernée par l'adoption (R2, sens de la marche vérifié) :
# fraction débloquée = clip(ratio/R1_SEUIL, plancher, 1) — l'émission MONTE avec l'adoption.
PLANCHER = 0.30
for nom, f in scen.items():
    ratio = f / em_mensuelle
    debloquee = np.clip(ratio / R1_SEUIL, PLANCHER, 1.0)
    em_gouv = em_mensuelle * debloquee
    ax[1].plot(annees, np.cumsum(em_gouv) / 1e6, label=f"{nom} (gouvernée)")
ax[1].plot(annees, np.cumsum(em_mensuelle) / 1e6, "k--", lw=1, label="calendrier pur")
ax[1].set(title="E2 — Masse émise : calendrier pur vs paliers gouvernés\n(l'émission est DÉBLOQUÉE par l'adoption, plancher 30 %)",
          xlabel="années", ylabel="millions de WLF")
ax[1].legend(fontsize=7)
fig.tight_layout(); fig.savefig(FIG + "E_adoption.png"); plt.close(fig)

print("== E. (ci-dessus) Portes par scénario ==")
ratio_ret = scen["retardée"] / em_mensuelle
idx4 = np.argmax(annees >= 4)
em_cal4 = np.cumsum(em_mensuelle)[idx4] / 1e6
em_gouv4 = np.cumsum(em_mensuelle * np.clip(ratio_ret / R1_SEUIL, PLANCHER, 1.0))[idx4] / 1e6
print(f"  Adoption retardée, masse émise à 4 ans : calendrier pur = {em_cal4:.1f} M ;"
      f" gouvernée = {em_gouv4:.1f} M (−{100*(1-em_gouv4/em_cal4):.0f}%)")

# ============ MODÈLE F — Vesting et offre en circulation ============
vest_kernel = np.ones(VESTING_EPOCHS) / VESTING_EPOCHS
horizon = 5 * EPOCHS_PER_YEAR
em5 = em[:horizon]
circ_sans = np.cumsum(em5)
lib = np.convolve(em5, vest_kernel)[:horizon]        # libération étalée sur 1 an
circ_avec = np.cumsum(lib)
fig, ax = plt.subplots(figsize=(6.8, 3.4))
ax.plot(np.arange(horizon)/EPOCHS_PER_YEAR, circ_sans/1e6, label="sans vesting")
ax.plot(np.arange(horizon)/EPOCHS_PER_YEAR, circ_avec/1e6, label="vesting linéaire 1 an")
ax.set(title="F — Offre en circulation (5 premières années)",
       xlabel="années", ylabel="millions de WLF"); ax.legend()
fig.tight_layout(); fig.savefig(FIG + "F_vesting.png"); plt.close(fig)

i1 = EPOCHS_PER_YEAR - 1
print("\n== F. Vesting ==")
print(f"  Offre en circulation à 1 an : sans vesting = {circ_sans[i1]/1e6:.1f} M ;"
      f" avec = {circ_avec[i1]/1e6:.1f} M (−{100*(1-circ_avec[i1]/circ_sans[i1]):.0f}%)")

print("\nFigures écrites dans", FIG)
