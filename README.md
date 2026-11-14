<div align="center">

# ☁️ PME SecureOps
### Azure Cloud Security · Risk Scoring · Compliance · FinOps

![Azure](https://img.shields.io/badge/Platform-Azure-0078D4?logo=microsoftazure&logoColor=white)
![Python](https://img.shields.io/badge/Language-Python-3776AB?logo=python&logoColor=white)
![Prototype](https://img.shields.io/badge/Status-Prototype-6B7280)

**An SME-focused security assessment prototype with a local mock provider and a configurable Azure integration.**

[Local demo](#demarrage-local) · [Components](#structure) · [Cybersecurity portfolio](https://github.com/gaddah-yousef/SOC-LAB/blob/main/docs/portfolio/github-projects.md)

</div>

---


PME SecureOps V2 est une base de projet avancee pour une PME qui veut:

- mesurer son risque global avec un score 0-100;
- detecter des comportements anormaux sans modele ML complexe;
- preparer des actions de remediations avec validation;
- produire des controles RGPD, NIS2 et ISO 27001;
- visualiser le tout dans un cockpit Streamlit.

Le projet est concu pour fonctionner dans deux modes:

- `mock`: demo locale, sans compte Azure;
- `azure`: branchement sur Azure SDK, a completer avec vos identifiants et droits.

## Structure

```text
app/
  dashboard.py
src/pme_secureops/
  cli.py
  config.py
  models.py
  providers/
    base.py
    mock_provider.py
    azure_provider.py
  engines/
    security_score_engine.py
    anomaly_detector.py
    compliance_engine.py
    finops_predictor.py
  soar/
    remediation_service.py
  reporting/
    report_builder.py
tests/
  test_engines.py
```

## Demarrage local

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
python main.py audit --mode mock
```

Pour le dashboard:

```powershell
pip install -e ".[dashboard]"
streamlit run app/dashboard.py
```

Pour Azure reel:

```powershell
pip install -e ".[azure,dashboard]"
$env:AZURE_SUBSCRIPTION_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
python main.py audit --mode azure --subscription-id $env:AZURE_SUBSCRIPTION_ID
```

## Ce que cette V2 apporte

### 1. Security Score dynamique

Le moteur calcule un score global avec 5 piliers:

- `identity` : MFA, rotation des credentials, hygiene des secrets
- `network` : ports d'administration exposes, IP publiques orphelines
- `data` : stockage public, chiffrement, backup
- `compliance` : derive des constats RGPD, NIS2, ISO 27001
- `finops` : ressources peu utilisees, absence d'auto-shutdown, tags manquants

### 2. Detection d'anomalies "ML-like"

Le detecteur apprend une base par heure de la journee sur l'historique CPU des VMs.
Il signale ensuite les ecarts anormaux, en priorisant la nuit et les heures hors activite.

### 3. SOAR leger

Le service de remediations cree des taches locales exploitables ensuite via:

- Azure Functions
- Logic Apps
- Table Storage

Dans cette base de projet, on conserve la logique d'orchestration et de validation sans executer de mutation destructive.

### 4. Compliance-as-Code

Le projet retourne des constats structures:

- RGPD: localisation UE, chiffrement, retention
- NIS2: supervision, exposition reseau, ownership
- ISO 27001: sauvegardes, etiquetage, hygiene des assets

### 5. FinOps utile a une PME

La prediction repose sur l'historique de cout quotidien avec:

- moyenne recente;
- pente de tendance;
- statut budgetaire;
- opportunites d'economie sur VMs inactives.

## Workflow recommande sur 4 semaines

1. Semaine 1: brancher l'inventaire Azure reel et valider le score.
2. Semaine 2: enrichir les series de metriques et le dashboard.
3. Semaine 3: connecter Service Bus, Functions et Logic Apps.
4. Semaine 4: produire le rapport PDF et les controles de conformite.

## Pitch

Vous ne vendez pas "un script d'audit". Vous vendez un cockpit de pilotage:

- score de securite simple a comprendre;
- alertes contextualisees;
- prediction de facture;
- remediations tracees;
- rapport de conformite exploitable.

## 👤 Auteur et contexte

**Yousef Gaddah** — Cybersécurité & Cloud Computing, ENIM – Mines Rabat.

Ce dépôt est un **prototype pédagogique**. Le mode `mock` démontre les moteurs localement ; le mode Azure nécessite un environnement autorisé et des tests d'intégration séparés. Les suggestions de remédiation ne doivent pas être interprétées comme des actions SOAR exécutées automatiquement.

[GitHub](https://github.com/gaddah-yousef) · [AWS Cloud Labs](https://github.com/gaddah-yousef/AWS_Projets) · [SOC-LAB](https://github.com/gaddah-yousef/SOC-LAB)
