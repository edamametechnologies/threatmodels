#!/usr/bin/env python3
"""Generate score-reporting consent pages from the threat-model JSON.

Static operator notices live as hand-edited files under consent/. The
privacy-detailed pages list every check title from the current model, so they
are regenerated here whenever `make update` runs. Downstream
edamame_foundation/update-threats.sh embeds the whole consent/ tree.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONSENT_DIR = ROOT / "consent"

SOURCES = ("Windows", "macOS", "iOS", "Linux", "Android")
AI_SOURCES = ("Windows", "macOS", "Linux")
LOCALES = ("EN", "FR")

PRIVACY_HEADER_EN = """* Your machine unique identifier
* Your machine name (hostname), without its network domain suffix
* Your operating system name and version
* Your public IPv4 address and/or IPv6 address. To find them, EDAMAME queries the ipify.org service
* Your approximate location derived from your public IPv4 address: city, region, country, time zone, latitude and longitude. To find it, EDAMAME sends your public IPv4 address to the ip-api.com geolocation service
* Your MAC address if available
* Your peer IDs for your VPN or ZTNA connections if available
* The domain you are connected to, your username in that domain and the access code used to connect (or, for a device your organization enrolled, its enrollment credential) or, when you certify your score, the email address you enter
* The language of the EDAMAME interface
* The EDAMAME version, whether this machine is a CI/CD runner, and the state of the EDAMAME Helper
* The date and time of the report
* Your score as a single numerical value
* Your score for each category (network, system integrity, system services, applications, credentials), your star rating, and your compliance percentage for each compliance framework
* The history of the remediations and rollbacks you performed: the check concerned, the action, when it happened, and whether it succeeded and was validated
* Whether AI details sharing is on for this device. The AI details themselves are sent only when it is
* When the domain manages EDAMAME Security's settings on this device from EDAMAME Hub: which configuration this device received, whether you accepted or declined it, whether this device connected to the EDAMAME Portal with it, and any problem applying it"""

PRIVACY_HEADER_FR = """* L'identifiant unique de votre machine
* Le nom de votre machine (nom d'hôte), sans son suffixe de domaine réseau
* Le nom et la version de votre système d'exploitation
* Votre adresse IPv4 et/ou IPv6 publique. Pour les déterminer, EDAMAME interroge le service ipify.org
* Votre localisation approximative déduite de votre adresse IPv4 publique : ville, région, pays, fuseau horaire, latitude et longitude. Pour la déterminer, EDAMAME envoie votre adresse IPv4 publique au service de géolocalisation ip-api.com
* Votre adresse MAC si disponible
* Vos identifiants de pairs pour vos connexions VPN ou ZTNA si disponibles
* Le domaine auquel vous êtes connecté, votre nom d'utilisateur dans ce domaine et le code d'accès utilisé pour vous connecter (ou, pour un appareil inscrit par votre organisation, son identifiant d'inscription) ou, lorsque vous certifiez votre score, l'adresse email que vous saisissez
* La langue de l'interface d'EDAMAME
* La version d'EDAMAME, si cette machine est un exécuteur CI/CD, et l'état de l'EDAMAME Helper
* La date et l'heure du rapport
* Votre score sous forme d'une valeur numérique
* Votre score pour chaque catégorie (réseau, intégrité du système, services système, applications, identifiants), votre nombre d'étoiles, et votre pourcentage de conformité pour chaque référentiel de conformité
* L'historique des remédiations et des retours en arrière que vous avez effectués : le test concerné, l'action, sa date, et si elle a réussi et a été validée
* Si le partage des détails IA est activé pour cet appareil. Les détails IA eux-mêmes ne sont envoyés que lorsqu'il l'est
* Lorsque le domaine gère les réglages d'EDAMAME Security sur cet appareil depuis EDAMAME Hub : la configuration que cet appareil a reçue, si vous l'avez acceptée ou refusée, si cet appareil s'est connecté à EDAMAME Portal avec elle, et tout problème rencontré pour l'appliquer"""

AI_SECTION_EN = """* The AI details of this machine:
  * AI setup of this machine, sent in every report while AI details are shared, even when no AI check is failing
    * The operating system family, and whether the assessed user account is an administrator, runs elevated or can become root without a password. The account name itself is not sent
    * The governance harnesses EDAMAME knows, for example `nono` or `srt`, and whether each one is installed
    * For every AI coding agent EDAMAME supports, for example `cursor` or `claude_code`:
      * Whether it is installed and whether its transcript observer is running
      * Whether it runs in a sandbox, the sandbox mechanism and its file access scope
      * Which risk amplifiers apply, for example `passwordless_root`, `critical_subprocess` or `secret_exposure`
      * The file names, without paths or arguments, of the sensitive programs it launched, for example `ssh`
      * The categories of secrets found in its transcripts, for example `aws_credentials`, never the secrets themselves
      * Every MCP server it declares, whether exposed or not: the configured server name, the transport, the exposure scope, the authentication strength, whether it is EDAMAME's own server, and the severity and rule names of any risk found on it
      * From EDAMAME 2.4.3, the folders it used in the last 30 days, with their full names, for example `~/Clients/acme`. The details are below
  * For each failing AI agent security check
    * The name of the check, the agent it concerns, and the conditions that made it fail: a risk amplifier, a sensitive program name, an MCP server name and exposure rule, a secret category, a missing or bypassed governance harness, or a paused transcript observer
    * For each attack pattern finding: the detector that raised it, its identifier (a hash), its severity, the file names, without paths, of the process and of its parent process, the destination and port, the detection basis, the framework reference, whether you dismissed it on this device, and whether an AI model reviewed it
      * The destination is the domain name or, when there is none, the IP address. A private, local-network or loopback destination is sent only as that category, for example `private network`, never as its address or name
      * For the files the finding touched: the category and the file name, without its folder, of each file EDAMAME's sensitive-file list recognizes, for example `ssh:id_ed25519`, and only the number of other files. A file in your home folder whose name contains your account name is sent as its category alone
      * When an AI agent re-ran a denied command under another spelling: the names of the programs involved, for example `curl`, without their arguments
    * For each behavioral divergence finding: its category, identifier, severity, the file name of the process, the agent concerned, the phrase the engine uses for what triggered it, for example `unexpected sensitive file access with unexplained external egress`, and the number of unexpected sensitive files (not their paths)
    * For each Assistant action waiting for your review: its identifier, its type and its priority
    * Whether the attack pattern detector, the divergence engine or the Assistant is switched off
    * The descriptions EDAMAME shows for these findings on this device are not sent: EDAMAME Hub shows a summary built from the items above

**The folders your AI agents used, from EDAMAME 2.4.3**

For each folder, EDAMAME sends its full name, whether files in it were read or changed, when it was first and last used, whether the use was seen in the agent's own record or as a change of a file, whether that use is certain, whether the folder is one EDAMAME always allows, and whether it still exists. Your home folder is written `~`. The rest of the name is sent as it is: it can hold the name of a person, a customer or a project. The names of the files in these folders and their contents are not sent. The list goes to EDAMAME Hub in a request of its own, when it changes and once a day.

No folder name is sent before you, or the organization that manages this device, agreed to it knowing of the folders. If AI details were already shared from this device before EDAMAME 2.4.3, EDAMAME asks you first. Where EDAMAME runs as a service without the app, the option that shares all AI details, `--export-ai-failure-details`, includes the folders from EDAMAME 2.4.3.

**What you can turn off, from EDAMAME 2.4.3**

The AI details are in six categories: AI agents, MCP servers, sensitive programs, folders, secrets and findings. All are on by default, and you can turn each one off in Config > Privacy. What belongs to a category that is off is taken out on this device, before anything is sent, and a failing check whose reasons belong to such a category is not described at all. An organization that manages this device can choose the categories too, and so can the command line of an EDAMAME service: the categories they choose then replace yours.

Agent transcripts, prompts, model responses, file contents, full paths of files, command arguments, environment variable values and secret values are never reported. The only folder names reported are those of the folders your AI agents used, from EDAMAME 2.4.3 and as described above.

When an AI allow list of the domain refuses something on this device, EDAMAME Hub names it, for example the AI agent or the MCP server and, from EDAMAME 2.4.3, up to 20 folders per agent. These names are in the answer this device receives, in the domain's access history, in the emails about the refusal, and in what EDAMAME Hub sends to a custom integration that the domain's administrators set up to receive the reasons. A partner of EDAMAME that has access to the domain receives the same reasons, for a folder with the name of the agent and not the name of the folder.

EDAMAME Hub keeps the list of folders for 30 days after this device last sent it. It deletes the list earlier when this device no longer shares its folders, when an administrator removes the device and when the domain is deleted. The names of refused folders in the access history and in the emails are kept longer than that."""

AI_SECTION_FR = """* Les détails IA de cette machine :
  * Configuration IA de cette machine, envoyée dans chaque rapport tant que les détails IA sont partagés, même quand aucun test IA n'est en échec
    * La famille du système d'exploitation, et si le compte utilisateur évalué est administrateur, s'exécute avec des droits élevés ou peut devenir root sans mot de passe. Le nom du compte lui-même n'est pas envoyé
    * Les harnais de gouvernance connus d'EDAMAME, par exemple `nono` ou `srt`, et si chacun est installé
    * Pour chaque agent de codage IA pris en charge par EDAMAME, par exemple `cursor` ou `claude_code` :
      * S'il est installé et si son observateur de transcriptions est actif
      * S'il s'exécute dans un bac à sable, le mécanisme de ce bac à sable et son étendue d'accès aux fichiers
      * Les amplificateurs de risque qui s'appliquent, par exemple `passwordless_root`, `critical_subprocess` ou `secret_exposure`
      * Les noms de fichier, sans chemin ni arguments, des programmes sensibles qu'il a lancés, par exemple `ssh`
      * Les catégories de secrets détectés dans ses transcriptions, par exemple `aws_credentials`, jamais les secrets eux-mêmes
      * Chaque serveur MCP qu'il déclare, exposé ou non : le nom configuré du serveur, le transport, l'étendue d'exposition, le niveau d'authentification, s'il s'agit du serveur d'EDAMAME, ainsi que la sévérité et le nom des règles de tout risque détecté sur ce serveur
      * À partir d'EDAMAME 2.4.3, les dossiers qu'il a utilisés au cours des 30 derniers jours, avec leur nom complet, par exemple `~/Clients/acme`. Le détail est donné plus bas
  * Pour chaque test de sécurité IA en échec
    * Le nom du test, l'agent concerné, et les conditions qui l'ont fait échouer : un amplificateur de risque, un nom de programme sensible, un nom de serveur MCP et sa règle d'exposition, une catégorie de secret, un harnais de gouvernance absent ou contourné, ou un observateur de transcriptions en pause
    * Pour chaque constat de schéma d'attaque : le détecteur qui l'a levé, son identifiant (une empreinte), sa sévérité, les noms de fichier, sans chemin, du processus et de son processus parent, la destination et le port, la base de détection, la référence de cadre, si vous l'avez écarté sur cet appareil, et si un modèle d'IA l'a examiné
      * La destination est le nom de domaine ou, à défaut, l'adresse IP. Une destination privée, du réseau local ou de bouclage n'est envoyée que sous cette catégorie, par exemple `private network`, jamais sous son adresse ni son nom
      * Pour les fichiers concernés par le constat : la catégorie et le nom de fichier, sans son dossier, de chaque fichier reconnu par la liste de fichiers sensibles d'EDAMAME, par exemple `ssh:id_ed25519`, et seulement le nombre des autres fichiers. Un fichier de votre dossier personnel dont le nom contient le nom de votre compte n'est envoyé que sous sa catégorie
      * Lorsqu'un agent IA a relancé une commande interdite sous une autre forme : les noms des programmes concernés, par exemple `curl`, sans leurs arguments
    * Pour chaque constat de divergence comportementale : sa catégorie, son identifiant, sa sévérité, le nom de fichier du processus, l'agent concerné, la formule du moteur pour ce qui l'a déclenché, par exemple `unexpected sensitive file access with unexplained external egress`, et le nombre de fichiers sensibles inattendus (pas leurs chemins)
    * Pour chaque action de l'Assistant en attente de votre validation : son identifiant, son type et sa priorité
    * Si le détecteur de schémas d'attaque, le moteur de divergence ou l'Assistant est désactivé
    * Les descriptions qu'EDAMAME affiche pour ces constats sur cet appareil ne sont pas envoyées : EDAMAME Hub affiche un résumé construit à partir des éléments ci-dessus

**Les dossiers utilisés par vos agents IA, à partir d'EDAMAME 2.4.3**

Pour chaque dossier, EDAMAME envoie son nom complet, si des fichiers y ont été lus ou modifiés, les dates de première et de dernière utilisation, si l'utilisation a été vue dans l'historique de l'agent lui-même ou par la modification d'un fichier, si cette utilisation est certaine, si le dossier fait partie de ceux qu'EDAMAME autorise toujours, et s'il existe encore. Votre dossier personnel est écrit `~`. Le reste du nom est envoyé tel quel : il peut contenir le nom d'une personne, d'un client ou d'un projet. Les noms des fichiers de ces dossiers et leur contenu ne sont pas envoyés. La liste est envoyée à EDAMAME Hub dans une requête séparée, lorsqu'elle change et une fois par jour.

Aucun nom de dossier n'est envoyé avant que vous, ou l'organisation qui gère cet appareil, l'ayez accepté en sachant que les dossiers sont concernés. Si les détails IA étaient déjà partagés depuis cet appareil avant EDAMAME 2.4.3, EDAMAME vous le demande d'abord. Là où EDAMAME fonctionne comme un service sans l'application, l'option qui partage tous les détails IA, `--export-ai-failure-details`, comprend les dossiers à partir d'EDAMAME 2.4.3.

**Ce que vous pouvez désactiver, à partir d'EDAMAME 2.4.3**

Les détails IA sont répartis en six catégories : agents IA, serveurs MCP, programmes sensibles, dossiers, secrets et constats. Toutes sont activées par défaut, et vous pouvez désactiver chacune dans Config > Confidentialité. Ce qui appartient à une catégorie désactivée est retiré sur cet appareil, avant tout envoi, et un test en échec dont les raisons appartiennent à une telle catégorie n'est pas décrit du tout. Une organisation qui gère cet appareil peut aussi choisir les catégories, de même que la ligne de commande d'un service EDAMAME : les catégories qu'elles choisissent remplacent alors les vôtres.

Les transcriptions d'agents, les invites, les réponses des modèles, le contenu des fichiers, les chemins complets des fichiers, les arguments des commandes, les valeurs des variables d'environnement et les valeurs des secrets ne sont jamais rapportés. Les seuls noms de dossiers rapportés sont ceux des dossiers utilisés par vos agents IA, à partir d'EDAMAME 2.4.3 et comme décrit ci-dessus.

Lorsqu'une liste d'autorisation IA du domaine refuse quelque chose sur cet appareil, EDAMAME Hub le nomme, par exemple l'agent IA ou le serveur MCP et, à partir d'EDAMAME 2.4.3, jusqu'à 20 dossiers par agent. Ces noms figurent dans la réponse que reçoit cet appareil, dans l'historique des accès du domaine, dans les emails qui concernent le refus, et dans ce qu'EDAMAME Hub envoie à une intégration personnalisée que les administrateurs du domaine ont configurée pour recevoir les raisons. Un partenaire d'EDAMAME qui a accès au domaine reçoit les mêmes raisons, avec, pour un dossier, le nom de l'agent et non celui du dossier.

EDAMAME Hub conserve la liste des dossiers pendant 30 jours après son dernier envoi par cet appareil. Il la supprime plus tôt lorsque cet appareil ne partage plus ses dossiers, lorsqu'un administrateur retire l'appareil et lorsque le domaine est supprimé. Les noms des dossiers refusés qui figurent dans l'historique des accès et dans les emails sont conservés plus longtemps."""


# Services EDAMAME uses apart from the score report. The name lookups belong to
# network session capture, which runs on computers only.
OTHER_SERVICES_EN = """
**Other services EDAMAME uses**

These two are apart from the score report. Both are on by default, and you can turn each one off in Config > Privacy
* Mixpanel, in its service for the European Union, receives usage events, for example the start of the app, a scan or a detection, with counts and categories. Each event holds this device's EDAMAME identifier, its operating system, brand and model, the EDAMAME program and its version, the language, whether the app comes from a store and whether this machine is a CI/CD runner. Once you sign in to the EDAMAME Portal, the events are linked to your Portal account. Mixpanel derives an approximate location from the IP address of the connection. The events hold no file paths, no details of network sessions and no content of transcripts. The switch is "Usage analytics"
* Sentry receives the crash and error reports of the app, of EDAMAME's core and of the EDAMAME Helper, and the timing of a sample of their operations: what failed and where in the program, the EDAMAME version, the operating system and the model of the device. Before a report leaves, EDAMAME masks in it the secrets it recognizes and the account name in a home folder. {native_crash} The switch is "Crash reports\""""

OTHER_SERVICES_FR = """
**Autres services utilisés par EDAMAME**

Ces deux services sont indépendants du rapport de score. Ils sont activés par défaut, et vous pouvez désactiver chacun dans Config > Confidentialité
* Mixpanel, dans son service pour l'Union européenne, reçoit des événements d'utilisation, par exemple le démarrage de l'application, une analyse ou une détection, avec des nombres et des catégories. Chaque événement contient l'identifiant EDAMAME de cet appareil, son système d'exploitation, sa marque et son modèle, le programme EDAMAME et sa version, la langue, si l'application vient d'un magasin d'applications et si cette machine est un exécuteur CI/CD. Une fois que vous êtes connecté à EDAMAME Portal, les événements sont liés à votre compte Portal. Mixpanel déduit une localisation approximative de l'adresse IP de la connexion. Les événements ne contiennent ni chemins de fichiers, ni détails de sessions réseau, ni contenu de transcriptions. L'interrupteur est « Statistiques d'utilisation »
* Sentry reçoit les rapports de plantage et d'erreur de l'application, du cœur d'EDAMAME et de l'EDAMAME Helper, et la durée d'un échantillon de leurs opérations : ce qui a échoué et à quel endroit du programme, la version d'EDAMAME, le système d'exploitation et le modèle de l'appareil. Avant l'envoi d'un rapport, EDAMAME y masque les secrets qu'il reconnaît et le nom de compte dans un dossier personnel. {native_crash} L'interrupteur est « Rapports de plantage »"""

# How a crash in native code is reported. Windows records such a crash, and a
# program of EDAMAME reports it at its next start.
NATIVE_CRASH_EN = (
    "The report of a native crash of the app, which Sentry's own component writes, is sent without this masking."
)
NATIVE_CRASH_FR = (
    "Le rapport d'un plantage natif de l'application, écrit par le composant de Sentry, est envoyé sans ce masquage."
)
NATIVE_CRASH_WINDOWS_EN = (
    "When the app, the EDAMAME Helper or an EDAMAME service crashes in native code, its next start reports what Windows recorded of the crash: the kind of error, the file of EDAMAME or of Windows it happened in and the place in that file, the EDAMAME version, the time and the build of Windows; no content of the memory, no folder name and no command line. Before EDAMAME 2.4.3, the report of a native crash of the app is written by Sentry's own component and sent without this masking."
)
NATIVE_CRASH_WINDOWS_FR = (
    "Quand l'application, l'EDAMAME Helper ou un service EDAMAME plante dans du code natif, son démarrage suivant envoie ce que Windows a noté du plantage : le type d'erreur, le fichier d'EDAMAME ou de Windows où il s'est produit et l'endroit dans ce fichier, la version d'EDAMAME, l'heure et le numéro de build de Windows ; aucun contenu de la mémoire, aucun nom de dossier, aucune ligne de commande. Avant EDAMAME 2.4.3, le rapport d'un plantage natif de l'application est écrit par le composant de Sentry et envoyé sans ce masquage."
)

NAME_LOOKUPS_EN = """

While network session capture runs, EDAMAME asks three public DNS services, Google, then Cloudflare, then Quad9, for the host names of the IP addresses seen in network sessions, addresses of your local network included. These services receive the addresses looked up and see your public IP address. Stopping the capture stops these lookups. From EDAMAME 2.4.3, you can ask your computer's own DNS servers instead, or nobody, in Config > Privacy, or with the option `--name-lookup` of an EDAMAME service."""

NAME_LOOKUPS_FR = """

Pendant la capture des sessions réseau, EDAMAME demande à trois services DNS publics, Google, puis Cloudflare, puis Quad9, les noms d'hôte des adresses IP vues dans les sessions réseau, y compris celles de votre réseau local. Ces services reçoivent les adresses recherchées et voient votre adresse IP publique. L'arrêt de la capture arrête ces recherches. À partir d'EDAMAME 2.4.3, vous pouvez les demander plutôt aux serveurs DNS de votre ordinateur, ou à personne, dans Config > Confidentialité, ou avec l'option `--name-lookup` d'un service EDAMAME."""


def threat_titles(model: dict, locale: str) -> list[str]:
    titles: list[str] = []
    for metric in model.get("metrics", []):
        chosen = ""
        fallback = ""
        for localized in metric.get("description", []):
            if localized.get("locale") == locale:
                chosen = localized.get("title") or ""
                break
            if localized.get("locale") == "EN" and not fallback:
                fallback = localized.get("title") or ""
        title = chosen or fallback
        if title:
            titles.append(title)
    return titles


def render_page(source: str, locale: str, titles: list[str], ai_details: bool) -> str:
    french = locale == "FR"
    if ai_details:
        heading = (
            f"{source} Politique de Confidentialité du Score Détaillé avec Détails IA ({locale})"
            if french
            else f"{source} Detailed Score Privacy Policy with AI Details ({locale})"
        )
    else:
        heading = (
            f"{source} Politique de Confidentialité du Score Détaillé ({locale})"
            if french
            else f"{source} Detailed Score Privacy Policy ({locale})"
        )

    intro = (
        "En rapportant un score détaillé, vous acceptez de partager les informations suivantes avec EDAMAME :"
        if french
        else "By reporting a detailed score, you agree to share the following information with EDAMAME:"
    )
    header = PRIVACY_HEADER_FR if french else PRIVACY_HEADER_EN
    checks_label = (
        "* Le nom, la date et la signature du modèle de menace utilisé, et pour chacun des tests de sécurité suivants : sa définition telle que publiée dans ce modèle, son statut (en échec, réussi ou inconnu) et la date de sa dernière évaluation :"
        if french
        else "* The name, date and signature of the threat model used, and for each of the following security checks: its definition as published in that threat model, its status (failing, passing or unknown) and when it was last evaluated:"
    )
    checks = "\n".join(f"  * {title}" for title in titles)
    if not checks:
        checks = (
            "  * Les tests de sécurité définis par le modèle de menace chargé sur cet appareil"
            if french
            else "  * The security checks defined by the threat model loaded on this device"
        )

    model_name = f"threatmodel-{source}"
    model_url = f"https://github.com/edamametechnologies/threatmodels/blob/main/{model_name}.json"
    wiki_url = f"https://github.com/edamametechnologies/threatmodels/wiki/{model_name}-{locale}"
    if source == "Windows":
        native_crash = NATIVE_CRASH_WINDOWS_FR if french else NATIVE_CRASH_WINDOWS_EN
    else:
        native_crash = NATIVE_CRASH_FR if french else NATIVE_CRASH_EN
    services = (OTHER_SERVICES_FR if french else OTHER_SERVICES_EN).replace(
        "{native_crash}", native_crash
    )
    if source in AI_SOURCES:
        services += NAME_LOOKUPS_FR if french else NAME_LOOKUPS_EN
    trailer = (
        f"""
**Qui voit ces informations et combien de temps EDAMAME Hub les conserve**
* Les administrateurs du domaine auquel vous êtes connecté voient ces informations dans EDAMAME Hub, et le personnel d'EDAMAME peut les consulter depuis la console d'administration d'EDAMAME
* Si les administrateurs du domaine connectent EDAMAME Hub à d'autres services, comme une plateforme de conformité (Vanta), un fournisseur de contrôle d'accès (par exemple Netskope) ou une organisation GitHub, EDAMAME Hub leur envoie l'état de cet appareil et les informations dont ils ont besoin pour le reconnaître, comme ses adresses IP ou ses identifiants de pairs VPN ou ZTNA
* EDAMAME Hub conserve le dernier rapport de cet appareil sans date d'expiration. Chaque nouveau rapport le remplace, et il est supprimé lorsqu'un administrateur retire l'appareil, lorsque le domaine est supprimé, ou 7 jours après le dernier rapport d'un appareil que le domaine a désactivé
* EDAMAME Hub conserve aussi les rapports précédents pendant 7 jours avec une offre de domaine gratuite et pendant 365 jours avec une offre payante, y compris après la suppression de l'appareil ou du domaine. Ils contiennent l'identifiant de l'appareil, votre nom d'utilisateur, le type de système d'exploitation, le score global et la conformité, le statut de chaque test, les adresses IP publiques et la localisation approximative
* Les journaux du service d'EDAMAME enregistrent les rapports que reçoit EDAMAME Hub. Aucune expiration n'est configurée pour ces journaux
* Lorsque vous certifiez votre score, EDAMAME envoie le rapport par email à l'adresse que vous saisissez et conserve cette adresse. Sauf s'il s'agit d'une adresse edamame.tech, EDAMAME la transmet aussi à son prestataire de prospection par email, Apollo.io, qui peut vous envoyer des emails de suivi. L'équipe d'EDAMAME est avertie de chaque certification dans son espace de travail Slack, avec l'identifiant de l'appareil, le nom d'utilisateur, le système d'exploitation, le score, la ville et le pays, et l'adresse email
{services}

En dehors des services nommés dans cette politique, EDAMAME ne partage pas ces informations avec des tiers.

Ces informations sont collectées à l'aide d'un "modèle de menace" public : les tests qu'il exécute, avec leurs scripts, sont publiés aux adresses ci-dessous.

Le modèle de menace peut être consulté à l'adresse [{model_url}]({model_url}).

Le wiki du modèle de menace peut être consulté à l'adresse [{wiki_url}]({wiki_url}).

Si vous n'êtes pas d'accord avec cette politique, veuillez ne pas rapporter votre score."""
        if french
        else f"""
**Who sees this information and how long EDAMAME Hub keeps it**
* The administrators of the domain you are connected to see this information in EDAMAME Hub, and EDAMAME staff can view it through EDAMAME's administration console
* If the domain's administrators connect EDAMAME Hub to other services, such as a compliance platform (Vanta), an access-control provider (for example Netskope) or a GitHub organization, EDAMAME Hub sends them this device's status and the details they need to recognize it, such as its IP addresses or its VPN or ZTNA peer IDs
* EDAMAME Hub keeps the latest report of this device with no expiry date. Each new report replaces it, and it is deleted when an administrator removes the device, when the domain is deleted, or 7 days after the last report of a device the domain has disabled
* EDAMAME Hub also keeps earlier reports for 7 days on a free domain plan and for 365 days on a paid plan, including after the device or the domain is deleted. They hold the device identifier, your username, the operating system type, the overall score and compliance, the status of each check, the public IP addresses and the approximate location
* EDAMAME's service logs record the reports EDAMAME Hub receives. No expiry is configured for these logs
* When you certify your score, EDAMAME emails the report to the address you enter and keeps that address. Unless it is an edamame.tech address, EDAMAME also gives it to its email outreach provider, Apollo.io, which can send you follow-up emails. EDAMAME's team is notified of each certification in its Slack workspace, with the device identifier, the username, the operating system, the score, the city and country, and the email address
{services}

Apart from the services named in this policy, EDAMAME does not share this information with third parties.

This information is gathered using a public "threat model": the checks it runs, with their scripts, are published at the links below.

The threat model can be seen at [{model_url}]({model_url}).

The threat model wiki can be seen at [{wiki_url}]({wiki_url}).

If you do not agree with this policy, please do not report your score."""
    )

    parts = [heading, "=" * len(heading), "", intro, header, checks_label, checks]
    if ai_details:
        parts.extend(["", AI_SECTION_FR if french else AI_SECTION_EN])
    parts.append(trailer)
    return "\n".join(parts).rstrip() + "\n"


def main() -> None:
    CONSENT_DIR.mkdir(parents=True, exist_ok=True)
    written = 0
    for source in SOURCES:
        model_path = ROOT / f"threatmodel-{source}.json"
        with model_path.open(encoding="utf-8") as handle:
            model = json.load(handle)
        for locale in LOCALES:
            titles = threat_titles(model, locale)
            detailed = CONSENT_DIR / f"privacy-detailed-{source}-{locale}.md"
            detailed.write_text(render_page(source, locale, titles, False), encoding="utf-8")
            written += 1
            if source in AI_SOURCES:
                ai = CONSENT_DIR / f"privacy-detailed-ai-{source}-{locale}.md"
                ai.write_text(render_page(source, locale, titles, True), encoding="utf-8")
                written += 1
    names = sorted(path.name for path in CONSENT_DIR.glob("*.md"))
    (CONSENT_DIR / "index.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
    print(f"Wrote {written} generated pages; index lists {len(names)} files under {CONSENT_DIR}")


if __name__ == "__main__":
    main()
