'''Generate markdown files for each threat model into the wiki folder'''

from mdutils.mdutils import MdUtils
import json
import re
import shutil

def print_action(loc, elevation, target, osName, osVersion):

    systemHeader = "Tested for"
    actionHeader = "Action"
    elevationHeader = "Elevation"
    targetHeader = "Script"
    action = "Command line"
    if loc == "FR":
        systemHeader = "Testé pour"
        action = "Ligne de commande"

    mdFile.new_line()
    mdFile.new_table(columns=3, rows=2, text=[systemHeader, actionHeader, elevationHeader, osName + " " + str(osVersion), action, elevation], text_align='left')
    mdFile.new_line()
    mdFile.new_paragraph("**" + targetHeader + "**")
    mdFile.file_data_text += "\n" + md_sanitize(target) + "\n"
    mdFile.new_line()

def md_sanitize(text):
    # Convert literal \n sequences to real newlines and wrap in a fenced code block
    text = text.replace("\\n", "\n")
    return "```sh\n" + text + "\n```"

sources = ['Windows', 'macOS', 'iOS', 'Linux', 'Android']

# AI agent posture checks only exist in the desktop threat models, so the
# consent variant that discloses their failure details only exists there.
ai_sources = ('Windows', 'macOS', 'Linux')

def publish_privacy_pages(source, loc):
    # The privacy pages of the wiki are the ones the products show: the pages of
    # consent/ (src/publish/generate-consent.py), copied as they are. A text of
    # its own here would say something else sooner or later. The page of the
    # score without details keeps its address and holds the detailed policy.
    page = source + '-' + loc + '.md'
    shutil.copyfile('consent/privacy-detailed-' + page, 'privacy-detailed-' + page)
    shutil.copyfile('consent/privacy-detailed-' + page, 'privacy-' + page)
    if source in ai_sources:
        shutil.copyfile('consent/privacy-detailed-ai-' + page, 'privacy-detailed-ai-' + page)

for source in sources:
    for loc in ("EN", "FR"):
        if loc == "FR":
            title = source + ' Modèle de Menace ' + '('+ loc + ')'
        else:
            title = source + ' Threat Model ' + '('+ loc + ')'

        mdFile = MdUtils(file_name='threatmodel-' + source + '-' + loc, title=title)
        modelname = 'threatmodel-' + source
        with open(modelname + '.json', 'r') as json_file:
            model = json.load(json_file)

        for metric in model['metrics']:

            # Threat model
            threatHeader = "Threat"
            dimensionHeader = "Dimension"
            severityHeader = "Severity"
            tagsHeader = "Tags"
            implemationHeader = "Implementation"
            remedediationHeader= "Remediation"
            rollbackHeader= "Rollback"
            educationHeader = "Education"
            if loc == "FR":
                threatHeader = "Menace"
                severityHeader = "Sévérité"
                implemationHeader = "Implémentation"
                remedediationHeader = "Remédiation"
                rollbackHeader = "Retour en arrière"

            for localized in metric["description"]:
                if localized["locale"] == loc:
                    mdFile.new_header(level=1, title=localized['title'])
                    mdFile.new_header(level=2, title=threatHeader)
                    mdFile.new_paragraph(dimensionHeader + " : " + metric["dimension"] + " / " + severityHeader + " : " + str(metric["severity"]), bold_italics_code='b')
                    if len(metric["tags"]):
                        mdFile.new_paragraph(tagsHeader + " : " + ", ".join(metric["tags"]), bold_italics_code='i')
                    mdFile.new_paragraph(localized['summary'])

                    break

            mdFile.new_header(level=2, title=implemationHeader)
            print_action(loc, metric["implementation"]["elevation"], metric["implementation"]["target"], metric["implementation"]["system"], metric["implementation"]["minversion"])

            mdFile.new_header(level=2, title=remedediationHeader)
            if metric["remediation"]["target"] != "":
                print_action(loc, metric["remediation"]["elevation"], metric["remediation"]["target"], metric["remediation"]["system"], metric["remediation"]["minversion"])
            else:
                for localized in metric["remediation"]["education"]:
                    if localized["locale"] == loc:
                        mdFile.new_paragraph(md_sanitize(localized["target"]))
                        break

            mdFile.new_header(level=2, title=rollbackHeader)
            if metric["rollback"]["target"] != "":
                print_action(loc, metric["rollback"]["elevation"], metric["rollback"]["target"], metric["rollback"]["system"], metric["rollback"]["minversion"])
            else:
                for localized in metric["rollback"]["education"]:
                    if localized["locale"] == loc:
                        mdFile.new_paragraph(md_sanitize(localized["target"]))
                        break

        mdFile.new_table_of_contents(table_title='Contents', depth=2)

        mdFile.create_md_file()
        publish_privacy_pages(source, loc)


