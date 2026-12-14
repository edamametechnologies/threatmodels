.PHONY: tests

update:
	python3 src/publish/update-models.py threatmodel-macOS.json threatmodel-Windows.json threatmodel-Linux.json threatmodel-iOS.json threatmodel-Android.json sensitive-paths-db.json cve-detection-params-db.json agent-visibility-params-db.json shared-infrastructure-db.json whitelists-db.json
	python3 src/publish/generate-consent.py

# Rebuild the signed manifests after `make update` (signing is separate:
# exec with an offline root key, data by the sign_manifests workflow).
manifests:
	python3 src/publish/sign-manifest.py build --scope exec
	python3 src/publish/sign-manifest.py build --scope data

validate:
	python3 src/publish/validate-models.py threatmodel-*.json sensitive-paths-db.json cve-detection-params-db.json agent-visibility-params-db.json shared-infrastructure-db.json whitelists-db.json

vulns:
	python3 src/cve/build-port-vulns-db.py
	python3 src/cve/build-vendor-vulns-db.py

tests:
	./tests/run-tests.sh

import:
	python3 src/cli/import.py threatmodel-macOS.json
	python3 src/cli/import.py threatmodel-Windows.json
	python3 src/cli/import.py threatmodel-Linux.json
