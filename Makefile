SHELL := /bin/bash

.PHONY: install cert containers run analyze
.SILENT:

# TODO: Patch Falco rule(s) to flag failed attempts to read sensitive files as well
install:
	sudo dnf install -y suricata
# Add below additional rules you want to disable.
	printf "2023668\n" | sudo tee -a /etc/suricata/disable.conf > /dev/null  # nginx's default page
	printf "2013926\n" | sudo tee -a /etc/suricata/disable.conf > /dev/null  # HTTP traffic over port 443, which is due to SSLsplit
	sudo suricata-update
	sudo rpm --import https://falco.org/repo/falcosecurity-packages.asc
	sudo curl -o /etc/yum.repos.d/falcosecurity.repo https://falco.org/repo/falcosecurity-rpm.repo
	sudo yum install -y falco
	sudo systemctl disable falco  # We don't need the service, just the tool.

certs:
	mkdir -p run/
	openssl genrsa -out run/sslsplit-ca.key 4096
# TODO: Should we use a fake CN to be more stealthy? Google says no.
# The extensions are needed to make strict clients like poetry happy.
	openssl req -new -x509 -sha256 -days 365 \
		-key run/sslsplit-ca.key \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" \
		-addext "subjectKeyIdentifier=hash" \
		-out run/sslsplit-ca.crt \
		-subj "/CN=ABS CloudOps Sandbox CA/OU=ABS CloudOps/O=Allianz Technology/C=DE"
# Adapt the list of required root CA certs and the paths to the environment where the sandbox runs.
	cp /etc/pki/ca-trust/source/anchors/Allianz_Root_CA_IV.pem run/Allianz_Root_CA_IV.crt
	cp /etc/pki/ca-trust/source/anchors/Allianz_Infrastructure_CA_VI.pem run/Allianz_Infrastructure_CA_VI.crt
	cp /etc/pki/ca-trust/source/anchors/Zscaler_Root_CA.pem run/Zscaler_Root_CA.crt

containers:
	podman build -t inetsim -f Dockerfile-inetsim .
	podman build -t sslsplit -f Dockerfile-sslsplit .
	podman build -t sandbox -f Dockerfile-sandbox .

run:
	scripts/run-sandbox.sh

analyze:
	scripts/run-analysis.sh
