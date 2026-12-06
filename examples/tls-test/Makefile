# A command-line TLS check for am-ssl. Place amlc.jar here or set AMLC.
AMLC=amlc.jar
CMD=java -jar $(AMLC)

build:
	$(CMD) build . -bt linux-x64

build-linux-arm64:
	$(CMD) build . -bt linux-arm64

build-macos:
	$(CMD) build . -bt macos

build-amigaos:
	$(CMD) build . -bt amigaos_docker

build-morphos:
	$(CMD) build . -bt morphos-ppc_docker
