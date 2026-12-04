# syntax=docker/dockerfile:1
FROM scratch AS input
ADD content/extensionless /plain/
ADD ["content/package.tar", "/json/"]
ADD content/text.tar /text/
ADD content/bad-checksum.tar /invalid/
ADD content/package.tar.gz /compressed/
ARG SOURCE=content/extensionless
ADD ${SOURCE} /dynamic/
ADD content/*.tar /glob/
ADD content/symlink.tar /symbolic/
ADD content/link-dir/extensionless /linked-component/
ADD ../outside/extensionless /outside/
ADD content/directory /directory/
ADD content/unavailable.tar /missing/
COPY content/extensionless /copied/
ADD https://example.invalid/sample /remote
ADD --checksum=sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad https://example.invalid/sample /pinned
ADD --unpack=false content/extensionless /explicit-copy/
FROM scratch
COPY --from=input /plain/ /from-stage/
