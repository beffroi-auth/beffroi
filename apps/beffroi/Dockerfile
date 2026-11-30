# syntax=docker/dockerfile:1

# Each base image names its version and is pinned by the digest of that tag, so that a build of a commit takes the
# PHP, FrankenPHP and Debian that commit names. Dependabot proposes a release of FrankenPHP or a point release of
# Debian as a new tag, and a rebuild of the same tag (FrankenPHP's for a patch of PHP, Debian's for a security
# update) as a new digest (issue #1216).
FROM dunglas/frankenphp:1.14.0-php8.5-trixie@sha256:b8e0919047838ea32771ef573d74df9a9128de1e908a999366e26c11bc6e7ba4 AS frankenphp_base

WORKDIR /app

RUN install-php-extensions \
    @composer \
    apcu \
    intl \
    opcache \
    zip \
    pdo_pgsql \
    gmp \
    sodium \
    uuid

# gpg reads the OpenPGP key a person gives and encrypts the mail written to them (decision 0051); it starts no agent,
# which would hold a key in a process of its own and that the provider never needs, a public key being all it hands gpg.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends gpg; \
    rm -rf /var/lib/apt/lists/*
COPY --link apps/beffroi/frankenphp/gnupg/gpg.conf /etc/gnupg/gpg.conf

ENV COMPOSER_ALLOW_SUPERUSER=1
ENV PHP_INI_SCAN_DIR=":$PHP_INI_DIR/app.conf.d"

COPY --link apps/beffroi/frankenphp/conf.d/10-app.ini $PHP_INI_DIR/app.conf.d/
COPY --link --chmod=755 apps/beffroi/frankenphp/docker-entrypoint.sh /usr/local/bin/docker-entrypoint
COPY --link --chmod=755 apps/beffroi/frankenphp/docker-healthcheck.php /usr/local/bin/docker-healthcheck
COPY --link --chmod=755 apps/beffroi/frankenphp/docker-request-bounds.sh /usr/local/bin/docker-request-bounds
# Named gpg and found before Debian's, so that every run of gpg, Symfony's included, gets none of the environment of the
# provider (decision 0030, issue #1372).
COPY --link --chmod=755 apps/beffroi/frankenphp/docker-gpg.sh /usr/local/bin/gpg
COPY --link apps/beffroi/frankenphp/Caddyfile /etc/frankenphp/Caddyfile
COPY --link apps/beffroi/frankenphp/worker.Caddyfile /etc/frankenphp/worker.Caddyfile
COPY --link apps/beffroi/frankenphp/mtls.Caddyfile /etc/frankenphp/mtls.Caddyfile
COPY --link apps/beffroi/frankenphp/administration.Caddyfile /etc/frankenphp/administration.Caddyfile

ENTRYPOINT ["docker-entrypoint"]

# The development image keeps the administration API of Caddy, which its health check and the lab read; the
# production image, built from another base, has none.
ENV CADDY_ADMIN=localhost:2019
HEALTHCHECK --start-period=60s CMD curl -f http://localhost:2019/metrics || exit 1
CMD [ "frankenphp", "run", "--config", "/etc/frankenphp/Caddyfile" ]

# Development image: the monorepo is bind-mounted, the packages are symlinked into vendor/ by Composer.
FROM frankenphp_base AS frankenphp_dev

ENV APP_ENV=dev
ENV XDEBUG_MODE=off

RUN mv "$PHP_INI_DIR/php.ini-development" "$PHP_INI_DIR/php.ini"

COPY --link apps/beffroi/frankenphp/conf.d/20-app.dev.ini $PHP_INI_DIR/app.conf.d/

CMD [ "frankenphp", "run", "--config", "/etc/frankenphp/Caddyfile", "--watch" ]

# Production image, in two stages: this one installs and builds the application where the extensions are
# compiled, and the next one is what image.yml publishes and a deployment runs. The packages and the
# application are copied so that the path repositories resolve, then the application is installed.
FROM frankenphp_base AS frankenphp_prod_builder

ENV APP_ENV=prod

RUN mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"

COPY --link apps/beffroi/frankenphp/conf.d/20-app.prod.ini $PHP_INI_DIR/app.conf.d/

# Build context is the monorepo root (see compose.yaml), which Dockerfile.dockerignore narrows to the
# packages and the application without what a working copy holds beside the repository: its .env.local,
# var/ and vendor/ never reach an image. Nor does what only the development stack, the suite and the lab
# read (issue #922). The packages land in /src so that the path repositories of composer.json
# (../../src/<package>, relative to /app) resolve unchanged. The files of FrankenPHP and of PHP are copied
# where they are read by the stages above, the configuration of the development image among them, which is
# why the context keeps them and the application leaves its frankenphp/ out of /app.
COPY --link src/ /src/
COPY --link --exclude=frankenphp apps/beffroi/ /app/

# The standalone binary of Tailwind goes once the stylesheet it built is compiled into public/assets. The
# directories the processes write are made here, the volumes of compose.prod.yaml among them, since a named
# volume takes the owner of the directory it is first mounted on.
RUN set -eux; \
    composer install --no-cache --prefer-dist --no-dev --no-autoloader --no-scripts --no-progress; \
    composer dump-autoload --classmap-authoritative --no-dev; \
    composer dump-env prod; \
    composer run-script --no-dev post-install-cmd; \
    chmod +x bin/console; sync; \
    bin/console tailwind:build --minify --no-debug; \
    bin/console asset-map:compile --no-debug; \
    rm -rf var/tailwind/v*; \
    mkdir -p var/keys var/kms var/geoip var/webauthn var/share var/log

# The shared libraries FrankenPHP, PHP and each extension load, collected for a runtime that installs none.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends libtree; \
    mkdir /tmp/libs; \
    for target in /usr/local/bin/frankenphp /usr/local/bin/php $(find "$(php -r 'echo ini_get("extension_dir");')" -name '*.so'); do \
        libtree -pv "$target" | grep -oP '(?:── )\K/\S+(?= \[)' | while read -r library; do \
            cp -n "$library" /tmp/libs/; \
        done; \
    done; \
    rm -rf /var/lib/apt/lists/*

# The gpg the processes find hands Debian's its PATH and GNUPGHOME and nothing else: played here with env in place of
# Debian's gpg, in a stage no image carries, it prints no variable it was started with.
RUN set -eux; \
    test "$(command -v gpg)" = /usr/local/bin/gpg; \
    mv /usr/bin/gpg /usr/bin/gpg.debian; \
    ln -s /usr/bin/env /usr/bin/gpg; \
    environment="$(APP_SECRET=leaked GNUPGHOME=/tmp/gnupg gpg | sort | tr '\n' ' ')"; \
    rm /usr/bin/gpg; \
    mv /usr/bin/gpg.debian /usr/bin/gpg; \
    test "${environment}" = 'GNUPGHOME=/tmp/gnupg PATH=/usr/bin:/bin '

# The production image: Debian slim, of the release the FrankenPHP image is built on, with FrankenPHP, PHP,
# the extensions and the libraries they load, the packages and the application, and nothing to compile,
# install or download with (issue #932). Every process runs as www-data, named by its number so that a
# runtime can tell it is not root: the code is root's and only read, var/ and what Caddy keeps are www-data's,
# group 0 holding what the owner holds for a runtime that draws the uid itself.
FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS frankenphp_prod

ENV APP_ENV=prod
ENV FRANKENPHP_CONFIG="import worker.Caddyfile"
ENV PHP_INI_SCAN_DIR=":/usr/local/etc/php/app.conf.d"
ENV XDG_CONFIG_HOME=/config XDG_DATA_HOME=/data GODEBUG=cgocheck=0
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt OPENSSL_CONF=/etc/ssl/openssl.cnf

COPY --link --from=frankenphp_prod_builder /usr/local/bin/frankenphp /usr/local/bin/php /usr/local/bin/docker-php-entrypoint /usr/local/bin/docker-entrypoint /usr/local/bin/docker-healthcheck /usr/local/bin/docker-request-bounds /usr/local/bin/gpg /usr/local/bin/
COPY --link --from=frankenphp_prod_builder /usr/local/lib/php/extensions /usr/local/lib/php/extensions
COPY --link --from=frankenphp_prod_builder /usr/local/etc/php /usr/local/etc/php
COPY --link --from=frankenphp_prod_builder /tmp/libs /usr/lib/
COPY --link --from=frankenphp_prod_builder /etc/frankenphp /etc/frankenphp
COPY --link --from=frankenphp_prod_builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --link --from=frankenphp_prod_builder /etc/ssl/openssl.cnf /etc/ssl/
COPY --link --from=frankenphp_prod_builder /etc/gnupg/gpg.conf /etc/gnupg/gpg.conf

# gpg and the libraries it loads, the one program of Debian the application runs (decision 0051), installed from the
# archive of the release the image is built on and nothing else with it.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends gpg; \
    rm -rf /var/lib/apt/lists/* /var/cache/debconf/*-old /var/log/apt /var/log/dpkg.log; \
    gpg --version > /dev/null
COPY --link --from=frankenphp_prod_builder /src /src
COPY --link --exclude=var --from=frankenphp_prod_builder /app /app
# Without --link, which would give www-data the /app this layer creates: it writes in var/ and nowhere above.
COPY --chown=33:0 --from=frankenphp_prod_builder /app/var /app/var

# The setuid and setgid bits of the system go, and the build fails here rather than at the first start when
# FrankenPHP or an extension misses a library, or when Caddy refuses its configuration in one of the two ways
# the image serves the site of SERVER_NAME: Caddy terminating TLS, and a proxy in front of it terminating TLS
# (TLS_TERMINATION, issue #908). Behind such a proxy, the site of the administration API is adapted too, and
# must carry the directives a deployment gives it (CADDY_ADMINISTRATION_EXTRA_DIRECTIVES, issue #1042); each
# listener carries the options a deployment gives them all (CADDY_SERVER_OPTIONS) and bounds the headers of a
# request, and each site its body (issue #1191); docker-request-bounds passes a size of 1B and one of 7EiB, and
# stops on a size of each of their variables that bounds nothing (issue #1198). The access log of each site keeps the
# value of no parameter and of no ticket. The worker of the provider runs 4 threads and the one of the administration
# API 2, whatever the cores of the host, each number set by its variable and a "num" of FRANKENPHP_WORKER_CONFIG
# winning over both (issue #1387).
# The configuration is adapted and not validated: validating provisions it, which draws the key of the internal
# CA of Caddy into /data, and every deployment of the image would start with the same one. Adapted as the image runs
# it, the configuration has no administration API of Caddy.
RUN set -eux; \
    mkdir -p /data/caddy /config/caddy; \
    chown -R 33:0 /data /config; \
    chmod -R g=u /app/var /data /config; \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} +; \
    frankenphp version; \
    test "$(command -v gpg)" = /usr/local/bin/gpg; \
    frankenphp adapt --config /etc/frankenphp/Caddyfile | grep -q '"admin":{"disabled":true}'; \
    TLS_TERMINATION=proxy SERVER_NAME=:80 frankenphp adapt --config /etc/frankenphp/Caddyfile > /dev/null; \
    behind_a_proxy="$(TLS_TERMINATION=proxy SERVER_NAME=:80 ADMINISTRATION_SERVER_NAME=:81 \
        CADDY_EXTRA_CONFIG='import administration.Caddyfile' \
        CADDY_ADMINISTRATION_EXTRA_DIRECTIVES='request_header X-Forwarded-For {client_ip}' \
        CADDY_SERVER_OPTIONS='trusted_proxies static private_ranges' \
        frankenphp adapt --config /etc/frankenphp/Caddyfile)"; \
    echo "${behind_a_proxy}" | grep -q '"X-Forwarded-For"'; \
    test "$(echo "${behind_a_proxy}" | grep -o '"trusted_proxies"' | wc -l)" -eq 2; \
    test "$(echo "${behind_a_proxy}" | grep -o '"max_header_bytes":16384' | wc -l)" -eq 2; \
    echo "${behind_a_proxy}" | grep -q '"max_size":2097152'; \
    echo "${behind_a_proxy}" | grep -q '"max_size":262144'; \
    test "$(echo "${behind_a_proxy}" | grep -o '"num":[0-9]*' | sort | tr '\n' ' ')" = '"num":2 "num":4 '; \
    workers="$(TLS_TERMINATION=proxy SERVER_NAME=:80 ADMINISTRATION_SERVER_NAME=:81 CADDY_EXTRA_CONFIG='import administration.Caddyfile' \
        FRANKENPHP_WORKER_NUM=7 FRANKENPHP_ADMINISTRATION_WORKER_NUM=3 frankenphp adapt --config /etc/frankenphp/Caddyfile)"; \
    test "$(echo "${workers}" | grep -o '"num":[0-9]*' | sort | tr '\n' ' ')" = '"num":3 "num":7 '; \
    workers="$(TLS_TERMINATION=proxy SERVER_NAME=:80 ADMINISTRATION_SERVER_NAME=:81 CADDY_EXTRA_CONFIG='import administration.Caddyfile' \
        FRANKENPHP_WORKER_CONFIG='num 5' frankenphp adapt --config /etc/frankenphp/Caddyfile)"; \
    test "$(echo "${workers}" | grep -o '"num":[0-9]*' | sort | tr '\n' ' ')" = '"num":5 "num":5 '; \
    test "$(echo "${behind_a_proxy}" | grep -o '"filter":"multi_regexp"' | wc -l)" -eq 2; \
    CADDY_MAX_HEADER_SIZE=1B CADDY_REQUEST_BODY_MAX_SIZE=7EiB docker-request-bounds; \
    for nothing in CADDY_MAX_HEADER_SIZE=0KiB CADDY_REQUEST_BODY_MAX_SIZE=0.4B CADDY_ADMINISTRATION_REQUEST_BODY_MAX_SIZE=8EiB; do \
        if env "${nothing}" docker-request-bounds; then exit 1; fi; \
    done; \
    test -z "$(php -m 2>&1 >/dev/null)"

USER 33
WORKDIR /app

ENTRYPOINT ["docker-entrypoint"]

# Healthy when the provider answers through the site of SERVER_NAME, and not when Caddy alone does: a configuration the
# kernel refuses leaves every worker ready and fails each request (issue #1192).
HEALTHCHECK --start-period=60s CMD ["docker-healthcheck"]
CMD [ "frankenphp", "run", "--config", "/etc/frankenphp/Caddyfile" ]
