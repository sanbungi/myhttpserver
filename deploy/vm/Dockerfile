FROM rust:1-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM php:8.4-apache-bookworm

ARG DOKUWIKI_DOWNLOAD_URL=https://download.dokuwiki.org/src/dokuwiki/dokuwiki-stable.tgz

ENV DEBIAN_FRONTEND=noninteractive \
    DOKUWIKI_STORAGE=/var/lib/dokuwiki

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl libonig-dev supervisor \
    && docker-php-ext-install -j"$(nproc)" mbstring \
    && rm -rf /var/lib/apt/lists/* \
    && a2enmod rewrite headers \
    && sed -ri 's/Listen 80/Listen 8080/' /etc/apache2/ports.conf \
    && sed -ri 's/<VirtualHost \*:80>/<VirtualHost *:8080>/' /etc/apache2/sites-available/000-default.conf \
    && mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"

COPY --from=build /build/target/release/myhttpserver /usr/local/bin/myhttpserver
WORKDIR /opt/myhttpserver
RUN mkdir -p /opt/dokuwiki-dist \
    && curl --fail --location --retry 3 "$DOKUWIKI_DOWNLOAD_URL" \
       | tar -xz --strip-components=1 -C /opt/dokuwiki-dist \
    && rm -rf /var/www/html

COPY deploy/vm/apache-dokuwiki.conf /etc/apache2/conf-available/dokuwiki.conf
COPY deploy/vm/myhttpserver.hcl /etc/myhttpserver/dokuwiki.hcl.template
COPY deploy/vm/supervisord.conf /etc/supervisor/conf.d/dokuwiki.conf
COPY deploy/vm/entrypoint.sh /usr/local/bin/dokuwiki-entrypoint

RUN a2enconf dokuwiki \
    && chmod 0755 /usr/local/bin/dokuwiki-entrypoint \
    && mkdir -p "$DOKUWIKI_STORAGE" \
    && chown -R www-data:www-data "$DOKUWIKI_STORAGE"

EXPOSE 8000
VOLUME ["/var/lib/dokuwiki"]

ENTRYPOINT ["dokuwiki-entrypoint"]
CMD ["/usr/bin/supervisord", "-c", "/etc/supervisor/supervisord.conf"]
