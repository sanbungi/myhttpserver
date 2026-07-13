FROM ghcr.io/astral-sh/uv:0.8.22 AS uv

FROM php:8.4-apache-bookworm

ARG DOKUWIKI_DOWNLOAD_URL=https://download.dokuwiki.org/src/dokuwiki/dokuwiki-stable.tgz

ENV DEBIAN_FRONTEND=noninteractive \
    UV_LINK_MODE=copy \
    UV_PYTHON_INSTALL_DIR=/opt/uv/python \
    UV_PROJECT_ENVIRONMENT=/opt/myhttpserver/.venv \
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

COPY --from=uv /uv /uvx /bin/
WORKDIR /opt/myhttpserver
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv python install 3.12 \
    && uv sync --python 3.12 --locked --no-dev \
    && mkdir -p /opt/dokuwiki-dist \
    && curl --fail --location --retry 3 "$DOKUWIKI_DOWNLOAD_URL" \
       | tar -xz --strip-components=1 -C /opt/dokuwiki-dist \
    && rm -rf /var/www/html

COPY deploy/caprover/dokuwiki/apache-dokuwiki.conf /etc/apache2/conf-available/dokuwiki.conf
COPY deploy/caprover/dokuwiki/myhttpserver.hcl /etc/myhttpserver/dokuwiki.hcl
COPY deploy/caprover/dokuwiki/supervisord.conf /etc/supervisor/conf.d/dokuwiki.conf
COPY deploy/caprover/dokuwiki/entrypoint.sh /usr/local/bin/dokuwiki-entrypoint

RUN a2enconf dokuwiki \
    && chmod 0755 /usr/local/bin/dokuwiki-entrypoint \
    && mkdir -p "$DOKUWIKI_STORAGE" \
    && chown -R www-data:www-data "$DOKUWIKI_STORAGE"

EXPOSE 80
VOLUME ["/var/lib/dokuwiki"]

ENTRYPOINT ["dokuwiki-entrypoint"]
CMD ["/usr/bin/supervisord", "-c", "/etc/supervisor/supervisord.conf"]
