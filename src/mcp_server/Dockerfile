ARG SIMPLWIN_PYTHON_IMAGE=python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM mcr.microsoft.com/dotnet/sdk:8.0-bookworm-slim@sha256:1b955f179b02df4f0eb5fadedaa898cbe44d620a64aab52eec72c8e91d1355b5 AS dotnet

FROM ${SIMPLWIN_PYTHON_IMAGE}

ARG SIMPLWIN_SOURCE_SHA=unstamped
ARG SIMPLWIN_UID=10001
ARG SIMPLWIN_GID=10001

LABEL org.opencontainers.image.revision="${SIMPLWIN_SOURCE_SHA}"

COPY --from=dotnet /usr/share/dotnet /usr/share/dotnet
RUN ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet \
    && apt-get update \
    && apt-get install --no-install-recommends -y \
        ca-certificates git innoextract libicu-dev fontconfig fonts-dejavu-core xvfb xauth \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid "${SIMPLWIN_GID}" simplwin \
    && useradd --uid "${SIMPLWIN_UID}" --gid "${SIMPLWIN_GID}" --create-home simplwin

WORKDIR /app

COPY src/mcp_server/requirements.lock ./requirements.lock
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY src/mcp_server/__init__.py ./mcp_server/__init__.py
COPY src/mcp_server/simpl_mcp.py ./mcp_server/simpl_mcp.py
COPY src/mcp_server/diagnostics.py ./mcp_server/diagnostics.py
COPY src/mcp_server/field_auth.py ./mcp_server/field_auth.py
COPY src/mcp_server/report_pages.py ./mcp_server/report_pages.py
COPY src/mcp_server/report_cache.py ./mcp_server/report_cache.py
COPY src/mcp_server/receipts.py ./mcp_server/receipts.py
COPY src/mcp_server/guidance.py ./mcp_server/guidance.py
COPY src/mcp_server/healthcheck.py ./mcp_server/healthcheck.py
COPY src/mcp_server/readiness.py ./mcp_server/readiness.py
COPY src/mcp_server/updater.py ./mcp_server/updater.py
COPY src/mcp_server/access/ ./mcp_server/access/
COPY src/smw_parser/ ./smw_parser/
COPY src/ctpdbg/ ./ctpdbg/
COPY src/cip_discovery/ ./cip_discovery/
COPY src/simplwin_controller/__init__.py ./simplwin_controller/__init__.py
COPY src/simplwin_controller/adapters.py ./simplwin_controller/adapters.py
COPY src/simplwin_controller/contracts.py ./simplwin_controller/contracts.py
COPY src/simplwin_controller/controller.py ./simplwin_controller/controller.py
COPY src/simplwin_controller/corpus.py ./simplwin_controller/corpus.py
COPY src/simplwin_controller/discovery.py ./simplwin_controller/discovery.py
COPY src/simplwin_controller/errors.py ./simplwin_controller/errors.py
COPY src/simplwin_controller/field.py ./simplwin_controller/field.py
COPY src/simplwin_controller/registry.py ./simplwin_controller/registry.py
COPY src/simplwin_controller/resume.py ./simplwin_controller/resume.py
COPY src/simplwin_controller/release.py ./simplwin_controller/release.py
RUN if [ "${SIMPLWIN_SOURCE_SHA}" != unstamped ]; then \
        printf '%s' "${SIMPLWIN_SOURCE_SHA}" | grep -Eq '^[0-9a-f]{40}$' \
        && sed -i "s/^STAMPED_SOURCE_SHA: str | None = None\$/STAMPED_SOURCE_SHA: str | None = \"${SIMPLWIN_SOURCE_SHA}\"/" simplwin_controller/release.py \
        && grep -q "^STAMPED_SOURCE_SHA: str | None = \"${SIMPLWIN_SOURCE_SHA}\"\$" simplwin_controller/release.py; \
    fi
COPY src/simplwin_controller/site_profile.py ./simplwin_controller/site_profile.py
COPY src/simplwin_controller/data/ ./simplwin_controller/data/
COPY src/simplwin_controller/schemas/ ./simplwin_controller/schemas/
# Controller adapters import their capability packages lazily, after tool registration.
COPY src/simplwin_config/ ./simplwin_config/
COPY src/simplwin_corpus/ ./simplwin_corpus/
COPY src/simpl_uploader/ ./simpl_uploader/
COPY src/simplwin_assets/ ./simplwin_assets/
COPY src/simplwin_artifact/ ./simplwin_artifact/
COPY src/simplwin_authoring/ ./simplwin_authoring/
COPY src/simplwin_toolchain/ ./simplwin_toolchain/
COPY src/simplwin_catalog/ ./simplwin_catalog/
COPY src/simplwin_project/ ./simplwin_project/
COPY src/simplwin_home/ ./simplwin_home/
COPY src/simplwin_lessons/ ./simplwin_lessons/
COPY src/simplwin_clz/ ./simplwin_clz/
COPY src/simplwin_fsio/ ./simplwin_fsio/
COPY src/simplwin_session/ ./simplwin_session/
COPY src/simplwin_scenario/ ./simplwin_scenario/
COPY src/simplwin_transaction/ ./simplwin_transaction/
COPY src/simpl_compiler/ ./simpl_compiler/
ENV MCP_BIND_HOST=0.0.0.0 \
    MCP_BIND_PORT=8765 \
    SIMPLWIN_MCP_ACCESS_MODE=authenticated \
    SIMPLWIN_MCP_REQUIRE_ACCESS=1 \
    MCP_TRANSPORT=streamable-http \
    SIMPL_PROGRAMS_ROOT=/programs \
    SIMPLWIN_ASSET_STORE=/assets \
    SIMPLWIN_ASSET_STORE_READONLY=1 \
    SIMPLWIN_OUTPUT_ROOT=/outputs \
    SIMPLWIN_REPO_ROOT=/app \
    SIMPLWIN_HOME_DOTNET=/usr/local/bin/dotnet \
    SIMPLWIN_NET472_REFERENCE_DIR=/net472 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_ROOT=/usr/share/dotnet \
    DOTNET_CLI_HOME=/tmp/dotnet \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN mkdir -p /programs /assets /outputs \
    && chown -R simplwin:simplwin /app /programs /assets /outputs

USER simplwin:simplwin

EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-m", "mcp_server.healthcheck"]
CMD ["python", "-m", "mcp_server.simpl_mcp"]
