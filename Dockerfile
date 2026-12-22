FROM ghcr.io/astral-sh/uv:0.12.17@sha256:10787c682e4184e4f290de1171fd4703dc63de99221f10fe1c99002ce7fa9acc AS uv

# İstemci sözleşmesi kardeş pakette. Yayında pinlenmiş ref'ten indirilir (git gerekmez);
# yerelde ve CI'da bu aşama kaynak dizinle değiştirilir:
#   docker build --build-context sdk=../agent-registry-sdk .
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS sdk-release
# SDK tag or commit; immutable by default so rebuilding a release image is reproducible.
ARG SDK_REF=refs/tags/v0.3.0
RUN python -c "import io, tarfile, urllib.request; \
url = 'https://codeload.github.com/ilkerhalil/agent-registry-sdk/tar.gz/' + '${SDK_REF}'; \
tarfile.open(fileobj=io.BytesIO(urllib.request.urlopen(url).read())).extractall('/tmp/sdk')" \
 && mv /tmp/sdk/agent-registry-sdk-* /sdk

FROM scratch AS sdk
COPY --from=sdk-release /sdk /

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build
ENV UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1
COPY --from=uv /uv /bin/
WORKDIR /agent-registry-sdk
COPY --from=sdk pyproject.toml README.md LICENSE ./
COPY --from=sdk src ./src
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY sql ./sql
COPY catalogs ./catalogs
RUN uv sync --frozen --no-dev

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"
RUN useradd --uid 10001 --no-create-home registry \
 && install -d -o registry /app/artifacts
# The SDK is installed in editable mode, so its sources travel with the virtualenv.
COPY --from=build /agent-registry-sdk /agent-registry-sdk
COPY --from=build /app /app
WORKDIR /app
USER 10001

EXPOSE 8100

CMD ["docket", "serve", "--host", "0.0.0.0", "--port", "8100"]
