---
title: Docker
description: The cloudg image bundles the CLI, the three cloud SDKs, Prowler, Checkov and Trivy. Mount your credentials and a reports directory, and every command runs the same way it does on the host.
---

The cloudg image bundles the CLI, the three cloud SDKs, Prowler, Checkov and Trivy. Mount your credentials and a reports directory, and every command runs the same way it does on the host.
{ .lede }

**Image** `ghcr.io/morpheuslord/cloudg` &middot; **Platforms** `linux/amd64`, `linux/arm64` &middot; **Base** `python:3.12-slim` &middot; **Entrypoint** `cloudg`
{ .page-meta }

The image is the quickest route to a full `cloudg run`, because the scanners are the hard part of a local install and the image has them preinstalled. It is also a clean way to run the MCP server on a host where you would rather not install Python packages.

## What is in the image

The Dockerfile has three stages. The first installs the scanners, each Python one in its own virtualenv so their dependencies cannot collide. The second installs cloudg's Python dependencies with uv, from `uv.lock` with every hash checked, so the image gets the same versions CI tested. The third copies both into a fresh `python:3.12-slim` and installs the cloudg source on top, so a code change rebuilds only the last few layers.

Nothing in the build floats. The base image, the Trivy image and the uv image are pinned by tag and digest, and Prowler and Checkov by exact version (the `PROWLER_VERSION` and `CHECKOV_VERSION` build args). Dependabot opens a pull request when any of them has a new release.

| Component | Where | Notes |
|---|---|---|
| cloudg | `/usr/local/bin/cloudg`, `/usr/local/bin/cloudg-mcp` | installed with the `aws`, `azure` and `gcp` extras |
| Prowler | `/opt/prowler`, symlinked into `/usr/local/bin` | own venv |
| Checkov | `/opt/checkov`, symlinked into `/usr/local/bin` | own venv |
| Trivy | `/usr/local/bin/trivy` | copied from the pinned `aquasec/trivy` image |
| Parliament | system site-packages | used by the IAM linter, version from `uv.lock` |
| Graphviz | system package | not needed by cloudg itself |

Some things are deliberately or incidentally absent, and each one changes how you use the image:

- ScoutSuite is not installed. The default `scanners.enabled` still lists it, so every run logs that ScoutSuite is not installed and skips it. Pass `--scanners prowler,checkov,trivy,iam` to keep the log clean.
- The `mcp` extra is not installed. `cloudg mcp serve` works anyway, because the default `--flavor auto` falls back to the native server, which has no dependencies.
- The AWS, Azure and gcloud CLIs are not installed. Anything that relies on a CLI login (Azure's `az login` session in particular) does not work inside the container. Use keys, a service principal, a credentials file or an instance identity instead, as shown below.

At run time the container works like this:

| Setting | Value |
|---|---|
| `ENTRYPOINT` | `["cloudg"]`, so arguments after the image name are cloudg arguments |
| `CMD` | `["--help"]` |
| `WORKDIR` | `/app`, so the default `-o ./reports` means `/app/reports` |
| `USER` | `cloudg`, a non-root user created with `useradd` (normally UID 1000) |
| `HOME` | `/home/cloudg`, where credential files and scanner caches go |
| `HEALTHCHECK` | `cloudg --version` every 5 minutes |

## Get the image

=== "Pull"

    ```bash
    docker pull ghcr.io/morpheuslord/cloudg:0.8.0
    docker tag ghcr.io/morpheuslord/cloudg:0.8.0 cloudg:latest
    ```

=== "Build"

    ```bash
    git clone https://github.com/morpheuslord/cloudg.git
    cd cloudg
    docker build -t cloudg:latest .
    ```

Pulling is quicker than building, and you get the exact image the release workflow built. Releases are tagged with their version (`ghcr.io/morpheuslord/cloudg:0.8.0`) as well as `latest`; pin the version tag in anything automated, or the digest if you want to be sure the image never changes under you. The examples on this page use the local name `cloudg:latest`, which is what `docker compose` builds too.

Releases from 0.8.0 on are multi-arch: the same tag pulls a native `linux/arm64` image on Apple silicon, Graviton and other ARM hosts, and `linux/amd64` everywhere else. 0.7.1 and older are amd64 only, so on an ARM host they run under emulation. Building locally also works on an ARM machine; `docker buildx build --platform linux/arm64 .` cross-builds from an x86 host with QEMU, slowly.

A build needs the full source checkout, not just `cloudg/`: the package build force-includes `docs/DOCUMENTATION.md` and `docs/INVENTORY_REFERENCE.md` (the MCP server serves them as `cloudg://docs/...` resources), and hatchling refuses to build without them. The first build takes a while because of the scanner stage; after that, edits to `cloudg/` rebuild in seconds.

Check it:

```console
$ docker run --rm cloudg:latest --version
cloudg, version 0.8.0
```

## Verify the image

The release workflow signs every image it pushes with [cosign](https://docs.sigstore.dev/cosign/) keyless signing. There is no key to download: the signature is tied to the GitHub Actions identity of `publish.yml` in this repository, and it is recorded in the public Sigstore transparency log. Check it before you run an image somewhere that matters:

```bash
cosign verify ghcr.io/morpheuslord/cloudg:latest \
  --certificate-identity-regexp 'https://github.com/morpheuslord/cloudg/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Swap `latest` for the version tag you run. A passing check prints the verified signature as JSON; anything else exits non-zero. Use cosign 3 or newer, which is what the workflow signs with.

Each image also carries an SBOM (every package in it, per platform) and a build provenance attestation (the source commit, the workflow run and the build parameters). Both are attached to the image in the registry:

```bash
docker buildx imagetools inspect ghcr.io/morpheuslord/cloudg:latest --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/morpheuslord/cloudg:latest --format '{{ json .Provenance }}'
```

To pin a deployment to the exact image you verified, read its digest and use that instead of the tag:

```bash
docker buildx imagetools inspect ghcr.io/morpheuslord/cloudg:latest --format '{{ .Manifest.Digest }}'
docker pull ghcr.io/morpheuslord/cloudg@sha256:<digest from the line above>
```

Signatures, SBOMs and the full (`mode=max`) provenance exist only for images from 0.8.0 on, when the release workflow started producing them. 0.7.1 has a minimal provenance record and an empty SBOM. `cosign verify` on 0.7.1 or an older tag fails with no signatures found; that is expected, not a sign of tampering.

## The reports volume

Everything cloudg writes goes to `/app/reports` unless you pass `-o`. Mount a host directory there:

```bash
mkdir -p reports
docker run --rm -v "$PWD/reports:/app/reports" cloudg:latest report -i /app/reports/findings.json -o /app/reports/rerendered
```

Create the directory before the first run. If Docker creates it for you, it belongs to root, and the `cloudg` user inside the container cannot write to it. On Linux the host directory must also be writable by the container's UID. If your own UID is not 1000, either make the directory writable for UID 1000 or run as yourself and point `HOME` somewhere writable:

```bash
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/reports:/app/reports" \
  cloudg:latest ingest --trivy /app/reports/trivy.json
```

Docker Desktop on macOS and Windows maps file ownership for you, so this only comes up on Linux.

## Credentials

The container sees no credentials until you give it some. Each provider has a few ways in.

### AWS

=== "Profile"

    ```bash
    docker run --rm \
      -v "$HOME/.aws:/home/cloudg/.aws:ro" \
      -e AWS_PROFILE=audit \
      -v "$PWD/reports:/app/reports" \
      cloudg:latest run -p aws --regions us-east-1
    ```

=== "Environment"

    ```bash
    docker run --rm \
      -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
      -v "$PWD/reports:/app/reports" \
      cloudg:latest run -p aws --regions us-east-1
    ```

=== "Instance role"

    ```bash
    # on EC2 or ECS: credentials come from the instance or task role
    docker run --rm -v "$PWD/reports:/app/reports" cloudg:latest run -p aws --regions all
    ```

Mount `~/.aws` at `/home/cloudg/.aws`, not `/root/.aws`; the container does not run as root. With SSO profiles, run `aws sso login` on the host first. A read-only mount can use the cached token but cannot store a refreshed one, so log in again on the host when it expires.

`-e AWS_ACCESS_KEY_ID` with no value copies the variable from your shell, which keeps keys out of your shell history. Prowler inside the container reads the same variables or profile, so the scanners and the collectors use the same identity.

On EC2 with IMDSv2, a container on Docker's default bridge network is one network hop further from the metadata service than the host. If the instance's metadata hop limit is 1, the container gets no credentials; raise the hop limit to 2 or run with `--network host`.

### Azure

The usual container setup is a service principal in environment variables. cloudg reads `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` when the matching flags are not given:

=== "Client secret"

    ```bash
    docker run --rm \
      -e AZURE_TENANT_ID -e AZURE_CLIENT_ID -e AZURE_CLIENT_SECRET \
      -v "$PWD/reports:/app/reports" \
      cloudg:latest run -p azure --subscription-id 00000000-0000-0000-0000-000000000000
    ```

=== "Certificate"

    ```bash
    docker run --rm \
      -e AZURE_TENANT_ID -e AZURE_CLIENT_ID \
      -v "$PWD/sp-cert.pem:/secrets/sp-cert.pem:ro" \
      -v "$PWD/reports:/app/reports" \
      cloudg:latest run -p azure --azure-cert-path /secrets/sp-cert.pem
    ```

=== "Managed identity"

    ```bash
    # on an Azure VM or container host with a managed identity
    docker run --rm -v "$PWD/reports:/app/reports" \
      cloudg:latest run -p azure --azure-managed-identity
    ```

Without `--subscription-id`, cloudg collects every enabled subscription the identity can see.

### GCP

Mount a key file (or a workload identity federation config) and point `GOOGLE_APPLICATION_CREDENTIALS` at the path inside the container:

=== "Key file"

    ```bash
    docker run --rm \
      -v "$PWD/scanner-sa.json:/secrets/gcp.json:ro" \
      -e GOOGLE_APPLICATION_CREDENTIALS=/secrets/gcp.json \
      -v "$PWD/reports:/app/reports" \
      cloudg:latest run -p gcp --project-id my-project
    ```

=== "gcloud ADC"

    ```bash
    # after `gcloud auth application-default login` on the host
    docker run --rm \
      -v "$HOME/.config/gcloud/application_default_credentials.json:/home/cloudg/.config/gcloud/application_default_credentials.json:ro" \
      -v "$PWD/reports:/app/reports" \
      cloudg:latest run -p gcp --project-id my-project
    ```

google-auth finds the application default credentials file at its standard path under `HOME` without needing gcloud in the container.

## Running each command

The commands below assume the reports mount from above and AWS credentials in environment variables; swap in whichever credential mount you use. Paths in arguments are paths inside the container.

The full pipeline:

```bash
docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD/reports:/app/reports" \
  cloudg:latest run -p aws --regions us-east-1 --scanners prowler,checkov,trivy,iam --terraform
```

`--terraform` gives Checkov and Trivy a target (the Terraform recreation of what was collected). To scan your own IaC, mount it and pass `--iac-dir`:

```bash
docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD/infra:/app/infra:ro" \
  -v "$PWD/reports:/app/reports" \
  cloudg:latest run -p aws --iac-dir /app/infra
```

Inventory mapping, and the dependency explorer on its output:

```bash
docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD/reports:/app/reports" \
  cloudg:latest map -p aws --regions all
docker run --rm -v "$PWD/reports:/app/reports" \
  cloudg:latest deps arn:aws:iam::123456789012:role/app-role
```

Ingest needs no credentials, only the scanner files. Mount them read-only:

```bash
docker run --rm \
  -v "$PWD/scan-output:/app/input:ro" \
  -v "$PWD/reports:/app/reports" \
  cloudg:latest ingest --prowler /app/input/prowler/ --trivy /app/input/trivy.json
```

Re-render a report from an earlier run:

```bash
docker run --rm -v "$PWD/reports:/app/reports" \
  cloudg:latest report -i /app/reports/findings.json --format all -o /app/reports/rerendered
```

`cloudg report` refuses to write `findings.json` over its own input, so give it another `-o` (or pass `--overwrite`).

### Using a config file

cloudg reads `config.yaml` only when you pass `-c`, and `-c` is a global option, so it goes before the subcommand:

```bash
docker run --rm \
  -v "$PWD/config.yaml:/app/config.yaml:ro" \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
  -v "$PWD/reports:/app/reports" \
  cloudg:latest -c /app/config.yaml run -p aws
```

Relative paths in the config, such as `scanners.iac_directories` or a `terraform.output_dir` you set, are relative to `/app`, the container's working directory. Without `terraform.output_dir`, the Terraform files go to `terraform/` under the `-o` directory, `/app/reports/terraform` by default.

## docker compose

The repository ships a `docker-compose.yml` with one service, `cloudg`. It builds the image from the checkout, mounts `./reports` and `./config.yaml`, and passes the common credential variables through from your shell:

```yaml title="docker-compose.yml"
services:
  cloudg:
    build: .
    image: cloudg:latest
    container_name: cloudg
    volumes:
      - ./reports:/app/reports
      - ./config.yaml:/app/config.yaml:ro
    environment:
      - AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID:-}
      - AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY:-}
      - AWS_SESSION_TOKEN=${AWS_SESSION_TOKEN:-}
      - AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-us-east-1}
      - AZURE_SUBSCRIPTION_ID=${AZURE_SUBSCRIPTION_ID:-}
      - AZURE_TENANT_ID=${AZURE_TENANT_ID:-}
      - AZURE_CLIENT_ID=${AZURE_CLIENT_ID:-}
      - AZURE_CLIENT_SECRET=${AZURE_CLIENT_SECRET:-}
      - GOOGLE_APPLICATION_CREDENTIALS=${GOOGLE_APPLICATION_CREDENTIALS:-}
    entrypoint: ["cloudg"]
    command: ["--help"]
```

Use it with `docker compose run`, which replaces `command` with your arguments:

```bash
mkdir -p reports
docker compose build
docker compose run --rm cloudg run -p aws --regions us-east-1
docker compose run --rm cloudg -c /app/config.yaml run -p aws
```

Three things to know about this file:

- `./config.yaml` must exist on the host. If it does not, Docker creates an empty directory with that name and mounts it, and `-c /app/config.yaml` then fails. The repository's own `config.yaml` is a commented template you can edit.
- The mounted config is not used unless you pass `-c /app/config.yaml`, as in the last command above.
- `GOOGLE_APPLICATION_CREDENTIALS` is passed through as a host path, which does not exist inside the container. Mount the key file and set the variable to the container path, for example in an override file.

An override file is the tidy way to add mounts without editing the shipped one. Compose merges `docker-compose.override.yml` automatically:

```yaml title="docker-compose.override.yml"
services:
  cloudg:
    volumes:
      - ~/.aws:/home/cloudg/.aws:ro
      - ./scanner-sa.json:/secrets/gcp.json:ro
      - ./infra:/app/infra:ro
    environment:
      - AWS_PROFILE=audit
      - GOOGLE_APPLICATION_CREDENTIALS=/secrets/gcp.json
```

```bash
docker compose run --rm cloudg run -p aws -p gcp --project-id my-project --iac-dir /app/infra
```

## The MCP server in Docker

The MCP server runs from the same image. Over stdio, the AI client starts the container itself; over HTTP, the container runs as a long-lived service.

```mermaid
flowchart LR
  D["Desktop client"] -->|"docker run -i (stdio)"| S1["cloudg mcp serve"]
  W["HTTP client"] -->|"127.0.0.1:8765/mcp, bearer token"| S2["cloudg mcp serve --transport http"]
  S1 --> V[("/app/reports")]
  S2 --> V
```
Two ways a client reaches cloudg in a container
{ .diagram-caption }

### stdio for a desktop client

Map once on the host or in a container, then serve the map read-only:

```bash
docker run -i --rm \
  -v "$PWD/reports:/app/reports:ro" \
  cloudg:latest mcp serve --dataset prod=/app/reports/inventory-map.json
```

Use `-i` and never `-t`. stdio needs stdin open, and a TTY would mix terminal control codes into the JSON-RPC stream. The banner goes to stderr when the subcommand is `mcp`, so stdout stays clean.

In the client configuration the command is `docker` and the arguments are the rest of that line. For Claude Desktop, in `claude_desktop_config.json`:

```json title="claude_desktop_config.json"
{
  "mcpServers": {
    "cloudg": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-v", "/home/me/cloudg/reports:/app/reports:ro",
        "cloudg:latest",
        "mcp", "serve", "--policy", "strict",
        "--dataset", "prod=/app/reports/inventory-map.json"
      ]
    }
  }
}
```

Desktop clients do not run commands through a shell, so use absolute host paths in `-v`. The workspace's allowed roots default to the working directory and the report directory, which inside the container are `/app` and `/app/reports`; tools that load datasets by path can reach files you mount under either.

### HTTP as a service

For a shared server, bind to all interfaces inside the container, publish the port on the host's loopback, and require a token:

```bash
export CLOUDG_MCP_TOKEN="$(openssl rand -hex 32)"
docker run -d --name cloudg-mcp \
  -p 127.0.0.1:8765:8765 \
  -e CLOUDG_MCP_TOKEN \
  -v "$PWD/reports:/app/reports:ro" \
  cloudg:latest mcp serve --transport http --host 0.0.0.0 \
    --auth-token env:CLOUDG_MCP_TOKEN:analyst:shared \
    --allowed-host 'localhost:*' --allowed-host '127.0.0.1:*' \
    --dataset prod=/app/reports/inventory-map.json
curl -s http://127.0.0.1:8765/healthz
```

`--host 0.0.0.0` is needed because the default `127.0.0.1` inside the container is not reachable through a published port. Binding to a non-loopback address turns off the default `Host` check, which is why the example sets `--allowed-host` explicitly; if clients reach the server through a reverse proxy, list the proxy's public name instead. The endpoint is `http://127.0.0.1:8765/mcp`, and `/healthz` answers `{"status":"ok"}` without a token, which suits a container health probe.

### Live tools in a container

The MCP live tools (`map_inventory`, `collect_assets`, `run_scanners`, `run_pipeline`) call cloud APIs with the server's credentials, whoever is asking. With no credentials mounted, their credential preflight (at most 25 seconds) fails and nothing is collected. If you do mount credentials, restrict who can use them: the `strict`, `read_only`, `airgapped`, `audit` and `soc-analyst` policies hide those tools, and `--read-only` drops them along with anything that writes files. A server that only answers questions about saved maps should run with `--read-only` and a read-only reports mount, as above.

[Connect a client](../mcp/connect.md) has configuration for the other MCP clients, and [cloudg mcp serve](../cli/mcp-serve.md) lists every server option.
