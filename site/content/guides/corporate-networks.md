---
title: Corporate networks
description: Running cloudg behind an HTTP proxy or a TLS-inspecting proxy. Which environment variable each SDK and scanner reads, how to build a CA bundle that works for all of them, and how to read the errors when it does not.
---

cloudg works on your laptop at home and fails at the office with `CERTIFICATE_VERIFY_FAILED`. The office network is the difference: an HTTP proxy, and often a proxy that opens TLS and re-signs it with the company's own CA.
{ .lede }

**Image** `ghcr.io/morpheuslord/cloudg:0.8.0` &middot; **cloudg settings** none, everything comes from the environment &middot; **Checked against** botocore 1.40, requests 2.34, azure-core 1.41, grpcio 1.84, Trivy 0.77, Checkov 3.4, Prowler 5.x
{ .page-meta }

cloudg has no proxy or TLS options of its own: there is no `proxy`, `verify` or `ca_bundle` key in `config.yaml`. It also makes very few HTTP calls itself. Each cloud SDK, each scanner, and the small amount of plain `urllib` code in cloudg reads its own environment variables, and they do not all read the same ones. Getting one of them right and missing another is the usual reason a run collects AWS fine and then fails on GCP, or maps Azure resources and then loses every Entra ID listing.

The scanners run as child processes and inherit cloudg's environment unchanged (Prowler and ScoutSuite get a copy of `os.environ` with the credentials added), so setting the variables once for cloudg covers them as well.

## What a TLS-inspecting proxy breaks

A plain forwarding proxy only needs `HTTPS_PROXY`. An inspecting proxy also terminates TLS and presents a certificate for `sts.amazonaws.com` signed by your company's root CA. Every client checks that certificate against a list of trusted roots, and almost none of them use the operating system's list: botocore and requests ship certifi's bundle, gRPC ships its own `roots.pem`, and Go programs read the system store. Your corporate root is in the laptop's system keychain, which is why the browser is happy and cloudg is not.

```mermaid
flowchart LR
  subgraph proc ["cloudg process and child scanners"]
    B["botocore<br/>AWS_CA_BUNDLE"]
    R["requests<br/>REQUESTS_CA_BUNDLE"]
    U["urllib<br/>SSL_CERT_FILE"]
    G["gRPC<br/>GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"]
    T["Trivy (Go)<br/>SSL_CERT_FILE / SSL_CERT_DIR"]
  end
  B --> P["Corporate proxy<br/>re-signs TLS with the corp root"]
  R --> P
  U --> P
  G --> P
  T --> P
  P --> C["AWS, Azure, GCP APIs,<br/>scanner databases"]
```
Every client trusts its own list of roots. Each one needs the corporate root, through its own variable.
{ .diagram-caption }

## Which client reads what

| Client | Used for | Proxy variables | CA variable | Default roots |
|---|---|---|---|---|
| botocore and aiobotocore | every AWS call of the collectors and of Prowler, STS included | `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, either case | `AWS_CA_BUNDLE`, or `ca_bundle` in `~/.aws/config` | certifi |
| requests | azure-identity token requests and the azure-mgmt clients (through azure-core), google-auth token refresh, cloudg's GCP REST sources | same, either case | `REQUESTS_CA_BUNDLE`, then `CURL_CA_BUNDLE` | certifi |
| Python `urllib` | cloudg's own Azure REST client: ARM child resources, Microsoft Graph (Entra ID), data planes, the subscription listing fallback | same, either case | `SSL_CERT_FILE`, `SSL_CERT_DIR` | the system store (`/usr/lib/ssl/cert.pem` in the image) |
| gRPC | Cloud Asset Inventory, which is where the GCP map comes from | lowercase `https_proxy` (or `grpc_proxy`), `no_proxy` (or `no_grpc_proxy`) | `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` | `roots.pem` inside the grpcio wheel |
| Kubernetes reader | the EKS, AKS and GKE API servers, with `inventory.kubernetes` on | as for `urllib` | none: it trusts only the cluster's own CA | the cluster CA from the cloud API |
| Prowler on GCP (httplib2) | GCP API calls of Prowler | `https_proxy` or `HTTPS_PROXY` | `HTTPLIB2_CA_CERTS` | certifi |
| Prowler on Azure (Microsoft Graph SDK, httpx) | Graph calls of Prowler | either case | `SSL_CERT_FILE`, `SSL_CERT_DIR` | certifi |
| Checkov | policy metadata from `api0.prismacloud.io`, the version check on `pypi.org` | lowercase `https_proxy` for the first, either case for the second | `BC_CA_BUNDLE` (or `--ca-certificate`) for the first, `REQUESTS_CA_BUNDLE` for the second | certifi |
| Trivy (Go) | vulnerability DB, Java DB and checks bundle downloads | `HTTPS_PROXY`, `NO_PROXY`, either case | `SSL_CERT_FILE`, `SSL_CERT_DIR` | the system store |

Two rows deserve a second look.

gRPC reads only the lowercase proxy variables. The library in grpcio 1.84 looks up `grpc_proxy`, `https_proxy` and `http_proxy`, and never `HTTPS_PROXY`. A shell that exports only the uppercase form sends AWS and Azure through the proxy and tries to reach `cloudasset.googleapis.com` directly, which on a locked-down network times out as `503 failed to connect to all addresses`. Export both cases.

The Kubernetes reader builds its TLS context from the cluster CA that EKS, AKS or GKE reports, and nothing else, so no environment variable can add your corporate root to it. If the proxy inspects traffic to cluster API endpoints, the in-cluster part of the map fails while the rest succeeds. Ask for the cluster endpoints to be exempt from inspection.

Every CA variable in the table replaces that client's default list. Nothing appends to it. Point a variable at a file holding only your corporate root, and any host the proxy does not inspect (or any host in `NO_PROXY`) fails instead. Always build a combined bundle.

## Build a combined CA bundle

Get the corporate root CA as a PEM file from your IT or network team. If you only need to see which CA the proxy uses, `openssl s_client` shows the chain it presents:

```bash
openssl s_client -connect sts.amazonaws.com:443 \
  -proxy proxy.corp.example:8080 -showcerts </dev/null 2>/dev/null \
  | grep -E '^ *(s|i):'
```

An issuer (`i:`) with your company's name instead of Amazon's means the proxy inspects that host. The certificate at the top of that chain is the one to ask IT for; do not copy it out of a proxy you do not control and treat it as trusted.

Then append it to a full public bundle. The image's own bundle is a good base because it is the one cloudg runs with:

```bash
mkdir -p corp-ca
docker run --rm --entrypoint cat ghcr.io/morpheuslord/cloudg:0.8.0 \
  /etc/ssl/certs/ca-certificates.crt > corp-ca/ca-bundle.pem
cat corp-root.pem >> corp-ca/ca-bundle.pem
grep -c 'BEGIN CERTIFICATE' corp-ca/ca-bundle.pem    # one more than before
```

Without Docker, start from the host's bundle (`/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu, `/etc/pki/tls/certs/ca-bundle.crt` on Fedora and RHEL) or from certifi's, whose path `python3 -m certifi` prints.

## Run the container behind the proxy

Mount the bundle read-only and point every variable at it. The `NO_PROXY` list keeps the instance metadata services off the proxy: botocore's IMDS client, azure-identity's managed identity and google-auth's metadata lookups all honour the proxy variables, and a proxy cannot reach `169.254.169.254` on your behalf.

```bash
BUNDLE=/etc/ssl/corp-ca.pem
PROXY=http://proxy.corp.example:8080
NOPROXY=169.254.169.254,169.254.170.2,metadata.google.internal,localhost,127.0.0.1

docker run --rm \
  -v "$PWD/corp-ca/ca-bundle.pem:$BUNDLE:ro" \
  -e HTTPS_PROXY="$PROXY" -e https_proxy="$PROXY" \
  -e HTTP_PROXY="$PROXY" -e http_proxy="$PROXY" \
  -e NO_PROXY="$NOPROXY" -e no_proxy="$NOPROXY" \
  -e AWS_CA_BUNDLE="$BUNDLE" \
  -e REQUESTS_CA_BUNDLE="$BUNDLE" \
  -e SSL_CERT_FILE="$BUNDLE" \
  -e GRPC_DEFAULT_SSL_ROOTS_FILE_PATH="$BUNDLE" \
  -e HTTPLIB2_CA_CERTS="$BUNDLE" \
  -e BC_CA_BUNDLE="$BUNDLE" \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD/reports:/app/reports" \
  ghcr.io/morpheuslord/cloudg:0.8.0 run -p aws --regions us-east-1
```

Credentials are mounted the same way as on the [Docker page](docker.md#credentials). For a proxy that wants a login, put it in the URL (`http://user:password@proxy.corp.example:8080`) and pass the variable with a bare `-e HTTPS_PROXY` so the password stays out of your shell history and `ps` output.

On a host install, export the same variables in the shell or the CI job before running `cloudg`. With pip or pipx there is no image bundle to start from, so use the host's.

### Or bake the CA into a derived image

When every run needs the same CA, build it in once. The base image runs as the non-root user `cloudg`, so switch to root for `update-ca-certificates` and back afterwards:

```dockerfile title="Dockerfile"
FROM ghcr.io/morpheuslord/cloudg:0.8.0

USER root
# update-ca-certificates only picks up PEM files ending in .crt
COPY corp-root.crt /usr/local/share/ca-certificates/corp-root.crt
RUN update-ca-certificates
USER cloudg

# The system bundle now holds the corp root, but most clients ignore it
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    AWS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=/etc/ssl/certs/ca-certificates.crt \
    HTTPLIB2_CA_CERTS=/etc/ssl/certs/ca-certificates.crt \
    BC_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
```

```bash
docker build -t cloudg-corp:0.8.0 .
```

The `ENV` block is not optional. `update-ca-certificates` rewrites `/etc/ssl/certs/ca-certificates.crt`, which `urllib` and Trivy read anyway, but botocore, requests, gRPC and httplib2 keep using their bundled roots until the variables point them elsewhere. Leave the proxy variables out of the image and pass them at run time; they tend to differ between offices and CI runners.

## Scanners and their downloads

Prowler, Checkov and Trivy fetch a few things on their own, and on a restricted network these are the requests that get blocked first.

| Scanner | Fetches | Behind a proxy | To stop it |
|---|---|---|---|
| Trivy | vulnerability DB from `mirror.gcr.io/aquasec/trivy-db`, then `ghcr.io/aquasecurity/trivy-db`; the Java DB the same way; the misconfiguration checks bundle from `mirror.gcr.io/aquasec/trivy-checks` | reads the proxy variables and `SSL_CERT_FILE` | mirror the databases and set `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` and `TRIVY_CHECKS_BUNDLE_REPOSITORY`, or pass `--skip-db-update` once a DB is cached. A blocked checks bundle is not fatal: Trivy logs `Falling back to embedded checks` and uses the ones built into the binary |
| Checkov | policy metadata from `api0.prismacloud.io` (no API key needed, no code sent); a version check against `pypi.org` | lowercase `https_proxy`, `BC_CA_BUNDLE` | `BC_SKIP_MAPPING=TRUE` (or `--skip-download`) and `CKV_SKIP_PACKAGE_UPDATE_CHECK=true` |
| Prowler | `ip-ranges.amazonaws.com/ip-ranges.json` for some AWS checks; GitHub tags only when you run `prowler --version` | the same variables as its SDKs | nothing to configure for normal runs |

Trivy's `--insecure` flag turns off certificate checks for registry downloads. Do not use it to get past an inspecting proxy: give Trivy the combined bundle through `SSL_CERT_FILE` instead. The same goes for `--no-verify-ssl` in the AWS CLI, `verify=False` in any Python snippet, and `CURL_CA_BUNDLE=""`.

Inside the container, Trivy keeps its cache in `/home/cloudg/.cache/trivy`, so a `--rm` container downloads the DB on every run. Mount a volume there to keep it. [Data handling](data-handling.md#what-leaves-the-machine) covers offline runs from the questionnaire side.

## Quick connectivity checks

Each check runs inside the image with the same mounts and variables as the real run, and uses one client from the table above. They need no permissions: an authentication error from the cloud means the network path and the CA are fine, and only the credentials remain. Replace the `docker run` prefix with `python3` on a host install that has the cloud extras.

=== "AWS (botocore)"

    ```bash
    docker run --rm <the -v and -e flags from above> \
      --entrypoint python ghcr.io/morpheuslord/cloudg:0.8.0 -c '
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config
    sts = boto3.client("sts", region_name="us-east-1", config=Config(signature_version=UNSIGNED))
    try:
        sts.get_caller_identity()
    except Exception as exc:
        print(type(exc).__name__, exc)'
    ```

    `ClientError ... (MissingAuthenticationToken)` is a pass: STS answered. `SSLError` or `ProxyConnectionError` is a fail; see the table below.

=== "Azure (requests and urllib)"

    ```bash
    docker run --rm <the -v and -e flags from above> \
      --entrypoint python ghcr.io/morpheuslord/cloudg:0.8.0 -c '
    import requests, urllib.request
    requests.get("https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration", timeout=15)
    print("Entra ID token endpoint: ok")
    urllib.request.urlopen("https://management.azure.com/metadata/endpoints?api-version=2022-09-01", timeout=15)
    print("Resource Manager over urllib: ok")'
    ```

    Azure needs both lines to pass. The first is the path azure-identity uses for tokens, the second the path cloudg's own REST client uses for Microsoft Graph and child resources.

=== "GCP (gRPC)"

    ```bash
    docker run --rm <the -v and -e flags from above> \
      --entrypoint python ghcr.io/morpheuslord/cloudg:0.8.0 -c '
    from google.auth.credentials import AnonymousCredentials
    from google.cloud import asset_v1
    client = asset_v1.AssetServiceClient(credentials=AnonymousCredentials())
    try:
        next(iter(client.list_assets(request={"parent": "projects/example-project", "page_size": 1}, retry=None, timeout=20)), None)
    except Exception as exc:
        print(type(exc).__name__, exc)'
    ```

    `Unauthenticated 401` is a pass: Cloud Asset Inventory answered over gRPC. `ServiceUnavailable 503 failed to connect to all addresses` is a fail; set `GRPC_VERBOSITY=debug` to see the handshake error behind it.

After that, a real `cloudg -v map` with your credentials is the final check: `-v` logs which identity each provider resolved, as described in [authentication](authentication.md#checking-which-identity-cloudg-used).

## Troubleshooting

The messages below are what these libraries print, copied from runs against a wrong CA and an unreachable proxy.

| You see | Cause | Fix |
|---|---|---|
| `SSLError: SSL validation failed for https://sts.us-east-1.amazonaws.com/ [SSL: CERTIFICATE_VERIFY_FAILED] ... unable to get local issuer certificate` | botocore does not trust the proxy's CA | `AWS_CA_BUNDLE` pointing at the combined bundle |
| `requests.exceptions.SSLError: HTTPSConnectionPool(host='login.microsoftonline.com', ...) ... CERTIFICATE_VERIFY_FAILED` | requests (azure-identity, google-auth) does not trust it | `REQUESTS_CA_BUNDLE` |
| `URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] ...>` from the Azure inventory, or Entra ID records that fail while Resource Graph data is present | cloudg's urllib client uses the system store | `SSL_CERT_FILE` |
| `Handshake failed with error SSL_ERROR_SSL: ... CERTIFICATE_VERIFY_FAILED` in the gRPC log, then `ServiceUnavailable: 503 failed to connect to all addresses` | gRPC does not trust the proxy's CA | `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` |
| `ServiceUnavailable: 503 failed to connect to all addresses` with `connect failed` or `Network is unreachable`, AWS and Azure fine | gRPC ignored the uppercase `HTTPS_PROXY` and tried to go direct | export lowercase `https_proxy` too |
| GCP `UNAVAILABLE` errors through the proxy while plain HTTPS works | the proxy inspects `*.googleapis.com` but does not pass HTTP/2, which gRPC needs; cloudg has no switch to Cloud Asset's REST transport | have `cloudasset.googleapis.com` exempted from inspection, or allowed with HTTP/2 |
| `ProxyConnectionError: Failed to connect to proxy URL: "http://..."` (botocore), `ProxyError('Unable to connect to proxy', ...)` (requests) | wrong proxy host or port, or the proxy is not reachable from the container | check the URL; inside Docker, `localhost` is the container, not the host |
| `Tunnel connection failed: 407 Proxy Authentication Required` | the proxy wants credentials | put them in the proxy URL; NTLM-only proxies need a local relay such as cntlm or px (not covered here) |
| AWS calls hang on instance credentials, or Azure managed identity and GCE metadata time out | the metadata endpoint went to the proxy | add `169.254.169.254`, `169.254.170.2` and `metadata.google.internal` to `NO_PROXY` and `no_proxy` |
| The Kubernetes part of the map fails with a certificate error, everything else works | the proxy inspects the cluster API endpoint; the reader trusts only the cluster CA | exempt cluster endpoints from inspection |
| Trivy `failed to download vulnerability DB` | the registry is blocked or its certificate untrusted | `SSL_CERT_FILE` for trust, or a mirrored DB through `TRIVY_DB_REPOSITORY` |
| `Failed to get the checkov mappings and guidelines` | Checkov's platform call failed; the scan still runs with every built-in policy | `BC_SKIP_MAPPING=TRUE` to stop it trying |

<div class="grid cards link-cards" markdown>

-   [**Docker**](docker.md)

    Credentials, the reports volume and every command in the container.

-   [**Data handling**](data-handling.md)

    What cloudg sends where, and how to run it with no outside calls.

-   [**Running scanners**](running-scanners.md)

    What each scanner needs installed and how cloudg calls it.

-   [**Onboarding**](onboarding.md)

    Templates for the read-only roles in AWS, Azure and GCP.

</div>
