# ARX deployment: private VPC and air-gapped operation

This directory contains the Helm chart, the Terraform modules and the mirroring kit for ARX 1.1.0.
It covers two different operating modes. Read the next section before choosing a values file.

## 1. Two modes, one chart

| | Private VPC with BYO-BAA outbound inference | Strictly air-gapped operation |
|---|---|---|
| Can a packet leave the VPC or cluster for the public Internet? | Yes, but only from the `egress-proxy` pod, only to ports 80 and 443, and only for hosts on `egressProxy.allowHosts`. | No. Every pod's egress is limited to cluster DNS and the private ranges in `networkPolicy.allowedCidrs`. |
| Where does inference run? | At an inference provider you have a BAA and zero-retention terms with, reached by host name through the proxy. | Only at a model server inside the VPC, or not at all. `baa.endpoint` is empty. |
| What is the egress proxy for? | The single choke point for outbound traffic. It allows the listed hosts and refuses everything else with `403`. | It allows no host. It stays deployed so that refused attempts are still logged instead of timing out. |
| Container images | Any registry you allow | An internal registry, with `imagePullSecrets` |
| Values file | `values.yaml` | `values.yaml` plus `values-airgap.yaml` |
| Terraform modules | Same modules. The VPC endpoints keep storage, key management and inference traffic on the provider's network. | Same modules. Apply them ahead of time, or manage equivalent infrastructure yourself. |

A private VPC is not an air gap. If any host name appears in `egressProxy.allowHosts`, the
deployment is not air-gapped, even when the VPC has no internet gateway. The readiness plan
(`docs/enterprise/02-ARX-ENTERPRISE-READINESS-GAP-AND-BUILD-PLAN.md`) treats the two as separate
deliverables for this reason.

The control plane opens outbound connections only when cloud WORM sinks (`ARX_CP_WORM_MODE=s3|gcs`) are configured; in `local` WORM mode (or disabled), it makes no outbound requests. Its NetworkPolicy allows cluster
DNS and the ranges in `networkPolicy.allowedCidrs`, which in air-gapped mode are private ranges only.
Only sandbox pods may use the proxy.

Two guards keep the modes apart:

- `helm template` and `helm upgrade` fail when `networkPolicy.airGapped` is `true` and any public
  destination is still configured: a host on the proxy allowlist, a proxy egress CIDR, a non-private
  range in `networkPolicy.allowedCidrs`, a `baa.endpoint`, a public image registry, or a missing
  `imagePullSecrets`.
- `node deploy/validate-deploy.mjs` checks the same rules on the checked-in files.

## 2. Directory contents

| Path | Purpose |
|---|---|
| `helm/arx/` | Helm chart. `values.yaml` holds the private VPC defaults; `values-airgap.yaml` holds the air-gapped overrides. |
| `terraform/aws/` | Private VPC and subnets, S3 bucket with Object Lock in COMPLIANCE mode, KMS key with rotation, VPC endpoints, IAM role for the control plane. |
| `terraform/gcp/` | Private VPC, Vertex AI private service access, GCS bucket with a locked retention policy, KMS key with rotation, custom write-only role. |
| `terraform/azure/` | Private VNet with outbound Internet access denied, storage account with a locked immutability policy, Key Vault with purge protection, private endpoint. |
| `airgap/mirror-manifest.json` | The images and tarballs that must cross the air gap, with the commands that verify them. |
| `validate-deploy.mjs` | Static check of the hardening rules in this directory. Exit code 0 when every rule holds. |

## 3. What has been checked, and what has not

Checked, on the commit that added this directory:

- `helm lint` and `helm template` succeed with `values.yaml` and with `values-airgap.yaml`.
- Each invalid configuration named in section 1 makes `helm template` fail with a message.
- The rendered manifests, 11 objects in each mode, pass `kubeconform -strict` against the
  Kubernetes 1.29.0 schemas.
- `terraform validate` and `terraform fmt -check` pass for all three modules, with `hashicorp/aws`
  5.100.0, `hashicorp/google` 6.50.0 and `hashicorp/azurerm` 4.81.0.
- The control plane container image (`apps/control-plane/Dockerfile`, multi-stage `uid 10001` non-root) is built and verified on every push to `main` in `.github/workflows/k8s-smoke.yml` (installing the Helm chart into a real ephemeral `kind` cluster, asserting `uid 10001`, read-only rootfs write refusal, `/data/worm` local WORM write probe, and `GET /healthz` returning `200`).
- `node deploy/validate-deploy.mjs` and `npm run ci:guards` exit 0.

Not checked:

- No Terraform module has been applied to an AWS, Google Cloud or Azure account. `terraform validate` proves
  that the configuration matches the provider schemas. It does not prove that the cloud accepts it.
- The acceptance procedure in section 10 has not been run in a physically air-gapped customer environment.

Run section 10 in your own environment before you rely on the result.

## 4. Build the bundle (connected host)

You need `git`, Node.js 24, npm, Docker with the Compose plugin and `skopeo`.

```sh
git clone https://github.com/Pranavk098/arx.git && cd arx
git checkout v1.1.0

# 1. Images as OCI archives (build locally from apps/control-plane/Dockerfile, or pull ghcr.io/pranavk098/arx-control-plane:1.1.0).
docker build -f apps/control-plane/Dockerfile -t arx/control-plane:1.1.0 .
skopeo copy docker-daemon:arx/control-plane:1.1.0 oci-archive:arx-control-plane-1.1.0.oci
npm run build                # builds workspace dist/ including packages/sandbox/dist/egress-proxy.js
docker compose -f packages/sandbox/docker/docker-compose.clean-room.yml build
skopeo copy docker-daemon:arx/clean-room:v1 oci-archive:arx-clean-room-v1.oci

# 2. npm tarballs: all sixteen @arx-sec packages and their two runtime dependencies.
mkdir bundle && cd bundle
npm pack @arx-sec/adapters@1.1.0 @arx-sec/attest@1.1.0 @arx-sec/cedar-proxy@1.1.0 \
  @arx-sec/cli@1.1.0 @arx-sec/control-registry@1.1.0 @arx-sec/enterprise-sinks@1.1.0 \
  @arx-sec/eval-engine@1.1.0 @arx-sec/hardener@1.1.0 @arx-sec/ir@1.1.0 @arx-sec/mcp-ingest@1.1.0 \
  @arx-sec/oscal-export@1.1.0 @arx-sec/remediation-harness@1.1.0 @arx-sec/sandbox@1.1.0 \
  @arx-sec/static-gate@1.1.0 @arx-sec/verifier-kernel@1.1.0 @arx-sec/workflow-scanner@1.1.0 \
  zod@4.6.7 yaml@2.9.1

# 3. Record the image digests in mirror-manifest.json (the "digest" fields are null until you do).
skopeo inspect --raw oci-archive:../arx-control-plane-1.1.0.oci | sha256sum
skopeo inspect --raw oci-archive:arx-clean-room-v1.oci | sha256sum

# 4. Checksums for everything that crosses the air gap.
cp ../arx-*.oci ../deploy/airgap/mirror-manifest.json .
sha256sum *.tgz *.oci mirror-manifest.json > SHA256SUMS
```

Copy `bundle/` and the `deploy/` directory to your transfer medium. The versions of `zod` and `yaml`
are the ones in `package-lock.json`; check them again when the lock file changes.

Terraform downloads providers from the Internet. To run the modules in an air-gapped environment,
also mirror the providers on the connected host and point `terraform init` at the mirror:

```sh
cd deploy/terraform/aws && terraform init -backend=false && terraform providers mirror ../../../terraform-providers
# Repeat for gcp and azure, then in the air-gapped environment:
terraform init -plugin-dir=/path/to/terraform-providers
```

## 5. Provision the cloud side

Each module has its own `variables.tf`. Apply one of them before the release; the Helm values refer to
what it creates.

```sh
cd deploy/terraform/aws
terraform init
terraform plan  -var region=us-east-1 \
  -var 'private_subnet_cidrs={"us-east-1a"="10.80.1.0/24","us-east-1b"="10.80.2.0/24"}' \
  -var 'eks_cluster_security_group_ids=["sg-0123456789abcdef0"]' \
  -var eks_oidc_provider_arn=arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE \
  -var eks_oidc_provider_url=https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE
terraform apply
```

The modules create the evidence bucket, its key and write-only access for the control plane. When
`worm.enabled` is `true`, the chart wires `ARX_CP_WORM_MODE`, `ARX_CP_WORM_BUCKET`, `ARX_CP_WORM_REGION`,
`ARX_CP_WORM_RETENTION_DAYS`, and `ARX_CP_WORM_LOCAL_DIR` into `apps/control-plane` (`src/worm-sink.ts`),
which persists signed approvals and explicit evidence flushes through `@arx-sec/enterprise-sinks`
(`COMPLIANCE` mode only).

Three properties of these modules deserve attention before the first `apply`:

- **Object Lock, retention lock and immutability policies are permanent for their retention period.**
  With `worm_retention_days` at its default of 2190, no one can delete or overwrite an evidence
  object for six years, including the account that created it. Choose the period with the records
  owner first.
- **Bucket, storage account and key vault names are global.** Set `worm_bucket_name` on AWS (or let
  the module derive one from the account ID), `worm_bucket_name` on Google Cloud, and
  `storage_account_name` and `key_vault_name` on Azure.
- **The KMS keys have `prevent_destroy`.** Deleting a key makes every object it encrypted unreadable,
  so `terraform destroy` stops at the key and reports an error. That is the intended result.

The control plane reaches the bucket through the identity of its Kubernetes ServiceAccount: IAM
Roles for Service Accounts on EKS, Workload Identity on GKE, or workload identity on AKS. Set the
annotation on `serviceAccount.annotations` and pass the matching principal to the module:

| Cloud | `serviceAccount.annotations` | Module variable |
|---|---|---|
| AWS | `eks.amazonaws.com/role-arn: <control_plane_role_arn output>` | `kubernetes_namespace`, `kubernetes_service_account` |
| Google Cloud | `iam.gke.io/gcp-service-account: <service account email>` | `control_plane_service_account_email` |
| Azure | `azure.workload.identity/client-id: <client ID>` | `control_plane_principal_id` |

## 6. Install (air-gapped environment)

Prerequisites: `helm` 3, `kubectl`, Node.js 24, and an internal registry for images. An npm registry
inside the VPC is needed only if you want the `arx` CLI on hosts outside the cluster.

```sh
# 0. Verify the bundle, then keep deploy/ next to the bundle.
cd bundle && sha256sum -c SHA256SUMS && for t in *.tgz; do tar -tzf "$t" > /dev/null; done
node deploy/validate-deploy.mjs

# 1. Import the images.
skopeo copy oci-archive:arx-control-plane-1.1.0.oci docker://registry.internal.example.com/arx/control-plane:1.1.0
skopeo copy oci-archive:arx-clean-room-v1.oci        docker://registry.internal.example.com/arx/clean-room:v1

# 2. Namespace, the pull secret and the session secret. The chart creates neither Secret.
kubectl create namespace arx
kubectl create secret docker-registry arx-registry-pull --namespace arx \
  --docker-server=registry.internal.example.com --docker-username='<user>' --docker-password='<password>'
kubectl create secret generic arx-control-plane --namespace arx \
  --from-literal=ARX_CP_SESSION_SECRET='<random string of 32 characters or more>'

# 3. Edit deploy/helm/arx/values-airgap.yaml: set image.registry and egressProxy.image.registry to
#    your registry and networkPolicy.allowedCidrs to your cluster and VPC ranges.

# 4. Render, inspect, install.
helm lint deploy/helm/arx -f deploy/helm/arx/values-airgap.yaml
helm template arx deploy/helm/arx --namespace arx -f deploy/helm/arx/values-airgap.yaml > rendered.yaml
kubectl apply --dry-run=server -f rendered.yaml
helm upgrade --install arx deploy/helm/arx --namespace arx -f deploy/helm/arx/values-airgap.yaml --wait --timeout 10m
```

For the private VPC mode leave out `-f deploy/helm/arx/values-airgap.yaml` and set `baa.endpoint`
and `egressProxy.allowHosts` to your inference provider.

The CLI on a host inside the VPC: publish the eighteen tarballs to your internal npm registry, then
`npm install -g @arx-sec/cli@1.1.0 --registry <internal registry URL>`. The sixteen `@arx-sec`
tarballs alone are not enough for `npm install`: the packages import `zod` and `yaml`.

### Secrets

The chart creates no Secrets and no ConfigMaps. Create them with `kubectl` and name them in values:

| Values key | Holds |
|---|---|
| `imagePullSecrets` | `kubernetes.io/dockerconfigjson` Secret for the internal registry |
| `controlPlane.envFromSecret` | Secret with `ARX_CP_SESSION_SECRET`. Every key becomes an environment variable |
| `controlPlane.configMap` | ConfigMap with `config.json`: trusted identity providers and tenant signing keys. Optional |

Do not put secret values in a values file. To generate the session secret:
`openssl rand -base64 48`.

### What the chart passes to the control plane

The chart sets these environment variables. They are the ones `apps/control-plane/src/main.ts`
reads at 1.1.0:

| Variable | Set from | Purpose |
|---|---|---|
| `ARX_CP_DB` | `controlPlane.dataDir` | Path of the SQLite database, on the data volume |
| `ARX_CP_PORT` | `controlPlane.port` | Listen port. The Service and the probes use it |
| `ARX_CP_HOST` | fixed to `0.0.0.0` | The program's default is loopback, which the Service and the kubelet probes cannot reach |
| `ARX_CP_CONFIG` | `controlPlane.configMap` | Path of the mounted `config.json`. Set only when a ConfigMap is named |
| `ARX_CP_SESSION_SECRET` | `controlPlane.envFromSecret` | Key for session tokens. The program exits without it |
| `ARX_CP_WORM_*` | `worm.*` (when `worm.enabled: true`) | Live WORM persistence (`ARX_CP_WORM_MODE`, `ARX_CP_WORM_BUCKET`, `ARX_CP_WORM_REGION`, `ARX_CP_WORM_RETENTION_DAYS`, `ARX_CP_WORM_LOCAL_DIR`) |

The image must run `node dist/main.js` of `@arx-sec/control-plane`, answer `GET /healthz` on
`ARX_CP_PORT` with a success status, run as user 10001, and write only below `controlPlane.dataDir`
and `/tmp`. The root filesystem is read-only.

## 7. Backup and restore

The control plane's state is one SQLite database on the data volume. Evidence already sent to the
WORM bucket is not affected by anything in this section.

### Backup

Stop the control plane first so the database file is not changing while it is copied. The
`VolumeSnapshot` resource needs the Container Storage Interface snapshot CRDs and controller, which
EKS, GKE and AKS provide. You can take a disk snapshot with the cloud console instead.

```sh
kubectl scale deployment/arx-control-plane --namespace arx --replicas=0
kubectl wait --for=delete pod -l app.kubernetes.io/component=control-plane --namespace arx --timeout=120s
kubectl apply -f - <<EOF
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata:
  name: arx-data-$(date +%Y%m%d-%H%M)
  namespace: arx
spec:
  source:
    persistentVolumeClaimName: arx-data
EOF
kubectl scale deployment/arx-control-plane --namespace arx --replicas=1
```

If a snapshot class is not set as the default in the cluster, add
`volumeSnapshotClassName: <class>` under `spec`. Check that the snapshot reached the `readyToUse`
phase with `kubectl get volumesnapshot --namespace arx` before you rely on it.

### Restore

Create a claim from the snapshot and point the chart at it with `persistence.existingClaim`. The
chart then mounts that claim and leaves the original claim alone.

```sh
kubectl scale deployment/arx-control-plane --namespace arx --replicas=0
kubectl apply -f - <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: arx-data-restored
  namespace: arx
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: <storage class of the original claim>
  dataSource:
    apiGroup: snapshot.storage.k8s.io
    kind: VolumeSnapshot
    name: <snapshot name>
  resources:
    requests:
      storage: 10Gi
EOF
helm upgrade arx deploy/helm/arx --namespace arx -f deploy/helm/arx/values-airgap.yaml \
  --set persistence.existingClaim=arx-data-restored
kubectl scale deployment/arx-control-plane --namespace arx --replicas=1
```

The last command is needed because `helm upgrade` leaves a replica count that was changed with
`kubectl scale` untouched.

`helm uninstall` keeps the data claim (`helm.sh/resource-policy: keep` on the claim). To install
again onto the kept data, add `--set persistence.existingClaim=arx-data` to the install command.
Delete the claim yourself when the data is no longer needed.

## 8. Upgrade and rollback

1. Take a backup as in section 7.
2. Change `image.tag` and `egressProxy.image.tag` to the new versions and apply with `--atomic`. If
   the release does not become ready within the timeout, Helm returns to the previous revision.

   ```sh
   helm upgrade arx deploy/helm/arx --namespace arx -f deploy/helm/arx/values-airgap.yaml \
     --set image.tag=1.1.0 --set egressProxy.image.tag=v2 --atomic --timeout 10m
   ```

3. To return to an earlier revision:

   ```sh
   helm history arx --namespace arx
   helm rollback arx <revision> --namespace arx --wait --timeout 10m
   ```

`helm rollback` restores the earlier manifests and images. It does not change the database. If the
newer version altered the database schema, the older image may fail to start after a rollback; in
that case restore the backup taken before the upgrade (section 7).

The image tags default to the chart's `appVersion`. When you upgrade the chart itself, set the tags
explicitly until you have confirmed that the new image and the new chart belong to the same release.

## 9. Scaling and availability

The defaults describe one control plane replica with a `Recreate` strategy and a Pod Disruption
Budget that allows one unavailable pod. This matches a database with one writer on a
`ReadWriteOnce` volume: during a node drain the control plane is unavailable until the volume
reattaches, and drains are never blocked.

The HorizontalPodAutoscaler template is present and disabled. Enabling it while the state is on the
data volume starts extra writers on one SQLite file. Enable `autoscaling` and raise
`controlPlane.replicas` only after the control plane uses a database that supports more than one
writer, and set `podDisruptionBudget.minAvailable` at the same time.

## 10. Verification

Run these steps in the target environment after every install and upgrade.

**Deployment files**

```sh
node deploy/validate-deploy.mjs                    # exit 0
helm lint deploy/helm/arx -f deploy/helm/arx/values-airgap.yaml
```

**Egress is denied (air-gapped mode only)**

```sh
# Through the proxy: the request is refused and the reason is recorded.
kubectl exec --namespace arx deploy/arx-egress-proxy -- \
  curl -s -o /dev/null -D - -x http://127.0.0.1:3128 https://example.com
# Expected: HTTP/1.1 403 Forbidden and a header X-Egress-Blocked: EGRESS_BLOCKED

# Direct from a pod: the connection is blocked by the NetworkPolicy.
kubectl exec --namespace arx deploy/arx-egress-proxy -- curl -sS --max-time 5 https://example.com
# Expected: no response and exit code 28. Exit code 6 means DNS is also blocked:
# check networkPolicy.dnsNamespace and networkPolicy.dnsPodLabels against your cluster.

# Every decision is in the proxy log.
kubectl exec --namespace arx deploy/arx-egress-proxy -- tail -n 5 /var/log/egress/egress.ndjson
```

**Egress is limited to the allowlist (private VPC mode only)**

Run the first command above with an allowlisted host in place of `example.com`. The proxy opens the
tunnel for that host and refuses any other.

**CLI offline**

```sh
arx --version                                                  # arx 1.1.0
arx scan <skill directory> --json                              # exit 0 PASS, exit 2 FAIL_L1
arx attest <skill directory> --scorecard <scorecard.json> --generate-key --out bundle --json
arx verify bundle --pubkey <publicKeyPath from the previous output>   # exit 0
```

Change one byte of any file under `bundle` and run `arx verify` again: the exit code is 5.

**Upgrade and rollback**

Carry out section 8 on a test release, then confirm with `helm history` and `kubectl get pods` that
the earlier revision is running again.

Record the commands, their exit codes and the time of the run. That record is the evidence of the
air-gap acceptance; this document is only the procedure.

## 11. Known limits

- **The egress proxy refuses upstreams that resolve to private addresses.** The rule exists to stop
  DNS rebinding (`packages/sandbox/src/egress-proxy.ts`). An inference endpoint reached through a
  VPC endpoint therefore cannot be used through the proxy. In private VPC mode the proxy reaches the
  provider's public endpoint by name; inference over a private endpoint needs a change to the proxy
  or to the sandbox NetworkPolicy, and is not part of this release.
- **The chart does not start sandbox pods.** `@arx-sec/sandbox` provides Docker and isolated-home
  providers. The NetworkPolicy selects pods labelled `app.kubernetes.io/name: arx` and
  `app.kubernetes.io/component: sandbox`, so a future Kubernetes sandbox provider inherits the
  default-deny rules, but no such pods run today.
- **The egress log lives with the proxy pod.** It is written to an `emptyDir` volume and is lost
  when the pod is replaced. Ship it to your log system if you need it longer.
- **Cloud WORM bucket writes require live cloud credentials in customer clusters.** Local WORM mode
  (`/data/worm`) is exercised in `.github/workflows/k8s-smoke.yml`, and S3/GCS adapters are unit-tested
  with mock transports, while live AWS/GCP/Azure bucket provisioning and IAM role binding remain
  customer-side acceptance steps.
- **`terraform validate` is not an acceptance test.** See section 3.
- On Azure the retention applies to blobs in the `evidence` container, and the control plane's role
  is scoped to that container, so it cannot write outside the policy.
