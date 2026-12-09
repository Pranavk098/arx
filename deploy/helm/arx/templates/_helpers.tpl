{{/*
Expand the name of the chart.
*/}}
{{- define "arx.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name: "<release>-arx", truncated to 63 characters.
*/}}
{{- define "arx.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Chart name and version label.
*/}}
{{- define "arx.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Labels that select the pods of this release. Component labels are added by each template.
*/}}
{{- define "arx.selectorLabels" -}}
app.kubernetes.io/name: {{ include "arx.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "arx.labels" -}}
helm.sh/chart: {{ include "arx.chart" . }}
{{ include "arx.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "arx.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "arx.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* "registry/repository:tag"; the tag falls back to the chart appVersion. */}}
{{- define "arx.image" -}}
{{- $registry := .image.registry | default "docker.io" | trimSuffix "/" }}
{{- printf "%s/%s:%s" $registry .image.repository (.image.tag | default .root.Chart.AppVersion) }}
{{- end }}

{{/*
Refuses to render an air-gapped release that still names a public destination. Call it at the top of
every template that controls egress or images. deploy/validate-deploy.mjs checks the same invariants
statically, so both a rendered release and the checked-in files are covered.
*/}}
{{- define "arx.validateAirGap" -}}
{{- if .Values.networkPolicy.airGapped }}
{{- if or .Values.egressProxy.allowHosts .Values.egressProxy.egressCidrs }}
{{- fail "arx: air-gapped mode requires egressProxy.allowHosts = [] and egressProxy.egressCidrs = []" }}
{{- end }}
{{- if .Values.baa.endpoint }}
{{- fail "arx: air-gapped mode requires baa.endpoint = \"\" (no outbound inference endpoint)" }}
{{- end }}
{{- if not .Values.imagePullSecrets }}
{{- fail "arx: air-gapped mode requires imagePullSecrets for the internal registry" }}
{{- end }}
{{- $public := list "docker.io" "ghcr.io" "gcr.io" "quay.io" "registry.k8s.io" "public.ecr.aws" "mcr.microsoft.com" }}
{{- range list .Values.image .Values.egressProxy.image }}
{{- if has (.registry | default "docker.io") $public }}
{{- fail (printf "arx: air-gapped mode requires an internal image registry, got %q" (.registry | default "docker.io")) }}
{{- end }}
{{- end }}
{{- if not .Values.networkPolicy.allowedCidrs }}
{{- fail "arx: air-gapped mode requires networkPolicy.allowedCidrs with the cluster and VPC ranges" }}
{{- end }}
{{- range .Values.networkPolicy.allowedCidrs }}
{{- if not (regexMatch "^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|[fF][cCdD][0-9a-fA-F]{2}:)" .) }}
{{- fail (printf "arx: networkPolicy.allowedCidrs entry %q is not an RFC 1918 or unique-local range" .) }}
{{- end }}
{{- end }}
{{- end }}
{{- if and .Values.worm.enabled (ne .Values.worm.mode "COMPLIANCE") }}
{{- fail (printf "arx: worm.mode must be COMPLIANCE for immutable retention, got %q" .Values.worm.mode) }}
{{- end }}
{{- end }}
