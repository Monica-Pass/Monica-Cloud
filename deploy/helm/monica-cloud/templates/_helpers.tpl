{{/* Fixed, predictable names: one release per namespace. */}}
{{- define "monica-cloud.name" -}}monica-cloud{{- end -}}
{{- define "monica-cloud.fullname" -}}{{ .Release.Name }}-{{ include "monica-cloud.name" . }}{{- end -}}
{{- define "monica-cloud.chart" -}}{{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}{{- end -}}
{{- define "monica-cloud.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{- end -}}

{{- define "monica-cloud.selectorLabels" -}}
app.kubernetes.io/name: {{ include "monica-cloud.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "monica-cloud.labels" -}}
{{ include "monica-cloud.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ include "monica-cloud.chart" . }}
{{- end -}}

{{- define "monica-cloud.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}{{ .Values.serviceAccount.name | default (include "monica-cloud.fullname" .) }}{{- else -}}{{ .Values.serviceAccount.name | default "default" }}{{- end -}}
{{- end -}}

{{/*
The current Secret, so generated passwords survive upgrades. Empty on first install and
with `helm template` (no cluster access); the generated values are used then.
*/}}
{{- define "monica-cloud.existingSecret" -}}
{{- $name := include "monica-cloud.fullname" . -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $name -}}
{{- if $existing -}}true{{- end -}}
{{- end -}}

{{/* Value (base64) of a generated-or-kept secret entry: keeps the stored one, else `given`, else random. */}}
{{- define "monica-cloud.kept" -}}
{{- $name := include "monica-cloud.fullname" . -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $name -}}
{{- $key := .key -}}
{{- if and $existing (hasKey $existing.data $key) -}}
{{ index $existing.data $key }}
{{- else if .given -}}
{{ .given | b64enc }}
{{- else -}}
{{ randAlphaNum 64 | b64enc }}
{{- end -}}
{{- end -}}
