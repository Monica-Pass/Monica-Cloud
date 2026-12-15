{{/* Fixed, predictable names: one release per namespace. */}}
{{- define "monica-cloud.name" -}}
monica-cloud
{{- end -}}

{{- define "monica-cloud.fullname" -}}
{{ .Release.Name }}-{{ include "monica-cloud.name" . }}
{{- end -}}

{{- define "monica-cloud.chart" -}}
{{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "monica-cloud.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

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
{{- if .Values.serviceAccount.create -}}
{{ .Values.serviceAccount.name | default (include "monica-cloud.fullname" .) }}
{{- else -}}
{{ .Values.serviceAccount.name | default "default" }}
{{- end -}}
{{- end -}}

{{/*
Base64 value of a generated secret entry, stable across upgrades: the stored one when it
exists, else `given`, else random. `lookup` sees nothing with `helm template` and on a
first install, which is exactly when a value is generated.
Arguments: root (the chart context), key, given.
*/}}
{{- define "monica-cloud.kept" -}}
{{- $ctx := .root -}}
{{- $name := include "monica-cloud.fullname" $ctx -}}
{{- $existing := lookup "v1" "Secret" $ctx.Release.Namespace $name -}}
{{- if and $existing (hasKey $existing.data .key) -}}
{{- index $existing.data .key -}}
{{- else if .given -}}
{{- .given | b64enc -}}
{{- else -}}
{{- randAlphaNum 64 | b64enc -}}
{{- end -}}
{{- end -}}
