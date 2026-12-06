{{- define "hss.name" -}}{{ .Chart.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "hss.fullname" -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "hss.labels" -}}
app.kubernetes.io/name: {{ include "hss.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
lodestar.network/site: {{ .Values.site.id | quote }}
{{- end -}}
{{- define "hss.selector" -}}
app.kubernetes.io/name: {{ include "hss.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "hss.secretName" -}}{{ default (printf "%s-secret" (include "hss.fullname" .)) .Values.existingSecret }}{{- end -}}
