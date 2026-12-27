{{- define "fob.name" -}}
{{- ternary .Release.Name (printf "%s-fob" .Release.Name) (contains "fob" .Release.Name) | trunc 52 | trimSuffix "-" -}}
{{- end -}}

{{- define "fob.selector" -}}
app.kubernetes.io/name: fob
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "fob.labels" -}}
{{ include "fob.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "fob.image" -}}
{{ .Values.image.repository }}@{{ required "image.digest is required: install a released chart, which has it, or set it to the digest of the image you built" .Values.image.digest }}
{{- end -}}

{{/* What the chart sets wins over .Values.config, since the paths are those of the mounts. */}}
{{- define "fob.config" -}}
{{- $roots := list -}}
{{- range .Values.rootKeys }}{{ $roots = append $roots (printf "/run/fob/root-key/%s" .) }}{{ end -}}
{{- $own := dict
  "listen" ":8443"
  "metrics_listen" ":9090"
  "tls" (dict "cert" "/run/fob/tls/tls.crt" "key" "/run/fob/tls/tls.key")
  "database" (dict "url_file" "/run/fob/database/url")
  "root_keys" $roots
  "root_key_group_readable" true -}}
{{- mergeOverwrite (deepCopy .Values.config) $own | toYaml -}}
{{- end -}}

{{/* Only an in-cluster issuer talks to the Kubernetes API. */}}
{{- define "fob.needsToken" -}}
{{- $needs := false -}}
{{- range .Values.config.issuers }}{{ if eq (toString .kubernetes) "in-cluster" }}{{ $needs = true }}{{ end }}{{ end -}}
{{- $needs -}}
{{- end -}}

{{/* Every pod of the chart runs like this. */}}
{{- define "fob.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532  # may read the mounted secrets, and other users may not
seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{- define "fob.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end -}}

{{/* The files that a server, or fob doctor in its place, reads. */}}
{{- define "fob.serverMounts" -}}
- {name: config, mountPath: /etc/fob, readOnly: true}
- {name: tls, mountPath: /run/fob/tls, readOnly: true}
- {name: root-key, mountPath: /run/fob/root-key, readOnly: true}
- {name: database, mountPath: /run/fob/database, readOnly: true}
{{- end -}}

{{- define "fob.serverVolumes" -}}
- name: config
  configMap: {name: {{ include "fob.name" . }}}
- name: tls
  secret: {secretName: {{ .Values.secrets.tls }}, defaultMode: 0440}
- name: root-key
  secret: {secretName: {{ .Values.secrets.rootKey }}, defaultMode: 0440}
- name: database
  secret: {secretName: {{ .Values.secrets.database }}, defaultMode: 0440}
{{- end -}}
