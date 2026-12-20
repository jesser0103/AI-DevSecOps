#!/usr/bin/env bash
# Bootstrap or rotate the tenant-scoped Secret used by aida-policy-report-forwarder.
#
# Development and staging only. Production maps the same keys from the managed
# secret store through deploy/kubernetes/components/external-secrets and must
# not use this static bootstrap flow.
#
# The subject is added as a security_engineer tenant member, then a bounded
# HS256 JWT is minted inside the API Deployment. The token is captured into a
# temporary file and never written to logs, shell output, or process arguments.
#
# Required tools: kubectl.
#
# Examples:
#   AIDA_NAMESPACE=ai-devsecops-staging AIDA_TENANT=demo \
#     ./deploy/kubernetes/bootstrap-policy-report-forwarder.sh
#
# Re-run the script before the token expires to rotate the Secret.

set -euo pipefail

NAMESPACE="${AIDA_NAMESPACE:-ai-devsecops-staging}"
TENANT="${AIDA_TENANT:-demo}"
SUBJECT="${AIDA_FORWARDER_SUBJECT:-aida-policy-report-forwarder}"
ROLE="${AIDA_FORWARDER_ROLE:-security_engineer}"
API_URL="${AIDA_FORWARDER_API_URL:-http://aida-api}"
TTL_SECONDS="${AIDA_FORWARDER_TOKEN_TTL_SECONDS:-604800}"
SECRET_NAME="${AIDA_FORWARDER_SECRET_NAME:-aida-policy-report-forwarder}"
API_DEPLOYMENT="${AIDA_API_DEPLOYMENT:-aida-api}"

log() {
  printf '%s\n' "$*"
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

command -v kubectl >/dev/null 2>&1 || fail "kubectl is required"

if [[ "$NAMESPACE" == "ai-devsecops-prod" && "${AIDA_ALLOW_PRODUCTION_BOOTSTRAP:-0}" != "1" ]]; then
  fail "production uses the managed ExternalSecret flow; refusing to create a static bootstrap token"
fi

case "$TTL_SECONDS" in
  '' | *[!0-9]*) fail "AIDA_FORWARDER_TOKEN_TTL_SECONDS must be an integer" ;;
esac
if (( TTL_SECONDS < 60 || TTL_SECONDS > 2592000 )); then
  fail "AIDA_FORWARDER_TOKEN_TTL_SECONDS must be between 60 and 2592000 seconds"
fi

kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 ||
  fail "namespace $NAMESPACE does not exist; sync the Argo CD application first"
kubectl rollout status "deployment/$API_DEPLOYMENT" -n "$NAMESPACE" --timeout=300s >/dev/null

# Idempotently ensure the automation subject has tenant-scoped write permission
# for PolicyReports.
kubectl exec "deployment/$API_DEPLOYMENT" -n "$NAMESPACE" -- \
  security-admin add-member \
  --tenant "$TENANT" \
  --subject "$SUBJECT" \
  --role "$ROLE" >/dev/null

umask 077
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
secretdir="$tmpdir/secret"
mkdir -p "$secretdir"

printf '%s' "$API_URL" >"$secretdir/AIDA_API_URL"
printf '%s' "$TENANT" >"$secretdir/AIDA_TENANT"
kubectl exec "deployment/$API_DEPLOYMENT" -n "$NAMESPACE" -- \
  security-admin issue-token \
  --tenant "$TENANT" \
  --subject "$SUBJECT" \
  --ttl-seconds "$TTL_SECONDS" |
  tr -d '\r\n' >"$secretdir/AIDA_API_TOKEN"

[[ -s "$secretdir/AIDA_API_TOKEN" ]] || fail "failed to mint a forwarder token"
grep -Eq '^[A-Za-z0-9._=-]+$' "$secretdir/AIDA_API_TOKEN" ||
  fail "issued forwarder token has an unexpected format"

kubectl create secret generic "$SECRET_NAME" -n "$NAMESPACE" \
  --from-file="$secretdir" \
  --dry-run=client -o yaml |
  kubectl apply -f - >/dev/null

log "created or rotated $SECRET_NAME in $NAMESPACE for tenant $TENANT (subject $SUBJECT, TTL ${TTL_SECONDS}s)"
