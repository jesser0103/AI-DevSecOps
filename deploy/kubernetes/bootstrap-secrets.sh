#!/usr/bin/env bash
# Create the Kubernetes secrets used by the AI DevSecOps service.
#
# The script is idempotent: existing service secrets are never overwritten
# unless AIDA_FORCE=1 is set. Generate new values yourself for rotation and
# apply them through your secret manager in production.
#
# Required tools: kubectl, openssl, base64.
#
# Examples:
#   AIDA_NAMESPACE=ai-devsecops-staging AIDA_ENVIRONMENT=staging \
#     ./deploy/kubernetes/bootstrap-secrets.sh
#
#   AIDA_NAMESPACE=ai-devsecops-prod AIDA_ENVIRONMENT=production \
#     AIDA_DATABASE_URL='postgresql+asyncpg://...' \
#     AIDA_JWT_SECRET='...' \
#     ./deploy/kubernetes/bootstrap-secrets.sh

set -euo pipefail

NAMESPACE="${AIDA_NAMESPACE:-ai-devsecops-staging}"
ENVIRONMENT="${AIDA_ENVIRONMENT:-staging}"
POSTGRES_USER="${AIDA_POSTGRES_USER:-aida}"
POSTGRES_DB="${AIDA_POSTGRES_DB:-aida}"
POSTGRES_HOST="${AIDA_POSTGRES_HOST:-aida-postgres.${NAMESPACE}.svc.cluster.local}"
OBJECT_STORE_USER="${AIDA_OBJECT_STORE_USER:-aida}"
FORCE="${AIDA_FORCE:-0}"

log() {
  printf '%s\n' "$*"
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

command -v kubectl >/dev/null 2>&1 || fail "kubectl is required"
command -v openssl >/dev/null 2>&1 || fail "openssl is required"

bootstrap_tenant() {
  local tenant_slug="${AIDA_TENANT_SLUG:-demo}"
  local tenant_name="${AIDA_TENANT_NAME:-Demo}"
  local admin_subject="${AIDA_ADMIN_SUBJECT:-demo-admin}"

  kubectl rollout status deployment/aida-api -n "$NAMESPACE" --timeout=300s
  kubectl exec deployment/aida-api -n "$NAMESPACE" -- \
    security-admin create-tenant \
    --slug "$tenant_slug" \
    --name "$tenant_name" \
    --admin-subject "$admin_subject"
  log "created tenant $tenant_slug"
}

kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 ||
  fail "namespace $NAMESPACE does not exist; sync the Argo CD application first"

if kubectl get secret aida-service-secrets -n "$NAMESPACE" >/dev/null 2>&1 && [[ "$FORCE" != "1" ]]; then
  log "aida-service-secrets already exists in $NAMESPACE; leaving it unchanged"
  log "set AIDA_FORCE=1 to replace it"
  if [[ "${AIDA_BOOTSTRAP_TENANT:-0}" == "1" ]]; then
    bootstrap_tenant
  fi
  exit 0
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
secretdir="$tmpdir/secret"
mkdir -p "$secretdir"

jwt_secret="${AIDA_JWT_SECRET:-}"
if [[ -z "$jwt_secret" ]]; then
  jwt_secret="$(openssl rand -hex 32)"
fi
printf '%s' "$jwt_secret" >"$secretdir/SECURITY_SERVICE_JWT_SECRET"

metrics_token="${AIDA_METRICS_TOKEN:-}"
if [[ -z "$metrics_token" ]]; then
  metrics_token="$(openssl rand -hex 24)"
fi
printf '%s' "$metrics_token" >"$secretdir/SECURITY_SERVICE_METRICS_TOKEN"

object_store_password=""
if [[ "$ENVIRONMENT" != "production" ]]; then
  if kubectl get secret aida-object-store-secrets -n "$NAMESPACE" >/dev/null 2>&1; then
    OBJECT_STORE_USER="$(kubectl get secret aida-object-store-secrets -n "$NAMESPACE" \
      -o jsonpath='{.data.ROOT_ACCESS_KEY}' | base64 -d)"
    object_store_password="$(kubectl get secret aida-object-store-secrets -n "$NAMESPACE" \
      -o jsonpath='{.data.ROOT_SECRET_KEY}' | base64 -d)"
  else
    object_store_password="${AIDA_OBJECT_STORE_PASSWORD:-}"
    if [[ -z "$object_store_password" ]]; then
      object_store_password="$(openssl rand -hex 24)"
    fi
    kubectl create secret generic aida-object-store-secrets -n "$NAMESPACE" \
      --from-literal=ROOT_ACCESS_KEY="$OBJECT_STORE_USER" \
      --from-literal=ROOT_SECRET_KEY="$object_store_password" \
      --dry-run=client -o yaml | kubectl apply -f -
    log "created aida-object-store-secrets in $NAMESPACE"
  fi
fi

aws_access_key="${AIDA_AWS_ACCESS_KEY_ID:-}"
aws_secret_key="${AIDA_AWS_SECRET_ACCESS_KEY:-}"
if [[ "$ENVIRONMENT" != "production" ]]; then
  aws_access_key="$OBJECT_STORE_USER"
  aws_secret_key="$object_store_password"
fi
if [[ -n "$aws_access_key" ]]; then
  printf '%s' "$aws_access_key" >"$secretdir/AWS_ACCESS_KEY_ID"
fi
if [[ -n "$aws_secret_key" ]]; then
  printf '%s' "$aws_secret_key" >"$secretdir/AWS_SECRET_ACCESS_KEY"
fi
if [[ -n "${AIDA_AWS_SESSION_TOKEN:-}" ]]; then
  printf '%s' "$AIDA_AWS_SESSION_TOKEN" >"$secretdir/AWS_SESSION_TOKEN"
fi

database_url="${AIDA_DATABASE_URL:-}"
if [[ -z "$database_url" ]]; then
  if [[ "$ENVIRONMENT" == "production" ]]; then
    fail "AIDA_DATABASE_URL is required for production"
  fi

  if kubectl get secret aida-postgres-secrets -n "$NAMESPACE" >/dev/null 2>&1; then
    db_password="$(kubectl get secret aida-postgres-secrets -n "$NAMESPACE" \
      -o jsonpath='{.data.POSTGRES_PASSWORD}' | base64 -d)"
  else
    db_password="$(openssl rand -hex 24)"
    printf '%s' "$db_password" >"$tmpdir/POSTGRES_PASSWORD"
    printf '%s' "$POSTGRES_USER" >"$tmpdir/POSTGRES_USER"
    printf '%s' "$POSTGRES_DB" >"$tmpdir/POSTGRES_DB"
    kubectl create secret generic aida-postgres-secrets -n "$NAMESPACE" \
      --from-file="$tmpdir/POSTGRES_PASSWORD" \
      --from-file="$tmpdir/POSTGRES_USER" \
      --from-file="$tmpdir/POSTGRES_DB" \
      --dry-run=client -o yaml | kubectl apply -f -
    log "created aida-postgres-secrets in $NAMESPACE"
  fi

  database_url="postgresql+asyncpg://${POSTGRES_USER}:${db_password}@${POSTGRES_HOST}:5432/${POSTGRES_DB}"
else
  log "using AIDA_DATABASE_URL from the environment"
fi
printf '%s' "$database_url" >"$secretdir/SECURITY_SERVICE_DATABASE_URL"

kubectl create secret generic aida-service-secrets -n "$NAMESPACE" \
  --from-file="$secretdir" \
  --dry-run=client -o yaml | kubectl apply -f -

log "created aida-service-secrets in $NAMESPACE"

if [[ "${AIDA_BOOTSTRAP_TENANT:-0}" == "1" ]]; then
  bootstrap_tenant
fi
