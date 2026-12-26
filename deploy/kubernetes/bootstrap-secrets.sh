#!/usr/bin/env bash
# Create the Kubernetes secrets used by the AI DevSecOps service.
#
# The script is idempotent: existing secrets are never overwritten unless
# AIDA_FORCE=1 is set. Generate new values yourself for rotation and apply them
# through your secret manager in production.
#
# Opt-in extras (each can be bootstrapped independently even when
# aida-service-secrets already exists):
#   AIDA_BOOTSTRAP_OFFSITE=1        create aida-offsite-secrets for the
#                                   dev/staging offsite-copy component
#   AIDA_BOOTSTRAP_RESTORE_DRILL=1  create aida-restore-drill-secrets for the
#                                   scratch PostgreSQL restore drill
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
BOOTSTRAP_OFFSITE="${AIDA_BOOTSTRAP_OFFSITE:-0}"
BOOTSTRAP_RESTORE_DRILL="${AIDA_BOOTSTRAP_RESTORE_DRILL:-0}"

log() {
  printf '%s\n' "$*"
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

read_secret_key() {
  local secret_name="$1"
  local key="$2"
  kubectl get secret "$secret_name" -n "$NAMESPACE" \
    -o jsonpath="{.data.${key}}" | base64 -d
}

urlencode() {
  # Percent-encode every byte outside the RFC 3986 unreserved set so
  # operator-supplied user/password characters cannot alter the DSN.
  local LC_ALL=C
  local value="$1"
  local out=""
  local char index
  for ((index = 0; index < ${#value}; index++)); do
    char="${value:index:1}"
    case "$char" in
      [A-Za-z0-9._~-]) out+="$char" ;;
      *) out+="$(printf '%%%02X' "'$char")" ;;
    esac
  done
  printf '%s' "$out"
}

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

bootstrap_offsite_secret() {
  local secret_name="aida-offsite-secrets"
  if kubectl get secret "$secret_name" -n "$NAMESPACE" >/dev/null 2>&1 &&
    [[ "$FORCE" != "1" ]]; then
    log "$secret_name already exists in $NAMESPACE; leaving it unchanged"
    return 0
  fi

  local bucket="${AIDA_OFFSITE_S3_BUCKET:-}"
  if [[ -z "$bucket" ]]; then
    fail "AIDA_OFFSITE_S3_BUCKET is required when AIDA_BOOTSTRAP_OFFSITE=1"
  fi
  local prefix="${AIDA_OFFSITE_S3_PREFIX:-postgres-backups}"
  local region="${AIDA_OFFSITE_S3_REGION:-us-east-1}"
  local endpoint="${AIDA_OFFSITE_S3_ENDPOINT_URL:-}"

  # Preserve an existing encryption key across AIDA_FORCE=1 unless the
  # operator explicitly supplies a replacement; losing the key makes prior
  # offsite archives unreadable. The key is never written to the archive,
  # manifest, logs, or object metadata.
  local key="${OFFSITE_BACKUP_ENCRYPTION_KEY:-}"
  if [[ -z "$key" ]] && kubectl get secret "$secret_name" -n "$NAMESPACE" >/dev/null 2>&1; then
    key="$(read_secret_key "$secret_name" OFFSITE_BACKUP_ENCRYPTION_KEY)"
  fi
  if [[ -z "$key" ]]; then
    key="$(openssl rand -base64 32)"
  fi
  local decoded_bytes
  decoded_bytes=""
  if ! decoded_bytes="$(printf '%s' "$key" | openssl base64 -d -A 2>/dev/null | wc -c | tr -d '[:space:]')"; then
    fail "OFFSITE_BACKUP_ENCRYPTION_KEY must be valid base64 for exactly 32 bytes"
  fi
  if [[ "$decoded_bytes" != "32" ]]; then
    fail "OFFSITE_BACKUP_ENCRYPTION_KEY must be valid base64 for exactly 32 bytes"
  fi

  local access_key="${AIDA_OFFSITE_AWS_ACCESS_KEY_ID:-${AWS_ACCESS_KEY_ID:-}}"
  local secret_key="${AIDA_OFFSITE_AWS_SECRET_ACCESS_KEY:-${AWS_SECRET_ACCESS_KEY:-}}"
  local session_token="${AIDA_OFFSITE_AWS_SESSION_TOKEN:-${AWS_SESSION_TOKEN:-}}"
  if [[ (-z "$access_key" || -z "$secret_key") && "$ENVIRONMENT" != "production" ]] &&
    kubectl get secret aida-object-store-secrets -n "$NAMESPACE" >/dev/null 2>&1; then
    if [[ -z "$access_key" ]]; then
      access_key="$(read_secret_key aida-object-store-secrets ROOT_ACCESS_KEY)"
    fi
    if [[ -z "$secret_key" ]]; then
      secret_key="$(read_secret_key aida-object-store-secrets ROOT_SECRET_KEY)"
    fi
  fi
  if [[ -z "$access_key" || -z "$secret_key" ]]; then
    fail "offsite S3 credentials are required when AIDA_BOOTSTRAP_OFFSITE=1"
  fi

  local offsitedir="$tmpdir/offsite"
  mkdir -p "$offsitedir"
  printf '%s' "$bucket" >"$offsitedir/AIDA_OFFSITE_S3_BUCKET"
  printf '%s' "$prefix" >"$offsitedir/AIDA_OFFSITE_S3_PREFIX"
  printf '%s' "$region" >"$offsitedir/AIDA_OFFSITE_S3_REGION"
  if [[ -n "$endpoint" ]]; then
    printf '%s' "$endpoint" >"$offsitedir/AIDA_OFFSITE_S3_ENDPOINT_URL"
  fi
  printf '%s' "$key" >"$offsitedir/OFFSITE_BACKUP_ENCRYPTION_KEY"
  printf '%s' "$access_key" >"$offsitedir/AWS_ACCESS_KEY_ID"
  printf '%s' "$secret_key" >"$offsitedir/AWS_SECRET_ACCESS_KEY"
  if [[ -n "$session_token" ]]; then
    printf '%s' "$session_token" >"$offsitedir/AWS_SESSION_TOKEN"
  fi

  kubectl create secret generic "$secret_name" -n "$NAMESPACE" \
    --from-file="$offsitedir" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  log "created or updated $secret_name in $NAMESPACE"
}

bootstrap_restore_drill_secret() {
  local secret_name="aida-restore-drill-secrets"
  if kubectl get secret "$secret_name" -n "$NAMESPACE" >/dev/null 2>&1 &&
    [[ "$FORCE" != "1" ]]; then
    log "$secret_name already exists in $NAMESPACE; leaving it unchanged"
    return 0
  fi

  local scratch_user="${AIDA_RESTORE_SCRATCH_USER:-aida_restore}"
  if [[ ! "$scratch_user" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
    fail "AIDA_RESTORE_SCRATCH_USER must be a lowercase PostgreSQL identifier"
  fi
  local scratch_password="${AIDA_RESTORE_SCRATCH_PASSWORD:-}"
  if [[ -z "$scratch_password" ]]; then
    scratch_password="$(openssl rand -hex 24)"
  fi
  local scratch_database="${AIDA_RESTORE_SCRATCH_DB:-aida_restore_drill_bootstrap}"
  if [[ ! "$scratch_database" =~ ^aida_restore_drill_[a-z0-9_]{1,42}$ ]]; then
    fail "AIDA_RESTORE_SCRATCH_DB must start with aida_restore_drill_ and use lowercase letters, digits, and underscores"
  fi
  local scratch_host="${AIDA_RESTORE_SCRATCH_HOST:-aida-restore-scratch.${NAMESPACE}.svc.cluster.local}"
  if [[ ! "$scratch_host" =~ ^[A-Za-z0-9.-]+$ ]]; then
    fail "AIDA_RESTORE_SCRATCH_HOST must be a hostname without scheme, port, or path"
  fi
  local encoded_user
  local encoded_password
  encoded_user="$(urlencode "$scratch_user")"
  encoded_password="$(urlencode "$scratch_password")"
  local scratch_url="postgresql+asyncpg://${encoded_user}:${encoded_password}@${scratch_host}:5432/${scratch_database}"

  local drilldir="$tmpdir/restore-drill"
  mkdir -p "$drilldir"
  printf '%s' "$scratch_user" >"$drilldir/POSTGRES_USER"
  printf '%s' "$scratch_password" >"$drilldir/POSTGRES_PASSWORD"
  printf '%s' "$scratch_url" >"$drilldir/AIDA_RESTORE_SCRATCH_DATABASE_URL"

  kubectl create secret generic "$secret_name" -n "$NAMESPACE" \
    --from-file="$drilldir" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  log "created or updated $secret_name in $NAMESPACE"
}

bootstrap_opt_in_secrets() {
  if [[ "$BOOTSTRAP_OFFSITE" == "1" || "$BOOTSTRAP_RESTORE_DRILL" == "1" ]] &&
    [[ "$ENVIRONMENT" == "production" ]]; then
    fail "offsite copy and scratch restore-drill components are dev/staging only; production uses provider-managed backups, restore tooling, and retention"
  fi
  if [[ "$BOOTSTRAP_OFFSITE" == "1" ]]; then
    bootstrap_offsite_secret
  fi
  if [[ "$BOOTSTRAP_RESTORE_DRILL" == "1" ]]; then
    bootstrap_restore_drill_secret
  fi
}

command -v kubectl >/dev/null 2>&1 || fail "kubectl is required"
command -v openssl >/dev/null 2>&1 || fail "openssl is required"

kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 ||
  fail "namespace $NAMESPACE does not exist; sync the Argo CD application first"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

if kubectl get secret aida-service-secrets -n "$NAMESPACE" >/dev/null 2>&1 && [[ "$FORCE" != "1" ]]; then
  log "aida-service-secrets already exists in $NAMESPACE; leaving it unchanged"
  log "set AIDA_FORCE=1 to replace it"
  bootstrap_opt_in_secrets
  if [[ "${AIDA_BOOTSTRAP_TENANT:-0}" == "1" ]]; then
    bootstrap_tenant
  fi
  exit 0
fi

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
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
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
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    log "created aida-postgres-secrets in $NAMESPACE"
  fi

  database_url="postgresql+asyncpg://${POSTGRES_USER}:${db_password}@${POSTGRES_HOST}:5432/${POSTGRES_DB}"
else
  log "using AIDA_DATABASE_URL from the environment"
fi
printf '%s' "$database_url" >"$secretdir/SECURITY_SERVICE_DATABASE_URL"

kubectl create secret generic aida-service-secrets -n "$NAMESPACE" \
  --from-file="$secretdir" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

log "created aida-service-secrets in $NAMESPACE"

bootstrap_opt_in_secrets

if [[ "${AIDA_BOOTSTRAP_TENANT:-0}" == "1" ]]; then
  bootstrap_tenant
fi
