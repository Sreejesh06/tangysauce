#!/usr/bin/env bash
# Deploys the quarantine responder in DRY RUN mode. Review its logs before ever setting DRY_RUN=false.
# Requires: a dedicated WRITE service account (NOT the read-only reader) and a Pub/Sub topic your SOAR/CNAPP/SIEM publishes to.
set -euo pipefail
: "${PROJECT:?}" "${REGION:=us-central1}" "${WRITE_SA:?}" "${TOPIC:=aispm-quarantine}"
gcloud pubsub topics describe "$TOPIC" --project "$PROJECT" >/dev/null 2>&1 || gcloud pubsub topics create "$TOPIC" --project "$PROJECT"
# Least-privilege custom role: patch the three resource types and read them; no delete, no IAM changes.
gcloud iam roles create aispmQuarantine --project "$PROJECT" --title "AI-SPM quarantine" --stage GA \
  --permissions run.services.get,run.services.update,cloudfunctions.functions.get,cloudfunctions.functions.update,aiplatform.endpoints.get,aiplatform.endpoints.update 2>/dev/null || true
gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$WRITE_SA" --role "projects/$PROJECT/roles/aispmQuarantine" --condition=None >/dev/null
gcloud functions deploy aispm-quarantine --gen2 --project "$PROJECT" --region "$REGION" --runtime python312 \
  --source "$(dirname "$0")" --entry-point handler --trigger-topic "$TOPIC" --service-account "$WRITE_SA" \
  --set-env-vars "DRY_RUN=true,ALLOWED_PROJECTS=$PROJECT"
