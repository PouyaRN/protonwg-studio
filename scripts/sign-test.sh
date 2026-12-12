#!/usr/bin/env bash
# Raw PE submission for the project's existing self-signed TEST policy only.
set -euo pipefail
: "${SIGNPATH_API_TOKEN:?Missing SignPath API token}"
source_file=$1
signed_file=$2
base="https://app.signpath.io/API/v1/${SIGNPATH_ORG_ID}/SigningRequests"
request=(curl --fail --silent --show-error --max-time 180 --proto '=https'
  -H "Authorization: Bearer ${SIGNPATH_API_TOKEN}")

id=$("${request[@]}" "$base" \
  --form-string "ProjectSlug=${SIGNPATH_PROJECT_SLUG}" \
  --form-string "SigningPolicySlug=test-signing" \
  --form-string "Description=GitHub Actions ${GITHUB_REF_NAME} (${GITHUB_SHA})" \
  -F "Artifact=@${source_file}" | jq -er '.signingRequestId')
[[ $id =~ ^[a-fA-F0-9-]{36}$ ]] || { echo "Invalid signing request ID" >&2; exit 1; }
echo "Test signing request $id"

for attempt in {1..90}; do
  result=$("${request[@]}" --retry 3 "$base/$id")
  status=$(jq -er '.status' <<< "$result")
  echo "Poll $attempt: $status"
  if jq -e '.isFinalStatus' <<< "$result" >/dev/null; then
    [[ $status == Completed ]] || exit 1
    "${request[@]}" --location --retry 3 "$base/$id/SignedArtifact" -o "$signed_file"
    exit 0
  fi
  sleep 5
done
echo "Test signing request timed out." >&2
exit 1
