#!/bin/sh
# Generate a SeaweedFS S3 identity from compose environment variables, disable
# the unauthenticated admin UI, and start the mini cluster with the bucket.
set -eu

: "${AWS_ACCESS_KEY_ID:?AWS_ACCESS_KEY_ID is required}"
: "${AWS_SECRET_ACCESS_KEY:?AWS_SECRET_ACCESS_KEY is required}"
: "${S3_BUCKET:=sekira-artifacts}"

escape_json() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

config=/tmp/seaweedfs-s3.json
cat > "${config}" <<EOF
{"identities":[{"name":"sekira","credentials":[{"accessKey":"$(escape_json "$AWS_ACCESS_KEY_ID")","secretKey":"$(escape_json "$AWS_SECRET_ACCESS_KEY")"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
EOF

exec /entrypoint.sh mini \
  -dir=/data \
  -s3.config="${config}" \
  -bucket="${S3_BUCKET}" \
  -admin.ui=false \
  -admin.allowInsecureBind=false
