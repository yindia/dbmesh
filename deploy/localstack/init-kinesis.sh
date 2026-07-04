#!/bin/bash
# LocalStack "ready" hook: create the audit stream once the edge is up.
set -euo pipefail
awslocal kinesis create-stream --stream-name sql-audit --shard-count 1
echo "[init] created Kinesis stream sql-audit"
