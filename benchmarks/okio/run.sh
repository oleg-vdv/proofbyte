#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
echo "Raw benchmark files: $out"
image=ghcr.io/cbomkit/cbomkit-action@sha256:47c2505267dc5f055152616ffa0d0076b7d0824fe9e0de670b572d1ebad2fc4b
revision=147e8e3db2d3cc0fdba85dd3e627add2a0c33368
git init -q "$out/upstream"
git -C "$out/upstream" fetch -q --depth=1 https://github.com/square/okio "$revision"
src="$out/target/src/main/java/okio"
mkdir -p "$src"
while read -r file; do
  git -C "$out/upstream" show "FETCH_HEAD:okio/src/main/java/okio/$file" > "$src/$file"
done < <(jq -r 'keys[]' benchmarks/okio/labels.json)
docker pull "$image" >/dev/null
container=$(docker create --network none -e GITHUB_WORKSPACE=/src -e GITHUB_OUTPUT=/tmp/output \
  -e CBOMKIT_OUTPUT_DIR=/out -e CBOMKIT_LANGUAGES=java -e CBOMKIT_JAVA_REQUIRE_BUILD=false "$image")
trap 'docker rm -f "$container" >/dev/null' EXIT
docker cp "$out/target/." "$container:/src"
TIMEFORMAT='%3R seconds'
{ time node packages/pqc-radar/dist/index.js scan \
  "$out/target" --mode hybrid --cbom "$out/proofbyte.json"; } 2> "$out/proofbyte.time"
{ time docker start -a "$container" > "$out/cbomkit.log" 2>&1; } 2> "$out/cbomkit.time"
test "$(docker inspect -f '{{.State.ExitCode}}' "$container")" = 0
docker cp "$container:/out" "$out/kit"
node benchmarks/okio/score.mjs "$out/proofbyte.json" "$out/kit/cbom.json" | tee "$out/scores.json"
cat "$out/"*.time
