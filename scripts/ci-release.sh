#!/usr/bin/env bash
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ]]; then
  echo 'Use the Release workflow on a GitHub-hosted runner.' >&2
  exit 1
fi

version=$(python - <<'PYTHON'
import json
import tomllib
from pathlib import Path

version = json.loads(Path("plugin.json").read_text())["version"]
if json.loads(Path("frontend/package.json").read_text())["version"] != version:
    raise SystemExit("frontend/package.json version differs from plugin.json")
if tomllib.loads(Path("backend/Cargo.toml").read_text())["package"]["version"] != version:
    raise SystemExit("backend/Cargo.toml version differs from plugin.json")
import os
if os.environ.get("GITHUB_REF", "").startswith("refs/tags/") and Path("release/notes.md").read_text().splitlines()[0] != f"# v{version}":
    raise SystemExit("release/notes.md must start with the current version")
print(version)
PYTHON
)
if [[ "$GITHUB_REF" != refs/heads/main && "$GITHUB_REF" != "refs/tags/v$version" ]]; then
  echo "Expected main or tag v$version, got $GITHUB_REF" >&2
  exit 1
fi
sdk_revision=$(python -c 'import tomllib; print(tomllib.load(open("backend/Cargo.toml", "rb"))["dependencies"]["gateway-plugin-sdk"]["rev"])')

node --check verification/protocol-test.mjs
node --check verification/batch-test.mjs
node --check verification/release-smoke.mjs

rustup toolchain install 1.99.1 --profile minimal --target x86_64-unknown-linux-gnu
python -m pip install -r requirements-dev.txt ziglang==0.15.2
if ! command -v cargo-zigbuild >/dev/null; then
  cargo +1.99.1 install cargo-zigbuild --locked -j 1
fi
mkdir -p .cache/tools
gh release download v0.20.6 --repo google/go-containerregistry \
  --pattern go-containerregistry_Linux_x86_64.tar.gz --dir .cache/tools --clobber
tar -xzf .cache/tools/go-containerregistry_Linux_x86_64.tar.gz -C .cache/tools crane

pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend build
cargo +1.99.1 test -j 1 --manifest-path backend/Cargo.toml --locked -- --test-threads=1
python -B -m unittest discover -s verification -p 'test_*.py'
node verification/batch-test.mjs
cargo +1.99.1 build -j 1 --manifest-path backend/Cargo.toml --locked
node verification/protocol-test.mjs
python scripts/prepare_runtime.py --crane "$PWD/.cache/tools/crane"
python scripts/build_runtime.py
cargo +1.99.1 zigbuild -j 1 --manifest-path backend/Cargo.toml --release --locked --target x86_64-unknown-linux-gnu.2.28

git init .cache/cpr
git -C .cache/cpr remote add origin https://github.com/zyycn/codex-proxy-rs.git
git -C .cache/cpr fetch --depth 1 origin "$sdk_revision"
git -C .cache/cpr checkout --detach FETCH_HEAD
CARGO_TARGET_DIR="$PWD/.cache/cpr-target" cargo +1.99.1 build -j 1 \
  --manifest-path .cache/cpr/backend/Cargo.toml -p codex-proxy-plugin-cli --release --locked
.cache/cpr-target/release/cpr-plugin package --manifest plugin.json \
  --binary backend/target/x86_64-unknown-linux-gnu/release/reauth-manager \
  --target x86_64-unknown-linux-gnu --resource-map web=frontend/dist --output-dir dist
python scripts/page_resources.py
SDK_REVISION="$sdk_revision" cargo +1.99.1 test -j 1 --manifest-path backend/Cargo.toml --locked --test package -- --ignored --test-threads=1 --nocapture

package="dist/personal.reauth-manager-$version-x86_64-unknown-linux-gnu.tar.gz"
mkdir -p .cache/smoke
tar -xzf "$package" -C .cache/smoke
digest=$(sha256sum "$package" | cut -d ' ' -f 1)
timeout 180 node verification/release-smoke.mjs .cache/smoke "$digest"
python - <<'PY'
from pathlib import Path
notes = Path('release/notes.md').read_text()
Path('.cache/release-notes.md').write_text(notes.split('\n# ', 1)[0])
PY
