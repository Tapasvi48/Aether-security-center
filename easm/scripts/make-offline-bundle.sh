#!/usr/bin/env sh
# Build everything the central console needs into one folder, on a machine WITH internet (the laptop), for a VM
# WITHOUT internet. Run it from the repository root, on the branch you want on the VM:
#
#   easm/scripts/make-offline-bundle.sh                  writes ./easm-offline/
#   easm/scripts/make-offline-bundle.sh /path/to/out     another folder
#   EASM_PLATFORM=linux/arm64 easm/scripts/make-offline-bundle.sh   only for an ARM VM (default linux/amd64)
#   EASM_HUB_USER=<user> easm/scripts/make-offline-bundle.sh   take the prebuilt <user>/aether-scan from Docker Hub, no build
#
# Read-only MIRROR of the laptop console on the VM (easm/docs/vm-mirror.md) - no build, no git, the published image:
#   easm/scripts/make-offline-bundle.sh --mirror               writes ./aether-mirror-bundle/ for the version in
#                                                               easm/IMAGE_VERSION (tapasvi11qwe/aether-scan:<version>)
#   easm/scripts/make-offline-bundle.sh --mirror v19 [out]      another version / folder
#   EASM_NO_HTTPS=1 ... --mirror                                leave out the caddy:2 HTTPS proxy (plain HTTP on 8770)
#
# The folder holds:
#   easm-images.tar           the console image (GUI + every scan tool + nuclei templates) and the caddy:2 HTTPS proxy
#   edr-automate-src.tar.gz   the committed repository (git archive HEAD): scripts, compose files, docs
# Copy the whole folder to the VM, then on the VM:
#   mkdir edr-automate && tar -xzf easm-offline/edr-automate-src.tar.gz -C edr-automate
#   cd edr-automate && easm/scripts/vm.sh --offline ../easm-offline/easm-images.tar
set -eu
cd "$(dirname "$0")/../.."
PLATFORM="${EASM_PLATFORM:-linux/amd64}"

if [ "${1:-}" = "--mirror" ]; then
  shift
  VERSION="$(tr -d ' \r\n' < easm/IMAGE_VERSION)"
  case "${1:-}" in v[0-9]*|latest) VERSION="$1"; shift ;; esac
  OUT="${1:-aether-mirror-bundle}"
  IMAGE="${EASM_IMAGE_REPO:-tapasvi11qwe/aether-scan}:$VERSION"
  command -v docker >/dev/null 2>&1 || { echo "Docker is needed on this machine to build the bundle."; exit 1; }
  mkdir -p "$OUT/proxy"
  echo "pulling $IMAGE for $PLATFORM..."
  docker pull --platform "$PLATFORM" "$IMAGE"
  echo "saving $IMAGE (a few GB, compressed)..."
  docker save "$IMAGE" | gzip > "$OUT/aether-scan-$VERSION.tar.gz"
  if [ "${EASM_NO_HTTPS:-0}" != "1" ]; then
    docker pull --platform "$PLATFORM" caddy:2
    docker save caddy:2 | gzip > "$OUT/caddy-2.tar.gz"
  fi
  cp docker-compose.vm.yml "$OUT/"
  sed "s|^EASM_IMAGE=.*|EASM_IMAGE=$IMAGE|" easm/deploy/mirror/vm.env.example > "$OUT/vm.env.example"
  cp easm/deploy/proxy/Caddyfile easm/deploy/proxy/docker-compose.yml easm/deploy/proxy/proxy.env.example "$OUT/proxy/"
  cat > "$OUT/README-VM.txt" <<EOT
Aether EASM read-only mirror, $IMAGE (easm/docs/vm-mirror.md has the whole guide).
On the VM, in this folder:
  docker load -i aether-scan-$VERSION.tar.gz
  cp vm.env.example .env && chmod 600 .env      # set EASM_MIRROR_TOKEN (same value as on the laptop) and EASM_ADMIN_PASSWORD
  docker compose -f docker-compose.vm.yml up -d
  curl -s http://127.0.0.1:8770/api/easm/health
HTTPS on 443 instead (optional): docker load -i caddy-2.tar.gz; in .env set EASM_BIND=127.0.0.1 EASM_TRUST_PROXY=1
EASM_COOKIE_SECURE=1 EASM_PUBLIC_URL=https://<vm ip>; docker compose -f docker-compose.vm.yml up -d;
  cd proxy && printf 'EASM_DOMAIN=<vm ip>\nEASM_UPSTREAM=127.0.0.1:8770\nEASM_TLS=internal\n' > proxy.env && docker compose up -d --pull never
  docker exec aether-proxy cat /data/caddy/pki/authorities/local/root.crt > vm-console-ca.crt   (copy it to the laptop)
Firewall: allow TCP 8770 (or 443) from the VPN only.
EOT
  ls -l "$OUT"
  echo
  echo "Mirror bundle ready in $OUT. Copy the folder to the VM (scp -r $OUT <user>@<vm>:~/ or a USB disk) and follow"
  echo "$OUT/README-VM.txt there."
  exit 0
fi

OUT="${1:-easm-offline}"
command -v docker >/dev/null 2>&1 || { echo "Docker is needed on this machine to build the bundle."; exit 1; }
command -v git >/dev/null 2>&1 || { echo "git is needed on this machine to build the bundle."; exit 1; }
if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  echo "note: uncommitted changes are NOT in the bundle (it packs the last commit, $(git rev-parse --short HEAD))."
fi
mkdir -p "$OUT"
export DOCKER_DEFAULT_PLATFORM="$PLATFORM"
if [ -n "${EASM_HUB_USER:-}" ]; then
  echo "pulling $EASM_HUB_USER/aether-scan:latest for $PLATFORM..."
  docker pull --platform "$PLATFORM" "$EASM_HUB_USER/aether-scan:latest"
  docker tag "$EASM_HUB_USER/aether-scan:latest" aether-easm:latest   # the name the VM's compose file runs
else
  echo "building the console image for $PLATFORM (the first build takes a while)..."
  docker compose -f easm/docker-compose.yml build
fi
docker pull --platform "$PLATFORM" caddy:2
echo "saving the images (several GB)..."
docker save -o "$OUT/easm-images.tar" aether-easm:latest caddy:2
git archive --format=tar.gz -o "$OUT/edr-automate-src.tar.gz" HEAD
ls -l "$OUT"
echo
echo "Bundle ready in $OUT. Copy that folder to the VM (scp -r $OUT user@<vm>:~/ or a USB disk), then on the VM:"
echo "  mkdir edr-automate && tar -xzf $(basename "$OUT")/edr-automate-src.tar.gz -C edr-automate"
echo "  cd edr-automate && easm/scripts/vm.sh --offline ../$(basename "$OUT")/easm-images.tar"
