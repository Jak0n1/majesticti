#!/usr/bin/env bash
# Builds the offline server bundle for Ubuntu 24.04:
#
#   packaging/build.sh [amd64|arm64]    # default: the Docker host's architecture
#   → dist/majesticti-<version>-ubuntu24.04-<arch>.tar.gz (+ .sha256)
#
# The archive carries the images (app + Caddy), so the server needs no Docker Hub, PyPI or GitHub.
set -Eeuo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
arch=${1:-$(docker version -f '{{.Server.Arch}}')}
[[ $arch == amd64 || $arch == arm64 ]] || { echo "архитектура: amd64 или arm64, не $arch" >&2; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml)
name=majesticti-$version-ubuntu24.04-$arch
out=dist/$name
files=$out/files

rm -rf "$out" "dist/$name.tar.gz" "dist/$name.tar.gz.sha256"
mkdir -p "$files/deploy/certs" "$files/systemd"

docker build --platform "linux/$arch" -t "majesticti:$version" .

cp docker-compose.yml docker-compose.server.yml .env.example "$files/"
sed "s/@VERSION@/$version/" packaging/docker-compose.bundle.yml >"$files/docker-compose.bundle.yml"
cp deploy/Caddyfile "$files/deploy/"
cp deploy/certs/README.md "$files/deploy/certs/"
cp packaging/systemd/majesticti-backup.service packaging/systemd/majesticti-backup.timer "$files/systemd/"
install -m 755 packaging/majesticti "$files/majesticti"
install -m 755 packaging/install.sh "$out/install.sh"
sed "s/@VERSION@/$version/g; s/@ARCH@/$arch/g" packaging/README.txt >"$out/README.txt"
echo "$version" >"$out/VERSION"
echo "$arch" >"$out/ARCH"

# The images are whatever the compose files name, so the bundle cannot drift from them.
touch "$files/.env"
mapfile -t images < <(cd "$files" && MTI_DOMAIN=bundle.invalid \
	COMPOSE_FILE=docker-compose.yml:docker-compose.server.yml:docker-compose.bundle.yml \
	docker compose config --images | sort -u)
rm "$files/.env"
for image in "${images[@]}"; do
	if [[ $image != "majesticti:$version" ]]; then
		# Registry downloads break now and then; a release build should not fail on one.
		for attempt in 1 2 3; do
			docker pull -q --platform "linux/$arch" "$image" && break
			((attempt < 3)) || exit 1
			sleep $((attempt * 10))
		done
	fi
	got=$(docker image inspect -f '{{.Architecture}}' "$image")
	[[ $got == "$arch" ]] || { echo "$image: $got вместо $arch" >&2; exit 1; }
done
# Reference data on the day of the build: an offline server has KEV, EPSS and ATT&CK right away.
# URLs come from the app itself; without them the bundle still works (the server downloads KEV and
# EPSS; ATT&CK can be put into /opt/majesticti/reference by hand).
mkdir -p "$files/reference"
for feed in KEV:known_exploited_vulnerabilities.json EPSS:epss_scores-current.csv.gz \
	ATTACK:enterprise-attack.json; do
	url=$(sed -n "s/^${feed%%:*}_URL = \"\(.*\)\"$/\1/p" majesticti/reference.py)
	curl -fsSL --retry 3 --max-time 180 -o "$files/reference/${feed#*:}" "$url" ||
		{ echo "⚠ ${feed%%:*}: не скачан, архив будет без снимка" >&2; rm -f "$files/reference/${feed#*:}"; }
done

save=(docker save -o "$out/images.tar")
# With the containerd image store a pulled image keeps an index of all platforms; save ours only.
docker save --help | grep -q -- '--platform' && save+=(--platform "linux/$arch")
"${save[@]}" "${images[@]}"

(cd "$out" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs sha256sum >"../$name.sums" &&
	mv "../$name.sums" SHA256SUMS)
tar -C dist --owner=0 --group=0 -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
rm -rf "$out"
echo "dist/$name.tar.gz ($(du -h "dist/$name.tar.gz" | cut -f 1)): ${images[*]}"
