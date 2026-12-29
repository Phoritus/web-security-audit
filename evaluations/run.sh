#!/bin/sh
# Starts the Level 1 targets, scans them and compares each result with its answer key.
# usage: run.sh [output folder] [target, or all] [--active]
set -eu
cd "$(dirname "$0")"
output=${1:-../results}
wanted=${2:-all}
active=${3:-}
mkdir -p "$output"

docker compose up --detach --quiet-pull
for port in 3000 3001 3002; do
    curl --silent --output /dev/null --retry 60 --retry-delay 1 --retry-all-errors \
        "http://localhost:$port/"
done
docker compose exec -T drupal sh -c \
    'cp sites/default/default.settings.php sites/default/settings.php && chown -R www-data sites'
# PHP reports success even when Drupal's installer fails, so look for the last line that it prints.
installer=$(docker compose exec -T --user www-data drupal php /install-site.php)
echo "$installer"
case $installer in
    *"Drupal is installed"*) ;;
    *) exit 1 ;;
esac

echo "juice-shop 3000
drupal 3001
gitea 3002" | while read -r name port; do
    [ "$wanted" = all ] || [ "$wanted" = "$name" ] || continue
    answers=$name/answers.yaml
    if [ -n "$active" ] && [ -f "$name/answers-active.yaml" ]; then
        answers=$name/answers-active.yaml
    fi
    wsa scan "http://localhost:$port" $active --config settings.yaml \
        -o "$output/$name.json" </dev/null
    echo "== $name"
    wsa evaluate "$output/$name.json" --expected "$answers" | tee "$output/$name.txt"
done
