#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
PROJECT_ROOT=$(cd "${SCRIPT_DIR}/.." && pwd)

cd "${PROJECT_ROOT}"

PKG_NAME=$(grep -oP '^name\s*=\s*"\K[^"]+' pyproject.toml || basename "${PROJECT_ROOT}")
VERSION=$(grep -oP '^__version__\s*=\s*"\K[^"]+' "${PKG_NAME}/__init__.py")

mapfile -t PY_FILES < <(find "${PKG_NAME}" -type f -name '*.py' | sort)

GIT_DIR=/dev/null xgettext --language=Python --keyword=_ --from-code=UTF-8 \
    --package-name="${PKG_NAME}" --package-version="${VERSION}" \
    --msgid-bugs-address=tosta@ekaaty.com \
    -o "${SCRIPT_DIR}/${PKG_NAME}.pot" "${PY_FILES[@]}"

for po in "${SCRIPT_DIR}"/*.po; do
    [ -e "$po" ] || continue
    echo -n "Updating $(basename "${po}") "
    msgmerge --update --backup=none "${po}" "${SCRIPT_DIR}/${PKG_NAME}.pot"
    msgfmt --check --statistics -o /dev/null "$po"
done
