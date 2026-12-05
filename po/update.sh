#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

set -euo pipefail

PO_DIR=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
PROJECT_ROOT=$(cd "${PO_DIR}/.." && pwd)

cd "${PROJECT_ROOT}"

PACKAGE_NAME=$(grep -oP '^name\s*=\s*"\K[^"]+' pyproject.toml || basename "${PROJECT_ROOT}")
PACKAGE_VERSION=$(grep -oP '^__version__\s*=\s*"\K[^"]+' "${PACKAGE_NAME}/__init__.py")

mapfile -t PY_FILES < <(find "${PACKAGE_NAME}" -type f -name '*.py' | sort)

MSGID_BUGS_ADDRESS=$(grep -oP '^Issues\s*=\s*"\K[^"]+' "${PROJECT_ROOT}/pyproject.toml" || true)
POT_FILE="${PO_DIR}/${PACKAGE_NAME}.pot"

GIT_DIR=/dev/null \
xgettext \
    --package-name="${PACKAGE_NAME}" \
    --package-version="${PACKAGE_VERSION}" \
    --msgid-bugs-address="${MSGID_BUGS_ADDRESS}" \
    --language=Python \
    --from-code=UTF-8 \
    --keyword=_ \
     --output "${POT_FILE}" \
    "${PY_FILES[@]}"

for po_file in "${PO_DIR}"/*.po; do
    [ -e "${po_file}" ] || continue
    echo -n "Updating $(basename "${po_file}") "
    msgmerge --update --backup=none "${po_file}" "${POT_FILE}"
    msgattrib --no-obsolete -o "${po_file}" "${po_file}"
    msgfmt --check --statistics -o /dev/null "${po_file}"
done
