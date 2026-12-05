## @file .copr/Makefile
#  @brief Supports creation of SRPM in outdir for COPR builds
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

.PHONY: srpm clean

MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
ROOT_DIR := $(abspath $(MAKEFILE_DIR)/..)
NAME := $(shell grep -oP '^name\s*=\s*"\K[^"]+' $(ROOT_DIR)/pyproject.toml)
PKG_DIR := $(subst -,_,$(NAME))
VERSION := $(shell grep -oP '^__version__\s*=\s*"\K[^"]+' $(ROOT_DIR)/$(PKG_DIR)/__init__.py)
TARBALL := $(NAME)-$(VERSION).tar.gz
SPEC := $(MAKEFILE_DIR)$(NAME).spec
TMP_SPEC := $(ROOT_DIR)/rpmbuild/SPECS/$(NAME).spec
outdir ?= $(ROOT_DIR)/dist

srpm:
	@command -v rpmbuild >/dev/null 2>&1 || dnf -y install rpm-build
	mkdir -p $(ROOT_DIR)/rpmbuild/SOURCES $(ROOT_DIR)/rpmbuild/SPECS $(outdir)
	cp $(SPEC) $(TMP_SPEC)
	@if git -C $(ROOT_DIR) rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
		LC_ALL=C git -C $(ROOT_DIR) log --format="* %ad %an <%ae> - $(VERSION)-1%n- %s%n" --date=format:"%a %b %d %Y" > $(ROOT_DIR)/rpmbuild/SPECS/changelog.tmp; \
		sed -i '/^%autochangelog/r $(ROOT_DIR)/rpmbuild/SPECS/changelog.tmp' $(TMP_SPEC); \
		sed -i '/^%autochangelog/d' $(TMP_SPEC); \
	fi
	tar -C $(ROOT_DIR) \
	    --exclude='.git' \
	    --exclude='.venv' \
	    --exclude='build' \
	    --exclude='dist' \
	    --exclude='*.egg-info' \
	    --exclude='__pycache__' \
	    --exclude='rpmbuild' \
	    --transform='s,^\.,$(NAME)-$(VERSION),' \
	    -czf $(ROOT_DIR)/rpmbuild/SOURCES/$(TARBALL) .
	rpmbuild -bs \
	    --define "_topdir $(ROOT_DIR)/rpmbuild" \
	    --define "_srcrpmdir $(outdir)" \
	    --define "pkg_version $(VERSION)" \
	    $(TMP_SPEC)
	rm -rf $(ROOT_DIR)/rpmbuild

clean:
	rm -rf $(ROOT_DIR)/build \
	       $(ROOT_DIR)/doc \
	       $(ROOT_DIR)/dist \
	       $(ROOT_DIR)/rpmbuild \
	       $(ROOT_DIR)/*.egg-info \
	       $(ROOT_DIR)/locale
	find $(ROOT_DIR) -type d -name "__pycache__" -exec rm -rf {} +
	find $(ROOT_DIR) -type f \( -name "*.pyc" -o -name "*.pyo" -o -name "*.mo" \) -delete
