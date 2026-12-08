##
# @file sshcop/config/loader.py
# @brief Safe YAML configuration loader, layer merger, and JSON Schema validator.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from types import ModuleType
from typing import Any

import yaml

from sshcop.config.base import BaseConfigHandler


def _load_jsonschema_module() -> ModuleType | None:
    try:
        import jsonschema as _js  # pylint: disable=import-outside-toplevel

        return _js
    except ImportError:  # pragma: no cover
        return None


class ConfigValidationError(ValueError):
    """Raised when configuration data or schema validation fails."""


class ConfigLoader(BaseConfigHandler):
    """Loads YAML configuration layers safely and validates against config.schema.json."""

    def __init__(
        self,
        schema_path: str | os.PathLike[str] | None = None,
        require_jsonschema: bool = True,
        jsonschema_module: ModuleType | None = None,
    ) -> None:
        super().__init__(schema_path=schema_path)
        self.require_jsonschema: bool = bool(require_jsonschema)
        self._jsonschema: ModuleType | None = (
            jsonschema_module
            if jsonschema_module is not None
            else _load_jsonschema_module()
        )

    def load_yaml_file(self, file_path: str | os.PathLike[str]) -> dict[str, Any]:
        raw_text = self.read_regular_file_safely(file_path)
        try:
            loaded = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise ConfigValidationError(f"Invalid YAML in {file_path}: {exc}") from exc
        if loaded is None:
            return {}
        if not isinstance(loaded, dict):
            raise ConfigValidationError(
                f"Top-level YAML document must be a mapping in {file_path}"
            )
        return loaded

    def load_schema(self) -> dict[str, Any]:
        raw_schema = self.read_regular_file_safely(self.schema_path)
        try:
            parsed = json.loads(raw_schema)
        except json.JSONDecodeError as exc:
            raise ConfigValidationError(
                f"Invalid JSON schema in {self.schema_path}: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise ConfigValidationError(
                f"JSON schema root must be an object in {self.schema_path}"
            )
        return parsed

    def validate_schema(
        self,
        config_data: dict[str, Any],
        schema: dict[str, Any] | None = None,
    ) -> None:
        js = self._jsonschema
        if js is None:
            if self.require_jsonschema:
                raise ConfigValidationError(
                    "jsonschema library is required for configuration validation"
                )
            return
        active_schema = schema if schema is not None else self.load_schema()
        try:
            js.validate(instance=config_data, schema=active_schema)
        except js.ValidationError as exc:
            raise ConfigValidationError(
                f"Schema validation error: {exc.message}"
            ) from exc

    @classmethod
    def merge_dicts(
        cls, base: dict[str, Any] | None, override: dict[str, Any] | None
    ) -> dict[str, Any]:
        """Recursively merge override into base without losing sibling keys in allow/policy blocks."""
        result: dict[str, Any] = cls.deep_clone(base or {})
        if not isinstance(override, dict):
            return result

        for key, val in override.items():
            if val is None:
                continue
            if isinstance(val, dict) and isinstance(result.get(key), dict):
                result[key] = cls.merge_dicts(result[key], val)
            elif isinstance(val, list) and isinstance(result.get(key), list):
                merged_list = list(result[key])
                for item in val:
                    if item not in merged_list:
                        merged_list.append(cls.deep_clone(item))
                result[key] = merged_list
            else:
                result[key] = cls.deep_clone(val)

        return result

    def load_and_merge(
        self,
        layer_paths: Iterable[str | os.PathLike[str] | None] | None,
        validate: bool = True,
    ) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for path in layer_paths or ():
            if path:
                layer_data = self.load_yaml_file(path)
                merged = self.merge_dicts(merged, layer_data)

        merged = self.apply_none_defaults(merged)
        if validate:
            self.validate_schema(merged)
        return merged
