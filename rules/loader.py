"""Dynamic rule loader for plug-in style analyzer rules."""

from __future__ import annotations

import importlib
import inspect
import logging
import pkgutil
from types import ModuleType

from rules.base import BaseRule
from rules.registry import RuleRegistry

LOGGER = logging.getLogger(__name__)
SKIPPED_MODULES = {"base", "categories", "loader", "metadata", "registry"}


def load_registry(log_startup: bool = True) -> RuleRegistry:
    """Discover rule modules, register their classes, and return a registry."""

    package = importlib.import_module("rules")
    modules = _import_rule_modules(package.__name__, package.__path__)

    registry = RuleRegistry()
    for rule_class in _iter_rule_classes(modules):
        registry.register(rule_class)

    if log_startup:
        _log_registry_startup(registry)
    return registry


def load_rules() -> list[BaseRule]:
    """Discover, register, and return enabled rules."""

    return load_registry().get_enabled()


def _import_rule_modules(package_name: str, package_path: object) -> list[ModuleType]:
    """Import every non-private module in the rules package."""

    names = {item.name for item in pkgutil.walk_packages(package_path, prefix=f"{package_name}.")
             if all(not part.startswith("_") and part not in SKIPPED_MODULES
                    for part in item.name.removeprefix(package_name + ".").split("."))}
    return [importlib.import_module(name) for name in sorted(names)]


def _iter_rule_classes(modules: list[ModuleType]) -> list[type[BaseRule]]:
    """Discover concrete rule definitions exported by the installed plug-in modules."""
    classes = {rule for module in modules for _, rule in inspect.getmembers(module, inspect.isclass)
               if rule.__module__ == module.__name__ and issubclass(rule, BaseRule) and not inspect.isabstract(rule)}
    return sorted(classes, key=lambda rule: (rule.__module__, rule.__qualname__))


def _log_registry_startup(registry: RuleRegistry) -> None:
    """Log registry startup statistics."""

    statistics = registry.get_statistics()
    LOGGER.info("CSA Rule Registry")
    LOGGER.info("Rules loaded: %s", statistics["total_rules"])
    LOGGER.info("Enabled: %s", statistics["enabled_rules"])
    LOGGER.info("Disabled: %s", statistics["disabled_rules"])
    LOGGER.info("Categories: %s", len(statistics["rules_by_category"]))
