# ADR-0009: Machine-readable rule registry as the single source of truth

- **Decision status:** Proposed (2026-12-13)

## Problem
Rule counts, severities and mappings are restated by hand across README, state file, wiki, crosswalks and validator strings, and they drift (e.g. citation errors repeated in 15 files).

## Decision
One registry file per family (`framework/rules/registry/*.yaml`) with: id, title, severity, family, enforcement type (automated, process, evidence), implementation status, standard mappings (with version), rationale. Markdown rulebook, enforcement map and crosswalks are generated from it; CI checks freshness, as `trisu map --check` already does.

## Migration
Generate the registry once from the current master rulebook (parser exists: `parse_master_rules`), then flip generation direction. Keep rule IDs unchanged.
