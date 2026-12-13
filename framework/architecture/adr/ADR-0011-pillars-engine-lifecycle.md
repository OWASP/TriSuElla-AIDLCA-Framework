# ADR-0011: Pillars, engine and lifecycle hierarchy

- **Decision status:** Proposed (2026-12-13)

## Problem
The repo defines the model inconsistently: SISU is "Execution & Intelligence" in one file and "Resilience & Execution" in another; AIDLCA is expanded three different ways; the TRI-SU-ELLA triad is described as sitting "underneath every rule" without a stated place relative to the pillars; the six lifecycle phases in the maintainer's brief (Analyze, Ideate, Develop, Launch, Curate, Assurance & Alignment) appear nowhere, while rule details use Inception / Construction / Operations.

## Decision
1. Hierarchy, top down: **AIDLCA** (umbrella framework) → **pillars** SISU (resilience and perseverance), TILLIT (trust), DUGNAD (collective collaboration) → **TRI-SU-ELLA operational engine** (Trust, Secure, Evaluate-Learn-Look-Act) → rule families → checks.
2. The pillars are not replaced or renamed. The engine is how the pillars are operated, not an alternative to them.
3. One canonical definitions file (`framework/architecture/model.md`); every other file links to it instead of restating definitions.
4. One AIDLCA expansion, chosen by the maintainer.
5. Lifecycle model: open decision D8 (six phases; three stages; or six phases mapped onto the three stages). Every rule gets a lifecycle tag once D8 is settled.

## Alternatives
- Leave per-file definitions: rejected, readers already see three versions.

## Acceptance criteria
- A docs check fails if a pillar or the AIDLCA expansion is defined outside model.md.
