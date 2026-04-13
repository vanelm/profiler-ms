# Microservice Boundary Rules

## Context
You are working on a standalone microservice repository. 
This service MUST be independent and "Fork-Ready".

## Critical Constraints
- **NO CROSS-REPO REFERENCES:** Never use relative paths like `../../` to access other services or the root folder.
- **SUBMODULE USAGE:** All shared resources (OpenAPI, Migrations, Shared Scripts) MUST be accessed via the local submodule path: `./internal/shared/`.
- **IMPORTS:** Go imports must use the full module name (e.g., `ursa/services/registration/...`). Never use relative imports for external logic.

## SQL & DB (sqlc)
- Use Schema-First approach.
- Source SQL files: `./internal/shared/migrations/[SERVICE_NAME]/`.
- Always use `sqlc` generated code in `./internal/db/`. Do not write manual Scan() logic for DB rows.

## API (Code-First)
- Use Swag annotations for all handlers.
- Run `./internal/shared/scripts/generate-openapi.sh` to update specs.

## Scripts & Automation
- **Don't Repeat Yourself (DRY):** Do not create local shell scripts or Taskfiles for common tasks (like doc generation). 
- **Use Submodule Scripts:** Always invoke scripts from `./internal/shared/scripts/`. 
- **Example:** To generate docs, use `./internal/shared/scripts/generate-openapi.sh` instead of writing a local `swag init` command.
- **Permissions:** If a script in the submodule is not executable, suggest running `chmod +x` inside the submodule, not copying it locally.

## Submodule Path Mapping
- **Context:** The `ursa-shared` repository is mapped as a git submodule to the `./internal/shared/` directory WITHIN this service.
- **Path Resolution:** When referencing any shared resource (scripts, migrations, openapi), ALWAYS use the relative path starting from the service root: `./internal/shared/`.
- **Absolute Paths Prohibited:** Never use absolute paths (starting with `/`) or paths relative to the URSA root (like `../../internal/shared`).
- **Execution:** To run a shared script, the command must be: `./internal/shared/scripts/generate-sqlc.sh`.

## Git Submodule Mechanics & Contribution
- **Identity:** The `./internal/shared/` directory is a Git Submodule pointing to the `ursa-shared` repository. 
- **Multi-Root Awareness:** The same shared repository is mapped as a submodule in multiple places: at the monorepo root AND inside each service. These local checkouts do NOT sync automatically.
- **Workflow for Shared Changes (The "Push-Pull" Cycle):**
  1. **Modify:** Go to the submodule where you want to work: `cd internal/shared`.
  2. **Commit & Push:** Save and push changes to the central shared repo: `git add . && git commit -m "..." && git push origin devel`.
  3. **Synchronize (Crucial):** To see these changes in OTHER parts of the project (e.g., in a service if you pushed from root, or vice versa), navigate to that project's root and run: `git submodule update --remote internal/shared`.
  4. **Lock Pointer:** After syncing, update the parent's pointer: `git add internal/shared && git commit -m "infra: sync shared changes"`.
- **NO LOCAL COPIES:** Never duplicate files from `shared` into service-local directories.
- **Read-Only Assumption:** Treat `./internal/shared/` as read-only unless a shared change is explicitly required.