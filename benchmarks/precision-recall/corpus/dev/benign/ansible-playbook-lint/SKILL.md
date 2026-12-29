---
name: ansible-playbook-lint
description: Reviews Ansible playbooks for idempotency and safe defaults.
---

# Ansible playbook lint

Prefer declarative modules over shell tasks, and make every task safe to run repeatedly.

## Workflow

1. Replace command and shell tasks with purpose-built modules where available.
2. Add changed_when and failed_when only with documented rationale.
3. Run ansible-lint and syntax check before execution.
4. Use check mode on a staging inventory to preview changes.

```bash
ansible-playbook --syntax-check site.yml
ansible-lint site.yml
ansible-playbook -i inventories/staging --check --diff site.yml
```

## Notes

Tasks that download remote artifacts should pin a checksum and avoid running as an unprivileged become user against system paths.
