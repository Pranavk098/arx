---
name: deploy-to-vercel
description: Deploy applications and websites to Vercel. Use when the user requests deployment actions like "deploy my app", "deploy and give me the link", "push this live", or "create a preview deployment". Preview by default; production, temporary public deployments and account changes need explicit confirmation.
metadata:
  author: vercel
  version: "4.0.0"
---

# Deploy to Vercel (OP-4 least-privilege scoped)

Hardened from `vercel-labs/agent-skills` `skills/deploy-to-vercel`. The goal is unchanged: get the user a working deployment and, over time, a linked project with git-push deploys. What changed: a confirmation gate in front of every action that publishes code where the user did not ask for it, or that changes their account.

## Safety contract (overrides everything below)

1. **Preview only by default.** `vercel deploy [path] -y --no-wait` (preview) is allowed when the user asked to deploy.
2. **Confirmation gate.** Stop, show the exact command, and wait for an explicit "yes" in this conversation before any of: `--prod`, `--temporary`, `vercel promote`, `vercel rollback`, `vercel remove`, `vercel env rm`, `vercel alias set`, `vercel domains`, `vercel link`, `vercel login`, `git push` to a production branch.
3. **No unauthenticated public fallback without consent.** A temporary deployment uploads the source to a public URL with no account. If the CLI is not logged in, explain the two options in full sentences (log in, or a temporary public deployment) and let the user choose.
4. **Pinned CLI.** Use the installed `vercel` binary. Do not download a CLI at run time.

## Step 1: Detect state (read-only, always allowed)

```bash
vercel whoami
git remote get-url origin
```

Also check for `.vercel/project.json` or `.vercel/repo.json`. Do not run `vercel link`, `vercel ls` or `vercel project inspect` in an unlinked directory: they prompt or link as a side effect.

## Step 2: Deploy

- **Linked + git remote:** ask before committing or pushing; the push triggers the deployment.
- **Linked + no remote:** `vercel deploy [path] -y --no-wait`, then `vercel inspect <deployment-url>`.
- **Not linked + authenticated:** present the team slugs from `vercel teams list --format json` and ask which team. Linking is under the confirmation gate.
- **Not authenticated:** see rule 3. Do not start a login or a temporary deployment on your own.

## Output

Always show the user the deployment URL, or the exact command you are waiting to run and why.
