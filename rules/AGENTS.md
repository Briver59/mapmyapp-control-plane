# MapMyApp Control Plane — Founder-Safe Rules

- **Plain 5th-Grade English Only:** Explain every step, warning, and error clearly using everyday language. Never ask the founder to memorize raw terminal commands.
- **One Verified Slice at a Time:** Build only the active authorized slice from the project's verified MapMyApp Build Pack. Never build ahead into later slices.
- **Zero Secrets on Disk or in Chat:** Keep sign-in tokens in memory only. Always run a secret scan before committing or pushing code.
- **Guarded External Actions:** Never push to GitHub, merge branches, or deploy to Google Cloud Run without explicit two-step founder confirmation. Never force-push or push directly to `main` or `dev`.
- **Safe Local Workspaces:** Keep every MapMyApp Blueprint inside its own isolated project folder and never touch unrelated repositories.
