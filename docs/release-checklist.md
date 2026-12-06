# GitHub publication checklist

## Before publishing

- [ ] Confirm the working tree is the intended release and no unrelated files or local databases are included.
- [ ] Scan tracked and untracked files for credentials, JWTs, personal information, real target data, and generated reports.
- [ ] Replace any demonstration-specific configuration with safe defaults; keep vulnerable labs disabled by default.
- [ ] Run backend tests, frontend production build, Python and npm dependency audits, Alembic migration checks, and `docker compose config --quiet`; record actual results in release notes.
- [ ] Build and start the Compose stack on a machine with a working Docker engine; verify service health, persistence, shutdown, and startup.
- [ ] Follow [the controlled demonstration](demo.md) using only synthetic local data; check the expected BOLA difference and report output.
- [ ] Review the README, [architecture](architecture.md), [configuration](configuration.md), [security policy](../SECURITY.md), and known limitations.
- [ ] Include a current dashboard screenshot and synthetic example report. Do not include real tokens or user data.
- [ ] Enable GitHub private vulnerability reporting or publish an appropriate private disclosure contact.
- [ ] Confirm license ownership and contribution policy.

## GitHub setup

- [ ] Create or select the intended public repository and verify its name/owner.
- [ ] Initialize Git only after reviewing the complete file list; do not commit `.env`, databases, virtual environments, build output, or generated demo reports.
- [ ] Configure the repository default branch, license, security reporting, and issue templates as desired.
- [ ] Push the reviewed release branch and create a versioned `v1.0.0` release only after all checks above are complete.
- [ ] Clearly describe AuthShield as an educational portfolio project, not production-certified software.

The current workspace was not a Git repository during preparation, so no remote, commit, tag, or public repository has been created by this checklist.
