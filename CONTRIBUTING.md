# Contributing

Start with `python -I -S -B demo.py` on Python 3.10+. To reproduce the platform suite follow [Terminal checks](.github/workflows/tests.yml). The portable backend installs packages into .runtime. Use disposable projects.

Useful first contributions include a synthetic example of a legitimate request being rejected, documentation corrections for your OS or a client compatibility report.

For code changes add a regression test, run the affected unittest module and the demo, then describe the results and limitations in your pull request. For policy changes cover both allow and deny decisions. Keep privileged network tests off personal machines.

For sensitive reports use the repository's Security tab if private reporting is available. Otherwise request a private channel in an issue without technical details. Keep credentials, logs and vulnerability details out of public issues.
