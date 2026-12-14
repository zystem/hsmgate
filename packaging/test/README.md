# Tests of the packages

Install the deb, the rpm or the AppImage in a clean container and check what the package promises: the account and the directories, the quick setup, the service as its own user, a client sealing and opening a text, what removal keeps.

```bash
python3 packaging/test/run.py deb debian:13 auto     # the files of the packages are in dist/
```

| Command | What it tests |
|---|---|
| `run.py deb IMAGE plain\|auto` | the deb on `debian:12`, `debian:13`, `ubuntu:24.04`: not configured / configured by itself |
| `run.py wizard debian:13` | the deb with somebody at a terminal: the quick setup starts by itself and its keys are pressed |
| `run.py card debian:13` | the card path of the quick setup, on SoftHSM2 |
| `run.py rpm fedora:latest plain\|auto` | the rpm |
| `run.py appimage IMAGE` | the AppImage as an ordinary user, no FUSE |

Options: `--dist DIR` (default `dist`), `--results DIR` (default `results`).

- `run.py` builds the image from `Dockerfile.deb` or `Dockerfile.rpm` (the base image and Python; the tests need nothing else of ours) and runs `test_*.py` in it.
- Each run writes its result as JUnit XML to the results directory; `check_junit.py` reads it again and fails on a missing, empty or failed file. The exit status is the verdict as well.
- A test can run without a container on a machine that has Python: `python3 packaging/test/test_rpm.py auto --dist DIR --junit FILE` (as root; it installs the package, so use a machine kept for it and clean it afterwards: the package, the accounts `hsmgate` and `tester`, `/etc/hsmgate`, `/var/log/hsmgate`).
- No shell is used: every program is started with an argument list, files and processes are looked at with Python itself.
