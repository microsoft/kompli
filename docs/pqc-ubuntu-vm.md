# Test the PQC benchmarks in an Ubuntu 24.04 VM

Build kompli from source and run both [PQC profiles](cli.md#post-quantum-cryptography-pqc)
in a disposable VM. The audit prints results in the terminal and does not
change the guest's cryptographic configuration.

## 1. Start the VM on the host

Already have an Ubuntu 24.04 VM? Use `multipass list` and `multipass shell <name>`
instead of launching another one. Substitute that name in the host commands below.

On an Ubuntu host with KVM, [Multipass](https://canonical.com/multipass/docs/latest/how-to-guides/install-multipass/)
uses QEMU. Skip the first command if Multipass is installed. On Windows,
install Multipass for Windows and run the last two commands in PowerShell.

```bash
sudo snap install multipass
multipass launch 24.04 --name kompli-pqc --cpus 4 --memory 8G --disk 30G
multipass shell kompli-pqc
```

## 2. Build and install inside the VM

Run this block in **Bash inside Ubuntu**. It builds `main` by default. To test
a branch before merge, first set `KOMPLI_BRANCH` to the branch name from the
pull request in the same guest shell. Use only a branch you trust.

Ubuntu 24.04's packaged CMake is too old for this build. The virtual environment
keeps the required version separate from the system tools.

```bash
(
  set -e
  sudo apt-get update --error-on=any
  sudo apt-get install -y build-essential git curl tar zip unzip file pkg-config \
    ninja-build libssl-dev python3-venv

  git clone --recurse-submodules --branch "${KOMPLI_BRANCH:-main}" https://github.com/microsoft/kompli.git
  cd kompli
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install cmake==4.4.2
  cmake -S src -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DVCPKG_ROOT_DIR="$PWD/shared-vcpkg" \
    -DBUILD_TESTS=OFF -DBUILD_ADAPTERS=OFF -DBUILD_TELEMETRY=OFF
  cmake --build build --parallel 4
  sudo "$VIRTUAL_ENV/bin/cmake" --install build
)
```

The first build downloads dependencies. If `apt-get update` times out, check
the guest's default route (`ip -4 route`) and access to the Ubuntu mirrors
before retrying. Multipass provides networking without `--bridged`. If APT
updates successfully but cannot find `ninja-build` or `python3-venv`, check
that Ubuntu's `universe` repository is enabled.

## 3. Run both audits inside the VM

The CLI needs a root-owned plan on disk. This creates one for both Ubuntu
profiles and sends the results straight to the terminal:

```bash
set -o pipefail
sudo kompli plan --pin=exact -o /etc/kompli/plans/pqc.json \
  /etc/kompli/definitions/pqc-{transition,readiness}-ubuntu-24.04.benchmark.json &&
sudo kompli run /etc/kompli/plans/pqc.json | kompli render -f compact-list
```

Expect **33 rule results**: 29 transition checks and 4 readiness checks.
`PQC.REVIEW.01` and `PQC.REVIEW.02` report `NonCompliant` until you supply
[owner evidence](cli.md#owner-evidence-and-result-handling). Absent services
such as nginx or strongSwan can report `NotApplicable`. A successful command
means the audit ran, not that every rule passed.

Repeat just the `run` pipeline to retest, or show the evidence for each rule:

```bash
sudo kompli run /etc/kompli/plans/pqc.json | kompli render -f nested-list
```

Regenerate the plan after updating the installed profiles.

## 4. Stop and resume on the host

Type `exit` to leave the guest, then run `multipass stop kompli-pqc` on the
host. To return later, run `multipass shell kompli-pqc`. Multipass starts
the stopped VM with the installation and plan intact.
