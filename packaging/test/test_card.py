"""The card path of the quick setup, on SoftHSM2 (a software token that speaks PKCS#11): the deb, a token with a key pair made by pkcs11-tool,
`hsmgate-setup -auto -mode card`, the service as its own user with the PIN read from a file, and a client sealing and opening a text with the key
that stays on the "card".

usage (from the repository): python3 packaging/test/run.py card debian:13
"""
import glob
import os
import re
import shutil
import subprocess

import pkgtest
from pkgtest import has_line, read, roundtrip, serve_as

TOKENS = "/var/lib/hsm-test"
CONF = TOKENS + "/softhsm2.conf"


def chown_tree(path, user, group):
    shutil.chown(path, user, group)
    for root, dirs, files in os.walk(path):
        for n in dirs + files:
            shutil.chown(os.path.join(root, n), user, group)


def body(run, args):
    debs = sorted(glob.glob(os.path.join(args.dist, "hsmgate_*.deb")))
    if not debs:
        raise SystemExit("no hsmgate_*.deb in " + args.dist)
    apt_env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    subprocess.run(["apt-get", "update", "-qq"], env=apt_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    run.command("apt-get install", ["apt-get", "install", "-y", "-qq", "softhsm2", "opensc", debs[0]], env=apt_env, log="/tmp/i.log")
    modules = [m for m in ("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so") if os.path.exists(m)]
    run.check("a SoftHSM2 module is installed", bool(modules))
    module = modules[0]

    os.makedirs(TOKENS + "/tokens", exist_ok=True)
    pkgtest.write(CONF, "directories.tokendir = %s/tokens\nobjectstore.backend = file\n" % TOKENS)
    env = dict(os.environ, SOFTHSM2_CONF=CONF)
    run.command("softhsm2-util --init-token", ["softhsm2-util", "--init-token", "--free", "--label", "cardtest", "--so-pin", "87654321", "--pin", "123456"], env=env)
    run.command("pkcs11-tool --keypairgen", ["pkcs11-tool", "--module", module, "--token-label", "cardtest", "--login", "--pin", "123456",
                                             "--keypairgen", "--key-type", "EC:prime256v1", "--id", "01", "--label", "master", "--usage-derive"], env=env)
    chown_tree(TOKENS, "hsmgate", "hsmgate")
    pkgtest.write("/etc/hsmgate/pin", "123456")
    shutil.chown("/etc/hsmgate/pin", "hsmgate", "hsmgate")
    os.chmod("/etc/hsmgate/pin", 0o400)
    run.ok("a token with a key pair is on the 'card'")

    listing = run.command("pkcs11-tool -L", ["pkcs11-tool", "--module", module, "-L"], env=env)
    serial = ""
    in_token = False
    for line in listing.splitlines():
        if re.search(r"token label\s*:\s*cardtest", line):
            in_token = True
        m = re.search(r"serial num\s*:\s*(\S+)", line)
        if in_token and m:
            serial = m.group(1)
            break
    run.check("the token has a serial number", bool(serial), listing)

    run.command("hsmgate-setup -auto -mode card", ["hsmgate-setup", "-auto", "-mode", "card", "-module", module, "-token-label", "cardtest", "-token-serial", serial,
                                                    "-card-key-id", "01", "-pin-file", "/etc/hsmgate/pin", "-key", "orders", "-client", "shop"], env=env, log="/tmp/b.log")
    cfg = "/etc/hsmgate/hsmgate.yaml"
    run.check("the configuration names the card and the key pair",
              has_line(cfg, r"type: pkcs11") and has_line(cfg, r"token_label: cardtest"), read(cfg))
    run.check("no key file was made (the key stays on the card)", not glob.glob("/etc/hsmgate/soft-*.hex"))
    run.check("the setup did not open the card (a card is checked by the service, not by the setup)",
              "hsmgate check: the configuration is good" not in read("/tmp/b.log"))

    # the service opens the card with the PIN file, as its own user
    svc = serve_as(run, cfg, "hsmgate", env=env)
    try:
        # a text sealed and opened below needs one ECDH on the card, so the round trip is the proof that the card was opened with the PIN file
        roundtrip(run, "/tmp/b.log")
    finally:
        svc.stop()


if __name__ == "__main__":
    pkgtest.main("card", body)
