#!/usr/bin/env python3
"""
What is actually enforced on this machine, and what is only convention.

The question this project exists to answer is "can data reach the model
provider", and the honest answer depends on things no diagram shows: whether
the vault really runs as another user, whether the browser really has no route
out, whether the ledger's anchor is anywhere an attacker cannot reach. Those
differ per deployment, they drift, and every one of them reads as "done" in a
design document.

So each control is reported as one of three things, and the vocabulary is
deliberate:

  ENFORCED      the kernel or the filesystem stops it. Not us.
  CONVENTIONAL  it holds because our code is correct and nothing is in the way
                of a bug or a determined local process
  ABSENT        not in force here at all

A CONVENTIONAL control is not worthless -- most of this system's value is in
code that is careful about one thing at a time. But a deployment that calls it
ENFORCED is lying to itself, and this file exists so that the lie has to be
told out loud.

    ./posture.py          with the stack running
"""
import json, os, socket, stat, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
RUN = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
LOGS = os.path.join(ROOT, "logs")

rows = []


def row(control, level, detail):
    rows.append((control, level, detail))


def gwl(cmd):
    try:
        return subprocess.run([os.path.join(ROOT, "gwl"), cmd], cwd=ROOT,
                              capture_output=True, text=True,
                              timeout=60).stdout.strip()
    except Exception as e:
        return f"(unreachable: {type(e).__name__})"


# Filesystems that do not carry unix permissions at all. On one of these every
# mode reads 0777 and every ownership claim is decoration -- which this machine
# demonstrates: the repository lives on an NTFS volume, so the first version of
# this report cheerfully called the ledger key "not readable by others" on the
# strength of a mode that cannot be set.
NO_PERMS = {"fuseblk", "ntfs", "ntfs3", "vfat", "exfat", "msdos", "9p",
            "cifs", "smbfs"}


def fstype(path):
    best, kind = "", ""
    try:
        for line in open("/proc/mounts"):
            parts = line.split()
            if len(parts) > 2 and path.startswith(parts[1]) and len(parts[1]) > len(best):
                best, kind = parts[1], parts[2]
    except OSError:
        pass
    return kind


PERMS_ENFORCED = fstype(ROOT) not in NO_PERMS


def mode(path):
    try:
        return stat.filemode(os.stat(path).st_mode)
    except OSError:
        return "missing"


def pid_of(sock):
    try:
        return int(open(sock + ".pid").read().strip())
    except Exception:
        return None


def uid_of(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("Uid:"):
                return int(line.split()[1])
    except OSError:
        return None


def main():
    me = os.getuid()

    # ---- the disclosure mode ----
    import config as C
    row("disclosure mode", "CONVENTIONAL" if C.STRICT else "ABSENT",
        (f"strict: a value is re-pseudonymised every snapshot, so nothing "
         f"links across pages; k-anonymity floor {C.K_ANON}; ordinals off"
         if C.STRICT else
         "relaxed: a value keeps one pseudonym all session, so equality, "
         "frequency and co-occurrence cross even though no string does. Set "
         "GW_MODE=strict for data where linkage itself is the risk."))

    # ---- the site's own wishes ----
    row("robots.txt is honoured",
        "CONVENTIONAL" if C.ROBOTS else "ABSENT",
        ("navigation is refused where the site disallows it for automated "
         "clients, including rules written for AI clients by name; the "
         "gateway decides, so the model cannot talk its way past it"
         if C.ROBOTS else
         "robots=0: the model may navigate anywhere on the configured origin"))

    # ---- the verifier ----
    v = gwl("__verify")
    alive = v.startswith("{")
    row("independent verifier runs and is asked",
        "ENFORCED" if alive else "ABSENT",
        "separate process; the encoder fails closed without it"
        if alive else "not answering -- nothing can be emitted")
    row("verifier's whitelist comes from the vault",
        "CONVENTIONAL" if alive else "ABSENT",
        "no caller-supplied whitelist (asserted by verifyd_test); same uid, so "
        "a local process with this uid could still impersonate the vault")

    # ---- the vault ----
    vs = os.path.join(RUN, "privacy-vault.sock")
    vpid = pid_of(vs)
    vuid = uid_of(vpid) if vpid else None
    if vpid and vuid is not None and vuid != me:
        row("vault is a separate privilege domain", "ENFORCED",
            f"pid {vpid} runs as uid {vuid}, not {me}")
    elif vpid:
        row("vault is a separate privilege domain", "CONVENTIONAL",
            f"pid {vpid} runs as the same uid ({me}): a separate address space "
            f"and a narrow API, not a privilege boundary. Set VAULT_UID.")
    else:
        row("vault is a separate privilege domain", "ABSENT", "no vault running")
    row("pseudonym map is unreadable to the encoder",
        "ENFORCED" if (vuid is not None and vuid != me and PERMS_ENFORCED)
        else "ABSENT",
        f"logs/vault.json is {mode(os.path.join(LOGS, 'vault.json'))}: "
        + (f"anything running as uid {me} can read every real value"
           if PERMS_ENFORCED else
           f"on {fstype(ROOT)}, where permissions are not applied at all, so "
           f"this cannot be fixed by chmod -- move logs/ to a filesystem that "
           f"carries them"))
    row("credentials cannot be read by the encoder", "CONVENTIONAL",
        "the vault types them itself over its own DevTools connection and "
        "refuses to rehydrate a [SECRET_*]; same uid, so the file is readable")

    # ---- the ledger ----
    led = gwl("__ledger")
    row("audit log is append-only and chained",
        "CONVENTIONAL" if "intact" in led else "ABSENT",
        led.splitlines()[0] if led else "no ledger")
    row("audit log's anchor is out of reach", "ABSENT",
        "the head sits beside the ledger, so a local process with this uid can "
        "rewrite both. Copy logs/ledger.jsonl.head off the machine.")
    row("ledger key is not readable by others",
        "CONVENTIONAL" if PERMS_ENFORCED else "ABSENT",
        (f"{mode(os.path.join(LOGS, 'ledger.jsonl.key'))}, and readable by this "
         f"uid, which includes the encoder") if PERMS_ENFORCED else
        (f"this tree is on {fstype(ROOT)}, which carries no unix permissions: "
         f"the 0600 the code asks for is not applied and every file reads 0777"))

    # ---- the page's network ----
    eg = gwl("__egress")
    unix = os.path.join(RUN, "privacy-egress.sock")
    row("page's egress goes through the allowlist proxy", "CONVENTIONAL",
        (eg.splitlines()[0] if eg else "?")
        + " -- via --proxy-server, which is a request to the browser")
    ns_ok = subprocess.run("unshare --user --net true", shell=True,
                           capture_output=True).returncode == 0
    row("network namespace available for isolation",
        "ENFORCED" if ns_ok else "ABSENT",
        "./isolate.sh gives a command no route off this machine"
        if ns_ok else "unprivileged user namespaces are not permitted here")
    row("browser itself has no route except the proxy", "ABSENT",
        "snap Chromium refuses a nested user namespace (plan §3.25): the "
        "browser runs on the host network with a proxy setting. Use a non-snap "
        "Chromium, or a root-created veth, to make this ENFORCED.")
    row("egress proxy reachable from a namespace",
        "ENFORCED" if os.path.exists(unix) else "ABSENT",
        f"{unix} {mode(unix)}")

    # ---- the command surface ----
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(20)
        s.connect(os.path.join(RUN, "privacy-gw.sock"))
        s.sendall(b"__why")
        refused = b"local-only" in s.recv(200)
    except OSError:
        refused = False
    row("operator diagnostics unreachable from the model's socket",
        "ENFORCED" if refused else "ABSENT",
        "a separate 0600 socket, not a prefix" if refused
        else "the model's socket answered a __ command")

    # ---- approval authority ----
    row("only the vault can approve a page literal",
        "CONVENTIONAL" if PERMS_ENFORCED else "ABSENT",
        "no widening op exists at runtime (registry_test), but the operator's "
        f"approval file is {mode(os.path.join(LOGS, 'vocabulary.json'))}"
        + ("and writable by this uid, so the encoder could edit it and wait "
           "for a restart" if PERMS_ENFORCED else
           f" on {fstype(ROOT)}: with no permissions, file ownership cannot "
           f"carry the operator's authority here"))

    # ---- detectors ----
    import detectors as DT
    packs = sorted({d.pack for d in DT.DETECTORS})
    row("detector packs loaded", "CONVENTIONAL",
        f"{', '.join(packs)} ({len(DT.DETECTORS)} detectors) -- a deployment "
        f"that forgets its locale pack silently relies on the classifier")

    counts = {}
    print("posture of this deployment\n")
    if not PERMS_ENFORCED:
        print(f"  NOTE  {ROOT}\n        is on {fstype(ROOT)}, which carries no "
              f"unix permissions. Every file reads 0777\n        whatever the "
              f"code asks for, so no control here can rest on a file mode.\n")
    import textwrap
    for control, level, detail in rows:
        counts[level] = counts.get(level, 0) + 1
        print(f"  {level:13s} {control}")
        for line in textwrap.wrap(detail, 68):
            print(f"  {'':13s}   {line}")
        print()
    print("\n  " + "  ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    print("\n  The ENFORCED lines are the ones a reviewer can check without "
          "reading our code.\n  Everything else is a promise about the code, "
          "and the code has been wrong 20+ times\n  in this project's history "
          "-- that is what §3 is a list of.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
