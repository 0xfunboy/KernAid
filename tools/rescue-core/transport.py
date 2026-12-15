"""HTTPS runtime data for Rescue Core, exclusively from the locked Debian inputs."""

import ssl
from pathlib import PurePosixPath


def add_transport(files, inputs):
    """Complete the curl ELF closure collected by build.collect()."""
    from build import dependencies, payload

    if "usr/bin/curl" not in files:
        raise ValueError("curl missing from Rescue Core programs")

    # glibc can load name-service modules by name instead of DT_NEEDED.
    # Only use a local hosts file and DNS supplied by the live network.
    nss = {"libnss_files.so.2", "libnss_dns.so.2"}
    with payload(inputs["libc6"]) as archive:
        for item in archive:
            path = PurePosixPath(item.name)
            if (item.isfile() and path.parent.as_posix() == "usr/lib/x86_64-linux-gnu"
                    and path.name in nss):
                files["lib/" + path.name] = archive.extractfile(item).read()
    for name in nss:
        if "lib/" + name not in files:
            raise ValueError("missing resolver module: " + name)
        for library in dependencies(files["lib/" + name]):
            if "lib/" + library not in files and "lib64/" + library not in files:
                raise ValueError("missing resolver dependency: " + library)
    files["etc/nsswitch.conf"] = b"hosts: files dns\n"
    files["etc/hosts"] = b"127.0.0.1 localhost\n::1 localhost\n"

    # Do not import host trust stores, local additions or example certificates
    # under /usr/share/doc. Debian's update-ca-certificates orders roots by name.
    roots = {}
    with payload(inputs["ca-certificates"]) as archive:
        for item in archive:
            path = PurePosixPath(item.name)
            if (item.isfile() and path.parent.as_posix() == "usr/share/ca-certificates/mozilla"
                    and path.suffix == ".crt"):
                pem = archive.extractfile(item).read().strip()
                if path.name in roots or pem.count(b"-----BEGIN ") != 1:
                    raise ValueError("invalid Debian root: " + path.name)
                ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
                roots[path.name] = pem + b"\n"
    if not roots:
        raise ValueError("empty Debian trust store")
    bundle = b"".join(roots[name] for name in sorted(roots))
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=bundle.decode("ascii"))
    files["etc/ssl/certs/ca-certificates.crt"] = bundle
