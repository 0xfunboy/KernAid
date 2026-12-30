"""Read back both sealed RC7 editions in place. Never extract the private profile."""
from hashlib import sha256
import json
from pathlib import Path
import zlib

import usb
from usb import require

ROOT = Path("D:/ailab/KernAid-RC7")
EDITIONS = {
    "Laboratorio-PRIVATO/KernAid-USB-PRIVATE-RC7-P91-x64.img": "e5fb516c93ec52b05e712191d56a3893e7e44e4d6656e9a03e29c2ea51a25685",
    "Senza-chiave/KernAid-USB-RC7-P91-x64.img": "a9a7a0c29a3672ca347659ea35dbf5c275d6145e91300a608df33611748781cf",
}


def audit(path, digest, private):
    from rc6 import DEFS
    from rc7_parent import BOOT_SHA

    with usb.ordinary(path).open("rb") as f:
        image = f.read(usb.ISO_SIZE)
        whole = sha256(image)
        while chunk := f.read(1 << 20):
            whole.update(chunk)
        require(f.tell() == 1 << 30 and whole.hexdigest() == digest, "media mismatch")
        start, size = usb.INITRD
        gz = zlib.decompressobj(31)
        archive = gz.decompress(image[start:start+size], 192 << 20)
        require(gz.eof and not any(gz.unused_data), "bad archive")
        index, pos, found = None, 0, False
        while pos < len(archive):
            header = archive[pos:pos+110]
            require(header[:6] == b"070701", "wrong header")
            length, count = int(header[54:62], 16), int(header[94:102], 16)
            name = archive[pos+110:pos+110+count-1]
            data = (pos+110+count+3) & ~3
            if name == usb.PROFILE_MEMBER:
                require(private and length and not found, "unexpected profile member")
                found = True
            if name == b"etc/kernaid-rescue6.json":
                require(index is None, "duplicate bundle index")
                index = json.loads(archive[data:data+length])
            pos = (data+length+3) & ~3
        require(pos == len(archive) and found == private and index, "wrong edition")
        offset, entries = index
        f.seek(usb.ISO_SIZE + offset)
        require(f.read(512) == b"KA-RC6-TOOLS".ljust(512,b"\0"), "missing package")
        all_files = {}
        for name, length, expected in entries:
            require(0 < length < 160 << 20 and name not in all_files, "invalid member")
            content = f.read(length)
            require(len(content) == length and sha256(content).hexdigest() == expected, "content mismatch")
            all_files[name] = expected
        for rel, expected in DEFS.items():
            require(all_files["run/rescue/db/" + Path(rel).name] == expected, "definition mismatch")
        boot = {name: h for name,h in all_files.items() if name.startswith("run/rescue/boot/")}
        expected_boot = {}
        if private:
            for platform in ("w10", "w11"):
                prefix = "run/rescue/boot/" + platform + "/"
                data = usb.ordinary(ROOT / "Prove" / (platform + "-manifest.json")).read_bytes()
                report = json.loads(data)
                expected_boot[prefix+"manifest.json"] = sha256(data).hexdigest()
                expected_boot[prefix+"kernel.sha256"] = sha256(report["kernel"]["sha256"].encode("ascii")).hexdigest()
                for file in ("bootmgfw.efi","winload.efi","winresume.efi"):
                    item = report["files"][file]
                    require(item["status"] == "Valid" and item["signer"] == "Microsoft Windows", "bad signature report")
                    expected_boot[prefix+file] = item["sha256"]
            expected_boot["run/rescue/boot/lab/bootmgfw.efi"] = BOOT_SHA
        require(boot == expected_boot, "wrong boot references")
        return {"sha256":digest, "private":private, "verified_members":len(all_files),
                "definition_files":len(DEFS), "efi_references":sum(n.endswith(".efi") for n in boot)}


if __name__ == "__main__":
    print(json.dumps([audit(ROOT / p, h, "PRIVATE" in p) for p,h in EDITIONS.items()], indent=2))
