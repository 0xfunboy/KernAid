"""Copy only the locked Debian kernel's FAT drivers into the existing RAM image."""
from io import BytesIO
from pathlib import Path
import lzma
from elftools.elf.elffile import ELFFile
import build

def add(files):
    package, = [name for name in build.LOCK if name.startswith("linux-image-")]
    src=build.fetch(build.REPO/"target/core-cache",package)
    names=("nls_cp437","nls_iso8859_1","fat","vfat")
    order=[]
    modules={}
    with build.payload(src) as archive:
        for item in archive:
            if not item.name.endswith(".ko.xz"):
                continue
            name=Path(item.name).name[:-6].replace("-","_")
            if name in names:
                modules[name]=lzma.decompress(archive.extractfile(item).read())
    for name in names:
        blob=modules[name]
        section=ELFFile(BytesIO(blob)).get_section_by_name(".modinfo").data()
        for line in section.split(b"\0"):
            if line.startswith(b"depends="):
                for dep in line[8:].decode().split(","):
                    if dep and dep not in order:
                        raise ValueError(f"{name} missing {dep}")
        files[f"modules/{name}.ko"]=blob
        order.append(name)
        files["modules/storage"]+=f"/modules/{name}.ko\n".encode("ascii")
