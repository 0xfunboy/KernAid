"""Assemble the private answer DVD in memory for the fresh KernAid-LAB install only."""
import base64
import hashlib
from io import BytesIO
from pathlib import Path
import stat
import sys
import xml.etree.ElementTree as ET

import pycdlib

LAB = Path(r"D:\ailab")
PREVIOUS = LAB / "TestData/KernAid-0.2.0/WinInstall"
ANSWER = PREVIOUS / "Answers/Autounattend.xml"
LICENSE = PREVIOUS / "license.rtf"
ISO = LAB / "ISO/26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_it-it.iso"
PIN = "768bbee59cdab88a552fed6fb8cf13e6eb0be91884460838d947841a247303cc"
TEMPLATE = "699f945fa30347fe1be39ccda6f0281a718a0b08d2e49287c824c94cd35d8714"
ACCEPTED = "2915cada9674111b004f38cbf2489733781b66564bf4214251f361e6ad2479f2"
NS = "urn:schemas-microsoft-com:unattend"
WCM = "http://schemas.microsoft.com/WMIConfig/2002/State"


def require(ok):
    if not ok:
        raise ValueError("unexpected setup input")


def checked(p):
    for folder in p.parents:
        require(not folder.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    metadata = p.lstat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
            and not metadata.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    with p.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assemble(encoded):
    require(checked(ISO) == PIN and checked(ANSWER) == TEMPLATE and checked(LICENSE) == ACCEPTED)
    require(len(encoded) == 108 and base64.b64decode(encoded, validate=True).endswith("Password".encode("utf-16le")))
    # Reuse the exact template licensed for this guest and ISO. Keep its UEFI
    # EFI/MSR/Windows/Recovery layout for one empty 100 GiB disk, no wipe.
    raw = ANSWER.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == TEMPLATE)
    ET.register_namespace("", NS)
    ET.register_namespace("wcm", WCM)
    doc = ET.fromstring(raw)
    n = "{" + NS + "}"
    setup = doc.find(f"{n}settings[@pass='windowsPE']/{n}component[@name='Microsoft-Windows-Setup']")
    require(setup.findtext(f"{n}DiskConfiguration/{n}Disk/{n}WillWipeDisk") == "false"
            and setup.findtext(f".//{n}InstallTo/{n}DiskID") == "0"
            and setup.findtext(f".//{n}InstallTo/{n}PartitionID") == "3"
            and setup.findtext(f".//{n}InstallFrom/{n}MetaData/{n}Value") == "1"
            and setup.findtext(f".//{n}AcceptEula") == "true")
    spec = doc.find(f"{n}settings[@pass='specialize']")
    shell = spec.find(f"{n}component[@name='Microsoft-Windows-Shell-Setup']")
    shell.find(n + "ComputerName").text = "KERNAID-RC10"
    driver = ET.SubElement(spec, n + "component", dict(shell.attrib, name="Microsoft-Windows-SecureStartup-FilterDriver"))
    ET.SubElement(driver, n + "PreventDeviceEncryption").text = "true"
    oobe = doc.find(f"{n}settings[@pass='oobeSystem']/{n}component[@name='Microsoft-Windows-Shell-Setup']")
    settings = oobe.find(n + "OOBE")
    for option in ("HideOnlineAccountScreens", "HideWirelessSetupInOOBE"):
        ET.SubElement(settings, n + option).text = "true"
    ET.SubElement(settings, n + "ProtectYourPC").text = "3"
    accounts = ET.SubElement(ET.SubElement(oobe, n + "UserAccounts"), n + "LocalAccounts")
    user = ET.SubElement(accounts, n + "LocalAccount", {"{" + WCM + "}action": "add"})
    pw = ET.SubElement(user, n + "Password")
    ET.SubElement(pw, n + "Value").text = encoded
    ET.SubElement(pw, n + "PlainText").text = "false"
    ET.SubElement(user, n + "DisplayName").text = "AiAgent"
    ET.SubElement(user, n + "Group").text = "Administrators"
    ET.SubElement(user, n + "Name").text = "AiAgent"
    require(all(doc.find(f".//{n}{name}") is None for name in
                ("AutoLogon", "RunSynchronous", "FirstLogonCommands", "ProductKey", "SkipMachineOOBE")))
    ET.indent(doc, space="  ")
    return ET.tostring(doc, encoding="utf-8", xml_declaration=True)


def media_target(args):
    if args == ["--rc24"]:
        return LAB / "TestData/KernAid/Banco/Setup/KernAid-RC24-Setup.iso", "KERNAID_RC24"
    require(args in ([], ["--rc21"]))
    revision = "RC21" if args else "RC10"
    root = LAB / f"KernAid-{revision}-Lab" / "Setup"
    return root / f"KernAid-{revision}-Setup.iso", f"KERNAID_{revision}"


def main():
    dest, label = media_target(sys.argv[1:])
    require(Path.cwd() == dest.parent)
    source = sys.stdin.buffer.read(109)
    content = assemble(source.decode("ascii"))
    image = pycdlib.PyCdlib()
    image.new(interchange_level=3, joliet=3, vol_ident=label)
    image.add_fp(BytesIO(content), len(content), iso_path="/AUTOUNATTEND.XML;1",
                 joliet_path="/Autounattend.xml")
    data = BytesIO()
    image.write_fp(data)
    image.close()
    data.seek(0)
    verify = pycdlib.PyCdlib()
    verify.open_fp(data)
    for fmt, name in (("iso_path", "/AUTOUNATTEND.XML;1"), ("joliet_path", "/Autounattend.xml")):
        out = BytesIO()
        verify.get_file_from_iso_fp(out, **{fmt: name})
        require(out.getvalue() == content)
    result = data.getvalue()
    verify.close()
    with dest.open("xb") as target:
        target.write(result)
    digest = checked(dest)
    require(digest == hashlib.sha256(result).hexdigest())
    print(digest)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Private setup assembly failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
