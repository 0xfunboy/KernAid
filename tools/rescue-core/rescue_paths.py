"""Fixed host paths. Do not select a lab disk or release from untrusted input."""
from pathlib import Path

AILAB = Path("D:/ailab")
DATA = AILAB / "TestData/KernAid"
LINUX = DATA / "Linux"
WINPE = DATA / "WinPE"
RC23_LAB = DATA / "Laboratorio"
RC24_LAB = DATA / "Banco"
RC23_RELEASE = AILAB / "KernAid/Chiavetta"
