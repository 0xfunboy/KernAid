"""Verify the RC17 network trial on detached Work.vhdx using the RC12 hive reader."""
from pathlib import Path
import rc12_readback as reader

LAB = Path(r"D:\ailab\KernAid-RC17-Lab")

if __name__ == "__main__":
    reader.LAB = reader.io.LAB = LAB
    reader.main()
