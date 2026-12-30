"""Repeat the joint Ethernet and WinHTTP trial on the RC17 master and its own copy of Windows."""
import rc12_trial as trial
from rc17_media import PRIVATE, LAB
from rc17_readback import LAB as CHECKED

if __name__ == "__main__":
    trial.require(LAB == CHECKED, "unexpected lab")
    trial.LAB = trial.storage.LAB = CHECKED
    trial.DISK = CHECKED / "Work.vhdx"
    trial.EDITION, trial.TAG = PRIVATE, "L"
    trial.main()
