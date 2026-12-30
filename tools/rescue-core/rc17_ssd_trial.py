"""Run the RC16 read-only SATA and NVMe controls with the RC17 L3 masters."""
import rc16_ssd_trial as trial
import rc17_media

if __name__ == "__main__":
    trial.LAB, trial.MEDIA = rc17_media.LAB, rc17_media.PRIVATE
    trial.BUILD, trial.OUTPUT = "L3", "KernAid-RC17"
    trial.PIN = "171305b1be93be3e1bf48b09b6a766bb4f45e141c00a29650b8d58e27feccda5"
    trial.KEYLESS_PIN = "0e5cc65fe8acece4f52fd8d627bf1cfe2a1b92de5f796b5ff6858c901510a6b0"
    trial.main()
