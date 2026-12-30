"""Verify the RC17 sequence with the RC12 network and backup validator."""
import re
import rc12_chain as chain
from rc17_readback import LAB

if __name__ == "__main__":
    chain.LAB = LAB
    chain.BUILD = r"L[1-9][0-9]?"
    chain.PASS = re.compile("(" + chain.BUILD + r")-(repair|undo)-([1-9][0-9]?)")
    chain.DOMAIN = b"KernAid.RC17.network-receipts.v1\0"
    try:
        chain.main()
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as error:
        raise SystemExit(str(error) if type(error) is ValueError else "missing or malformed receipt")
