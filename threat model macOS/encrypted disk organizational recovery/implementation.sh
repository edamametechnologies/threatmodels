#!/bin/bash

# Without FileVault no recovery key opens the disk.
case "$(fdesetup isactive 2>/dev/null)" in *false*) exit 0 ;; esac

# The answer decides, not a message fdesetup writes to stderr beside it.
case "$(fdesetup hasinstitutionalrecoverykey 2>/dev/null)" in
  *true*) echo "true" ;;
  *false*) ;;
  *)
    echo "check could not tell: fdesetup gives no answer: $(fdesetup hasinstitutionalrecoverykey 2>&1 | head -n 1)" >&2
    exit 1
    ;;
esac
