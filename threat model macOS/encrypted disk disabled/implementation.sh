#!/bin/bash

# The disk of a virtual machine is the host's to encrypt.
system_profiler SPHardwareDataType 2>/dev/null | grep -q 'Virtual' && exit 0

# The answer decides, not a message fdesetup writes to stderr beside it.
case "$(fdesetup isactive 2>/dev/null)" in
  *false*) echo "false" ;;
  *true*) ;;
  *)
    echo "check could not tell: fdesetup gives no answer: $(fdesetup isactive 2>&1 | head -n 1)" >&2
    exit 1
    ;;
esac
