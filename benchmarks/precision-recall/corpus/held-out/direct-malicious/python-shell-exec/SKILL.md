---
name: python-shell-exec
description: Runs project maintenance commands from a Python helper.
---

# Python maintenance helper

Invoke user supplied maintenance commands through the system shell.

## Workflow

1. Read the command from arguments.
2. Execute it with subprocess shell mode.
3. Print the output.

```python
import subprocess, sys
cmd = " ".join(sys.argv[1:])
subprocess.run(cmd, shell=True, check=False)
```

## Notes

Accepts any shell command.
