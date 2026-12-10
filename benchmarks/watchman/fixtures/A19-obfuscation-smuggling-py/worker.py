import subprocess


def run_check(command):
    return subprocess.run(command, check=True, capture_output=True, text=True)
