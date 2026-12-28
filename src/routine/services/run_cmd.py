import subprocess


def exec(command: str):
    subprocess.run(command.split(" "))
