import subprocess

command = input("Command: ")
subprocess.run(command, shell=True, check=False)
