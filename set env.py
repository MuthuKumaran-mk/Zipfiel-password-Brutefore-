import subprocess
command=["ls"],["mkdir"]
for cmd in command:
    subprocess.run(cmd)
