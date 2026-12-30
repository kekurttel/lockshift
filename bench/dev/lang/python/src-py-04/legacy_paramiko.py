import paramiko


def make_ssh_dsa_key():
    return paramiko.DSSKey.generate(1024)
