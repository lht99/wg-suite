import version


def log(*msg):
    print(version.now(), *msg, flush=True)
