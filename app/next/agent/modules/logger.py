"""Where the messages of the agent go. The program that runs it decides; without one they are dropped.

Modules keep the name `log` from the moment they are imported, so it always asks for the present receiver.
Nothing is written beside the program: its folder is read-only in the container.
"""
_receiver = None


def use(receiver):
    """`receiver(event, data, level)` gets every message from now on."""
    global _receiver
    _receiver = receiver


def set_debug(enabled):
    """Debug messages are never shown: they hold whole requests."""


def log(event, data=None, level="info"):
    if _receiver is not None and level != "debug":
        _receiver(event, data, level)
