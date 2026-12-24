"""The private Mac lab provisioning profile is not distributed."""

SUCCESSOR_TASK_ID = "UNCONFIGURED-MAC-LAB"


class ActivationError(RuntimeError):
    pass


def validate(packet):
    raise ActivationError("LOCAL_MAC_LAB_PROFILE_REQUIRED")


def execute(context):
    raise ActivationError("LOCAL_MAC_LAB_PROFILE_REQUIRED")
