"""An operator-specific, one-time provider trial is not part of the release."""


def validate(packet):
    return False


def execute(context):
    raise ValueError("PRIVATE_TRIAL_NOT_AVAILABLE")
