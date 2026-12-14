from simplwin_scenario.field import FieldConfig, FieldSessions

_SESSIONS = FieldSessions()


def configuration() -> FieldConfig:
    return FieldConfig.from_environment()


def sessions() -> FieldSessions:
    return _SESSIONS
