def drop_expired(sessions, now):
    for key, session in sessions.items():
        if session.expires < now:
            del sessions[key]
