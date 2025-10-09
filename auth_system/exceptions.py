

# auth_system/exceptions.py

# 1. Define la clase base que hereda de Exception
class AuthError(Exception):
    """Clase base para otras excepciones de autenticación."""
    pass

# 2. Haz que todas tus otras excepciones hereden de AuthError
class PasswordWeakError(AuthError):
    """Raised when the password does not meet security requirements."""
    pass

class UserAlreadyExistsError(AuthError):
    """Raised when trying to register a username that already exists."""
    pass

class UserNotFoundError(AuthError):
    """Raised when the username does not exist during sign in."""
    pass

class IncorrectPasswordError(AuthError):
    """Raised when password check fails."""
    pass

class AccountLockedError(AuthError):
    """Raised when an account is temporarily locked."""
    pass
