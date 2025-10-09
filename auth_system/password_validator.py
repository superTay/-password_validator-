
from .exceptions import PasswordWeakError
from auth_system.utils import log_call


class PasswordValidator:
    """
    A utility class for validating the strength and security of user passwords.

    This class provides a static method to verify that a given password meets 
    specific security criteria, such as minimum length, inclusion of uppercase 
    letters, digits, and special characters. If the password does not satisfy 
    these requirements, a detailed exception is raised describing the unmet criteria.

    Usage:
        PasswordValidator.validate(password)

    Where:
        password (str): The password string to be validated.

    Raises:
        PasswordWeakError: If the password fails one or more security checks,
                           containing a message detailing the issues.
    """
    @staticmethod
    @log_call
    def validate(password: str):
        errors = []

        if len(password) < 8:
            errors.append("Password must be at least 8 characters long")
        if not any(c.isupper() for c in password):
            errors.append("Password must contain at least one uppercase letter")
        if not any(c.isdigit() for c in password):
            errors.append("Password must contain at least one number")
        if not any(c in "_#*@" for c in password):
            errors.append("Password must contain at least one special character: _ # * @")

        if errors:
            raise PasswordWeakError("\n".join(errors))

