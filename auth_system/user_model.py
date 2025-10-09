
class User:
    """
    Represents a system user with a username and password.

    This class encapsulates the basic attributes of a user and provides 
    a simple interface to access user information. Password validation 
    is expected to be handled externally before instantiation.

    Attributes:
        username (str): The unique identifier for the user.
        password (str): The user's password stored as a string.

    Methods:
        __str__: Returns a string representation of the user, displaying the username.
    """
    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password

    def __str__(self):
        return f"User(username={self.username})"