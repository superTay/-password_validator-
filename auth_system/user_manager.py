   
import json
import bcrypt
import datetime
from functools import wraps
from auth_system.user_model import User
from auth_system.password_validator import PasswordValidator, PasswordWeakError
from auth_system.utils import log_call
from auth_system.exceptions import UserAlreadyExistsError, UserNotFoundError, IncorrectPasswordError, AccountLockedError


class UserManager:
    """
    Manages user registration, authentication, security features like
    login attempt tracking, and persistence to a JSON file.
    """
    def __init__(self, file_path="users.json"):
        self.file_path = file_path
        self.users = self.load_users()
        self.login_attempts = {}
        self.locked_users = {}

    def load_users(self):
        # This method remains the same
        try:
            with open(self.file_path, "r") as f:
                users_data = json.load(f)
            return [User(u["username"], u["password"]) for u in users_data]
        except FileNotFoundError:
            return []

    def save_users(self):
        # This method remains the same
        users_data = [{"username": u.username, "password": u.password} for u in self.users]
        with open(self.file_path, "w") as f:
            json.dump(users_data, f, indent=4)

    @log_call
    def user_exists(self, username: str) -> bool:
        # This method remains the same
        return any(u.username == username for u in self.users)

    @log_call
    def sign_up(self, username: str, password: str):
        """
        Registers a new user by hashing and storing their password.

        It validates the username for uniqueness and the password for strength
        before hashing the password with bcrypt and saving the new user.

        Args:
            username (str): The unique identifier for the new user.
            password (str): The user's plain-text password to be hashed.

        Raises:
            UserAlreadyExistsError: If the username is already taken.
            PasswordWeakError: If the password does not meet security requirements.
        """
        if self.user_exists(username):
            raise UserAlreadyExistsError(f"The user '{username}' already exists.")

        PasswordValidator.validate(password)

        # Hash the password using bcrypt before storing it
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        new_user = User(username, hashed_password)
        self.users.append(new_user)
        self.save_users()

    @log_call
    def sign_in(self, username: str, password: str):
        """
        Authenticates a user by checking the provided password against the stored hash.

        It first checks if the account is temporarily locked. If not, it verifies
        the password. Failed attempts are tracked to enforce account locking.

        Args:
            username (str): The user's username.
            password (str): The plain-text password provided for login.

        Returns:
            User: The authenticated User object on success.

        Raises:
            AccountLockedError: If the account is locked due to too many failed attempts.
            UserNotFoundError: If the username does not exist.
            IncorrectPasswordError: If the password does not match the stored hash.
        """
        if username in self.locked_users:
            lock_time = self.locked_users[username]
            if datetime.datetime.now() < lock_time:
                remaining_time = (lock_time - datetime.datetime.now()).seconds
                raise AccountLockedError(f"Account for '{username}' is locked. Please try again in {remaining_time} seconds.")
            else:
                # Unlock the user if the lock period has expired
                del self.locked_users[username]
                if username in self.login_attempts:
                    del self.login_attempts[username]

        for user in self.users:
            if user.username == username:
                # Check the provided password against the stored hash
                if bcrypt.checkpw(password.encode('utf-8'), user.password.encode('utf-8')):
                    # On successful login, reset the failed attempts counter
                    if username in self.login_attempts:
                        del self.login_attempts[username]
                    return user
                else:
                    # On failure, increment the attempts counter and check for lock
                    self.login_attempts[username] = self.login_attempts.get(username, 0) + 1
                    attempts = self.login_attempts[username]
                    
                    if attempts >= 3:
                        # Lock the account for 1 minute
                        self.locked_users[username] = datetime.datetime.now() + datetime.timedelta(minutes=1)
                        raise AccountLockedError(f"Account for '{username}' is now locked due to too many failed attempts.")
                    
                    raise IncorrectPasswordError(f"Incorrect Password. {3 - attempts} attempts remaining.")
        
        raise UserNotFoundError("User Not Found.")

