
# Importing datetime library for log-decorator

import datetime
from functools import wraps
import json
import bcrypt


# log - decorator function

def log_call(func):
   @wraps(func)
   def wrapper(*args, **kwargs):
       print(f"Function name: {func.__name__}")# Function name
       fecha = datetime.datetime.now()
       print(f"[{fecha.strftime('%Y-%m-%d %H:%M:%S')}] Called function: {func.__name__}")
       print(f"Arguments: args={args}, kwargs={kwargs}")

       result = func(*args, **kwargs)  # Execute the original function
        
       print(f"Result: {result}\n")  # Log the returned result
       return result  # Return the result to maintain functionality

   return wrapper

# Custom exception classes
class PasswordWeakError(Exception):
    """Raised when the password does not meet security requirements."""
    pass

class UserAlreadyExistsError(Exception):
    """Raised when trying to register a username that already exists."""
    pass

class UserNotFoundError(Exception):
    """Raised when the username does not exist during sign in."""
    pass

class IncorrectPasswordError(Exception):
    """Raised when password check fails."""
    pass
class AccountLockedError(Exception):
    """Raised when an account is temporarily locked."""
    pass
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

class UserManager:
    """
    Manages user registration, authentication, and security features like
    login attempt tracking and account locking.
    """
    def __init__(self, file_path="users.json"):
        self.file_path = file_path
        self.users = self.load_users()
        self.login_attempts = {}  # Para contar intentos fallidos por usuario
        self.locked_users = {}    # Para almacenar usuarios bloqueados y cuándo expira el bloqueo

    # ... (load_users, save_users, user_exists, sign_up no cambian) ...
    def load_users(self):
        try:
            with open(self.file_path, "r") as f:
                users_data = json.load(f)
            return [User(u["username"], u["password"]) for u in users_data]
        except FileNotFoundError:
            return []

    def save_users(self):
        users_data = [{"username": u.username, "password": u.password} for u in self.users]
        with open(self.file_path, "w") as f:
            json.dump(users_data, f, indent=4)
            
    def user_exists(self, username: str) -> bool:
        return any(u.username == username for u in self.users)

    def sign_up(self, username: str, password: str):
        if self.user_exists(username):
            raise UserAlreadyExistsError(f"The user '{username}' already exists.")

        PasswordValidator.validate(password)

        new_user = User(username, password)
        self.users.append(new_user)
        self.save_users()


    @log_call
    def sign_in(self, username: str, password: str):
        # 1. Comprobar si el usuario está bloqueado
        if username in self.locked_users:
            lock_time = self.locked_users[username]
            if datetime.datetime.now() < lock_time:
                remaining_time = (lock_time - datetime.datetime.now()).seconds
                raise AccountLockedError(f"Account for '{username}' is locked. Please try again in {remaining_time} seconds.")
            else:
                # Si el tiempo de bloqueo ha pasado, lo desbloqueamos
                del self.locked_users[username]
                if username in self.login_attempts:
                    del self.login_attempts[username]

        # 2. Proceder con el intento de login
        for user in self.users:
            if user.username == username:
                if user.password == password:
                    # Si el login es correcto, reseteamos el contador de intentos
                    if username in self.login_attempts:
                        del self.login_attempts[username]
                    return user
                else:
                    # Si la contraseña es incorrecta, incrementamos el contador
                    self.login_attempts[username] = self.login_attempts.get(username, 0) + 1
                    attempts = self.login_attempts[username]
                    
                    if attempts >= 3:
                        # Bloqueamos al usuario por 1 minuto
                        self.locked_users[username] = datetime.datetime.now() + datetime.timedelta(minutes=1)
                        raise AccountLockedError(f"Account for '{username}' is now locked due to too many failed attempts.")
                    
                    raise IncorrectPasswordError(f"Incorrect Password. {3 - attempts} attempts remaining.")
        
        raise UserNotFoundError("User Not Found.")

# Example of usage

def main():
    user_manager = UserManager()

    while True:
        choice = input("Enter 1 to Sign Up, 2 to Sign In, 0 to Exit: ")
        if choice == "1":
            # ... (la parte de Sign Up no cambia) ...
            while True:
                username = input("Username: ")
                password = input("Password: ")
                try:
                    user_manager.sign_up(username, password)
                    print("User registered successfully.")
                    break
                except Exception as e:
                    print(f"Error: {e}")
                    retry = input("Try again? (y/n): ").lower()
                    if retry != 'y':
                        break
        elif choice == "2":
            while True:
                username = input("Username: ")
                password = input("Password: ")
                try:
                    user = user_manager.sign_in(username, password)
                    print(f"Welcome back, {user.username}!")
                    break
                # --- NUEVO BLOQUE ---
                except AccountLockedError as e:
                    print(f"Error: {e}")
                    # Si la cuenta está bloqueada, no tiene sentido volver a intentarlo.
                    # Rompemos el bucle para volver al menú principal.
                    break
                # --- FIN DEL NUEVO BLOQUE ---
                except Exception as e:
                    print(f"Error: {e}")
                    retry = input("Try again? (y/n): ").lower()
                    if retry != 'y':
                        break
        elif choice == "0":
            print("Goodbye!")
            break
        else:
            print("Invalid option. Try again.")


if __name__ == "__main__":
    main()



