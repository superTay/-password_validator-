
# Importing datetime library for log-decorator

import datetime
from functools import wraps
import json
import bcrypt

from auth_system.user_manager import UserManager
from auth_system.user_model import User
from auth_system.password_validator import PasswordValidator, PasswordWeakError
from auth_system.utils import log_call
from auth_system.exceptions import UserAlreadyExistsError, UserNotFoundError, IncorrectPasswordError, AccountLockedError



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

