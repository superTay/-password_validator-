# ui.py

from auth_system.exceptions import AuthError, AccountLockedError

# --- Constants ---
MAX_LOGIN_ATTEMPTS = 3

def handle_sign_up(user_manager):
    """
    Handles the user registration flow.

    It prompts the user for a username and password and attempts to register
    them using the provided UserManager instance.
    """
    print("\n--- Create a New Account ---")
    username = input("Enter username: ")
    password = input("Enter password: ")
    try:
        user_manager.sign_up(username, password)
        print("✅ User registered successfully!")
    except AuthError as e:
        print(f"❌ Error during registration: {e}")

def handle_sign_in(user_manager):
    """
    Handles the user sign-in flow with a limited number of attempts.

    It prompts the user for credentials and gives them a fixed number of
    tries. If the account is locked, it stops immediately.
    """
    print("\n--- Sign In ---")
    for attempt in range(MAX_LOGIN_ATTEMPTS):
        username = input("Username: ")
        password = input("Password: ")
        try:
            user = user_manager.sign_in(username, password)
            print(f"✅ Welcome back, {user.username}!")
            # In a real application, this is where you would start the user's session.
            return
        except AccountLockedError as e:
            print(f"❌ {e}")
            # If the account is locked, there is no point in trying again.
            return
        except AuthError as e:
            remaining_attempts = MAX_LOGIN_ATTEMPTS - 1 - attempt
            print(f"❌ {e}")
            if remaining_attempts > 0:
                print(f"You have {remaining_attempts} attempts remaining.")
            else:
                print("\nToo many failed attempts. Returning to the main menu.")

def get_menu_choice():
    """
    Displays the main menu and validates the user's input.

    It will keep prompting until a valid choice ('1', '2', or '0') is entered.

    Returns:
        str: The validated user choice.
    """
    print("\n--- Main Menu ---")
    print("1: Sign Up")
    print("2: Sign In")
    print("0: Exit")
    
    while True:
        choice = input("Enter your choice: ")
        if choice in {"0", "1", "2"}:
            return choice
        else:
            print("Invalid choice. Please enter 1, 2, or 0.")
